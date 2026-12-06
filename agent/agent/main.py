"""Agent loop: heartbeat, take a task, do it, report. Calls out only."""
from __future__ import annotations

import os
import platform
import time
import traceback

from . import analyze, runner, targets
from .client import Controller

POLL = float(os.environ.get("POLL_SECONDS", "1"))


def handle(task: dict) -> dict:
    kind = task["type"]
    out = {"task_id": task["id"], "type": kind, "target": task.get("target", "live")}
    if kind == "scan":
        findings, scanned = [], []
        for t in targets.discover():
            try:
                fs = analyze.analyze(t)
            except Exception as e:  # noqa: BLE001
                print(f"[scan] {t.name}: {e}")
                continue
            if fs is None:
                print(f"[scan] {t.name}: unreachable")
                continue
            scanned.append(t.name)
            findings += fs
            print(f"[scan] {t.name}: {len(fs)} finding(s)")
        out.update(findings=findings, scanned=scanned)
    elif kind == "plan":
        plans = {}
        for f in task["findings"]:
            t = targets.find(f["workload"])
            plans[f["id"]] = runner.plan(f, t) if t else "target not found"
        out["plans"] = plans
    elif kind == "fix":
        f = task["findings"][0]
        t = targets.find(f["workload"])
        if not t:
            out.update(finding_id=f["id"], ok=False, reason="target not found")
        else:
            r = runner.fix(f, t, task.get("target", "live"))
            out.update(finding_id=f["id"], ok=r["ok"], reason=r["reason"], evidence_after=r["evidence_after"],
                       log=r["log"], plans={f["id"]: r["plan"]} if r["plan"] else {})
            print(f"[fix:{out['target']}] {f['id']}: {'ok' if r['ok'] else 'FAILED ' + str(r['reason'])}")
    elif kind == "restore":
        out.update(**restore())
    return out


LAB_RESTORE = os.environ.get("CFD_LAB_RESTORE", "")


def restore() -> dict:
    """Lab only: put the lab's weak configs back (the command is set by whoever started the agent)."""
    import subprocess
    if not LAB_RESTORE:
        return {"ok": False, "reason": "agent not started in lab mode (CFD_LAB_RESTORE unset)"}
    p = subprocess.run(["sh", "-c", LAB_RESTORE], capture_output=True, text=True, timeout=180)
    lines = [l for l in (p.stdout + p.stderr).splitlines() if l.strip()]
    print(f"[restore] exit {p.returncode}: {' | '.join(lines[-6:])}")
    return {"ok": p.returncode == 0, "reason": None if p.returncode == 0 else (lines[-1] if lines else f"exit {p.returncode}"),
            "log": lines[-12:]}


def openssl_check() -> dict:
    """Our probes speak TLS with the local `openssl`. Without ML-KEM (OpenSSL < 3.5) every server would look
    classical and every hybrid fix would fail its check: refuse instead of reporting wrong results."""
    import subprocess
    from .probes import library
    try:
        out = subprocess.run(["openssl", "version"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    lib = library.parse(out)
    if not lib.get("pq_capable") and os.environ.get("CFD_ALLOW_OLD_OPENSSL") != "1":
        raise SystemExit(f"OpenSSL {lib.get('openssl', 'not found')} here: the agent needs 3.5+ to test post-quantum "
                         "(ML-KEM) handshakes. Run the agent as a container instead (CFD_INSTALL=docker sh install.sh), "
                         "or set CFD_ALLOW_OLD_OPENSSL=1 to run anyway (TLS results will be wrong).")
    return lib


def main() -> None:
    lib = openssl_check()
    ctl = Controller()
    info = {"host": platform.node(), "mode": targets.MODE, "openssl": lib.get("openssl"), "lab": bool(LAB_RESTORE)}
    print(f"agent up: {info}")
    while True:
        try:
            ctl.heartbeat(info)
            task = ctl.next_task()
            if task:
                try:
                    ctl.post(handle(task))
                except Exception as e:  # noqa: BLE001
                    traceback.print_exc()
                    ctl.post({"task_id": task["id"], "type": task["type"], "ok": False, "reason": str(e),
                              "finding_id": (task.get("findings") or [{}])[0].get("id"),
                              "target": task.get("target", "live")})
                continue
        except Exception as e:  # noqa: BLE001
            print(f"controller unreachable: {e}")
            time.sleep(3)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
