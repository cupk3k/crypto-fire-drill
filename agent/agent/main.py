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
    return out


def main() -> None:
    ctl = Controller()
    info = {"host": platform.node(), "mode": "static" if targets.TARGETS_FILE else "k8s", "namespace": targets.NS}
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
