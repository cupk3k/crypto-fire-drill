"""Plan (dry run), fix, verify, roll back."""
from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
import time

from . import config
from .playbooks import PLAYBOOKS
from .probes import ssh, tls
from .targets import Target


class EditError(Exception):
    pass


# ---------------- edits ----------------

def apply_edits(text: str, edits: list[dict]) -> str:
    lines = text.splitlines()
    for e in edits:
        rx = re.compile(e["match"])
        hit = next((i for i, l in enumerate(lines) if rx.search(l)), None)
        if hit is not None:
            indent = re.match(r"\s*", lines[hit]).group(0)
            lines[hit] = indent + e["replace"]
            continue
        anchor = e.get("insert_after")
        if anchor:
            ax = re.compile(anchor)
            a = next((i for i, l in enumerate(lines) if ax.search(l)), None)
            if a is not None:
                indent = re.match(r"\s*", lines[a]).group(0)
                lines.insert(a + 1, indent + e["replace"])
                continue
        if e.get("append"):
            lines.append(e["replace"])
            continue
        raise EditError(f"nothing matched {e['match']!r}")
    return "\n".join(lines) + ("\n" if text.endswith("\n") else "")


def diff(old: str, new: str, name: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                        fromfile=f"{name} (live)", tofile=f"{name} (proposed)"))


# ---------------- verify ----------------

def verify(host: str, port: int, checks: list[dict], tries: int = 6, wait: float = 2.0) -> tuple[bool, dict, str]:
    last_reason, ev = "", {}
    for _ in range(tries):
        ok, ev, last_reason = _verify_once(host, port, checks)
        if ok:
            return True, ev, ""
        time.sleep(wait)
    return False, ev, last_reason


def _verify_once(host: str, port: int, checks: list[dict]) -> tuple[bool, dict, str]:
    ev: dict = {}
    for c in checks:
        (k, want), = c.items()
        if k == "tls_group":
            h = tls.handshake(host, port)
            ev["group"], ev["version"] = h.get("group"), h.get("version")
            if h.get("group") != want:
                return False, ev, f"negotiated {h.get('group')}, wanted {want}"
        elif k == "tls_fallback_group":
            ok = tls.accepts_group(host, port, want)
            ev[f"fallback_{want}"] = ok
            if not ok:
                return False, ev, f"classical client ({want}) can no longer connect"
        elif k == "tls13":
            ok = tls.handshake(host, port, None)["ok"] and tls._s_client(host, port, "-brief", "-tls1_3")[0]
            ev["tls13"] = ok
            if ok != want:
                return False, ev, "TLS 1.3 not offered"
        elif k == "no_rsa_kex":
            rsa = tls._s_client(host, port, "-brief", "-tls1_2", "-cipher", "kRSA:@SECLEVEL=0")[0]
            ev["rsa_kex"] = rsa
            if rsa:
                return False, ev, "RSA key transport still accepted"
        elif k == "ssh_kex":
            p = ssh.probe(host, port)
            ev["kex"] = p.get("kex")
            if want not in (p.get("kex") or []):
                return False, ev, f"{want} not offered"
    return True, ev, ""


# ---------------- plan ----------------

def plan(f: dict, t: Target) -> str:
    pb = PLAYBOOKS[f["playbook"]]
    if not pb.get("edits"):
        return f"[{pb['level']}] {f.get('report') or pb.get('report', '')}\nNo automatic change. Observed: {json.dumps(f.get('observed', {}))}"
    old, src = config.read(t)
    if old is None:
        return "config not readable"
    try:
        new = apply_edits(old, pb["edits"])
    except EditError as e:
        return f"cannot plan: {e}"
    name = src.get("configmap") or os.path.basename(src.get("file", "config"))
    out = diff(old, new, f"{name}/{src.get('key', '')}".rstrip("/"))
    if t.kind == "k8s":
        from . import k8s
        try:
            k8s.create_configmap_copy(t.namespace, src["configmap"], t.configmap_key, new, dry_run=True)
            out += "\nkubernetes server dry-run: new ConfigMap accepted (nothing changed)"
        except Exception as e:  # noqa: BLE001
            out += f"\nkubernetes server dry-run FAILED: {e}"
    checks = ", ".join(f"{k}={v}" for c in pb.get("verify", []) for k, v in c.items())
    return out + f"\nthen verify: {checks}; roll back if any check fails"


# ---------------- fix ----------------

def fix(f: dict, t: Target, target: str = "live") -> dict:
    pb = PLAYBOOKS[f["playbook"]]
    log: list[str] = []
    res = {"ok": False, "reason": None, "evidence_after": {}, "plan": None, "log": log}
    if not pb.get("edits"):
        res["reason"] = "playbook has no automatic fix"
        return res
    old, src = config.read(t)
    if old is None:
        res["reason"] = "config not readable"
        return res
    try:
        new = apply_edits(old, pb["edits"])
    except EditError as e:
        res["reason"] = str(e)
        return res
    res["plan"] = plan(f, t)
    fn = {("k8s", "live"): _k8s_live, ("k8s", "shadow"): _k8s_shadow,
          ("static", "live"): _static_live, ("static", "shadow"): _static_shadow}[(t.kind, target)]
    try:
        ok, ev, reason = fn(t, src, old, new, pb.get("verify", []), log)
    except Exception as e:  # noqa: BLE001
        ok, ev, reason = False, {}, f"error: {e}"
    res.update(ok=ok, evidence_after=ev, reason=reason or None)
    return res


def _k8s_live(t, src, old, new, checks, log):
    from . import k8s
    ns, dep, cur = t.namespace, t.deployment, src["configmap"]
    newcm = k8s.create_configmap_copy(ns, cur, t.configmap_key, new)
    log.append(f"created ConfigMap {newcm}")
    k8s.swap_configmap(ns, dep, cur, newcm)
    log.append(f"deployment/{dep} now mounts {newcm}")
    if k8s.wait_rollout(ns, dep):
        ok, ev, reason = verify(t.host, t.port, checks)
    else:
        ok, ev, reason = False, {}, "rollout did not finish"
    if ok:
        log.append("verified live")
        return ok, ev, ""
    log.append(f"verify failed ({reason}); rolling back to {cur}")
    k8s.swap_configmap(ns, dep, newcm, cur)
    k8s.wait_rollout(ns, dep)
    k8s.delete_configmap(ns, newcm)
    return False, ev, reason


def _k8s_shadow(t, src, old, new, checks, log):
    from . import k8s
    ns, dep, cur = t.namespace, t.deployment, src["configmap"]
    newcm = k8s.create_configmap_copy(ns, cur, t.configmap_key, new)
    try:
        name = k8s.create_shadow(ns, dep, cur, newcm)
        log.append(f"shadow {name} started with {newcm}")
        if not k8s.wait_rollout(ns, name):
            return False, {}, "shadow did not start"
        ok, ev, reason = verify(f"{name}.{ns}.svc", t.port, checks)
        log.append("shadow verified" if ok else f"shadow failed: {reason}")
        return ok, ev, reason
    finally:
        k8s.delete_shadow(ns, dep)
        k8s.delete_configmap(ns, newcm)
        log.append("shadow removed")


def _docker(*args: str, check: bool = True) -> str:
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)
    if check and p.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args[:2])}: {p.stderr.strip()}")
    return p.stdout


def _static_live(t, src, old, new, checks, log):
    path = t.config_file
    with open(path, "w") as fh:
        fh.write(new)
    log.append(f"wrote {os.path.basename(path)}")
    reloaded = subprocess.run(["docker", "exec", t.docker_container, "sh", "-c", t.reload],
                              capture_output=True, text=True).returncode == 0
    if reloaded:
        ok, ev, reason = verify(t.host, t.port, checks)
    else:
        ok, ev, reason = False, {}, "reload failed (config rejected)"
    if ok:
        log.append("verified live")
        return ok, ev, ""
    log.append(f"verify failed ({reason}); restoring old config")
    with open(path, "w") as fh:
        fh.write(old)
    subprocess.run(["docker", "exec", t.docker_container, "sh", "-c", t.reload], capture_output=True)
    return False, ev, reason


def _static_shadow(t, src, old, new, checks, log):
    """Start a throwaway copy of the container with the new config on a random local port."""
    info = json.loads(_docker("inspect", t.docker_container))[0]
    image, cmd = info["Config"]["Image"], info["Config"]["Cmd"] or []
    cport = next(k for k, v in (info["NetworkSettings"]["Ports"] or {}).items()
                 if v and any(b.get("HostPort") == str(t.port) for b in v))
    real = os.path.realpath(t.config_file)
    tmp = os.path.join(os.path.dirname(real), f".cfd-shadow-{t.name}.conf")
    with open(tmp, "w") as fh:
        fh.write(new)
    vols = []
    for m in info.get("Mounts", []):
        if m.get("Type") != "bind":
            continue
        srcp = tmp if os.path.realpath(m["Source"]) == real else m["Source"]
        vols += ["-v", f"{srcp}:{m['Destination']}:ro"]
    name = f"{t.docker_container}-shadow"
    _docker("rm", "-f", name, check=False)
    try:
        _docker("run", "-d", "--name", name, "-p", f"127.0.0.1::{cport.split('/')[0]}", *vols, image, *cmd)
        log.append(f"shadow container {name} started")
        hostport = int(_docker("port", name, cport).split(":")[-1])
        ok, ev, reason = verify("127.0.0.1", hostport, checks)
        log.append("shadow verified" if ok else f"shadow failed: {reason}")
        return ok, ev, reason
    finally:
        _docker("rm", "-f", name, check=False)
        os.remove(tmp)
        log.append("shadow removed")
