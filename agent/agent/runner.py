"""Plan (dry run), fix, verify, roll back."""
from __future__ import annotations

import difflib
import json
import os
import re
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
        if e.get("prepend"):
            lines.insert(0, e["replace"])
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
          ("docker", "live"): _docker_live, ("docker", "shadow"): _docker_shadow,
          ("host", "live"): _host_live, ("host", "shadow"): _host_shadow}[(t.kind, target)]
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


def _reload(t) -> tuple[bool, str]:
    from . import dockerapi
    code, out = dockerapi.exec_(t.container, t.reload)
    return code == 0, out.strip()[-300:]


def _docker_live(t, src, old, new, checks, log):
    from . import dockerapi
    if not t.config_source:
        return False, {}, "config is baked into the image; edit the Dockerfile instead"
    _backup(t, old, log)
    dockerapi.write_host_file(t.image, t.config_source, new)
    log.append(f"wrote {t.config_path} (host {t.config_source})")
    ok_reload, out = _reload(t)
    if ok_reload:
        ok, ev, reason = verify(t.host, t.port, checks)
    else:
        ok, ev, reason = False, {}, f"reload rejected the config: {out}"
    if ok:
        log.append("verified live")
        return ok, ev, ""
    log.append(f"verify failed ({reason}); restoring old config")
    dockerapi.write_host_file(t.image, t.config_source, old)
    _reload(t)
    return False, ev, reason


SHADOW_BIND = os.environ.get("SHADOW_BIND", "127.0.0.1")


def _tcp_open(host: str, port: int) -> bool:
    import socket
    try:
        with socket.create_connection((host, int(port)), timeout=1):
            return True
    except OSError:
        return False


def _docker_shadow(t, src, old, new, checks, log):
    """Throwaway copy of the container: same image, cmd, env, network and mounts, minus the config mount;
    the new config is uploaded into the copy's own filesystem. Real traffic never reaches it."""
    from . import dockerapi
    from .targets import PROBE_HOST
    info = dockerapi.inspect(t.container)
    cfgdir = t.config_path.rstrip("/")
    binds = []
    for m in info.get("Mounts") or []:
        d = m.get("Destination", "")
        if cfgdir == d or cfgdir.startswith(d.rstrip("/") + "/"):
            continue  # never let the shadow write through to the live config
        if m.get("Type") == "bind":
            binds.append(f"{m['Source']}:{d}:{'rw' if m.get('RW') else 'ro'}")
        elif m.get("Type") == "volume":
            binds.append(f"{m['Name']}:{d}:ro")
    cport = f"{t.container_port}/tcp"
    c = info["Config"]
    cfg = {
        "Image": c["Image"], "Cmd": c.get("Cmd"), "Entrypoint": c.get("Entrypoint"), "Env": c.get("Env"),
        "Labels": {"cfd.dev/role": "shadow", "cfd.dev/shadow-of": t.container},
        "ExposedPorts": {cport: {}},
        "HostConfig": {"Binds": binds, "PortBindings": {cport: [{"HostIp": SHADOW_BIND, "HostPort": ""}]},
                       "NetworkMode": info["HostConfig"].get("NetworkMode", "default")},
    }
    name = f"{t.container}-cfd-shadow"
    cid = dockerapi.create(name, cfg)
    try:
        dockerapi.put_file(cid, t.config_path, new)
        dockerapi.start(cid)
        log.append(f"shadow {name} started with the new config")
        ep = None
        for _ in range(20):
            ns = dockerapi.inspect(cid)["NetworkSettings"]
            b = (ns.get("Ports") or {}).get(cport) or []
            port = next((int(x["HostPort"]) for x in b if x.get("HostPort")), None)
            ip = next((n.get("IPAddress") for n in (ns.get("Networks") or {}).values() if n.get("IPAddress")), None)
            # published port first; container IP when the agent sits in another netns (e.g. Docker Desktop VM)
            ep = next((e for e in ((PROBE_HOST, port), (ip, t.container_port)) if e[0] and e[1] and _tcp_open(*e)), None)
            if ep:
                break
            time.sleep(0.5)
        if not ep:
            return False, {}, "shadow is not reachable"
        ok, ev, reason = verify(ep[0], ep[1], checks)
        log.append("shadow verified" if ok else f"shadow failed: {reason}")
        return ok, ev, reason
    finally:
        dockerapi.remove(cid)
        log.append("shadow removed")


# ---------------- host (bare metal) ----------------

STATE_DIR = os.environ.get("CFD_STATE_DIR", "/var/lib/cfd")


def _backup(t, text: str, log: list) -> None:
    """Keep the original outside the config dirs (so Include *.conf never picks it up)."""
    for d in (os.path.join(STATE_DIR, "backups"), "/tmp/cfd-backups"):
        try:
            os.makedirs(d, exist_ok=True)
            p = os.path.join(d, f"{t.name}-{int(time.time())}-{os.path.basename(t.config_path)}")
            with open(p, "w") as fh:
                fh.write(text)
            with open(p + ".json", "w") as fh:  # what lab/undo.sh needs to put it back
                json.dump({"target": t.name, "kind": t.kind, "file": t.config_source if t.kind == "docker" else t.config_path,
                           "container": t.container, "image": t.image, "reload": t.reload, "time": time.time()}, fh)
            log.append(f"backup {p}")
            return
        except OSError:
            continue


def _write_in_place(path: str, text: str) -> None:
    with open(path, "r+") as fh:  # same inode: symlinks and bind mounts keep pointing at it
        fh.seek(0)
        fh.write(text)
        fh.truncate()


def _ensure_up(t, log) -> None:
    """After a rollback the service must answer again; a failed reload can leave it dead."""
    from .targets import sh
    for _ in range(5):
        if _tcp_open(t.host, t.port):
            log.append("service answering after rollback")
            return
        time.sleep(1)
    if t.restart:
        sh(t.restart)
        log.append("service was down after rollback; restarted it")
        for _ in range(10):
            if _tcp_open(t.host, t.port):
                log.append("service answering after restart")
                return
            time.sleep(1)
    log.append("SERVICE DOWN after rollback: needs a human now")


def _host_live(t, src, old, new, checks, log):
    from .targets import sh
    if t.service == "apache":  # configtest does not check SSL values: prove it on a shadow before touching live
        ok, ev, reason = _apache_shadow(t, new, checks, log)
        if not ok:
            return False, ev, f"pre-flight on shadow failed, live untouched: {reason}"
    _backup(t, old, log)
    _write_in_place(t.config_path, new)
    log.append(f"wrote {t.config_path}")
    code, out = sh(t.reload)
    if code == 0:
        ok, ev, reason = verify(t.host, t.port, checks)
    else:
        ok, ev, reason = False, {}, f"config test/reload refused it: {out.strip()[-300:]}"
    if ok:
        log.append("verified live")
        return ok, ev, ""
    log.append(f"verify failed ({reason}); restoring old config")
    _write_in_place(t.config_path, old)
    sh(t.reload)
    _ensure_up(t, log)
    return False, ev, reason


def _free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _host_shadow(t, src, old, new, checks, log):
    if t.service != "apache":
        return False, {}, f"shadow test for bare-metal {t.service} is not supported yet"
    return _apache_shadow(t, new, checks, log)


def _apache_shadow(t, new, checks, log):
    """Second Apache instance from a copy of /etc/apache2 with only this vhost, on a free 127.0.0.1 port."""
    import shutil
    import tempfile
    from .targets import sh
    root = "/etc/apache2"
    tmp = tempfile.mkdtemp(prefix="cfd-shadow-")
    conf = os.path.join(tmp, "apache2")
    port = _free_port()
    env = (f". {root}/envvars; export APACHE_CONFDIR={conf} APACHE_RUN_DIR={tmp}/run APACHE_LOCK_DIR={tmp}/lock "
           f"APACHE_LOG_DIR={tmp}/log APACHE_PID_FILE={tmp}/run/apache2.pid; mkdir -p {tmp}/run {tmp}/lock {tmp}/log; "
           f"chown -R \"$APACHE_RUN_USER\" {tmp}/run {tmp}/lock {tmp}/log 2>/dev/null; ")
    try:
        shutil.copytree(root, conf, symlinks=True)
        se = os.path.join(conf, "sites-enabled")
        for f in os.listdir(se):
            os.remove(os.path.join(se, f))
        vh = re.sub(r"<VirtualHost\s+[^>]*:%d\s*>" % t.container_port, f"<VirtualHost 127.0.0.1:{port}>", new)
        with open(os.path.join(se, "cfd-shadow.conf"), "w") as fh:
            fh.write(vh)
        with open(os.path.join(conf, "ports.conf"), "w") as fh:
            fh.write(f"Listen 127.0.0.1:{port}\n")
        code, out = sh(env + f"apache2 -d {conf} -k start")
        if code != 0:
            why = [l for l in out.splitlines() if re.search(r"emerg|error|fail", l, re.I)] or [out.strip()[-300:]]
            return False, {}, f"shadow Apache did not start: {why[0][:300]}"
        log.append(f"shadow Apache started on 127.0.0.1:{port} with the new vhost")
        ok, ev, reason = verify("127.0.0.1", port, checks)
        log.append("shadow verified" if ok else f"shadow failed: {reason}")
        return ok, ev, reason
    finally:
        sh(env + f"apache2 -d {conf} -k stop")
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
        log.append("shadow removed")
