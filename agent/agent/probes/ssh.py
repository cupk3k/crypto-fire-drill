"""SSH KEX probe via ssh-audit JSON (server-offered algorithms; clients pick in their own order)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys

HYBRID = {"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512"}


def _cmd() -> list[str]:
    exe = shutil.which("ssh-audit")
    if exe:
        return [exe]
    return [sys.executable, "-m", "ssh_audit.ssh_audit"]


def kex_list(host: str, port: int) -> list[str] | None:
    try:
        p = subprocess.run([*_cmd(), "-j", "-p", str(port), host], capture_output=True, text=True, timeout=20)
        data = json.loads(p.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return None
    kex = data.get("kex") or []
    return [k["algorithm"] if isinstance(k, dict) else str(k) for k in kex]


def probe(host: str, port: int) -> dict:
    kex = kex_list(host, port)
    if kex is None:
        return {"reachable": False}
    real = [k for k in kex if not k.startswith(("ext-info", "kex-strict"))]
    return {"reachable": True, "kex": real, "hybrid": any(k in HYBRID for k in real)}
