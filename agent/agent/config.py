"""Read the live config behind a target, and point at the offending line."""
from __future__ import annotations

import re

from .targets import Target


def read(t: Target) -> tuple[str | None, dict]:
    if t.kind == "host":
        if not t.config_path:
            return None, {}
        try:
            with open(t.config_path) as fh:
                return fh.read(), {"file": t.config_path}
        except OSError:
            return None, {"file": t.config_path}
    if t.kind == "docker":
        if not t.config_path:
            return None, {}
        from . import dockerapi
        code, text = dockerapi.exec_(t.container, f"cat {t.config_path}")
        src = {"container": t.container, "file": t.config_path, "host_file": t.config_source}
        return (text if code == 0 else None), src
    if not (t.configmap and t.configmap_key and t.deployment):
        return None, {}
    from . import k8s
    cm = k8s.mounted_configmap(t.namespace, t.deployment, t.configmap) or t.configmap
    data = k8s.read_configmap(t.namespace, cm).data or {}
    return data.get(t.configmap_key), {"configmap": cm, "key": t.configmap_key}


def locate(text: str | None, pattern: str) -> dict:
    if not text:
        return {}
    for i, line in enumerate(text.splitlines(), 1):
        if re.search(pattern, line):
            return {"line": i, "text": line.strip()}
    return {}


def cert_pem(t: Target) -> str | None:
    if t.kind == "k8s" and t.tls_secret:
        from . import k8s
        try:
            return k8s.read_secret_cert(t.namespace, t.tls_secret)
        except Exception:  # noqa: BLE001
            return None
    return None
