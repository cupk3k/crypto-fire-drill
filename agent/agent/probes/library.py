"""Which OpenSSL the server process runs. Below 3.5 there is no ML-KEM, so config alone can't fix it."""
from __future__ import annotations

import re

CMD = "nginx -V 2>&1 | grep -i openssl; openssl version 2>/dev/null; true"


def parse(out: str) -> dict:
    m = re.search(r"running with OpenSSL (\d+\.\d+\.\d+)", out) or re.search(r"built with OpenSSL (\d+\.\d+\.\d+)", out) \
        or re.search(r"OpenSSL (\d+\.\d+\.\d+)", out)
    if not m:
        return {}
    v = m.group(1)
    major, minor, _ = (int(x) for x in v.split("."))
    return {"openssl": v, "pq_capable": (major, minor) >= (3, 5)}


def probe(exec_fn) -> dict:
    """exec_fn(cmd:str) -> str runs a shell command inside the workload (k8s exec or docker exec)."""
    try:
        return parse(exec_fn(CMD))
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
