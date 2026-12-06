"""Drill = 'suppose this algorithm breaks today'. Picks which findings are affected."""
from __future__ import annotations

from .models import Finding

DRILLS: dict[str, dict] = {
    "ecdh-x25519": {
        "title": "X25519 / ECDH is broken",
        "categories": {"classical-kex", "tls12-rsa-kex", "old-library"},
    },
    "rsa": {
        "title": "RSA is broken",
        "categories": {"cert-quantum", "tls12-rsa-kex"},
    },
    "full": {"title": "Everything not quantum-safe", "categories": None},
}


def select(findings: list[Finding], drill: str) -> list[Finding]:
    spec = DRILLS.get(drill)
    if spec is None:
        raise KeyError(drill)
    cats = spec["categories"]
    out = []
    for f in findings:
        if f.risk == "green" or f.status not in ("detected", "needs_human"):
            continue
        if cats is None or f.category in cats:
            out.append(f)
    return out
