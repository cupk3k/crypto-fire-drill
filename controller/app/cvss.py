"""CVSS v4.0 scoring. Falls back to vector only if the lib is missing or the vector is bad."""
from __future__ import annotations

from .models import Cvss

try:
    from cvss import CVSS4  # type: ignore
except Exception:  # pragma: no cover
    CVSS4 = None


def score(vector: str | None) -> Cvss:
    if not vector:
        return Cvss()
    if CVSS4 is None:
        return Cvss(vector=vector)
    try:
        c = CVSS4(vector)
        return Cvss(vector=vector, score=float(c.base_score), severity=str(c.severity))
    except Exception:
        return Cvss(vector=vector)
