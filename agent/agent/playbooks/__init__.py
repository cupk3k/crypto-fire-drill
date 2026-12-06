"""Playbooks are YAML: id, level (auto|ask|never), category, layer, title, owasp, cvss, edits, verify, report."""
from __future__ import annotations

import glob
import os

import yaml

HERE = os.path.dirname(__file__)


def load() -> dict[str, dict]:
    out = {}
    for path in sorted(glob.glob(os.path.join(HERE, "*.yaml"))):
        with open(path) as fh:
            pb = yaml.safe_load(fh)
        out[pb["id"]] = pb
    return out


PLAYBOOKS = load()
