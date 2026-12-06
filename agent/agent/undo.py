"""Put back the configs the agent changed, from its backups (for repeat demos and testing).
For each changed file: restore the oldest backup (the state before the first fix), reload the service, delete
the backups for that file. Run as root on the host:  python -m agent.undo  (lab/undo.sh does this)."""
from __future__ import annotations

import glob
import json
import os
import subprocess

DIRS = [os.path.join(os.environ.get("CFD_STATE_DIR", "/var/lib/cfd"), "backups"), "/tmp/cfd-backups"]


def main() -> int:
    by_file: dict[str, list[dict]] = {}
    for meta in [m for d in DIRS for m in glob.glob(os.path.join(d, "*.json"))]:
        try:
            info = json.load(open(meta))
        except (OSError, ValueError):
            continue
        if info.get("file"):
            by_file.setdefault(info["file"], []).append({**info, "backup": meta[:-5], "meta": meta})
    if not by_file:
        print("nothing to undo (no backups)")
        return 0
    bad = 0
    for path, items in by_file.items():
        first = min(items, key=lambda i: i["time"])
        with open(first["backup"]) as src, open(path, "w") as dst:  # same inode: bind mounts keep seeing it
            dst.write(src.read())
        ok, out = _reload(first)
        print(f"{'restored' if ok else 'RESTORED, RELOAD FAILED'}  {first['target']}  {path}" + ("" if ok else f"\n  {out}"))
        bad += not ok
        for i in items:
            for f in (i["backup"], i["meta"]):
                try:
                    os.remove(f)
                except OSError:
                    pass
    return 1 if bad else 0


def _reload(info: dict) -> tuple[bool, str]:
    if not info.get("reload"):
        return True, ""
    if info.get("kind") == "docker":
        from . import dockerapi
        code, out = dockerapi.exec_(info["container"], info["reload"])
    else:
        p = subprocess.run(["sh", "-c", info["reload"]], capture_output=True, text=True)
        code, out = p.returncode, p.stdout + p.stderr
    return code == 0, out.strip()[-300:]


if __name__ == "__main__":
    raise SystemExit(main())
