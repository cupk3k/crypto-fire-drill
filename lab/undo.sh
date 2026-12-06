#!/bin/sh
# Undo every fix the agent made (for repeat demos): restores the original configs from the agent's backups,
# reloads the services, then rescans so the dashboard shows them weak again. From the repo root:
#   sudo sh lab/undo.sh
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
(cd agent && ../.venv/bin/python -m agent.undo) || echo "some reloads failed (see above)"
curl -s -X POST http://127.0.0.1:8000/reset >/dev/null 2>&1 && curl -s -X POST http://127.0.0.1:8000/scan >/dev/null 2>&1 \
  && echo "controller reset + rescan started: refresh the dashboard in ~20 s"
