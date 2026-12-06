#!/bin/sh
# Crypto Fire Drill agent, one-line install for Linux hosts with Docker:
#   curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh \
#     | CONTROLLER_URL=http://<controller>:8000 AGENT_TOKEN=<token> sh
# The agent only dials out to the controller. It opens no ports.
set -eu

: "${CONTROLLER_URL:?set CONTROLLER_URL, e.g. http://10.0.0.5:8000}"
: "${AGENT_TOKEN:?set AGENT_TOKEN (same as the controller .env)}"
CFD_IMAGE="${CFD_IMAGE:-ghcr.io/cupk3k/cfd-agent:latest}"
REPO="${CFD_REPO:-https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git#main:agent}"
SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"

if ! command -v docker >/dev/null 2>&1; then
  echo "Docker not found. Native install (no Docker) is next on the roadmap; for now install Docker first." >&2
  exit 1
fi
[ "$(uname -s)" = "Linux" ] || echo "note: tested on Linux; other systems are best-effort" >&2

if ! docker image inspect "$CFD_IMAGE" >/dev/null 2>&1; then
  docker pull "$CFD_IMAGE" 2>/dev/null || { echo "building agent image from $REPO"; docker build -t "$CFD_IMAGE" "$REPO"; }
fi

docker rm -f cfd-agent >/dev/null 2>&1 || true
# --network host: probe services on 127.0.0.1 the same way a client would.
# socket: needed to list containers, exec read-only commands, reload, and run shadow copies.
docker run -d --name cfd-agent --restart unless-stopped \
  --label cfd.dev/role=agent \
  --network host \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$SOCK:/var/run/docker.sock" \
  -e CONTROLLER_URL="$CONTROLLER_URL" -e AGENT_TOKEN="$AGENT_TOKEN" \
  -e PROBE_HOST="${PROBE_HOST:-127.0.0.1}" \
  "$CFD_IMAGE" >/dev/null

echo "cfd-agent running. Logs: docker logs -f cfd-agent"
