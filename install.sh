#!/bin/sh
# Crypto Fire Drill agent, one-line install for Linux.
#
# All-in-one on a single box (lab / demo): agent + controller, token generated for you:
#   curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh | sudo CFD_CONTROLLER=1 sh
#   (add CFD_CONTROLLER_HOST=0.0.0.0 to reach the API from another machine; it has no login yet, lab only)
#
# Agent only, reporting to a controller somewhere else:
#   curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh \
#     | sudo CONTROLLER_URL=http://<controller>:8000 AGENT_TOKEN=<token> sh
#
# CFD_INSTALL=native (default): agent runs on the host as a systemd service; scans host services
#                               (Apache, nginx, sshd, Postgres) + docker containers if Docker is there.
# CFD_INSTALL=docker:           agent runs as a container; scans docker containers only.
# The agent only dials out to the controller. It opens no ports.
set -eu

ALL_IN_ONE="${CFD_CONTROLLER:-0}"
if [ "$ALL_IN_ONE" = 1 ]; then
  CONTROLLER_URL="${CONTROLLER_URL:-http://127.0.0.1:8000}"
  AGENT_TOKEN="${AGENT_TOKEN:-$(openssl rand -hex 16 2>/dev/null || head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
fi
: "${CONTROLLER_URL:?set CONTROLLER_URL, e.g. http://10.0.0.5:8000 (or CFD_CONTROLLER=1 for all-in-one)}"
: "${AGENT_TOKEN:?set AGENT_TOKEN (same as the controller .env)}"
REPO_URL="${CFD_REPO_URL:-https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git}"
BRANCH="${CFD_BRANCH:-main}"
MODE="${CFD_INSTALL:-native}"
API_HOST="${CFD_CONTROLLER_HOST:-127.0.0.1}"
DIR=/opt/cfd-agent
[ "$(uname -s)" = "Linux" ] || echo "note: built for Linux; macOS/Windows are on the roadmap" >&2

install_docker() {
  CFD_IMAGE="${CFD_IMAGE:-ghcr.io/cupk3k/cfd-agent:latest}"
  SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"
  if ! docker image inspect "$CFD_IMAGE" >/dev/null 2>&1; then
    docker pull "$CFD_IMAGE" 2>/dev/null || { echo "building agent image"; docker build -t "$CFD_IMAGE" "$REPO_URL#$BRANCH:agent"; }
  fi
  docker rm -f cfd-agent >/dev/null 2>&1 || true
  docker run -d --name cfd-agent --restart unless-stopped --label cfd.dev/role=agent \
    --network host --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -v "$SOCK:/var/run/docker.sock" \
    -e CFD_MODE=docker -e CONTROLLER_URL="$CONTROLLER_URL" -e AGENT_TOKEN="$AGENT_TOKEN" \
    -e PROBE_HOST="${PROBE_HOST:-127.0.0.1}" "$CFD_IMAGE" >/dev/null
  echo "cfd-agent container running. Logs: docker logs -f cfd-agent"
}

unit() {  # unit <name> <description> <envfile> <workdir> <command>
  cat > "/etc/systemd/system/$1.service" <<EOF
[Unit]
Description=$2
After=network-online.target

[Service]
EnvironmentFile=$3
WorkingDirectory=$4
ExecStart=$5
Restart=on-failure
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable -q "$1"
  systemctl restart "$1"
}

install_controller() {
  "$DIR/venv/bin/pip" install -q -r "$DIR/src/controller/requirements.txt"
  SECRET=$(openssl rand -hex 32 2>/dev/null || head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  printf 'AGENT_TOKEN=%s\nAPPROVAL_SECRET=%s\nAUDIT_PATH=/var/lib/cfd/audit.jsonl\nCFD_ADMIN_TOKEN=%s\nTELEGRAM_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' \
    "$AGENT_TOKEN" "$SECRET" "${CFD_ADMIN_TOKEN:-}" "${TELEGRAM_TOKEN:-}" "${TELEGRAM_CHAT_ID:-}" > /etc/cfd/controller.env
  unit cfd-controller "Crypto Fire Drill controller" /etc/cfd/controller.env "$DIR/src/controller" \
    "$DIR/venv/bin/python -m uvicorn app.main:app --host $API_HOST --port 8000"
  i=0
  until curl -sf http://127.0.0.1:8000/status >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -gt 30 ]; then echo "controller did not start: journalctl -u cfd-controller" >&2; exit 1; fi
    sleep 1
  done
  echo "cfd-controller running on $API_HOST:8000 (API docs at /docs). Logs: journalctl -u cfd-controller -f"
}

install_native() {
  [ "$(id -u)" = 0 ] || { echo "native install needs root (it edits /etc/apache2, /etc/ssh): use sudo" >&2; exit 1; }
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv git openssl ssh-audit iproute2 curl >/dev/null
  fi
  v=$(openssl version 2>/dev/null | awk '{print $2}')
  case "$v" in
    3.[5-9]*|3.[1-9][0-9]*|[4-9].*) ;;
    *) echo "OpenSSL ${v:-missing} on this host: the agent needs 3.5+ to test post-quantum (ML-KEM) handshakes." >&2
       echo "Install with the agent in a container instead (it brings its own OpenSSL):  CFD_INSTALL=docker sh install.sh" >&2
       echo "or override with CFD_ALLOW_OLD_OPENSSL=1 (TLS results will be wrong)." >&2
       [ "${CFD_ALLOW_OLD_OPENSSL:-0}" = 1 ] || exit 1 ;;
  esac
  if [ -d "$DIR/src/.git" ]; then git -C "$DIR/src" pull -q; else git clone -q --depth 1 -b "$BRANCH" "$REPO_URL" "$DIR/src"; fi
  python3 -m venv "$DIR/venv"
  "$DIR/venv/bin/pip" install -q -r "$DIR/src/agent/requirements.txt"
  mkdir -p /etc/cfd /var/lib/cfd
  umask 077
  printf 'CONTROLLER_URL=%s\nAGENT_TOKEN=%s\nCFD_MODE=auto\n' "$CONTROLLER_URL" "$AGENT_TOKEN" > /etc/cfd/agent.env
  if [ ! -d /run/systemd/system ]; then
    echo "no systemd: run it with  cd $DIR/src/agent && set -a && . /etc/cfd/agent.env && $DIR/venv/bin/python -m agent.main"
    return 0
  fi
  if [ "$ALL_IN_ONE" = 1 ]; then install_controller; fi
  unit cfd-agent "Crypto Fire Drill agent" /etc/cfd/agent.env "$DIR/src/agent" "$DIR/venv/bin/python -m agent.main"
  echo "cfd-agent service running. Logs: journalctl -u cfd-agent -f"
  if [ "$ALL_IN_ONE" = 1 ]; then
    echo "agent token (put it in the dashboard / bot .env): $AGENT_TOKEN   (stored in /etc/cfd/agent.env)"
    echo "try:  curl -X POST localhost:8000/scan   then   curl -s localhost:8000/findings"
  fi
}

case "$MODE" in
  docker)
    if [ "$ALL_IN_ONE" = 1 ]; then echo "CFD_CONTROLLER=1 works with the native install only" >&2; exit 1; fi
    command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }
    install_docker ;;
  native) install_native ;;
  *) echo "CFD_INSTALL must be native or docker" >&2; exit 1 ;;
esac
