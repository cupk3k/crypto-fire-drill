#!/bin/sh
# Crypto Fire Drill agent, one-line install for Linux:
#   curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh \
#     | sudo CONTROLLER_URL=http://<controller>:8000 AGENT_TOKEN=<token> sh
#
# CFD_INSTALL=native (default when the host runs services itself, e.g. Apache from apt):
#     agent runs on the host as a systemd service and scans host services + docker containers.
# CFD_INSTALL=docker: agent runs as a container and scans docker containers only.
# The agent only dials out to the controller. It opens no ports.
set -eu

: "${CONTROLLER_URL:?set CONTROLLER_URL, e.g. http://10.0.0.5:8000}"
: "${AGENT_TOKEN:?set AGENT_TOKEN (same as the controller .env)}"
REPO_URL="${CFD_REPO_URL:-https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git}"
BRANCH="${CFD_BRANCH:-main}"
MODE="${CFD_INSTALL:-native}"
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

install_native() {
  [ "$(id -u)" = 0 ] || { echo "native install needs root (it edits /etc/apache2, /etc/ssh): use sudo" >&2; exit 1; }
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv git openssl ssh-audit iproute2 >/dev/null
  fi
  DIR=/opt/cfd-agent
  if [ -d "$DIR/src/.git" ]; then git -C "$DIR/src" pull -q; else git clone -q --depth 1 -b "$BRANCH" "$REPO_URL" "$DIR/src"; fi
  python3 -m venv "$DIR/venv"
  "$DIR/venv/bin/pip" install -q -r "$DIR/src/agent/requirements.txt"
  mkdir -p /etc/cfd /var/lib/cfd
  umask 077
  printf 'CONTROLLER_URL=%s\nAGENT_TOKEN=%s\nCFD_MODE=auto\n' "$CONTROLLER_URL" "$AGENT_TOKEN" > /etc/cfd/agent.env
  if [ -d /run/systemd/system ]; then
    cat > /etc/systemd/system/cfd-agent.service <<EOF
[Unit]
Description=Crypto Fire Drill agent
After=network-online.target

[Service]
EnvironmentFile=/etc/cfd/agent.env
WorkingDirectory=$DIR/src/agent
ExecStart=$DIR/venv/bin/python -m agent.main
Restart=on-failure
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable -q --now cfd-agent
    systemctl restart cfd-agent
    echo "cfd-agent service running. Logs: journalctl -u cfd-agent -f"
  else
    echo "no systemd: run it with  cd $DIR/src/agent && set -a && . /etc/cfd/agent.env && $DIR/venv/bin/python -m agent.main"
  fi
}

case "$MODE" in
  docker) command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }; install_docker ;;
  native) install_native ;;
  *) echo "CFD_INSTALL must be native or docker" >&2; exit 1 ;;
esac
