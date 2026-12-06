#!/bin/sh
# Scan what this VM already runs (Docker containers + host services). Builds no fake lab, changes nothing.
#   sudo sh lab/docker-test.sh              scan + dry run (plans only)
#   sudo CFD_DRILL=1 sh lab/docker-test.sh  also run the drill: applies safe fixes LIVE to your containers' configs
# Every container port is identified by handshake (SSH banner, MySQL greeting, TLS, HTTP), published or not.
# Env: AGENT_TOKEN (default lab-token), CFD_CONTROLLER_HOST=0.0.0.0 to open the dashboard to the Windows browser,
#      CFD_MODE=docker to skip host services, TELEGRAM_TOKEN / TELEGRAM_CHAT_ID for approvals in Telegram.
set -u
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
TOKEN=${AGENT_TOKEN:-lab-token}
HOST=${CFD_CONTROLLER_HOST:-127.0.0.1}
API=http://127.0.0.1:8000
LOGS=/tmp/cfd-test
mkdir -p "$LOGS"
step() { echo; echo "== $1"; }
wait_for() { n=0; while [ "$n" -lt "$1" ]; do sh -c "$2" >/dev/null 2>&1 && return 0; sleep 2; n=$((n+2)); done; return 1; }
show() {  # findings table
  curl -s "$API/findings" | python3 -c 'import sys,json
fs=json.load(sys.stdin)
for f in sorted(fs, key=lambda f: f["workload"]):
    print("  %-28s %-22s %-6s %-6s %-18s CVSS %-4s" % (f["workload"], f["endpoint"], f["risk"], f["level"], f["status"], f["cvss"]["score"]))
    print("      %s" % f["title"])
print("  (%d findings)" % len(fs))'; }

step "1. what is running"
command -v docker >/dev/null && docker ps --format '  {{.Names}}  {{.Image}}  {{.Ports}}' || echo "  (no docker CLI; host services only)"
command -v openssl >/dev/null && echo "  host $(openssl version)"

step "2. python env"
command -v ssh-audit >/dev/null || { apt-get install -y -qq ssh-audit >/dev/null 2>&1 || true; }
python3 -m venv .venv && .venv/bin/pip install -q -r controller/requirements.txt -r agent/requirements.txt || exit 1
echo "  ok"

step "3. controller on $HOST:8000"
pkill -f "uvicorn app.main:app" 2>/dev/null; pkill -f "agent.main" 2>/dev/null; sleep 1
(cd controller && AGENT_TOKEN="$TOKEN" AUDIT_PATH="$LOGS/audit.jsonl" \
  TELEGRAM_TOKEN="${TELEGRAM_TOKEN:-}" TELEGRAM_CHAT_ID="${TELEGRAM_CHAT_ID:-}" \
  nohup ../.venv/bin/python -m uvicorn app.main:app --host "$HOST" --port 8000 > "$LOGS/controller.log" 2>&1 &)
wait_for 30 "curl -sf $API/status" || { echo "  controller did not start, see $LOGS/controller.log"; exit 1; }
echo "  ok"

step "4. agent (mode ${CFD_MODE:-auto})"
(cd agent && CFD_MODE="${CFD_MODE:-auto}" CONTROLLER_URL="$API" AGENT_TOKEN="$TOKEN" PYTHONUNBUFFERED=1 \
  CFD_LAB_RESTORE="sh $(pwd)/../lab/docker-reset.sh --no-controller" \
  nohup ../.venv/bin/python -m agent.main > "$LOGS/agent.log" 2>&1 &)
wait_for 30 "curl -s $API/status | grep -q '\"online\":true'" || { echo "  agent offline, see $LOGS/agent.log"; exit 1; }
echo "  ok"

step "5. scan"
curl -s -X POST "$API/scan" >/dev/null
wait_for 180 "curl -s $API/status | grep -q '\"scanned_at\":[0-9]'" || echo "  scan still running (see $LOGS/agent.log)"
curl -s "$API/audit" | python3 -c 'import sys,json
s=[e for e in json.load(sys.stdin) if e["event"]=="scan"]
print("  answered:", ", ".join(s[-1].get("workloads", [])) if s else "nothing")'
show

step "6. dry run (plans only, nothing changes)"
curl -s -X POST "$API/dryrun" -H 'content-type: application/json' -d '{"drill":"full"}' >/dev/null
sleep 20
curl -s "$API/findings" | python3 -c 'import sys,json
for f in json.load(sys.stdin):
    if f.get("plan"):
        print("  --- %s (%s)" % (f["id"], f["level"]))
        print("\n".join("      " + l for l in f["plan"].splitlines()[:14]))'

if [ "${CFD_DRILL:-0}" = 1 ]; then
  step "7. drill (live)"
  curl -s -X POST "$API/drill" -H 'content-type: application/json' -d '{"drill":"full"}' >/dev/null
  wait_for 300 "curl -s $API/drill/status | grep -q '\"ended\":[0-9]'" || echo "  drill still running"
  curl -s "$API/drill/status" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("  time to safe: %s s | %s" % (d.get("time_to_safe"), d.get("headline")))'
  show
fi

echo
echo "== done. dashboard: http://$HOST:8000/   API: http://$HOST:8000/docs"
echo "   logs: $LOGS/agent.log  $LOGS/controller.log"
echo "   live drill: sudo CFD_DRILL=1 sh lab/docker-test.sh   (or the Drill button in the dashboard)"
echo "   stop: sudo pkill -f agent.main; sudo pkill -f 'uvicorn app.main:app'"
