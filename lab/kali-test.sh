#!/bin/sh
# End-to-end test on a Kali VM, bare metal (Apache + sshd + Postgres from apt). From the repo root:
#   sudo sh lab/kali-test.sh
# Steps: weak lab -> controller -> agent -> scan -> dry run -> drill -> approve -> independent checks -> audit.
# Layers covered: 5-6 (TLS / SSH handshakes, key exchange, certificates), not layer 7 yet.
# Env: AGENT_TOKEN (default lab-token), CFD_CONTROLLER_HOST=0.0.0.0 to open the API to the Windows host browser.
set -u
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
TOKEN=${AGENT_TOKEN:-lab-token}
HOST=${CFD_CONTROLLER_HOST:-127.0.0.1}
API=http://127.0.0.1:8000
LOGS=/tmp/cfd-test
mkdir -p "$LOGS"
PASS=0; FAIL=0
ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
step() { echo; echo "== $1"; }
j() { python3 -c 'import sys,json
d=json.load(sys.stdin)
print(eval(sys.argv[1]))' "$1"; }
status() { curl -s "$API/findings/$1" | j 'd.get("status")'; }
wait_for() {  # wait_for <seconds> <shell condition>
  n=0; while [ "$n" -lt "$1" ]; do sh -c "$2" >/dev/null 2>&1 && return 0; sleep 2; n=$((n+2)); done; return 1; }
wait_not() {  # wait_not <seconds> <finding id> <status>: wait while the finding still has that status
  n=0; while [ "$n" -lt "$1" ] && [ "$(status "$2")" = "$3" ]; do sleep 2; n=$((n+2)); done; }
check() { if [ "$(status "$1")" = "$2" ]; then ok "$1 is $2"; else bad "$1 is $(status "$1"), expected $2"; fi; }

step "1. weak lab (Apache :443 :8443, sshd :22, Postgres :5432)"
sh lab/kali-setup.sh || { echo "lab setup failed"; exit 1; }

step "2. python env"
python3 -m venv .venv && .venv/bin/pip install -q -r controller/requirements.txt -r agent/requirements.txt || exit 1
ok "deps installed"

step "3. controller on $HOST:8000"
pkill -f "uvicorn app.main:app" 2>/dev/null; pkill -f "agent.main" 2>/dev/null; sleep 1
(cd controller && AGENT_TOKEN="$TOKEN" AUDIT_PATH="$LOGS/audit.jsonl" \
  TELEGRAM_TOKEN="${TELEGRAM_TOKEN:-}" TELEGRAM_CHAT_ID="${TELEGRAM_CHAT_ID:-}" \
  nohup ../.venv/bin/python -m uvicorn app.main:app --host "$HOST" --port 8000 > "$LOGS/controller.log" 2>&1 &)
if wait_for 30 "curl -sf $API/status"; then ok "controller up"; else bad "controller up (see $LOGS/controller.log)"; exit 1; fi

step "4. agent (bare metal: host services)"
(cd agent && CFD_MODE=host CONTROLLER_URL="$API" AGENT_TOKEN="$TOKEN" PYTHONUNBUFFERED=1 \
  CFD_LAB_RESTORE="sh $(pwd)/../lab/kali-setup.sh reset" \
  nohup ../.venv/bin/python -m agent.main > "$LOGS/agent.log" 2>&1 &)
if wait_for 30 "curl -s $API/status | grep -q '\"online\":true'"; then ok "agent online"; else bad "agent online (see $LOGS/agent.log)"; fi

step "5. scan"
curl -s -X POST "$API/scan" >/dev/null
wait_for 120 "curl -s $API/status | grep -q '\"scanned_at\":[0-9]'" || bad "scan finished in time"
curl -s "$API/findings" | python3 -c 'import sys,json
for f in json.load(sys.stdin):
    print("    %-32s %-6s %-6s CVSS %-4s %s" % (f["id"], f["risk"], f["level"], f["cvss"]["score"], f["asset"] or ""))'
for id in apache-443:apache-hybrid-group apache-443:cert-report apache-8443:apache-tls13-pfs \
          apache-8443:cert-expiring sshd-22:sshd-hybrid-kex postgres-5432:db-tls apache-80:plaintext-http; do
  check "$id" detected
done

step "6. dry run (must change nothing)"
FILES="/etc/apache2/sites-available/cfd-clinicq.conf /etc/apache2/sites-available/cfd-studentpay.conf /etc/ssh/sshd_config.d/00-cfd-weak.conf"
before=$(cat $FILES | md5sum)
curl -s -X POST "$API/dryrun" -H 'content-type: application/json' -d '{"drill":"full"}' >/dev/null
if wait_for 60 "curl -s $API/findings/apache-443:apache-hybrid-group | grep -q '+++'"; then ok "plan has a diff"; else bad "plan has a diff"; fi
curl -s "$API/findings/apache-443:apache-hybrid-group" | j 'd["plan"]' | sed 's/^/    /'
if [ "$before" = "$(cat $FILES | md5sum)" ]; then ok "no config file changed"; else bad "dry run changed a file"; fi

step "7. drill: suppose X25519/ECDH and RSA break today"
curl -s -X POST "$API/drill" -H 'content-type: application/json' -d '{"drill":"full"}' >/dev/null
wait_for 240 "curl -s $API/drill/status | grep -q '\"ended\":[0-9]'" || bad "drill finished in time"
curl -s "$API/drill/status" | j '"    time to safe: %s s  |  %s" % (d["time_to_safe"], d["headline"])'
check apache-443:apache-hybrid-group fixed
check sshd-22:sshd-hybrid-kex fixed
check apache-8443:apache-tls13-pfs awaiting_approval
check postgres-5432:db-tls needs_human
check apache-8443:cert-expiring needs_human
check apache-80:plaintext-http needs_human

step "8. approve the ask fix (what the dashboard / Telegram button sends)"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$API/findings/apache-8443:apache-tls13-pfs/approve" \
  -H 'content-type: application/json' -d '{"token":"1.forged"}')
if [ "$code" = 403 ]; then ok "forged token refused (403)"; else bad "forged token got $code"; fi
T=$(curl -s "$API/findings/apache-8443:apache-tls13-pfs" | j '(d.get("approval") or {}).get("token", "")')
curl -s -X POST "$API/findings/apache-8443:apache-tls13-pfs/approve" -H 'content-type: application/json' \
  -d "{\"token\":\"$T\",\"via\":\"test-script\"}" >/dev/null
wait_not 120 apache-8443:apache-tls13-pfs fixing
check apache-8443:apache-tls13-pfs fixed
curl -s "$API/drill/status" | j '"    " + d["headline"]'

step "9. independent checks (plain openssl / ssh-audit, not our agent)"
g=$(openssl s_client -connect 127.0.0.1:443 -brief </dev/null 2>&1 | grep -E 'group|Temp Key')
echo "    :443  $g"
if echo "$g" | grep -q X25519MLKEM768; then ok ":443 negotiates X25519MLKEM768"; else bad ":443 not hybrid"; fi
if openssl s_client -connect 127.0.0.1:443 -groups X25519 -brief </dev/null 2>&1 | grep -q ESTABLISHED; then
  ok ":443 classical-only client still connects"; else bad ":443 broke classical clients"; fi
g=$(openssl s_client -connect 127.0.0.1:8443 -brief </dev/null 2>&1 | grep -E 'Protocol version|group')
echo "    :8443 $(echo $g)"
if echo "$g" | grep -q TLSv1.3 && echo "$g" | grep -q X25519MLKEM768; then ok ":8443 TLS 1.3 + hybrid"; else bad ":8443 not TLS 1.3 + hybrid"; fi
if openssl s_client -connect 127.0.0.1:8443 -tls1_2 -cipher 'kRSA:@SECLEVEL=0' -brief </dev/null 2>&1 | grep -q ESTABLISHED; then
  bad ":8443 still accepts RSA key transport"; else ok ":8443 refuses RSA key transport"; fi
if .venv/bin/ssh-audit -j 127.0.0.1 2>/dev/null | grep -q mlkem768x25519-sha256; then ok "sshd offers mlkem768x25519-sha256"; else bad "sshd not hybrid"; fi
echo "    backups of every changed file:"; ls /var/lib/cfd/backups 2>/dev/null | sed 's/^/      /'

step "10. audit trail"
curl -s "$API/audit" | python3 -c 'import sys,json
for e in json.load(sys.stdin):
    print("    %-24s %s" % (e["event"], e.get("finding") or ""))'

echo
echo "== RESULT: $PASS passed, $FAIL failed"
echo "   logs: $LOGS/agent.log  $LOGS/controller.log  $LOGS/audit.jsonl"
echo "   API:  http://$HOST:8000/docs   (dashboard points here)"
echo "   run again:  sudo sh lab/kali-test.sh      reset only:  sudo sh lab/kali-setup.sh reset"
echo "   stop:       sudo pkill -f agent.main; sudo pkill -f 'uvicorn app.main:app'"
exit "$FAIL"
