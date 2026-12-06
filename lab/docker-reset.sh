#!/bin/sh
# Put the Docker lab back to its weak state, for a repeat demo (VM with lab-web/lab-ssh/lab-db containers).
#   sudo sh lab/docker-reset.sh
#   (the dashboard's "Restore weak lab" button runs steps 1-3 through the agent: --no-controller)
# 1. restores every config the agent backed up (lab/undo.sh)
# 2. reverses our nginx TLS edits in any mounted nginx config (even ones fixed before backups existed)
# 3. puts the weak SSH key exchange back in our own drop-in /etc/ssh/sshd_config.d/00-cfd-weak.conf
# 4. resets the controller and rescans, so the dashboard shows the findings again
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
(cd agent && ../.venv/bin/python -m agent.undo) 2>/dev/null

python3 - <<'EOF'
import glob, json, os, re, subprocess

def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

for name in sh("docker ps --format '{{.Names}}'").stdout.split():
    info = json.loads(sh(f"docker inspect {name}").stdout or "[{}]")[0]
    for m in info.get("Mounts") or []:
        if m.get("Type") != "bind":
            continue
        src = m["Source"]
        for f in [src] if os.path.isfile(src) else glob.glob(os.path.join(src, "*.conf")):
            try:
                text = open(f).read()
            except OSError:
                continue
            if "ssl_certificate" not in text or "X25519MLKEM768" not in text:
                continue
            new = re.sub(r"^[ \t]*ssl_ecdh_curve[^\n]*X25519MLKEM768[^\n]*\n", "", text, flags=re.M)
            new = new.replace("ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;", "ssl_ciphers HIGH:!aNULL:!MD5;")
            with open(f, "w") as fh:  # same inode, so a single-file bind mount sees it
                fh.write(new)
            r = sh(f"docker exec {name} sh -c 'nginx -t && nginx -s reload'")
            print(f"{'weak again' if r.returncode == 0 else 'RELOAD FAILED'}: {name} ({f})")

drop = "/etc/ssh/sshd_config.d/00-cfd-weak.conf"
if os.path.exists(drop):
    open(drop, "w").write("KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n")
    r = sh("sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || kill -HUP $(cat /run/sshd.pid))")
    print(f"{'weak again' if r.returncode == 0 else 'RELOAD FAILED'}: host sshd ({drop})")
EOF

[ "${1:-}" = --no-controller ] && exit 0
if curl -s -X POST http://127.0.0.1:8000/reset >/dev/null 2>&1; then
  curl -s -X POST http://127.0.0.1:8000/scan >/dev/null
  echo "controller reset + rescan started: refresh the dashboard in ~20 s, then Run drill"
fi
