#!/bin/sh
# Weak lab on a Kali (or Debian/Ubuntu) VM, bare metal, Apache from apt.
#   sudo sh lab/kali-setup.sh          install + make weak
#   sudo sh lab/kali-setup.sh reset    put the weak configs back after a drill
# Apache serves a static page on :443 (ClinicQ) and :8443 (StudentPay). Set CFD_PROXY_APPS=1 to proxy Jared's apps
# instead (ClinicQ 127.0.0.1:4001, StudentPay 127.0.0.1:4002) once their code is ready.
# Deliberate weaknesses:
#   apache-443   classical key exchange only (hybrid switched off)        -> auto fix
#   apache-8443  TLS 1.2 only + RSA key transport, cert expires in 7 days  -> ask fix + report
#   sshd-22      classical SSH KEX pinned                                  -> auto fix
#   postgres     ssl = off                                                 -> report (never)
set -eu
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
LAB=/etc/cfd-lab
has_systemd() { [ -d /run/systemd/system ]; }
svc() { if has_systemd; then systemctl "$1" "$2"; else service "$2" "$1"; fi; }

backend() {  # $1 = port of the app
  if [ "${CFD_PROXY_APPS:-0}" = 1 ]; then
    printf 'ProxyPass / http://127.0.0.1:%s/\\n    ProxyPassReverse / http://127.0.0.1:%s/' "$1" "$1"  # \n for sed
  else
    printf 'DocumentRoot /var/www/html'
  fi
}

weak_configs() {
  cat > /etc/apache2/sites-available/cfd-clinicq.conf <<'EOF'
<VirtualHost *:443>
    ServerName clinicq.lab
    SSLEngine on
    SSLCertificateFile /etc/cfd-lab/certs/clinicq.crt
    SSLCertificateKeyFile /etc/cfd-lab/certs/clinicq.key
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20
    SSLOpenSSLConfCmd Groups X25519:prime256v1
    __BACKEND_clinicq__
</VirtualHost>
EOF
  cat > /etc/apache2/sites-available/cfd-studentpay.conf <<'EOF'
<VirtualHost *:8443>
    ServerName studentpay.lab
    SSLEngine on
    SSLCertificateFile /etc/cfd-lab/certs/studentpay.crt
    SSLCertificateKeyFile /etc/cfd-lab/certs/studentpay.key
    SSLProtocol -all +TLSv1.2
    SSLCipherSuite AES128-GCM-SHA256
    __BACKEND_studentpay__
</VirtualHost>
EOF
  sed -i "s#__BACKEND_clinicq__#$(backend 4001)#" /etc/apache2/sites-available/cfd-clinicq.conf
  sed -i "s#__BACKEND_studentpay__#$(backend 4002)#" /etc/apache2/sites-available/cfd-studentpay.conf
  mkdir -p /etc/ssh/sshd_config.d
  echo "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256" > /etc/ssh/sshd_config.d/00-cfd-weak.conf
}

if [ "${1:-}" = reset ]; then
  weak_configs
  apache2ctl configtest && apache2ctl graceful
  sshd -t && (svc reload ssh || kill -HUP "$(cat /run/sshd.pid)")
  echo "lab reset to weak state"; exit 0
fi

# Ports the fake lab needs. Something else on them (often Docker's docker-proxy) makes Apache fail to start.
if command -v ss >/dev/null; then
  clash=$(ss -ltnpH 2>/dev/null | grep -E ':(443|8443) ' | grep -v apache2 || true)
  if [ -n "$clash" ]; then
    echo "port 443 or 8443 is already taken:" >&2; echo "$clash" >&2
    echo "This VM already runs its own services (e.g. Docker containers): scan those instead with" >&2
    echo "  sudo sh lab/docker-test.sh" >&2
    exit 1
  fi
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq apache2 openssl openssh-server ssh-audit iproute2 python3 python3-venv git curl postgresql >/dev/null
openssl version

mkdir -p $LAB/certs
for spec in clinicq:365 studentpay:7; do
  n=${spec%%:*}; d=${spec##*:}
  [ -f $LAB/certs/$n.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout $LAB/certs/$n.key \
    -out $LAB/certs/$n.crt -days "$d" -subj "/CN=$n.lab" -addext "subjectAltName=DNS:$n.lab,DNS:localhost" 2>/dev/null
done

a2enmod -q ssl proxy proxy_http >/dev/null
grep -q "Listen 8443" /etc/apache2/ports.conf || printf '<IfModule ssl_module>\n    Listen 8443\n</IfModule>\n' >> /etc/apache2/ports.conf
weak_configs
a2ensite -q cfd-clinicq cfd-studentpay >/dev/null
apache2ctl configtest
svc restart apache2

svc restart ssh
if has_systemd; then systemctl enable -q ssh apache2; fi

PGCONF=$(ls /etc/postgresql/*/main/postgresql.conf 2>/dev/null | head -1 || true)
if [ -n "$PGCONF" ]; then
  sed -i "s/^ssl = on/ssl = off/" "$PGCONF"
  svc restart postgresql || true
fi

mkdir -p /etc/cfd
cat > /etc/cfd/context.yaml <<'EOF'
# Business context the agent cannot guess. Keys are target names the agent prints on scan.
apache-443:    {asset: ClinicQ patient portal, shelf_life_years: 25}
apache-8443:   {asset: StudentPay payments,    shelf_life_years: 10}
sshd-22:       {asset: admin sessions,         shelf_life_years: 5}
postgres-5432: {asset: patient records,        shelf_life_years: 25}
EOF
echo "lab ready: https://localhost (ClinicQ), https://localhost:8443 (StudentPay), ssh :22, postgres :5432"
