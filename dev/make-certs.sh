#!/bin/sh
# Self-signed RSA-2048 dev certs. reports gets 7 days so it shows as expiring.
set -e
cd "$(dirname "$0")"
mkdir -p certs
for spec in edge:365 internal-api:365 reports:7; do
  n=${spec%%:*}; d=${spec##*:}
  [ -f certs/$n.crt ] && continue
  openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/$n.key -out certs/$n.crt -days $d \
    -subj "/CN=$n" -addext "subjectAltName=DNS:$n,DNS:localhost" 2>/dev/null
  chmod 644 certs/$n.key
done
echo "certs ready in dev/certs"
