#!/bin/sh
# A fresh lab CA and server certificate on every start. The CA key never leaves this
# container's /tmp and is discarded after signing; only the CA certificate is shared
# (volume labca), for the gateway to trust.
set -eu
NAMES="notes.app.internal crm.app.internal api.sanctioned.internal policy.corp.example venue.sandbox.internal bank.sandbox.internal ${EXTRA_NAMES:-}"
cd /tmp
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out ca.pem \
  -subj "/CN=refstack lab CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout /srv/tls/leaf.key -out leaf.csr -subj "/CN=refstack upstream" 2>/dev/null
san=$(for n in $NAMES; do printf 'DNS:%s,' "$n"; done | sed 's/,$//')
printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n' "$san" > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -out /srv/tls/leaf.pem -extfile leaf.ext 2>/dev/null
rm -f ca.key leaf.csr
cp ca.pem /certs/ca.pem.new && mv /certs/ca.pem.new /certs/ca.pem
exec python -I /app/upstream.py
