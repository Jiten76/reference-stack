#!/bin/sh
# A fresh lab CA and server certificate on every start. The CA key never leaves this
# container's /tmp and is discarded after signing; only the CA certificate is shared
# (volume labca), for the gateway to trust, with its list of certificates taken back (empty).
# A second list, which takes this server's own certificate back, waits in /tmp for CERT-1.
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
printf '[ca]\ndefault_ca=own\n[own]\ndatabase=/tmp/taken.db\ncrlnumber=/tmp/crlnumber\ndefault_md=sha256\ndefault_crl_days=2\ncrl_extensions=ext\n[ext]\nauthorityKeyIdentifier=keyid\n' > ca.cnf
: > taken.db; echo 01 > crlnumber
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -gencrl -out crl.pem 2>/dev/null
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -revoke /srv/tls/leaf.pem 2>/dev/null
openssl ca -config ca.cnf -cert ca.pem -keyfile ca.key -gencrl -out crl-takes-back-this-server.pem 2>/dev/null
rm -f ca.key leaf.csr
for f in ca crl; do cp $f.pem /certs/$f.pem.new && mv /certs/$f.pem.new /certs/$f.pem; done
exec python -I /app/upstream.py
