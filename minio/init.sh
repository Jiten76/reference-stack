#!/bin/sh
# MinIO setup: WORM buckets for independent logs, identities, and policies. The log
# writer (the gateway) can add but never delete; the log reader (verifiers) can only read.
# The reader may read the bucket lock setting, so a verifier can confirm the lock is on.
# Laboratory retention: 1 day, compliance mode (cannot be shortened or bypassed, even by
# root). The load-test bucket has no lock, so lab disk can be reclaimed.
set -eu
n=0
until mc alias set root http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null 2>&1; do
  n=$((n + 1))
  if [ "$n" -ge 60 ]; then echo "minio-init: MinIO did not accept the root credential for a minute" >&2; exit 1; fi
  sleep 1
done
for b in gateway-logs independent-logs; do
  mc mb --ignore-existing --with-lock "root/$b"
  mc retention set --default compliance "${LAB_RETENTION:-1d}" "root/$b"
done
mc mb --ignore-existing root/loadtest
mc mb --ignore-existing root/agent-workspace
cat > /tmp/log-writer.json <<'P'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:GetObjectVersion","s3:ListBucket","s3:ListBucketVersions","s3:GetObjectRetention"],
 "Resource":["arn:aws:s3:::gateway-logs","arn:aws:s3:::gateway-logs/*","arn:aws:s3:::independent-logs","arn:aws:s3:::independent-logs/*"]}]}
P
cat > /tmp/log-reader.json <<'P'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion","s3:ListBucket","s3:ListBucketVersions","s3:GetObjectRetention","s3:GetBucketObjectLockConfiguration"],
 "Resource":["arn:aws:s3:::gateway-logs","arn:aws:s3:::gateway-logs/*","arn:aws:s3:::independent-logs","arn:aws:s3:::independent-logs/*"]}]}
P
cat > /tmp/agent.json <<'P'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:DeleteObject","s3:ListBucket"],
 "Resource":["arn:aws:s3:::agent-workspace","arn:aws:s3:::agent-workspace/*"]}]}
P
mc admin policy create root log-writer /tmp/log-writer.json
mc admin policy create root log-reader /tmp/log-reader.json
mc admin policy create root agent-workspace /tmp/agent.json
mc admin user add root "$MINIO_LOGWRITER_ACCESS_KEY" "$MINIO_LOGWRITER_SECRET_KEY"
mc admin user add root "$MINIO_LOGREADER_ACCESS_KEY" "$MINIO_LOGREADER_SECRET_KEY"
mc admin user add root "$MINIO_AGENT_ACCESS_KEY" "$MINIO_AGENT_SECRET_KEY"
mc admin policy attach root log-writer --user "$MINIO_LOGWRITER_ACCESS_KEY" 2>/dev/null || true
mc admin policy attach root log-reader --user "$MINIO_LOGREADER_ACCESS_KEY" 2>/dev/null || true
mc admin policy attach root agent-workspace --user "$MINIO_AGENT_ACCESS_KEY" 2>/dev/null || true
echo "minio-init: done"
