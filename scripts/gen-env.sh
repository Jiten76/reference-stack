#!/bin/sh
# Write a local .env with fresh random secrets. Refuses to overwrite an existing one.
set -eu
cd "$(dirname "$0")/.."
[ -e .env ] && { echo ".env exists; leaving it alone"; exit 0; }
r() { python3 -c 'import secrets; print(secrets.token_urlsafe(24))'; }
umask 077
DOCS=$(r); NOTES=$(r); TRADER=$(r); GW=$(r); OP=$(r)
cat > .env <<E
POSTGRES_PASSWORD=$(r)
KEYCLOAK_DB_PASSWORD=$(r)
YUKTI_DB_PASSWORD=$(r)
KEYCLOAK_ADMIN_PASSWORD=$(r)
KC_SECRET_DOCS_HELPER=$(r)
KC_SECRET_NOTES_READER=$(r)
KC_SECRET_TRADER=$(r)
MINIO_ROOT_USER=root-$(r | cut -c1-8)
MINIO_ROOT_PASSWORD=$(r)
MINIO_LOGWRITER_ACCESS_KEY=logwriter
MINIO_LOGWRITER_SECRET_KEY=$(r)
MINIO_AGENT_ACCESS_KEY=agent
MINIO_AGENT_SECRET_KEY=$(r)
YUKTI_INGEST_TOKEN_DOCS_HELPER=$DOCS
YUKTI_INGEST_TOKEN_NOTES_READER=$NOTES
YUKTI_INGEST_TOKEN_GATEWAY=$GW
YUKTI_INGEST_TOKENS=agent-docs-helper=$DOCS,agent-notes-reader=$NOTES,reference-gateway=$GW
YUKTI_OPERATOR_TOKEN=$OP
YUKTI_OPERATOR_TOKENS=refstack-operator=$OP
LAB_RETENTION=1d
E
echo "wrote .env (mode 600)"
