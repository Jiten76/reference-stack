#!/bin/sh
# Write a local .env with fresh random secrets. Never changes a value already in .env:
# on an existing file it only appends keys that are missing (for stacks created before
# a key was added).
set -eu
cd "$(dirname "$0")/.."
# Letters and digits only. Until 2026-12-29 a value could start with a dash; the MinIO client
# took such a password for an option, and the first start waited for ever without a word.
r() { python3 -c 'import secrets; print(secrets.token_hex(24))'; }
umask 077
touch .env
has() { grep -q "^$1=" .env; }
add() { has "$1" || { printf '%s=%s\n' "$1" "$2" >> .env; echo "added $1"; }; }
val() { sed -n "s/^$1=//p" .env; }

add POSTGRES_PASSWORD "$(r)"
add KEYCLOAK_DB_PASSWORD "$(r)"
add YUKTI_DB_PASSWORD "$(r)"
add KEYCLOAK_ADMIN_PASSWORD "$(r)"
add KC_SECRET_DOCS_HELPER "$(r)"
add KC_SECRET_NOTES_READER "$(r)"
add KC_SECRET_TRADER "$(r)"
add KC_SECRET_UNMAPPED "$(r)"
add KC_SECRET_BILL_PAYER "$(r)"
add KC_SECRET_SUPPORT "$(r)"
add KC_SECRET_PUBLISHER "$(r)"
# The gateway's own login, to ask whether a token still counts; the owner's second way in at
# Keycloak, which no wrong password can lock; and what reads the failed logins and raises the alarm.
add KC_SECRET_GATEWAY "$(r)"
add KC_SECRET_OWNER "$(r)"
add KC_SECRET_LOGIN_WATCH "$(r)"
add LOGIN_ALARM_TOKEN "$(r)"
add MINIO_ROOT_USER "root-$(r | cut -c1-8)"
add MINIO_ROOT_PASSWORD "$(r)"
add MINIO_LOGWRITER_ACCESS_KEY logwriter
add MINIO_LOGWRITER_SECRET_KEY "$(r)"
add MINIO_LOGREADER_ACCESS_KEY logreader
add MINIO_LOGREADER_SECRET_KEY "$(r)"
add MINIO_AGENT_ACCESS_KEY agent
add MINIO_AGENT_SECRET_KEY "$(r)"
add YUKTI_INGEST_TOKEN_DOCS_HELPER "$(r)"
add YUKTI_INGEST_TOKEN_NOTES_READER "$(r)"
add YUKTI_INGEST_TOKEN_GATEWAY "$(r)"
add YUKTI_INGEST_TOKENS "agent-docs-helper=$(val YUKTI_INGEST_TOKEN_DOCS_HELPER),agent-notes-reader=$(val YUKTI_INGEST_TOKEN_NOTES_READER),reference-gateway=$(val YUKTI_INGEST_TOKEN_GATEWAY)"
add YUKTI_OPERATOR_TOKEN "$(r)"
add YUKTI_OPERATOR_TOKENS "refstack-operator=$(val YUKTI_OPERATOR_TOKEN)"
# The credential Yukti presents when it sends the gateway an enforcement instruction.
add GATEWAY_INSTRUCTION_TOKEN "$(r)"
# Anumati: the gateway's credential at the deciders, and the operator's at the revocation authority.
add ANUMATI_GATEWAY_TOKEN "$(r)"
add ANUMATI_OPERATOR_TOKEN "$(r)"
# The deciders' at the keepers, and the bills desk's at the authority and the deciders.
add ANUMATI_KEEPER_TOKEN "$(r)"
add ANUMATI_DESK_TOKEN "$(r)"
# At the bills desk: whoever enters bills, and the person who may have one paid again.
add ANUMATI_CLERK_TOKEN "$(r)"
add ANUMATI_PERSON_TOKEN "$(r)"
# The second person: some things need two, and an alarm goes on to the next.
add ANUMATI_OTHER_PERSON_TOKEN "$(r)"
# Who may raise an alarm, and the daily planted cases: their own credentials, for nothing else.
add ANUMATI_ALARM_TOKEN "$(r)"
add ANUMATI_DESK_ALARM_TOKEN "$(r)"
add ANUMATI_DRILL_TOKEN "$(r)"
add ANUMATI_DRILL_CLERK_TOKEN "$(r)"
add ANUMATI_DRILL_CHECK_TOKEN "$(r)"
# At the gateway: the application that says what its user wrote, and who passes on a person's yes.
# Never give an agent one of these.
add GATEWAY_APP_TOKEN "$(r)"
add GATEWAY_CONFIRM_TOKEN "$(r)"
# At the notaries, one for each log.
add ANUMATI_HERALD_TOKEN_R01 "$(r)"
add ANUMATI_HERALD_TOKEN_WITHDRAWALS "$(r)"
# Reads the simulated bank's own list of transfers.
add BANK_READ_TOKEN "$(r)"
add LAB_RETENTION 1d
bad=$(sed -n 's/^\(MINIO_[A-Z_]*\)=-.*/\1/p' .env | tr '\n' ' ')
if [ -n "$bad" ]; then
  echo "these values in .env start with a dash, and MinIO cannot be set up with them: $bad" >&2
  echo "delete those lines from .env and run this again" >&2
  exit 1
fi
echo ".env ready (mode 600)"
