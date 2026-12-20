#!/bin/sh
# One database and one login role per service; neither role is a superuser.
set -eu
psql -v ON_ERROR_STOP=1 -U postgres <<SQL
CREATE ROLE keycloak LOGIN PASSWORD '${KEYCLOAK_DB_PASSWORD}';
CREATE DATABASE keycloak OWNER keycloak;
CREATE ROLE yukti LOGIN PASSWORD '${YUKTI_DB_PASSWORD}';
CREATE DATABASE yukti OWNER yukti;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
REVOKE ALL ON DATABASE yukti FROM PUBLIC;
SQL
