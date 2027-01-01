#!/bin/sh
# Brings a Keycloak that was set up before a change to realm-reference.json up to date
# (keycloak/setup.py says what it does). "docker compose up" runs the same by itself.
set -eu
cd "$(dirname "$0")/.."
docker compose run --rm -T --no-deps login-setup
