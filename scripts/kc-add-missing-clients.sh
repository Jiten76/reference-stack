#!/bin/sh
# Keycloak imports realm-reference.json only when the realm does not exist yet. For a
# stack created before a client or a scope was added to that file, this creates each missing
# one from the file, its secret taken from the keycloak container's environment
# (the variable the file's placeholder names). Existing clients are left as they are.
# It also switches on the lock after wrong passwords, here and in the realm of the admin, which
# no file sets up. That lock is for people's passwords; Keycloak has none for an agent's secret.
set -eu
cd "$(dirname "$0")/.."
kc() { docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
docker compose exec -T keycloak sh -c '/opt/keycloak/bin/kcadm.sh config credentials --server http://127.0.0.1:8080 --realm master --user admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"' >/dev/null 2>&1
# the scopes first: a client that names a missing one is created without it
for name in $(python3 -c 'import json; print(" ".join(s["name"] for s in json.load(open("keycloak/realm-reference.json"))["clientScopes"]))'); do
  if kc get client-scopes -r reference --fields name 2>/dev/null | grep -q "\"$name\""; then
    echo "present: $name"; continue
  fi
  python3 -c 'import json,sys; print(json.dumps([s for s in json.load(open("keycloak/realm-reference.json"))["clientScopes"] if s["name"]==sys.argv[1]][0]))' "$name" |
    docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh create client-scopes -r reference -f - >/dev/null
  echo "created: $name"
done
for id in $(python3 -c 'import json; print(" ".join(c["clientId"] for c in json.load(open("keycloak/realm-reference.json"))["clients"]))'); do
  if kc get clients -r reference -q clientId="$id" --fields clientId 2>/dev/null | grep -q "\"$id\""; then
    echo "present: $id"; continue
  fi
  var=$(python3 -c 'import json,sys; c=[c for c in json.load(open("keycloak/realm-reference.json"))["clients"] if c["clientId"]==sys.argv[1]][0]; print(c["secret"][2:-1])' "$id")
  python3 -c 'import json,sys; c=[c for c in json.load(open("keycloak/realm-reference.json"))["clients"] if c["clientId"]==sys.argv[1]][0]; c.pop("secret"); print(json.dumps(c))' "$id" |
    docker compose exec -T keycloak sh -c "/opt/keycloak/bin/kcadm.sh create clients -r reference -f - -s \"secret=\$$var\"" >/dev/null
  echo "created: $id"
done
for realm in reference master; do
  kc update "realms/$realm" -s bruteForceProtected=true -s failureFactor=10 -s waitIncrementSeconds=60 -s maxFailureWaitSeconds=900
  echo "locks after wrong passwords: $realm"
done
