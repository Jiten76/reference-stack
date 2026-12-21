#!/bin/sh
# Keycloak imports realm-reference.json only when the realm does not exist yet. For a
# stack created before a client was added to that file, this creates each missing
# client from the file, its secret taken from the keycloak container's environment
# (the variable the file's placeholder names). Existing clients are left as they are.
set -eu
cd "$(dirname "$0")/.."
kc() { docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }
docker compose exec -T keycloak sh -c '/opt/keycloak/bin/kcadm.sh config credentials --server http://127.0.0.1:8080 --realm master --user admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"' >/dev/null 2>&1
for id in $(python3 -c 'import json; print(" ".join(c["clientId"] for c in json.load(open("keycloak/realm-reference.json"))["clients"]))'); do
  if kc get clients -r reference -q clientId="$id" --fields clientId 2>/dev/null | grep -q "\"$id\""; then
    echo "present: $id"; continue
  fi
  var=$(python3 -c 'import json,sys; c=[c for c in json.load(open("keycloak/realm-reference.json"))["clients"] if c["clientId"]==sys.argv[1]][0]; print(c["secret"][2:-1])' "$id")
  python3 -c 'import json,sys; c=[c for c in json.load(open("keycloak/realm-reference.json"))["clients"] if c["clientId"]==sys.argv[1]][0]; c.pop("secret"); print(json.dumps(c))' "$id" |
    docker compose exec -T keycloak sh -c "/opt/keycloak/bin/kcadm.sh create clients -r reference -f - -s \"secret=\$$var\"" >/dev/null
  echo "created: $id"
done
