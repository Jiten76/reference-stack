"""What the realm file cannot say, and what a realm made before a change to that file lacks. Safe to run again.

    docker compose run --rm login-setup            after Keycloak started: compose does it
    docker compose run --rm login-setup unlock     the admin's password is locked: take the lock off

Keycloak imports realm-reference.json only when the realm does not exist yet. This creates each scope and client
that is missing, ties the agents' tokens to a key, switches on the lock after wrong passwords and the list of failed
logins (both in the admin's realm too), and makes two logins in the admin's realm:

* ``lab-owner``, the owner's second way in. Its secret is 192 random bits, and Keycloak's lock is for people's
  passwords only, so nobody can lock it by guessing. With it the owner takes the lock off the admin at once;
* ``login-watch``, which may read the failed logins of both realms and nothing else.

Standard library only.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

KC = os.environ.get("KEYCLOAK_URL", "http://keycloak:8080")
REALM_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "realm-reference.json")
EVENTS = {"eventsEnabled": True, "eventsExpiration": 86400, "enabledEventTypes": ["CLIENT_LOGIN_ERROR", "LOGIN_ERROR"]}
LOCK = {"bruteForceProtected": True, "failureFactor": 10, "waitIncrementSeconds": 60, "maxFailureWaitSeconds": 900}


def ask(method: str, url: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, Any]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers, method=method), timeout=30) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:300]


def login(**form: str) -> str | None:
    status, doc = ask("POST", f"{KC}/realms/master/protocol/openid-connect/token", urllib.parse.urlencode(form).encode(), {})
    return doc["access_token"] if status == 200 else None


class Admin:
    def __init__(self) -> None:
        self.until = 0.0

    def token(self) -> str:
        if time.time() > self.until:
            raw = login(grant_type="client_credentials", client_id="lab-owner", client_secret=os.environ["KC_SECRET_OWNER"]) \
                or login(grant_type="password", client_id="admin-cli", username="admin", password=os.environ["KEYCLOAK_ADMIN_PASSWORD"])
            if raw is None:
                raise SystemExit("neither lab-owner nor the admin can log in at Keycloak")
            self.raw, self.until = raw, time.time() + 30
        return self.raw

    def __call__(self, method: str, path: str, doc: Any = None, **query: Any) -> Any:
        status, out = ask(method, f"{KC}/admin/realms{path}" + (f"?{urllib.parse.urlencode(query)}" if query else ""),
                          None if doc is None else json.dumps(doc).encode(), {"Authorization": f"Bearer {self.token()}", "Content-Type": "application/json"})
        if not 200 <= status < 300:
            raise SystemExit(f"{method} {path}: HTTP {status} {out}")
        return out


def client(kc: Admin, realm: str, doc: dict[str, Any]) -> dict[str, Any]:
    """The client as it is now; made if it was missing, and given these attributes."""
    had = kc("GET", f"/{realm}/clients", clientId=doc["clientId"])
    if not had:
        kc("POST", f"/{realm}/clients", doc)
        print(f"created: {realm} {doc['clientId']}")
        had = kc("GET", f"/{realm}/clients", clientId=doc["clientId"])
    now: dict[str, Any] = had[0]
    if any(now.get("attributes", {}).get(k) != v for k, v in doc.get("attributes", {}).items()):
        now["attributes"] = {**now.get("attributes", {}), **doc["attributes"]}
        kc("PUT", f"/{realm}/clients/{now['id']}", now)
        print(f"changed: {realm} {doc['clientId']}")
    return now


def service(kc: Admin, name: str, secret: str) -> str:
    """A login of its own in the admin's realm; the id of its account."""
    c = client(kc, "master", {"clientId": name, "secret": secret, "publicClient": False, "serviceAccountsEnabled": True, "standardFlowEnabled": False,
                              "directAccessGrantsEnabled": False, "protocol": "openid-connect", "attributes": {"access.token.lifespan": "60"}})
    return str(kc("GET", f"/master/clients/{c['id']}/service-account-user")["id"])


def setup(kc: Admin) -> None:
    with open(REALM_FILE) as f:
        want = json.load(f)
    had = {s["name"] for s in kc("GET", "/reference/client-scopes")}
    for s in want["clientScopes"]:  # first: a client that names a missing one is created without it
        if s["name"] not in had:
            kc("POST", "/reference/client-scopes", s)
            print(f"created: reference {s['name']}")
    for c in want["clients"]:
        client(kc, "reference", {**c, "secret": os.environ[c["secret"][2:-1]]})
    for realm in ("reference", "master"):
        kc("PUT", f"/{realm}", {**LOCK, **EVENTS})
    owner = service(kc, "lab-owner", os.environ["KC_SECRET_OWNER"])
    kc("POST", f"/master/users/{owner}/role-mappings/realm", [kc("GET", "/master/roles/admin")])
    watch = service(kc, "login-watch", os.environ["KC_SECRET_LOGIN_WATCH"])
    for realm in ("reference", "master"):
        at = kc("GET", "/master/clients", clientId=f"{realm}-realm")[0]["id"]
        kc("POST", f"/master/users/{watch}/role-mappings/clients/{at}", [kc("GET", f"/master/clients/{at}/roles/view-events")])
    print("ready")


def unlock(kc: Admin) -> None:
    for u in kc("GET", "/master/users", username="admin", exact="true"):
        kc("DELETE", f"/master/attack-detection/brute-force/users/{u['id']}")
        print("the lock on the admin is off")


if __name__ == "__main__":
    {"": setup, "unlock": unlock}["".join(sys.argv[1:])](Admin())
