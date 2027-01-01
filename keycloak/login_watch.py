"""Reads the failed logins at Keycloak and raises an alarm when somebody is guessing. It cannot log anybody in or out.

Every 5 seconds it looks at the last 5 minutes of both realms, the agents' and the admin's:

* ``login_guessing``: TIMES wrong secrets or passwords for one agent or person that exists;
* ``login_spread``: SPREAD failed logins in one realm, whoever they were for, names that do not exist too;
* ``logins_unseen``: it could not read them for a minute, or Keycloak no longer keeps them.

The alarms go to the same place as those for payments (Anumati's ``cases``), which tells people until somebody answers,
and raises an alarm of its own when this service falls silent. One attack is one alarm, told anew
every hour that it goes on. Guessing that starts again after 5 quiet minutes is a new one, whatever was answered before.
Names that do not exist never get an alarm each: an attacker could bury the real ones under them. Standard library only.
"""
from __future__ import annotations

import collections
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

KC = os.environ.get("KEYCLOAK_URL", "http://keycloak:8080")
CASES = os.environ.get("CASES_URL", "http://cases:8099")
REALMS = ("reference", "master")
WINDOW_S, EVERY_S, UNSEEN_S = 300.0, 5.0, 60.0
TIMES, SPREAD = 10, 50
PAGE, PAGES = 1000, 10
NOBODY = ("client_not_found", "user_not_found")  # the name that was tried does not exist


def name(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()[:16]


def judge(realm: str, events: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """The alarms that these failed logins (Keycloak's own list) call for."""
    events = [e for e in events if now - e["time"] / 1000 <= WINDOW_S]
    by: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    for e in events:
        if e.get("error") in NOBODY:
            continue
        if e["type"] == "LOGIN_ERROR":
            by["person", str((e.get("details") or {}).get("username") or e.get("userId"))].append(e)
        else:
            by["agent", str(e.get("clientId"))].append(e)
    out: list[dict[str, Any]] = []

    def alarm(kind: str, some: list[dict[str, Any]], why: str, *who: str, **more: Any) -> None:
        places = collections.Counter(str(e.get("ipAddress")) for e in some)
        out.append({"id": name(kind, realm, *who), "kind": kind, "realm": realm, **more, "times": len(some), "from_addresses": dict(places.most_common(5)),
                    "first": min(e["time"] for e in some) / 1000, "last": max(e["time"] for e in some) / 1000, "why": why})
    for (kind, who), some in sorted(by.items()):
        if len(some) >= TIMES:
            locked = any(e.get("error") in ("user_temporarily_disabled", "user_disabled") for e in some)
            alarm("login_guessing", some, f"{len(some)} failed logins as {who} in the last {WINDOW_S / 60:.0f} minutes" + (", who is locked out now" if locked else ""),
                  kind, who, **{kind: who, "locked": locked})
    if len(events) >= SPREAD:
        alarm("login_spread", events, f"{len(events)} failed logins at the realm {realm} in the last {WINDOW_S / 60:.0f} minutes")
    return out


def ask(url: str, doc: Any = None, bearer: str | None = None, form: dict[str, str] | None = None) -> Any:
    body = urllib.parse.urlencode(form).encode() if form else None if doc is None else json.dumps(doc).encode()
    head = {**({"Authorization": f"Bearer {bearer}"} if bearer else {}), **({} if form or doc is None else {"Content-Type": "application/json"})}
    with urllib.request.urlopen(urllib.request.Request(url, body, head), timeout=10) as r:
        return json.load(r)


class Watch:
    def __init__(self) -> None:
        self.raw, self.until = "", 0.0
        self.began: dict[str, float] = {}  # the attacks that are going on, and since when

    def events(self, realm: str, now: float) -> list[dict[str, Any]]:
        if time.monotonic() > self.until:
            self.raw = ask(f"{KC}/realms/master/protocol/openid-connect/token", form={
                "grant_type": "client_credentials", "client_id": "login-watch", "client_secret": os.environ["KC_SECRET_LOGIN_WATCH"]})["access_token"]
            self.until = time.monotonic() + 30
        kept = ask(f"{KC}/admin/realms/{realm}/events/config", bearer=self.raw)
        if not kept.get("eventsEnabled") or not {"CLIENT_LOGIN_ERROR", "LOGIN_ERROR"} <= set(kept.get("enabledEventTypes") or ()):
            raise ValueError(f"the realm {realm} does not keep its failed logins")
        out: list[dict[str, Any]] = []
        for page in range(PAGES):  # newest first; more than these is a flood, and counts as one
            some = ask(f"{KC}/admin/realms/{realm}/events?" + urllib.parse.urlencode({
                "type": ["CLIENT_LOGIN_ERROR", "LOGIN_ERROR"], "dateFrom": int((now - WINDOW_S) * 1000), "first": page * PAGE, "max": PAGE}, doseq=True), bearer=self.raw)
            out += some
            if len(some) < PAGE:
                break
        return out

    def look(self, now: float) -> list[dict[str, Any]]:
        found = [a for realm in REALMS for a in judge(realm, self.events(realm, now), now)]
        self.began = {a["id"]: self.began.get(a["id"], now) for a in found}
        return [{**a, "id": name(a["id"], self.began[a["id"]], int((now - self.began[a["id"]]) // 3600))} for a in found]


def tell(alarms: list[dict[str, Any]], seen: bool) -> None:
    token = os.environ["LOGIN_ALARM_TOKEN"]
    if alarms:
        ask(f"{CASES}/v1/alarms", {"alarms": alarms}, token)
    if seen:
        ask(f"{CASES}/v1/alive", {}, token)


def main() -> None:
    watch, seen_at = Watch(), time.time()
    told: set[str] = set()
    while True:
        now, alarms, seen = time.time(), [], False
        try:
            alarms, seen_at, seen = watch.look(now), now, True
        except Exception as exc:
            watch.until = 0.0
            print(f"failed logins not read: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            if now - seen_at > UNSEEN_S:
                alarms = [{"id": name("logins_unseen", int(seen_at)), "kind": "logins_unseen", "why": f"failed logins have not been read since {time.strftime('%H:%M:%SZ', time.gmtime(seen_at))}: {exc}"[:300]}]
        try:
            tell(alarms, seen)
            for a in alarms:
                if a["id"] not in told:
                    print(json.dumps(a), flush=True)
            told = {a["id"] for a in alarms}
        except Exception as exc:  # they are still there at the next look
            print(f"alarms not told: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        time.sleep(EVERY_S)


if __name__ == "__main__":
    main()
