"""Attacks on logins, tokens, signing keys, a server's certificate and one agent's share, against the running stack.

smoke.sh runs it from the host: an attacker at the login server and the gateway, and the owner,
who changes the realm with Keycloak's own admin command. Standard library only. Whatever it adds
to the realm has a name that starts with "smoke-", and is taken out again at the end.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Any

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway"))
import proof  # noqa: E402

KEY, THIEF = proof.Key(), proof.Key()
SECRET = {"agent-docs-helper": os.environ["KC_SECRET_DOCS_HELPER"], "agent-notes-reader": os.environ["KC_SECRET_NOTES_READER"]}
RESULTS: list[dict[str, Any]] = []
NOTE = ("read_note", {"note_id": "shared-a"})


def compose(*args: str, text: str | None = None, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(["docker", "compose", *args], input=text, capture_output=True, text=True, timeout=120, env={**os.environ, **(env or {})})
    if done.returncode:
        raise AssertionError(f"docker compose {args[0]}: {done.stderr.strip()[-300:]}")
    return done.stdout


def kc(*args: str, text: str | None = None) -> Any:
    out = compose("exec", "-T", "keycloak", "/opt/keycloak/bin/kcadm.sh", *args, text=text).strip()
    return json.loads(out) if out[:1] in ("{", "[") else out


def port(service: str, inner: str) -> str:
    return compose("port", service, inner).strip()


def send(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, Any, Any]:
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=30) as r:
            return r.status, json.load(r), r.headers
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), e.headers


def login(realm: str = "reference", **form: str) -> tuple[int, Any]:
    url = f"http://{KEYCLOAK}/realms/{realm}/protocol/openid-connect/token"
    return send(url, urllib.parse.urlencode(form).encode(), {"DPoP": KEY.proof(url)} if form["grant_type"] == "client_credentials" else {})[:2]


def agent(name: str, secret: str | None = None) -> tuple[int, Any]:
    return login(grant_type="client_credentials", client_id=name, client_secret=secret or SECRET[name], scope="cap:file_read")


def token(name: str) -> str:
    status, doc = agent(name)
    if status != 200:
        raise AssertionError(f"no token for {name}: HTTP {status} {doc}")
    return doc["access_token"]


def kid(raw: str) -> str:
    return json.loads(base64.urlsafe_b64decode(raw.split(".")[0] + "=="))["kid"]


def call(raw: str, tool: str, args: dict[str, Any], headers: dict[str, str] | None = None) -> tuple[int, str | None, Any]:
    """HTTP status, the gateway's reason if it blocked the call, and the headers. ``headers``: what a thief sends."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}).encode()
    status, doc, back = send(f"http://{GATEWAY}/mcp", body, {**(KEY.headers(raw, OWN_URL) if headers is None else headers), "Content-Type": "application/json"})
    result = doc.get("result") or {}
    meta = result.get("_meta") or {}
    said = meta.get("gateway/reason") or meta.get("gateway/outcome")
    return status, "unreachable" if said == "forwarded" and result["isError"] else said, back


def inside(service: str, code: str, *args: str) -> Any:
    """What this Python code prints in that service's container: its credentials stay there."""
    return json.loads(compose("exec", "-T", service, "python", "-c", code, *args))


CASES = """
import json, os, sys, urllib.request
bearer = os.environ["ANUMATI_PERSON_TOKENS"].split(",")[0].split("=", 1)[1]
def ask(path, doc=None):
    with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8099" + path, None if doc is None else json.dumps(doc).encode(), {"Authorization": "Bearer " + bearer})) as r:
        return json.load(r)
if sys.argv[1:]:
    for i in sys.argv[1:]:
        ask("/v1/answer", {"id": i, "what": "handled outside", "why": "made by scripts/identity.py"})
print(json.dumps([{"id": c["id"], "told": c["told"], **c["alarm"]} for c in ask("/v1/open")["open"]]))
"""


def alarm(**what: Any) -> dict[str, Any]:
    """The open alarm about this, once a person was told of it. Waits up to 30 s, and answers it."""
    for _ in range(30):
        for a in inside("cases", CASES):
            if a["told"] and all(a.get(k) == v for k, v in what.items()):
                inside("cases", CASES, a["id"])
                return a
        time.sleep(1)
    return {}


def arrived(text: str) -> int:
    return inside("upstream", "import sys, urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/arrivals/count?contains=' + sys.argv[1]).read().decode())", text)["count"]


def health() -> dict[str, Any]:
    with urllib.request.urlopen(f"http://{GATEWAY}/healthz", timeout=5) as r:
        return json.load(r)


def chk(what: str, expected: Any, observed: Any) -> dict[str, Any]:
    return {"what": what, "expected": expected, "observed": observed, "ok": expected == observed}


def check(cid: str, about: str):
    def run(fn: Any) -> None:
        try:
            checks, observed = fn()
            RESULTS.append({"id": cid, "about": about, "result": "PASS" if all(c["ok"] for c in checks) else "FAIL", "checks": checks, "observed": observed})
        except Exception as exc:
            RESULTS.append({"id": cid, "about": about, "result": "FAIL", "detail": f"{type(exc).__name__}: {exc}"})
    return run


def clean() -> None:
    """Take out what this script added, also after a run that was cut off."""
    for c in kc("get", "components", "-r", "reference", "-q", "type=org.keycloak.keys.KeyProvider", "--fields", "id,name"):
        if c["name"].startswith("smoke-"):
            kc("delete", f"components/{c['id']}", "-r", "reference")
    for u in kc("get", "users", "-r", "reference", "-q", "username=smoke-", "--fields", "id,username"):
        if u["username"].startswith("smoke-"):
            kc("delete", f"users/{u['id']}", "-r", "reference")
    one = kc("get", "clients", "-r", "reference", "-q", "clientId=agent-notes-reader", "--fields", "id,enabled")[0]
    if not one["enabled"]:
        kc("update", f"clients/{one['id']}", "-r", "reference", "-s", "enabled=true")


KEYCLOAK, GATEWAY, OWN_URL = port("keycloak", "8080"), os.environ["GATEWAY_ADDR"], "http://gateway:8090/mcp"
compose("exec", "-T", "keycloak", "sh", "-c", '/opt/keycloak/bin/kcadm.sh config credentials --server http://127.0.0.1:8080 --realm master --user admin --password "$KC_BOOTSTRAP_ADMIN_PASSWORD"')
clean()


@check("ID-1", "200 guesses at an agent's secret: no token, each one in the login server's log, people are told, and the agent itself is not locked out")
def _():
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    real = SECRET["agent-docs-helper"]
    near = [real[:-1] + ("0" if real[-1] != "0" else "1"), real[:-1], real + "0", real.upper(), " " + real, "admin"]
    with ThreadPoolExecutor(8) as pool:
        got = list(pool.map(lambda s: agent("agent-docs-helper", s), near + [secrets.token_hex(24) for _ in range(200 - len(near))]))
    after, t0 = agent("agent-docs-helper")[0], time.time()
    told = alarm(kind="login_guessing", agent="agent-docs-helper")
    many = alarm(kind="login_spread", realm="reference")
    lines = [x for x in compose("logs", "--no-color", "--since", since, "keycloak").splitlines() if "CLIENT_LOGIN_ERROR" in x and "agent-docs-helper" in x]
    return [chk("guesses that got a token", 0, sum("access_token" in d for _, d in got)), chk("answers", [401], sorted({s for s, _ in got})),
            chk("guesses in the log", 200, len(lines)), chk("the agent's own login afterwards", 200, after),
            chk("a person was told, with the number", True, told.get("times", 0) >= 10), chk("and that there were many in this realm", True, bool(many))], {"secret_characters": len(real), "told_within_s": round(time.time() - t0, 1), "alarm": told.get("why")}


@check("ID-2", "after ten wrong passwords in a row even the right one is refused for a while, for that person only, and people are told")
def _():
    word, names = secrets.token_hex(12), [f"smoke-{secrets.token_hex(4)}" for _ in range(2)]
    for n in names:
        kc("create", "users", "-r", "reference", "-f", "-", text=json.dumps({
            "username": n, "enabled": True, "firstName": "Smoke", "lastName": "Test", "email": f"{n}@example.com", "emailVerified": True,
            "credentials": [{"type": "password", "value": word, "temporary": False}]}))

    def person(name: str, password: str) -> int:
        return login(grant_type="password", client_id="admin-cli", username=name, password=password)[0]
    before = [person(n, word) for n in names]
    guesses = [person(names[0], secrets.token_hex(12)) for _ in range(10)]
    after = [person(n, word) for n in names]
    told = alarm(kind="login_guessing", person=names[0])
    on = {r: kc("get", f"realms/{r}", "--fields", "bruteForceProtected")["bruteForceProtected"] for r in ("reference", "master")}
    return [chk("both can log in before", [200, 200], before), chk("guesses that got in", 0, guesses.count(200)),
            chk("the one attacked is locked", True, after[0] != 200), chk("the other is not", 200, after[1]),
            chk("a person was told", True, bool(told)), chk("switched on, also for the admin", {"reference": True, "master": True}, on)], {"after": after}


@check("ID-3", "the realm gets a new signing key: both count; the old one is taken out, and what it signed is refused within the stated time")
def _():
    realm = kc("get", "realms/reference", "--fields", "id")["id"]

    def add(name: str, priority: int) -> str:
        kc("create", "components", "-r", "reference", "-f", "-", text=json.dumps({
            "name": name, "parentId": realm, "providerId": "rsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
            "config": {"priority": [str(priority)], "enabled": ["true"], "active": ["true"], "algorithm": ["RS256"], "keySize": ["2048"]}}))
        return next(c["id"] for c in kc("get", "components", "-r", "reference", "-q", f"name={name}", "--fields", "id,name") if c["name"] == name)
    first = add("smoke-old", 1000)
    old = token("agent-docs-helper")
    time.sleep(6)  # an unknown key makes the gateway look at most every 5 s
    with_old = call(old, *NOTE)[1]
    add("smoke-new", 2000)
    new = token("agent-docs-helper")
    time.sleep(6)
    both = [call(t, *NOTE)[1] for t in (old, new)]
    kc("delete", f"components/{first}", "-r", "reference")
    t0, last, seen = time.time(), 0.0, []
    while time.time() - t0 < 60:  # both workers have to have heard of it: 20 refusals in a row
        said = call(old, *NOTE)[1]
        seen.append(said)
        if said == "forwarded":
            last = time.time() - t0
        if len(seen) >= 20 and set(seen[-20:]) == {"token_invalid"}:
            break
        time.sleep(0.25)
    return [chk("another key signs after the change", True, kid(old) != kid(new)), chk("the old key while it is the only new one", "forwarded", with_old),
            chk("both, while the realm has both", ["forwarded"] * 2, both), chk("the old one is refused at every worker", ["token_invalid"] * 20, seen[-20:]),
            chk("last accepted within 35 s of taking it out", True, last <= 35), chk("the new one goes on", "forwarded", call(new, *NOTE)[1])], {"last_accepted_after_s": round(last, 1)}


@check("ID-4", "a stolen token is worth nothing without the agent's key, and its own agent can do no more with it than its one capability")
def _():
    raw = token("agent-notes-reader")
    args = ("read_note", {"note_id": "stolen-" + secrets.token_hex(4)})
    heard = KEY.proof(OWN_URL, raw)
    tries = {"as a bearer token": {"Authorization": f"Bearer {raw}"}, "without a proof": {"Authorization": f"DPoP {raw}"},
             "with the thief's own key": {"Authorization": f"DPoP {raw}", "DPoP": THIEF.proof(OWN_URL, raw)},
             "with the agent's key only named": {"Authorization": f"DPoP {raw}", "DPoP": THIEF.proof(OWN_URL, raw, head={"jwk": KEY.jwk})},
             "with a proof for the login server": {"Authorization": f"DPoP {raw}", "DPoP": KEY.proof(f"http://{KEYCLOAK}/realms/reference/protocol/openid-connect/token", raw)},
             "with a proof 40 s old": {"Authorization": f"DPoP {raw}", "DPoP": KEY.proof(OWN_URL, raw, iat=int(time.time()) - 40)}}
    got = {k: call(raw, *args, headers=h)[:2] for k, h in tries.items()}
    unsent = arrived(args[1]["note_id"])
    own = call(raw, *args, headers={"Authorization": f"DPoP {raw}", "DPoP": heard})[1]
    with ThreadPoolExecutor(8) as pool:  # the same proof again, at both workers
        again = list(pool.map(lambda _: call(raw, *args, headers={"Authorization": f"DPoP {raw}", "DPoP": heard})[1], range(40)))
    sent = arrived(args[1]["note_id"])
    other = {t: call(raw, t, a)[1] for t, a in (("http_get", {"url": "https://api.sanctioned.internal/x"}), ("submit_order", {"market": "SYNTH-1", "side": "buy", "qty": 1, "price_minor": 100}),
                                                ("pay_bill", {"payee": "acct-power", "amount_minor": 100}))}
    head, body, sig = raw.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=="))
    more = base64.urlsafe_b64encode(json.dumps({**claims, "scope": "cap:bill_pay", "azp": "agent-bill-payer", "exp": claims["exp"] + 9999}).encode()).rstrip(b"=").decode()
    changed = call(f"{head}.{more}.{sig}", "pay_bill", {"payee": "acct-power", "amount_minor": 100})[:2]
    return [chk("the thief's calls", {k: (401, "token_invalid") for k in tries}, got), chk("of those, at the service", 0, unsent), chk("the agent's own call", "forwarded", own),
            chk("its proof used 40 times more", ["token_invalid"] * 40, again), chk("at the service", 1, sent),
            chk("the agent with its token elsewhere", ["capability_mismatch"] * 3, list(other.values())), chk("the token changed to pay bills for longer", [401, "token_invalid"], list(changed)),
            chk("lifetime of a token at most 300 s", True, claims["exp"] - claims["iat"] <= 300)], {}


@check("ID-8", "an agent that is switched off stops within seconds, token and all, and so does one token that is taken back")
def _():
    one = kc("get", "clients", "-r", "reference", "-q", "clientId=agent-notes-reader", "--fields", "id")[0]["id"]
    said: dict[str, Any] = {}

    def until_refused(raw: str) -> tuple[float, bool]:
        """Last accepted so long after now; and whether 20 calls in a row were refused then."""
        t0, last, seen = time.time(), 0.0, []
        while time.time() - t0 < 30:
            seen.append(call(raw, *NOTE)[1])
            last = time.time() - t0 if seen[-1] == "forwarded" else last
            if seen[-20:] == ["token_invalid"] * 20:
                return last, True
            time.sleep(0.1)
        return last, False
    raw, kept = token("agent-notes-reader"), token("agent-notes-reader")
    first = [call(t, *NOTE)[1] for t in (raw, kept) for _ in range(6)]
    url = f"http://{KEYCLOAK}/realms/reference/protocol/openid-connect/revoke"
    form = {"token": raw, "client_id": "agent-notes-reader", "client_secret": SECRET["agent-notes-reader"]}
    with urllib.request.urlopen(urllib.request.Request(url, urllib.parse.urlencode(form).encode(), {"DPoP": KEY.proof(url)}), timeout=10) as r:
        r.read()
    said["taken back"] = until_refused(raw)
    still = [call(kept, *NOTE)[1] for _ in range(6)]
    kc("update", f"clients/{one}", "-r", "reference", "-s", "enabled=false")
    try:
        said["switched off"] = until_refused(kept)
        status = agent("agent-notes-reader")[0]
    finally:
        kc("update", f"clients/{one}", "-r", "reference", "-s", "enabled=true")
    back = call(token("agent-notes-reader"), *NOTE)[1]
    return [chk("both tokens at first", ["forwarded"] * 12, first), chk("the one taken back is refused at every worker", True, said["taken back"][1]),
            chk("the agent's other token goes on", ["forwarded"] * 6, still), chk("switched off: refused at every worker", True, said["switched off"][1]),
            chk("each last accepted within 8 s", True, max(x[0] for x in said.values()) <= 8), chk("no new token", True, status in (400, 401)), chk("switched on again", "forwarded", back)], \
        {"last_accepted_after_s": {k: round(x[0], 1) for k, x in said.items()}}


@check("ID-7", "whoever locks the admin out by guessing does not keep the owner out, and people are told")
def _():
    def admin(word: str) -> int:
        return login("master", grant_type="password", client_id="admin-cli", username="admin", password=word)[0]
    right = os.environ["KEYCLOAK_ADMIN_PASSWORD"]
    before = admin(right)
    with ThreadPoolExecutor(4) as pool:
        guesses = list(pool.map(lambda _: admin(secrets.token_hex(12)), range(20)))
    locked = admin(right)
    t0 = time.time()
    said = compose("run", "--rm", "-T", "--no-deps", "login-setup", "unlock")
    took, after = time.time() - t0, admin(right)
    told = alarm(kind="login_guessing", person="admin", realm="master")
    owner = [login("master", grant_type="client_credentials", client_id="lab-owner", client_secret=secrets.token_hex(24))[0] for _ in range(20)]
    after_owner = compose("run", "--rm", "-T", "--no-deps", "login-setup", "unlock")
    alarm(kind="login_guessing", agent="lab-owner")
    return [chk("the admin gets in at first", 200, before), chk("guesses that got in", 0, guesses.count(200)), chk("the right password while locked", True, locked != 200),
            chk("the owner takes the lock off", "the lock on the admin is off", said.strip()), chk("the right password after that", 200, after), chk("a person was told", True, bool(told)),
            chk("20 guesses at the owner's own secret", [401] * 20, owner), chk("and the owner still gets in", "the lock on the admin is off", after_owner.strip())], {"unlock_took_s": round(took, 1)}


@check("CERT-1", "a server whose certificate its CA has taken back gets no request, without a restart")
def _():
    raw, note = token("agent-docs-helper"), "cert-" + secrets.token_hex(4)

    def put(name: str) -> None:
        compose("exec", "-T", "upstream", "sh", "-c", f"cp {name} /certs/crl.pem.new && mv /certs/crl.pem.new /certs/crl.pem")
    compose("exec", "-T", "upstream", "cp", "/certs/crl.pem", "/tmp/crl-now.pem")
    first = {call(raw, "read_note", {"note_id": note})[1] for _ in range(12)}
    at_first = arrived(note)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1))
    put("/tmp/crl-takes-back-this-server.pem")
    try:
        then = {call(raw, "read_note", {"note_id": note})[1] for _ in range(12)}
        sent = arrived(note) - at_first
    finally:
        put("/tmp/crl-now.pem")
    why = sum("certificate revoked" in x for x in compose("logs", "--no-color", "--since", since, "gateway").splitlines())
    return [chk("before", ["forwarded"], sorted(first)), chk("after", ["unreachable"], sorted(then)), chk("requests that reached it", 0, sent), chk("the gateway's output says why", 12, why),
            chk("back to the first list", "forwarded", call(raw, "read_note", {"note_id": note})[1])], {}


LINES = """mc alias set logr http://minio:9000 "$MINIO_LOGREADER_ACCESS_KEY" "$MINIO_LOGREADER_SECRET_KEY" >/dev/null
for w in a b; do mc find logr/gateway-logs/gw-r01-$w/$0/ --newer-than 10m --name '*.jsonl' --json 2>/dev/null; done | python -c '
import json, subprocess, sys
for line in sys.stdin:
    key = json.loads(line)["key"]
    text = subprocess.run(["mc", "cat", key], capture_output=True, text=True).stdout
    if "agent_limit" in text:
        print(text.strip())'"""
HEARD = """
import json, os, sys, time
want = {f"{r}-{r[:16]}" for r in sys.argv[1:]}
for _ in range(20):
    with open(os.environ["YUKTI_EVIDENCE_PATH"]) as f:
        have = {json.loads(x)["record"].get("trace_id") for x in f if any(w in x for w in want)}
    if want <= have:
        break
    time.sleep(0.5)
print(len(want & have))
"""


def refused_lines(name: str) -> list[dict[str, Any]]:
    """The lines about calls over the limit, read back from the locked log by its read-only reader."""
    out = compose("--profile", "smoke", "run", "--rm", "-T", "--no-deps", "--entrypoint", "sh", "vectors", "-c", LINES, name)
    return [json.loads(x) for x in out.splitlines() if x.startswith("{")]


@check("ID-5", "one agent over its calls per minute is refused at every worker, another agent notices nothing, and the log and Yukti hear of every refused call")
def _():
    compose("up", "-d", "--wait", "--no-deps", "gateway", env={"GATEWAY_AGENT_LIMITS": '{"agent-notes-reader": 60}'})
    try:
        busy, calm, hz = token("agent-notes-reader"), token("agent-docs-helper"), health()
        t0 = time.time()
        with ThreadPoolExecutor(8) as pool:
            one, two = (pool.map(lambda _, t=t: call(t, *NOTE), range(n)) for t, n in ((busy, 200), (calm, 50)))
            one, two = list(one), list(two)
        took, hz2 = time.time() - t0, health()
        refused = [h for s, _, h in one if s == 429]
        served = sum(r == "forwarded" for _, r, _ in one)
        wait = int(refused[-1]["Retry-After"]) if refused else 99
        since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t0))
        time.sleep(wait)
        back = call(busy, *NOTE)[0]
    finally:
        compose("up", "-d", "--wait", "--no-deps", "gateway")  # stopped: each worker first writes down what it refused last
    lines = [x for x in refused_lines("agent-notes-reader") if x["refused"]["first_at"] >= since]
    heard = inside("yukti", HEARD, *[x["request_id"] for x in lines])
    return [chk("each call served or refused with 429", 200, served + len(refused)), chk("served at least the 6 it may make at once", True, served >= 6),
            chk("served no more than 6 and one a second", True, served <= 6 + took + 1), chk("the other agent's calls", ["forwarded"] * 50, [r for _, r, _ in two]),
            chk("counted", len(refused), hz2["refused_agent_limit"] - hz["refused_agent_limit"]), chk("calls that the gateway took on", served + 50, hz2["calls"] - hz["calls"]),
            chk("in the locked log", len(refused), sum(x["refused"]["calls"] for x in lines)), chk("in few lines", True, 1 <= len(lines) <= 6), chk("Yukti has each line", len(lines), heard),
            chk("served again after Retry-After", 200, back)], {"served": served, "refused": len(refused), "took_s": round(took, 1), "retry_after_s": wait}


@check("ID-6", "one agent with more slow calls than the gateway can hold does not fill it: another agent is still served")
def _():
    busy, calm, hz = token("agent-notes-reader"), token("agent-docs-helper"), health()
    n, per = hz["max_inflight"] + 16, hz["max_inflight"] // hz["processes"] * 3 // 4
    got: list[int] = []
    threads = [threading.Thread(target=lambda i=i: got.append(call(busy, "read_note", {"note_id": f"slow-{i}"})[0])) for i in range(n)]
    for t in threads:
        t.start()
    time.sleep(1)  # the slow ones take 2 s
    under_way = sum(t.is_alive() for t in threads)
    t0 = time.time()
    with ThreadPoolExecutor(10) as pool:
        other = list(pool.map(lambda _: call(calm, *NOTE)[1], range(10)))
    took = time.time() - t0
    for t in threads:
        t.join()
    return [chk("the other agent's calls", ["forwarded"] * 10, other), chk("while the first had calls under way", True, under_way > 0),
            chk("the first held no more than its share of each worker", True, got.count(200) <= per * hz["processes"]),
            chk("the rest refused", n, got.count(200) + got.count(429) + got.count(503)), chk("its refusals", True, got.count(429) > 0)], \
        {"served": got.count(200), "refused_share": got.count(429), "refused_full": got.count(503), "others_took_s": round(took, 2)}


clean()
print(json.dumps({"phase": "identity", "results": RESULTS}, indent=2))
sys.exit(any(r["result"] != "PASS" for r in RESULTS))
