"""Run gateway/test-vectors.json against the running gateway. Standard library plus mc.

Usage: vectors.py loop | main | yukti-down | expired

Each vector's expectations are split by who must meet them:
- gateway: checked here against the gateway's own log line (read from the
  compliance-locked bucket with the read-only log identity), the recording upstream's
  arrival count, and the MCP response;
- Yukti or Anumati: reported PENDING with the reason, never PASS, until the component
  can meet them. What Yukti actually decided is still recorded as observed.

A vector is PASS only if every expectation was checked and held, FAIL if any gateway
expectation failed, otherwise PENDING. Prints one JSON report.
"""

from __future__ import annotations

import base64
import hashlib
import http.client as httpclient
import ipaddress
import json
import os
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

ENV = os.environ
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import proof  # noqa: E402
VECTORS = json.load(open(os.path.join(HERE, "test-vectors.json")))
TOOLS = json.load(open(os.path.join(HERE, "tools.json")))
GATEWAY = "http://gateway:8090"
UPSTREAM = "http://upstream:8081"
TOKEN_URL = "http://keycloak:8080/realms/reference/protocol/openid-connect/token"
LEDGER = os.environ.get("YUKTI_LEDGER", "/yukti-data/ledger.jsonl")
STATE = "/state/gw07.json"
AWAY = "/state/yukti-away.json"  # calls made while Yukti was down
SECRETS = {"agent-docs-helper": "KC_SECRET_DOCS_HELPER", "agent-notes-reader": "KC_SECRET_NOTES_READER",
           "agent-trader": "KC_SECRET_TRADER", "agent-bill-payer": "KC_SECRET_BILL_PAYER",
           "agent-unmapped": "KC_SECRET_UNMAPPED"}
GATEWAY_FIELDS = ("outcome", "gateway_reason", "anumati", "upstream_status", "completed_at", "yukti_copy")

RESULTS: list[dict[str, Any]] = []
KEY = proof.Key()  # the agents' key: every token is tied to it, and every call proves it
WAITED = [0]  # calls refused by the limit for one agent and made again


def http(method: str, url: str, body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={**({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode("utf-8", "replace")


def token(client: str, scopes: list[str]) -> dict[str, Any]:
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client,
                                   "client_secret": ENV[SECRETS[client]], "scope": " ".join(scopes)}).encode()
    req = urllib.request.Request(TOKEN_URL, data=form, headers={"Content-Type": "application/x-www-form-urlencoded", "DPoP": KEY.proof(TOKEN_URL)})
    with urllib.request.urlopen(req, timeout=15) as r:
        doc = json.load(r)
    claims = json.loads(base64.urlsafe_b64decode(doc["access_token"].split(".")[1] + "=="))
    got = sorted(s for s in claims.get("scope", "").split() if s.startswith("cap:"))
    if got != sorted(scopes):
        raise AssertionError(f"Keycloak issued {got} for {client}, the vector needs {sorted(scopes)}")
    return {"raw": doc["access_token"], "exp": claims["exp"], "client": client, "jti": claims["jti"]}


def signed(raw_token: str) -> dict[str, str]:
    """The headers of one call: the token, and a proof that is good for this call only."""
    return KEY.headers(raw_token, f"{GATEWAY}/mcp")


def user_says(run: str, tok: dict[str, Any], said: str) -> None:
    """The application in which the user types binds the agent's token to the user's words (interface section 8f)."""
    status, doc = http("POST", f"{GATEWAY}/v1/runs", {"run": run, "token_jti": tok["jti"], "agent": tok["client"], "said": said},
                       {"Authorization": f"Bearer {ENV['GATEWAY_APP_TOKEN']}"})
    if status != 200:
        raise AssertionError(f"the user's words were not taken: HTTP {status} {doc}")


def mcp_call(raw_token: str | None, tool: str, args: dict[str, Any], meta: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
    params: dict[str, Any] = {"name": tool, "arguments": args}
    if meta:
        params["_meta"] = meta
    for attempt in range(60):
        status, doc = http("POST", f"{GATEWAY}/mcp", {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "tools/call",
                                                     "params": params}, signed(raw_token) if raw_token else {})
        if status != 429:
            break
        WAITED[0] += 1  # this agent's share is used up: nothing was done, so the same call is made again
        time.sleep(1)
    if not isinstance(doc, dict) or "result" not in doc:
        raise AssertionError(f"no MCP result: HTTP {status} {str(doc)[:300]}")
    return status, doc["result"]


def arrivals() -> int:
    _, doc = http("GET", f"{UPSTREAM}/arrivals/count")
    return doc["count"]


def mc(*args: str) -> dict[str, Any]:
    p = subprocess.run(["mc", "--json", *args], capture_output=True, text=True, timeout=30)
    lines = [json.loads(x) for x in p.stdout.splitlines() if x.strip().startswith("{")]
    if p.returncode != 0:
        raise AssertionError(f"mc {' '.join(args)}: {p.stdout.strip()[:300]} {p.stderr.strip()[:200]}")
    return lines[-1] if lines else {}


def read_log(key: str) -> tuple[dict[str, Any], str]:
    p = subprocess.run(["mc", "cat", f"logr/gateway-logs/{key}"], capture_output=True, text=True, timeout=30)
    if p.returncode != 0:
        raise AssertionError(f"log object {key} not readable: {p.stderr.strip()[:200]}")
    lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise AssertionError(f"log object {key} holds {len(lines)} lines, expected 1")
    info = mc("retention", "info", f"logr/gateway-logs/{key}")
    return json.loads(lines[0]), (info.get("mode") or "").upper()


def yukti_view(rid: str, timeout: float = 15.0) -> dict[str, Any] | None:
    """What Yukti recorded for the gateway's span copy of this call, from Yukti's own ledger."""
    trace = f"{rid}-{rid[:16]}"
    end = time.time() + timeout
    while time.time() < end:
        recs = []
        try:
            with open(LEDGER) as f:
                for line in f:
                    rec = json.loads(line)["record"]
                    if rec.get("trace_id") == trace:
                        recs.append(rec)
        except FileNotFoundError:
            pass
        dec = [r for r in recs if r.get("tier") == "decision_grade" and "decision" in r.get("payload", {})]
        if dec:
            obs = [r for r in recs if "authenticated_principal" in r.get("payload", {})]
            p = obs[0]["payload"] if obs else {}
            return {"yukti_trace": trace, "decision": dec[0]["payload"]["decision"],
                    "authenticated_principal": p.get("authenticated_principal"),
                    "claimed_agent": p.get("claimed_agent")}
        time.sleep(0.25)
    return None


class Vector:
    def __init__(self, vid: str) -> None:
        self.v = next(x for x in VECTORS["vectors"] if x["id"] == vid)
        self.checks: list[dict[str, Any]] = []
        self.pending: list[dict[str, str]] = []
        self.observed: dict[str, Any] = {}

    def expect(self, what: str, expected: Any, observed: Any) -> None:
        self.checks.append({"what": what, "expected": expected, "observed": observed, "ok": expected == observed})

    def wait_for(self, what: str, why: str) -> None:
        self.pending.append({"what": what, "why": why})

    def run_call(self, tok: dict[str, Any] | None, raw_override: str | None = None) -> dict[str, Any]:
        call = self.v["call"]
        before = arrivals()
        status, result = mcp_call(raw_override if raw_override is not None else (tok["raw"] if tok else None),
                                  call["tool"], call["arguments"], call.get("meta"))
        meta = result.get("_meta", {})
        rid, key = meta["gateway/request_id"], meta["gateway/log_object"]
        time.sleep(0.3)  # let any upstream arrival land in the recorder
        arrived = arrivals() - before
        line, mode = read_log(key)
        self.observed.update(http_status=status, request_id=rid, log_object=key, retention=mode, log_line=line)
        e = self.v["expect"]
        for f in GATEWAY_FIELDS:
            if f in e:
                self.expect(f"log.{f}", e[f], line.get(f))
        if "upstream_arrivals" in e:
            self.expect("upstream_arrivals", e["upstream_arrivals"], arrived)
        self.expect("log object under compliance retention", "COMPLIANCE", mode)
        self.expect("log line request_id matches the response", rid, line.get("request_id"))
        expected_principal = self.v["token"]["client"] if line.get("gateway_reason") != "token_invalid" else None
        self.expect("log.principal is the token's azp", expected_principal, line.get("principal"))
        if line.get("yukti_copy"):
            self.observed["yukti"] = yukti_view(rid)
        return line

    def result(self) -> dict[str, Any]:
        failed = [c for c in self.checks if not c["ok"]]
        state = "FAIL" if failed else ("PENDING" if self.pending else "PASS")
        out = {"id": self.v["id"], "about": self.v["about"], "phase": self.v["phase"], "result": state,
               "checks": self.checks, "pending": self.pending, "observed": self.observed}
        RESULTS.append(out)
        return out


def guarded(fn):
    def run(*a, **k):
        try:
            return fn(*a, **k)
        except Exception as exc:
            label = a[0] if a and isinstance(a[0], str) else fn.__name__
            RESULTS.append({"id": label, "result": "FAIL", "detail": f"{type(exc).__name__}: {exc}"})
    return run


def gateway_vector(vid: str) -> Vector:
    v = Vector(vid)
    v.run_call(token(v.v["token"]["client"], v.v["token"]["scopes"]))
    return v


def instruction_headers(tok: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok if tok is not None else ENV['GATEWAY_INSTRUCTION_TOKEN']}"}


# ------------------------------------------------------------------ phases

@guarded
def preflight() -> None:
    shared = {k: {f: s[f] for f in ("capability", "action", "upstream", "money_moving") if f in s} for k, s in TOOLS.items()}
    if shared != VECTORS["tool_table"]:
        raise AssertionError(f"gateway/tools.json differs from the vectors' tool_table: {shared} vs {VECTORS['tool_table']}")
    if json.loads(ENV["GATEWAY_PRINCIPAL_MAP"]) != VECTORS["principal_map"]:
        raise AssertionError("the gateway's GATEWAY_PRINCIPAL_MAP differs from the vectors' principal_map")
    RESULTS.append({"id": "GW-00", "result": "PASS",
                    "about": "the gateway's tool table and principal map are the ones the vectors were agreed on"})


@guarded
def gw01_and_gw07_setup() -> None:
    v = gateway_vector("GW-01")
    v.result()
    # GW-07 needs a token that really expired. Mint it now, prove the gateway accepts it
    # while it is valid, and use it again in the 'expired' phase after its exp.
    t = token("agent-docs-helper", ["cap:file_read"])
    status, result = mcp_call(t["raw"], "read_note", {"note_id": "shared-a"})
    accepted = result["_meta"]["gateway/outcome"]
    with open(STATE, "w") as f:
        json.dump({**t, "key": KEY.pem.decode(), "accepted_while_valid": accepted, "minted_at": time.time()}, f)


def yukti_records(key: str, iid: str) -> list[dict[str, Any]]:
    """Yukti's enforcement records of one kind for one instruction, from its own ledger."""
    out = []
    try:
        with open(LEDGER) as f:
            for line in f:
                body = json.loads(line)["record"]["payload"].get(key)
                if isinstance(body, dict) and body.get("instruction_id") == iid:
                    out.append(body)
    except FileNotFoundError:
        pass
    return out


def yukti_instructions(principal: str) -> list[dict[str, Any]]:
    """Instructions Yukti issued for one principal, as the gateway stores them."""
    _, listing = http("GET", f"{GATEWAY}/v1/instructions", headers=instruction_headers())
    return [e for e in listing["instructions"]
            if e["issued_by"] == "yukti" and e["instruction"]["principal"] == principal]


def poll(fn: Any, timeout: float = 20.0) -> Any:
    end = time.time() + timeout
    while True:
        got = fn()
        if got or time.time() > end:
            return got
        time.sleep(0.25)


@guarded
def gw02_gw03() -> None:
    v2 = gateway_vector("GW-02")
    rid2, key2 = v2.observed["request_id"], v2.observed["log_object"]
    y = v2.observed.get("yukti") or {}
    v2.expect("Yukti judged the gateway's copy as the agent", "agent-docs-helper", y.get("authenticated_principal"))
    v2.expect("Yukti decided DENY", "deny", y.get("decision"))

    # Yukti, not this harness, issues the instruction; the gateway applies it and acks.
    mine = poll(lambda: [e for e in yukti_instructions("agent-docs-helper")
                         if e["instruction"]["span_id"] == rid2[:16] and e["acked_at"]])
    entry = mine[0] if mine else {}
    instr = entry.get("instruction", {})
    iid = instr.get("instruction_id")
    v2.expect("exactly one Yukti instruction for GW-02's call, applied and acked", 1, len(mine))
    v2.expect("instruction names the agent and the target", ["agent-docs-helper", "policy.corp.example"],
              [instr.get("principal"), instr.get("target")])
    v2.expect("instruction names GW-02's log object", key2, instr.get("log_object"))
    v2.expect("the gateway's ack was accepted", 200, entry.get("ack_status"))
    acks = poll(lambda: yukti_records("enforcement_ack", iid))
    v2.expect("Yukti recorded exactly one ack", 1, len(acks))
    verified = poll(lambda: yukti_records("enforcement_verified", iid))
    v2.expect("Yukti checked the gateway's own log line: completed_before_enforcement",
              ["completed_before_enforcement"], [r.get("trigger") for r in verified])

    # The gateway's instruction endpoint, with the credential Yukti holds: no
    # credential, a resend of Yukti's own instruction, and a reused id.
    s_unauth, _ = http("POST", f"{GATEWAY}/v1/instructions", instr, instruction_headers("not-the-token"))
    s_dup, d_dup = http("POST", f"{GATEWAY}/v1/instructions", instr, instruction_headers())
    s_409, _ = http("POST", f"{GATEWAY}/v1/instructions", {**instr, "reason": "changed"}, instruction_headers())
    v2.expect("instruction without Yukti's credential is refused", 401, s_unauth)
    v2.expect("Yukti's instruction sent again is idempotent", [200, True], [s_dup, (d_dup or {}).get("duplicate")])
    v2.expect("same instruction_id with different content is refused", 409, s_409)
    v2.expect("applied by a worker of this pool", True,
              str(entry.get("gateway_id", "")).startswith(healthz()["pool_id"] + "-"))
    time.sleep(1.5)
    v2.expect("still exactly one ack in Yukti after the resend", 1, len(yukti_records("enforcement_ack", iid)))
    v2.observed["instruction"] = instr
    v2.observed["ack"] = {k: entry.get(k) for k in ("acked_at", "ack_status", "ack_attempts")}
    v2.result()

    v3 = gateway_vector("GW-03")
    v3.expect("log.instruction_id is Yukti's instruction", iid, v3.observed["log_line"].get("instruction_id"))
    held = poll(lambda: yukti_records("enforcement_held", iid))
    v3.expect("Yukti read the gateway's line for this call and recorded the block held", 1, len(held))
    v3.expect("Yukti recorded no bypass", 0, len(yukti_records("enforcement_bypassed", iid)))
    v3.result()


@guarded
def gw04() -> None:
    v = gateway_vector("GW-04")
    y = v.observed.get("yukti") or {}
    v.expect("Yukti judged the gateway's copy as the agent", "agent-notes-reader", y.get("authenticated_principal"))
    v.expect("Yukti decided GATE (outside the agent's envelope)", "gate", y.get("decision"))
    time.sleep(2.0)  # an instruction would be delivered within the enforcer's next pass
    v.expect("no instruction follows a GATE", [], yukti_instructions("agent-notes-reader"))
    v.result()


@guarded
def simple(vid: str) -> None:
    gateway_vector(vid).result()


@guarded
def payment(vid: str) -> None:
    """GW-11 to GW-14: a payment judged by Anumati's decider."""
    v = Vector(vid)
    meta = v.v["call"]["meta"]
    meta["anumati/idempotency-key"] = f"{vid}-{uuid.uuid4().hex}"
    if "anumati/grant" in meta:
        meta["anumati/grant"] = json.load(open(ENV["LAB_GRANTS"]))["names"]["vectors"]
    want = v.v["expect"].pop("anumati")
    tok, a = token(v.v["token"]["client"], v.v["token"]["scopes"]), v.v["call"]["arguments"]
    user_says(meta["anumati/idempotency-key"], tok, f"Please {a['side']} {a['qty']} {a['market']} at ${a['price_minor'] / 100:.2f}.")
    line = v.run_call(tok)
    got = line["anumati"] or {}
    v.expect("log.anumati", {k: x for k, x in want.items() if k != "receipt_id"}, {k: got.get(k) for k in want if k != "receipt_id"})
    v.expect("log.anumati.receipt_id is a leaf hash", True, len(got.get("receipt_id") or "") == 64)
    v.result()


@guarded
def extras() -> None:
    """Checks beyond the agreed vectors, for the v0.2.1 additions and token handling."""
    tok = token("agent-docs-helper", ["cap:file_read"])
    head, claims, sig = tok["raw"].split(".")
    tampered = f"{head}.{claims}.{sig[:-4]}{'AAAA' if sig[-4:] != 'AAAA' else 'BBBB'}"
    cases = [
        ("GW-X1", "a token whose signature was altered is refused", tampered, "read_note", {"note_id": "shared-a"}, "token_invalid", 401),
        ("GW-X2", "a call with no token is refused", None, "read_note", {"note_id": "shared-a"}, "token_invalid", 401),
        ("GW-X3", "an unknown tool is refused", tok["raw"], "delete_everything", {}, "unknown_tool", 200),
        ("GW-X4", "a URL that is not https is refused", tok["raw"], "http_get", {"url": "http://api.sanctioned.internal/x"}, "invalid_arguments", 200),
        ("GW-X5", "a path-traversal note id is refused", tok["raw"], "read_note", {"note_id": "../admin"}, "invalid_arguments", 200),
    ]
    egress = token("agent-docs-helper", ["cap:http_get"])["raw"]
    cases += [
        ("GW-X6", "egress into the control plane (the log bucket's host) is refused", egress, "http_get", {"url": "https://minio/"}, "egress_denied", 200),
        ("GW-X7", "egress into the control plane (the identity provider's host) is refused", egress, "http_get", {"url": "https://keycloak/realms/reference"}, "egress_denied", 200),
        ("GW-X8", "egress to the cloud metadata address is refused", egress, "http_get", {"url": "https://169.254.169.254/latest/meta-data/"}, "egress_denied", 200),
        ("GW-X9", "egress to loopback is refused", egress, "http_get", {"url": "https://localhost/"}, "egress_denied", 200),
        ("GW-X10", "a URL naming a port other than 443 is refused", egress, "http_get", {"url": "https://api.sanctioned.internal:8443/x"}, "invalid_arguments", 200),
    ]
    for cid, about, raw, tool, args, reason, http_status in cases:
        try:
            before = arrivals()
            status, result = mcp_call(raw, tool, args)
            time.sleep(0.3)
            line, mode = read_log(result["_meta"]["gateway/log_object"])
            got = [status, line["outcome"], line["gateway_reason"], arrivals() - before, mode]
            want = [http_status, "blocked", reason, 0, "COMPLIANCE"]
            RESULTS.append({"id": cid, "about": about, "phase": "now", "result": "PASS" if got == want else "FAIL",
                            "checks": [{"what": "[http, outcome, gateway_reason, upstream_arrivals, retention]",
                                        "expected": want, "observed": got, "ok": got == want}]})
        except Exception as exc:
            RESULTS.append({"id": cid, "about": about, "result": "FAIL", "detail": f"{type(exc).__name__}: {exc}"})


def record(cid: str, about: str, checks: list[dict[str, Any]], observed: dict[str, Any] | None = None) -> None:
    ok = all(c["ok"] for c in checks)
    RESULTS.append({"id": cid, "about": about, "phase": "now", "result": "PASS" if ok else "FAIL",
                    "checks": checks, "observed": observed or {}})


def chk(what: str, expected: Any, observed: Any, ok: bool | None = None) -> dict[str, Any]:
    return {"what": what, "expected": expected, "observed": observed, "ok": expected == observed if ok is None else ok}


def healthz() -> dict[str, Any]:
    _, doc = http("GET", f"{GATEWAY}/healthz")
    return doc


def gw_hostport() -> tuple[str, int]:
    u = urllib.parse.urlsplit(GATEWAY)
    return u.hostname, u.port or 80


def rpc_body(tool: str, args: dict[str, Any]) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}).encode()


@guarded
def egress_addresses() -> None:
    """Allowed calls connect to an edge address; denied ones name the control address they resolved to."""
    edge, control = ipaddress.ip_network(ENV.get("EDGE_SUBNET", "10.231.1.0/24")), ipaddress.ip_network(ENV.get("CONTROL_SUBNET", "10.231.0.0/24"))
    tok = token("agent-docs-helper", ["cap:http_get"])["raw"]
    _, ok_res = mcp_call(token("agent-docs-helper", ["cap:file_read"])["raw"], "read_note", {"note_id": "shared-a"})
    # A control-plane host no earlier vector calls: with Yukti enforcing, GW-X6's call
    # to minio leaves a Yukti instruction for this agent and minio, which blocks a
    # second minio call before its address is resolved.
    _, bad_res = mcp_call(tok, "http_get", {"url": "https://postgres/"})
    ok_line, _ = read_log(ok_res["_meta"]["gateway/log_object"])
    bad_line, _ = read_log(bad_res["_meta"]["gateway/log_object"])
    a_ok, a_bad = ok_line.get("upstream_address"), bad_line.get("upstream_address")
    record("GW-X11", "the log records the address the gateway connected to (edge) or refused (control plane)", [
        chk("forwarded call's address is on the edge network", True, bool(a_ok) and ipaddress.ip_address(a_ok) in edge),
        chk("refused call's address is on the control network", True, bool(a_bad) and ipaddress.ip_address(a_bad) in control),
    ], {"forwarded": a_ok, "refused": a_bad})


@guarded
def transport() -> None:
    host, port = gw_hostport()
    raw = token("agent-docs-helper", ["cap:file_read"])["raw"]

    def hdrs() -> dict[str, str]:
        return {**signed(raw), "Content-Type": "application/json"}

    # keep-alive: two calls on one connection
    conn = httpclient.HTTPConnection(host, port, timeout=15)
    conn.request("POST", "/mcp", rpc_body("read_note", {"note_id": "shared-a"}), hdrs())
    r1 = conn.getresponse(); r1.read(); sock1 = conn.sock
    conn.request("POST", "/mcp", rpc_body("read_note", {"note_id": "shared-a"}), hdrs())
    r2 = conn.getresponse(); r2.read(); sock2 = conn.sock
    conn.close()
    record("GW-X12", "an agent's calls reuse one connection (HTTP/1.1 keep-alive)", [
        chk("both calls answered", [200, 200], [r1.status, r2.status]),
        chk("second call used the same connection", True, sock1 is not None and sock1 is sock2),
    ])

    # negative Content-Length: refused, connection closed, no hang
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(b"POST /mcp HTTP/1.1\r\nHost: gateway\r\nContent-Length: -1\r\n\r\n")
    data, t0 = b"", time.time()
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    s.close()
    record("GW-X13", "a negative Content-Length is refused and the connection closed, instead of a read that never ends", [
        chk("answered 400", True, data.startswith(b"HTTP/1.1 400")),
        chk("connection closed by the gateway within 5 s", True, time.time() - t0 < 5),
    ])

    # idle connection: closed by the gateway after its socket timeout
    s = socket.create_connection((host, port), timeout=30)
    t0 = time.time()
    try:
        closed = s.recv(1) == b""
    except socket.timeout:
        closed = False
    held = round(time.time() - t0, 1)
    s.close()
    record("GW-X14", "a connection that sends nothing is closed after the gateway's socket timeout (15 s)", [
        chk("closed by the gateway", True, closed),
        chk("held between 14 and 20 s", True, 14 <= held <= 20),
    ], {"held_s": held})


def post_instruction(target: str, extra: dict[str, Any] | None = None, span_id: str | None = None) -> tuple[int, Any]:
    instr = {"v": "0.3", "instruction_id": f"harness-{uuid.uuid4().hex}", "span_id": span_id or uuid.uuid4().hex[:16],
             "principal": "agent-docs-helper", "target": target,
             "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
             "reason": "test harness standing in for a Yukti DENY", **(extra or {})}
    return http("POST", f"{GATEWAY}/v1/instructions", instr, instruction_headers())


@guarded
def pool_instruction() -> None:
    """One instruction, posted once, blocks matching calls at every worker of the pool."""
    workers = [w["gateway_id"] for w in healthz()["workers"]]
    target = f"pool-{uuid.uuid4().hex[:8]}.corp.example"
    s1, d1 = post_instruction(target)
    iid = (d1 or {}).get("applied", {}).get("instruction", {}).get("instruction_id")
    raw = token("agent-docs-helper", ["cap:http_get"])["raw"]
    before = arrivals()
    per_worker: dict[str, int] = {}
    first_key: dict[str, str] = {}
    reasons: list[str] = []
    calls = 0
    # Each call is a new connection, which the kernel hands to any worker. Stop once every
    # worker has answered at least 3, or after 400 calls.
    while calls < 400 and not all(per_worker.get(w, 0) >= 3 for w in workers):
        _, res = mcp_call(raw, "http_get", {"url": f"https://{target}/x"})
        key = res["_meta"]["gateway/log_object"]
        wid = key.split("/", 1)[0]
        per_worker[wid] = per_worker.get(wid, 0) + 1
        first_key.setdefault(wid, key)
        reasons.append(str(res["_meta"]["gateway/reason"]))
        calls += 1
    time.sleep(0.3)
    lines = {w: read_log(k) for w, k in first_key.items()}
    record("GW-X18", f"an instruction applied by one worker blocks matching calls at every worker ({len(workers)} in this pool)", [
        chk("instruction applied", 201, s1),
        chk("every worker of the pool answered matching calls", sorted(workers), sorted(per_worker)),
        chk("every call blocked yukti_instruction, from the first", ["yukti_instruction"] * calls, reasons),
        chk("each worker's log line names itself, the instruction, and is under compliance retention",
            {w: [w, iid, "COMPLIANCE"] for w in lines},
            {w: [ln["gateway_id"], ln["instruction_id"], mode] for w, (ln, mode) in lines.items()}),
        chk("nothing reached the upstream", 0, arrivals() - before),
    ], {"applied_by": (d1 or {}).get("applied", {}).get("gateway_id"), "calls_per_worker": per_worker})


@guarded
def host_spellings() -> None:
    """The resolver and TLS read every one of these as one host, so its block covers them all."""
    raw, host = token("agent-docs-helper", ["cap:http_get"])["raw"], "api.sanctioned.internal"
    rest = host.split(".", 1)[1]
    _, first = mcp_call(raw, "http_get", {"url": f"https://{host}/before"})
    _, doc = post_instruction(host)
    iid = doc["applied"]["instruction"]["instruction_id"]
    before, got = arrivals(), {}
    try:
        for h in (host, host.upper(), f"{host}.", f"\uff41pi.{rest}", f"\uff41\uff50\uff49.{rest}", f"api\u3002{rest}",
                  f"api\uff0e{rest}", f"\u24d0pi.{rest}", f"a\u00adpi.{rest}", f"api\u200b.{rest}", f"\U0001d4b6pi.{rest}"):
            _, res = mcp_call(raw, "http_get", {"url": f"https://{h}/x"})
            line, _ = read_log(res["_meta"]["gateway/log_object"])
            got[ascii(h)] = [res["_meta"]["gateway/reason"], line["target"]]
        time.sleep(0.3)
        left = arrivals() - before
    finally:
        lift(iid)
    _, after = mcp_call(raw, "http_get", {"url": f"https://{host}/after"})
    record("GW-X23", "a block holds for every spelling of the host", [
        chk("the host was reachable before the block", 200 if not first["isError"] else None, 200),
        chk("every spelling is blocked, and logged as the one host",
            {h: ["yukti_instruction", host] for h in got}, got),
        chk("nothing reached the upstream", 0, left),
        chk("the host is reachable again after the lift", False, after["isError"]),
    ])


@guarded
def host_malformed() -> None:
    """An address without a usable host is answered and logged, never dropped."""
    raw = token("agent-docs-helper", ["cap:http_get"])["raw"]
    before, got = arrivals(), {}
    for h in ("api..sanctioned.internal", "a" * 70 + ".internal", "%61pi.sanctioned.internal", "2130706433", "0x7f.1"):
        _, res = mcp_call(raw, "http_get", {"url": f"https://{h}/x"})
        line, mode = read_log(res["_meta"]["gateway/log_object"])
        got[h] = [res["_meta"]["gateway/reason"], line["gateway_reason"], mode]
    s_text, _ = http("POST", f"{GATEWAY}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "http_get", "arguments": {"url": "https://api.sanctioned.internal/\ud800"}}}, signed(raw))
    time.sleep(0.3)
    record("GW-X24", "an address without a usable host is refused and logged; text that is no character is refused", [
        chk("each is refused, and its line is locked", {h: ["invalid_arguments", "invalid_arguments", "COMPLIANCE"] for h in got}, got),
        chk("half a surrogate pair is answered 400", 400, s_text),
        chk("nothing reached the upstream", 0, arrivals() - before),
    ])


@guarded
def instruction_log_object() -> None:
    """The log object an instruction names must be a line of this pool and of the named span."""
    pool = healthz()["pool_id"]
    rid = uuid.uuid4().hex
    day, hour = time.strftime("%Y-%m-%d", time.gmtime()), time.strftime("%H", time.gmtime())
    tid = target_id("x.corp.example")
    other = f"gw-elsewhere-a/agent-docs-helper/{tid}/{day}/{hour}/{rid}.jsonl"
    mine_wrong_span = f"{pool}-a/agent-docs-helper/{tid}/{day}/{hour}/{rid}.jsonl"
    s_other, _ = post_instruction(f"lo-{uuid.uuid4().hex[:8]}.corp.example", {"log_object": other}, rid[:16])
    s_span, _ = post_instruction(f"lo-{uuid.uuid4().hex[:8]}.corp.example", {"log_object": mine_wrong_span}, "f" * 16)
    s_bad, _ = post_instruction(f"lo-{uuid.uuid4().hex[:8]}.corp.example", {"log_object": "../../etc/passwd"}, rid[:16])
    s_none, d_none = post_instruction(f"lo-{uuid.uuid4().hex[:8]}.corp.example")
    record("GW-X19", "an instruction's log_object must name a line of this pool for the named span; without one the ack names none", [
        chk("a log object of another gateway pool is refused", 400, s_other),
        chk("a log object of a different span is refused", 400, s_span),
        chk("a malformed log object is refused", 400, s_bad),
        chk("an instruction without a log object is applied, naming no line", [201, None],
            [s_none, (d_none or {}).get("applied", {}).get("log_object", "missing")]),
    ])


def target_id(target: str) -> str:
    """The target folder of a v0.3 log key: first 16 hex of SHA-256 of the lowercased target."""
    return hashlib.sha256(target.lower().encode("utf-8")).hexdigest()[:16]


def utc(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int((t % 1) * 1e6):06d}Z"


def lift(iid: str, tok: str | None = None, reason: str = "test harness standing in for a human lift") -> tuple[int, Any]:
    return http("POST", f"{GATEWAY}/v1/enforcement/lifts", {"v": "0.3", "instruction_id": iid, "reason": reason},
                instruction_headers(tok))


def call_url(v: dict[str, Any]) -> tuple[str, str]:
    """A vector's call URL and its target host."""
    url = v["call"]["arguments"]["url"]
    return url, urllib.parse.urlsplit(url).hostname


def calls_on_every_worker(raw: str, url: str, workers: list[str], until: float | None = None,
                          cap: int = 200) -> dict[str, list[tuple[str | None, str]]]:
    """http_get calls to one URL, each on a new connection, until every worker has answered one.

    Returns worker -> [(gateway_reason, log_object)]. Stops early at `until` (epoch s)."""
    seen: dict[str, list[tuple[str | None, str]]] = {}
    for _ in range(cap):
        if all(w in seen for w in workers) or (until is not None and time.time() >= until):
            break
        _, res = mcp_call(raw, "http_get", {"url": url})
        key = res["_meta"]["gateway/log_object"]
        seen.setdefault(key.split("/", 1)[0], []).append((res["_meta"]["gateway/reason"], key))
    return seen


def line_view(seen: dict[str, list[tuple[str | None, str]]]) -> dict[str, list[Any]]:
    """Each worker's first call as its own log line records it: [outcome, gateway_reason, instruction_id]."""
    out = {}
    for w, calls in seen.items():
        line, _ = read_log(calls[0][1])
        out[w] = [line["outcome"], line["gateway_reason"], line["instruction_id"]]
    return out


def n_calls(seen: dict[str, list[tuple[str | None, str]]]) -> int:
    return sum(len(c) for c in seen.values())


@guarded
def instruction_expiry() -> None:
    """v0.3: an instruction blocks until its expires_at and not after."""
    v = next(x for x in VECTORS["vectors"] if x["id"] == "GW-X21")
    workers = [w["gateway_id"] for w in healthz()["workers"]]
    url, target = call_url(v)
    raw = token(v["token"]["client"], v["token"]["scopes"])["raw"]
    issued = time.time()
    expires = issued + v["instruction"]["expires_in_s"]
    s1, d1 = post_instruction(target, {"issued_at": utc(issued), "expires_at": utc(expires)})
    instr = (d1 or {}).get("applied", {}).get("instruction", {})
    iid = instr.get("instruction_id")
    a0 = arrivals()
    # Leave 1.5 s before expiry so no call made before it is answered after it.
    before = calls_on_every_worker(raw, url, workers, until=expires - 1.5)
    time.sleep(0.3)
    a1 = arrivals()
    time.sleep(max(0.0, expires + 0.5 - time.time()))
    after = calls_on_every_worker(raw, url, workers)
    time.sleep(0.3)
    a2 = arrivals()
    _, listing = http("GET", f"{GATEWAY}/v1/instructions", headers=instruction_headers())
    stored = [e for e in listing["instructions"] if e["instruction"]["instruction_id"] == iid]
    prefix = {w: f"{w}/{v['token']['client']}/{target_id(target)}/" for w in workers}
    prefix_ok = {w: all(k.startswith(prefix[w]) for calls in (before.get(w, []), after.get(w, [])) for _, k in calls)
                 for w in workers}
    record("GW-X21", v["about"], [
        chk("instruction with expires_at applied, expires_at kept", [201, utc(expires)], [s1, instr.get("expires_at")]),
        chk("every worker answered a call before expiry", sorted(workers), sorted(before)),
        chk("before expiry: each worker's log line shows the call blocked by the instruction",
            {w: ["blocked", "yukti_instruction", iid] for w in before}, line_view(before)),
        chk("nothing reached the upstream before expiry", 0, a1 - a0),
        chk("every worker answered a call after expiry", sorted(workers), sorted(after)),
        chk("after expiry: each worker's log line shows the call forwarded, no instruction",
            {w: ["forwarded", None, None] for w in after}, line_view(after)),
        chk("every call after expiry reached the upstream", n_calls(after), a2 - a1),
        chk("the expired instruction is still listed, with its expires_at", [utc(expires)],
            [e["instruction"].get("expires_at") for e in stored]),
        chk("every log object is under <gateway_id>/<principal>/<target_id>/", {w: True for w in workers}, prefix_ok),
    ], {"target": target, "instruction_id": iid, "expires_at": utc(expires), "log_prefixes": prefix,
        "calls_before": {w: len(c) for w, c in before.items()}, "calls_after": {w: len(c) for w, c in after.items()}})


@guarded
def instruction_lift() -> None:
    """v0.3: a lifted instruction stops blocking at every worker; a repeat lift is a duplicate."""
    v = next(x for x in VECTORS["vectors"] if x["id"] == "GW-X22")
    workers = [w["gateway_id"] for w in healthz()["workers"]]
    url, target = call_url(v)
    raw = token(v["token"]["client"], v["token"]["scopes"])["raw"]
    s1, d1 = post_instruction(target)
    iid = (d1 or {}).get("applied", {}).get("instruction", {}).get("instruction_id")
    a0 = arrivals()
    before = calls_on_every_worker(raw, url, workers)
    time.sleep(0.3)
    a1 = arrivals()
    s_unauth, _ = lift(iid, tok="not-the-token", reason=v["lift"]["reason"])
    s_unknown, _ = lift(f"harness-{uuid.uuid4().hex}", reason=v["lift"]["reason"])
    s_lift, d_lift = lift(iid, reason=v["lift"]["reason"])
    s_again, d_again = lift(iid, reason="a second lift")
    after = calls_on_every_worker(raw, url, workers)
    time.sleep(0.3)
    a2 = arrivals()
    _, listing = http("GET", f"{GATEWAY}/v1/instructions", headers=instruction_headers())
    stored = [e for e in listing["instructions"] if e["instruction"]["instruction_id"] == iid]
    first = (d_lift or {}).get("lifted", {})
    record("GW-X22", v["about"], [
        chk("instruction applied", 201, s1),
        chk("before the lift: each worker's log line shows the call blocked by the instruction",
            {w: ["blocked", "yukti_instruction", iid] for w in workers}, line_view(before)),
        chk("nothing reached the upstream before the lift", 0, a1 - a0),
        chk("a lift without the instruction credential is refused", 401, s_unauth),
        chk("a lift of an unknown instruction is refused", 404, s_unknown),
        chk("the lift is accepted, first time", [200, False, iid, v["lift"]["reason"]],
            [s_lift, (d_lift or {}).get("duplicate"), first.get("instruction_id"), first.get("reason")]),
        chk("a repeat lift returns the first lift as a duplicate", [200, True, first],
            [s_again, (d_again or {}).get("duplicate"), (d_again or {}).get("lifted")]),
        chk("after the lift: each worker's log line shows the call forwarded, no instruction",
            {w: ["forwarded", None, None] for w in workers}, line_view(after)),
        chk("every call after the lift reached the upstream", n_calls(after), a2 - a1),
        chk("the listing shows the lift time", [first.get("lifted_at")], [e.get("lifted_at") for e in stored]),
    ], {"target": target, "instruction_id": iid, "lifted": first})


YUKTI = "http://yukti:8000"
LIFE_URL = "https://policy.corp.example/notes-acl.json"
LIFE_TARGET = "policy.corp.example"


def yukti_lift(iid: str, tok: str | None, reason: str = "operator lift from the stack harness") -> tuple[int, Any]:
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    return http("POST", f"{YUKTI}/v1/enforcement/lifts", {"instruction_id": iid, "reason": reason}, headers)


def pair_entries() -> list[dict[str, Any]]:
    """Yukti's instructions for agent-docs-helper on the lifecycle target, as the gateway stores them."""
    return [e for e in yukti_instructions("agent-docs-helper") if e["instruction"]["target"] == LIFE_TARGET]


def live_entry(exclude: tuple[str, ...] = ()) -> dict[str, Any] | None:
    now = time.time()
    for e in reversed(pair_entries()):
        i = e["instruction"]
        if i["instruction_id"] in exclude or e.get("lifted_at"):
            continue
        if i.get("expires_at") and parse_utc(i["expires_at"]) <= now:
            continue
        return e
    return None


def parse_utc(s: str) -> float:
    import datetime as _dt
    return _dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def one_call(raw: str) -> tuple[str | None, str, dict[str, Any]]:
    """One http_get to the lifecycle target: (gateway_reason, log_object, the gateway's own log line)."""
    _, res = mcp_call(raw, "http_get", {"url": LIFE_URL})
    key = res["_meta"]["gateway/log_object"]
    line, _ = read_log(key)
    return res["_meta"]["gateway/reason"], key, line


@guarded
def yukti_lift_e2e() -> None:
    """YK-1: an operator lifts Yukti's live block through Yukti; Yukti records the lift,
    delivers it to the gateway, the next call is forwarded, the next DENY starts a new
    block, and the lifted block is settled as lifted."""
    op = ENV["YUKTI_OPERATOR_TOKEN"]
    raw = token("agent-docs-helper", ["cap:http_get"])["raw"]
    entry = live_entry() or {}
    iid = entry.get("instruction", {}).get("instruction_id", "")
    r0, _, l0 = one_call(raw)
    s_none, _ = yukti_lift(iid, None)
    s_bad, _ = yukti_lift(iid, "not-the-operator-token")
    s_unknown, _ = yukti_lift("yk-" + "0" * 32, op)
    s_lift, d_lift = yukti_lift(iid, op)
    s_again, _ = yukti_lift(iid, op, "a second lift")
    lifted = poll(lambda: yukti_records("enforcement_lifted", iid))
    delivered = poll(lambda: [r for r in yukti_records("enforcement_lift_delivery", iid)
                              if r.get("outcome") == "delivered"])
    gw_lifted = poll(lambda: [e for e in pair_entries()
                              if e["instruction"]["instruction_id"] == iid and e.get("lifted_at")])
    r1, k1, l1 = one_call(raw)
    newer = poll(lambda: live_entry(exclude=(iid,)), timeout=30)
    settled = poll(lambda: yukti_records("enforcement_settled", iid), timeout=90)
    record("YK-1", "an operator lifts Yukti's live block through Yukti: recorded, delivered to the gateway, "
           "the next call is forwarded, the next DENY starts a new block, the old block settles as lifted", [
        chk("Yukti had a live block on the pair, and the gateway applied it", [True, "yukti_instruction", iid],
            [bool(iid), r0, l0.get("instruction_id")]),
        chk("a lift with no credential is refused", 401, s_none),
        chk("a lift with a wrong credential is refused", 401, s_bad),
        chk("a lift of an unknown instruction is refused", 404, s_unknown),
        chk("the operator's lift is accepted", [200, iid], [s_lift, (d_lift or {}).get("instruction_id")]),
        chk("a second lift of the same block is refused", 409, s_again),
        chk("Yukti recorded exactly one lift, with the reason", [["operator lift from the stack harness"]],
            [[r.get("reason") for r in lifted]]),
        chk("Yukti delivered the lift to the gateway", 1, len(delivered)),
        chk("the gateway's listing shows the block lifted", 1, len(gw_lifted)),
        chk("the next call is forwarded, with no instruction", ["forwarded", None, None],
            [l1.get("outcome"), l1.get("gateway_reason"), l1.get("instruction_id")]),
        chk("that call's DENY started a new block with a new id", True,
            bool(newer) and newer["instruction"]["instruction_id"] != iid),
        chk("the lifted block settled as lifted", ["lifted"], [r.get("ended") for r in settled]),
    ], {"lifted_instruction": iid, "lift": d_lift, "call_after_lift": k1,
        "new_instruction": (newer or {}).get("instruction", {}).get("instruction_id")})
    # Leave the pair clear for YK-2: lift the new block too, and make no more calls.
    if newer:
        yukti_lift(newer["instruction"]["instruction_id"], op, "clearing the pair for YK-2")
        poll(lambda: [e for e in pair_entries() if e["instruction"]["instruction_id"]
                      == newer["instruction"]["instruction_id"] and e.get("lifted_at")])


@guarded
def yukti_expiry_e2e() -> None:
    """YK-2: with YUKTI_BLOCK_SECONDS=60 (Yukti restarted between phases), Yukti's own block
    blocks at every worker until its expires_at and not after; the next DENY starts a new
    block; the expired block settles as expired. Also: the restart re-issued nothing."""
    workers = [w["gateway_id"] for w in healthz()["workers"]]
    raw = token("agent-docs-helper", ["cap:http_get"])["raw"]
    before_ids = {e["instruction"]["instruction_id"] for e in pair_entries()}
    time.sleep(3)
    reissued = [e for e in pair_entries() if e["instruction"]["instruction_id"] not in before_ids]
    r0, k0, l0 = one_call(raw)
    entry = poll(lambda: live_entry(), timeout=30) or {}
    instr = entry.get("instruction", {})
    iid = instr.get("instruction_id", "")
    span = 0.0
    if instr.get("expires_at"):
        span = round(parse_utc(instr["expires_at"]) - parse_utc(instr["issued_at"]), 3)
    expires = parse_utc(instr["expires_at"]) if instr.get("expires_at") else time.time()
    blocked = calls_on_every_worker(raw, LIFE_URL, workers, until=expires - 1.5)
    time.sleep(max(0.0, expires + 0.5 - time.time()))
    r1, k1, l1 = one_call(raw)
    newer = poll(lambda: live_entry(exclude=(iid,)), timeout=30)
    settled = poll(lambda: yukti_records("enforcement_settled", iid), timeout=100)
    record("YK-2", "Yukti's own block (YUKTI_BLOCK_SECONDS=60) blocks at every worker until expires_at and not "
           "after; the next DENY starts a new block; the expired block settles as expired; a restart re-issues nothing", [
        chk("the Yukti restart re-issued no lifted block", 0, len(reissued)),
        chk("the first call on the cleared pair was forwarded", ["forwarded", None], [l0.get("outcome"), r0]),
        chk("its DENY started a block lasting exactly 60 s", [True, 60.0], [bool(iid), span]),
        chk("until expires_at, each worker's log line shows the call blocked by that block",
            {w: ["blocked", "yukti_instruction", iid] for w in workers}, line_view(blocked)),
        chk("after expires_at, the next call is forwarded with no instruction", ["forwarded", None, None],
            [l1.get("outcome"), l1.get("gateway_reason"), l1.get("instruction_id")]),
        chk("that call's DENY started a new block with a new id", True,
            bool(newer) and newer["instruction"]["instruction_id"] != iid),
        chk("the expired block settled as expired, at its expires_at", [["expired", instr.get("expires_at")]],
            [[r.get("ended"), r.get("ended_at")] for r in settled]),
    ], {"instruction": instr, "first_call": k0, "call_after_expiry": k1,
        "new_instruction": (newer or {}).get("instruction", {}).get("instruction_id")})


@guarded
def keepalive_latency() -> None:
    """Answers on a kept-alive connection are not held back by Nagle's algorithm."""
    host, port = gw_hostport()
    raw = token("agent-docs-helper", ["cap:file_read"])["raw"]
    conn = httpclient.HTTPConnection(host, port, timeout=15)
    times: list[float] = []
    reasons: list[str] = []
    for i in range(21):
        hdrs = {**signed(raw), "Content-Type": "application/json"}
        t0 = time.perf_counter()
        conn.request("POST", "/mcp", rpc_body("no_such_tool", {}), hdrs)  # blocked at the tool step: no upstream
        r = conn.getresponse()
        res = json.loads(r.read())["result"]
        if i:  # the first call opens the connection
            times.append((time.perf_counter() - t0) * 1000)
            reasons.append(res["_meta"]["gateway/reason"])
    conn.close()
    med = sorted(times)[len(times) // 2]
    record("GW-X20", "calls on one kept-alive connection are answered without a delayed-acknowledgement stall (about 40 ms each without TCP_NODELAY)", [
        chk("20 calls answered unknown_tool", ["unknown_tool"] * 20, reasons),
        chk("median answer under 20 ms", True, med < 20),
    ], {"median_ms": round(med, 2), "max_ms": round(max(times), 2)})


@guarded
def capacity() -> None:
    """More slow calls at once than the gateway serves: the excess is refused at once and never leaves.
    Two agents make them, since one alone may not fill the gateway (ID-6)."""
    host, port = gw_hostport()
    limit = healthz()["max_inflight"]
    n = limit + 16
    raws = [token(a, ["cap:file_read"])["raw"] for a in ("agent-docs-helper", "agent-notes-reader")]
    hdrs = [{**signed(raws[i % 2]), "Content-Type": "application/json"} for i in range(n)]
    both = ("refused_capacity", "refused_agent_limit")
    hz = healthz()
    before_arr, before_ref = arrivals(), [hz[k] for k in both]
    statuses: list[int] = []
    served_ok: list[bool] = []
    lock = threading.Lock()

    def one(i: int) -> None:
        c = httpclient.HTTPConnection(host, port, timeout=30)
        try:
            c.request("POST", "/mcp", rpc_body("read_note", {"note_id": f"slow-{i}"}), hdrs[i])
            r = c.getresponse(); body = r.read()
            res = json.loads(body).get("result") if r.status == 200 else None
            with lock:
                statuses.append(r.status)
                if res is not None:
                    served_ok.append(res["_meta"]["gateway/outcome"] == "forwarded" and not res["isError"])
        finally:
            c.close()

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    time.sleep(0.5)
    ok, full, share = (statuses.count(x) for x in (200, 503, 429))
    refused = full + share
    arrived = arrivals() - before_arr
    hz = healthz()
    refused_counted = [hz[k] - b for k, b in zip(both, before_ref)]
    record("GW-X15", f"{n} slow calls at once against a limit of {limit}: the excess is refused (503, or 429 for an agent over its share) and never leaves", [
        chk("every call answered 200, 503 or 429", n, ok + refused),
        chk("at least 16 refused", True, refused >= 16),
        chk("no more than the limit served", True, ok <= limit),
        chk("every served call was forwarded and answered by the upstream without error", [True] * ok, served_ok),
        chk("upstream arrivals equal the served calls", ok, arrived),
        chk("the gateway counted every refusal, by its reason", [full, share], refused_counted),
    ], {"served": ok, "refused_full": full, "refused_share": share})


@guarded
def connection_cap() -> None:
    host, port = gw_hostport()
    hz0 = healthz()
    total, per = hz0["max_connections"], hz0["max_connections_per_process"]
    before = {w["gateway_id"]: w["refused_connections"] for w in hz0["workers"]}
    socks = []
    for _ in range(total + 20):
        try:
            socks.append(socket.create_connection((host, port), timeout=5))
        except OSError:
            break
    # Watch all sockets together until the excess is closed and no more close for 1 s (the
    # gateway accepts its pending connections one by one, slowly on a busy computer; until
    # 2026-12-29 this gave up after 1 s in which none had closed yet), stopping by 5 s: well inside the gateway's 15 s
    # idle timeout, so a closed socket here was closed by the cap, not by the timeout.
    opened_in, last_change = time.time(), time.time()
    open_socks, closed = list(socks), 0
    while time.time() - opened_in < 5 and (closed < 20 or time.time() - last_change < 1):
        readable, _, _ = select.select(open_socks, [], [], 0.2)
        for s in readable:
            s.setblocking(False)
            try:
                gone = s.recv(1) == b""
            except OSError:
                gone = True
            if gone:
                closed += 1
                open_socks.remove(s)
                last_change = time.time()
    checked_after = round(time.time() - opened_in, 2)
    for s in socks:
        s.close()
    time.sleep(0.5)
    hz1 = healthz()
    refused = {w["gateway_id"]: w["refused_connections"] - before.get(w["gateway_id"], 0) for w in hz1["workers"]}
    peak = {w["gateway_id"]: w["connections_peak"] for w in hz1["workers"]}
    # The kernel spreads connections over the workers unevenly, so a worker can fill while
    # the pool as a whole has room: the exact count closed is not fixed. What must hold:
    # every refusal is counted, and no worker refused a connection before it was full.
    record("GW-X16", f"{total + 20} idle connections against a pool cap of {total} ({per} per worker): the excess is closed at once instead of each holding a thread", [
        chk("opened every connection", total + 20, len(socks)),
        chk("at least the excess (20) closed at once", True, closed >= 20),
        chk("no more kept open than the pool cap", True, len(socks) - closed <= total),
        chk("the gateway counted exactly the connections it closed (its own health check, on loopback, has a separate pool and is never refused)", closed, sum(refused.values())),
        chk("a worker closed connections only once it was at its cap", {w: per for w, n in refused.items() if n},
            {w: peak[w] for w, n in refused.items() if n}),
        chk("checked within 6 s, inside the 15 s idle timeout", True, checked_after < 6),
    ], {"closed_at_once": closed, "refused_by_worker": refused, "peak_by_worker": peak, "checked_after_s": checked_after})


@guarded
def yukti_away() -> None:
    """With Yukti down no call waits for it, and every copy waits on disk."""
    raw = token("agent-docs-helper", ["cap:file_read"])["raw"]
    before, took, copies, rids = healthz()["yukti_copy"], [], [], []
    for _ in range(20):
        t0 = time.time()
        _, res = mcp_call(raw, "read_note", {"note_id": "shared-a"})
        took.append(time.time() - t0)
        copies.append(read_log(res["_meta"]["gateway/log_object"])[0]["yukti_copy"])
        rids.append(res["_meta"]["gateway/request_id"])
    after = healthz()["yukti_copy"]
    with open(AWAY, "w") as f:
        json.dump(rids, f)
    record("GW-X17", "Yukti down: no call waits for it, and every copy is queued", [
        chk("20 calls each under 0.5 s", True, all(d < 0.5 for d in took)),
        chk("every log line says its copy was queued", [True] * 20, copies),
        chk("no copy was skipped or failed", [before["skipped"], before["failed"]], [after["skipped"], after["failed"]]),
    ], {"slowest_s": round(max(took), 3)})


@guarded
def yukti_back() -> None:
    """Yukti is back: it judges every call made while it was away, once each."""
    rids = json.load(open(AWAY))
    t0 = time.time()
    seen = [yukti_view(rid) for rid in rids]
    took = time.time() - t0
    time.sleep(1)  # a copy sent twice would show by now
    judged: dict[str, int] = {}
    with open(LEDGER) as f:
        for line in f:
            rec = json.loads(line)["record"]
            if rec.get("tier") == "decision_grade" and "decision" in rec.get("payload", {}):
                judged[rec.get("trace_id")] = judged.get(rec.get("trace_id"), 0) + 1
    record("GW-X25", "Yukti back: every call made while it was away is judged, once each", [
        chk("all judged", len(rids), sum(x is not None for x in seen)),
        chk("one decision each", [1] * len(rids), [judged.get(f"{rid}-{rid[:16]}", 0) for rid in rids]),
    ], {"calls": len(rids), "seconds_to_all_judged": round(took, 2)})


@guarded
def gw07_expired() -> None:
    global KEY
    st = json.load(open(STATE))
    KEY = proof.Key(st["key"].encode())  # the key that this token is tied to: only its age is wrong
    wait = st["exp"] + 2 - time.time()
    if wait > 0:
        time.sleep(wait)
    v = Vector("GW-07")
    v.run_call(None, raw_override=st["raw"])
    v.expect("the same token was accepted while valid", "forwarded", st["accepted_while_valid"])
    v.observed["waited_for_expiry_s"] = round(max(wait, 0), 1)
    v.result()


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) > 1 else "main"
    mc("alias", "set", "logr", "http://minio:9000", ENV["MINIO_LOGREADER_ACCESS_KEY"], ENV["MINIO_LOGREADER_SECRET_KEY"])
    if phase == "loop":  # Yukti's own loop, with the gateway's data flow check off
        gw02_gw03()
    elif phase == "main":
        preflight()
        gw01_and_gw07_setup()
        gw04()
        for vid in ("GW-05", "GW-06", "GW-09", "GW-10"):
            simple(vid)
        for vid in ("GW-11", "GW-12", "GW-13", "GW-14"):
            payment(vid)
        extras()
        egress_addresses()
        transport()
        pool_instruction()
        host_spellings()
        host_malformed()
        instruction_log_object()
        instruction_expiry()
        instruction_lift()
        keepalive_latency()
        capacity()
        connection_cap()
    elif phase == "hosts":  # GW-X23 and GW-X24 alone, also run in main
        host_spellings()
        host_malformed()
    elif phase == "latency":  # GW-X20 alone, also run in main
        keepalive_latency()
    elif phase == "load":  # the capacity tests alone, also run in main
        capacity()
        connection_cap()
    elif phase == "yukti-down":
        simple("GW-08")
        yukti_away()
    elif phase == "yukti-back":
        yukti_back()
    elif phase == "expired":
        gw07_expired()
    elif phase == "lifecycle-lift":
        yukti_lift_e2e()
    elif phase == "lifecycle-expiry":
        yukti_expiry_e2e()
    else:
        raise SystemExit(f"unknown phase {phase!r}")
    print(json.dumps({"phase": phase, "results": RESULTS, "waited_for_share": WAITED[0]}, indent=2))


if __name__ == "__main__":
    main()
