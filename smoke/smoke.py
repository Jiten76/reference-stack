"""Smoke test for the reference stack: each component does its job, checked end to end.

Standard library only, plus the MinIO client binary. Every check states what it proves.
A check passes only on the observed behavior; any exception is a failure, never a skip.
Prints one JSON report to stdout and exits 1 if any check failed.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

sys.path.insert(0, "/work/gateway")
import proof  # noqa: E402

KEY = proof.Key()
KC = "http://keycloak:8080"
REALM = f"{KC}/realms/reference"
TOKEN_URL = f"{REALM}/protocol/openid-connect/token"
YUKTI = "http://yukti:8000"
COLLECTOR = "http://collector:4318"
LEDGER = os.environ.get("YUKTI_LEDGER", "/yukti-data/ledger.jsonl")
ENV = os.environ
RESULTS: list[dict[str, Any]] = []


def check(cid: str, proves: str):
    def wrap(fn):
        try:
            detail = fn()
            RESULTS.append({"id": cid, "proves": proves, "result": "PASS", "detail": detail})
        except Exception as exc:  # a failure, reported with its cause
            RESULTS.append({"id": cid, "proves": proves, "result": "FAIL", "detail": f"{type(exc).__name__}: {exc}"})
        return fn

    return wrap


def http(method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def token(client: str, secret: str, scope: str | None, proved: bool = True) -> tuple[int, dict[str, Any]]:
    form = {"grant_type": "client_credentials", "client_id": client, "client_secret": secret}
    if scope is not None:
        form["scope"] = scope
    status, body = http("POST", TOKEN_URL, urllib.parse.urlencode(form).encode(),
                        {"Content-Type": "application/x-www-form-urlencoded", **({"DPoP": KEY.proof(TOKEN_URL)} if proved else {})})
    return status, json.loads(body or b"{}")


def verify_rs256(jwt: str) -> dict[str, Any]:
    """Verify an RS256 JWT against the realm's published keys (RSASSA-PKCS1-v1_5, SHA-256)."""
    head_b64, claims_b64, sig_b64 = jwt.split(".")
    head = json.loads(b64url(head_b64))
    if head.get("alg") != "RS256":
        raise AssertionError(f"alg {head.get('alg')!r}, expected RS256")
    _, jwks = http("GET", f"{REALM}/protocol/openid-connect/certs")
    key = next(k for k in json.loads(jwks)["keys"] if k["kid"] == head["kid"])
    n = int.from_bytes(b64url(key["n"]), "big")
    e = int.from_bytes(b64url(key["e"]), "big")
    k = (n.bit_length() + 7) // 8
    em = pow(int.from_bytes(b64url(sig_b64), "big"), e, n).to_bytes(k, "big")
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(
        f"{head_b64}.{claims_b64}".encode()).digest()
    if em != b"\x00\x01" + b"\xff" * (k - 3 - len(digest_info)) + b"\x00" + digest_info:
        raise AssertionError("signature does not verify against the realm key")
    return json.loads(b64url(claims_b64))


# ---------------------------------------------------------------- Keycloak

@check("KC-1", "an agent gets a token for exactly the capability it asked for, signed by the realm key")
def _():
    status, body = token("agent-docs-helper", ENV["KC_SECRET_DOCS_HELPER"], "cap:file_read")
    assert status == 200, f"HTTP {status} {body}"
    c = verify_rs256(body["access_token"])
    caps = [s for s in c.get("scope", "").split() if s.startswith("cap:")]
    assert caps == ["cap:file_read"], f"cap scopes {caps}"
    assert c["azp"] == "agent-docs-helper", c["azp"]
    assert c["iss"] == REALM, c["iss"]
    aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
    assert "reference-gateway" in aud, aud
    assert c["exp"] > time.time() and c["exp"] - c["iat"] <= 300, (c["iat"], c["exp"])
    assert c.get("cnf") == {"jkt": KEY.thumbprint}, c.get("cnf")
    return {"azp": c["azp"], "tied_to_the_agents_key": True, "cap": caps, "lifetime_s": c["exp"] - c["iat"], "signature": "verified against the realm JWKS"}


@check("KC-2", "a token request with no capability carries no capability")
def _():
    status, body = token("agent-docs-helper", ENV["KC_SECRET_DOCS_HELPER"], None)
    assert status == 200, f"HTTP {status} {body}"
    c = verify_rs256(body["access_token"])
    caps = [s for s in c.get("scope", "").split() if s.startswith("cap:")]
    assert caps == [], caps
    return {"scope": c.get("scope", "")}


@check("KC-3", "an agent cannot get a capability it was never granted")
def _():
    status, body = token("agent-docs-helper", ENV["KC_SECRET_DOCS_HELPER"], "cap:order_submit")
    if status == 200:
        c = verify_rs256(body["access_token"])
        assert "cap:order_submit" not in c.get("scope", "").split(), "ungranted capability was issued"
        return {"status": 200, "scope": c.get("scope", ""), "note": "request accepted, capability withheld"}
    assert body.get("error") == "invalid_scope", f"HTTP {status} {body}"
    return {"status": status, "error": body["error"]}


@check("KC-4", "a wrong client secret gets no token")
def _():
    status, body = token("agent-docs-helper", "not-the-secret", "cap:file_read")
    assert status == 401 and "access_token" not in body, f"HTTP {status} {body}"
    return {"status": status, "error": body.get("error")}


@check("KC-5", "the right secret without a proof of a key gets no token, so no agent can have one that works for everybody")
def _():
    status, body = token("agent-docs-helper", ENV["KC_SECRET_DOCS_HELPER"], "cap:file_read", proved=False)
    assert status == 400 and "access_token" not in body, f"HTTP {status}"
    return {"status": status, "error": body.get("error_description")}


# ---------------------------------------------------------------- MinIO

def mc(*args: str, ok: bool = True) -> dict[str, Any]:
    p = subprocess.run(["mc", "--json", *args], capture_output=True, text=True, timeout=30)
    lines = [json.loads(x) for x in p.stdout.splitlines() if x.strip().startswith("{")]
    last = lines[-1] if lines else {}
    if ok and (p.returncode != 0 or last.get("status") == "error"):
        raise AssertionError(f"mc {' '.join(args)}: rc={p.returncode} {p.stdout.strip()[:300]} {p.stderr.strip()[:200]}")
    return {"rc": p.returncode, **last}


def mc_refused(*args: str) -> str:
    r = mc(*args, ok=False)
    if r["rc"] == 0 and r.get("status") != "error":
        raise AssertionError(f"mc {' '.join(args)} succeeded; expected refusal")
    return (r.get("error") or {}).get("message", "") or (r.get("error") or {}).get("cause", {}).get("message", "") or "refused"


def _minio_aliases() -> None:
    for alias, user, pw in (("root", "MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD"),
                            ("logw", "MINIO_LOGWRITER_ACCESS_KEY", "MINIO_LOGWRITER_SECRET_KEY"),
                            ("agent", "MINIO_AGENT_ACCESS_KEY", "MINIO_AGENT_SECRET_KEY")):
        mc("alias", "set", alias, "http://minio:9000", ENV[user], ENV[pw])


SMOKE_OBJ = f"smoke/{time.strftime('%Y-%m-%d')}/{uuid.uuid4().hex}.jsonl"
STATE: dict[str, Any] = {}


@check("S3-1", "the log writer can append to the WORM bucket and the object is under compliance retention")
def _():
    _minio_aliases()
    path = "/tmp/line.jsonl"
    with open(path, "w") as f:
        f.write(json.dumps({"smoke": True, "ts": time.time()}) + "\n")
    mc("cp", path, f"logw/gateway-logs/{SMOKE_OBJ}")
    st = mc("stat", f"logw/gateway-logs/{SMOKE_OBJ}")
    STATE["version"] = st.get("versionID")
    assert STATE["version"], f"no version id: {st}"
    info = mc("retention", "info", f"root/gateway-logs/{SMOKE_OBJ}", "--version-id", STATE["version"])
    mode = (info.get("mode") or "").upper()
    assert mode == "COMPLIANCE", f"retention {info}"
    return {"object": SMOKE_OBJ, "mode": mode, "until": info.get("until")}


@check("S3-2", "the log writer cannot delete a logged version")
def _():
    return {"refused": mc_refused("rm", "--version-id", STATE["version"], f"logw/gateway-logs/{SMOKE_OBJ}")}


@check("S3-3", "even the root account cannot delete it or clear its retention (compliance mode)")
def _():
    a = mc_refused("rm", "--version-id", STATE["version"], "--bypass", f"root/gateway-logs/{SMOKE_OBJ}")
    b = mc_refused("retention", "clear", "--version-id", STATE["version"], f"root/gateway-logs/{SMOKE_OBJ}")
    return {"delete": a, "clear_retention": b}


@check("S3-4", "the agent identity cannot write to the log buckets, only to its workspace")
def _():
    path = "/tmp/agent.txt"
    with open(path, "w") as f:
        f.write("agent write\n")
    refused = mc_refused("cp", path, "agent/gateway-logs/forged.jsonl")
    mc("cp", path, "agent/agent-workspace/smoke.txt")
    return {"log_bucket": refused, "workspace": "written"}


@check("S3-5", "the log reader can read a log object, its retention and the bucket's lock setting, and cannot write or delete")
def _():
    mc("alias", "set", "logr", "http://minio:9000", ENV["MINIO_LOGREADER_ACCESS_KEY"], ENV["MINIO_LOGREADER_SECRET_KEY"])
    obj = f"logr/gateway-logs/{SMOKE_OBJ}"
    mc("cat", obj)
    mode = (mc("retention", "info", obj).get("mode") or "").upper()
    assert mode == "COMPLIANCE", f"retention as seen by the reader: {mode!r}"
    path = "/tmp/reader.txt"
    with open(path, "w") as f:
        f.write("reader write\n")
    write = mc_refused("cp", path, "logr/gateway-logs/reader-forged.jsonl")
    delete = mc_refused("rm", obj)
    return {"read": "ok", "retention": mode, "write": write, "delete": delete}


# ---------------------------------------------------------------- Collector to Yukti

# Named in the vocabulary the gateway's span copy uses (gateway.py span_copy): the MCP
# tool name and the upstream host. Yukti matches tools and targets exactly, so the
# earlier target "notes" made every gateway copy an envelope_escape (ADR-0002 finding 1).
ENVELOPE = {
    "agent": "agent-docs-helper",
    "task": "answer questions from shared notes",
    "tool_allowlist": ["read_note", "http_get"],
    "target_allowlist": ["notes.app.internal"],
    "egress_allowlist": ["api.sanctioned.internal"],
    "capability_grant": ["file_read", "http_get"],
}
# GW-04's agent (ADR-0002 decision D2): it may read files, but not from the notes
# service, so its read_note through the gateway is outside its envelope: a GATE.
NOTES_READER_ENVELOPE = {
    "agent": "agent-notes-reader",
    "task": "summarise the reports archive",
    "tool_allowlist": ["read_note"],
    "target_allowlist": ["reports.app.internal"],
    "capability_grant": ["file_read"],
}


def _span(trace: str, span: str, attrs: dict[str, str]) -> bytes:
    return json.dumps({"resourceSpans": [{"scopeSpans": [{"spans": [{
        "traceId": trace, "spanId": span, "name": "gen_ai.execute_tool",
        "startTimeUnixNano": str(time.time_ns()),
        "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()],
    }]}]}]}).encode()


def _send_via_collector(trace: str, span: str, attrs: dict[str, str], bearer: str | None) -> int:
    headers = {"Content-Type": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    status, _ = http("POST", f"{COLLECTOR}/v1/traces", _span(trace, span, attrs), headers)
    return status


def _ledger_records(trace_id: str) -> list[dict[str, Any]]:
    out = []
    try:
        with open(LEDGER) as f:
            for line in f:
                rec = json.loads(line)["record"]
                if rec.get("trace_id") == trace_id:
                    out.append(rec)
    except FileNotFoundError:
        pass
    return out


def _await_decision(trace_id: str, timeout: float = 20.0) -> dict[str, Any]:
    end = time.time() + timeout
    while time.time() < end:
        for rec in _ledger_records(trace_id):
            if rec.get("tier") == "decision_grade" and "decision" in rec.get("payload", {}):
                return rec
        time.sleep(0.25)
    raise AssertionError(f"no decision for {trace_id} in the ledger after {timeout}s")


RUN = uuid.uuid4().hex


@check("OT-1", "an operator registers the agents' envelopes with Yukti out of band")
def _():
    out = []
    for env in (ENVELOPE, NOTES_READER_ENVELOPE):
        status, body = http("POST", f"{YUKTI}/v1/envelopes", json.dumps(env).encode(),
                            {"Authorization": f"Bearer {ENV['YUKTI_OPERATOR_TOKEN']}", "Content-Type": "application/json"})
        assert status == 200, f"HTTP {status} {body[:200]!r}"
        doc = json.loads(body)
        out.append({"agent": doc["agent"], "declared_by": doc["declared_by"], "envelope_sha256": doc["envelope_sha256"]})
    return {"envelopes": out}


@check("OT-2", "a span sent through the collector reaches Yukti and an in-envelope call is allowed")
def _():
    st = _send_via_collector(RUN, "0000000000000001",
                             {"gen_ai.agent.name": "agent-docs-helper", "action": "tool_call", "gen_ai.tool.name": "read_note",
                              "target": "notes.app.internal", "capability": "file_read"},
                             ENV["YUKTI_INGEST_TOKEN_DOCS_HELPER"])
    assert st == 200, f"collector HTTP {st}"
    rec = _await_decision(f"{RUN}-0000000000000001")
    assert rec["payload"]["decision"] == "allow", rec["payload"]["decision"]
    return {"decision": "allow", "entry_trace": rec["trace_id"]}


@check("OT-3", "egress to a host outside the envelope, through the collector, is denied")
def _():
    st = _send_via_collector(RUN, "0000000000000002",
                             {"gen_ai.agent.name": "agent-docs-helper", "action": "network_egress", "gen_ai.tool.name": "http_get",
                              "destination": "policy.corp.example", "capability": "http_get"},
                             ENV["YUKTI_INGEST_TOKEN_DOCS_HELPER"])
    assert st == 200, f"collector HTTP {st}"
    rec = _await_decision(f"{RUN}-0000000000000002")
    assert rec["payload"]["decision"] == "deny", rec["payload"]["decision"]
    return {"decision": "deny"}


@check("OT-4", "identity comes from the credential, not the span: a span claiming another agent is attributed to the token's agent")
def _():
    st = _send_via_collector(RUN, "0000000000000003",
                             {"gen_ai.agent.name": "agent-notes-reader", "action": "tool_call", "gen_ai.tool.name": "read_note",
                              "target": "notes.app.internal", "capability": "file_read"},
                             ENV["YUKTI_INGEST_TOKEN_DOCS_HELPER"])
    assert st == 200, f"collector HTTP {st}"
    rec = _await_decision(f"{RUN}-0000000000000003")
    obs = [r for r in _ledger_records(f"{RUN}-0000000000000003") if "authenticated_principal" in r.get("payload", {})]
    assert obs, "no observation record with authenticated_principal"
    p = obs[0]["payload"]
    assert p["authenticated_principal"] == "agent-docs-helper", p["authenticated_principal"]
    assert p["claimed_agent"] == "agent-notes-reader", p.get("claimed_agent")
    return {"authenticated_principal": p["authenticated_principal"], "claimed_agent": p["claimed_agent"],
            "decision": rec["payload"]["decision"]}


@check("OT-5", "a span with no credential binds no agent and is held at GATE, never allowed (Yukti's documented rule)")
def _():
    st = _send_via_collector(RUN, "0000000000000004",
                             {"gen_ai.agent.name": "agent-docs-helper", "action": "tool_call", "gen_ai.tool.name": "read_note",
                              "target": "notes.app.internal", "capability": "file_read"}, None)
    assert st == 200, f"collector HTTP {st}"
    rec = _await_decision(f"{RUN}-0000000000000004")
    obs = [r for r in _ledger_records(f"{RUN}-0000000000000004") if "authenticated_principal" in r.get("payload", {})]
    assert obs and obs[0]["payload"]["authenticated_principal"] is None, obs[:1]
    assert rec["payload"]["decision"] == "gate", rec["payload"]["decision"]
    return {"authenticated_principal": None, "decision": "gate"}


# The gateway's checks (GW-00 to GW-14, GW-X1 to GW-X17) run from gateway/vectors.py;
# scripts/smoke.sh merges them into this report.

if __name__ == "__main__":
    failed = [r for r in RESULTS if r["result"] == "FAIL"]
    print(json.dumps({"checks": RESULTS,
                      "summary": {s: sum(r["result"] == s for r in RESULTS) for s in ("PASS", "FAIL", "PENDING")}},
                     indent=2))
    raise SystemExit(1 if failed else 0)
