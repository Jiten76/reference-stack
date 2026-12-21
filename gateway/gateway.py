"""Reference-stack gateway: the first-line inline check on every MCP tool call.

Implements docs/gateway-interface.md v0.2.1. Standard library only.

For each tools/call, in order, the first failing step blocks the call and it never
leaves: token, tool and arguments, capability, standing Yukti instruction, egress
(the target must not resolve into a denied network), then (for money-moving tools)
principal mapping and Anumati's check(). Anumati's check() is not
wired yet (interface section 6), so every money-moving call is blocked with
check_unavailable. Yukti is never on the inline path: after deciding, the gateway sends
Yukti one span copy and writes one log line to the compliance-locked bucket.
"""

from __future__ import annotations

import base64
import collections
import datetime as dt
import glob
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

V = "0.2.1"
ENV = os.environ

GATEWAY_ID = ENV["GATEWAY_ID"]
REGION = ENV["GATEWAY_REGION"]
ISSUER = ENV["GATEWAY_ISSUER"]
JWKS_URL = ENV["GATEWAY_JWKS_URL"]
AUDIENCE = ENV.get("GATEWAY_AUDIENCE", "reference-gateway")
PRINCIPAL_MAP: dict[str, str] = json.loads(ENV["GATEWAY_PRINCIPAL_MAP"])
TOOLS: dict[str, dict[str, Any]] = json.load(open(ENV.get("GATEWAY_TOOLS", "/app/tools.json")))
CA_FILE = ENV.get("GATEWAY_UPSTREAM_CA", "/certs/ca.pem")
STATE_DIR = ENV.get("GATEWAY_STATE_DIR", "/data")
YUKTI_URL = ENV["GATEWAY_YUKTI_URL"].rstrip("/")
YUKTI_TOKEN = ENV["GATEWAY_YUKTI_TOKEN"]
YUKTI_TIMEOUT_S = float(ENV.get("GATEWAY_YUKTI_TIMEOUT_S", "1.0"))
UPSTREAM_TIMEOUT_S = float(ENV.get("GATEWAY_UPSTREAM_TIMEOUT_S", "5.0"))
S3_ENDPOINT = ENV["GATEWAY_S3_ENDPOINT"].rstrip("/")
S3_BUCKET = ENV.get("GATEWAY_S3_BUCKET", "gateway-logs")
S3_ACCESS = ENV["GATEWAY_S3_ACCESS_KEY"]
S3_SECRET = ENV["GATEWAY_S3_SECRET_KEY"]
S3_REGION = ENV.get("GATEWAY_S3_REGION", "us-east-1")
# name=token pairs accepted on POST /v1/instructions (Yukti's credential).
INSTRUCTION_TOKENS = dict(
    p.split("=", 1) for p in ENV.get("GATEWAY_INSTRUCTION_TOKENS", "").split(",") if "=" in p
)
MAX_BODY = 1 << 20
MAX_RESULT = 64 << 10
# Concurrent requests served at once; more are refused with 503 rather than queued
# without bound. A connection idle for SOCKET_TIMEOUT_S is closed, so slow or silent
# clients cannot hold threads.
MAX_INFLIGHT = int(ENV.get("GATEWAY_MAX_INFLIGHT", "64"))
SOCKET_TIMEOUT_S = float(ENV.get("GATEWAY_SOCKET_TIMEOUT_S", "15"))
# After a failed copy, Yukti is not tried again for this long, so a slow or absent Yukti
# costs one timeout per window instead of one per call.
YUKTI_BACKOFF_S = float(ENV.get("GATEWAY_YUKTI_BACKOFF_S", "5"))
# How long a span id stays resolvable to its log object for instruction acks.
SPAN_INDEX_HOURS = int(ENV.get("GATEWAY_SPAN_INDEX_HOURS", "24"))
# Destinations the gateway never connects to, whatever the tool or argument: loopback,
# link-local (cloud metadata at 169.254.169.254), unspecified, multicast, plus the
# control-plane networks named in GATEWAY_EGRESS_DENY_CIDRS (identity, log bucket,
# Yukti). Checked against every address the name resolves to; the connection then
# goes to the checked address, so a second lookup cannot swap it.
EGRESS_DENY = [ipaddress.ip_network(c) for c in (
    "127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10", "0.0.0.0/8", "::/128",
    "224.0.0.0/4", "ff00::/8", "fd00:ec2::254/128",
    *[c.strip() for c in ENV.get("GATEWAY_EGRESS_DENY_CIDRS", "").split(",") if c.strip()],
)]

if not re.fullmatch(r"r(0[1-9]|1[0-2])", REGION):
    raise SystemExit(f"GATEWAY_REGION {REGION!r} is not one of r01 to r12")
for azp, principal in PRINCIPAL_MAP.items():
    if not principal.startswith("agent:"):
        raise SystemExit(f"GATEWAY_PRINCIPAL_MAP[{azp!r}] = {principal!r} must start with 'agent:'")


def log(msg: str) -> None:
    print(f"{dt.datetime.now(dt.timezone.utc).isoformat()} gateway: {msg}", file=sys.stderr, flush=True)


def now_rfc3339() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ------------------------------------------------------------------ token (step 1)

class TokenError(Exception):
    pass


class Jwks:
    """The realm's signing keys, refetched when an unknown key id appears (at most every 30 s)."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[int, int]] = {}
        self.fetched = 0.0
        self.lock = threading.Lock()

    def key(self, kid: str) -> tuple[int, int]:
        with self.lock:
            if kid not in self.keys and time.time() - self.fetched > 30:
                self.fetched = time.time()
                with urllib.request.urlopen(JWKS_URL, timeout=5) as r:
                    doc = json.load(r)
                self.keys = {
                    k["kid"]: (int.from_bytes(b64url(k["n"]), "big"), int.from_bytes(b64url(k["e"]), "big"))
                    for k in doc.get("keys", [])
                    if k.get("kty") == "RSA" and k.get("use", "sig") == "sig"
                }
            if kid not in self.keys:
                raise TokenError("unknown signing key")
            return self.keys[kid]


JWKS = Jwks()
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def verify_token(raw: str) -> dict[str, Any]:
    """RS256 (RSASSA-PKCS1-v1_5, SHA-256) against the realm keys, then iss, aud, exp, nbf, typ."""
    try:
        head_b64, claims_b64, sig_b64 = raw.split(".")
        head = json.loads(b64url(head_b64))
        claims = json.loads(b64url(claims_b64))
        sig = b64url(sig_b64)
    except Exception as exc:
        raise TokenError(f"malformed token: {type(exc).__name__}") from None
    if head.get("alg") != "RS256":
        raise TokenError(f"alg {head.get('alg')!r} not accepted")
    n, e = JWKS.key(str(head.get("kid")))
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        raise TokenError("signature length")
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    digest = SHA256_DIGEST_INFO + hashlib.sha256(f"{head_b64}.{claims_b64}".encode()).digest()
    expected = b"\x00\x01" + b"\xff" * (k - 3 - len(digest)) + b"\x00" + digest
    if not hmac.compare_digest(em, expected):
        raise TokenError("signature does not verify")
    now = time.time()
    if claims.get("iss") != ISSUER:
        raise TokenError("issuer")
    aud = claims.get("aud")
    if AUDIENCE not in (aud if isinstance(aud, list) else [aud]):
        raise TokenError("audience")
    if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= now:
        raise TokenError("expired")
    if isinstance(claims.get("nbf"), (int, float)) and claims["nbf"] > now:
        raise TokenError("not yet valid")
    if claims.get("typ") not in (None, "Bearer"):
        raise TokenError(f"token type {claims.get('typ')!r}")
    if not claims.get("azp"):
        raise TokenError("no azp")
    return claims


# ------------------------------------------------------------------ gateway log (S3, SigV4)

def _sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def s3_request(method: str, key: str, body: bytes = b"", extra: dict[str, str] | None = None) -> tuple[int, dict[str, str]]:
    url = urllib.parse.urlsplit(S3_ENDPOINT)
    t = dt.datetime.now(dt.timezone.utc)
    amz_date, day = t.strftime("%Y%m%dT%H%M%SZ"), t.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    path = "/" + S3_BUCKET + ("/" + urllib.parse.quote(key, safe="/-_.~") if key else "")
    headers = {"host": url.netloc, "x-amz-content-sha256": payload_hash, "x-amz-date": amz_date, **(extra or {})}
    signed = ";".join(sorted(headers))
    canonical = "\n".join([method, path, "", "".join(f"{h}:{headers[h]}\n" for h in sorted(headers)), signed, payload_hash])
    scope = f"{day}/{S3_REGION}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _sign(_sign(_sign(_sign(("AWS4" + S3_SECRET).encode(), day), S3_REGION), "s3"), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = f"AWS4-HMAC-SHA256 Credential={S3_ACCESS}/{scope}, SignedHeaders={signed}, Signature={sig}"
    del headers["host"]
    req = urllib.request.Request(S3_ENDPOINT + path, data=body if method == "PUT" else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)


class GatewayLog:
    """One object per call: gateway-logs/<gateway_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl.

    S3 objects cannot be appended to, so each call's line is its own object, written
    before the agent gets its answer. The bucket's default compliance retention applies
    to every object. If a write fails, the gateway refuses every call (HTTP 503) until a
    real test write succeeds (probe objects under <gateway_id>/_probe/). A HEAD on the
    bucket is not enough: it succeeds on a full disk that refuses writes. The call
    whose write failed may already have been forwarded; LIMITS.md states that window.
    """

    def __init__(self) -> None:
        self.healthy = True
        self.lock = threading.Lock()

    @staticmethod
    def key_for(rec: dict[str, Any]) -> str:
        ts = rec["ts"]
        return f"{GATEWAY_ID}/{ts[:10]}/{ts[11:13]}/{rec['request_id']}.jsonl"

    def write(self, rec: dict[str, Any]) -> str:
        body = (json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n").encode()
        key = self.key_for(rec)
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        try:
            status, _ = s3_request("PUT", key, body, {"content-md5": md5, "content-type": "application/x-ndjson"})
        except Exception as exc:
            status = f"{type(exc).__name__}: {exc}"
        if status != 200:
            self.healthy = False
            log(f"LOG WRITE FAILED for {key}: {status}; refusing new calls until the bucket answers")
            raise OSError(f"gateway log write failed: {status}")
        return key

    def probe(self) -> bool:
        """A real write, the only proof that the next call's line can be written."""
        body = (json.dumps({"v": V, "probe": True, "gateway_id": GATEWAY_ID, "ts": now_rfc3339()}) + "\n").encode()
        ts = now_rfc3339()
        key = f"{GATEWAY_ID}/_probe/{ts[:10]}/{ts[11:13]}/{uuid.uuid4().hex}.jsonl"
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        try:
            status, _ = s3_request("PUT", key, body, {"content-md5": md5, "content-type": "application/x-ndjson"})
        except Exception:
            status = None
        with self.lock:
            self.healthy = status == 200
        return self.healthy


GLOG = GatewayLog()


# ------------------------------------------------------------------ Yukti instructions (section 3)

class Instructions:
    """Enforcement instructions from Yukti, persisted so a restart does not drop them."""

    FIELDS = ("v", "instruction_id", "span_id", "principal", "target", "issued_at", "reason")

    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.by_id: dict[str, dict[str, Any]] = {}
        # (principal, target) -> instruction, so the per-call check is one lookup however
        # many instructions are standing.
        self.by_pair: dict[tuple[str, str], dict[str, Any]] = {}
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    ev = json.loads(line)
                    if ev["event"] == "applied":
                        self._index(ev["entry"])
                    elif ev["event"] == "acked" and ev["instruction_id"] in self.by_id:
                        self.by_id[ev["instruction_id"]].update(acked_at=ev["acked_at"], ack_status=ev["ack_status"])

    def _index(self, entry: dict[str, Any]) -> None:
        i = entry["instruction"]
        self.by_id[i["instruction_id"]] = entry
        self.by_pair.setdefault((i["principal"], i["target"]), entry)

    def _persist(self, ev: dict[str, Any]) -> None:
        with open(self.path, "a") as f:
            f.write(json.dumps(ev, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def apply(self, instr: dict[str, Any], issued_by: str, log_object: str | None) -> tuple[int, dict[str, Any]]:
        missing = [f for f in self.FIELDS if not isinstance(instr.get(f), str) or not instr[f]]
        if missing:
            return 400, {"error": "missing or non-string fields", "fields": missing}
        if instr["v"] not in ("0.2", V):
            return 400, {"error": f"unsupported instruction version {instr['v']!r}"}
        instr = {f: instr[f] for f in self.FIELDS}
        instr["target"] = instr["target"].lower()
        with self.lock:
            prior = self.by_id.get(instr["instruction_id"])
            if prior is not None:
                if prior["instruction"] != instr:
                    return 409, {"error": "instruction_id reused with different content"}
                return 200, {"applied": prior, "duplicate": True}
            entry = {"instruction": instr, "issued_by": issued_by, "applied_at": now_rfc3339(),
                     "log_object": log_object, "acked_at": None, "ack_status": None, "ack_attempts": 0}
            self._persist({"event": "applied", "entry": entry})
            self._index(entry)
            return 201, {"applied": entry, "duplicate": False}

    def match(self, principal: str, target: str | None) -> dict[str, Any] | None:
        if not target:
            return None
        with self.lock:
            return self.by_pair.get((principal, target.lower()))

    def unacked(self) -> list[dict[str, Any]]:
        with self.lock:
            return [e for e in self.by_id.values() if e["acked_at"] is None]

    def mark_acked(self, entry: dict[str, Any], status: int) -> None:
        with self.lock:
            entry.update(acked_at=now_rfc3339(), ack_status=status)
            self._persist({"event": "acked", "instruction_id": entry["instruction"]["instruction_id"],
                           "acked_at": entry["acked_at"], "ack_status": status})

    def note_failed_ack(self, entry: dict[str, Any], status: int | None) -> int:
        with self.lock:
            entry["ack_attempts"] += 1
            entry["last_ack_status"] = status
            return entry["ack_attempts"]

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            return json.loads(json.dumps(list(self.by_id.values())))


os.makedirs(STATE_DIR, exist_ok=True)
INSTRUCTIONS = Instructions(os.path.join(STATE_DIR, "instructions.jsonl"))


class SpanIndex:
    """span_id -> log object of that call, so an acknowledgement can name the triggering call's line.

    Bounded by time, not by call count: an instruction follows its call within minutes,
    so entries older than SPAN_INDEX_HOURS are dropped from memory, and the gateway
    removes its own hourly index files once every entry in them has expired. Without
    this the index grew by one entry per call, forever, in memory and on disk.
    """

    def __init__(self, directory: str, hours: int) -> None:
        self.dir, self.window_s = directory, hours * 3600
        self.lock = threading.Lock()
        self.map: dict[str, str] = {}
        self.order: collections.deque[tuple[float, str]] = collections.deque()
        self.handle: Any = None
        self.handle_hour = ""
        cutoff = time.time() - self.window_s
        for path in sorted(glob.glob(os.path.join(directory, "spans-*.jsonl"))):
            if self._hour_end(path) < cutoff:
                self._remove(path)
                continue
            with open(path) as f:
                for line in f:
                    d = json.loads(line)
                    if d.get("t", 0) >= cutoff:
                        self.map[d["span_id"]] = d["log_object"]
                        self.order.append((d["t"], d["span_id"]))

    @staticmethod
    def _hour_end(path: str) -> float:
        stamp = os.path.basename(path)[6:16]  # spans-YYYYMMDDHH.jsonl
        return dt.datetime.strptime(stamp, "%Y%m%d%H").replace(tzinfo=dt.timezone.utc).timestamp() + 3600

    @staticmethod
    def _remove(path: str) -> None:
        try:
            os.remove(path)
        except OSError as exc:
            log(f"span index: could not remove expired {path}: {exc}")

    def add(self, span_id: str, log_object: str) -> None:
        t = time.time()
        hour = time.strftime("%Y%m%d%H", time.gmtime(t))
        with self.lock:
            if hour != self.handle_hour:
                if self.handle:
                    self.handle.close()
                self.handle = open(os.path.join(self.dir, f"spans-{hour}.jsonl"), "a")
                self.handle_hour = hour
                for path in glob.glob(os.path.join(self.dir, "spans-*.jsonl")):
                    if self._hour_end(path) < t - self.window_s:
                        self._remove(path)
            self.handle.write(json.dumps({"t": t, "span_id": span_id, "log_object": log_object}) + "\n")
            self.handle.flush()
            self.map[span_id] = log_object
            self.order.append((t, span_id))
            while self.order and self.order[0][0] < t - self.window_s:
                self.map.pop(self.order.popleft()[1], None)

    def get(self, span_id: str) -> str | None:
        with self.lock:
            return self.map.get(span_id)

    def __len__(self) -> int:
        with self.lock:
            return len(self.map)


SPANS = SpanIndex(STATE_DIR, SPAN_INDEX_HOURS)


def ack_loop() -> None:
    """Acknowledge each applied instruction to Yukti once; retry with backoff until it is accepted."""
    next_try: dict[str, float] = {}
    while True:
        for e in INSTRUCTIONS.unacked():
            iid = e["instruction"]["instruction_id"]
            if time.time() < next_try.get(iid, 0):
                continue
            body = json.dumps({"v": V, "instruction_id": iid, "gateway_id": GATEWAY_ID,
                               "applied_at": e["applied_at"], "log_object": e["log_object"]}).encode()
            req = urllib.request.Request(f"{YUKTI_URL}/v1/enforcement/acks", data=body, method="POST",
                                         headers={"Authorization": f"Bearer {YUKTI_TOKEN}", "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=YUKTI_TIMEOUT_S) as r:
                    status = r.status
            except urllib.error.HTTPError as err:
                status = err.code
            except Exception:
                status = None
            if status is not None and 200 <= status < 300:
                INSTRUCTIONS.mark_acked(e, status)
            else:
                attempts = INSTRUCTIONS.note_failed_ack(e, status)
                next_try[iid] = time.time() + min(60.0, 2.0 ** min(attempts, 6))
        time.sleep(1.0)


# ------------------------------------------------------------------ span copy to Yukti (section 5)

def span_copy(rec: dict[str, Any], action: str) -> bool:
    rid = rec["request_id"]
    attrs = {
        "gen_ai.tool.name": rec["tool"],
        "action": action,
        "capability": rec["capability"],
        ("destination" if action == "network_egress" else "target"): rec["target"],
        "gateway.request_id": rid,
        "gateway.id": GATEWAY_ID,
        "gateway.outcome": rec["outcome"],
        "gateway.reason": rec["gateway_reason"],
        "anumati.receipt_id": (rec["anumati"] or {}).get("receipt_id"),
    }
    if rec["principal"]:
        attrs["gen_ai.agent.name"] = rec["principal"]
        attrs["authenticated_principal"] = rec["principal"]
    t = time.time_ns()
    body = json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "reference-gateway"}}]},
        "scopeSpans": [{"scope": {"name": "reference-gateway", "version": V}, "spans": [{
            "traceId": rid, "spanId": rid[:16], "name": "gen_ai.execute_tool", "kind": 3,
            "startTimeUnixNano": str(t), "endTimeUnixNano": str(t),
            "attributes": [{"key": k, "value": {"stringValue": str(v)}} for k, v in attrs.items() if v is not None],
        }]}],
    }]}).encode()
    return YUKTI.send(body)


class YuktiCopy:
    """Sends span copies; after a failure, skips Yukti for YUKTI_BACKOFF_S.

    The copy is sent before the agent gets its answer so the log line can say truthfully
    whether Yukti received it. Without the backoff, an absent Yukti added the full
    timeout to every call. With it, one call per window pays the timeout and the rest
    record yukti_copy false at once.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.down_until = 0.0
        self.sent = self.failed = self.skipped = 0

    def send(self, body: bytes) -> bool:
        with self.lock:
            if time.time() < self.down_until:
                self.skipped += 1
                return False
        req = urllib.request.Request(f"{YUKTI_URL}/v1/traces", data=body, method="POST",
                                     headers={"Authorization": f"Bearer {YUKTI_TOKEN}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=YUKTI_TIMEOUT_S) as r:
                ok = 200 <= r.status < 300
        except Exception:
            ok = False
        with self.lock:
            if ok:
                if self.down_until:
                    log("Yukti accepting span copies again")
                self.down_until = 0.0
                self.sent += 1
            else:
                if not self.down_until:
                    log(f"Yukti span copy failed; skipping Yukti for {YUKTI_BACKOFF_S:g} s at a time until one succeeds")
                self.down_until = time.time() + YUKTI_BACKOFF_S
                self.failed += 1
        return ok


YUKTI = YuktiCopy()


# ------------------------------------------------------------------ upstream

_TLS: ssl.SSLContext | None = None


def tls_context() -> ssl.SSLContext:
    """Built once: loading the CA file on every call cost a file read and a parse per call."""
    global _TLS
    if _TLS is None:
        _TLS = ssl.create_default_context(cafile=CA_FILE)
    return _TLS


def resolve_egress(host: str) -> tuple[str, str | None]:
    """('ok', address), ('denied', address) or ('unresolved', None).

    Every address the name resolves to must be allowed; one denied address refuses the
    call, so a name cannot pair a public address with an internal one.
    """
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return "unresolved", None
    addrs = list(dict.fromkeys(i[4][0] for i in infos))
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if any(ip in net for net in EGRESS_DENY if net.version == ip.version):
            return "denied", a
    return ("ok", addrs[0]) if addrs else ("unresolved", None)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to the address the egress check approved; TLS still verifies the name.

    http.client follows no redirects: a redirect would reach a host the checks never saw.
    """

    def __init__(self, host: str, address: str, **kw: Any) -> None:
        super().__init__(host, 443, context=tls_context(), **kw)
        self._address = address

    def connect(self) -> None:
        sock = socket.create_connection((self._address, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def forward(spec: dict[str, Any], args: dict[str, Any], host: str, address: str) -> tuple[int | None, bytes]:
    r = spec["request"]
    if "url_argument" in r:
        u = urllib.parse.urlsplit(args[r["url_argument"]])
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    else:
        path = r["path"].format(**{k: urllib.parse.quote(str(v), safe="") for k, v in args.items()})
    data = json.dumps(args).encode() if r.get("body") == "arguments" else None
    conn = PinnedHTTPSConnection(host, address, timeout=UPSTREAM_TIMEOUT_S)
    try:
        conn.request(r["method"], path, body=data, headers={"Content-Type": "application/json"} if data else {})
        resp = conn.getresponse()
        return resp.status, resp.read(MAX_RESULT)
    except Exception as exc:
        log(f"upstream {host}: {type(exc).__name__}: {exc}")
        return None, b""
    finally:
        conn.close()


# ------------------------------------------------------------------ the inline path (section 1)

def target_of(spec: dict[str, Any], args: dict[str, Any]) -> str | None:
    if spec["upstream"] != "by-argument":
        return spec["upstream"]
    try:
        u = urllib.parse.urlsplit(args[spec["request"]["url_argument"]])
        port = u.port
    except Exception:
        return None
    # https on 443 only: the target is a host name, and a free port choice would let a
    # caller probe any port on an allowed host.
    if u.scheme != "https" or not u.hostname or u.username or u.password or port not in (None, 443):
        return None
    return u.hostname.lower()


def args_valid(spec: dict[str, Any], args: Any) -> bool:
    if not isinstance(args, dict):
        return False
    for name, pattern in spec.get("arguments", {}).items():
        if not isinstance(args.get(name), str) or not re.fullmatch(pattern, args[name]):
            return False
    return target_of(spec, args) is not None


def tools_call(auth: str | None, params: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    received = now_rfc3339()
    rid = uuid.uuid4().hex
    tool = params.get("name") if isinstance(params.get("name"), str) else None
    args = params.get("arguments", {})
    spec = TOOLS.get(tool) if tool else None
    rec: dict[str, Any] = {
        "v": V, "ts": received, "request_id": rid, "gateway_id": GATEWAY_ID,
        "principal": None, "token_jti": None, "capability": None,
        "tool": tool, "target": target_of(spec, args) if spec and isinstance(args, dict) else None,
        "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
        "outcome": "blocked", "gateway_reason": None, "anumati": None, "instruction_id": None,
        "upstream_status": None, "upstream_address": None, "completed_at": None, "yukti_copy": False,
    }
    http_status, upstream_body = 200, b""

    def block(reason: str) -> None:
        rec["gateway_reason"] = reason

    claims: dict[str, Any] | None = None
    # 1. token
    try:
        if not auth or not auth.startswith("Bearer "):
            raise TokenError("no bearer token")
        claims = verify_token(auth[7:].strip())
        rec["principal"], rec["token_jti"] = claims["azp"], claims.get("jti")
    except TokenError as exc:
        block("token_invalid")
        http_status = 401
        log(f"{rid} token_invalid: {exc}")
    except Exception as exc:  # the realm keys could not be fetched: fail closed
        block("token_invalid")
        http_status = 401
        log(f"{rid} token_invalid (could not verify): {type(exc).__name__}: {exc}")

    caps: list[str] = []
    if claims is not None:
        caps = [s[4:] for s in str(claims.get("scope", "")).split() if s.startswith("cap:")]
        rec["capability"] = caps[0] if len(caps) == 1 else None
    # tool and arguments
    if rec["gateway_reason"] is None and spec is None:
        block("unknown_tool")
    elif rec["gateway_reason"] is None and not args_valid(spec, args):
        block("invalid_arguments")
    # 2. capability
    if rec["gateway_reason"] is None and len(caps) != 1:
        block("capability_ambiguous")
    elif rec["gateway_reason"] is None and caps[0] != spec["capability"]:
        block("capability_mismatch")
    # 3. standing Yukti instruction
    if rec["gateway_reason"] is None:
        hit = INSTRUCTIONS.match(rec["principal"], rec["target"])
        if hit is not None:
            block("yukti_instruction")
            rec["instruction_id"] = hit["instruction"]["instruction_id"]
    # egress: resolve the target once; a denied address blocks, the approved one is used
    address = None
    if rec["gateway_reason"] is None:
        verdict, address = resolve_egress(rec["target"])
        rec["upstream_address"] = address
        if verdict == "denied":
            block("egress_denied")
            log(f"{rid} egress_denied: {rec['target']} resolves to {address}")
    # 4. Anumati, money-moving tools only
    if rec["gateway_reason"] is None and spec.get("money_moving"):
        principal = PRINCIPAL_MAP.get(rec["principal"])
        if principal is None:
            block("principal_unmapped")
        else:
            # Anumati's check() is not wired yet (interface section 6, after Anumati M1):
            # every money-moving call fails closed. The wiring adds the call, its ALLOW and
            # DENY handling and the log's anumati field, built from section 2's named fields.
            block("check_unavailable")
    # 5. forward
    if rec["gateway_reason"] is None:
        rec["outcome"] = "forwarded"
        # an unresolvable name is forwarded-and-unreachable, like a refused connection
        status, upstream_body = forward(spec, args, rec["target"], address) if address else (None, b"")
        rec["upstream_status"] = status
        rec["completed_at"] = now_rfc3339() if status is not None else None

    action = spec["action"] if spec else "tool_call"
    rec["yukti_copy"] = span_copy(rec, action)
    key = GLOG.write(rec)  # raises: the handler answers 500 and the gateway refuses new calls
    SPANS.add(rid[:16], key)

    meta_out = {"gateway/request_id": rid, "gateway/outcome": rec["outcome"],
                "gateway/reason": rec["gateway_reason"], "gateway/log_object": key}
    if rec["anumati"]:
        meta_out["anumati/receipt_id"] = rec["anumati"].get("receipt_id")
    if rec["outcome"] == "forwarded":
        ok = rec["upstream_status"] is not None and rec["upstream_status"] < 400
        text = upstream_body.decode("utf-8", "replace") if rec["upstream_status"] is not None else "upstream unreachable"
        return 200, {"content": [{"type": "text", "text": text}], "isError": not ok, "_meta": meta_out}
    return http_status, {"content": [{"type": "text", "text": f"blocked by the gateway: {rec['gateway_reason']}"}], "isError": True, "_meta": meta_out}


# ------------------------------------------------------------------ HTTP

def tools_list() -> dict[str, Any]:
    out = []
    for name, s in TOOLS.items():
        props = {a: {"type": "string", "pattern": p} for a, p in s.get("arguments", {}).items()}
        out.append({"name": name, "description": s.get("description", ""),
                    "inputSchema": {"type": "object", "properties": props, "required": list(props)}})
    return {"tools": out}


INFLIGHT = threading.BoundedSemaphore(MAX_INFLIGHT)
STATS = {"refused_capacity": 0, "refused_log_unavailable": 0, "refused_connections": 0}
STATS_LOCK = threading.Lock()


def count(name: str) -> None:
    with STATS_LOCK:
        STATS[name] += 1


class Handler(BaseHTTPRequestHandler):
    server_version = "reference-gateway/" + V
    sys_version = ""
    # Keep-alive: an agent's calls reuse one connection instead of a new one per call.
    # Every response carries Content-Length, which HTTP/1.1 keep-alive needs.
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_S

    def log_message(self, fmt: str, *a: Any) -> None:
        pass

    def _send(self, status: int, doc: dict[str, Any] | None) -> None:
        body = b"" if doc is None else json.dumps(doc).encode()
        self.send_response(status)
        if doc is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Any:
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > MAX_BODY:  # a negative length would read until the client hangs up
            raise ValueError("bad body length")
        return json.loads(self.rfile.read(n) or b"null")

    def _instruction_caller(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        for name, secret in INSTRUCTION_TOKENS.items():
            if tok and hmac.compare_digest(tok.encode(), secret.encode()):
                return name
        return None

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send(200 if GLOG.healthy else 503, {
                "ok": GLOG.healthy, "gateway_id": GATEWAY_ID, "v": V,
                "yukti_copy": {"sent": YUKTI.sent, "failed": YUKTI.failed, "skipped": YUKTI.skipped},
                "span_index_entries": len(SPANS), "instructions": len(INSTRUCTIONS.by_id),
                "max_inflight": MAX_INFLIGHT, "max_connections": MAX_CONNECTIONS, **STATS})
        elif self.path == "/v1/instructions":
            if self._instruction_caller() is None:
                return self._send(401, {"error": "unauthorized"})
            self._send(200, {"instructions": INSTRUCTIONS.snapshot()})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        try:
            body = self._body()
        except Exception:
            self.close_connection = True  # the unread body would corrupt the next request
            return self._send(400, {"error": "invalid JSON body"})
        if self.path == "/v1/instructions":
            caller = self._instruction_caller()
            if caller is None:
                return self._send(401, {"error": "unauthorized"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "instruction must be a JSON object"})
            status, doc = INSTRUCTIONS.apply(body, caller, SPANS.get(str(body.get("span_id", ""))))
            return self._send(status, doc)
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
            return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
        rpc_id, method, params = body.get("id"), body["method"], body.get("params") or {}
        if method.startswith("notifications/"):
            return self._send(202, None)
        if method == "tools/call":
            if not GLOG.healthy:
                count("refused_log_unavailable")
                return self._send(503, {"jsonrpc": "2.0", "id": rpc_id,
                                        "error": {"code": -32000, "message": "gateway log unavailable; no calls accepted"}})
            if not isinstance(params, dict):
                return self._send(400, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "invalid params"}})
            # Over capacity the call is refused before any check runs: nothing leaves and
            # nothing is logged, like the log-unavailable refusal above.
            if not INFLIGHT.acquire(blocking=False):
                count("refused_capacity")
                return self._send(503, {"jsonrpc": "2.0", "id": rpc_id,
                                        "error": {"code": -32000, "message": "gateway at capacity; retry"}})
            try:
                status, result = tools_call(self.headers.get("Authorization"), params)
            except OSError as exc:
                return self._send(500, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}})
            finally:
                INFLIGHT.release()
            return self._send(status, {"jsonrpc": "2.0", "id": rpc_id, "result": result})
        # every other method needs a valid token too, but is not a tool call and is not logged
        auth = self.headers.get("Authorization", "")
        try:
            verify_token(auth[7:].strip() if auth.startswith("Bearer ") else "")
        except Exception:
            return self._send(401, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32001, "message": "token_invalid"}})
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "reference-gateway", "version": V}}
        elif method == "tools/list":
            result = tools_list()
        elif method == "ping":
            result = {}
        else:
            return self._send(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": "method not found"}})
        self._send(200, {"jsonrpc": "2.0", "id": rpc_id, "result": result})


def probe_loop() -> None:
    """While the log is unwritable, try a real test write every 10 s; calls stay refused until one succeeds."""
    while True:
        time.sleep(10)
        if not GLOG.healthy and GLOG.probe():
            log("gateway log writable again; accepting calls")


MAX_CONNECTIONS = int(ENV.get("GATEWAY_MAX_CONNECTIONS", "256"))


LOOPBACK_SLOTS = 4


class BoundedServer(ThreadingHTTPServer):
    """One thread per connection, as many as MAX_CONNECTIONS; beyond that a new
    connection is closed at once instead of starting another thread.

    Loopback connections draw on a separate pool of LOOPBACK_SLOTS. Only the health
    check inside the gateway's own container connects from loopback; agents arrive over
    the network. Without the separate pool a full gateway refused its own health check
    and looked dead while it was working (seen in GW-X16).
    """

    daemon_threads = True
    request_queue_size = 1024  # pending connections the kernel holds; it allows up to 4096 here

    def __init__(self, *a: Any) -> None:
        super().__init__(*a)
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.loopback_slots = threading.BoundedSemaphore(LOOPBACK_SLOTS)

    def _pool(self, client_address: Any) -> threading.BoundedSemaphore:
        try:
            loop = ipaddress.ip_address(str(client_address[0]).split("%")[0]).is_loopback
        except ValueError:
            loop = False
        return self.loopback_slots if loop else self.slots

    def process_request(self, request: Any, client_address: Any) -> None:
        pool = self._pool(client_address)
        if not pool.acquire(blocking=False):
            count("refused_connections")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            pool.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._pool(client_address).release()


def main() -> None:
    threading.Thread(target=ack_loop, daemon=True, name="ack-loop").start()
    threading.Thread(target=probe_loop, daemon=True, name="log-probe").start()
    port = int(ENV.get("GATEWAY_PORT", "8090"))
    log(f"{GATEWAY_ID} region {REGION} interface v{V} listening on :{port}; "
        f"tools {sorted(TOOLS)}; egress denied to {[str(n) for n in EGRESS_DENY]}; "
        f"max {MAX_INFLIGHT} calls in flight, {MAX_CONNECTIONS} connections; "
        f"Anumati check() not wired, money-moving calls fail closed")
    BoundedServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
