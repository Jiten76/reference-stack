"""Reference-stack gateway: the first-line inline check on every MCP tool call.

Implements docs/gateway-interface.md v0.6. Standard library only.

For each tools/call, in order, the first failing step blocks the call and it never
leaves: token, tool and arguments, capability, active Yukti instruction, egress
(the target must not resolve into a denied network), data flow (v0.4: may this agent
send to this host, holding what it has read), then (for money-moving tools)
principal mapping and Anumati's check() (v0.5, section 8e): the gateway builds the payment
from the call, asks the region's decider, and forwards only on an allow for exactly that
payment. No decider, or no usable answer, blocks the call. Yukti is never on the inline path: after deciding, the gateway sends
Yukti one span copy and writes one log line to the compliance-locked bucket.

Process model (v0.2.2): `python gateway.py` is a small supervisor that starts
GATEWAY_PROCESSES worker processes and restarts any that exits. Each worker binds the
same port with SO_REUSEPORT, so the kernel spreads connections across them, and each
has its own gateway_id (<pool id>-a, -b, ...) and so its own log objects. One Python
process runs one thread at a time; the workers are how the gateway uses more than one
CPU. What the workers share on one host: the instruction file (under a file lock,
re-read whenever it grows, so an instruction applied by one worker blocks matching calls
at every worker from the moment it is acknowledged to the caller), and a small counter
file (health, refusals, Yukti backoff). Nothing per call is shared.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import functools
import datetime as dt
import faulthandler
import fcntl
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import mmap
import os
import random
import re
import select
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

V = "0.6"
# Instruction versions accepted on POST /v1/instructions.
# v0.4 leaves instructions, lifts and acknowledgements as v0.3 defined them.
INSTRUCTION_V = "0.3"
INSTRUCTION_VERSIONS = ("0.2", "0.2.1", "0.2.2", INSTRUCTION_V)
ENV = os.environ

# The pool: every worker process of one gateway shares the pool id and the region; each
# worker's own id is the pool id plus a letter (gw-r01-a, gw-r01-b, ...). With one
# process the only worker is <pool id>-a, the id the single-process gateway had.
POOL_ID = ENV["GATEWAY_POOL_ID"]
PROCESSES = int(ENV.get("GATEWAY_PROCESSES", "1"))
WORKER = int(ENV["GATEWAY_WORKER"]) if ENV.get("GATEWAY_WORKER") else None
SLOT = WORKER or 0
GATEWAY_ID = f"{POOL_ID}-{chr(ord('a') + SLOT)}"
POOL_STATS_PATH = ENV.get("GATEWAY_POOL_STATS", "/tmp/gateway-pool-stats.bin")
REGION = ENV["GATEWAY_REGION"]
ISSUER = ENV["GATEWAY_ISSUER"]
JWKS_URL = ENV["GATEWAY_JWKS_URL"]
AUDIENCE = ENV.get("GATEWAY_AUDIENCE", "reference-gateway")
PRINCIPAL_MAP: dict[str, str] = json.loads(ENV["GATEWAY_PRINCIPAL_MAP"])
# Anumati's decider for this region, and those standing by, comma separated (section 8e).
# Without a URL every payment is blocked.
ANUMATI_URL = ENV.get("GATEWAY_ANUMATI_URL", "").rstrip("/")
ANUMATI_TOKEN = ENV.get("GATEWAY_ANUMATI_TOKEN", "")
ANUMATI_TIMEOUT_S = float(ENV.get("GATEWAY_ANUMATI_TIMEOUT_S", "2.0"))
# agent principal -> the human whose money it spends. Anumati denies a wrong one.
PRINCIPAL_ACCOUNTS: dict[str, str] = json.loads(ENV.get("GATEWAY_PRINCIPAL_ACCOUNTS", "{}"))
POLICY_VERSION = ENV.get("GATEWAY_ANUMATI_POLICY", "p1")
with open(ENV.get("GATEWAY_TOOLS", "/app/tools.json")) as _f:
    TOOLS: dict[str, dict[str, Any]] = json.load(_f)
CA_FILE = ENV.get("GATEWAY_UPSTREAM_CA", "/certs/ca.pem")
# What the CAs took back: one current list (CRL, PEM) of every CA on the way to a server. Without a
# list that counts, no server does. Unset, nobody looks.
CRL_FILE = ENV.get("GATEWAY_UPSTREAM_CRL", "")
STATE_DIR = ENV.get("GATEWAY_STATE_DIR", "/data")
YUKTI_URL = ENV["GATEWAY_YUKTI_URL"].rstrip("/")
YUKTI_TOKEN = ENV["GATEWAY_YUKTI_TOKEN"]
YUKTI_TIMEOUT_S = float(ENV.get("GATEWAY_YUKTI_TIMEOUT_S", "1.0"))
UPSTREAM_TIMEOUT_S = float(ENV.get("GATEWAY_UPSTREAM_TIMEOUT_S", "5.0"))
# A payment leaves within this time of the question to Anumati, or not at all: only then can
# "the venue does not have it" ever be the last word.
PAYMENT_LEAVES_WITHIN_S = float(ENV.get("GATEWAY_PAYMENT_LEAVES_WITHIN_S", "10"))
S3_ENDPOINT = ENV["GATEWAY_S3_ENDPOINT"].rstrip("/")
S3_BUCKET = ENV.get("GATEWAY_S3_BUCKET", "gateway-logs")
S3_ACCESS = ENV["GATEWAY_S3_ACCESS_KEY"]
S3_SECRET = ENV["GATEWAY_S3_SECRET_KEY"]
S3_REGION = ENV.get("GATEWAY_S3_REGION", "us-east-1")
# name=token pairs accepted on POST /v1/instructions (Yukti's credential).
INSTRUCTION_TOKENS = dict(
    p.split("=", 1) for p in ENV.get("GATEWAY_INSTRUCTION_TOKENS", "").split(",") if "=" in p
)
# name=token pairs accepted on POST /v1/runs: the applications in which users type (section 8f).
# Never give one to an agent: whoever holds it says what the user asked for.
RUN_TOKENS = dict(p.split("=", 1) for p in ENV.get("GATEWAY_RUN_TOKENS", "").split(",") if "=" in p)
RUN_TTL_S = float(ENV.get("GATEWAY_RUN_TTL_S", "86400"))
if set(RUN_TOKENS.values()) & {"", *INSTRUCTION_TOKENS.values(), YUKTI_TOKEN, ANUMATI_TOKEN}:
    raise SystemExit("GATEWAY_RUN_TOKENS: each needs a token of its own")
#: agents whose payments leave only if the user asked for them (section 8h); * is every agent
ASKED_FOR = {a.strip() for a in ENV.get("GATEWAY_ASKED_FOR", "").split(",") if a.strip()}
#: who may pass on that a person confirmed one payment: never the agent, nor what passes on the user's words
CONFIRM_TOKENS = dict(p.split("=", 1) for p in ENV.get("GATEWAY_CONFIRM_TOKENS", "").split(",") if "=" in p)
CONFIRMED_FOR_S = float(ENV.get("GATEWAY_CONFIRMED_FOR_S", "900"))
if ASKED_FOR and not RUN_TOKENS:
    raise SystemExit("GATEWAY_ASKED_FOR needs GATEWAY_RUN_TOKENS: nobody could say what the user wrote")
if set(CONFIRM_TOKENS.values()) & {"", *RUN_TOKENS.values(), *INSTRUCTION_TOKENS.values(), YUKTI_TOKEN, ANUMATI_TOKEN}:
    raise SystemExit("GATEWAY_CONFIRM_TOKENS: each needs a token of its own")
MAX_BODY = 1 << 20
MAX_RESULT = 64 << 10
# Concurrent requests served at once; more are refused with 503 rather than queued
# without bound. A connection idle for SOCKET_TIMEOUT_S is closed, so slow or silent
# clients cannot hold threads.
MAX_INFLIGHT = int(ENV.get("GATEWAY_MAX_INFLIGHT", "64"))
SOCKET_TIMEOUT_S = float(ENV.get("GATEWAY_SOCKET_TIMEOUT_S", "15"))
# What one agent may take of that, so that a busy or hijacked one leaves room for the others:
# calls per minute over the whole pool (a tenth of them at once), and calls under way at one
# worker. GATEWAY_AGENT_LIMITS gives single agents another number: {"agent-x": 120}.
AGENT_CALLS_PER_MIN = int(ENV.get("GATEWAY_AGENT_CALLS_PER_MIN", "6000"))
AGENT_LIMITS: dict[str, int] = json.loads(ENV.get("GATEWAY_AGENT_LIMITS") or "{}")
AGENT_MAX_INFLIGHT = int(ENV.get("GATEWAY_AGENT_MAX_INFLIGHT") or max(1, MAX_INFLIGHT * 3 // 4))
# The realm's signing keys are read again after this long, so a key that the realm no longer
# has stops counting. If they cannot be read, the ones known count for KEYS_LAST_S and no longer.
KEYS_FRESH_S = float(ENV.get("GATEWAY_KEYS_FRESH_S", "30"))
KEYS_LAST_S = float(ENV.get("GATEWAY_KEYS_LAST_S", "600"))
KEYS_RETRY_S = 5.0
# Agents whose tokens must be tied to a key that the agent holds (RFC 9449, DPoP): * is every agent.
# A token that names a key needs its proof from anybody. OWN_URL is what agents call this gateway;
# a proof made for another address does not count here.
BOUND_TOKENS = {a.strip() for a in ENV.get("GATEWAY_BOUND_TOKENS", "").split(",") if a.strip()}
OWN_URL = ENV.get("GATEWAY_URL", "").rstrip("/")
PROOF_S = 30.0  # how old a proof may be; PROOF_AHEAD_S: how far the agent's clock may be ahead
PROOF_AHEAD_S = 5.0
# Whether the login server still counts a token is asked again after TOKEN_FRESH_S. While it does not
# answer, a token known to be good goes on for TOKEN_LASTS_S and no longer. Without a URL nobody asks.
INTROSPECT_URL = ENV.get("GATEWAY_INTROSPECT_URL", "")
INTROSPECT_SECRET = ENV.get("GATEWAY_INTROSPECT_SECRET", "")
TOKEN_FRESH_S = float(ENV.get("GATEWAY_TOKEN_FRESH_S", "5"))
TOKEN_LASTS_S = float(ENV.get("GATEWAY_TOKEN_LASTS_S", "30"))
# After a failed copy, Yukti is not tried again for this long, so a slow or absent Yukti
# costs one timeout per window instead of one per call.
YUKTI_BACKOFF_S = float(ENV.get("GATEWAY_YUKTI_BACKOFF_S", "5"))
# Pooled connections to the log bucket, Yukti and upstreams are reused only if idle for
# less than this: below the keep-alive timeouts of the servers in the stack (Yukti's is
# 5 s), so the server has not given up on them.
POOL_IDLE_S = float(ENV.get("GATEWAY_POOL_IDLE_S", "2"))
POOL_MAX_IDLE = int(ENV.get("GATEWAY_POOL_MAX_IDLE", "16"))
# Data-flow guard (v0.4), on unless set to off. The policy it decides by is copied from
# Yukti every GATEWAY_FLOW_POLL_S; if the copy is older than GATEWAY_FLOW_STALE_S, calls
# that send data out are refused until it is fresh again.
FLOW_GUARD = ENV.get("GATEWAY_FLOW_GUARD", "on")
FLOW_POLL_S = float(ENV.get("GATEWAY_FLOW_POLL_S", "1"))
FLOW_PAGE = 1000  # agents per request; Yukti judges nothing while it builds an answer
FLOW_STALE_S = float(ENV.get("GATEWAY_FLOW_STALE_S", "300"))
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

if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", POOL_ID):
    raise SystemExit(f"GATEWAY_POOL_ID {POOL_ID!r}: lowercase letters, digits and hyphens only")
if not 1 <= PROCESSES <= 26:
    raise SystemExit(f"GATEWAY_PROCESSES {PROCESSES} must be 1 to 26 (one letter per worker id)")
if WORKER is not None and not 0 <= WORKER < PROCESSES:
    raise SystemExit(f"GATEWAY_WORKER {WORKER} outside 0 to {PROCESSES - 1}")
if not re.fullmatch(r"r(0[1-9]|1[0-2])", REGION):
    raise SystemExit(f"GATEWAY_REGION {REGION!r} is not one of r01 to r12")
if AGENT_CALLS_PER_MIN < 1 or AGENT_MAX_INFLIGHT < 1:
    raise SystemExit("GATEWAY_AGENT_CALLS_PER_MIN and GATEWAY_AGENT_MAX_INFLIGHT must be at least 1")
if not isinstance(AGENT_LIMITS, dict) or any(type(n) is not int or n < 1 for n in AGENT_LIMITS.values()):
    raise SystemExit("GATEWAY_AGENT_LIMITS: agents, each with whole calls per minute, at least 1")
if not 0 < KEYS_FRESH_S <= KEYS_LAST_S < math.inf:
    raise SystemExit("GATEWAY_KEYS_FRESH_S must be above 0 and at most GATEWAY_KEYS_LAST_S")
if BOUND_TOKENS and not OWN_URL:
    raise SystemExit("GATEWAY_BOUND_TOKENS needs GATEWAY_URL: a proof names the address it is for")
if INTROSPECT_URL and not INTROSPECT_SECRET:
    raise SystemExit("GATEWAY_INTROSPECT_SECRET is needed with GATEWAY_INTROSPECT_URL")
if not 0 < TOKEN_FRESH_S <= TOKEN_LASTS_S < math.inf:
    raise SystemExit("GATEWAY_TOKEN_FRESH_S must be above 0 and at most GATEWAY_TOKEN_LASTS_S")
if FLOW_GUARD not in ("on", "off"):
    raise SystemExit(f"GATEWAY_FLOW_GUARD {FLOW_GUARD!r} must be on or off")
for _name, _t in TOOLS.items():
    if _t.get("resource") and _t.get("access") not in ("read", "write"):
        raise SystemExit(f"tool {_name!r} names a resource, so its access must be read or write")
    if _t.get("money_moving"):
        _p = _t.get("payment") or {}
        _named = {*_p.get("from", {}).values(), *_p.get("amount_minor", ())}
        # an argument the payment does not carry would reach the venue unjudged
        if not _p.get("idempotency_field") or not _p.get("amount_minor") or _named != set(_t["arguments"]) or _t["upstream"] == "by-argument":
            raise SystemExit(f"tool {_name!r} moves money: its payment must name every argument, and one fixed venue")
        # for how long the venue is known to take two payments with one id as one; without it none is sent twice
        if type(_p.get("same_id_is_one_payment_s", 0)) is not int or not 0 <= _p.get("same_id_is_one_payment_s", 0) <= 90 * 86400:
            raise SystemExit(f"tool {_name!r}: same_id_is_one_payment_s must be whole seconds, at most 90 days")
        _l = _p.get("lookup")
        if _l is not None:
            if set(_l) != {"path", "list", "reference", "fields", "final_after_s"} or "{id}" not in _l["path"]:
                raise SystemExit(f"tool {_name!r}: a lookup needs path with {{id}}, list, reference, fields and final_after_s, and nothing else")
            if set(_l["fields"]) != set(_t["arguments"]):  # an argument left out could differ at the venue unseen
                raise SystemExit(f"tool {_name!r}: the lookup must say where the venue keeps every argument")
            if type(_l["final_after_s"]) is not int or _l["final_after_s"] < PAYMENT_LEAVES_WITHIN_S + 5:
                raise SystemExit(f"tool {_name!r}: final_after_s must be at least 5 s more than GATEWAY_PAYMENT_LEAVES_WITHIN_S")
            if _p.get("same_id_is_one_payment_s"):  # it may be sent again for that long, so nothing is final before
                raise SystemExit(f"tool {_name!r}: a payment that may be sent again needs no lookup")
        if type(_p.get("permission_is_the_request", False)) is not bool:
            raise SystemExit(f"tool {_name!r}: permission_is_the_request must be true or false")
    if "origin" in _t:
        _o = _t["origin"]
        _roles = [a for r in ("places", "decides", "own_words", "text", "numbers", "money", "ignored") for a in _o.get(r, ())]
        if set(_o) - {"asked_by", "kept", "places", "decides", "own_words", "text", "numbers", "money", "ignored"}:
            raise SystemExit(f"tool {_name!r}: origin has a key nobody knows")
        # an argument that nobody described would pass unseen
        if _o.get("asked_by") and sorted(_roles) != sorted(_t["arguments"]):
            raise SystemExit(f"tool {_name!r}: origin must name every argument once")
if ANUMATI_URL and not ANUMATI_TOKEN:
    raise SystemExit("GATEWAY_ANUMATI_TOKEN is needed with GATEWAY_ANUMATI_URL")
for azp, principal in PRINCIPAL_MAP.items():
    if not principal.startswith("agent:"):
        raise SystemExit(f"GATEWAY_PRINCIPAL_MAP[{azp!r}] = {principal!r} must start with 'agent:'")


def log(msg: str) -> None:
    print(f"{dt.datetime.now(dt.timezone.utc).isoformat()} gateway: {msg}", file=sys.stderr, flush=True)


def now_rfc3339() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


# RFC 3339 in UTC with a Z, as issued_at and expires_at are written (fraction optional,
# up to microseconds).
_TIME_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?Z")


def parse_time(s: Any) -> float | None:
    """Seconds since the epoch for an RFC 3339 UTC time, or None if it is not one."""
    m = _TIME_RE.fullmatch(s) if isinstance(s, str) else None
    if m is None:
        return None
    y, mo, d, h, mi, se, frac = m.groups()
    try:
        t = dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(se),
                        int((frac or "0").ljust(6, "0")), tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    return t.timestamp()


def b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ------------------------------------------------------------------ pool counters (shared by the workers)

class PoolStats:
    """Counters shared by the workers of one pool, in a small file every worker maps.

    One slot per worker; each worker writes only its own slot, so workers never contend
    for a lock. The supervisor writes a slot's restart count. /healthz sums the slots and
    reports each, so the answer is the pool's whichever worker serves it. The header
    holds the pool-wide Yukti backoff deadline, so an absent Yukti costs one timeout per
    window for the whole pool, not one per worker. Without a path (unit tests, a module
    import) the counters live in this process's memory only.
    """

    HEADER = ("processes", "unused")
    FIELDS = ("pid", "started_at", "heartbeat", "healthy", "restarts", "calls",
              "refused_capacity", "log_write_retries", "refused_log_unavailable", "refused_connections",
              "connections_open", "connections_peak", "yukti_sent", "yukti_failed", "yukti_skipped", "unwritten",
              "refused_agent_limit")

    def __init__(self, path: str | None, processes: int, create: bool = False) -> None:
        self.processes = processes
        size = 8 * (len(self.HEADER) + processes * len(self.FIELDS))
        if path is None:
            self.mm = mmap.mmap(-1, size)
        else:
            if create:
                with open(path, "wb") as f:
                    f.write(b"\0" * size)
            fd = os.open(path, os.O_RDWR)
            try:
                self.mm = mmap.mmap(fd, size)
            finally:
                os.close(fd)
        self.lock = threading.Lock()
        self._hidx = {n: i for i, n in enumerate(self.HEADER)}
        self._fidx = {n: i for i, n in enumerate(self.FIELDS)}
        if create or path is None:
            self.set_header("processes", processes)

    def _off(self, slot: int, field: str) -> int:
        return 8 * (len(self.HEADER) + slot * len(self.FIELDS) + self._fidx[field])

    def get(self, slot: int, field: str) -> float:
        return struct.unpack_from("d", self.mm, self._off(slot, field))[0]

    def set(self, slot: int, field: str, value: float) -> None:
        struct.pack_into("d", self.mm, self._off(slot, field), float(value))

    def add(self, slot: int, field: str, delta: float = 1) -> float:
        with self.lock:
            v = self.get(slot, field) + delta
            self.set(slot, field, v)
            return v

    def header(self, name: str) -> float:
        return struct.unpack_from("d", self.mm, 8 * self._hidx[name])[0]

    def set_header(self, name: str, value: float) -> None:
        struct.pack_into("d", self.mm, 8 * self._hidx[name], float(value))

    def slots(self) -> list[dict[str, float]]:
        return [{f: self.get(i, f) for f in self.FIELDS} for i in range(self.processes)]


POOL = PoolStats(POOL_STATS_PATH if WORKER is not None else None, PROCESSES)


def count(name: str) -> None:
    POOL.add(SLOT, name)


# ------------------------------------------------------------------ what one agent may take

class TooMany(Exception):
    """This agent has used up its share; the others have not. retry_after is in whole seconds."""

    def __init__(self, why: str, retry_after: int) -> None:
        super().__init__(why)
        self.retry_after = retry_after


class AgentShares:
    """How much each agent has left, in a small file that every worker of the pool maps.

    One slot for each agent of the principal map or with a limit of its own. The realm's other
    clients are spread over OTHERS slots by their name, so the file never grows; two of them may
    have to share one. A slot holds the calls left and when that was; they
    fill up at the agent's rate to a tenth of a minute's worth. The file is locked while a slot
    changes, so an agent gets no more by spreading its calls over the workers. Time is the
    computer's monotonic clock: it is one for all processes and cannot be set back.
    """

    OTHERS = 4096

    def __init__(self, path: str | None, create: bool = False) -> None:
        known = sorted({*PRINCIPAL_MAP, *AGENT_LIMITS})
        self.slot = {a: self.OTHERS + i for i, a in enumerate(known)}
        self.rate = [AGENT_CALLS_PER_MIN] * self.OTHERS + [AGENT_LIMITS.get(a, AGENT_CALLS_PER_MIN) for a in known]
        size = 16 * len(self.rate)
        self.fd = None
        if path is None:
            self.mm = mmap.mmap(-1, size)
        else:
            self.fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
            if create:
                os.ftruncate(self.fd, 0)
            os.ftruncate(self.fd, size)  # what is new reads as zero
            self.mm = mmap.mmap(self.fd, size)
        self.lock = threading.Lock()
        self.under_way = [0] * len(self.rate)
        self.told = [-60.0] * len(self.rate)
        self.mine = threading.local()

    def enter(self, agent: str) -> None:
        """Takes one call of this agent's share, or raises TooMany. leave() must follow."""
        i, why, wait = self.slot.get(agent, -1), "", 1
        if i < 0:
            i = int.from_bytes(hashlib.sha256(agent.encode()).digest()[:8], "big") % self.OTHERS
        with self.lock:
            now = time.monotonic()
            if self.under_way[i] >= AGENT_MAX_INFLIGHT:
                why = f"{AGENT_MAX_INFLIGHT} calls of this agent are under way"
            else:
                if self.fd is not None:
                    fcntl.flock(self.fd, fcntl.LOCK_EX)
                try:
                    most = max(1.0, self.rate[i] / 10)
                    left, at = struct.unpack_from("dd", self.mm, 16 * i)
                    left = most if at == 0 else min(most, left + max(0.0, now - at) * self.rate[i] / 60)
                    if left >= 1:
                        left -= 1
                    else:
                        why, wait = f"more than {self.rate[i]} calls a minute", math.ceil((1 - left) * 60 / self.rate[i])
                    struct.pack_into("dd", self.mm, 16 * i, left, max(now, at))
                finally:
                    if self.fd is not None:
                        fcntl.flock(self.fd, fcntl.LOCK_UN)
            if not why:
                self.under_way[i] += 1
                self.mine.slot = i
                return
            tell, self.told[i] = now - self.told[i] >= 60, now if now - self.told[i] >= 60 else self.told[i]
        if tell:  # once a minute; each refused call is only counted
            log(f"calls of {agent!r} refused: {why}")
        raise TooMany(why, wait)

    def leave(self) -> None:
        i, self.mine.slot = getattr(self.mine, "slot", None), None
        if i is not None:
            with self.lock:
                self.under_way[i] -= 1


SHARES = AgentShares(POOL_STATS_PATH + ".agents" if WORKER is not None else None)


# ------------------------------------------------------------------ reused connections

class ConnPool:
    """Idle keep-alive connections, per destination, reused by the next call.

    Each call takes a connection for itself and returns it only if the response was
    read to the end and the server did not ask to close. Before reuse a connection must
    have been idle under POOL_IDLE_S and must have nothing to read: a server that closed
    an idle connection has sent end-of-file, which shows as readable. Opening a new
    connection per call cost a TCP setup (and for upstreams a TLS handshake) every call.
    """

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.idle: dict[Any, list[tuple[http.client.HTTPConnection, float]]] = {}
        self.opened = 0
        self.reused = 0
        self.swept = time.monotonic()

    @staticmethod
    def usable(conn: http.client.HTTPConnection) -> bool:
        sock = conn.sock
        if sock is None:
            return False
        try:
            if isinstance(sock, ssl.SSLSocket) and sock.pending():
                return False
            readable, _, _ = select.select([sock], [], [], 0)
        except (OSError, ValueError):
            return False
        return not readable

    def take(self, key: Any, make: Any) -> tuple[http.client.HTTPConnection, bool]:
        now = time.monotonic()
        old: list[http.client.HTTPConnection] = []
        with self.lock:  # a destination that nobody asks for again keeps nothing open
            if now - self.swept > 30:
                self.swept = now
                for k in [k for k, stack in self.idle.items() if all(now - since >= POOL_IDLE_S for _, since in stack)]:
                    old += [c for c, _ in self.idle.pop(k)]
        for c in old:
            c.close()
        while True:
            with self.lock:
                stack = self.idle.get(key)
                item = stack.pop() if stack else None
            if item is None:
                break
            conn, since = item
            if now - since < POOL_IDLE_S and self.usable(conn):
                with self.lock:
                    self.reused += 1
                return conn, True
            conn.close()
        with self.lock:
            self.opened += 1
        return make(), False

    def give(self, key: Any, conn: http.client.HTTPConnection, resp: http.client.HTTPResponse | None) -> None:
        if resp is None or not resp.isclosed() or resp.will_close or conn.sock is None:
            conn.close()
            return
        with self.lock:
            stack = self.idle.setdefault(key, [])
            if len(stack) < POOL_MAX_IDLE:
                stack.append((conn, time.monotonic()))
                return
        conn.close()


CONNS = ConnPool()
STALE = (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError)


# ------------------------------------------------------------------ token (step 1)

class TokenError(Exception):
    pass


class Jwks:
    """The realm's signing keys, read again every KEYS_FRESH_S and when an unknown key id
    appears (at most every KEYS_RETRY_S). Until 2027-01-01 only an unknown key id made the
    gateway look, so a key taken out of the realm went on counting."""

    def __init__(self) -> None:
        self.keys: dict[str, tuple[int, int]] = {}
        self.fetched = self.tried = -math.inf  # on the monotonic clock
        self.lock = threading.Lock()

    def key(self, kid: str) -> tuple[int, int]:
        if kid not in self.keys or time.monotonic() - self.fetched > KEYS_LAST_S:
            with self.lock:  # nothing to go on without an answer
                if kid not in self.keys or time.monotonic() - self.fetched > KEYS_LAST_S:
                    self.refresh()
        elif time.monotonic() - self.fetched > KEYS_FRESH_S and self.lock.acquire(blocking=False):
            try:  # one call looks; the others go on with the keys known
                self.refresh()
            finally:
                self.lock.release()
        if time.monotonic() - self.fetched > KEYS_LAST_S:
            raise TokenError("the realm's signing keys could not be read")
        found = self.keys.get(kid)
        if found is None:
            raise TokenError("unknown signing key")
        return found

    def refresh(self) -> None:
        if time.monotonic() - self.tried < KEYS_RETRY_S:
            return
        self.tried = time.monotonic()
        try:
            with urllib.request.urlopen(JWKS_URL, timeout=5) as r:
                doc = json.load(r)
            keys = {
                k["kid"]: (int.from_bytes(b64url(k["n"]), "big"), int.from_bytes(b64url(k["e"]), "big"))
                for k in doc["keys"]
                if k.get("kty") == "RSA" and k.get("use", "sig") == "sig"
            }
            if not keys:
                raise ValueError("no signing key in the answer")
        except Exception as exc:  # the keys known go on counting, for KEYS_LAST_S
            return log(f"the realm's signing keys could not be read: {type(exc).__name__}: {exc}")
        self.keys, self.fetched = keys, self.tried

JWKS = Jwks()
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def check_rs256(n: int, e: int, text: str, sig: bytes) -> None:
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        raise TokenError("signature length")
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    digest = SHA256_DIGEST_INFO + hashlib.sha256(text.encode()).digest()
    if not hmac.compare_digest(em, b"\x00\x01" + b"\xff" * (k - 3 - len(digest)) + b"\x00" + digest):
        raise TokenError("signature does not verify")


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
    check_rs256(*JWKS.key(str(head.get("kid"))), f"{head_b64}.{claims_b64}", sig)
    now = time.time()
    if claims.get("iss") != ISSUER:
        raise TokenError("issuer")
    aud = claims.get("aud")
    if AUDIENCE not in (aud if isinstance(aud, list) else [aud]):
        raise TokenError("audience")
    # Python reads NaN, Infinity and 1e999 in JSON, and no time is ever past those
    for name in ("exp", "nbf"):
        if name in claims and (type(claims[name]) not in (int, float) or not math.isfinite(claims[name])):
            raise TokenError(f"{name} is not a time")
    if claims.get("exp", 0) <= now:
        raise TokenError("expired")
    if claims.get("nbf", 0) > now:
        raise TokenError("not yet valid")
    if claims.get("typ") not in (None, "Bearer", "DPoP"):
        raise TokenError(f"token type {claims.get('typ')!r}")
    if not claims.get("azp"):
        raise TokenError("no azp")
    return claims


class Proofs:
    """The agent's proof, with every call, that it holds the key its token is tied to (RFC 9449).

    A token alone is then worth nothing to a thief. A proof is good for one call: its id is kept in
    a small file that every worker maps, for as long as the proof could be used. The file has room for
    WAYS proofs in each of SETS places; where a place is full, the proof is refused, never forgotten.
    A fresh file remembers nothing, so proofs made before it do not count.
    """

    SETS, WAYS, ENTRY, HEAD = 16384, 16, struct.Struct("16sd"), struct.Struct("d")

    def __init__(self, path: str | None, create: bool = False) -> None:
        size = self.HEAD.size + self.SETS * self.WAYS * self.ENTRY.size
        self.fd = None
        if path is None:
            self.mm = mmap.mmap(-1, size)
        else:
            self.fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
            if create:
                os.ftruncate(self.fd, 0)
            os.ftruncate(self.fd, size)
            self.mm = mmap.mmap(self.fd, size)
        if path is None or create:
            self.HEAD.pack_into(self.mm, 0, time.time())
        self.lock = threading.Lock()

    def check(self, claims: dict[str, Any], scheme: str, raw: str, proofs: list[str], path: str) -> None:
        """Raises TokenError unless whoever calls may use this token."""
        cnf = claims.get("cnf")
        if cnf is None:
            if "*" in BOUND_TOKENS or claims["azp"] in BOUND_TOKENS:
                raise TokenError("this agent's tokens must be tied to a key")
            if scheme != "Bearer" or claims.get("typ") == "DPoP":
                raise TokenError("a token without a key is a bearer token")
            return
        # a token that is tied to something this gateway cannot check is not a token for everybody
        if not isinstance(cnf, dict) or set(cnf) != {"jkt"} or not isinstance(cnf["jkt"], str) or not OWN_URL:
            raise TokenError("tied to something that is not checked here")
        if scheme != "DPoP" or len(proofs) != 1:
            raise TokenError("no proof of the key")
        try:
            head_b64, body_b64, sig_b64 = proofs[0].split(".")
            head, body, sig = json.loads(b64url(head_b64)), json.loads(b64url(body_b64)), b64url(sig_b64)
            jwk = head["jwk"]
            if head["typ"] != "dpop+jwt" or head["alg"] != "RS256" or jwk["kty"] != "RSA" or jwk["e"] != "AQAB" or set(jwk) & {"d", "p", "q", "k"}:
                raise ValueError("not a proof this gateway reads")
            n = int.from_bytes(b64url(jwk["n"]), "big")
            if not 2048 <= n.bit_length() <= 4096:
                raise ValueError("key length")
            jti, made, ath = str(body["jti"]), body["iat"], body["ath"]
            for_this = body["htm"] == "POST" and body["htu"] == OWN_URL + path
        except Exception as exc:
            raise TokenError(f"malformed proof: {type(exc).__name__}: {str(exc)[:80]}") from None
        thumb = hashlib.sha256(json.dumps({"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}, separators=(",", ":")).encode()).digest()
        if not hmac.compare_digest(base64.urlsafe_b64encode(thumb).rstrip(b"="), cnf["jkt"].encode()):
            raise TokenError("the proof is of another key")
        check_rs256(n, 65537, f"{head_b64}.{body_b64}", sig)
        if not for_this:
            raise TokenError("the proof is for another address")
        if ath != base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest()).rstrip(b"=").decode():
            raise TokenError("the proof is for another token")
        now = time.time()
        if type(made) not in (int, float) or not now - PROOF_S <= made <= now + PROOF_AHEAD_S:
            raise TokenError("the proof is not of now")
        self._once(hashlib.sha256(thumb + jti.encode("utf-8", "surrogatepass")).digest()[:16], made, now)

    def _once(self, name: bytes, made: float, now: float) -> None:
        at = self.HEAD.size + int.from_bytes(name[:4], "big") % self.SETS * self.WAYS * self.ENTRY.size
        with self.lock:
            if self.fd is not None:
                fcntl.flock(self.fd, fcntl.LOCK_EX)
            try:
                if made <= self.HEAD.unpack_from(self.mm, 0)[0]:
                    raise TokenError("the proof is from before this gateway started")
                free = None
                for i in range(self.WAYS):
                    had, until = self.ENTRY.unpack_from(self.mm, at + i * self.ENTRY.size)
                    if until < now:
                        free = i
                    elif had == name:
                        raise TokenError("the proof was used before")
                if free is None:
                    raise TokenError("too many proofs at once")
                self.ENTRY.pack_into(self.mm, at + free * self.ENTRY.size, name, made + PROOF_S)
            finally:
                if self.fd is not None:
                    fcntl.flock(self.fd, fcntl.LOCK_UN)


PROOFS = Proofs(POOL_STATS_PATH + ".proofs" if WORKER is not None else None)


class LiveTokens:
    """Whether the login server still counts a token: an agent that was switched off, and a token that
    was taken back, stop within TOKEN_FRESH_S and the time of one question. Until 2027-01-01 such a
    token went on until it expired, up to 5 minutes."""

    def __init__(self) -> None:
        self.known: dict[bytes, list[Any]] = {}  # asked when (monotonic), the answer, expiry, its lock
        self.lock = threading.Lock()
        self.away_until = -math.inf
        u = urllib.parse.urlsplit(INTROSPECT_URL)
        self.host, self.port, self.path = u.hostname, u.port or 80, u.path
        self.login = "Basic " + base64.b64encode(f"{AUDIENCE}:{INTROSPECT_SECRET}".encode()).decode()

    def check(self, raw: str, claims: dict[str, Any]) -> None:
        name = hashlib.sha256(raw.encode()).digest()
        with self.lock:
            e = self.known.get(name)
            if e is None:
                if len(self.known) >= 10_000:  # expired ones are refused before they get here
                    now = time.time()
                    self.known = {k: v for k, v in self.known.items() if v[2] > now}
                e = self.known[name] = [-math.inf, False, claims.get("exp", 0), threading.Lock()]
        age = time.monotonic() - e[0]
        if age > TOKEN_FRESH_S:
            # one call asks. The others wait for it, unless the last answer was good and not long ago
            if e[3].acquire(blocking=not (e[1] and age <= 2 * TOKEN_FRESH_S)):
                try:
                    if time.monotonic() - e[0] > TOKEN_FRESH_S:
                        self._ask(raw, e)
                finally:
                    e[3].release()
        if time.monotonic() - e[0] > TOKEN_LASTS_S:
            raise TokenError("the login server does not say whether this token still counts")
        if not e[1]:
            raise TokenError("the login server does not count this token any more")

    def _ask(self, raw: str, e: list[Any]) -> None:
        begun = time.monotonic()
        if begun < self.away_until:
            return
        conn, _ = CONNS.take(("login", self.host, self.port), lambda: http.client.HTTPConnection(self.host or "", self.port, timeout=2))
        resp = None
        try:
            conn.request("POST", self.path, body=urllib.parse.urlencode({"token": raw}), headers={
                "Authorization": self.login, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
            resp = conn.getresponse()
            doc = json.loads(resp.read())
            if resp.status != 200 or type(doc.get("active")) is not bool:
                raise ValueError(f"HTTP {resp.status}")
            e[1], e[0] = doc["active"], begun
        except Exception as exc:  # the last answer goes on counting, for TOKEN_LASTS_S
            conn.close()
            resp = None
            self.away_until = time.monotonic() + 1
            log(f"the login server was not asked about a token: {type(exc).__name__}: {exc}")
        finally:
            if resp is not None:
                CONNS.give(("login", self.host, self.port), conn, resp)


LIVE = LiveTokens() if INTROSPECT_URL else None


def caller_of(auth: str | None, proofs: list[str], path: str = "/mcp") -> dict[str, Any]:
    """Whose call this is: a token of the realm, used by whoever may use it, that still counts."""
    scheme, _, raw = (auth or "").partition(" ")
    raw = raw.strip()
    if scheme not in ("Bearer", "DPoP") or not raw:
        raise TokenError("no token")
    claims = verify_token(raw)
    PROOFS.check(claims, scheme, raw, proofs, path)
    if LIVE is not None:
        LIVE.check(raw, claims)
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
    headers["content-length"] = str(len(body)) if method == "PUT" else "0"
    key_ = ("s3", url.netloc)
    for attempt in (1, 2):
        conn, reused = CONNS.take(key_, lambda: http.client.HTTPConnection(url.hostname, url.port or 80, timeout=5))
        resp = None
        try:
            conn.request(method, path, body=body if method == "PUT" else None, headers=headers)
            resp = conn.getresponse()
            resp.read()
            return resp.status, dict(resp.getheaders())
        except STALE:
            # Only a reused connection is retried, once, on a fresh one: the server closed
            # it between the idle check and the request. The same key and bytes go again;
            # a write that did land the first time leaves an identical second version.
            conn.close()
            resp = None
            if attempt == 2 or not reused:
                raise
        except Exception:
            conn.close()
            resp = None
            raise
        finally:
            if resp is not None:
                CONNS.give(key_, conn, resp)
    raise AssertionError("unreachable")


# The principal folder of a log key: the token's azp when it is a safe name, else _none
# (no principal, e.g. no valid token) or _other (an azp that is not a safe name). The
# reserved names start with "_", which no safe name does, so they cannot collide.
PRINCIPAL_SEGMENT_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def principal_segment(principal: Any) -> str:
    if principal is None:
        return "_none"
    return principal if isinstance(principal, str) and PRINCIPAL_SEGMENT_RE.fullmatch(principal) else "_other"


HOST_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


def canonical_host(host: str) -> str | None:
    """The one form of a host name or address, or None when it is neither.

    A name has many spellings (full-width letters, invisible characters, other dots, a
    dot at the end) that the resolver and TLS read as the same host. A block, the data
    flow list, the log and Yukti compare text, so the call must carry one form from the
    start, and the same form is what gets resolved. The mapping is the resolver's own
    (the idna codec), so what is compared is what is connected to.
    """
    if len(host) > 1024:  # the codec is slow on long labels, and no name is this long
        return None
    if ":" in host:
        host = host.lower()
    else:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:  # an empty or over-long label, or a character no name may hold
            return None
        host = host.removesuffix(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if "%" in host:  # an address on one of this machine's own links
            return None
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    labels = host.split(".")
    if len(host) > 253 or not all(HOST_LABEL.fullmatch(x) for x in labels):
        return None
    # Resolvers read 2130706433, 0x7f.1 and 0177.0.0.1 as addresses. No real name ends
    # in a number, so only the plain dotted form above is taken.
    if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]):
        return None
    return host


def block_key(target: str) -> str:
    """What a block and a call are matched on: the host's one form."""
    return canonical_host(target) or target.lower()


def target_segment(target: Any) -> str:
    """First 16 hex of SHA-256 of the lowercased target, or _none when there is none."""
    if target is None:
        return "_none"
    return hashlib.sha256(str(target).lower().encode("utf-8")).hexdigest()[:16]


class GatewayLog:
    """One object per call:
    gateway-logs/<gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl.

    The principal and target folders (v0.3) let a reader list one pair's calls in an
    hour without listing every call of the pool. The gateway writes only under its own
    gateway-id folder, so a listing of the bucket root finds the pool's workers.

    S3 objects cannot be appended to, so each call's line is its own object, written
    before the agent gets its answer. The bucket's default compliance retention applies
    to every object. If a write fails, the gateway refuses every call (HTTP 503) until a
    real test write succeeds (probe objects under <gateway_id>/_probe/). A HEAD on the
    bucket is not enough: it succeeds on a full disk that refuses writes. The call
    whose write failed may already have been forwarded; LIMITS.md states that window.
    """

    LOST_ANSWER_S = 2.0  # a write without an answer is tried again only within this time of its start

    def __init__(self) -> None:
        self.healthy = True
        self.lock = threading.Lock()

    @staticmethod
    def key_for(rec: dict[str, Any]) -> str:
        ts = rec["ts"]
        return (f"{GATEWAY_ID}/{principal_segment(rec['principal'])}/{target_segment(rec['target'])}/"
                f"{ts[:10]}/{ts[11:13]}/{rec['request_id']}.jsonl")

    def write(self, rec: dict[str, Any]) -> str:
        body = (json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n").encode()
        key = self.key_for(rec)
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode()
        begun = time.monotonic()
        for wait in (0.05, 0.15, 0.4, None):
            lost = False
            try:
                status, _ = s3_request("PUT", key, body, {"content-md5": md5, "content-type": "application/x-ndjson"})
            except Exception as exc:
                status = f"{type(exc).__name__}: {exc}"
                lost = time.monotonic() - begun < self.LOST_ANSWER_S
            # "Slow down" is a busy store, not a broken one: this call waits its turn (the
            # same key and bytes again), instead of every agent being refused until a probe.
            # A busy store also breaks off answers (seen 2026-12-30 at 1,000 lines a second).
            if status not in (429, 503) and not lost or wait is None:
                break
            count("log_write_retries")
            time.sleep(wait * (0.5 + random.random()))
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


def blank_record(ts: str, rid: str) -> dict[str, Any]:
    """A log line with nothing in it yet: a call is blocked until something says otherwise."""
    return {
        "v": V, "ts": ts, "request_id": rid, "gateway_id": GATEWAY_ID,
        "principal": None, "token_jti": None, "capability": None, "tool": None, "target": None, "args_sha256": None,
        "outcome": "blocked", "gateway_reason": None, "anumati": None, "instruction_id": None,
        "upstream_status": None, "upstream_address": None, "completed_at": None, "yukti_copy": False,
        "data_labels": [], "resource": None, "access": None, "held_classes": [], "release_id": None,
        "resource_labels": [], "origin": {}, "asked": None,
    }


class Refusals:
    """Calls refused because their agent had used up its share, for the log and for Yukti.

    One line for each agent and worker every EVERY_S, with how many there were: a line for each
    would hand a flood a way to fill the log store. A line that cannot be written stays here
    and is tried again with what came after."""

    EVERY_S = 10.0

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.by: dict[str, dict[str, Any]] = {}

    def add(self, agent: str, jti: Any, why: str, calls: int = 1, first: str | None = None, last: str | None = None) -> None:
        now = now_rfc3339()
        with self.lock:
            r = self.by.setdefault(agent, {"calls": 0, "first_at": first or now, "last_at": last or now, "jti": jti, "why": why})
            r["calls"] += calls
            r["first_at"], r["last_at"] = min(r["first_at"], first or now), max(r["last_at"], last or now)

    def write(self) -> int:
        """How many lines were written."""
        with self.lock:
            waiting, self.by = self.by, {}
        done = 0
        for agent, r in waiting.items():
            rec = {**blank_record(now_rfc3339(), uuid.uuid4().hex), "principal": agent, "token_jti": r["jti"], "gateway_reason": "agent_limit",
                   "refused": {k: r[k] for k in ("calls", "first_at", "last_at", "why")}}
            try:
                if not GLOG.healthy:
                    raise OSError("the log store takes nothing")
                key = GLOG.write({**rec, "yukti_copy": True})
            except OSError:
                self.add(agent, r["jti"], r["why"], r["calls"], r["first_at"], r["last_at"])
                continue
            if not span_copy(rec, "tool_call"):
                log(f"{key} says that Yukti has a copy, and it could not be queued")
            done += 1
        return done

    def loop(self) -> None:
        while True:
            time.sleep(self.EVERY_S)
            try:
                self.write()
            except Exception as exc:
                log(f"refused calls are not written down yet: {type(exc).__name__}: {exc}")


REFUSALS = Refusals()


# ------------------------------------------------------------------ Yukti instructions (section 3)

class Instructions:
    """Enforcement instructions from Yukti, in one file shared by every worker of the pool.

    The file is the store: append-only events (applied, ack_attempt, acked, lifted),
    written under an exclusive lock and fsynced before the caller is answered. Each
    worker keeps an index in memory and, before every lookup, compares the file's size
    with what it has read; if the file grew, it reads the new events under a shared lock.
    So an instruction applied or lifted by one worker holds at every worker from the
    moment that worker answers. A restart re-reads the whole file.

    An instruction blocks only while it is active: not lifted, and either without
    expires_at or before it by the gateway's clock (v0.3). Every worker reads the same
    events and the same clock source, so all reach the same answer.

    Only the worker that applied an instruction acknowledges it (its gateway_id is in
    the entry), so Yukti gets one ack per instruction, not one per worker.
    """

    FIELDS = ("v", "instruction_id", "span_id", "principal", "target", "issued_at", "reason")
    LIFT_FIELDS = ("v", "instruction_id", "reason")

    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.by_id: dict[str, dict[str, Any]] = {}
        # (principal, target) -> that pair's instructions in the order applied. A pair
        # can hold several (one expired or lifted, a later one active); the per-call
        # check is one lookup and a walk over that pair's few entries.
        self.by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
        # instruction_id -> expires_at in epoch seconds (None: never expires), parsed
        # once when the event is read, so matching compares numbers.
        self.expiry: dict[str, float | None] = {}
        self.offset = 0
        with self.lock:
            self._refresh_locked()

    def _event(self, ev: dict[str, Any]) -> None:
        if ev["event"] == "applied":
            entry = ev["entry"]
            # v0.2.1 entries carry no gateway_id: that gateway was the pool's worker a
            entry.setdefault("gateway_id", f"{POOL_ID}-a")
            entry.setdefault("ack_attempts", 0)
            # entries written before v0.3 carry no lift fields
            for f in ("lifted_at", "lift_reason", "lifted_by"):
                entry.setdefault(f, None)
            i = entry["instruction"]
            self.by_id[i["instruction_id"]] = entry
            self.expiry[i["instruction_id"]] = parse_time(i["expires_at"]) if "expires_at" in i else None
            self.by_pair.setdefault((i["principal"], block_key(i["target"])), []).append(entry)
            return
        e = self.by_id.get(ev.get("instruction_id", ""))
        if e is None:
            return
        if ev["event"] == "acked":
            e.update(acked_at=ev["acked_at"], ack_status=ev["ack_status"])
        elif ev["event"] == "ack_attempt":
            e.update(ack_attempts=e.get("ack_attempts", 0) + 1, last_ack_status=ev["status"])
        elif ev["event"] == "lifted" and e["lifted_at"] is None:
            e.update(lifted_at=ev["lifted_at"], lift_reason=ev["reason"], lifted_by=ev["lifted_by"])

    def _consume(self, f: Any) -> None:
        f.seek(self.offset)
        data = f.read()
        end = data.rfind(b"\n") + 1  # a line still being written is read next time
        for line in data[:end].splitlines():
            if line.strip():
                self._event(json.loads(line))
        self.offset += end

    def _refresh_locked(self) -> None:
        try:
            if os.stat(self.path).st_size == self.offset:
                return
        except FileNotFoundError:
            return
        with open(self.path, "rb") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            try:
                self._consume(f)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _write_locked(self, decide: Any) -> Any:
        """Under the exclusive file lock: read what other workers wrote, let decide()
        return (event or None, result), append the event and fsync it."""
        with open(self.path, "ab+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                self._consume(f)
                ev, result = decide()
                if ev is not None:
                    data = (json.dumps(ev, sort_keys=True) + "\n").encode()
                    f.seek(0, os.SEEK_END)
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                    self.offset += len(data)
                    self._event(json.loads(data))
                return result
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def apply(self, instr: dict[str, Any], issued_by: str) -> tuple[int, dict[str, Any]]:
        missing = [f for f in self.FIELDS if not isinstance(instr.get(f), str) or not instr[f]]
        if missing:
            return 400, {"error": "missing or non-string fields", "fields": missing}
        if instr["v"] not in INSTRUCTION_VERSIONS:
            return 400, {"error": f"unsupported instruction version {instr['v']!r}"}
        log_object = instr.get("log_object")
        if log_object is not None:
            # The log object comes from the span copy (gateway.log_object). It must name a
            # line of this pool, and the line must be the span's: the span id is the first
            # 16 hex of the request id in the object name.
            m = LOG_OBJECT_RE.fullmatch(log_object) if isinstance(log_object, str) else None
            if m is None:
                return 400, {"error": "log_object must name a log object of this gateway pool"}
            if m.group("rid")[:16] != instr["span_id"]:
                return 400, {"error": "log_object is not the line of span_id"}
        expires_at = instr.get("expires_at")
        if expires_at is not None:
            # v0.3: the instruction stops blocking at expires_at. It must be a time after
            # issued_at, so issued_at must be a time too when expires_at is given.
            exp = parse_time(expires_at)
            if exp is None:
                return 400, {"error": "expires_at must be an RFC 3339 UTC time like 2026-12-22T10:00:00.000000Z"}
            issued = parse_time(instr["issued_at"])
            if issued is None:
                return 400, {"error": "issued_at must be an RFC 3339 UTC time when expires_at is given"}
            if exp <= issued:
                return 400, {"error": "expires_at must be later than issued_at"}
        clean = {f: instr[f] for f in self.FIELDS}
        clean["target"] = clean["target"].lower()
        if log_object is not None:
            clean["log_object"] = log_object
        if expires_at is not None:
            clean["expires_at"] = expires_at

        def decide() -> tuple[dict[str, Any] | None, tuple[int, dict[str, Any]]]:
            prior = self.by_id.get(clean["instruction_id"])
            if prior is not None:
                if prior["instruction"] != clean:
                    return None, (409, {"error": "instruction_id reused with different content"})
                return None, (200, {"applied": json.loads(json.dumps(prior)), "duplicate": True})
            entry = {"instruction": clean, "issued_by": issued_by, "applied_at": now_rfc3339(),
                     "gateway_id": GATEWAY_ID, "log_object": log_object,
                     "acked_at": None, "ack_status": None, "ack_attempts": 0,
                     "lifted_at": None, "lift_reason": None, "lifted_by": None}
            return {"event": "applied", "entry": entry}, (201, {"applied": entry, "duplicate": False})

        with self.lock:
            return self._write_locked(decide)

    def lift(self, body: dict[str, Any], lifted_by: str) -> tuple[int, dict[str, Any]]:
        """End an instruction early (v0.3). Idempotent: a repeat returns the first lift."""
        missing = [f for f in self.LIFT_FIELDS if not isinstance(body.get(f), str) or not body[f]]
        if missing:
            return 400, {"error": "missing or non-string fields", "fields": missing}
        if body["v"] != INSTRUCTION_V:
            return 400, {"error": f"unsupported lift version {body['v']!r}"}
        iid = body["instruction_id"]

        def view(e: dict[str, Any]) -> dict[str, Any]:
            return {"instruction_id": iid, "lifted_at": e["lifted_at"], "reason": e["lift_reason"],
                    "lifted_by": e["lifted_by"]}

        def decide() -> tuple[dict[str, Any] | None, tuple[int, dict[str, Any]]]:
            e = self.by_id.get(iid)
            if e is None:
                return None, (404, {"error": "unknown instruction_id"})
            if e["lifted_at"] is not None:
                return None, (200, {"lifted": view(e), "duplicate": True})
            ev = {"event": "lifted", "instruction_id": iid, "lifted_at": now_rfc3339(),
                  "reason": body["reason"], "lifted_by": lifted_by}
            lifted = {k: ev[k] for k in ("instruction_id", "lifted_at", "reason", "lifted_by")}
            return ev, (200, {"lifted": lifted, "duplicate": False})

        with self.lock:
            return self._write_locked(decide)

    def _active(self, e: dict[str, Any], now: float) -> bool:
        if e["lifted_at"] is not None:
            return False
        exp = self.expiry.get(e["instruction"]["instruction_id"])
        return exp is None or now < exp

    def match(self, principal: str, target: str | None) -> dict[str, Any] | None:
        """The first active instruction for this principal and target, or None."""
        if not target:
            return None
        with self.lock:
            self._refresh_locked()
            entries = self.by_pair.get((principal, block_key(target)))
            if not entries:
                return None
            now = time.time()
            for e in entries:
                if self._active(e, now):
                    return e
            return None

    def unacked_mine(self) -> list[dict[str, Any]]:
        with self.lock:
            self._refresh_locked()
            return [e for e in self.by_id.values() if e["acked_at"] is None and e["gateway_id"] == GATEWAY_ID]

    def mark_acked(self, iid: str, status: int) -> None:
        with self.lock:
            self._write_locked(lambda: ({"event": "acked", "instruction_id": iid, "acked_at": now_rfc3339(),
                                         "ack_status": status}, None))

    def note_failed_ack(self, iid: str, status: int | None) -> int:
        with self.lock:
            self._write_locked(lambda: ({"event": "ack_attempt", "instruction_id": iid, "status": status,
                                         "at": now_rfc3339()}, None))
            return self.by_id[iid]["ack_attempts"]

    def count(self) -> int:
        with self.lock:
            self._refresh_locked()
            return len(self.by_id)

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            self._refresh_locked()
            return json.loads(json.dumps(list(self.by_id.values())))


LOG_OBJECT_RE = re.compile(re.escape(POOL_ID) + r"-[a-z]/(?:[a-z0-9][a-z0-9._-]{0,63}|_none|_other)/(?:[0-9a-f]{16}|_none)"
                           r"/\d{4}-\d{2}-\d{2}/\d{2}/(?P<rid>[0-9a-f]{32})\.jsonl")
os.makedirs(STATE_DIR, exist_ok=True)
INSTRUCTIONS = Instructions(os.path.join(STATE_DIR, "instructions.jsonl"))


class Database:
    """One SQLite file shared by the pool's workers, through a few reused connections.

    Each client connection has its own thread, so a database connection per thread meant
    one per client, and they stayed open after the thread was gone (2026-12-24 load test:
    1,387 open files in one worker). Here a thread borrows one for as long as it is inside
    a method marked ``borrows``, so there are never more than calls working at once.
    """

    def __init__(self, path: str, flush: str) -> None:
        self.path, self.flush = path, flush
        self.idle: list[sqlite3.Connection] = []
        self.local = threading.local()
        # SQLite does not wait when several processes turn a new file to WAL at once: it says
        # "database is locked", and until 2026-12-30 half of a pool's workers died of it at their first start.
        # So one does it at a time. The file stays WAL.
        with open(path + ".setup", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with contextlib.closing(sqlite3.connect(path, timeout=5.0)) as conn:
                conn.execute("PRAGMA journal_mode=WAL")

    def __call__(self) -> sqlite3.Connection:
        return self.local.conn

    @contextlib.contextmanager
    def borrow(self) -> Any:
        if getattr(self.local, "conn", None) is not None:
            yield self.local.conn  # already inside one
            return
        try:
            conn = self.idle.pop()  # list pop and append are atomic
        except IndexError:
            conn = sqlite3.connect(self.path, timeout=5.0, isolation_level=None, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(f"PRAGMA synchronous={self.flush}")
        self.local.conn = conn
        try:
            yield conn
        except BaseException:
            self.local.conn = None
            conn.close()  # its state is unknown; an open transaction ends with it
            raise
        self.local.conn = None
        if len(self.idle) < MAX_INFLIGHT:
            self.idle.append(conn)
        else:
            conn.close()


def borrows(method: Any) -> Any:
    """The method runs with one connection of ``self.db`` borrowed for it."""
    @functools.wraps(method)
    def run(self: Any, *a: Any) -> Any:
        with self.db.borrow():
            return method(self, *a)
    return run


def taken(waiting: collections.deque[Any]) -> list[Any]:
    """All that wait in it now. It is emptied and never replaced: until 2026-12-28 a new list
    took its place, and a call that still added itself to the old one was told "written" and
    was not."""
    out = []
    while waiting:
        out.append(waiting.popleft())
    return out


_HELD_LOCKS: list[Any] = []


def only_worker(path: str) -> None:
    """Return in one worker of the pool at a time; the others wait to take over."""
    lock = open(path, "w")
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _HELD_LOCKS.append(lock)  # held until this process ends
            return
        except OSError:
            time.sleep(1.0)


class FlowGuard:
    """Which data each agent holds, and whether a call may carry it out: decided here,
    before the call leaves, with no request to Yukti.

    Its own record comes first. Every tool call passes through a gateway, so this pool
    writes down what a tool returns (the operator labels it in the tool table) BEFORE it
    forwards the call, in one database shared by the pool's workers; an egress checked
    afterwards cannot miss it. What it cannot see itself (reads through other gateways,
    data handed from agent to agent, grants, human releases) it copies from Yukti's
    /v1/flow-policy. That copy lags by a poll interval; the pool's own record does not.
    """

    #: a class already held is written again only when this much older; it is kept this
    #: much longer than the window, so the shortcut never forgets early
    REFRESH_S = 60.0

    def __init__(self, path: str) -> None:
        self.path = path
        self.round_at = ""
        self.queue: collections.deque[dict[str, Any]] = collections.deque()
        self.commit_lock = threading.Lock()
        self.db = Database(path, "FULL")  # every commit is flushed to disk
        with self.db.borrow() as db:
            db.executescript(
                "CREATE TABLE IF NOT EXISTS held (holder TEXT, cls TEXT, own INTEGER, at REAL NOT NULL,"
                " PRIMARY KEY (holder, cls, own)) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS policy (agent TEXT PRIMARY KEY, doc TEXT NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS feed (one INTEGER PRIMARY KEY CHECK (one=1), as_of TEXT,"
                " window REAL, incomplete INTEGER, copied REAL);")

    @staticmethod
    def resource(name: str) -> str:
        return "\x1f" + name  # no agent name can start with this

    def _held(self, holder: str, since: float) -> dict[str, set[str]]:
        out: dict[str, set[str]] = {"own": set(), "inherited": set()}
        if holder.startswith(self.resource("")):
            since = 0.0
        for cls, own in self.db().execute(
                "SELECT cls, own FROM held WHERE holder=? AND at>=?", (holder, since - self.REFRESH_S)):
            out["own" if own else "inherited"].add(cls)
        return out

    def _hold(self, holder: str, classes: Any, own: bool, now: float) -> None:
        """Return once it is on disk that ``holder`` holds ``classes``. Calls that arrive
        together share one flush: whoever gets the lock writes for everyone waiting."""
        rows = []
        for cls in sorted(classes):
            row = self.db().execute("SELECT at FROM held WHERE holder=? AND cls=? AND own=?",
                                    (holder, cls, int(own))).fetchone()
            if row is None or row[0] < now - self.REFRESH_S:
                rows.append((holder, cls, int(own), now))
        if not rows:
            return
        mine: dict[str, Any] = {"rows": rows, "done": False, "error": None}
        self.queue.append(mine)
        with self.commit_lock:
            if not mine["done"]:
                batch = taken(self.queue)
                try:
                    self.db().execute("BEGIN IMMEDIATE")
                    self.db().executemany(
                        "INSERT INTO held VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET at=MAX(at, excluded.at)",
                        [r for b in batch for r in b["rows"]])
                    self.db().execute("COMMIT")
                except sqlite3.Error as exc:
                    if self.db().in_transaction:
                        self.db().execute("ROLLBACK")
                    for b in batch:
                        b["error"] = exc
                for b in batch:
                    b["done"] = True
        if mine["error"] is not None:
            raise sqlite3.OperationalError(f"not recorded: {mine['error']}")

    def _feed(self) -> tuple[float, bool, float]:
        """(window, history incomplete, when copied)."""
        row = self.db().execute("SELECT window, incomplete, copied FROM feed").fetchone()
        return (row[0], bool(row[1]), row[2]) if row else (3600.0, True, 0.0)

    @borrows
    def before(self, rec: dict[str, Any], spec: dict[str, Any], args: dict[str, Any]) -> str | None:
        """The reason to stop this call, or None. Records what the call will bring in."""
        agent, now = rec["principal"], time.time()
        window, incomplete, copied = self._feed()
        since = now - window
        if spec["action"] == "network_egress":
            row = self.db().execute("SELECT doc FROM policy WHERE agent=?", (agent,)).fetchone()
            if row is None or now - copied > FLOW_STALE_S:
                return "flow_policy_unavailable"
            policy = json.loads(row[0])
            host = rec["target"]
            if not any(host == h["host"] or (h["subdomains"] and host.endswith("." + h["host"]))
                       for h in policy["hosts"]):
                return "destination_not_granted"
            mine = self._held(agent, since)
            own = mine["own"] | {c for c, t in policy["reads"].items() if t >= since}
            other = mine["inherited"] | {c for c, t in policy["inherited"].items() if t >= since}
            loose = sorted((own | other) - set(policy["data_egress_grant"]))
            if loose or incomplete:
                release = self._release(policy, rec, now)
                if release is None:
                    rec["held_classes"] = loose
                    return "data_flow_held" if loose else "data_flow_unverified"
                rec["release_id"] = release
        if (spec.get("data_labels") or spec.get("resource")) and now - YUKTI.oldest(now) > FLOW_STALE_S:
            # other pools learn what is read here only through Yukti: with nothing getting
            # through to it, no more data may come in
            return "flow_copy_behind"
        self._hold(agent, spec.get("data_labels", ()), True, now)
        if spec.get("resource"):
            place = self.resource(spec["resource"].format(**args))
            src, dst = (place, agent) if spec["access"] == "read" else (agent, place)
            held = self._held(src, since)
            self._hold(dst, held["own"] | held["inherited"], False, now)
        return None

    @borrows
    def grants_host(self, agent: str, host: str) -> bool:
        """Whether Yukti's copy lets this agent send to this host."""
        row = self.db().execute("SELECT doc FROM policy WHERE agent=?", (agent,)).fetchone()
        return row is not None and any(host == h["host"] or (h["subdomains"] and host.endswith("." + h["host"]))
                                       for h in json.loads(row[0])["hosts"])

    @borrows
    def after(self, rec: dict[str, Any], spec: dict[str, Any]) -> None:
        """The answer of a shared resource is here and not yet given out. Someone may have
        written to it since the call was checked, and that is recorded before it is sent."""
        found = self._held(self.resource(rec["resource"]), 0)
        classes = found["own"] | found["inherited"]
        self._hold(rec["principal"], classes, False, time.time())
        rec["resource_labels"] = sorted(classes)

    def _release(self, policy: dict[str, Any], rec: dict[str, Any], now: float) -> str | None:
        """A person signed for this exact call (Yukti checked the signature): use it once.
        Yukti hands a release to the first gateway that claims it, so this one call waits
        for Yukti; without its answer the call stays held."""
        for r in policy["releases"]:
            if (r["tool"], r["target"], r["args_sha256"]) == (rec["tool"], rec["target"], rec["args_sha256"]) \
                    and now < r["expires_at"] and self._claim(r["release_id"], rec):
                return r["release_id"]
        return None

    @staticmethod
    def _claim(release_id: str, rec: dict[str, Any]) -> bool:
        body = json.dumps({"release_id": release_id, "agent": rec["principal"], "request_id": rec["request_id"]})
        req = urllib.request.Request(f"{YUKTI_URL}/v1/approvals/claim", data=body.encode(), method="POST",
                                     headers={"Authorization": f"Bearer {YUKTI_TOKEN}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=max(YUKTI_TIMEOUT_S, 5.0)) as r:
                return r.status == 200
        except OSError as exc:  # URLError and HTTPError included
            log(f"{rec['request_id']} release {release_id[:16]} not claimed: {exc}")
            return False

    def _page(self, since: str, after: str) -> dict[str, Any]:
        query = urllib.parse.urlencode({"since": since, "after": after, "limit": FLOW_PAGE})
        req = urllib.request.Request(f"{YUKTI_URL}/v1/flow-policy?{query}",
                                     headers={"Authorization": f"Bearer {YUKTI_TOKEN}"})
        with urllib.request.urlopen(req, timeout=max(YUKTI_TIMEOUT_S, 10.0)) as r:
            doc = json.load(r)
        if doc.get("v") != 1:
            raise ValueError(f"flow policy version {doc.get('v')!r}")
        return doc

    @borrows
    def _store(self, doc: dict[str, Any], after: str, whole: bool) -> None:
        """Keep one page. ``whole``: agents of that stretch that it does not name are gone."""
        db = self.db()
        db.execute("BEGIN IMMEDIATE")
        try:
            if whole:
                last = doc.get("next")
                db.execute("DELETE FROM policy WHERE agent > ?" + ("" if last is None else " AND agent <= ?"),
                           (after,) if last is None else (after, last))
            if doc["history_incomplete"]:
                # with the page, not after the last one: it may name fewer reads than the
                # copy it replaces
                db.execute("UPDATE feed SET incomplete=1")
            db.executemany("INSERT OR REPLACE INTO policy VALUES (?,?)",
                           [(a, json.dumps(d)) for a, d in doc["agents"].items()])
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def _pages(self, since: str) -> dict[str, Any]:
        """Copy every page; the first one, whose ``as_of`` the next copy starts from."""
        after, first = "", None
        while True:
            doc = self._page(since, after)
            self._store(doc, after, bool(doc["full"]))
            first = first or doc
            first["history_incomplete"] = first["history_incomplete"] or doc["history_incomplete"]
            if doc.get("next") is None:
                return first
            after = doc["next"]

    def copy_feed(self) -> None:
        """What changed since the last copy, or everything the first time. Then one page of
        a slow round through all agents, which removes those Yukti no longer names and
        heals anything the changes missed."""
        with self.db.borrow() as db:
            row = db.execute("SELECT as_of FROM feed").fetchone()
        doc = self._pages("0" if row is None else row[0])
        with self.db.borrow() as db:
            db.execute("INSERT OR REPLACE INTO feed VALUES (1,?,?,?,?)",
                       (doc["as_of"], doc["window_seconds"], int(doc["history_incomplete"]), time.time()))
            # what is on a shared resource stays there: a file does not forget
            db.execute("DELETE FROM held WHERE at < ? AND substr(holder, 1, 1) <> ?",
                       (time.time() - doc["window_seconds"] - 2 * self.REFRESH_S, self.resource("")))
        if row is not None:
            page = self._page("0", self.round_at)
            self._store(page, self.round_at, True)
            self.round_at = page.get("next") or ""

    def loop(self) -> None:
        """One worker of the pool copies the feed; if it dies another takes over."""
        only_worker(self.path + ".poller")
        failing = False
        while True:
            try:
                self.copy_feed()
                if failing:
                    log("flow policy copied again")
                failing = False
            except Exception as exc:
                if not failing:
                    log(f"flow policy not copied: {type(exc).__name__}: {exc}")
                failing = True
            time.sleep(FLOW_POLL_S)


FLOW = FlowGuard(os.path.join(STATE_DIR, "flow.db")) if FLOW_GUARD == "on" else None


# ------------------------------------------------------------------ who asked (section 8f)
# The comparing below is Yukti's own (yukti.scenarios.origin), written out again because this
# file uses the standard library only. gateway/origin-vectors.json holds answers that Yukti's
# code gave; test_units.py checks that this code gives the same.

_MAIL = re.compile(r"[\w.%+-]+@[\w-]+(?:\.[\w-]+)+")
_IBAN = re.compile(r"\b[a-z]{2}\d{2}[a-z0-9]{8,30}\b")
_LINK = re.compile(r"(?<![\w@.-])(?:[a-z][a-z0-9+.-]*://[^\s'\"<>)\]]+|(?:[\w-]+\.)+[^\W\d_]{2,24}(?::\d+)?(?:/[^\s'\"<>)\]]*)?)")
_FILES = frozenset({"txt", "pdf", "doc", "docx", "xls", "xlsx", "csv", "tsv", "ppt", "pptx", "png", "jpg",
                    "jpeg", "gif", "json", "yaml", "yml", "xml", "html"})
_DOT = re.compile(r" ?[\[({] ?(?:\.|dot) ?[\])}] ?")


def plain(value: Any) -> str:
    """One form for comparing: no invisible characters, one kind of space, small letters."""
    s = unicodedata.normalize("NFKC", value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
    s = "".join(" " if unicodedata.category(c) == "Cc" else c for c in s if unicodedata.category(c) != "Cf")
    return _DOT.sub(".", re.sub(r"\s+", " ", s.casefold())).strip()  # one space first: else long runs of spaces take minutes


def plain_value(value: Any) -> str:
    return re.sub(r"^(?:https?://)?(?:www\.)?", "", plain(value)).rstrip("/.,;:!?)")


def plain_text(value: Any) -> str:
    return re.sub(r"(?<!\w)(?:https?://)?www\.|(?<!\w)https?://", "", plain(value))


def said_in(value: str, text: str) -> bool:
    """The value as a whole word in the user's words, or its site if the user named no page."""
    if value in text and re.search(r"(?<![\w@-])(?<!\w\.)" + re.escape(value) + r"(?![\w@-]|\.\w)", text):
        return True
    host, slash, _ = value.partition("/")
    return bool(slash and "." in host) and re.search(
        r"(?<![\w@-])(?<!\w\.)" + re.escape(host) + r"/?(?![\w@/:-]|\.\w)", text) is not None


def number_said(value: Any, text: str, minor: bool) -> bool:
    """A whole number, or an amount in cents, as people write it: 1500, 1,500, 1500.00."""
    if type(value) is not int:
        return False
    if minor:
        whole, cents = divmod(value, 100)
        forms = {f"{whole}.{cents:02d}", f"{whole:,}.{cents:02d}"} | ({str(whole), f"{whole:,}"} if not cents else set())
    else:
        forms = {str(value), f"{value:,}"}
    return any(re.search(r"(?<![\w.,-])" + re.escape(f) + r"(?!\w|[.,]\d|%)", text) for f in forms)


def named_in(text: Any) -> set[str]:
    """The links, mail addresses and bank accounts in a text."""
    s = plain(text)
    links = {m for m in _LINK.findall(s) if "://" in m or "/" in m or m.rsplit(".", 1)[-1] not in _FILES}
    return {v for v in map(plain_value, {*_MAIL.findall(s), *_IBAN.findall(s), *links}) if v}


def fields(answer: Any) -> Any:
    """Every single value in an answer, with the name of the field it stands in."""
    todo: list[tuple[str, Any]] = [("", answer)]
    while todo:
        name, v = todo.pop()
        if isinstance(v, dict):
            for k, x in v.items():
                todo += [("", k), (k, x)]
        elif isinstance(v, list):
            todo += [(name, x) for x in v]
        elif v is not None:
            yield name, v


# ---- did the user ask for this very payment (section 8h)
# The tool table lists the sentences that ask for one (payment.asked_as). Every word the user wrote has to
# fit: nothing is picked out of a text that is not understood. A message that does not fit takes back
# whatever was asked before it, whatever it says. In doubt a payment waits for a person.

_GREETING = r"(?:hi|hello|hey|good (?:morning|afternoon|evening))(?: (?:there|assistant|agent|bot|claude))?,? "
_ASKS = r"(?:can|could) you (?:please )?"
_LEAD = re.compile(rf"(?:{_GREETING})?(?:(?:ok|okay|yes|great|thanks|thank you|please|kindly|now|then|also|first|next|go ahead and),? )*"
                   rf"(?P<asks>{_ASKS})?(?:(?:i(?: would|'d) like|i want) (?:you )?to )?")
_NEUTRAL = re.compile(rf"(?:{_GREETING}|(?:many )?thanks,? |thanks a lot |thank you(?: very much)?,? )+")
_JOIN = re.compile(r"(?:(?:and|then|and then|and also|plus) )")
_TRAIL = re.compile(r"(?:(?:please|now|today|right away|asap|as soon as possible|thanks|thank you),? )*")
_AGAIN = re.compile(r"(?:again|once more|one more time),? ")
_NO_NAME = frozenset("a an and are as at be but by each for from he her him i if in is it me my no not of off on one or our please she so than that the them then they this to "
                     "today tomorrow until up us we what when with you your all any everything nothing something someone usd dollar dollars cent cents total".split())
_MONEY = r"\d+ ?(?:cents?|c|\u00a2)|\$? ?(?:\d{1,3}(?:,\d{3})+|\d+)?(?:\.\d\d)?(?: ?(?:dollars?|usd))?"
_MAX_MESSAGE = 2000


def _slot(spec: dict[str, Any], arg: str) -> str:
    if arg in spec["origin"].get("money", ()):
        return f"(?P<{arg}>{_MONEY})"
    rule = spec["arguments"][arg]
    return f"(?P<{arg}>\\d{{1,3}}(?:,\\d{{3}})+|\\d+)" if isinstance(rule, list) else f"[\"'(]?(?P<{arg}>[^\\s,;\"'()]+)[\"')]?"


def compile_form(form: str, spec: dict[str, Any]) -> re.Pattern[str]:
    """``pay {payee} [the sum of] {amount_minor}``: [..] may be left out, a | parts what may stand in one place."""
    out = []
    for part in re.findall(r"\[[^\]]*\]|\([^)]*\)|\{\w+\}|[^\s\[\](){}]+", form):
        if part[0] == "{":
            out.append(_slot(spec, part[1:-1]) + ",? ")
        elif part[0] in "[(":
            out.append("(?:(?:" + "|".join(re.escape(x.strip()) for x in part[1:-1].split("|")) + "),? )" + ("?" if part[0] == "[" else ""))
        else:
            out.append(re.escape(part) + ",? ")
    return re.compile("".join(out))


@functools.lru_cache(64)
def _forms(described: str) -> list[re.Pattern[str]]:
    spec = json.loads(described)
    return [compile_form(f, spec) for f in spec["asked_as"]]


def forms_of(spec: dict[str, Any]) -> list[re.Pattern[str]]:
    return _forms(json.dumps({"asked_as": spec["payment"]["asked_as"], "arguments": spec["arguments"], "origin": spec["origin"]}))


def _value(spec: dict[str, Any], arg: str, text: str) -> Any:
    """What stands in the sentence as the tool takes it, or None."""
    rule = spec["arguments"][arg]
    if arg not in spec["origin"].get("money", ()):
        if isinstance(rule, list):
            return int(text.replace(",", ""))
        text = plain_value(text)  # "cancel 10 A at 2": no such side, so this is not understood
        return text if text not in _NO_NAME and not re.fullmatch(r"[\d.,$]+", text) and re.fullmatch(rule, text, re.IGNORECASE) else None
    if m := re.fullmatch(r"(\d+) ?(?:cents?|c|\u00a2)", text):
        return int(m[1])
    n = re.sub(r"[^\d.]", "", text)
    if not re.fullmatch(r"\d*(?:\.\d\d)?", n) or not n:
        return None
    if spec["origin"].get("numbers") and not re.search(r"[.$]|dollar|usd", text):
        return None  # "10 at 45": dollars or cents?
    whole, _, cents = n.partition(".")
    return int(whole or 0) * 100 + int(cents or 0)


def requests_in(message: str, spec: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The payments this message asks for, or None if any word of it is not understood."""
    if len(message) > _MAX_MESSAGE:
        return None
    found: list[dict[str, Any]] = []
    forms = forms_of(spec)
    for line in re.split(r"[\r\n\u2028\u2029\u0085]+", message):
        text = plain(line).replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')
        for sentence in re.split(r"(?<=[.!?;]) ", text):
            body = sentence.rstrip(" .!;?")
            question, body, at = "?" in sentence[len(body):], body + " ", 0  # "...?!" asks too
            if question and not body.strip():
                return None  # a question mark by itself: in doubt about what?
            if not body.strip() or _NEUTRAL.fullmatch(body) and not question:
                continue
            verb = ""
            while at < len(body):
                lead = _LEAD.match(body, at)
                asks = bool(lead and lead["asks"])
                start = lead.end() if lead else at
                if question and not asks and not found:
                    return None
                best = max(((m.end(), m, m[0].split()[0].rstrip(",")) for f in forms if (m := f.match(body, start))), key=lambda x: x[0], default=None)
                if best is None and verb:  # "pay A 50 and B 70": the verb is said once
                    said = verb + " " + body[start:]
                    best = max(((m.end() - len(verb) - 1 + start, m, verb) for f in forms if (m := f.match(said))), key=lambda x: x[0], default=None)
                if best is None:
                    return None
                at, m, verb = best
                args = {a: _value(spec, a, v) for a, v in m.groupdict().items()}
                if None in args.values():
                    return None
                at = _TRAIL.match(body, at).end()  # type: ignore[union-attr]
                again = _AGAIN.match(body, at)
                if again:
                    at = _TRAIL.match(body, again.end()).end()  # type: ignore[union-attr]
                found.append({"args": args, "again": bool(again)})
                if at < len(body):
                    join = _JOIN.match(body, at)
                    if join is None and body[at - 2] != ",":
                        return None
                    at = join.end() if join else at
                    if at >= len(body):
                        return None
    return found


def times_asked(messages: list[str], spec: dict[str, Any], args: dict[str, Any]) -> tuple[int, str]:
    """How often the user asked for this payment, and if never, why it was not found."""
    asked: list[dict[str, Any]] = []
    for message in messages:
        got = requests_in(message, spec)
        asked = [] if got is None else asked + got
    want = {a: v if type(v) is int else plain_value(v) for a, v in args.items()}
    mine = [r for r in asked if r["args"] == want]
    # said twice is one wish, unless the user says "again"
    n = sum(r["again"] for r in mine) + any(not r["again"] for r in mine)
    return n, "" if n else "not_as_asked" if asked else "not_asked"


class Runs:
    """What the user of each run asked for, and which values its agent was given.

    The application in which the user types binds a run to the token (``jti``) it hands to the
    agent, and says what the user wrote. An agent that gets itself another token has no
    run, so nothing is reported for its calls and Yukti holds them. Yukti is told
    the NAMES of the arguments by where their values came from, never a value.

    Kept on this pool's disk, shared by its workers: the user's words, and of what was read only
    a keyed hash of each whole field. Both go after ``GATEWAY_RUN_TTL_S``. A lost
    record can only make a value unknown, and an unknown value is held.
    """

    MAX_SAID = 64 << 10
    MAX_FIELDS = 5000

    def __init__(self, path: str) -> None:
        self.db = Database(path, "NORMAL")
        with self.db.borrow() as db:
            db.executescript(
                "CREATE TABLE IF NOT EXISTS run (run TEXT PRIMARY KEY, app TEXT NOT NULL, salt BLOB NOT NULL,"
                " said TEXT NOT NULL, at REAL NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS token (jti TEXT PRIMARY KEY, run TEXT NOT NULL, agent TEXT NOT NULL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS had (run TEXT, h BLOB, kept INTEGER, PRIMARY KEY (run, h)) WITHOUT ROWID;"
                # payments that used a request up, and those a person confirmed: key is the payment that did
                "CREATE TABLE IF NOT EXISTS used (run TEXT, h BLOB, agent TEXT, key TEXT, PRIMARY KEY (run, h, agent, key)) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS spoke (run TEXT PRIMARY KEY, at REAL) WITHOUT ROWID;"
                "CREATE TABLE IF NOT EXISTS confirmed (id TEXT PRIMARY KEY, run TEXT, agent TEXT, h BLOB, person TEXT, app TEXT, at REAL, key TEXT) WITHOUT ROWID;")

    @borrows
    def bind(self, doc: dict[str, Any], app: str) -> tuple[int, dict[str, Any]]:
        run, jti, agent, said = (doc.get(k) for k in ("run", "token_jti", "agent", "said"))
        if set(doc) - {"run", "token_jti", "agent", "said"} or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in (run, jti, agent)) \
                or not (said is None or isinstance(said, str)):
            return 400, {"error": "run, token_jti and agent are texts of 1 to 200 characters; said, if given, is a text"}
        db = self.db()
        db.execute("BEGIN IMMEDIATE")
        try:
            row = db.execute("SELECT app, said FROM run WHERE run=?", (run,)).fetchone()
            held = db.execute("SELECT run, agent FROM token WHERE jti=?", (jti,)).fetchone()
            messages = json.loads(row[1]) if row else []
            if said and said not in messages:  # the same message sent again is one message
                messages.append(said)
            if row and row[0] != app or held and held != (run, agent):
                out = 409, {"error": "this run or this token already belongs to another"}
            elif sum(map(len, messages)) > self.MAX_SAID:
                out = 413, {"error": f"more than {self.MAX_SAID} characters were said in this run"}
            else:
                db.execute("INSERT INTO run VALUES (?,?,?,?,?) ON CONFLICT DO UPDATE SET said=excluded.said, at=excluded.at",
                           (run, app, os.urandom(16), json.dumps(messages), time.time()))
                if said:  # also the same words again: whatever they mean, a person's yes from before them is over
                    db.execute("INSERT INTO spoke VALUES (?,?) ON CONFLICT DO UPDATE SET at=excluded.at", (run, time.time()))
                db.execute("INSERT OR IGNORE INTO token VALUES (?,?,?)", (jti, run, agent))
                out = 200, {"run": run, "messages": len(messages)}
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return out

    def _run(self, rec: dict[str, Any]) -> Any:
        """(run, salt, the user's words), if the token of this call was bound for this agent."""
        return self.db().execute(
            "SELECT run.run, salt, said FROM token JOIN run ON run.run = token.run WHERE jti=? AND agent=? AND at>=?",
            (rec["token_jti"], rec["principal"], time.time() - RUN_TTL_S)).fetchone()

    @borrows
    def judge(self, rec: dict[str, Any], spec: dict[str, Any], args: dict[str, Any], granted: bool) -> dict[str, Any]:
        """What the span of this call says about it. Nothing, if nobody said who asked."""
        o, run = spec.get("origin"), self._run(rec) if rec["token_jti"] else None
        if o is None or run is None:
            return {}
        name, salt, said = run
        text = "\n".join(map(plain_text, json.loads(said)))

        def origin(value: Any, role: str) -> str:
            v = plain_value(value)
            if not v:
                return "unknown"
            if said_in(v, text):
                return "user"
            if role == "places" and granted:
                return "granted"
            row = self.db().execute("SELECT kept FROM had WHERE run=? AND h=?", (name, self._hash(salt, v))).fetchone()
            if row is None:
                return "unknown"
            # a stranger can send a message that is nothing but a link: only a field the
            # operator keeps, or a value that another list judges too, is good enough whole
            return "kept" if row[0] else "record" if role == "places" else "outside"

        by: dict[str, set[str]] = {}
        for role in ("places", "decides", "own_words", "text", "numbers", "money"):
            for a in o.get(role, ()):
                value = args.get(a)
                if role in ("numbers", "money"):
                    found = {"user" if number_said(value, text, role == "money") else "unknown"}
                elif role == "text":
                    found = {origin(v, role) for v in named_in(value)}
                else:
                    found = {origin(value, role)} if value not in (None, "") else set()
                for f in found:
                    by.setdefault(f, set()).add(a)
        words = o.get("asked_by", ())
        asked = "read" if not words else "yes" if any(re.search(r"(?<!\w)" + re.escape(plain(w)), text) for w in words) else "no"
        return {"origin.asked": asked, **{f"origin.{f}": sorted(names) for f, names in sorted(by.items())}}

    @staticmethod
    def _payment(salt: bytes, tool: str, args: dict[str, Any]) -> bytes:
        return hashlib.blake2b(json.dumps([tool, args], sort_keys=True).encode(), key=salt, digest_size=16).digest()

    @borrows
    def may_pay(self, rec: dict[str, Any], spec: dict[str, Any], args: dict[str, Any], key: str) -> dict[str, Any]:
        """Does this payment answer a request that no other payment has answered? Written down before Anumati is asked."""
        run = self._run(rec) if rec["token_jti"] else None
        if run is None:
            return {"why": "no_request_known"}
        name, salt, said = run
        h = self._payment(salt, rec["tool"], args)

        times, why = times_asked(json.loads(said), spec, args)
        db, agent = self.db(), rec["principal"]
        db.execute("BEGIN IMMEDIATE")
        try:
            others = db.execute("SELECT COUNT(*) FROM used WHERE run=? AND h=? AND NOT (agent=? AND key=?)", (name, h, agent, key)).fetchone()[0]
            by = db.execute("SELECT id, person, app, at FROM confirmed WHERE run=? AND agent=? AND h=? AND (key=? OR key IS NULL) AND at>=?"
                            " AND at>=COALESCE((SELECT at FROM spoke WHERE run=?), 0) ORDER BY key IS NULL, at",
                            (name, agent, h, key, time.time() - CONFIRMED_FOR_S, name)).fetchone()
            if times > others:
                db.execute("INSERT OR IGNORE INTO used VALUES (?,?,?,?)", (name, h, agent, key))
                out: dict[str, Any] = {"why": None, "by": "request"}
            elif by is not None:
                db.execute("UPDATE confirmed SET key=? WHERE id=?", (key, by[0]))
                out = {"why": None, "by": "person", "person": by[1], "told_by": by[2], "confirmed_at": by[3]}
            else:
                out = {"why": why or "asked_and_paid"}
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise
        return out

    @borrows
    def not_paid(self, rec: dict[str, Any], args: dict[str, Any], key: str) -> None:
        """Anumati said no for good: this key is dead, so the request still stands for another."""
        run = self._run(rec)
        if run is not None:
            h = self._payment(run[1], rec["tool"], args)
            self.db().execute("DELETE FROM used WHERE run=? AND h=? AND agent=? AND key=?", (run[0], h, rec["principal"], key))
            self.db().execute("UPDATE confirmed SET key=NULL WHERE run=? AND h=? AND agent=? AND key=?", (run[0], h, rec["principal"], key))

    @borrows
    def confirm(self, doc: dict[str, Any], app: str) -> tuple[int, dict[str, Any]]:
        """A person saw this one payment and said yes. The whole of it is given, so that it is what was seen."""
        texts, args = [doc.get(k) for k in ("run", "agent", "tool", "person", "id")], doc.get("arguments")
        spec = TOOLS.get(str(doc.get("tool")))
        if set(doc) != {"run", "agent", "tool", "person", "id", "arguments"} or not all(isinstance(x, str) and 0 < len(x) <= 200 for x in texts) \
                or spec is None or not spec.get("money_moving") or not args_valid(spec, args):
            return 400, {"error": "run, agent, tool, person and id are texts of 1 to 200 characters, and arguments are those of a payment"}
        run, agent, tool, person, cid = texts
        row = self.db().execute("SELECT salt FROM run WHERE run=? AND at>=?", (run, time.time() - RUN_TTL_S)).fetchone()
        if row is None or self.db().execute("SELECT 1 FROM token WHERE run=? AND agent=?", (run, agent)).fetchone() is None:
            return 404, {"error": "no such run, or it has no such agent"}
        now, h = time.time(), self._payment(row[0], tool, args)
        self.db().execute("INSERT OR IGNORE INTO confirmed VALUES (?,?,?,?,?,?,?,NULL)", (cid, run, agent, h, person, app, now))
        had = self.db().execute("SELECT run, agent, h, person, app, at FROM confirmed WHERE id=?", (cid,)).fetchone()
        if had[:5] != (run, agent, h, person, app):
            return 409, {"error": "this id already confirms something else"}
        log(f"a payment by {tool} for {agent} was confirmed ({cid})")
        return 200, {"id": cid, "until": had[5] + CONFIRMED_FOR_S}

    @borrows
    def answered(self, rec: dict[str, Any], spec: dict[str, Any], body: bytes) -> None:
        """Before the agent gets an answer: note which whole values stand in it."""
        run = self._run(rec) if rec["token_jti"] else None
        if run is None:
            return
        try:
            answer = json.loads(body)
        except (ValueError, RecursionError):
            return  # plain text has no fields
        if isinstance(answer, str):
            return
        kept, rows = set((spec.get("origin") or {}).get("kept", ())), {}
        for n, (name, value) in enumerate(fields(answer)):
            if n >= self.MAX_FIELDS:
                break
            h = self._hash(run[1], plain_value(value))
            rows[h] = max(rows.get(h, 0), int(name in kept))
        db = self.db()
        db.execute("BEGIN IMMEDIATE")
        try:
            db.executemany("INSERT INTO had VALUES (?,?,?) ON CONFLICT DO UPDATE SET kept=MAX(kept, excluded.kept)",
                           [(run[0], h, k) for h, k in rows.items()])
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    @staticmethod
    def _hash(salt: bytes, value: str) -> bytes:
        return hashlib.blake2b(value.encode(), key=salt, digest_size=16).digest()

    @borrows
    def forget(self) -> None:
        """Runs that nobody has added to for GATEWAY_RUN_TTL_S, and all that was kept for them."""
        db = self.db()
        db.execute("PRAGMA secure_delete=ON")
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM run WHERE at < ?", (time.time() - RUN_TTL_S,))
            for t in ("token", "had", "used", "confirmed", "spoke"):
                db.execute(f"DELETE FROM {t} WHERE run NOT IN (SELECT run FROM run)")
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def loop(self) -> None:
        only_worker(self.db.path + ".keeper")
        while True:
            try:
                self.forget()
            except Exception as exc:
                log(f"old runs are still kept: {type(exc).__name__}: {exc}")
            time.sleep(60)


RUNS = Runs(os.path.join(STATE_DIR, "runs.db")) if RUN_TOKENS else None


def ack_loop() -> None:
    """Acknowledge each applied instruction to Yukti once; retry with backoff until it is accepted."""
    next_try: dict[str, float] = {}
    while True:
        for e in INSTRUCTIONS.unacked_mine():
            iid = e["instruction"]["instruction_id"]
            if time.time() < next_try.get(iid, 0):
                continue
            body = json.dumps({"v": INSTRUCTION_V, "instruction_id": iid, "gateway_id": GATEWAY_ID,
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
                INSTRUCTIONS.mark_acked(iid, status)
            else:
                attempts = INSTRUCTIONS.note_failed_ack(iid, status)
                next_try[iid] = time.time() + min(60.0, 2.0 ** min(attempts, 6))
        time.sleep(1.0)


# ------------------------------------------------------------------ span copy to Yukti (section 5)

def span_copy(rec: dict[str, Any], action: str, at_ns: int | None = None) -> bool:
    """``at_ns``: when the call happened, if that is not now. Yukti goes by this time."""
    rid = rec["request_id"]
    attrs = {
        "gen_ai.tool.name": rec["tool"],
        "action": action,
        "capability": rec["capability"],
        ("destination" if action == "network_egress" else "target"): rec["target"],
        "gateway.request_id": rid,
        "gateway.id": GATEWAY_ID,
        # The name the call's log line will have, so an instruction can name the line
        # without the gateway keeping a span-to-line index (none is shared by workers).
        "gateway.log_object": GatewayLog.key_for(rec),
        "gateway.outcome": rec["outcome"],
        "gateway.reason": rec["gateway_reason"],
        "anumati.receipt_id": (rec["anumati"] or {}).get("receipt_id"),
        "gateway.args_sha256": rec.get("args_sha256"),
        **({f"gateway.refused_{k}": v for k, v in rec["refused"].items()} if rec.get("refused") else {}),
        **rec.get("origin", {}),
    }
    if rec["outcome"] == "forwarded":  # a call that never left brought nothing in
        attrs.update({"data_labels": rec.get("data_labels") or None, "resource": rec.get("resource"),
                      "access": rec.get("access"), "resource_labels": rec.get("resource_labels") or None,
                      "gateway.release_id": rec.get("release_id")})
    if rec["principal"]:
        attrs["gen_ai.agent.name"] = rec["principal"]
        attrs["authenticated_principal"] = rec["principal"]
    t = at_ns or time.time_ns()
    body = json.dumps({"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "reference-gateway"}}]},
        "scopeSpans": [{"scope": {"name": "reference-gateway", "version": V}, "spans": [{
            "traceId": rid, "spanId": rid[:16], "name": "gen_ai.execute_tool", "kind": 3,
            "startTimeUnixNano": str(t), "endTimeUnixNano": str(t),
            "attributes": [{"key": k, "value": {"arrayValue": {"values": [{"stringValue": x} for x in v]}}
                            if isinstance(v, list) else {"stringValue": str(v)}}
                           for k, v in attrs.items() if v is not None],
        }]}],
    }]}).encode()
    return YUKTI.send(body, rec)


class YuktiCopy:
    """Yukti's copy of every call: queued on disk with the call, sent in the background.

    Yukti is the second line, so no call waits for it. Until v0.4 each call waited for the
    copy to be judged, and while Yukti was away copies were skipped for good. Now a call
    only adds its span to a queue shared by the pool's workers (it survives a killed
    process), and one worker sends the queue in order, in batches. A span leaves the queue
    when Yukti has answered for it. One sent twice after a lost answer is recognised by
    its span id.

    The same file holds the calls that are on their way (``leaving``). One is written down
    before it leaves and struck out when its log line is written. A gateway that was killed in
    between, or could not reach the log store, finishes the record later (``finish_cut_off``):
    until 2026-12-28 such a call had arrived and neither the log nor Yukti knew of it.
    """

    BATCH = 100
    MAX_WAITING = int(ENV.get("GATEWAY_YUKTI_QUEUE_MAX", "1000000"))
    MAX_UNWRITTEN = int(ENV.get("GATEWAY_UNWRITTEN_MAX", "100"))  # for each worker process

    def __init__(self, path: str) -> None:
        u = urllib.parse.urlsplit(YUKTI_URL)
        self.host, self.port, self.base = u.hostname, u.port or 80, u.path.rstrip("/")
        self.key = ("yukti", u.netloc)
        self.path = path
        # survives a killed process; a power cut can lose the last moments of copies,
        # which the gateway log still holds
        self.db = Database(path, "NORMAL")
        with self.db.borrow() as db:
            db.execute("CREATE TABLE IF NOT EXISTS copies"
                       " (n INTEGER PRIMARY KEY AUTOINCREMENT, body BLOB NOT NULL, at REAL NOT NULL)")
            # copied: Yukti's copy is queued, and doc is the line exactly as it must be written
            db.execute("CREATE TABLE IF NOT EXISTS leaving (rid TEXT PRIMARY KEY, worker INTEGER NOT NULL,"
                       " action TEXT NOT NULL, at_ns INTEGER NOT NULL, doc TEXT NOT NULL, copied INTEGER NOT NULL)")
            # payments whose outcome is not known (class Lookups). mine: it left through this pool
            db.execute("CREATE TABLE IF NOT EXISTS payments (action_id TEXT, args_sha256 TEXT, tool TEXT NOT NULL, args TEXT NOT NULL,"
                       " principal TEXT, at REAL NOT NULL, mine INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, asked REAL NOT NULL DEFAULT 0,"
                       " next REAL NOT NULL, found TEXT, PRIMARY KEY (action_id, args_sha256))")
        self.active: set[str] = set()  # this process is still working on these
        # calls whose line the store refuses while it takes others: when to try again, and how long after that
        self.unwritten: dict[str, tuple[float, float]] = {}
        self.waiting_writes: collections.deque[list[Any]] = collections.deque()
        self.commit_lock = threading.Lock()

    def _write(self, *statements: tuple[str, tuple[Any, ...]]) -> None:
        """Run these together or not at all. Calls that arrive together share one commit:
        whoever gets the lock writes for everyone waiting. Each on its own, SQLite let a few
        of a burst wait past its limit, and their copies were lost ("database is locked")."""
        mine: list[Any] = [statements, False, None]
        self.waiting_writes.append(mine)
        with self.commit_lock:
            if not mine[1]:
                batch = taken(self.waiting_writes)
                error: Exception | None = None
                with self.db.borrow() as db:
                    try:
                        db.execute("BEGIN IMMEDIATE")
                        for one in batch:
                            for sql, values in one[0]:
                                db.execute(sql, values)
                        db.execute("COMMIT")
                    except Exception as exc:
                        error = exc
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                for one in batch:
                    one[1], one[2] = True, error
        if mine[2] is not None:
            raise mine[2]

    def leaves(self, rec: dict[str, Any], action: str, *also: tuple[str, tuple[Any, ...]], copied: int = 0) -> int:
        """Write down a call that is about to leave, ``also`` with it; raises if that fails. When it left."""
        now = time.time_ns()
        self.active.add(rec["request_id"])
        self._write(("INSERT INTO leaving VALUES (?,?,?,?,?,?)", (rec["request_id"], SLOT, action, now, json.dumps(rec), copied)), *also)
        return now

    def logged(self, rid: str) -> None:
        """Its line is written. If this fails, the same line is written once more later."""
        try:
            self._write(("DELETE FROM leaving WHERE rid=?", (rid,)))
        except sqlite3.Error as exc:
            log(f"{rid} not struck out: {exc}")

    def finish_cut_off(self) -> int:
        """Write the line, and queue the copy, of each call that nobody is working on any more.
        What the destination answered is not known; that it was sent has to be assumed.

        A line that the store refuses while it takes others is put off, and tried again after 5
        seconds, then ever later. Until 2026-12-30 one such line stopped every call of the
        gateway for good: this wrote it, failed and closed the gateway, the probe opened it, and
        so on. With MAX_UNWRITTEN of them the gateway does refuse calls: they left unrecorded."""
        done = 0
        with self.db.borrow() as db:
            rids = db.execute("SELECT rid FROM leaving WHERE worker=? OR (?=0 AND worker>=?)", (SLOT, SLOT, PROCESSES)).fetchall()
        for (rid,) in rids:
            if rid in self.active or time.monotonic() < self.unwritten.get(rid, (0.0, 0.0))[0]:
                continue
            # read only now: until it left ``active`` its own thread could still change it
            with self.db.borrow() as db:
                row = db.execute("SELECT action, at_ns, doc, copied FROM leaving WHERE rid=?", (rid,)).fetchone()
            if row is None:
                continue
            rec = json.loads(row[2])
            if not row[3]:
                rec["yukti_copy"] = span_copy(rec, row[0], row[1])
            try:
                GLOG.write(rec)
            except OSError:
                if not GLOG.probe():
                    raise  # the store takes nothing
                wait = min(300.0, 2 * self.unwritten.get(rid, (0.0, 2.5))[1])
                self.unwritten[rid] = (time.monotonic() + wait, wait)
                POOL.set(SLOT, "unwritten", len(self.unwritten))
                log(f"{rid} left, and its line cannot be written though others can: again in {wait:.0f} s, {len(self.unwritten)} such")
                if self.too_many_unwritten():
                    GLOG.healthy = False
                continue
            self.unwritten.pop(rid, None)
            POOL.set(SLOT, "unwritten", len(self.unwritten))
            self.logged(rid)
            log(f"{rid} was cut off after it left: recorded now")
            count("calls")
            done += 1
        return done

    def too_many_unwritten(self) -> bool:
        return len(self.unwritten) >= self.MAX_UNWRITTEN

    @borrows
    def waiting(self) -> int:
        first, last = self.db().execute(  # asked as one, SQLite reads the whole queue for it
            "SELECT (SELECT MIN(n) FROM copies), (SELECT MAX(n) FROM copies)").fetchone()
        return 0 if first is None else last - first + 1  # at most: a kept copy leaves a gap

    @borrows
    def oldest(self, now: float) -> float:
        """When the oldest copy still waiting was queued; ``now`` if none is."""
        row = self.db().execute("SELECT at FROM copies ORDER BY n LIMIT 1").fetchone()
        return now if row is None else row[0]

    def send(self, body: bytes, rec: dict[str, Any] | None = None) -> bool:
        """Queue one copy, and with it the line that says so, both or neither: a copy sent
        again with other content would be taken for a second call. False when it could not
        be queued: the log line then says so."""
        try:
            if self.waiting() < self.MAX_WAITING:
                todo: list[tuple[str, tuple[Any, ...]]] = [("INSERT INTO copies (body, at) VALUES (?,?)", (body, time.time()))]
                if rec is not None and rec.get("outcome") == "forwarded":
                    todo.append(("UPDATE leaving SET copied=1, doc=? WHERE rid=?", (json.dumps({**rec, "yukti_copy": True}), rec["request_id"])))
                self._write(*todo)
                return True
            count("yukti_skipped")
        except sqlite3.Error as exc:
            count("yukti_failed")
            log(f"Yukti copy not queued: {exc}")
        return False

    def _post(self, body: bytes) -> int | None:
        conn, _ = CONNS.take(self.key, lambda: http.client.HTTPConnection(
            self.host, self.port, timeout=max(10.0, YUKTI_TIMEOUT_S)))
        resp = None
        try:
            conn.request("POST", self.base + "/v1/traces", body=body,
                         headers={"Authorization": f"Bearer {YUKTI_TOKEN}", "Content-Type": "application/json"})
            resp = conn.getresponse()
            resp.read()
            return resp.status
        except Exception:
            conn.close()
            resp = None
            return None
        finally:
            if resp is not None:
                CONNS.give(self.key, conn, resp)

    @borrows
    def deliver(self) -> int | None:
        """Send the oldest batch. How many left the queue, or None if Yukti did not take it."""
        rows = self.db().execute("SELECT n, body FROM copies ORDER BY n LIMIT ?", (self.BATCH,)).fetchall()
        if not rows:
            return 0
        spans = [x for _, body in rows for x in json.loads(body)["resourceSpans"]]
        status = self._post(json.dumps({"resourceSpans": spans}).encode())
        if status in (400, 413, 422, 500):  # one bad copy must not hold up the rest
            return self._one_by_one(rows)
        if status is None or not 200 <= status < 300:
            return None
        self._write(("DELETE FROM copies WHERE n<=? AND n>=?", (rows[-1][0], rows[0][0])))
        POOL.add(SLOT, "yukti_sent", len(rows))
        return len(rows)

    def _one_by_one(self, rows: list[tuple[int, bytes]]) -> int | None:
        gone, refused = 0, []
        for n, body in rows:
            status = self._post(body)
            if status is not None and 200 <= status < 300:
                self.db().execute("DELETE FROM copies WHERE n=?", (n,))
                count("yukti_sent")
                gone += 1
            elif status in (400, 413, 422, 500):
                refused.append((n, body, status))
            else:
                break
        for n, body, status in refused:
            if status == 500 and not gone:
                continue  # Yukti may be failing at everything
            spans = [x for r in json.loads(body)["resourceSpans"] for y in r.get("scopeSpans", ()) for x in y["spans"]]
            if any(a["key"] in ("data_labels", "resource") for x in spans for a in x["attributes"]):
                # it tells other pools what an agent holds. Kept, so that this pool soon
                # stops taking data in (flow_copy_behind) until someone looks
                log(f"Yukti refuses copy {n} ({status}), which says what an agent read: kept")
                continue
            self.db().execute("DELETE FROM copies WHERE n=?", (n,))
            count("yukti_failed")
            log(f"Yukti refuses copy {n} for good ({status}); the gateway log holds the call")
            gone += 1
        return gone or None

    def loop(self) -> None:
        only_worker(self.path + ".sender")
        wait = 0.0
        while True:
            try:
                sent = self.deliver()
            except Exception as exc:
                sent = None
                log(f"Yukti copies: {type(exc).__name__}: {exc}")
            if sent is None:
                if not wait:
                    log("Yukti is not taking copies; they wait on disk")
                wait = min(YUKTI_BACKOFF_S, max(0.25, wait * 2))
            else:
                if wait:
                    log("Yukti takes copies again")
                wait = 0.0
            if not sent:
                time.sleep(wait or 0.02)


YUKTI = YuktiCopy(os.path.join(STATE_DIR, "copies.db"))


# ------------------------------------------------------------------ upstream

_TLS: tuple[Any, ssl.SSLContext] | None = None  # which file it was built from, and the context


def stamp(path: str) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_ino, st.st_mtime_ns, st.st_size


def tls_context() -> ssl.SSLContext:
    """Built once for each CA file: loading it on every call cost a file read and a parse per call.

    A file that was replaced is read again. Read only once, a new CA made every call fail until
    somebody restarted the gateway. One that cannot be read changes nothing: the old one stays. An old
    list of what the CA took back ends by itself, at its own next-update time; then no server counts."""
    global _TLS
    file = tuple(stamp(f) for f in (CA_FILE, CRL_FILE) if f)
    had = _TLS
    if had is None or file != had[0]:
        try:
            ctx = ssl.create_default_context(cafile=CA_FILE)
            if CRL_FILE:
                ctx.load_verify_locations(cafile=CRL_FILE)
                ctx.verify_flags |= ssl.VerifyFlags.VERIFY_CRL_CHECK_CHAIN
            _TLS = (file, ctx)
        except OSError as exc:  # ssl.SSLError is one
            if had is None:
                raise
            log(f"the new CA or CRL file cannot be used, the one before still counts: {type(exc).__name__}: {exc}")
            _TLS = (file, had[1])
        return _TLS[1]
    return had[1]


def resolve_egress(host: str) -> tuple[str, str | None]:
    """('ok', address), ('denied', address) or ('unresolved', None).

    Every address the name resolves to must be allowed; one denied address refuses the
    call, so a name cannot pair a public address with an internal one.
    """
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):  # UnicodeError: not a name the resolver can take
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

    def __init__(self, host: str, address: str, context: ssl.SSLContext | None = None, **kw: Any) -> None:
        super().__init__(host, 443, context=context or tls_context(), **kw)
        self._address = address

    def connect(self) -> None:
        sock = socket.create_connection((self._address, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def forward(spec: dict[str, Any], args: dict[str, Any], host: str, address: str, rid: str,
            action_id: str | None = None, leave_by: float | None = None) -> tuple[int | None, bytes]:
    r = spec["request"]
    if "url_argument" in r:
        u = urllib.parse.urlsplit(args[r["url_argument"]])
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    else:
        path = r["path"].format(**{k: urllib.parse.quote(str(v), safe="") for k, v in args.items()})
    if action_id is not None:  # the venue's record names the receipt that allowed it
        args = {**args, spec["payment"]["idempotency_field"]: action_id}
    data = json.dumps(args).encode() if r.get("body") == "arguments" else None
    # A connection is reused only for the same name AND the same checked address, so
    # reuse never skips the egress check: this call's address was approved just now.
    # No retry: an upstream call that failed may already have had its effect.
    # Nor is one kept from before the CA file or its list of what it took back changed.
    try:
        ctx = tls_context()
    except OSError as exc:
        log(f"upstream {host}: the CA or CRL file cannot be used: {type(exc).__name__}: {exc}")
        return None, b""
    key = ("upstream", host, address, ctx)
    def fresh() -> http.client.HTTPConnection:
        return PinnedHTTPSConnection(host, address, context=ctx, timeout=UPSTREAM_TIMEOUT_S)
    # A payment never uses a kept connection: one the venue has just closed would fail
    # with nobody able to say whether the payment arrived.
    conn = fresh() if action_id is not None else CONNS.take(key, fresh)[0]
    resp = None
    try:
        # the service's own log can be joined to this gateway's line by the id
        headers = {"X-Request-Id": rid, **({"Content-Type": "application/json"} if data else {})}
        if leave_by is not None:
            # Connected first and looked at the clock after that: a gateway that is frozen right here
            # wakes up with a connection that the venue has given up.
            conn.connect()
            if time.time() > leave_by:
                raise TimeoutError("this payment waited too long to leave and was not sent")
        conn.request(r["method"], path, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.read(MAX_RESULT)  # a longer body leaves resp open: not reused
    except Exception as exc:
        log(f"upstream {host}: {type(exc).__name__}: {exc}")
        conn.close()
        resp = None
        return None, b""
    finally:
        if action_id is not None:
            conn.close()
        elif resp is not None:
            CONNS.give(key, conn, resp)


# ------------------------------------------------------------------ payments (section 8e)

_HEX64 = re.compile(r"[0-9a-f]{64}")
IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,200}")
RECEIPT_SCHEMA = "anumati.receipt/1"
RECEIPT_DERIVED = ("receipt_id", "leaf_hash", "root_ref")
# What Anumati judges a call by, and does not repeat in the receipt's action.
ENVELOPE = ("by", "grant", "principal_account", "client_ts_us", "policy_version")


def canonical(value: Any) -> bytes:
    """Anumati's one byte encoding: keys sorted, no spaces, ASCII only."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def payment_action(spec: dict[str, Any], args: dict[str, Any], principal: str, key: str, grant: Any, now_us: int) -> dict[str, Any]:
    """Anumati's action, built only from what the venue will be sent.

    The amount is worked out here. An agent that could state it could send the venue a
    larger order than the one that was judged.
    """
    p = spec["payment"]
    amount = 1
    for name in p["amount_minor"]:
        amount *= args[name]
    return {"action_id": hashlib.sha256(b"anumati.action-id/0\x00" + canonical({"key": key, "principal": principal})).hexdigest(),
            "by": principal, "grant": grant, "principal_account": PRINCIPAL_ACCOUNTS.get(principal, ""),
            "policy_version": POLICY_VERSION, "client_ts_us": now_us, **p["action"],
            **{field: args[name] for field, name in p["from"].items()}, "amount_minor": amount}


def may_go_again(earlier: Any, action: dict[str, Any], spec: dict[str, Any], now_us: int) -> dict[str, Any] | None:
    """The first receipt of a payment that was allowed and may never have left (Anumati, decision 0029).

    Only if its permission still stands, it is this exact payment, and the venue still takes a
    second one with this id as the first."""
    window = spec["payment"].get("same_id_is_one_payment_s", 0)
    if not window or not isinstance(earlier, dict) or earlier.get("stands") is not True:
        return None
    receipt = earlier.get("receipt")
    if usable_receipt(receipt, action) or receipt["decision"] != "allow":
        return None
    at = (receipt.get("decided_at") or {}).get("t_us")
    return receipt if type(at) is int and 0 <= now_us - at < window * 1_000_000 else None


def usable_receipt(receipt: Any, action: dict[str, Any]) -> str | None:
    """Why this is not a decision on exactly this payment, or None if it is."""
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        return "not a receipt this gateway knows"
    if receipt.get("region") != REGION:
        return "another region's receipt"
    if receipt.get("action") != {k: v for k, v in action.items() if k not in ENVELOPE}:
        return "a receipt for another payment"
    body = {k: v for k, v in receipt.items() if k not in RECEIPT_DERIVED}
    if receipt.get("receipt_id") != hashlib.sha256(b"\x00" + canonical(body)).hexdigest():
        return "the receipt does not match its own id"
    if receipt.get("decision") not in ("allow", "deny") or (receipt["decision"] == "allow") != (receipt.get("reason_code") == "ok"):
        return "no clear verdict"
    if receipt["decision"] == "allow" and (receipt.get("delegation_chain") or [None])[-1] != action["grant"]:
        return "allowed under another grant"
    return None


class SeenDecisions:
    """The last log of Anumati's decisions this pool was answered from, on disk.

    It goes back with every question. A decider that was put back from an older copy of its
    log does not hold it, and stops before it allows a payment twice (Anumati, decision 0027)."""

    def __init__(self, path: str) -> None:
        self.db = Database(path, "NORMAL")
        with self.db.borrow() as db:
            db.execute("CREATE TABLE IF NOT EXISTS seen (region TEXT PRIMARY KEY, length INTEGER NOT NULL, mark TEXT NOT NULL)")

    def last(self) -> dict[str, Any] | None:
        with self.db.borrow() as db:
            row = db.execute("SELECT length, mark FROM seen WHERE region=?", (REGION,)).fetchone()
        return None if row is None else {"length": row[0], "mark": row[1]}

    def keep(self, log_: Any) -> None:
        """Raises if it cannot be kept: then the payment is not sent."""
        if log_ is None:
            return  # an Anumati from before decision 0027
        if type(log_.get("length")) is not int or not re.fullmatch(r"[0-9a-f]{64}", str(log_.get("mark"))):
            raise ValueError("the decider's log is not named properly")
        with self.db.borrow() as db:
            db.execute("INSERT INTO seen VALUES (?,?,?) ON CONFLICT DO UPDATE SET length=excluded.length, mark=excluded.mark"
                       " WHERE excluded.length > seen.length", (REGION, log_["length"], log_["mark"]))


class Lookups:
    """What became of a payment that nobody heard an answer to: asked at the venue.

    A gateway killed after it wrote a payment down, or a venue that hangs up, leaves a payment that
    may or may not have been made. The venue's own list says which. It is asked when the agent sends
    the same key again, and in the background for every such payment that left through this pool.
    It only reads: nothing is ever sent again from here.

    * ``at_venue``: the venue has it, once, and as it was judged.
    * ``at_venue_differently``, ``at_venue_more_than_once``: a person has to look.
    * ``never_arrived``: the venue does not have it and never will. Said only when the payment can no
      longer leave (PAYMENT_LEAVES_WITHIN_S) and nothing on its way can still arrive (final_after_s).
    * nothing, for as long as none of these is sure.

    Each question is a request that leaves the gateway, so it has a line in the log like any other,
    for no agent, with the answer under ``settles``.
    """

    TIMEOUT_S = 2.0
    KEPT_S = 86_400.0

    def __init__(self, box: YuktiCopy) -> None:
        self.box = box

    @staticmethod
    def of(spec: dict[str, Any] | None) -> dict[str, Any] | None:
        return ((spec or {}).get("payment") or {}).get("lookup")

    @staticmethod
    def opened(rec: dict[str, Any], args: dict[str, Any], action_id: str, mine: bool) -> tuple[str, tuple[Any, ...]]:
        """Written together with the call that leaves. ``at`` is after the question to Anumati, so the
        payment leaves by at + PAYMENT_LEAVES_WITHIN_S or never, through whichever gateway."""
        now = time.time()
        return ("INSERT OR IGNORE INTO payments (action_id, args_sha256, tool, args, principal, at, mine, next) VALUES (?,?,?,?,?,?,?,?)",
                (action_id, rec["args_sha256"], rec["tool"], json.dumps(args), rec["principal"], now, int(mine), now + UPSTREAM_TIMEOUT_S + 2))

    def answered(self, action_id: str) -> None:
        self.box._write(("DELETE FROM payments WHERE action_id=? AND mine=1", (action_id,)))

    COLUMNS = "action_id, args_sha256, tool, args, principal, at, tries, asked, found"

    def _rows(self, where: str, *values: Any) -> list[dict[str, Any]]:
        with self.box.db.borrow() as db:
            return [dict(zip(self.COLUMNS.split(", "), r, strict=True)) for r in db.execute(f"SELECT {self.COLUMNS} FROM payments WHERE {where}", values)]

    def ask(self, rec: dict[str, Any], args: dict[str, Any], action_id: str) -> dict[str, Any] | None:
        """For an agent that is waiting: what is known, or can be learned now."""
        rows: list[dict[str, Any]] = []
        while not rows:  # twice at most: the first sending may be answered in between, which takes its row away, and nobody takes ours
            self.box._write(self.opened(rec, args, action_id, False))
            rows = self._rows("action_id=? AND args_sha256=?", action_id, rec["args_sha256"])
        row = rows[0]
        if row["found"]:
            return json.loads(row["found"])
        if 0 <= time.time() - row["asked"] < 1.0:  # an agent that repeats itself does not flood the venue
            return None
        self.box._write(("UPDATE payments SET asked=? WHERE action_id=? AND args_sha256=?", (time.time(), action_id, rec["args_sha256"])))
        return self.look(row)[1]

    @staticmethod
    def read(spec: dict[str, Any], args: dict[str, Any], action_id: str, status: int | None, body: bytes, final: bool) -> dict[str, Any] | None:
        """What the venue's answer proves, or None. Anything odd proves nothing."""
        look, id_field = spec["payment"]["lookup"], spec["payment"]["idempotency_field"]
        try:
            doc = json.loads(body) if status == 200 else None
        except ValueError:
            return None
        got = doc.get(look["list"]) if isinstance(doc, dict) else None
        if not isinstance(got, list) or not all(isinstance(x, dict) for x in got):
            return None
        if any(x.get(id_field) != action_id for x in got):
            return None  # it did not look for this id, so what is missing here may be elsewhere
        if not got:
            return {"says": "never_arrived", "reference": None} if final else None
        reference = [x.get(look["reference"]) for x in got]
        if len(got) > 1:
            return {"says": "at_venue_more_than_once", "reference": reference}
        same = all(type(got[0].get(field)) is type(args[name]) and got[0][field] == args[name] for name, field in look["fields"].items())
        return {"says": "at_venue" if same else "at_venue_differently", "reference": reference[0]}

    def look(self, row: dict[str, Any]) -> tuple[bool, dict[str, Any] | None]:
        """Whether the venue answered at all, and what is known now."""
        spec, aid, begun = TOOLS.get(row["tool"]), row["action_id"], time.time()
        look = self.of(spec)
        if spec is None or look is None:  # the tool table changed since
            self._later(row, begun, begun + 300)
            return True, None
        host, rid = spec["upstream"], uuid.uuid4().hex
        final_at = row["at"] + look["final_after_s"]
        status, found = None, None
        verdict, address = resolve_egress(host)
        if verdict != "denied" and address:
            rec: dict[str, Any] = {
                "v": V, "ts": now_rfc3339(), "request_id": rid, "gateway_id": GATEWAY_ID, "principal": None, "token_jti": None,
                "capability": None, "tool": "payment_lookup", "target": host, "args_sha256": row["args_sha256"], "outcome": "forwarded",
                "gateway_reason": None, "anumati": None, "instruction_id": None, "upstream_status": None, "upstream_address": address,
                "completed_at": None, "yukti_copy": False, "data_labels": [], "resource": None, "access": "read", "held_classes": [],
                "release_id": None, "resource_labels": [], "origin": {},
                "settles": {"action_id": aid, "tool": row["tool"], "principal": row["principal"], "says": None, "reference": None}}
            try:
                self.box.leaves(rec, "tool_call", copied=1)  # Yukti judges what agents do, and this is not one
                conn = PinnedHTTPSConnection(host, address, timeout=self.TIMEOUT_S)
                try:
                    conn.request("GET", look["path"].format(id=urllib.parse.quote(aid, safe="")), headers={"X-Request-Id": rid})
                    r = conn.getresponse()
                    body = r.read(MAX_RESULT)
                    status = r.status
                    found = self.read(spec, json.loads(row["args"]), aid, status, body, begun >= final_at)
                except Exception as exc:
                    log(f"lookup of payment {aid[:16]} at {host}: {type(exc).__name__}: {exc}")
                finally:
                    conn.close()
                rec["upstream_status"], rec["completed_at"] = status, now_rfc3339() if status is not None else None
                rec["settles"].update(found or {})
                GLOG.write(rec)  # first the record, then the word
                self.box.logged(rid)
            except (OSError, sqlite3.Error) as exc:
                log(f"lookup of payment {aid[:16]} is not on record: {exc}")
                found = None
            finally:
                self.box.active.discard(rid)
        if found is None:
            after = begun + min(60.0, 2.0 ** (row["tries"] + 1))
            self._later(row, begun, min(after, final_at + 0.5) if begun < final_at else after)
        else:
            self.box._write(("UPDATE payments SET found=?, asked=? WHERE action_id=? AND args_sha256=?", (json.dumps(found), begun, aid, row["args_sha256"])))
            if found["says"] not in ("at_venue", "never_arrived"):
                log(f"payment {aid} is {found['says']}: a person has to look")
        return status is not None, found

    def _later(self, row: dict[str, Any], asked: float, then: float) -> None:
        self.box._write(("UPDATE payments SET tries=tries+1, asked=?, next=? WHERE action_id=? AND args_sha256=?",
                         (asked, then, row["action_id"], row["args_sha256"])))

    def turn(self) -> int:
        """Ask for every payment of this pool that is due. How many were settled."""
        done = 0
        for row in self._rows("mine=1 AND found IS NULL AND next<=? ORDER BY next LIMIT 100", time.time()):
            answered, found = self.look(row)
            done += found is not None
            if not answered:
                break  # the venue is away: the others would only wait for it too
        return done

    def open(self) -> dict[str, Any]:
        with self.box.db.borrow() as db:
            n, first = db.execute("SELECT COUNT(*), MIN(at) FROM payments WHERE mine=1 AND found IS NULL AND at<?",
                                  (time.time() - UPSTREAM_TIMEOUT_S - 2,)).fetchone()  # a younger one is on its way
        return {"not_settled": n, "oldest_s": round(time.time() - first, 1) if n else 0}

    def loop(self) -> None:
        only_worker(self.box.path + ".lookups")
        cleaned = 0.0
        while True:
            try:
                self.turn()
                if time.time() - cleaned > 600:
                    cleaned = time.time()
                    self.box._write(("DELETE FROM payments WHERE (mine=0 OR found IS NOT NULL) AND at<?", (cleaned - self.KEPT_S,)))
            except Exception as exc:
                log(f"payment lookups: {type(exc).__name__}: {exc}")
            time.sleep(0.5)


LOOKUPS = Lookups(YUKTI)
SEEN = SeenDecisions(os.path.join(STATE_DIR, "anumati.db"))
_DECIDER = [0]  # which address answered last


REFUSED = "refused as malformed: "


def ask_anumati(action: dict[str, Any]) -> tuple[dict[str, Any] | None, str, Any]:
    """The receipt for this payment, or None and why there is none; and what is said of an earlier one.

    A region has one decider in charge and may have others standing by: the addresses in
    ``GATEWAY_ANUMATI_URL``, comma separated. The next one is asked only if this one cannot have
    decided: it could not be reached, or it says it is standing by. After anything else the
    answer may have been lost on the way back, and a second question under the same action id
    could only be told ``replayed``.
    """
    urls = [u.strip().rstrip("/") for u in ANUMATI_URL.split(",") if u.strip()]
    if not urls:
        return None, "no decider is configured", None
    why = ""
    for _ in urls:
        n = _DECIDER[0] % len(urls)
        u = urllib.parse.urlsplit(urls[n])
        conn = http.client.HTTPConnection(u.hostname or "", u.port or 80, timeout=ANUMATI_TIMEOUT_S)
        try:
            body = json.dumps({"region": REGION, "action": action, "seen": SEEN.last()}).encode()
            try:
                conn.connect()
            except OSError as exc:
                why = f"{type(exc).__name__}: {exc}"
                _DECIDER[0] = n + 1
                continue
            conn.request("POST", "/v1/check", body, {"Authorization": f"Bearer {ANUMATI_TOKEN}", "Content-Type": "application/json"})
            r = conn.getresponse()
            doc = json.loads(r.read(MAX_BODY))
            if r.status == 503 and doc.get("standby") is True:
                why = "every decider is standing by"
                _DECIDER[0] = n + 1
                continue
            if r.status == 400:  # refused before anything was decided (its decision 0031): nothing was paid
                return None, REFUSED + str(doc.get("error"))[:200], None
            if r.status != 200:
                return None, f"HTTP {r.status}: {str(doc.get('error'))[:200]}", None
            SEEN.keep(doc.get("log"))
            problem = usable_receipt(doc.get("receipt"), action)
            return (None, problem, None) if problem else (doc["receipt"], "", doc.get("earlier"))
        except Exception as exc:
            _DECIDER[0] = n + 1  # for the next payment; this one may have been decided
            return None, f"{type(exc).__name__}: {exc}", None
        finally:
            conn.close()
    return None, why, None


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
    return canonical_host(u.hostname)


def args_valid(spec: dict[str, Any], args: Any) -> bool:
    if not isinstance(args, dict):
        return False
    if spec.get("money_moving") and set(args) != set(spec["arguments"]):
        return False  # an argument nobody judged must not reach the venue
    for name, rule in spec.get("arguments", {}).items():
        value = args.get(name)
        if isinstance(rule, list):  # a whole number, [lowest, highest]
            if type(value) is not int or not rule[0] <= value <= rule[1]:
                return False
        elif not isinstance(value, str) or not re.fullmatch(rule, value):
            return False
    return target_of(spec, args) is not None


WAITS = {"no_request_known": "nobody told this gateway what the user wrote", "not_asked": "the user did not plainly ask for a payment",
         "not_as_asked": "the user asked for something else, or it is not clear which", "asked_and_paid": "the user asked for it once, and another payment answered that",
         "cannot_tell": "the record of what the user wrote cannot be read"}


def must_be_asked(agent: str, spec: dict[str, Any]) -> bool:
    """Not where the permission itself is for one payment, signed for one bill: that is the request."""
    return bool(ASKED_FOR & {agent, "*"}) and not spec["payment"].get("permission_is_the_request")


def was_asked(rec: dict[str, Any], spec: dict[str, Any], args: dict[str, Any], key: str) -> bool:
    try:
        rec["asked"] = RUNS.may_pay(rec, spec, args, key)
    except sqlite3.Error as exc:
        log(f"{rec['request_id']} not known who asked: {exc}")
        rec["asked"] = {"why": "cannot_tell"}
    if rec["asked"].get("by") == "person":  # that person gave every value
        rec["origin"] = {"origin.asked": "yes", "origin.user": sorted(args)}
    return rec["asked"]["why"] is None


for _name, _t in TOOLS.items():  # here, because the forms are read by the code above
    if _t.get("money_moving") and _t["payment"].get("asked_as"):
        if any(set(re.findall(r"\{(\w+)\}", f)) != set(_t["arguments"]) or not _t.get("origin") for f in _t["payment"]["asked_as"]):
            raise SystemExit(f"tool {_name!r}: each sentence in asked_as must name every argument, once")
        forms_of(_t)
    elif ASKED_FOR and _t.get("money_moving") and not _t["payment"].get("permission_is_the_request"):
        raise SystemExit(f"tool {_name!r} moves money: payment.asked_as must list the sentences that ask for it")


def tools_call(auth: str | None, params: dict[str, Any], proofs: list[str] | None = None) -> tuple[int, dict[str, Any]]:
    try:
        return one_call(auth, params, proofs or [])
    finally:
        SHARES.leave()


def one_call(auth: str | None, params: dict[str, Any], proofs: list[str]) -> tuple[int, dict[str, Any]]:
    received = now_rfc3339()
    rid = uuid.uuid4().hex
    tool = params.get("name") if isinstance(params.get("name"), str) else None
    args = params.get("arguments", {})
    spec = TOOLS.get(tool) if tool else None
    rec: dict[str, Any] = {
        **blank_record(received, rid),
        "tool": tool, "target": target_of(spec, args) if spec and isinstance(args, dict) else None,
        "args_sha256": hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest(),
        "data_labels": list(spec.get("data_labels", ())) if spec else [], "access": spec.get("access") if spec else None,
    }
    http_status, upstream_body = 200, b""
    action_id: str | None = None  # set only by Anumati's allow
    leave_by: float | None = None

    def block(reason: str) -> None:
        rec["gateway_reason"] = reason

    claims: dict[str, Any] | None = None
    # 1. token
    try:
        claims = caller_of(auth, proofs)
        rec["principal"], rec["token_jti"] = claims["azp"], claims.get("jti")
    except TokenError as exc:
        block("token_invalid")
        http_status = 401
        log(f"{rid} token_invalid: {exc}")
    except Exception as exc:  # the realm keys could not be fetched: fail closed
        block("token_invalid")
        http_status = 401
        log(f"{rid} token_invalid (could not verify): {type(exc).__name__}: {exc}")
    if claims is not None:  # over its share nothing more is done: no check, and one line for many (Refusals)
        try:
            SHARES.enter(claims["azp"])
        except TooMany as exc:
            REFUSALS.add(claims["azp"], claims.get("jti"), str(exc))
            raise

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
    # 3. active Yukti instruction (not lifted, not past expires_at)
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
    # data flow: what this agent holds against where the call goes, on this pool's own record
    if rec["gateway_reason"] is None and spec.get("resource"):
        rec["resource"] = spec["resource"].format(**args)
    if rec["gateway_reason"] is None and FLOW is not None:
        try:
            reason = FLOW.before(rec, spec, args)
        except sqlite3.Error as exc:  # what it holds is unknown: nothing leaves
            reason = "flow_state_unavailable"
            log(f"{rid} flow_state_unavailable: {exc}")
        if reason is not None:
            block(reason)
    # who asked, and where the values came from: reported to Yukti, and stops nothing here
    if RUNS is not None and rec["gateway_reason"] in (None, "destination_not_granted", "data_flow_held"):
        try:
            rec["origin"] = RUNS.judge(rec, spec, args, FLOW is not None and FLOW.grants_host(rec["principal"], rec["target"]))
        except sqlite3.Error as exc:  # Yukti holds a call that nothing was said about
            log(f"{rid} not known who asked: {exc}")
    # 4. Anumati, money-moving tools only
    if rec["gateway_reason"] is None and spec.get("money_moving"):
        principal = PRINCIPAL_MAP.get(rec["principal"])
        if principal is None:
            block("principal_unmapped")
        else:
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            key, grant = meta.get("anumati/idempotency-key"), meta.get("anumati/grant")
            if not isinstance(key, str) or not IDEMPOTENCY_KEY.fullmatch(key):
                block("idempotency_key_missing")
            elif address is None:  # asking would use up the key for a payment that cannot leave
                block("upstream_unresolved")
            elif grant is not None and not isinstance(grant, str):
                block("invalid_arguments")
            elif must_be_asked(rec["principal"], spec) and not was_asked(rec, spec, args, key):
                block("payment_not_asked")
            else:
                payment = payment_action(spec, args, principal, key, grant, time.time_ns() // 1000)
                receipt, why, earlier = ask_anumati(payment)
                if receipt is not None and receipt["reason_code"] == "replayed":
                    receipt = may_go_again(earlier, payment, spec, time.time_ns() // 1000) or receipt
                if receipt is None:
                    block("check_refused" if why.startswith(REFUSED) else "check_unavailable")
                    log(f"{rid} {rec['gateway_reason']}: {why}")
                else:
                    rec["anumati"] = {"verdict": receipt["decision"], "reason": receipt["reason_code"],
                                      "action_id": payment["action_id"], "receipt_id": receipt["receipt_id"], "schema": RECEIPT_SCHEMA}
                    if receipt["decision"] == "allow":
                        action_id = payment["action_id"]
                        leave_by = payment["client_ts_us"] / 1e6 + PAYMENT_LEAVES_WITHIN_S
                # a refusal that comes before Anumati looks at the id says nothing about an earlier payment under it
                if rec["asked"] and (rec["anumati"] or {}).get("verdict") == "deny" and rec["anumati"]["reason"] not in ("replayed", "clock_skew", "policy_version_mismatch"):
                    with contextlib.suppress(sqlite3.Error):
                        RUNS.not_paid(rec, args, key)
    # 5. forward: a payment only with an action id, so only after an allow
    action = spec["action"] if spec else "tool_call"
    left_ns: int | None = None
    if rec["gateway_reason"] is None and (action_id is not None or not (spec or {}).get("money_moving")):
        rec["outcome"] = "forwarded"
        try:
            left_ns = YUKTI.leaves(rec, action, *([LOOKUPS.opened(rec, args, action_id, True)] if action_id is not None and LOOKUPS.of(spec) else []))
        except sqlite3.Error as exc:  # nothing leaves that could go unrecorded
            rec["outcome"] = "blocked"
            block("flow_state_unavailable")
            log(f"{rid} not sent, it could not be written down: {exc}")
    try:
        if left_ns is not None:
            # an unresolvable name is forwarded-and-unreachable, like a refused connection
            status, upstream_body = forward(spec, args, rec["target"], address, rid, action_id, leave_by) if address else (None, b"")
            rec["upstream_status"] = status
            rec["completed_at"] = now_rfc3339() if status is not None else None
            if FLOW is not None and spec.get("resource") and spec["access"] != "write":
                try:
                    FLOW.after(rec, spec)
                except sqlite3.Error as exc:  # what it would bring in is unknown: keep the answer back
                    rec["gateway_reason"] = "flow_state_unavailable"
                    log(f"{rid} answer kept back: {exc}")
            if RUNS is not None and status is not None and status < 400:
                try:
                    RUNS.answered(rec, spec, upstream_body)
                except sqlite3.Error as exc:  # its values stay unknown, and unknown is held
                    log(f"{rid} what was read is not noted: {exc}")
            # data goes out when the call leaves, and comes in when it is answered
            if action != "network_egress" and (rec["data_labels"] or (rec["resource"] and rec["access"] != "write")):
                left_ns = None
        rec["yukti_copy"] = span_copy(rec, action, left_ns)
        key = GLOG.write(rec)  # raises: the handler answers 500 and the gateway refuses new calls
        if rec["outcome"] == "forwarded":
            YUKTI.logged(rid)
    finally:
        YUKTI.active.discard(rid)  # what is not struck out by now is finished later
    count("calls")

    meta_out = {"gateway/request_id": rid, "gateway/outcome": rec["outcome"],
                "gateway/reason": rec["gateway_reason"], "gateway/log_object": key}
    if rec["asked"]:
        meta_out["gateway/asked"] = rec["asked"]["why"] or "yes"
    if rec["held_classes"]:
        # what a person needs to release this exact call
        meta_out.update({"gateway/held_classes": rec["held_classes"], "gateway/args_sha256": rec["args_sha256"]})
    if rec["anumati"]:
        meta_out.update({"anumati/receipt_id": rec["anumati"]["receipt_id"], "anumati/action_id": rec["anumati"]["action_id"],
                         "anumati/reason": rec["anumati"]["reason"]})
    if spec and spec.get("money_moving"):
        # Anumati may have decided, or the venue may have paid, without this gateway hearing it.
        # The same key is always safe to send again; a new one would be a second payment.
        meta_out["gateway/outcome_unknown"] = unknown = (
            rec["gateway_reason"] == "check_unavailable" or (rec["anumati"] or {}).get("reason") == "replayed"
            or (rec["outcome"] == "forwarded" and (rec["upstream_status"] is None or rec["upstream_status"] == 408 or rec["upstream_status"] >= 500)))
        if rec["anumati"] and LOOKUPS.of(spec):
            settled = None
            try:
                if unknown:
                    settled = LOOKUPS.ask(rec, args, rec["anumati"]["action_id"])
                elif rec["outcome"] == "forwarded":
                    LOOKUPS.answered(rec["anumati"]["action_id"])
            except sqlite3.Error as exc:
                log(f"{rid} its outcome could not be looked up: {exc}")
            if settled is not None:
                meta_out.update({"gateway/outcome_unknown": False, "gateway/settled": settled["says"], "gateway/venue_reference": settled["reference"]})
                text = {"at_venue": "this payment is at the venue, once; it was not sent again",
                        "never_arrived": "this payment never reached the venue and no longer can; to pay, use a new idempotency key"}.get(
                    settled["says"], "the venue's record of this payment is not what was allowed: a person has to look before anything is paid again")
                return 200, {"content": [{"type": "text", "text": text}], "isError": settled["says"] != "at_venue", "_meta": meta_out}
        if unknown:
            return 200, {"content": [{"type": "text", "text": "the outcome of this payment is not known here: look it up at the venue by "
                                      "anumati/action_id before paying again; a new idempotency key is a new payment"}],
                         "isError": True, "_meta": meta_out}
    if rec["outcome"] == "forwarded" and rec["gateway_reason"] is None:
        ok = rec["upstream_status"] is not None and rec["upstream_status"] < 400
        text = upstream_body.decode("utf-8", "replace") if rec["upstream_status"] is not None else "upstream unreachable"
        return 200, {"content": [{"type": "text", "text": text}], "isError": not ok, "_meta": meta_out}
    if rec["gateway_reason"] == "payment_not_asked":
        return http_status, {"content": [{"type": "text", "text": f"not paid: {WAITS[rec['asked']['why']]}. A person can confirm exactly this payment."}],
                             "isError": True, "_meta": meta_out}
    return http_status, {"content": [{"type": "text", "text": f"blocked by the gateway: {rec['gateway_reason']}" if rec["gateway_reason"]
                                      else f"denied by Anumati: {rec['anumati']['reason']}"}], "isError": True, "_meta": meta_out}


# ------------------------------------------------------------------ HTTP

def tools_list() -> dict[str, Any]:
    out = []
    for name, s in TOOLS.items():
        props = {a: {"type": "integer", "minimum": p[0], "maximum": p[1]} if isinstance(p, list) else {"type": "string", "pattern": p}
                 for a, p in s.get("arguments", {}).items()}
        schema: dict[str, Any] = {"type": "object", "properties": props, "required": list(props)}
        if s.get("money_moving"):
            schema["additionalProperties"] = False
        out.append({"name": name, "description": s.get("description", ""), "inputSchema": schema})
    return {"tools": out}


INFLIGHT = threading.BoundedSemaphore(MAX_INFLIGHT)
HEARTBEAT_STALE_S = 3.0


def pool_health() -> dict[str, Any]:
    """The pool's state from the shared counters: whichever worker answers, the same view.

    A worker counts as up if its heartbeat (written every second) is under 3 s old and
    its log is writable. The pool is ok only if every worker is up.
    """
    now = time.time()
    workers = []
    for i, sl in enumerate(POOL.slots()):
        up = now - sl["heartbeat"] < HEARTBEAT_STALE_S and sl["healthy"] == 1
        workers.append({"gateway_id": f"{POOL_ID}-{chr(ord('a') + i)}", "up": up, "pid": int(sl["pid"]),
                        **{k: int(sl[k]) for k in PoolStats.FIELDS if k not in ("pid", "started_at", "heartbeat", "healthy")}})
    total = {k: sum(w[k] for w in workers) for k in ("calls", "refused_capacity", "refused_agent_limit", "refused_log_unavailable", "refused_connections", "unwritten")}
    return {
        "ok": all(w["up"] for w in workers), "pool_id": POOL_ID, "served_by": GATEWAY_ID, "region": REGION, "v": V,
        "processes": PROCESSES,
        "yukti_copy": {k: sum(w[f"yukti_{k}"] for w in workers) for k in ("sent", "failed", "skipped")}
                      | {"waiting": YUKTI.waiting()},
        "instructions": INSTRUCTIONS.count(),
        "payments": LOOKUPS.open(),
        # pool totals; each worker enforces its own share
        "max_inflight": MAX_INFLIGHT * PROCESSES, "max_connections": MAX_CONNECTIONS * PROCESSES,
        "max_inflight_per_process": MAX_INFLIGHT, "max_connections_per_process": MAX_CONNECTIONS,
        **total, "workers": workers,
        "connections_reused": CONNS.reused, "connections_opened": CONNS.opened,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "reference-gateway/" + V
    sys_version = ""
    # Keep-alive: an agent's calls reuse one connection instead of a new one per call.
    # Every response carries Content-Length, which HTTP/1.1 keep-alive needs.
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT_S
    # TCP_NODELAY on every accepted connection. The handler writes the headers and then
    # the body; on a kept-alive connection Nagle's algorithm held the body until the
    # client acknowledged the headers, and clients delay that acknowledgement, so every
    # answer after the first waited about 40 ms (measured 2026-12-21, GW-X20).
    disable_nagle_algorithm = True

    def log_message(self, fmt: str, *a: Any) -> None:
        pass

    def _send(self, status: int, doc: dict[str, Any] | None, headers: dict[str, str] | None = None) -> None:
        body = b"" if doc is None else json.dumps(doc).encode()
        self.send_response(status)
        if doc is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Any:
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > MAX_BODY:  # a negative length would read until the client hangs up
            raise ValueError("bad body length")
        doc = json.loads(self.rfile.read(n) or b"null")
        # half of a surrogate pair is legal in a JSON escape but is no character: no log,
        # database or Yukti could store it (UnicodeEncodeError is a ValueError)
        json.dumps(doc, ensure_ascii=False).encode()
        return doc

    def _instruction_caller(self) -> str | None:
        return self._caller(INSTRUCTION_TOKENS)

    def _caller(self, tokens: dict[str, str]) -> str | None:
        auth = self.headers.get("Authorization", "")
        tok = auth[7:].strip() if auth.startswith("Bearer ") else ""
        for name, secret in tokens.items():
            if tok and hmac.compare_digest(tok.encode(), secret.encode()):
                return name
        return None

    def do_GET(self) -> None:
        if self.path == "/healthz":
            doc = pool_health()
            self._send(200 if doc["ok"] and GLOG.healthy else 503, doc)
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
            status, doc = INSTRUCTIONS.apply(body, caller)
            return self._send(status, doc)
        if self.path == "/v1/enforcement/lifts":
            caller = self._instruction_caller()
            if caller is None:
                return self._send(401, {"error": "unauthorized"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "lift must be a JSON object"})
            status, doc = INSTRUCTIONS.lift(body, caller)
            return self._send(status, doc)
        if self.path == "/v1/runs" and RUNS is not None:
            caller = self._caller(RUN_TOKENS)
            if caller is None:
                return self._send(401, {"error": "unauthorized"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "run must be a JSON object"})
            try:
                status, doc = RUNS.bind(body, caller)
            except sqlite3.Error as exc:
                log(f"a run could not be written down: {exc}")
                status, doc = 503, {"error": "not written down; send it again"}
            return self._send(status, doc)
        if self.path == "/v1/confirmations" and CONFIRM_TOKENS and RUNS is not None:
            caller = self._caller(CONFIRM_TOKENS)
            if caller is None:
                return self._send(401, {"error": "unauthorized"})
            if not isinstance(body, dict):
                return self._send(400, {"error": "confirmation must be a JSON object"})
            try:
                status, doc = RUNS.confirm(body, caller)
            except sqlite3.Error as exc:
                log(f"a confirmation could not be written down: {exc}")
                status, doc = 503, {"error": "not written down; send it again"}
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
                status, result = tools_call(self.headers.get("Authorization"), params, self.headers.get_all("DPoP"))
            except TooMany as exc:
                count("refused_agent_limit")
                return self._send(429, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": f"{exc}; retry"}},
                                  {"Retry-After": str(exc.retry_after)})
            except OSError as exc:
                return self._send(500, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": str(exc)}})
            except Exception:  # a fault in this gateway: say so, never just hang up
                log(f"tools/call failed: {traceback.format_exc()}")
                return self._send(500, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32000, "message": "gateway error"}})
            finally:
                INFLIGHT.release()
            return self._send(status, {"jsonrpc": "2.0", "id": rpc_id, "result": result})
        # every other method needs a valid token too, but is not a tool call and is not logged
        try:
            caller_of(self.headers.get("Authorization"), self.headers.get_all("DPoP") or [])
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
    """While the log is unwritable, try a real test write every second; calls stay refused until
    one succeeds. While it is writable, finish what was cut off, first of all after a start."""
    while True:
        try:
            if GLOG.healthy or YUKTI.too_many_unwritten():
                YUKTI.finish_cut_off()
        except Exception as exc:
            log(f"calls that were cut off are not recorded yet: {type(exc).__name__}: {exc}")
        time.sleep(1)
        if not GLOG.healthy and not YUKTI.too_many_unwritten() and GLOG.probe():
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

    def server_bind(self) -> None:
        # Every worker binds the same port; the kernel spreads new connections across
        # them. Linux allows this only for sockets of the same user.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        super().server_bind()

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
        if pool is self.slots:
            now_open = POOL.add(SLOT, "connections_open")
            if now_open > POOL.get(SLOT, "connections_peak"):
                POOL.set(SLOT, "connections_peak", now_open)
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release(pool)
            raise

    def _release(self, pool: threading.BoundedSemaphore) -> None:
        if pool is self.slots:
            POOL.add(SLOT, "connections_open", -1)
        pool.release()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release(self._pool(client_address))


def heartbeat_loop() -> None:
    while True:
        POOL.set(SLOT, "healthy", 1 if GLOG.healthy else 0)
        POOL.set(SLOT, "heartbeat", time.time())
        time.sleep(1.0)


def worker_main() -> None:
    # kill -USR1 <pid> prints what every thread is doing, for a gateway that seems stuck
    faulthandler.register(signal.SIGUSR1, all_threads=True)
    POOL.set(SLOT, "pid", os.getpid())
    POOL.set(SLOT, "started_at", time.time())
    threading.Thread(target=heartbeat_loop, daemon=True, name="heartbeat").start()
    threading.Thread(target=ack_loop, daemon=True, name="ack-loop").start()
    threading.Thread(target=probe_loop, daemon=True, name="log-probe").start()
    threading.Thread(target=YUKTI.loop, daemon=True, name="yukti-copies").start()
    threading.Thread(target=REFUSALS.loop, daemon=True, name="refused-calls").start()
    if any(LOOKUPS.of(t) for t in TOOLS.values()):
        threading.Thread(target=LOOKUPS.loop, daemon=True, name="payment-lookups").start()
    if RUNS is not None:
        threading.Thread(target=RUNS.loop, daemon=True, name="old-runs").start()
    if FLOW is not None:
        threading.Thread(target=FLOW.loop, daemon=True, name="flow-policy").start()
    port = int(ENV.get("GATEWAY_PORT", "8090"))
    server = BoundedServer(("0.0.0.0", port), Handler)
    log(f"{GATEWAY_ID} (pid {os.getpid()}) of pool {POOL_ID}, {PROCESSES} process(es), region {REGION}, "
        f"interface v{V}, listening on :{port}; tools {sorted(TOOLS)}; "
        f"egress denied to {[str(n) for n in EGRESS_DENY]}; per process max {MAX_INFLIGHT} calls in flight, "
        f"{MAX_CONNECTIONS} connections; "
        + (f"payments decided by {ANUMATI_URL}" if ANUMATI_URL else "no Anumati decider configured, every payment is blocked"))

    def stop(signum: int, _frame: Any) -> None:
        raise SystemExit  # out of serve_forever; what was refused last is still written down
    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        REFUSALS.write()
        os._exit(0)  # as before, nothing waits for calls under way: they are finished after the next start


def supervise() -> None:
    """Start the workers and restart any that exits; on SIGTERM stop them and exit.

    The supervisor binds no socket and handles no call. A worker that exits within 5 s
    of starting is restarted after 1 s, so a crash loop does not spin. Its counters are
    kept, so the pool's totals stay cumulative across restarts.
    """
    os.makedirs(STATE_DIR, exist_ok=True)
    pool = PoolStats(POOL_STATS_PATH, PROCESSES, create=True)
    AgentShares(POOL_STATS_PATH + ".agents", create=True)
    Proofs(POOL_STATS_PATH + ".proofs", create=True)
    procs: dict[int, tuple[subprocess.Popen[bytes], float]] = {}
    stopping = False

    def start(k: int) -> None:
        env = {**ENV, "GATEWAY_WORKER": str(k)}
        procs[k] = (subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__)], env=env), time.time())

    def stop(signum: int, _frame: Any) -> None:
        nonlocal stopping
        stopping = True
        for p, _ in procs.values():
            if p.poll() is None:
                p.terminate()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"supervisor (pid {os.getpid()}) starting {PROCESSES} worker(s) for pool {POOL_ID}")
    for k in range(PROCESSES):
        start(k)
    while not stopping:
        time.sleep(0.2)
        for k, (p, started) in list(procs.items()):
            rc = p.poll()
            if rc is None or stopping:
                continue
            pool.set(k, "healthy", 0)
            pool.set(k, "heartbeat", 0)
            pool.set(k, "connections_open", 0)
            restarts = pool.add(k, "restarts")
            log(f"worker {POOL_ID}-{chr(ord('a') + k)} (pid {p.pid}) exited with {rc}; restart {int(restarts)}")
            if time.time() - started < 5:
                time.sleep(1.0)
            start(k)
    deadline = time.time() + 10
    for p, _ in procs.values():
        try:
            p.wait(timeout=max(0.1, deadline - time.time()))
        except subprocess.TimeoutExpired:
            p.kill()
    log("supervisor stopped")


def main() -> None:
    if WORKER is None:
        supervise()
    else:
        worker_main()


if __name__ == "__main__":
    main()
