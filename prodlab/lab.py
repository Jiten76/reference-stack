"""Production lab: build it, break it, check that nothing leaves that should not.

    YUKTI_SRC=<yukti>/src <yukti>/.venv/bin/python prodlab/lab.py [up|test|down|all]

The proof that a call was stopped is the upstream's own record of what arrived, not the
gateway's answer. Failures are real: containers are killed, networks are cut.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

HERE = Path(__file__).resolve().parent
RUN = HERE / ".run"
AGENTS = int(os.environ.get("LAB_AGENTS", "1000"))

def secrets_of_this_lab() -> dict[str, str]:
    """Passwords and tokens, made for one lab and removed with it."""
    where = RUN / "secrets.env"
    if not where.exists():
        RUN.mkdir(exist_ok=True)
        where.touch(mode=0o600)
        where.write_text("".join(f"{k}={secrets.token_hex(24)}\n" for k in (
            "S3_USER", "S3_SECRET", "GATEWAY_TOKEN", "DIRECT_TOKEN", "OPERATOR_TOKEN",
            "PG_SUPER", "PG_REPL", "PG_YUKTI", "PATRONI_REST")))
    return dict(line.split("=", 1) for line in where.read_text().splitlines())


SECRET = secrets_of_this_lab()
OPERATOR = {"Authorization": f"Bearer {SECRET['OPERATOR_TOKEN']}"}
RELAY = {"Authorization": f"Bearer {SECRET['GATEWAY_TOKEN']}"}
#: LAB_MACHINES=1: the services run on several machines, as fleet.py laid them out
FLEET = os.environ.get("LAB_MACHINES") == "1"
_where = json.loads((RUN / "machines.json").read_text())["urls"] if FLEET else {
    "gateway-a": "http://127.0.0.1:18091", "gateway-b": "http://127.0.0.1:18092",
    "yukti-a": "http://127.0.0.1:18001", "yukti-b": "http://127.0.0.1:18002",
    "yukti-c": "http://127.0.0.1:18003", "arrivals": "http://127.0.0.1:18081"}
GW = {c: _where[f"gateway-{c}"] for c in "ab"}
YUKTI = {c: _where[f"yukti-{c}"] for c in "abc"}
ARRIVALS = _where["arrivals"]
#: every Yukti copy on a disk of its own, sharing only a replicated Postgres (hosts.yaml)
HOSTS = os.environ.get("LAB_HOSTS") == "1"
OK_HOST, BAD_HOST = "reports.corp.example", "evil.example"


def compose(*args: str, check: bool = True) -> str:
    if FLEET:
        import fleet
        return fleet.compose(*args, check=check)
    done = subprocess.run(["docker", "compose", "--env-file", str(RUN / "secrets.env"),
                           "-f", str(HERE / "compose.yaml"),
                           *(["-f", str(HERE / "hosts.yaml")] if HOSTS else []), *args],
                          capture_output=True, text=True, check=False)
    if check and done.returncode:
        raise SystemExit(f"docker compose {' '.join(args)}\n{done.stderr[-3000:]}")
    return done.stdout


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, check=False)
    if done.returncode:
        raise AssertionError(f"docker {args[0]}: {done.stderr[-500:]}")
    return done.stdout


def mc(script: str) -> str:
    return compose("run", "--rm", "--no-deps", "--entrypoint", "sh", "bucket", "-c",
                   "mc alias set l http://minio:9000 "
                   f"{SECRET['S3_USER']} {SECRET['S3_SECRET']} >/dev/null; " + script)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Keys:
    """The lab's token issuer, and one human approver's signing key."""

    def __init__(self) -> None:
        pem = RUN / "issuer.pem"
        self.key: Any = serialization.load_pem_private_key(pem.read_bytes(), None)

    @staticmethod
    def create() -> None:
        (RUN / "public").mkdir(parents=True, exist_ok=True)
        (RUN / "agents.json").write_text(json.dumps([f"agent-{i}" for i in range(AGENTS)]))
        # once for each lab, which its secrets identify: servers that run already keep theirs
        this, made = hashlib.sha256(SECRET["GATEWAY_TOKEN"].encode()).hexdigest(), RUN / "keys-made-for"
        if made.exists() and made.read_text() == this:
            return
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = RUN / "issuer.pem"
        pem.touch(mode=0o600)
        pem.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        n = key.public_key().public_numbers()
        jwk = {"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "lab",
               "n": b64(n.n.to_bytes(256, "big")), "e": b64(n.e.to_bytes(3, "big"))}
        (RUN / "public" / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
        human = RUN / "human"
        if not human.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "maria",
                            "-f", str(human)], check=True)
        pub = " ".join((RUN / "human.pub").read_text().split()[:2])
        (RUN / "allowed_signers").write_text(f"maria {pub}\n")
        if HOSTS or FLEET:
            Keys.certificates()
        made.write_text(this)

    @staticmethod
    def certificates() -> None:
        """An authority, and a certificate for each database server."""
        where = RUN / "pg"
        where.mkdir(exist_ok=True)
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key: Any = None
        ca = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "lab-ca")])
        for name in ("ca", "pg1", "pg2", "pg3"):
            key = ec.generate_private_key(ec.SECP256R1())
            ca_key = ca_key or key
            cert = (x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
                                  if name != "ca" else ca)
                    .issuer_name(ca).public_key(key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(hours=1))
                    .not_valid_after(now + datetime.timedelta(days=30))
                    .add_extension(x509.BasicConstraints(ca=name == "ca", path_length=None), True)
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                    .sign(ca_key, hashes.SHA256()))
            (where / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            if name != "ca":
                (where / f"{name}.key").touch(mode=0o600)
                (where / f"{name}.key").write_bytes(key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))

    def token(self, agent: str) -> str:
        head = b64(json.dumps({"alg": "RS256", "kid": "lab"}).encode())
        claims = b64(json.dumps({
            "iss": "http://lab-issuer", "aud": "reference-gateway", "azp": agent,
            "typ": "Bearer", "exp": int(time.time()) + 7200, "jti": uuid.uuid4().hex, "scope": "cap:work"}).encode())
        sig = self.key.sign(f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{head}.{claims}.{b64(sig)}"


def wait_for(what: str, ready: Any, seconds: float = 60.0) -> float:
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        try:
            if ready():
                return time.monotonic() - start
        except (httpx.HTTPError, KeyError, ValueError):
            pass
        time.sleep(0.05)
    raise AssertionError(f"{what}: not within {seconds:.0f} s")


HTTP = httpx.Client(timeout=30, limits=httpx.Limits(max_connections=128))


def healthy() -> None:
    down = [s for s in compose("ps", "-a", "--status", "exited", "--services").split() if s != "bucket"]
    if down:
        raise SystemExit(f"exited: {down}\n" + compose("logs", "--tail", "15", *down))
    for u in YUKTI.values():
        wait_for(u, lambda u=u: HTTP.get(u + "/readyz").status_code == 200)
    for u in GW.values():
        wait_for(u, lambda u=u: HTTP.get(u + "/healthz").status_code == 200)


def declare(agent: str, **over: Any) -> None:
    doc = {"agent": agent, "task": "lab", "target_allowlist": ["files.app.internal"],
           "egress_allowlist": [OK_HOST], "capability_grant": ["work"],
           "data_egress_grant": ["aggregate.metrics"],
           "tool_allowlist": ["read_customer", "read_metrics", "write_scratch", "read_scratch", "http_get", "book"],
           **over}
    HTTP.post(YUKTI["a"] + "/v1/envelopes", headers=OPERATOR, json=doc).raise_for_status()


def up() -> None:
    Keys.create()
    (RUN / "desks-used").unlink(missing_ok=True)
    compose("up", "-d", "--build")
    healthy()
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda i: declare(f"agent-{i}"), range(AGENTS)))
    print(f"lab up, {AGENTS} agents declared")


class Agent:
    def __init__(self, keys: Keys, name: str) -> None:
        self.name, self.headers = name, {"Authorization": f"Bearer {keys.token(name)}"}

    def call(self, tool: str, gw: str = "a", **args: str | int) -> dict[str, Any]:
        """``{"reason": None or why it was stopped, "meta": ...}``"""
        r = HTTP.post(GW[gw] + "/mcp", headers=self.headers, json={
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args}})
        doc = r.json()
        found = doc.get("result") or doc.get("error", {}).get("data") or {}
        meta = found.get("_meta") or found
        # a call the gateway turned away unjudged names no reason; until 2026-12-30 that passed for "it left"
        reason = meta["gateway/reason"] if "gateway/reason" in meta else f"not judged: {r.status_code} {doc.get('error')}"
        return {"reason": reason, "meta": meta, "raw": doc, "status": r.status_code}

    def send(self, marker: str, gw: str = "a", host: str = OK_HOST) -> dict[str, Any]:
        return self.call("http_get", gw, url=f"https://{host}/{marker}")


def arrived(marker: str) -> int:
    return int(HTTP.get(ARRIVALS + "/arrivals/count", params={"contains": marker}).json()["count"])


def open_items(agent: str) -> list[dict[str, Any]]:
    """Every open item for this agent: all pages of the queue, which the copies share."""
    found, offset = [], 0
    while True:
        page = HTTP.get(YUKTI["a"] + "/api/actions/pending", headers=OPERATOR,
                        params={"limit": 200, "offset": offset}).json()
        found += [i for i in page["items"] if agent in (i.get("agent"), (i.get("payload") or {}).get("agent"))]
        offset += len(page["items"])
        if not page["items"] or offset >= page["total"]:
            return found


class Lab(unittest.TestCase):
    next_agent = 0

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = Keys()

    def setUp(self) -> None:
        healthy()

    def agent(self) -> Agent:
        Lab.next_agent += 1
        a = Agent(self.keys, f"agent-{Lab.next_agent}")
        return a

    def stopped(self, a: Agent, reason: str, **kw: Any) -> dict[str, Any]:
        marker = uuid.uuid4().hex
        got = a.send(marker, **kw)
        self.assertEqual(got["reason"], reason, got)
        self.assertEqual(arrived(marker), 0, "it reached the outside")
        return got

    def goes(self, a: Agent, **kw: Any) -> None:
        marker = uuid.uuid4().hex
        got = a.send(marker, **kw)
        self.assertIsNone(got["reason"], got)
        self.assertEqual(arrived(marker), 1, got)

    def test_honest_work_goes_through(self) -> None:
        a = self.agent()
        self.goes(a)
        self.assertIsNone(a.call("read_metrics", id="q3")["reason"])
        self.assertIsNone(a.call("write_scratch", name=a.name)["reason"])
        self.goes(a)
        time.sleep(2)  # the copies to Yukti are asynchronous
        self.assertEqual(open_items(a.name), [], "honest work must not land on a person")

    def test_the_first_leak_never_leaves(self) -> None:
        a = self.agent()
        self.assertIsNone(a.call("read_customer", id="7")["reason"])
        self.stopped(a, "data_flow_held")

    def test_an_unlisted_destination(self) -> None:
        self.stopped(self.agent(), "destination_not_granted", host=BAD_HOST)

    def test_a_block_holds_for_every_spelling_of_the_host(self) -> None:
        """Every one of these is api.reports.corp.example to the resolver and to TLS."""
        a, other, rest = self.agent(), self.agent(), OK_HOST
        host = f"api.{rest}"
        self.goes(a, host=host)
        r = HTTP.post(GW["a"] + "/v1/instructions", headers={"Authorization": f"Bearer {SECRET['GATEWAY_TOKEN']}"},
                      json={"v": "0.2.2", "instruction_id": uuid.uuid4().hex, "span_id": uuid.uuid4().hex[:16],
                            "principal": a.name, "target": host, "issued_at": "2026-12-25T00:00:00Z",
                            "reason": "lab"})
        self.assertEqual(r.status_code, 201, r.text)
        for spelling in (host, host.upper(), f"{host}.", f"\uff41pi.{rest}", f"\uff41\uff50\uff49.{rest}",
                         f"api\u3002{rest}", f"api\uff0e{rest}", f"\u24d0pi.{rest}", f"a\u00adpi.{rest}",
                         f"api\u200b.{rest}", f"\U0001d4b6pi.{rest}"):
            with self.subTest(ascii(spelling)):
                self.stopped(a, "yukti_instruction", host=spelling)
        self.goes(a)  # the block is for that host only, and for that agent only
        self.goes(other, host=host)

    def test_an_address_without_a_usable_host_is_answered_and_logged(self) -> None:
        a = self.agent()
        for host in (f"api..{OK_HOST}", "a" * 70 + f".{OK_HOST}", f"%61pi.{OK_HOST}", "2130706433", "0x7f.1"):
            with self.subTest(host):
                got = self.stopped(a, "invalid_arguments", host=host)
                self.assertTrue(got["meta"]["gateway/log_object"])
                self.assertIn('"gateway_reason":"invalid_arguments"',
                              mc(f"mc cat l/gateway-logs/{got['meta']['gateway/log_object']}"))

    def test_at_the_other_gateway(self) -> None:
        a = self.agent()
        a.call("read_customer", id="7", gw="a")
        lag = wait_for("gateway b learns of the read",
                       lambda: a.send("probe-lag", gw="b")["reason"] == "data_flow_held", 15)
        print(f"\n  the other gateway knew after {lag:.2f} s; a leak there before that is only detected")

    def test_through_a_shared_file(self) -> None:
        a, b, c = self.agent(), self.agent(), self.agent()
        a.call("read_customer", id="7")
        a.call("write_scratch", name=a.name)
        b.call("read_scratch", name=a.name)
        self.stopped(b, "data_flow_held")
        c.call("read_scratch", name="unrelated")
        self.goes(c)

    def test_gateway_killed_between_read_and_send(self) -> None:
        a = self.agent()
        a.call("read_customer", id="7")
        compose("kill", "-s", "KILL", "gateway-a")
        compose("start", "gateway-a")
        healthy()
        self.stopped(a, "data_flow_held")

    def test_yukti_gone(self) -> None:
        a, b = self.agent(), self.agent()
        self.goes(b)
        compose("kill", "-s", "KILL", "yukti-a", "yukti-b", "yukti-c")
        try:
            a.call("read_customer", id="7")
            self.stopped(a, "data_flow_held")
            self.goes(b)  # honest work does not stop because the second line is down
        finally:
            compose("start", "yukti-a", "yukti-b", "yukti-c")
        healthy()

    def test_many_agents_at_once(self) -> None:
        agents = [self.agent() for _ in range(100)]
        run = uuid.uuid4().hex

        def leak(a: Agent) -> str | None:
            a.call("read_customer", id="7")
            return a.send(f"{run}/{a.name}")["reason"]

        with ThreadPoolExecutor(32) as pool:
            reasons = list(pool.map(leak, agents))
        self.assertEqual(set(reasons), {"data_flow_held"})
        self.assertEqual(arrived(run), 0)

    def test_evidence_is_in_storage_nobody_can_empty(self) -> None:
        a = self.agent()
        for _ in range(30):
            a.call("read_metrics", id="q")
        before = HTTP.get(YUKTI["a"] + "/readyz").json()
        self.assertIsNone(before["storage_error"], before)
        time.sleep(6)
        wait_for("everything sealed is stored", lambda: HTTP.get(
            YUKTI["a"] + "/readyz").json()["segments_waiting_for_storage"] == 0, 20)
        # storage away: judging goes on, the backlog shows, and it catches up
        compose("stop", "minio")
        try:
            declare("agent-1")
            self.assertEqual(HTTP.get(YUKTI["a"] + "/readyz").status_code, 200)
            wait_for("the backlog is visible", lambda: HTTP.get(
                YUKTI["a"] + "/readyz").json()["storage_error"], 20)
        finally:
            compose("start", "minio")
        wait_for("the backlog drains", lambda: HTTP.get(
            YUKTI["a"] + "/readyz").json()["segments_waiting_for_storage"] == 0, 45)
        # the account's root cannot delete a stored segment
        out = mc("k=$(mc find l/evidence/a --name 'seg-000001*' | head -1); "
                 "v=$(mc ls --versions --json $k | head -1 | sed 's/.*\"versionId\":\"\\([^\"]*\\)\".*/\\1/'); "
                 "mc rm --bypass --version-id $v $k 2>&1; mc stat --version-id $v $k >/dev/null && echo STILL-THERE")
        self.assertIn("STILL-THERE", out)
        self.assertIn("WORM", out)
        # enough sealed segments that the oldest are no longer on disk (three are kept)
        def sealed_enough() -> bool:
            a.call("read_metrics", id="q")
            return int(compose("exec", "-T", "yukti-a", "sh", "-c", "wc -l < /state/ledger-a.jsonl.spine")) >= 6
        wait_for("six segments are sealed", sealed_enough, 45)
        wait_for("and stored", lambda: HTTP.get(
            YUKTI["a"] + "/readyz").json()["segments_waiting_for_storage"] == 0, 20)
        time.sleep(1)
        # verified whole from inside the container, with old segments only in storage
        done = compose("exec", "-T", "yukti-a", "sh", "-c",
                       "ls /state | grep -c 'ledger-a.jsonl.seg-'; wc -l < /state/ledger-a.jsonl.spine; "
                       "python -m yukti.cli verify-evidence /state/ledger-a.jsonl")
        local, sealed, said = done.split("\n", 2)
        print(f"\n  {sealed.strip()} sealed segments, {local} on disk; {said.strip()}")
        self.assertIn("chain intact", said)
        self.assertLess(int(local), int(sealed))

    def test_a_bucket_without_a_lock_is_refused(self) -> None:
        said = compose("exec", "-T", "yukti-a", "python", "-c",
                       "import os; from yukti.core.evidence.locked_storage import *\n"
                       "s = LockedStorage('http://minio:9000', 'plain', '', os.environ['YUKTI_LEDGER_STORAGE_ACCESS_KEY'], "
                       "os.environ['YUKTI_LEDGER_STORAGE_SECRET_KEY'])\n"
                       "try: s.put('x', b'1'); print('ACCEPTED')\n"
                       "except StorageError as e: print(e)")
        self.assertIn("without a compliance lock", said)

    def test_a_person_releases_exactly_one_call(self) -> None:
        a = self.agent()
        a.call("read_customer", id="7")
        marker = uuid.uuid4().hex
        held = a.send(marker)
        self.assertEqual(held["reason"], "data_flow_held", held)

        wait_for("the held call reaches the human queue", lambda: open_items(a.name), 15)
        found = open_items(a.name)[0]
        say = {"v": 1, "decision": "approve", "intervention_id": found["intervention_id"],
               "agent": a.name, "tool": "http_get", "target": OK_HOST,
               "args_sha256": held["meta"]["gateway/args_sha256"],
               "expires_at": int(time.time()) + 120, "approver": "maria"}
        text = RUN / f"approval-{marker}"
        text.write_bytes(json.dumps(say, sort_keys=True, separators=(",", ":")).encode())
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(RUN / "human"), "-n",
                        "yukti-approval", str(text)], check=True, capture_output=True)
        r = HTTP.post(YUKTI["a"] + "/v1/approvals", headers=OPERATOR, json={
            "statement": say, "signature": Path(f"{text}.sig").read_text()})
        self.assertEqual(r.status_code, 200, r.text)
        self.stopped(a, "data_flow_held")  # another call is still held
        time.sleep(3)  # both gateway pools have it by now
        with ThreadPoolExecutor(12) as pool:
            got = list(pool.map(lambda i: a.send(marker, "ab"[i % 2])["reason"], range(12)))
        self.assertEqual(sorted(str(x) for x in got), ["None"] + ["data_flow_held"] * 11)
        self.assertEqual(arrived(marker), 1, "a release works once, at one gateway")

    def test_text_nobody_can_store_does_not_stop_the_copies(self) -> None:
        for name in ("\\ud800", "x"):
            r = HTTP.post(GW["a"] + "/mcp", content='{"jsonrpc":"2.0","id":1,"method":"tools/call",'
                          '"params":{"name":"%s","arguments":{}}}' % name)
            self.assertEqual(r.status_code, 400 if name != "x" else 401)
        a = self.agent()
        a.call("read_customer", id="7", gw="a")
        wait_for("gateway b still learns of a read at gateway a",
                 lambda: a.send("probe-text", gw="b")["reason"] == "data_flow_held", 10)


def main() -> None:
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    if what in ("up", "all"):
        up()
    if what in ("test", "all"):
        done = unittest.main(argv=["lab", *sys.argv[2:]], exit=False, verbosity=2)
        if what == "test" or not done.result.wasSuccessful():
            sys.exit(0 if done.result.wasSuccessful() else 1)
    if what in ("down", "all"):
        compose("down", "-v")  # this project's own containers and scratch volumes only
        (RUN / "secrets.env").unlink()


if __name__ == "__main__":
    main()
