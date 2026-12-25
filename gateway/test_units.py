"""Unit tests for gateway parts that the stack-level vectors cannot reach cheaply.

Standard library only: `python3 -I gateway/test_units.py` (no stack needed).
"""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
import random
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = tempfile.mkdtemp(prefix="gw-units-")
os.environ.update({
    "GATEWAY_POOL_ID": "gw-test", "GATEWAY_REGION": "r01", "GATEWAY_ISSUER": "http://issuer",
    "GATEWAY_JWKS_URL": "http://issuer/certs", "GATEWAY_PRINCIPAL_MAP": '{"a":"agent:a"}',
    "GATEWAY_TOOLS": os.path.join(HERE, "tools.json"), "GATEWAY_STATE_DIR": STATE,
    "GATEWAY_YUKTI_URL": "http://127.0.0.1:9", "GATEWAY_YUKTI_TOKEN": "t",
    "GATEWAY_S3_ENDPOINT": "http://127.0.0.1:9", "GATEWAY_S3_ACCESS_KEY": "k", "GATEWAY_S3_SECRET_KEY": "s",
    "GATEWAY_EGRESS_DENY_CIDRS": "10.231.0.0/24", "GATEWAY_YUKTI_TIMEOUT_S": "0.2", "GATEWAY_YUKTI_BACKOFF_S": "5",
})
spec = importlib.util.spec_from_file_location("gateway", os.path.join(HERE, "gateway.py"))
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)


#: spellings that the resolver and TLS take for api.ok.example
ONE_HOST = ("api.ok.example", "API.OK.EXAMPLE", "api.ok.example.", "api.ok.example:443", "\uff41pi.ok.example",
            "\uff41\uff50\uff49.\uff4f\uff4b.example", "api\u3002ok\uff0eexample", "\u24d0pi.ok.example",
            "a\u00adpi.ok.example", "api\u200b.ok.example", "\U0001d4b6pi.ok.example", "api.ok.\u212fxample")
#: no host at all, or an address in a form other than the plain one
NO_HOST = ("api..ok.example", "api.ok.example..", ".ok.example", ".", "a" * 64 + ".ok.example",
           ".".join(["a" * 50] * 6), "%61pi.ok.example", "api.ok.example%00", "a_\u00fc\u06dd.example",
           "2130706433", "0x7f000001", "0177.0.0.1", "127.1", "1.2.3.256", "0x7f.1",
           "[fe80::1%25eth0]", "[::1", "a!b.ok.example", "\u24d0\u2025ok.example")


class InstructionIndex(unittest.TestCase):
    def instr(self, i, principal="a", target="host.example"):
        return {"v": "0.2.2", "instruction_id": f"i{i}", "span_id": f"{i:016x}", "principal": principal,
                "target": target, "issued_at": "2026-12-21T00:00:00Z", "reason": "test"}

    def test_match_is_a_lookup_and_survives_restart(self):
        path = os.path.join(tempfile.mkdtemp(), "instructions.jsonl")
        store = gw.Instructions(path)
        for i in range(2000):
            store.apply(self.instr(i, principal=f"p{i}"), "yukti")
        self.assertEqual(store.match("p1999", "HOST.example")["instruction"]["instruction_id"], "i1999")
        self.assertIsNone(store.match("p1999", "other.example"))
        reloaded = gw.Instructions(path)
        self.assertEqual(reloaded.match("p5", "host.example")["instruction"]["instruction_id"], "i5")

    def test_reused_id_with_different_content_is_refused(self):
        store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
        self.assertEqual(store.apply(self.instr(1), "yukti")[0], 201)
        self.assertEqual(store.apply(self.instr(1), "yukti")[0], 200)
        self.assertEqual(store.apply({**self.instr(1), "reason": "x"}, "yukti")[0], 409)


    def test_a_block_written_with_another_spelling_covers_the_host(self):
        for n, target in enumerate(("\uff48ost.example", "HOST.example.", "host.example")):
            store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
            store.apply(self.instr(n, target=target), "yukti")
            self.assertIsNotNone(store.match("a", "host.example"), ascii(target))

    def test_reused_id_with_different_content_is_refused(self):
        store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
        self.assertEqual(store.apply(self.instr(1), "yukti")[0], 201)
        self.assertEqual(store.apply(self.instr(1), "yukti")[0], 200)
        self.assertEqual(store.apply({**self.instr(1), "reason": "x"}, "yukti")[0], 409)

    def test_every_spelling_of_a_host_is_one_target(self):
        spec = gw.TOOLS["http_get"]
        for host in ONE_HOST:
            self.assertEqual(gw.target_of(spec, {"url": f"https://{host}/x"}), "api.ok.example", ascii(host))
        for host in NO_HOST:
            self.assertFalse(gw.args_valid(spec, {"url": f"https://{host}/x"}), ascii(host))


class SharedInstructions(unittest.TestCase):
    """Two Instructions objects on one file stand for two workers of one pool."""

    def instr(self, i, **kw):
        return {"v": "0.2.2", "instruction_id": f"s{i}", "span_id": f"{i:016x}", "principal": "a",
                "target": f"t{i}.example", "issued_at": "2026-12-21T00:00:00Z", "reason": "test", **kw}

    def test_applied_by_one_is_matched_by_the_other_at_once(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        a, b = gw.Instructions(path), gw.Instructions(path)
        self.assertIsNone(b.match("a", "t1.example"))
        self.assertEqual(a.apply(self.instr(1), "yukti")[0], 201)
        self.assertEqual(b.match("a", "t1.example")["instruction"]["instruction_id"], "s1")

    def test_duplicate_and_conflict_are_judged_across_workers(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        a, b = gw.Instructions(path), gw.Instructions(path)
        self.assertEqual(a.apply(self.instr(2), "yukti")[0], 201)
        status, doc = b.apply(self.instr(2), "yukti")
        self.assertEqual((status, doc["duplicate"]), (200, True))
        self.assertEqual(b.apply({**self.instr(2), "reason": "changed"}, "yukti")[0], 409)
        with open(path) as f:
            self.assertEqual(len([ln for ln in f if ln.strip()]), 1)

    def test_only_the_applying_worker_acks_and_ack_state_is_shared(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        a = gw.Instructions(path)
        with mock.patch.object(gw, "GATEWAY_ID", "gw-test-b"):
            b = gw.Instructions(path)
            self.assertEqual(b.apply(self.instr(3), "yukti")[0], 201)
            self.assertEqual([e["instruction"]["instruction_id"] for e in b.unacked_mine()], ["s3"])
        self.assertEqual(a.unacked_mine(), [])  # gw-test-a did not apply it
        with mock.patch.object(gw, "GATEWAY_ID", "gw-test-b"):
            self.assertEqual(b.note_failed_ack("s3", 404), 1)
            b.mark_acked("s3", 202)
        seen = a.snapshot()[0]
        self.assertEqual((seen["ack_attempts"], seen["last_ack_status"], seen["ack_status"]), (1, 404, 202))

    def test_entry_from_a_single_process_gateway_belongs_to_worker_a(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        old = {"event": "applied", "entry": {"instruction": {**self.instr(4), "v": "0.2.1"}, "issued_by": "yukti",
               "applied_at": "x", "log_object": None, "acked_at": None, "ack_status": None, "ack_attempts": 0}}
        with open(path, "w") as f:
            f.write(json.dumps(old) + "\n")
        self.assertEqual(gw.Instructions(path).snapshot()[0]["gateway_id"], "gw-test-a")

    def test_a_line_still_being_written_is_read_next_time(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        a = gw.Instructions(path)
        ev = json.dumps({"event": "applied", "entry": {"instruction": self.instr(5), "issued_by": "y", "applied_at": "x",
                         "gateway_id": "gw-test-b", "log_object": None, "acked_at": None, "ack_status": None}})
        with open(path, "a") as f:
            f.write(ev[:40])
        self.assertIsNone(a.match("a", "t5.example"))
        with open(path, "a") as f:
            f.write(ev[40:] + "\n")
        self.assertEqual(a.match("a", "t5.example")["instruction"]["instruction_id"], "s5")

    def test_a_real_second_process_sees_and_respects_the_first(self):
        path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        a = gw.Instructions(path)
        self.assertEqual(a.apply(self.instr(6), "yukti")[0], 201)
        child = f"""
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("gateway", {os.path.join(HERE, "gateway.py")!r})
gw = importlib.util.module_from_spec(spec); spec.loader.exec_module(gw)
st = gw.Instructions({path!r})
hit = st.match("a", "t6.example")
dup = st.apply({json.dumps(self.instr(6))}, "yukti")[0]
new = st.apply({json.dumps(self.instr(7))}, "yukti")[0]
print(json.dumps([hit["instruction"]["instruction_id"] if hit else None, dup, new]))
"""
        stats = os.path.join(tempfile.mkdtemp(), "stats.bin")
        gw.PoolStats(stats, 2, create=True)  # the supervisor's job before it starts workers
        out = subprocess.run([sys.executable, "-I", "-c", child], capture_output=True, text=True,
                             env={**os.environ, "GATEWAY_WORKER": "1", "GATEWAY_PROCESSES": "2",
                                  "GATEWAY_POOL_STATS": stats}, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr[-600:])
        self.assertEqual(json.loads(out.stdout.strip().splitlines()[-1]), ["s6", 200, 201])
        hit = a.match("a", "t7.example")
        self.assertEqual((hit["instruction"]["instruction_id"], hit["gateway_id"]), ("s7", "gw-test-b"))


class LogObjectRules(unittest.TestCase):
    def setUp(self):
        self.store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
        self.rid = "ab" * 16

    def instr(self, **kw):
        return {"v": "0.2.2", "instruction_id": gw.uuid.uuid4().hex, "span_id": self.rid[:16], "principal": "a",
                "target": "x.example", "issued_at": "t", "reason": "r", **kw}

    def test_line_of_this_pool_and_span_is_accepted_and_kept(self):
        key = f"gw-test-b/agent-docs-helper/{'0' * 16}/2026-12-21/17/{self.rid}.jsonl"
        status, doc = self.store.apply(self.instr(log_object=key), "yukti")
        self.assertEqual((status, doc["applied"]["log_object"]), (201, key))

    def test_other_pool_wrong_span_and_malformed_are_refused(self):
        t16 = "0123456789abcdef"
        for key, span in ((f"gw-other-a/a/{t16}/2026-12-21/17/{self.rid}.jsonl", None),
                          (f"gw-test-a/a/{t16}/2026-12-21/17/{self.rid}.jsonl", "0" * 16),
                          (f"gw-test-a/2026-12-21/17/{self.rid}.jsonl", None),  # the v0.2.2 layout
                          ("../../etc/passwd", None), (17, None)):
            kw = {"log_object": key}
            if span:
                kw["span_id"] = span
            self.assertEqual(self.store.apply(self.instr(**kw), "yukti")[0], 400, key)

    def test_span_copy_names_the_line_the_log_write_will_use(self):
        rec = {"v": gw.V, "ts": gw.now_rfc3339(), "request_id": self.rid, "tool": "read_note", "capability": "file_read",
               "target": "notes.app.internal", "outcome": "forwarded", "gateway_reason": None, "anumati": None,
               "principal": "agent-docs-helper"}
        sent = []
        with mock.patch.object(gw.YUKTI, "send", lambda body: sent.append(json.loads(body)) or True):
            gw.span_copy(rec, "tool_call")
        attrs = {a["key"]: a["value"]["stringValue"] for a in sent[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"]}
        self.assertEqual(attrs["gateway.log_object"], gw.GatewayLog.key_for(rec))
        self.assertTrue(gw.LOG_OBJECT_RE.fullmatch(attrs["gateway.log_object"]))


class LogKeyLayout(unittest.TestCase):
    """v0.3: <gateway_id>/<principal>/<target_id>/<YYYY-MM-DD>/<HH>/<request_id>.jsonl."""

    rid = "cd" * 16
    ts = "2026-12-22T09:05:06.123456Z"

    def key(self, principal, target):
        return gw.GatewayLog.key_for({"ts": self.ts, "request_id": self.rid, "principal": principal, "target": target})

    def test_principal_and_target_folders(self):
        tid = gw.hashlib.sha256("notes.app.internal".encode("utf-8")).hexdigest()[:16]
        self.assertEqual(self.key("agent-docs-helper", "Notes.App.Internal"),
                         f"gw-test-a/agent-docs-helper/{tid}/2026-12-22/09/{self.rid}.jsonl")
        self.assertEqual(gw.target_segment("NOTES.app.internal"), tid)

    def test_none_and_other(self):
        self.assertEqual(self.key(None, None), f"gw-test-a/_none/_none/2026-12-22/09/{self.rid}.jsonl")
        for odd in ("Agent-Upper", "../x", "a/b", "_none", ".hidden", "-dash", "x" * 65, ""):
            self.assertEqual(gw.principal_segment(odd), "_other", odd)
        self.assertEqual(gw.principal_segment("a" * 64), "a" * 64)
        self.assertEqual(gw.principal_segment("svc.agent_1-x"), "svc.agent_1-x")

    def test_every_key_the_gateway_builds_is_accepted_by_log_object_re(self):
        for p, t in (("agent-docs-helper", "x.example"), (None, None), ("Bad Name", "x.example"), ("a", None)):
            m = gw.LOG_OBJECT_RE.fullmatch(self.key(p, t))
            self.assertTrue(m, (p, t))
            self.assertEqual(m.group("rid"), self.rid)

    def test_log_object_re_refuses_the_old_layout_and_traversal(self):
        t16 = "0123456789abcdef"
        for bad in (f"gw-test-a/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/../{t16}/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/a/../2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/a/{t16}/../09/{self.rid}.jsonl",
                    f"gw-test-a/a/{t16}/2026-12-22/../{self.rid}.jsonl",
                    f"gw-test-a/./{t16}/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/_probe/{t16}/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/a/{t16.upper()}/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test-a/a/{t16[:15]}/2026-12-22/09/{self.rid}.jsonl",
                    f"gw-test/a/{t16}/2026-12-22/09/{self.rid}.jsonl"):
            self.assertIsNone(gw.LOG_OBJECT_RE.fullmatch(bad), bad)


def utc(t):
    return gw.dt.datetime.fromtimestamp(t, gw.dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


class Expiry(unittest.TestCase):
    """v0.3: an instruction with expires_at blocks only before it, by the gateway's clock."""

    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        self.store = gw.Instructions(self.path)

    def instr(self, iid, target="e.example", **kw):
        return {"v": "0.3", "instruction_id": iid, "span_id": "0" * 16, "principal": "a", "target": target,
                "issued_at": "2026-12-22T10:00:00.000000Z", "reason": "test", **kw}

    def test_expires_at_must_be_a_time_after_issued_at(self):
        for bad in ("soon", "2026-12-22T10:00:00", "2026-12-22 10:00:01Z", "2026-13-01T00:00:00Z",
                    "2026-12-22T10:00:00.000000Z", "2026-12-22T09:59:59.999999Z", 1766400000):
            self.assertEqual(self.store.apply(self.instr(gw.uuid.uuid4().hex, expires_at=bad), "yukti")[0], 400, bad)
        self.assertEqual(self.store.apply({**self.instr("x1", expires_at="2026-12-22T10:00:01Z"),
                                           "issued_at": "t"}, "yukti")[0], 400)
        status, doc = self.store.apply(self.instr("x2", expires_at="2026-12-22T10:00:00.000001Z"), "yukti")
        self.assertEqual((status, doc["applied"]["instruction"]["expires_at"]), (201, "2026-12-22T10:00:00.000001Z"))
        self.assertEqual(self.store.count(), 1)

    def test_versions_accepted(self):
        for v in ("0.2", "0.2.1", "0.2.2", "0.3"):
            self.assertEqual(self.store.apply({**self.instr(f"v{v}", target=f"{v}.example"), "v": v}, "yukti")[0], 201, v)
        self.assertEqual(self.store.apply({**self.instr("v04"), "v": "0.4"}, "yukti")[0], 400)

    def test_expires_at_is_part_of_the_instruction(self):
        self.assertEqual(self.store.apply(self.instr("c1", expires_at="2026-12-22T10:15:00Z"), "yukti")[0], 201)
        self.assertEqual(self.store.apply(self.instr("c1", expires_at="2026-12-22T10:15:00Z"), "yukti")[0], 200)
        self.assertEqual(self.store.apply(self.instr("c1", expires_at="2026-12-22T10:30:00Z"), "yukti")[0], 409)
        self.assertEqual(self.store.apply(self.instr("c1"), "yukti")[0], 409)

    def test_blocked_before_expiry_not_after_on_the_real_clock(self):
        now = time.time()
        live = {**self.instr("r1"), "issued_at": utc(now), "expires_at": utc(now + 1.0)}
        self.assertEqual(self.store.apply(live, "yukti")[0], 201)
        self.assertEqual(self.store.match("a", "E.example")["instruction"]["instruction_id"], "r1")
        time.sleep(max(0.0, now + 1.05 - time.time()))
        self.assertIsNone(self.store.match("a", "e.example"))

    def test_boundary_on_a_set_clock(self):
        self.store.apply(self.instr("b1", expires_at="2026-12-22T10:15:00Z"), "yukti")
        exp = gw.parse_time("2026-12-22T10:15:00Z")
        with mock.patch.object(gw.time, "time", return_value=exp - 0.000001):
            self.assertIsNotNone(self.store.match("a", "e.example"))
        with mock.patch.object(gw.time, "time", return_value=exp):
            self.assertIsNone(self.store.match("a", "e.example"))

    def test_no_expires_at_never_expires(self):
        self.store.apply(self.instr("n1"), "yukti")
        with mock.patch.object(gw.time, "time", return_value=gw.parse_time("2099-01-01T00:00:00Z")):
            self.assertEqual(self.store.match("a", "e.example")["instruction"]["instruction_id"], "n1")

    def test_new_instruction_after_expiry_blocks_again_at_every_worker(self):
        self.assertEqual(self.store.apply(self.instr("old", expires_at="2026-12-22T10:00:01Z"), "yukti")[0], 201)
        other = gw.Instructions(self.path)  # another worker of the pool
        self.assertIsNone(self.store.match("a", "e.example"))
        self.assertIsNone(other.match("a", "e.example"))
        self.assertEqual(other.apply({**self.instr("new"), "issued_at": utc(time.time()),
                                      "expires_at": utc(time.time() + 600)}, "yukti")[0], 201)
        self.assertEqual(self.store.match("a", "e.example")["instruction"]["instruction_id"], "new")
        self.assertEqual(gw.Instructions(self.path).match("a", "e.example")["instruction"]["instruction_id"], "new")


class Lift(unittest.TestCase):
    """v0.3: POST /v1/enforcement/lifts ends an instruction at every worker."""

    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "i.jsonl")
        self.store = gw.Instructions(self.path)
        self.store.apply({"v": "0.3", "instruction_id": "L1", "span_id": "0" * 16, "principal": "a",
                          "target": "l.example", "issued_at": "2026-12-22T10:00:00Z", "reason": "deny"}, "yukti")

    def lines(self):
        with open(self.path) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def test_lift_then_duplicate(self):
        self.assertIsNotNone(self.store.match("a", "l.example"))
        status, doc = self.store.lift({"v": "0.3", "instruction_id": "L1", "reason": "false positive"}, "yukti")
        self.assertEqual((status, doc["duplicate"]), (200, False))
        first = doc["lifted"]
        self.assertEqual((first["instruction_id"], first["reason"], first["lifted_by"]), ("L1", "false positive", "yukti"))
        self.assertIsNotNone(gw.parse_time(first["lifted_at"]))
        self.assertIsNone(self.store.match("a", "l.example"))
        status, doc = self.store.lift({"v": "0.3", "instruction_id": "L1", "reason": "again"}, "other")
        self.assertEqual((status, doc), (200, {"lifted": first, "duplicate": True}))
        self.assertEqual([ln["event"] for ln in self.lines()], ["applied", "lifted"])
        snap = self.store.snapshot()[0]
        self.assertEqual((snap["lifted_at"], snap["lift_reason"], snap["lifted_by"]),
                         (first["lifted_at"], "false positive", "yukti"))

    def test_unknown_and_malformed(self):
        self.assertEqual(self.store.lift({"v": "0.3", "instruction_id": "nope", "reason": "r"}, "yukti")[0], 404)
        for body in ({"instruction_id": "L1", "reason": "r"}, {"v": "0.3", "reason": "r"},
                     {"v": "0.3", "instruction_id": "L1"}, {"v": "0.3", "instruction_id": 1, "reason": "r"},
                     {"v": "0.3", "instruction_id": "L1", "reason": ""}, {"v": "0.2.2", "instruction_id": "L1", "reason": "r"}):
            self.assertEqual(self.store.lift(body, "yukti")[0], 400, body)
        self.assertEqual([ln["event"] for ln in self.lines()], ["applied"])

    def test_expired_instruction_can_be_lifted(self):
        self.store.apply({"v": "0.3", "instruction_id": "L2", "span_id": "0" * 16, "principal": "a", "target": "m.example",
                          "issued_at": "2026-12-22T10:00:00Z", "expires_at": "2026-12-22T10:00:01Z", "reason": "d"}, "yukti")
        self.assertEqual(self.store.lift({"v": "0.3", "instruction_id": "L2", "reason": "r"}, "yukti")[0], 200)

    def test_lift_is_persisted_and_seen_by_another_worker(self):
        other = gw.Instructions(self.path)
        self.assertIsNotNone(other.match("a", "l.example"))
        self.store.lift({"v": "0.3", "instruction_id": "L1", "reason": "r"}, "yukti")
        self.assertIsNone(other.match("a", "l.example"))
        self.assertEqual(other.lift({"v": "0.3", "instruction_id": "L1", "reason": "x"}, "yukti")[1]["duplicate"], True)
        fresh = gw.Instructions(self.path)
        self.assertIsNone(fresh.match("a", "l.example"))
        self.assertIsNotNone(fresh.snapshot()[0]["lifted_at"])

    def test_new_instruction_after_lift_blocks_again(self):
        self.store.lift({"v": "0.3", "instruction_id": "L1", "reason": "r"}, "yukti")
        self.store.apply({"v": "0.3", "instruction_id": "L3", "span_id": "0" * 16, "principal": "a",
                          "target": "l.example", "issued_at": "2026-12-22T11:00:00Z", "reason": "deny"}, "yukti")
        self.assertEqual(gw.Instructions(self.path).match("a", "l.example")["instruction"]["instruction_id"], "L3")


class LiftEndpoint(unittest.TestCase):
    """The HTTP surface of the lift: the gateway's real handler on a loopback port."""

    @classmethod
    def setUpClass(cls):
        cls.srv = gw.ThreadingHTTPServer(("127.0.0.1", 0), gw.Handler)
        cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
        for p in (mock.patch.object(gw, "INSTRUCTIONS", self.store),
                  mock.patch.dict(gw.INSTRUCTION_TOKENS, {"yukti": "secret-yukti"}, clear=True)):
            p.start()
            self.addCleanup(p.stop)

    def post(self, path, body, tok="secret-yukti"):
        conn = gw.http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
        conn.request("POST", path, data, headers)
        r = conn.getresponse()
        doc = json.loads(r.read() or b"null")
        conn.close()
        return r.status, doc

    def get(self, path):
        conn = gw.http.client.HTTPConnection("127.0.0.1", self.srv.server_address[1], timeout=5)
        conn.request("GET", path, headers={"Authorization": "Bearer secret-yukti"})
        r = conn.getresponse()
        doc = json.loads(r.read())
        conn.close()
        return r.status, doc

    def test_lift_over_http(self):
        s, _ = self.post("/v1/instructions", {"v": "0.3", "instruction_id": "H1", "span_id": "0" * 16, "principal": "a",
                                              "target": "h.example", "issued_at": "2026-12-22T10:00:00Z", "reason": "deny",
                                              "expires_at": "2026-12-22T10:00:00Z"})
        self.assertEqual(s, 400)
        s, _ = self.post("/v1/instructions", {"v": "0.3", "instruction_id": "H1", "span_id": "0" * 16, "principal": "a",
                                              "target": "h.example", "issued_at": "2026-12-22T10:00:00Z", "reason": "deny"})
        self.assertEqual(s, 201)
        body = {"v": "0.3", "instruction_id": "H1", "reason": "false positive"}
        self.assertEqual(self.post("/v1/enforcement/lifts", body, tok=None)[0], 401)
        self.assertEqual(self.post("/v1/enforcement/lifts", body, tok="wrong")[0], 401)
        self.assertEqual(self.post("/v1/enforcement/lifts", [1, 2])[0], 400)
        self.assertEqual(self.post("/v1/enforcement/lifts", b"{not json")[0], 400)
        self.assertEqual(self.post("/v1/enforcement/lifts", {"v": "0.3", "instruction_id": "H1"})[0], 400)
        self.assertEqual(self.post("/v1/enforcement/lifts", {**body, "instruction_id": "nope"})[0], 404)
        self.assertIsNotNone(self.store.match("a", "h.example"))
        s1, d1 = self.post("/v1/enforcement/lifts", body)
        s2, d2 = self.post("/v1/enforcement/lifts", body)
        self.assertEqual((s1, d1["duplicate"], d1["lifted"]["lifted_by"]), (200, False, "yukti"))
        self.assertEqual((s2, d2), (200, {"lifted": d1["lifted"], "duplicate": True}))
        self.assertIsNone(self.store.match("a", "h.example"))
        s, snap = self.get("/v1/instructions")
        self.assertEqual((s, snap["instructions"][0]["lifted_at"]), (200, d1["lifted"]["lifted_at"]))


class Egress(unittest.TestCase):
    def fake(self, *addrs):
        return lambda *a, **k: [(None, None, None, "", (x, 443)) for x in addrs]

    def test_denied_ranges(self):
        for addr in ("127.0.0.1", "169.254.169.254", "10.231.0.5", "::1", "0.0.0.0", "::ffff:127.0.0.1"):
            with mock.patch.object(gw.socket, "getaddrinfo", self.fake(addr)):
                self.assertEqual(gw.resolve_egress("x.example")[0], "denied", addr)

    def test_allowed_address_is_the_one_returned(self):
        with mock.patch.object(gw.socket, "getaddrinfo", self.fake("10.231.1.7")):
            self.assertEqual(gw.resolve_egress("x.example"), ("ok", "10.231.1.7"))

    def test_one_denied_address_among_allowed_ones_refuses(self):
        with mock.patch.object(gw.socket, "getaddrinfo", self.fake("10.231.1.7", "127.0.0.1")):
            self.assertEqual(gw.resolve_egress("x.example")[0], "denied")

    def test_unresolvable(self):
        def boom(*a, **k):
            raise OSError("no such host")
        with mock.patch.object(gw.socket, "getaddrinfo", boom):
            self.assertEqual(gw.resolve_egress("x.example"), ("unresolved", None))

    def test_port_and_userinfo_rules(self):
        spec = gw.TOOLS["http_get"]
        self.assertEqual(gw.target_of(spec, {"url": "https://a.example/x"}), "a.example")
        self.assertEqual(gw.target_of(spec, {"url": "https://a.example:443/x"}), "a.example")
        self.assertIsNone(gw.target_of(spec, {"url": "https://a.example:8443/x"}))
        self.assertIsNone(gw.target_of(spec, {"url": "https://u:p@a.example/x"}))
        self.assertIsNone(gw.target_of(spec, {"url": "https://a.example:99999/x"}))

    def test_addresses_have_one_form_too(self):
        for given, plain in (("192.0.2.1", "192.0.2.1"), ("192.0.2.1.", "192.0.2.1"), ("[2001:DB8:0:0::1]", "2001:db8::1"),
                             ("[::ffff:192.0.2.1]", "192.0.2.1"), ("[::ffff:c000:201]", "192.0.2.1"),
                             ("b\u00fccher.example", "xn--bcher-kva.example"), ("my_host-1", "my_host-1")):
            self.assertEqual(gw.target_of(gw.TOOLS["http_get"], {"url": f"https://{given}/x"}), plain, given)
            self.assertEqual(gw.canonical_host(plain), plain)

    def test_any_text_gives_a_stable_form_or_none(self):
        rng = random.Random(1)
        odd = "aZ9-_.:%[]@/\\ \u00ad\u200b\u200d\u3002\uff0e\uff61\u2024\u2025\uff41\u24d0\u0130\u00df\u06dd\u0301\ud800\U0001d4b6"
        for _ in range(20000):
            host = "".join(rng.choice(odd) for _ in range(rng.randint(1, 12)))
            once = gw.canonical_host(host)
            if once is not None:
                self.assertRegex(once, r"^[a-z0-9_.:-]+$", ascii(host))
                self.assertEqual(gw.canonical_host(once), once, ascii(host))

    def test_a_name_the_resolver_cannot_take_is_unresolved(self):
        self.assertEqual(gw.resolve_egress("a..example"), ("unresolved", None))

    def test_tls_context_built_once(self):
        calls = []
        real = ssl.create_default_context
        with mock.patch.object(gw.ssl, "create_default_context", lambda **k: calls.append(k) or real()):
            gw._TLS = None
            gw.tls_context(); gw.tls_context(); gw.tls_context()
        self.assertEqual(len(calls), 1)


class ConnectionPools(unittest.TestCase):
    def test_loopback_uses_its_own_pool(self):
        srv = gw.BoundedServer.__new__(gw.BoundedServer)
        srv.slots, srv.loopback_slots = object(), object()
        self.assertIs(srv._pool(("127.0.0.1", 5)), srv.loopback_slots)
        self.assertIs(srv._pool(("::1", 5, 0, 0)), srv.loopback_slots)
        self.assertIs(srv._pool(("10.231.0.9", 5)), srv.slots)
        self.assertIs(srv._pool(("not-an-ip", 5)), srv.slots)


class YuktiBackoff(unittest.TestCase):
    def setUp(self):
        gw.POOL.set_header("yukti_down_until", 0.0)

    def test_one_attempt_per_window_while_down(self):
        y = gw.YuktiCopy()
        attempts = []
        f0, s0 = y.failed, y.skipped
        with mock.patch.object(gw.YuktiCopy, "_post", lambda self, body: attempts.append(1) or False):
            results = [y.send(b"{}") for _ in range(50)]
        self.assertEqual(results, [False] * 50)
        self.assertEqual(len(attempts), 1)
        self.assertEqual((y.failed - f0, y.skipped - s0), (1, 49))

    def test_the_window_is_shared_by_the_pool(self):
        # a second YuktiCopy stands for another worker: it sees the first one's deadline
        with mock.patch.object(gw.YuktiCopy, "_post", lambda self, body: False):
            gw.YuktiCopy().send(b"{}")
        attempts = []
        with mock.patch.object(gw.YuktiCopy, "_post", lambda self, body: attempts.append(1) or True):
            self.assertFalse(gw.YuktiCopy().send(b"{}"))
        self.assertEqual(attempts, [])

    def test_retries_after_window_and_recovers(self):
        y = gw.YuktiCopy()
        with mock.patch.object(gw.YuktiCopy, "_post", lambda self, body: False):
            y.send(b"{}")
        later = time.time() + 6
        with mock.patch.object(gw.time, "time", return_value=later), \
             mock.patch.object(gw.YuktiCopy, "_post", lambda self, body: True):
            self.assertTrue(y.send(b"{}"))
        self.assertEqual(gw.POOL.header("yukti_down_until"), 0.0)


class SharedCounters(unittest.TestCase):
    def test_workers_see_each_others_slots_through_the_file(self):
        path = os.path.join(tempfile.mkdtemp(), "stats.bin")
        sup = gw.PoolStats(path, 3, create=True)
        w0, w2 = gw.PoolStats(path, 3), gw.PoolStats(path, 3)
        for _ in range(5):
            w0.add(0, "calls")
        w2.add(2, "refused_capacity", 2)
        w2.set_header("yukti_down_until", 123.5)
        sup.add(2, "restarts")
        slots = gw.PoolStats(path, 3).slots()
        self.assertEqual([s["calls"] for s in slots], [5, 0, 0])
        self.assertEqual((slots[2]["refused_capacity"], slots[2]["restarts"]), (2, 1))
        self.assertEqual((sup.header("processes"), w0.header("yukti_down_until")), (3, 123.5))


class KeepAlive(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5
    close_next = False

    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", "2")
        if KeepAlive.close_next:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_PUT = do_GET


class Reuse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), KeepAlive)
        cls.srv.daemon_threads = True
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def pool(self):
        pool = gw.ConnPool()
        self.addCleanup(lambda: [c.close() for stack in pool.idle.values() for c, _ in stack])
        return pool

    def roundtrip(self, pool, key):
        conn, reused = pool.take(key, lambda: gw.http.client.HTTPConnection("127.0.0.1", self.port, timeout=5))
        conn.request("GET", "/")
        r = conn.getresponse(); r.read()
        pool.give(key, conn, r)
        return conn, reused

    def test_reused_for_the_same_key_only(self):
        pool = self.pool()
        c1, r1 = self.roundtrip(pool, "k")
        c2, r2 = self.roundtrip(pool, "k")
        c3, r3 = self.roundtrip(pool, "other")
        self.assertEqual((r1, r2, r3), (False, True, False))
        self.assertIs(c1, c2)
        self.assertIsNot(c2, c3)

    def test_closed_by_server_or_idle_too_long_is_not_reused(self):
        pool = self.pool()
        conn, _ = self.roundtrip(pool, "k")
        conn.sock.shutdown(socket.SHUT_RD)  # what a server's close looks like: readable, end of file
        self.assertFalse(self.roundtrip(pool, "k")[1])
        self.roundtrip(pool, "k")
        with mock.patch.object(gw, "POOL_IDLE_S", 0.0):
            self.assertFalse(self.roundtrip(pool, "k")[1])

    def test_server_asking_to_close_is_not_pooled(self):
        pool = self.pool()
        KeepAlive.close_next = True
        try:
            self.roundtrip(pool, "k")
        finally:
            KeepAlive.close_next = False
        self.assertEqual(pool.idle.get("k", []), [])

    def test_log_write_retries_a_stale_reused_connection_once(self):
        calls = []

        class Stale:
            sock = None
            def request(self, *a, **k):
                calls.append("stale")
                raise gw.http.client.RemoteDisconnected("closed")
            def close(self): pass

        real_take = gw.ConnPool.take
        state = {"first": True}

        def take(self, key, make):
            if state["first"]:
                state["first"] = False
                return Stale(), True
            return real_take(self, key, lambda: gw.http.client.HTTPConnection("127.0.0.1", self_port, timeout=5))
        self_port = self.port
        with mock.patch.object(gw.ConnPool, "take", take):
            status, _ = gw.s3_request("PUT", "k", b"x")
        for stack in gw.CONNS.idle.values():
            for c, _ in stack:
                c.close()
        gw.CONNS.idle.clear()
        self.assertEqual((status, calls), (200, ["stale"]))

    def test_log_write_does_not_retry_a_fresh_connection(self):
        class Fresh:
            sock = None
            def request(self, *a, **k):
                raise gw.http.client.RemoteDisconnected("closed")
            def close(self): pass
        with mock.patch.object(gw.ConnPool, "take", lambda self, key, make: (Fresh(), False)):
            with self.assertRaises(gw.http.client.RemoteDisconnected):
                gw.s3_request("PUT", "k", b"x")


if __name__ == "__main__":
    unittest.main(verbosity=2)
