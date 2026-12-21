"""Unit tests for gateway parts that the stack-level vectors cannot reach cheaply.

Standard library only: `python3 -I gateway/test_units.py` (no stack needed).
"""

from __future__ import annotations

import importlib.util
import json
import os
import ssl
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
STATE = tempfile.mkdtemp(prefix="gw-units-")
os.environ.update({
    "GATEWAY_ID": "gw-test", "GATEWAY_REGION": "r01", "GATEWAY_ISSUER": "http://issuer",
    "GATEWAY_JWKS_URL": "http://issuer/certs", "GATEWAY_PRINCIPAL_MAP": '{"a":"agent:a"}',
    "GATEWAY_TOOLS": os.path.join(HERE, "tools.json"), "GATEWAY_STATE_DIR": STATE,
    "GATEWAY_YUKTI_URL": "http://127.0.0.1:9", "GATEWAY_YUKTI_TOKEN": "t",
    "GATEWAY_S3_ENDPOINT": "http://127.0.0.1:9", "GATEWAY_S3_ACCESS_KEY": "k", "GATEWAY_S3_SECRET_KEY": "s",
    "GATEWAY_EGRESS_DENY_CIDRS": "10.231.0.0/24", "GATEWAY_YUKTI_TIMEOUT_S": "0.2", "GATEWAY_YUKTI_BACKOFF_S": "5",
})
spec = importlib.util.spec_from_file_location("gateway", os.path.join(HERE, "gateway.py"))
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)


class SpanIndexBounds(unittest.TestCase):
    def test_entries_older_than_window_are_evicted(self):
        d = tempfile.mkdtemp()
        idx = gw.SpanIndex(d, hours=1)
        t0 = 1_800_000_000.0
        with mock.patch.object(gw.time, "time", return_value=t0):
            idx.add("old", "k/old")
        with mock.patch.object(gw.time, "time", return_value=t0 + 3601):
            idx.add("new", "k/new")
        self.assertIsNone(idx.get("old"))
        self.assertEqual(idx.get("new"), "k/new")
        self.assertEqual(len(idx), 1)

    def test_memory_stays_bounded_over_many_hours(self):
        d = tempfile.mkdtemp()
        idx = gw.SpanIndex(d, hours=1)
        t0 = 1_800_000_000.0
        for i in range(10 * 60):  # one entry a minute for 10 hours
            with mock.patch.object(gw.time, "time", return_value=t0 + i * 60):
                idx.add(f"s{i}", f"k/{i}")
        self.assertLessEqual(len(idx), 61)

    def test_expired_hour_files_are_removed_and_reload_keeps_recent(self):
        d = tempfile.mkdtemp()
        idx = gw.SpanIndex(d, hours=1)
        t0 = 1_800_000_000.0
        for h in range(5):
            with mock.patch.object(gw.time, "time", return_value=t0 + h * 3600):
                idx.add(f"s{h}", f"k/{h}")
        files = sorted(os.listdir(d))
        self.assertLessEqual(len(files), 3, files)
        with mock.patch.object(gw.time, "time", return_value=t0 + 4 * 3600 + 10):
            again = gw.SpanIndex(d, hours=1)
        self.assertEqual(again.get("s4"), "k/4")
        self.assertIsNone(again.get("s0"))


class InstructionIndex(unittest.TestCase):
    def instr(self, i, principal="a", target="host.example"):
        return {"v": "0.2.1", "instruction_id": f"i{i}", "span_id": f"{i:016x}", "principal": principal,
                "target": target, "issued_at": "2026-12-21T00:00:00Z", "reason": "test"}

    def test_match_is_a_lookup_and_survives_restart(self):
        path = os.path.join(tempfile.mkdtemp(), "instructions.jsonl")
        store = gw.Instructions(path)
        for i in range(2000):
            store.apply(self.instr(i, principal=f"p{i}"), "yukti", None)
        self.assertEqual(store.match("p1999", "HOST.example")["instruction"]["instruction_id"], "i1999")
        self.assertIsNone(store.match("p1999", "other.example"))
        reloaded = gw.Instructions(path)
        self.assertEqual(reloaded.match("p5", "host.example")["instruction"]["instruction_id"], "i5")

    def test_reused_id_with_different_content_is_refused(self):
        store = gw.Instructions(os.path.join(tempfile.mkdtemp(), "i.jsonl"))
        self.assertEqual(store.apply(self.instr(1), "yukti", None)[0], 201)
        self.assertEqual(store.apply(self.instr(1), "yukti", None)[0], 200)
        self.assertEqual(store.apply({**self.instr(1), "reason": "x"}, "yukti", None)[0], 409)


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
    def test_one_attempt_per_window_while_down(self):
        y = gw.YuktiCopy()
        attempts = []

        def refuse(*a, **k):
            attempts.append(1)
            raise OSError("down")
        with mock.patch.object(gw.urllib.request, "urlopen", refuse):
            results = [y.send(b"{}") for _ in range(50)]
        self.assertEqual(results, [False] * 50)
        self.assertEqual(len(attempts), 1)
        self.assertEqual((y.failed, y.skipped), (1, 49))

    def test_retries_after_window_and_recovers(self):
        y = gw.YuktiCopy()

        class Ok:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
        with mock.patch.object(gw.urllib.request, "urlopen", side_effect=OSError("down")):
            y.send(b"{}")
        later = time.time() + 6
        with mock.patch.object(gw.time, "time", return_value=later), \
             mock.patch.object(gw.urllib.request, "urlopen", return_value=Ok()):
            self.assertTrue(y.send(b"{}"))
        self.assertEqual(y.down_until, 0.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
