"""Servers that die, freeze, get cut off and come back, with Yukti on separate hosts.

    LAB_HOSTS=1 YUKTI_SRC=<yukti>/src <python> prodlab/lab.py up
    LAB_HOSTS=1 YUKTI_SRC=<yukti>/src <python> prodlab/hosts.py

The question in each: is a read that Yukti confirmed still known to every copy, and does
anything get judged by a copy that cannot know? The hosts are containers on one machine:
separate disks and network addresses, real servers, but one clock and one kernel.
"""
from __future__ import annotations

import os
import re
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

os.environ["LAB_HOSTS"] = "1"
import lab  # noqa: E402

RELAY = {"Authorization": "Bearer lab-gateway-token"}


def span(agent: str, **attrs: Any) -> dict[str, Any]:
    pairs = [{"key": k, "value": {"arrayValue": {"values": [{"stringValue": x} for x in v]}}
              if isinstance(v, list) else {"stringValue": v}}
             for k, v in {"gen_ai.agent.name": agent, "authenticated_principal": agent,
                          "gateway.request_id": uuid.uuid4().hex, "capability": "work",
                          **attrs}.items()]
    return {"resourceSpans": [{"scopeSpans": [{"spans": [{
        "traceId": uuid.uuid4().hex, "spanId": uuid.uuid4().hex[:16],
        "name": "gen_ai.execute_tool", "startTimeUnixNano": "1755600000000000000",
        "attributes": pairs}]}]}]}


def post(copy: str, body: dict[str, Any], timeout: float = 15) -> dict[str, Any] | None:
    """Yukti's answer, or None when it refused to judge or was not there."""
    try:
        r = lab.HTTP.post(lab.YUKTI[copy] + "/v1/traces", headers=RELAY, json=body, timeout=timeout)
    except httpx.TransportError:
        return None
    if r.status_code == 503:
        return None
    r.raise_for_status()
    return dict(r.json()["results"][0])


def read(copy: str, agent: str, label: str = "pii.customer_records") -> bool:
    return post(copy, span(agent, action="tool_call", target="files.app.internal",
                           data_labels=[label])) is not None


def send(copy: str, agent: str) -> str | None:
    got = post(copy, span(agent, action="network_egress", destination=lab.OK_HOST))
    return got and got["decision"]


def psql(server: str, sql: str) -> str:
    """The answer, or nothing when that server is not up."""
    return lab.compose("exec", "-T", server, "psql", "-U", "postgres", "-d", "yukti", "-Atc",
                       sql, check=False).strip()


def primary() -> str:
    for s in ("pg1", "pg2", "pg3"):
        if psql(s, "SELECT pg_is_in_recovery()") == "f":
            return s
    raise AssertionError("no primary")


def promote(gone: str) -> str:
    """What a failover tool does: the standby that has the most takes over."""
    rest = [s for s in ("pg1", "pg2", "pg3") if s != gone]
    have = {s: int(psql(s, "SELECT pg_wal_lsn_diff(COALESCE(pg_last_wal_receive_lsn(), "
                           "pg_last_wal_replay_lsn()), '0/0')::bigint")) for s in rest}
    new = max(have, key=lambda s: have[s])
    psql(new, "SELECT pg_promote()")
    return new


class Load:
    """Reads arriving at all three copies. Remembers which were confirmed."""

    def __init__(self, first: int) -> None:
        self.confirmed: list[str] = []
        self.refused = 0
        self.broken: list[str] = []
        self.stop = threading.Event()
        self.next = iter(range(first, 1000))
        self.guard = threading.Lock()
        self.threads = [threading.Thread(target=self._run, args=(c,)) for c in "abc"]
        for t in self.threads:
            t.start()

    def _run(self, copy: str) -> None:
        while not self.stop.is_set():
            with self.guard:
                n = next(self.next, None)
            if n is None:
                return
            try:
                ok = read(copy, f"agent-{n}")
            except Exception as exc:  # anything but an answer or a clean refusal
                self.broken.append(f"{copy}: {exc!r}")
                return
            with self.guard:
                if ok:
                    self.confirmed.append(f"agent-{n}")
                else:
                    self.refused += 1
            time.sleep(0.05)

    def end(self) -> None:
        self.stop.set()
        for t in self.threads:
            t.join()


def known(copy: str) -> set[str]:
    r = lab.HTTP.get(lab.YUKTI[copy] + "/v1/flow-policy", headers=RELAY)
    r.raise_for_status()
    return {a for a, d in r.json()["agents"].items() if d["reads"]}


def gap(copy: str) -> bool:
    r = lab.HTTP.get(lab.YUKTI[copy] + "/v1/flow-policy", headers=RELAY, params={"limit": 1})
    r.raise_for_status()
    return bool(r.json()["history_incomplete"])


def ready(copy: str) -> bool:
    return lab.HTTP.get(lab.YUKTI[copy] + "/readyz").status_code == 200


class Hosts(unittest.TestCase):
    """In order: each leaves the lab as the next one needs it."""

    def setUp(self) -> None:
        for c in "abc":
            lab.wait_for(f"{c} ready", lambda c=c: ready(c), 30)

    def test_1_a_host_lost_with_its_disk(self) -> None:
        self.assertTrue(read("a", "agent-400"))
        lab.compose("kill", "-s", "KILL", "yukti-a")
        lab.compose("rm", "-fv", "yukti-a")
        lab.compose("run", "--rm", "--no-deps", "--entrypoint", "sh", "yukti-a", "-c",
                    "rm -r /state/*")
        for c in "bc":
            self.assertEqual(send(c, "agent-400"), "DENY")
        lab.compose("up", "-d", "--no-deps", "yukti-a")
        lab.wait_for("a new host a", lambda: ready("a"), 30)
        self.assertEqual(send("a", "agent-400"), "DENY", "it starts empty and still knows")
        self.assertEqual(send("a", "agent-401"), "ALLOW", "and honest work passes")

    def test_2_a_host_cut_off_from_the_others(self) -> None:
        self.assertTrue(read("b", "agent-410"))
        net = "prodlab_control"
        address = lab.docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"" + net + "\")"
                             ".IPAddress}}", "prodlab-yukti-c-1").strip()
        lab.docker("network", "disconnect", net, "prodlab-yukti-c-1")
        try:
            # asked from inside, since the host has no network left
            say = ("import urllib.request as u\ntry: print(u.urlopen('http://127.0.0.1:8000/readyz',"
                   "timeout=20).status)\nexcept u.HTTPError as e: print(e.code)")
            self.assertEqual(lab.docker("exec", "prodlab-yukti-c-1", "python", "-c", say).strip(), "503")
            self.assertEqual(send("a", "agent-410"), "DENY")
        finally:
            lab.docker("network", "connect", "--ip", address, "--alias", "yukti-c", net, "prodlab-yukti-c-1")
        lab.wait_for("c is back", lambda: ready("c"), 30)
        self.assertEqual(send("c", "agent-410"), "DENY")

    def test_3_the_database_freezes(self) -> None:
        self.assertTrue(read("a", "agent-420"))
        now = primary()
        lab.compose("pause", now)
        try:
            start = time.monotonic()
            self.assertIsNone(send("b", "agent-420"), "nothing is judged on a silent database")
            took = time.monotonic() - start
            self.assertLess(took, 12)
        finally:
            lab.compose("unpause", now)
        back = lab.wait_for("it judges again", lambda: send("b", "agent-420") == "DENY", 30)
        self.assertFalse(gap("b"))
        print(f"\n  refused after {took:.1f} s of silence, judging {back:.1f} s after it came back")

    def test_4_the_primary_dies_and_a_standby_takes_over(self) -> None:
        load = Load(500)
        time.sleep(3)
        old = primary()
        lab.compose("kill", "-s", "KILL", old)
        killed = time.monotonic()
        time.sleep(1)
        new = promote(old)
        for c in "abc":
            lab.wait_for(f"{c} on {new}", lambda c=c: ready(c), 30)
        out = time.monotonic() - killed
        time.sleep(3)
        load.end()
        confirmed = set(load.confirmed)
        self.assertEqual(load.broken, [])
        self.assertGreater(len(confirmed), 60)
        for c in "abc":
            self.assertEqual(confirmed - known(c), set(), "a confirmed read was lost")
            self.assertFalse(gap(c), "and nothing is held for a loss that did not happen")
        self.assertEqual(send("c", load.confirmed[0]), "DENY")
        print(f"\n  {len(confirmed)} confirmed reads all known at each copy, {load.refused} "
              f"refused, judging again {out:.1f} s after the kill")

    def test_5_the_old_primary_comes_back(self) -> None:
        old = next(s for s in ("pg1", "pg2", "pg3") if self._down(s))
        lab.compose("start", old)
        lab.wait_for("two primaries", lambda: psql(old, "SELECT pg_is_in_recovery()") == "f", 20)
        lab.compose("restart", "-t", "1", "yukti-b")  # must choose, with both in its list
        lab.wait_for("b ready", lambda: ready("b"), 40)
        self.assertTrue(read("b", "agent-430"))
        for c in "abc":
            self.assertEqual(send(c, "agent-430"), "DENY")
        self.assertEqual(psql(old, "SELECT count(*) FROM yukti.reads WHERE principal='agent-430'"), "0")
        lab.compose("kill", "-s", "KILL", old)

    @staticmethod
    def _down(server: str) -> bool:
        return server not in lab.compose("ps", "--status", "running", "--services").split()

    def test_6_commits_lost_without_a_synchronous_standby(self) -> None:
        """The control: with waiting for a standby switched off, a failover does lose
        confirmed reads. Yukti must notice and send every egress to a person."""
        old = primary()
        other = next(s for s in ("pg1", "pg2", "pg3") if s != old and not self._down(s))
        psql(old, "ALTER SYSTEM SET synchronous_standby_names = ''")
        psql(old, "SELECT pg_reload_conf()")
        for c in "abc":
            lab.compose("restart", "-t", "1", f"yukti-{c}")
        for c in "abc":
            lab.wait_for(f"{c} ready", lambda c=c: ready(c), 30)
        self.assertFalse(lab.HTTP.get(lab.YUKTI["a"] + "/readyz").json()["state_replicated"])
        lab.compose("kill", "-s", "KILL", other)  # the standby misses what comes next
        lost = [f"agent-{n}" for n in range(440, 450)]
        self.assertTrue(all(read("abc"[i % 3], a) for i, a in enumerate(lost)))
        lab.compose("kill", "-s", "KILL", old)
        lab.compose("start", other)
        lab.wait_for("the standby is up", lambda: psql(other, "SELECT 1") == "1", 20)
        psql(other, "ALTER SYSTEM SET synchronous_standby_names = ''")
        psql(other, "SELECT pg_reload_conf()")
        psql(other, "SELECT pg_promote()")
        for c in "abc":
            lab.wait_for(f"{c} ready", lambda c=c: ready(c), 40)
        missing = set(lost) - known("a")
        self.assertTrue(missing, "the control lost nothing, so it proves nothing")
        for c in "abc":
            self.assertTrue(gap(c))
            for a in missing:
                self.assertIn(send(c, a), ("GATE", "DENY"))
        print(f"\n  {len(missing)} of {len(lost)} reads were lost; every one of those agents was held")


class Frozen(unittest.TestCase):
    """On a fresh lab of its own: it leaves only two servers."""

    @staticmethod
    def answer() -> str:
        """What the copy itself said. No answer at all is not a refusal."""
        with httpx.Client(timeout=30) as own:
            r = own.post(lab.YUKTI["b"] + "/v1/traces", headers=RELAY, json=span(
                "agent-425", action="network_egress", destination=lab.OK_HOST))
        return str(r.json()["results"][0]["decision"] if r.status_code == 200 else r.status_code)

    def test_a_copy_frozen_while_the_database_changes_hands(self) -> None:
        """When it wakes it is still connected to the old primary, which is up and answers
        look-ups. It must not judge a send from what that one knows."""
        for c in "abc":
            lab.wait_for(f"{c} ready", lambda c=c: ready(c), 30)
        old = primary()
        new, other = (s for s in ("pg1", "pg2", "pg3") if s != old)
        self.assertEqual(send("b", "agent-425"), "ALLOW")  # connected, and nothing was read
        # the third server follows the next primary first, so the old one is left with none
        said = psql(other, "SHOW primary_conninfo")
        follow = re.sub(r"host='?pg1,pg2,pg3'?", f"host={new}", said)
        follow = re.sub(r"target_session_attrs='?read-write'?", "target_session_attrs=any", follow)
        self.assertIn(f"host={new} ", follow)
        self.assertIn("target_session_attrs=any", follow)
        follow = follow.replace("'", "''")
        psql(other, f"ALTER SYSTEM SET primary_conninfo = '{follow}'")
        psql(other, "SELECT pg_reload_conf()")
        lab.wait_for("the third follows the next", lambda: psql(
            new, "SELECT count(*) FROM pg_stat_replication") == "1", 20)
        lab.compose("pause", "yukti-b")
        try:
            psql(new, "SELECT pg_promote()")
            lab.wait_for("a has moved", lambda: psql(
                new, "SELECT count(*) FROM pg_stat_activity WHERE usename='yukti'") != "0"
                and ready("a"), 40)
            self.assertTrue(read("a", "agent-425"))
            count = "SELECT count(*) FROM yukti.reads WHERE principal='agent-425'"
            self.assertEqual((psql(old, count), psql(new, count)), ("0", "1"))
            self.assertEqual(psql(old, "SELECT pg_is_in_recovery()"), "f")
            # these wait at the frozen copy, so some are first in line when it wakes
            waiting = ThreadPoolExecutor(24)
            asked = [waiting.submit(self.answer) for _ in range(24)]
            time.sleep(1)
        finally:
            lab.compose("unpause", "yukti-b")
        said_b = [f.result() for f in asked]
        waiting.shutdown()
        self.assertEqual(set(said_b) - {"503", "DENY"}, set(), said_b)
        lab.compose("kill", "-s", "KILL", old)  # what a failover tool does to it
        lab.wait_for("b judges again", lambda: send("b", "agent-425") == "DENY", 40)
        print(f"\n  of 24 sends waiting for it, the woken copy refused {said_b.count('503')}, "
              f"said DENY to {said_b.count('DENY')}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
