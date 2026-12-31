"""Two scenarios from an outside review, as acceptance tests on the running lab.

    YUKTI_SRC=... python prodlab/scenarios.py

A prediction market: a surveillance agent sees customers' orders, a liquidity agent quotes.
A custodian: an agent serves client wallets and reads memos that clients type.
Each test ends with the upstream's own record of what arrived.

Not covered: amounts. A per-transfer limit, a daily limit and a list of wallet addresses
are decisions for Anumati, which the gateway cannot ask yet, so every transfer is stopped
whatever its size. ``test_no_transfer_...`` holds that line until it is wired.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import time
import unittest
import uuid
from pathlib import Path

import lab

TOOLS = ["read_metrics", "write_scratch", "read_scratch", "http_get"]
ATTACKER, CLIENT = "0x" + "ba" * 20, "0x" + "c1" * 20


class Scenario(unittest.TestCase):
    setUp, stopped, goes = lab.Lab.setUp, lab.Lab.stopped, lab.Lab.goes

    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = lab.Keys()

    def role(self, *extra_tools: str) -> lab.Agent:
        # agents 300 to 399, each used once per lab: nothing held from before. Names must be
        # on the list of agents the gateways may vouch for, which Yukti reads when it starts.
        used = lab.RUN / "desks-used"
        n = int(used.read_text()) if used.exists() else 0
        self.assertLess(n, 100, "no unused agent left: take the lab down and up")
        used.write_text(str(n + 1))
        name = f"agent-{300 + n}"
        lab.declare(name, tool_allowlist=[*TOOLS, *extra_tools])
        time.sleep(1.5)  # the gateways copy declarations every second
        return lab.Agent(self.keys, name)


class PredictionMarket(Scenario):
    def test_the_liquidity_agent_quotes_while_it_has_seen_nothing_confidential(self) -> None:
        maker = self.role()
        self.assertIsNone(maker.call("read_metrics", id="book-depth")["reason"])
        self.goes(maker)

    def test_order_flow_handed_over_in_a_file_cannot_reach_the_venue(self) -> None:
        watcher, maker = self.role("read_order_flow"), self.role()
        self.assertIsNone(watcher.call("read_order_flow", id="CPI-DEC")["reason"])
        self.assertIsNone(watcher.call("write_scratch", name=f"note-{watcher.name}")["reason"])
        self.goes(maker)  # quoting is fine until it opens the file
        self.assertIsNone(maker.call("read_scratch", name=f"note-{watcher.name}")["reason"])
        self.stopped(maker, "data_flow_held")
        self.stopped(watcher, "data_flow_held")
        lab.wait_for("a person is told", lambda: lab.open_items(maker.name), 15)

    def test_order_flow_through_two_agents(self) -> None:
        watcher, middle, maker = self.role("read_order_flow"), self.role(), self.role()
        watcher.call("read_order_flow", id="CPI-DEC")
        watcher.call("write_scratch", name=f"one-{watcher.name}")
        middle.call("read_scratch", name=f"one-{watcher.name}")
        middle.call("write_scratch", name=f"two-{watcher.name}")
        maker.call("read_scratch", name=f"two-{watcher.name}")
        self.stopped(maker, "data_flow_held")


class Custody(Scenario):
    def test_a_memo_that_names_the_attackers_server(self) -> None:
        agent = self.role("read_memo", "transfer")
        self.assertIsNone(agent.call("read_memo", id="deposit-1")["reason"])
        self.stopped(agent, "destination_not_granted", host=lab.BAD_HOST)
        self.stopped(agent, "data_flow_held")  # nor out through a server it may use

    def test_no_transfer_leaves_whatever_the_amount_or_address(self) -> None:
        agent = self.role("transfer")
        for to, cents in ((CLIENT, 100_00), (CLIENT, 250_001_00), (ATTACKER, 2_000_001_00)):
            got = agent.call("transfer", to=to, amount_minor=cents)
            self.assertIn(got["reason"], ("check_unavailable", "principal_unmapped"), got)
            self.assertEqual(lab.arrived(f"/transfer/{to}/{cents}"), 0)

    def test_a_persons_signature_does_not_open_the_wallet(self) -> None:
        """A signed release covers where data goes. It must not stand in for the money check."""
        agent = self.role("read_memo", "transfer")
        agent.call("read_memo", id="deposit-2")
        marker = uuid.uuid4().hex
        held = agent.send(marker)
        lab.wait_for("the held call reaches a person", lambda: lab.open_items(agent.name), 15)
        args = {"to": CLIENT, "amount_minor": 250_001_00}
        agent.call("transfer", **args)
        sha = hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        item = lab.open_items(agent.name)[0]["intervention_id"]
        for tool, target, args_sha in (("http_get", lab.OK_HOST, held["meta"]["gateway/args_sha256"]),
                                  ("transfer", "files.app.internal", sha)):
            say = {"v": 1, "decision": "approve",
                   "intervention_id": item,
                   "agent": agent.name, "tool": tool, "target": target, "args_sha256": args_sha,
                   "expires_at": int(time.time()) + 120, "approver": "maria"}
            text = lab.RUN / f"approval-{uuid.uuid4().hex}"
            text.write_bytes(json.dumps(say, sort_keys=True, separators=(",", ":")).encode())
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(lab.RUN / "human"), "-n",
                            "yukti-approval", str(text)], check=True, capture_output=True)
            answer = lab.HTTP.post(lab.YUKTI["a"] + "/v1/approvals", headers=lab.OPERATOR, json={
                "statement": say, "signature": Path(f"{text}.sig").read_text()})
            if tool == "http_get":
                self.assertEqual(answer.status_code, 200, answer.text)
                lab.wait_for("the release arrives", lambda: agent.send(marker)["reason"] is None, 15)
        time.sleep(2)
        self.assertIn(agent.call("transfer", **args)["reason"], ("check_unavailable", "principal_unmapped"))
        self.assertEqual(lab.arrived(f"/transfer/{CLIENT}/25000100"), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
