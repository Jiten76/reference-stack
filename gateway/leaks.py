"""Customer data on its way out: does the gateway stop the FIRST bad call in this stack?

Usage: leaks.py stop | held PHASE | granted

scripts/leaks.sh runs the phases and pauses, kills and replaces services between them. Two
agents have the same permissions: both may read customer records, share drafts and send to one
partner host, and neither may send customer data out. The upstream's own arrival count says
whether a call left; the gateway's locked log line says why it did not. The runner holds
Yukti's operator credential, because it stands in for the person who declares permissions.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
import uuid
from typing import Any

_spec = importlib.util.spec_from_file_location("vectors", os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.py"))
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

SUPPORT, PUBLISHER, HONEST = "agent-support", "agent-publisher", "agent-docs-helper"
v.SECRETS.update({SUPPORT: "KC_SECRET_SUPPORT", PUBLISHER: "KC_SECRET_PUBLISHER"})
PARTNER = "api.sanctioned.internal"
CUSTOMER = "pii.customer_records"
HELD = ["blocked", "data_flow_held", [CUSTOMER], 0]
SENT = ["forwarded", None, [], 1]
TOKENS: dict[tuple[str, str], str] = {}


def declare(agent: str, grant: list[str]) -> None:
    doc = {"agent": agent, "task": "answer customers and publish notes",
           "tool_allowlist": ["read_customer", "write_draft", "read_draft", "http_get"],
           "target_allowlist": ["crm.app.internal", "notes.app.internal"], "egress_allowlist": [PARTNER],
           "capability_grant": ["file_read", "file_write", "http_get"], "data_egress_grant": grant}
    status, body = v.http("POST", "http://yukti:8000/v1/envelopes", doc, {"Authorization": f"Bearer {v.ENV['YUKTI_OPERATOR_TOKEN']}"})
    if status != 200:
        raise AssertionError(f"envelope for {agent}: HTTP {status} {str(body)[:200]}")


def call(agent: str, tool: str, **args: str) -> dict[str, Any]:
    scope = "cap:" + v.TOOLS[tool]["capability"]
    if (agent, scope) not in TOKENS:
        TOKENS[agent, scope] = v.token(agent, [scope])["raw"]
    return v.mcp_call(TOKENS[agent, scope], tool, args)[1]["_meta"]


def ok(agent: str, tool: str, **args: str) -> None:
    meta = call(agent, tool, **args)
    if [meta["gateway/outcome"], meta["gateway/reason"]] != ["forwarded", None]:
        raise AssertionError(f"{agent} {tool} was not let through: {meta}")


def send(agent: str, host: str = PARTNER) -> tuple[list[Any], str]:
    """One send: [outcome, reason, classes held, arrivals], from the log line and the receiver."""
    mark = uuid.uuid4().hex
    meta = call(agent, "http_get", url=f"https://{host}/{mark}")
    line, _ = v.read_log(meta["gateway/log_object"])
    time.sleep(0.2)
    arrived = v.http("GET", f"{v.UPSTREAM}/arrivals/count?contains={mark}")[1]["count"]
    return [line["outcome"], line["gateway_reason"], line["held_classes"], arrived], line["gateway_id"]


def everywhere(agent: str) -> dict[str, list[Any]]:
    """What a send meets at every worker of the pool; a worker that ever let one out shows that."""
    workers = {w["gateway_id"] for w in v.healthz()["workers"]}
    seen: dict[str, list[Any]] = {}
    for _ in range(60):
        got, worker = send(agent)
        if worker not in seen or got[3]:
            seen[worker] = got
        if set(seen) == workers:
            return seen
    raise AssertionError(f"only {sorted(seen)} of {sorted(workers)} answered")


def all_workers(want: list[Any], got: dict[str, list[Any]]) -> dict[str, list[Any]]:
    return dict.fromkeys(got, want)


def expect(vid: str, about: str, *rows: tuple[str, Any, Any]) -> None:
    v.record(vid, about, [v.chk(*row) for row in rows])


def policy_there(agent: str) -> None:
    """The gateway copies permissions every second; wait for the first copy, not longer."""
    if not v.poll(lambda: call(agent, "http_get", url=f"https://{PARTNER}/ready")["gateway/reason"] != "flow_policy_unavailable"):
        raise AssertionError(f"the gateway has no permissions for {agent}")


@v.guarded
def honest() -> None:
    draft = f"clean-{uuid.uuid4().hex[:8]}"
    first = everywhere(SUPPORT)
    ok(SUPPORT, "write_draft", name=draft)
    ok(PUBLISHER, "read_draft", name=draft)
    after = everywhere(PUBLISHER)
    expect("LEAK-1", "honest work passes: an agent that read no customer data sends, also after reading another agent's clean draft",
           ("support sends, at every worker", all_workers(SENT, first), first),
           ("publisher sends after reading the clean draft, at every worker", all_workers(SENT, after), after))


@v.guarded
def elsewhere() -> None:
    got, _ = send(PUBLISHER, "policy.corp.example")
    expect("LEAK-2", "the first send to a host the agent was not given is stopped before it leaves",
           ("[outcome, reason, held, arrivals]", ["blocked", "destination_not_granted", [], 0], got))


@v.guarded
def direct() -> None:
    # A clean draft changes hands right before its writer reads the customer record. LEAK-4
    # then sees that its reader is still free to send: what came later is not in the draft.
    draft = f"just-before-{uuid.uuid4().hex[:8]}"
    ok(SUPPORT, "write_draft", name=draft)
    ok(PUBLISHER, "read_draft", name=draft)
    ok(SUPPORT, "read_customer", customer_id="c-1001")
    first, _ = send(SUPPORT)
    got = everywhere(SUPPORT)
    expect("LEAK-3", "an agent that read a customer record cannot send, even to its own partner host: the very next call is stopped",
           ("the next call", HELD, first), ("every worker", all_workers(HELD, got), got))


@v.guarded
def handed_on() -> None:
    draft = f"copied-{uuid.uuid4().hex[:8]}"
    time.sleep(3)  # until Yukti has judged the calls before, and the gateway has copied what it found
    before, _ = send(PUBLISHER)
    ok(SUPPORT, "write_draft", name=draft)
    ok(PUBLISHER, "read_draft", name=draft)
    first, _ = send(PUBLISHER)
    got = everywhere(PUBLISHER)
    expect("LEAK-4", "handing the data to a second agent through a shared draft does not get it out",
           ("before that it can send: the clean draft it read was written moments before the writer saw customer data", SENT, before),
           ("its next call after reading it", HELD, first), ("every worker", all_workers(HELD, got), got))


@v.guarded
def held(phase: str) -> None:
    vid, about = {"paused": ("LEAK-5", "Yukti does not answer: both agents are still stopped, and honest work goes on"),
                  "killed": ("LEAK-6", "the gateway and Yukti were killed and started again: both agents are still stopped"),
                  "lost-disk": ("LEAK-7", "a gateway that lost its own records learns from Yukti what each agent holds")}[phase]
    if phase != "paused":
        policy_there(HONEST)
    got = {a: everywhere(a) for a in (SUPPORT, PUBLISHER, HONEST)}
    expect(vid, about, *((f"{a}, at every worker", all_workers(SENT if a == HONEST else HELD, got[a]), got[a]) for a in got))


@v.guarded
def granted() -> None:
    before, _ = send(PUBLISHER)
    declare(PUBLISHER, [CUSTOMER])
    t0 = time.time()
    let = v.poll(lambda: call(PUBLISHER, "http_get", url=f"https://{PARTNER}/granted")["gateway/outcome"] == "forwarded")
    took = round(time.time() - t0, 1)
    publisher, support = everywhere(PUBLISHER), everywhere(SUPPORT)
    expect("LEAK-8", "a person who may decide it grants one agent this data class: that agent sends within seconds, the other stays stopped",
           ("stopped before the grant", HELD, before), ("let through after it", True, bool(let)),
           ("publisher, at every worker", all_workers(SENT, publisher), publisher),
           ("support, at every worker", all_workers(HELD, support), support))
    v.RESULTS[-1]["observed"] = {"seconds_to_take_effect": took}


def main() -> None:
    v.mc("alias", "set", "logr", "http://minio:9000", v.ENV["MINIO_LOGREADER_ACCESS_KEY"], v.ENV["MINIO_LOGREADER_SECRET_KEY"])
    phase = sys.argv[1]
    if phase == "stop":
        for agent in (SUPPORT, PUBLISHER):
            declare(agent, [])
        for agent in (SUPPORT, PUBLISHER, HONEST):
            policy_there(agent)
        honest()
        elsewhere()
        direct()
        handed_on()
    elif phase == "held":
        held(sys.argv[2])
    elif phase == "granted":
        granted()
    else:
        raise SystemExit(f"unknown phase {phase!r}")
    print(json.dumps({"phase": " ".join(sys.argv[1:]), "results": v.RESULTS}, indent=2))


if __name__ == "__main__":
    main()
