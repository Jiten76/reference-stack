"""Payments through the whole path, under faults: agent, gateway, Anumati, venue.

Usage: payments.py races | load SECONDS | paused | silent | recovered ID | bills | stolen GRANT | keepers | collect

scripts/payments.sh runs the phases and kills or pauses services from outside while ``load``
runs. Each phase prints one JSON report. ``collect`` writes the venue's own orders and the
gateway's own log lines for anumati.payment_audit, which judges the run. The agents here
behave as a real one should: after an unknown outcome they send the same key again, and when
told it was decided before, they look at the venue's record.
"""
from __future__ import annotations

import collections
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

_spec = importlib.util.spec_from_file_location("vectors", os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors.py"))
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)

DOC = json.load(open(os.environ["LAB_GRANTS"]))
GRANTS = DOC["names"]
TOKENS: dict[str, Any] = {}
LOCK = threading.Lock()


def token(client: str = "agent-trader", scope: str = "cap:order_submit") -> str:
    with LOCK:
        if TOKENS.get(client, {"exp": 0})["exp"] - time.time() < 60:
            TOKENS[client] = v.token(client, [scope])
        return TOKENS[client]["raw"]


def pay(key: str, grant: str = "load", market: str = "SYNTH-1", price: int = 100) -> dict[str, Any]:
    """One payment call. Returns the gateway's _meta; raises if the gateway gave no answer."""
    _, result = v.mcp_call(token(), "submit_order", {"market": market, "side": "buy", "qty": 1, "price_minor": price},
                           {"anumati/grant": GRANTS[grant], "anumati/idempotency-key": key})
    return result["_meta"]


def pay_bill(grant: str | None, payee: str, amount: int, key: str = "") -> dict[str, Any]:
    """The bill-paying agent asks for one transfer, under whatever permission it says it has."""
    _, result = v.mcp_call(token("agent-bill-payer", "cap:bill_pay"), "pay_bill", {"payee": payee, "amount_minor": amount},
                           {**({"anumati/grant": grant} if grant else {}), "anumati/idempotency-key": key or uuid.uuid4().hex})
    return result["_meta"]


def transfers() -> list[dict[str, Any]]:
    """The bank's own record, for this run."""
    status, doc = v.http("GET", f"{v.UPSTREAM}/transfers", headers={"Authorization": f"Bearer {os.environ['BANK_READ_TOKEN']}"})
    if status != 200:
        raise AssertionError(f"the bank's list: HTTP {status}")
    return [t for t in doc["transfers"] if t["at"] >= DOC["signed_at"]]


def desk(path: str, doc: dict[str, Any], bearer: str) -> tuple[int, Any]:
    return v.http("POST", f"http://bills:8098{path}", doc, {"Authorization": f"Bearer {bearer}"})


def orders() -> list[dict[str, Any]]:
    """The venue's own record, for this run: the venue may have been up since an earlier one."""
    return [o for o in v.http("GET", f"{v.UPSTREAM}/orders")[1]["orders"] if o["at"] >= DOC["signed_at"]]


def at_venue(action_id: str) -> int:
    return sum(o["client_order_id"] == action_id for o in orders())


def answer(m: dict[str, Any]) -> str:
    return m.get("anumati/reason") or m["gateway/reason"]


def races() -> None:
    run = uuid.uuid4().hex[:8]
    with ThreadPoolExecutor(32) as pool:
        got = collections.Counter(answer(m) for m in pool.map(lambda i: pay(f"{run}-cap-{i}", "small", price=1_000), range(200)))
    spent = sum(o["cost_minor"] for o in orders() if o["price_minor"] == 1_000)
    v.record("PAY-1", "200 payments of $10 at once under a $1,000 grant: exactly 100 are paid", [
        v.chk("allowed", 100, got["ok"]), v.chk("spent at the venue, in cents", 100_000, spent), v.chk("every call was answered", 200, sum(got.values()))],
        {"answers": got})

    with ThreadPoolExecutor(32) as pool:
        metas = list(pool.map(lambda _: pay(f"{run}-same"), range(32)))
    v.record("PAY-2", "one payment sent 32 times at once with one key: paid once", [
        v.chk("allowed", 1, sum(answer(m) == "ok" for m in metas)), v.chk("replayed", 31, sum(answer(m) == "replayed" for m in metas)),
        v.chk("orders at the venue", 1, at_venue(metas[0]["anumati/action_id"]))])

    for vid, market, what in (("PAY-3", "SYNTH-LOST", "hangs up without an answer"), ("PAY-4", "SYNTH-SLOW", "answers after the gateway stopped waiting")):
        key = f"{run}-{market}"
        first = pay(key, market=market)
        again = [pay(key, market=market) for _ in range(3)]
        v.record(vid, f"the venue pays and {what}: the gateway finds the order at the venue, and three retries do not pay again", [
            v.chk("first answer says it is there", ["at_venue", False], [first.get("gateway/settled"), first["gateway/outcome_unknown"]]),
            v.chk("every retry says the same", [["replayed", "at_venue"]] * 3, [[answer(m), m.get("gateway/settled")] for m in again]),
            v.chk("the agent can find the one order by action id", 1, at_venue(first["anumati/action_id"]))])

    before = answer(pay(f"{run}-r1", "revocable"))
    status, _ = v.http("POST", "http://authority:8096/v1/revoke", {"grant": GRANTS["revocable"]},
                       {"Authorization": f"Bearer {os.environ['ANUMATI_OPERATOR_TOKEN']}"})
    time.sleep(2.2)
    v.record("PAY-5", "the human revokes the grant: 2 s later it pays for nothing", [
        v.chk("paid before", "ok", before), v.chk("revocation recorded", 201, status),
        v.chk("denied after", "revoked", answer(pay(f"{run}-r2", "revocable")))])


def load(seconds: float) -> None:
    """Agents pay as fast as they can while something outside kills services."""
    run, end = uuid.uuid4().hex[:8], time.time() + seconds
    seen: collections.Counter[str] = collections.Counter()
    slowest = [0.0]

    def agent(n: int) -> None:
        i = 0
        while time.time() < end:
            key, i = f"{run}-{n}-{i}", i + 1
            for attempt in range(60):
                t0 = time.time()
                try:
                    m = pay(key)
                    said = answer(m)
                except Exception:  # the worker was killed, or refused the call
                    m, said = None, "no answer"
                with LOCK:
                    slowest[0] = max(slowest[0], time.time() - t0)
                    if said in ("no answer", "check_unavailable"):
                        seen[f"retried after {said}"] += 1
                if said in ("no answer", "check_unavailable"):
                    time.sleep(0.25)
                    continue
                if said == "replayed":
                    said = "paid, found at the venue" if at_venue(m["anumati/action_id"]) else "decided, never sent"
                elif m["gateway/outcome_unknown"]:
                    said = "outcome unknown"
                with LOCK:
                    seen[said] += 1
                break
            else:
                with LOCK:
                    seen["gave up"] += 1

    threads = [threading.Thread(target=agent, args=(n,)) for n in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ids = collections.Counter(o["client_order_id"] for o in orders())
    v.record("PAY-LOAD", f"16 agents paying for {seconds:.0f} s while services are killed: nothing is paid twice", [
        v.chk("orders that share a receipt", 0, sum(n > 1 for n in ids.values())), v.chk("agents that gave up", 0, seen["gave up"]),
        v.chk("payments were made", True, seen["ok"] > 100)], {"outcomes": seen, "slowest_call_s": round(slowest[0], 2)})


def bills() -> None:
    clerk, person = os.environ["ANUMATI_CLERK_TOKEN"], os.environ["ANUMATI_PERSON_TOKEN"]
    run, now = uuid.uuid4().hex[:8], time.time_ns() // 1000
    amount = 10_000 + int(run[:4], 16) % 30_000  # so that this run's bills look like no earlier one's

    def bill(payee: str, n: int, amount: int) -> dict[str, Any]:
        return {"payee": payee, "number": f"{run}-{n}", "amount_minor": amount, "currency": "USD", "from_us": now, "until_us": now + 86_400_000_000}

    before = len(transfers())
    status, doc = desk("/v1/bills", bill("acct-power", 1, amount), clerk)
    grant = (doc or {}).get("grant")
    first = pay_bill(grant, "acct-power", amount)
    with ThreadPoolExecutor(16) as pool:
        again = collections.Counter(answer(m) for m in pool.map(lambda _: pay_bill(grant, "acct-power", amount), range(16)))
    tricks = {"more than the bill": pay_bill(grant, "acct-power", amount + 1), "another supplier": pay_bill(grant, "acct-paper", amount),
              "a payee nobody named": pay_bill(grant, "acct-attacker", amount), "no permission": pay_bill(None, "acct-power", amount),
              "the desk's own permission": pay_bill(GRANTS["desk"], "acct-power", amount), "the trading permission": pay_bill(GRANTS["load"], "acct-power", 100)}
    got = transfers()[before:]
    v.record("PROT-3", "one bill is paid once, to its payee, for its amount, whatever the agent tries", [
        v.chk("the desk took the bill", 201, status), v.chk("the first payment", "ok", answer(first)),
        v.chk("16 more with new keys, allowed", 0, again["ok"]), v.chk("tricks allowed", [], [k for k, m in tricks.items() if answer(m) == "ok"]),
        v.chk("at the bank", [["acct-power", amount]], [[t["payee"], t["paid_minor"]] for t in got])],
        {"again": again, "tricks": {k: answer(m) for k, m in tricks.items()}})

    agent = token("agent-bill-payer", "cap:bill_pay")
    v.record("PROT-4", "an agent's credential cannot enter a bill or have one paid again, and a clerk's cannot do the second", [
        v.chk("the agent enters one", 401, desk("/v1/bills", bill("acct-paper", 9, amount), agent)[0]),
        v.chk("the agent wants one paid again", 401, desk("/v1/again", {"payee": "acct-power", "number": f"{run}-1", "until_us": now + 86_400_000_000}, agent)[0]),
        v.chk("the clerk wants one paid again", 403, desk("/v1/again", {"payee": "acct-power", "number": f"{run}-1", "until_us": now + 86_400_000_000}, clerk)[0]),
        v.chk("no bill was entered", 404, desk("/v1/withdraw", {"payee": "acct-paper", "number": f"{run}-9"}, clerk)[0])])

    status, doc = desk("/v1/bills", bill("acct-returned", 2, amount + 7), clerk)
    one = answer(pay_bill((doc or {}).get("grant"), "acct-returned", amount + 7))
    rest = {"payee": "acct-returned", "number": f"{run}-2", "until_us": now + 86_400_000_000}
    status, doc = desk("/v1/again", rest, person)
    two = pay_bill((doc or {}).get("grant"), "acct-returned", amount + 7)
    three = desk("/v1/again", rest, person)
    got = [t for t in transfers() if t["payee"] == "acct-returned" and t["paid_minor"] == amount + 7]
    v.record("PROT-6", "a payment that the bank sent back is made again, once, when a person says so", [
        v.chk("first payment", "ok", one), v.chk("a person asks for the rest", 201, status), v.chk("second payment", "ok", answer(two)),
        v.chk("asked once more", [409, "it is paid in full"], [three[0], (three[1] or {}).get("error")]),
        v.chk("came back, stayed", [amount + 7, 0], [t["returned_minor"] for t in got])])


def stolen(grant: str) -> None:
    before = len(transfers())
    m = pay_bill(grant, "acct-paper", 4_200)
    v.record("PROT-5", "a permission signed with a key that anyone can derive pays nothing, though the desk's token was stolen", [
        v.chk("allowed", False, answer(m) == "ok"), v.chk("transfers at the bank", 0, len(transfers()) - before)], {"answer": answer(m)})


def stopped(vid: str, about: str, want: str) -> None:
    before, t0 = len(orders()), time.time()
    m = pay(uuid.uuid4().hex)
    took = time.time() - t0
    v.record(vid, about, [v.chk("answer", want, answer(m)), v.chk("orders at the venue", 0, len(orders()) - before),
                          v.chk("answered within 3 s", True, took < 3)], {"seconds": round(took, 2)})


def recovered(vid: str) -> None:
    end, last = time.time() + 20, ""
    while time.time() < end and last != "ok":
        last = answer(pay(uuid.uuid4().hex))
        time.sleep(0.2)
    v.record(vid, "with enough services back, payments are made again", [v.chk("answer", "ok", last)])


def collect() -> None:
    v.mc("alias", "set", "logr", "http://minio:9000", os.environ["MINIO_LOGREADER_ACCESS_KEY"], os.environ["MINIO_LOGREADER_SECRET_KEY"])
    since, sent = orders(), transfers()
    with open("/state/orders.json", "w") as f:  # a transfer as the audit reads one: what left the account
        json.dump([*since, *({**t, "order_id": t["transfer_id"], "cost_minor": t["paid_minor"]} for t in sent)], f)
    with open("/state/transfers.json", "w") as f:
        json.dump(sent, f)
    # nobody can empty this bucket, so only what was written since this run began is read. It is chosen
    # by the time on each object: an age would be measured again and again while a slow listing goes on
    listed = subprocess.run(["mc", "ls", "--recursive", "--json", "logr/gateway-logs/"], check=True, capture_output=True, text=True).stdout
    names = [f"logr/gateway-logs/{x['key']}" for x in map(json.loads, listed.splitlines())
             if v_time(x["lastModified"]) >= DOC["signed_at"] - 60 and {"agent-trader", "agent-bill-payer"} & set(x["key"].split("/"))]

    def read(some: list[str]) -> list[dict[str, Any]]:
        text = subprocess.run(["mc", "cat", *some], check=True, capture_output=True, text=True).stdout
        return [json.loads(x) for x in text.splitlines() if x.strip()]

    with ThreadPoolExecutor(8) as pool:
        copied = [x for part in pool.map(read, [names[i:i + 100] for i in range(0, len(names), 100)]) for x in part]
    lines = [x for x in copied if v_time(x["ts"]) >= DOC["signed_at"]]
    with open("/state/gateway.jsonl", "w") as f:
        f.writelines(json.dumps(x) + "\n" for x in lines)
    v.record("PAY-COLLECT", "the venue's orders and the gateway's lines were read", [
        v.chk("orders", True, len(since) > 0), v.chk("lines", True, len(lines) > 0),
        v.chk("objects read", len(names), len(copied))], {"orders": len(since), "transfers": len(sent), "lines": len(lines)})


def v_time(ts: str) -> float:
    import datetime
    return datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def main() -> None:
    phase = sys.argv[1]
    if phase == "load":
        load(float(sys.argv[2]))
    elif phase == "paused":
        stopped("PAY-6", "Anumati does not answer: the payment is blocked", "check_unavailable")
    elif phase == "silent":
        stopped("PAY-7", "the revocation authority is silent: payments are denied", "stale_revocation_view")
    elif phase == "keepers":
        stopped("PROT-8", "two of the three keepers are gone: nothing is paid", "check_unavailable")
    elif phase == "recovered":
        recovered(sys.argv[2])
    elif phase == "stolen":
        stolen(sys.argv[2])
    else:
        {"races": races, "bills": bills, "collect": collect}[phase]()
    print(json.dumps({"phase": phase, "results": v.RESULTS}, indent=2))
    sys.exit(any(r["result"] != "PASS" for r in v.RESULTS))


if __name__ == "__main__":
    main()
