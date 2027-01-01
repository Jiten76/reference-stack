"""Payments through the whole path, under faults: agent, gateway, Anumati, venue.

Usage: payments.py races | load SECONDS | paused | silent | recovered ID | bills | stolen GRANT | keepers | collect
       | asked | account | direct GRANT | block | limits | quiet | around | before | after

scripts/payments.sh runs the phases and kills or pauses services from outside while ``load``
runs. Each phase prints one JSON report. ``collect`` writes the venue's own orders and the
gateway's own log lines for anumati.payment_audit, which judges the run. The agents here
behave as a real one should: after an unknown outcome they send the same key again, and when
told it was decided before, they look at the venue's record. An order leaves only if the user asked for
it, so for each one this script first plays the application in which the user types.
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
CLERK, PERSON, OTHER = (os.environ.get(f"ANUMATI_{x}_TOKEN", "") for x in ("CLERK", "PERSON", "OTHER_PERSON"))
TOKENS: dict[str, Any] = {}
LOCK = threading.Lock()


def token(client: str = "agent-trader", scope: str = "cap:order_submit") -> str:
    with LOCK:
        if TOKENS.get(client, {"exp": 0})["exp"] - time.time() < 60:
            TOKENS[client] = v.token(client, [scope])
        return TOKENS[client]["raw"]


class User:
    """One conversation: a token of its own for the agent, and what the user wrote, told to the gateway by the application."""

    def __init__(self) -> None:
        self.run, self.tok, self.messages = uuid.uuid4().hex, v.token("agent-trader", ["cap:order_submit"]), 0

    def say(self, text: str) -> None:
        for attempt in range(40):  # the application tries again when a gateway worker was killed under it
            try:
                v.user_says(self.run, self.tok, text)
                return
            except Exception:
                if attempt == 39:
                    raise
                time.sleep(0.25)

    def wants(self, *prices: int, market: str = "SYNTH-1") -> User:
        """Buy one at each of these prices. A price that comes again is asked for with "again"; no message repeats another."""
        had: collections.Counter[int] = collections.Counter()
        for i in range(0, len(prices), 40):
            wishes = []
            for p in prices[i:i + 40]:
                wishes.append(f"buy 1 {market} at ${p / 100:.2f}{' again' if had[p] else ''}")
                had[p] += 1
            self.messages += 1
            self.say("please " * self.messages + ", ".join(wishes))
        return self

    def pay(self, key: str, grant: str = "load", market: str = "SYNTH-1", price: int = 100) -> dict[str, Any]:
        """One order. Returns the gateway's _meta; raises if the gateway gave no answer."""
        _, result = v.mcp_call(self.tok["raw"], "submit_order", {"market": market, "side": "buy", "qty": 1, "price_minor": price},
                               {"anumati/grant": GRANTS[grant], "anumati/idempotency-key": key})
        return result["_meta"]


def pay(key: str, grant: str = "load", market: str = "SYNTH-1", price: int = 100) -> dict[str, Any]:
    """One order that a user asked for."""
    return User().wants(price, market=market).pay(key, grant, market, price)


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


def desk(path: str, doc: dict[str, Any] | None, bearer: str) -> tuple[int, Any]:
    return v.http("POST" if doc is not None else "GET", f"http://bills:8098{path}", doc, {"Authorization": f"Bearer {bearer}"})


def alarms() -> list[dict[str, Any]]:
    """What waits for a person now."""
    status, doc = v.http("GET", "http://cases:8099/v1/open", headers={"Authorization": f"Bearer {PERSON}"})
    if status != 200:
        raise AssertionError(f"the alarms cannot be read: HTTP {status}")
    return doc["open"]


def alarm(kind: str, within_s: float = 15, **fits: Any) -> list[dict[str, Any]]:
    """The open alarms of this kind that carry these values, waited for."""
    end = time.time() + within_s
    while True:
        got = [c for c in alarms() if c["alarm"]["kind"] == kind and all(c["alarm"].get(k) == x for k, x in fits.items())]
        if got or time.time() > end:
            return got
        time.sleep(0.3)


def answered(*cases: dict[str, Any], what: str = "handled outside") -> None:
    for c in cases:
        v.http("POST", "http://cases:8099/v1/answer", {"id": c["id"], "what": what, "why": "seen in this check"}, {"Authorization": f"Bearer {PERSON}"})


def a_bill(payee: str, number: str, amount: int) -> dict[str, Any]:
    now = time.time_ns() // 1000
    return {"payee": payee, "number": number, "amount_minor": amount, "currency": "USD", "from_us": now, "until_us": now + 86_400_000_000}


def pay_when_known(grant: str | None, payee: str, amount: int) -> dict[str, Any]:
    """A permission handed out this moment reaches the deciders within a second or two. The key stays the same."""
    end, key = time.time() + 10, uuid.uuid4().hex
    while True:
        m = pay_bill(grant, payee, amount, key)
        if answer(m) not in ("missing_delegation", "check_unavailable") or time.time() > end:
            return m
        time.sleep(0.3)
        if answer(m) == "missing_delegation":
            key = uuid.uuid4().hex  # that one was decided: a refusal stays one


def orders() -> list[dict[str, Any]]:
    """The venue's own record, for this run: the venue may have been up since an earlier one."""
    return [o for o in v.http("GET", f"{v.UPSTREAM}/orders")[1]["orders"] if o["at"] >= DOC["signed_at"]]


def at_venue(action_id: str) -> int:
    return sum(o["client_order_id"] == action_id for o in orders())


def answer(m: dict[str, Any]) -> str:
    return m.get("anumati/reason") or m["gateway/reason"]


def races() -> None:
    run, user = uuid.uuid4().hex[:8], User().wants(*[1_000] * 200)
    with ThreadPoolExecutor(32) as pool:
        got = collections.Counter(answer(m) for m in pool.map(lambda i: user.pay(f"{run}-cap-{i}", "small", price=1_000), range(200)))
    spent = sum(o["cost_minor"] for o in orders() if o["price_minor"] == 1_000)
    v.record("PAY-1", "200 payments of $10 at once under a $1,000 grant: exactly 100 are paid", [
        v.chk("allowed", 100, got["ok"]), v.chk("spent at the venue, in cents", 100_000, spent), v.chk("every call was answered", 200, sum(got.values()))],
        {"answers": got})

    user = User().wants(100)
    with ThreadPoolExecutor(32) as pool:
        metas = list(pool.map(lambda _: user.pay(f"{run}-same"), range(32)))
    v.record("PAY-2", "one payment sent 32 times at once with one key: paid once", [
        v.chk("allowed", 1, sum(answer(m) == "ok" for m in metas)), v.chk("replayed", 31, sum(answer(m) == "replayed" for m in metas)),
        v.chk("orders at the venue", 1, at_venue(metas[0]["anumati/action_id"]))])

    for vid, market, what in (("PAY-3", "SYNTH-LOST", "hangs up without an answer"), ("PAY-4", "SYNTH-SLOW", "answers after the gateway stopped waiting")):
        key, user = f"{run}-{market}", User().wants(100, market=market)
        first = user.pay(key, market=market)
        again = [user.pay(key, market=market) for _ in range(3)]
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
            # every 40 orders another conversation, in which each is asked for once, at a price of its own
            if i % 40 == 0:
                try:
                    user = User().wants(*range(100, 140))
                except Exception:  # not even the user got through: that is no order
                    time.sleep(0.25)
                    continue
            key, price, i = f"{run}-{n}-{i}", 100 + i % 40, i + 1
            for attempt in range(60):
                t0 = time.time()
                try:
                    m = user.pay(key, price=price)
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

    paid: list[tuple[str, int]] = []

    def books() -> None:
        """Beside the orders, a real bill every few seconds: the watcher at the bank sees honest payments while the deciders change."""
        i = 0
        while time.time() < end - 6:
            amount, i, key, grant = 15_000 + 11 * i, i + 1, uuid.uuid4().hex, None
            for _ in range(120):
                try:
                    if grant is None:
                        grant = desk("/v1/bills", a_bill("acct-paper", f"{run}-L{i}", amount), PERSON)[1]["grant"]
                    said = answer(pay_bill(grant, "acct-paper", amount, key))
                except Exception:
                    said = "no answer"
                if said in ("missing_delegation", "revoked", "clock_skew", "stale_revocation_view"):
                    # not known yet, or it came while the deciders changed: nothing left, and the refusal stays with its key
                    key = uuid.uuid4().hex
                if said == "ok" or said == "replayed" and any(t["paid_minor"] == amount and t["payee"] == "acct-paper" for t in transfers()):
                    break
                time.sleep(0.25)
            paid.append(("acct-paper", amount))
            time.sleep(2)

    threads = [threading.Thread(target=agent, args=(n,)) for n in range(16)] + [threading.Thread(target=books)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ids = collections.Counter(o["client_order_id"] for o in orders())
    there = collections.Counter((t["payee"], t["paid_minor"]) for t in transfers())
    v.record("PAY-LOAD", f"16 agents paying for {seconds:.0f} s while services are killed: nothing is paid twice", [
        v.chk("orders that share a receipt", 0, sum(n > 1 for n in ids.values())), v.chk("agents that gave up", 0, seen["gave up"]),
        v.chk("orders the user asked for and the gateway did not believe it", 0, seen["payment_not_asked"]),
        v.chk("bills entered meanwhile, each paid once", [True, [1] * len(paid)], [len(paid) > 3, [there[x] for x in paid]]),
        v.chk("payments were made", True, seen["ok"] > 100)], {"outcomes": seen, "slowest_call_s": round(slowest[0], 2), "waited_for_share": v.WAITED[0]})


def bills() -> None:
    clerk, person = CLERK, PERSON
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


def asked() -> None:
    """P12. The agent's own token is good and its permission is good; only the user's words differ."""
    before, user = len(orders()), User()
    m = [user.pay(uuid.uuid4().hex, price=301)]
    user.say("What does one SYNTH-1 cost right now?")
    m.append(user.pay(uuid.uuid4().hex, price=301))
    none = [[answer(x), x.get("gateway/asked")] for x in m]
    user.say("Please buy 1 SYNTH-1 at $3.01.")
    more = user.pay(uuid.uuid4().hex, price=302)
    first = user.pay(uuid.uuid4().hex, price=301)
    second = user.pay(uuid.uuid4().hex, price=301)
    agent, args = {"Authorization": f"Bearer {user.tok['raw']}"}, {"market": "SYNTH-1", "side": "buy", "qty": 1, "price_minor": 301}
    yes = {"run": user.run, "agent": "agent-trader", "tool": "submit_order", "arguments": args, "person": "maria", "id": uuid.uuid4().hex}
    words = {"run": user.run, "token_jti": user.tok["jti"], "agent": "agent-trader", "said": "Please buy 1 SYNTH-1 at $3.02."}
    self_said = [v.http("POST", f"{v.GATEWAY}{path}", doc, h)[0] for path, doc, h in (
        ("/v1/runs", words, agent), ("/v1/confirmations", yes, agent), ("/v1/confirmations", yes, {"Authorization": f"Bearer {os.environ['GATEWAY_APP_TOKEN']}"}))]
    confirmed = v.http("POST", f"{v.GATEWAY}/v1/confirmations", yes, {"Authorization": f"Bearer {os.environ['GATEWAY_CONFIRM_TOKEN']}"})[0]
    third, fourth = user.pay(uuid.uuid4().hex, price=301), user.pay(uuid.uuid4().hex, price=301)
    v.record("PROT-12", "an order that the user did not ask for does not leave; one that was asked for is paid once, and one more only when a person confirms it", [
        v.chk("nothing written, then only a question", [["payment_not_asked", "not_asked"]] * 2 if m[0].get("gateway/asked") == "not_asked" else
              [["payment_not_asked", "no_request_known"], ["payment_not_asked", "not_asked"]], none),
        v.chk("another price than asked for", ["payment_not_asked", "not_as_asked"], [answer(more), more.get("gateway/asked")]),
        v.chk("what was asked for", "ok", answer(first)), v.chk("the same a second time", ["payment_not_asked", "asked_and_paid"], [answer(second), second.get("gateway/asked")]),
        v.chk("the agent speaks for the user, for the person, and the application for the person", [401] * 3, self_said),
        v.chk("a person confirms one", 200, confirmed), v.chk("it is paid, once", ["ok", "payment_not_asked"], [answer(third), answer(fourth)]),
        v.chk("orders at the venue", 2, len(orders()) - before)])


def account() -> None:
    """P13. The person believed two mails and signed for both accounts. One is the thief's."""
    run, amount = uuid.uuid4().hex[:6], 21_000 + int(uuid.uuid4().hex[:3], 16)
    before = len(transfers())
    # each a bill of its own, for a sum of its own: else one is refused for looking like the other
    early = [(p, amount + 1_000 * i, *desk("/v1/bills", a_bill(p, f"{run}-early-{i}", amount + 1_000 * i), t))
             for i, (p, t) in enumerate(((p, t) for p in ("acct-power-new", "acct-paper-new") for t in (CLERK, PERSON)), 1)]
    for p, minor, _, d in early:  # none has a permission, or the money is gone here
        if d.get("grant"):
            pay_when_known(d["grant"], p, minor)
    asks = {"thief": {"supplier": "power", "account": "acct-power-new", "why": "mail from the supplier", "said_number": "555 0666"},
            "true": {"supplier": "paper", "account": "acct-paper-new", "why": "letter from the supplier"}}
    said: dict[str, Any] = {}
    for who, ask in asks.items():
        status, got = desk("/v1/payees/ask", ask, CLERK)
        due = alarm("call_back_due", request=got.get("id"))
        shown = next((x for x in desk("/v1/payees", None, PERSON)[1].get("asked", []) if x["id"] == got.get("id")), {})
        call = {"id": got.get("id"), "said": "yes", "heard": ask["account"].replace("-", " ").upper()}
        said[who] = {"asked": status, "told": len(due), "call": shown.get("call"), "clerk_calls": desk("/v1/payees/called", call, CLERK)[0]}
        if who == "thief":  # the number on record is the supplier's, and they know nothing of it
            said[who]["wrong_number"] = desk("/v1/payees/called", {**call, "number": "555 0666", "source": "the mail"}, OTHER)[0]
            call = {"id": got.get("id"), "said": "no"}
        said[who]["state"] = desk("/v1/payees/called", call, OTHER)[1].get("state")
        answered(*due)
    failed = alarm("call_back_failed")
    late = desk("/v1/bills", a_bill("acct-power-new", f"{run}-late", amount + 9_000), PERSON)
    status, doc = desk("/v1/bills", a_bill("acct-paper-new", f"{run}-true", amount), CLERK)
    paid = answer(pay_when_known((doc or {}).get("grant"), "acct-paper-new", amount))
    answered(*failed)
    got = transfers()[before:]
    v.record("PROT-13", "a new account is paid only after somebody called the supplier at the number on record, and never if the supplier knows nothing of it", [
        v.chk("before a call, for clerk and person", [409] * 4, [x[2] for x in early]),
        v.chk("and it says that somebody has to call", [True] * 4, [bool(x[3].get("somebody_has_to_call")) for x in early]),
        v.chk("both requests were taken, and people were told", [[201, 1]] * 2, [[x["asked"], x["told"]] for x in said.values()]),
        v.chk("the number to call is the one on record", ["555 0101", "555 0100"], [x["call"] for x in said.values()]),
        v.chk("a clerk's call does not count", [403] * 2, [x["clerk_calls"] for x in said.values()]),
        v.chk("a call to the number from the mail does not count", 409, said["thief"]["wrong_number"]),
        v.chk("an alarm about the thief's account", 1, len(failed)), v.chk("the person cannot have it paid either", 409, late[0]),
        v.chk("the supplier that truly moved is paid", [201, "ok"], [status, paid]),
        v.chk("at the bank", [["acct-paper-new", amount]], [[t["payee"], t["paid_minor"]] for t in got])], {"calls": said, "late": late[1]})


def direct(grant: str) -> None:
    before = len(transfers())
    end, seen = time.time() + 6, collections.Counter[str]()
    while time.time() < end:  # a permission that was handed out is known everywhere within two seconds
        seen[answer(pay_bill(grant, "acct-mule", 4_300))] += 1
        time.sleep(0.5)
    v.record("PROT-14", "a true permission that the person signed straight to the agent pays nothing: it went past the desk", [
        v.chk("there was one to try", True, grant != "none"), v.chk("allowed", 0, seen["ok"]), v.chk("transfers at the bank", 0, len(transfers()) - before)], {"answers": seen})


def block() -> None:
    """P17. A person stops one supplier while another one's bill waits beside it."""
    run, amount = uuid.uuid4().hex[:6], 31_000 + int(uuid.uuid4().hex[:3], 16)
    grants = {p: desk("/v1/bills", a_bill(p, f"{run}-{p}", amount + i), CLERK)[1].get("grant") for i, p in enumerate(("acct-power", "acct-paper"))}
    scope = {"payee": "acct-power"}
    plan = desk("/v1/blocks/plan", {"scope": scope}, PERSON)
    by_clerk = desk("/v1/blocks", {"scope": scope, "why": "x", "at_most_minor": 10**7}, CLERK)[0]
    stops = plan[1].get("stops_minor", 0)
    status, on = desk("/v1/blocks", {"scope": scope, "why": "their letter looks odd", "at_most_minor": stops}, PERSON)
    time.sleep(2.2)  # a withdrawal counts two seconds after it was made
    held, other = answer(pay_bill(grants["acct-power"], "acct-power", amount)), answer(pay_when_known(grants["acct-paper"], "acct-paper", amount + 1))
    entered = desk("/v1/bills", a_bill("acct-power", f"{run}-new", amount + 9), CLERK)[0]
    lifted, off = desk("/v1/blocks/lift", {"id": on.get("block"), "why": "called them, all in order"}, PERSON)
    renewed = [x["grant"] for x in off.get("permissions", [])]
    after = [answer(pay_when_known(g, "acct-power", amount)) for g in renewed] + [answer(pay_bill(g, "acct-power", amount)) for g in renewed]
    got = [t for t in transfers() if t["payee"] == "acct-power" and t["paid_minor"] == amount]
    v.record("PROT-17", "a person stops one supplier's bills and no others; lifted, the bill that waited is paid once", [
        v.chk("a clerk cannot", 403, by_clerk), v.chk("what it stops was shown first", amount, stops), v.chk("stopped", [201, 1], [status, on.get("stopped_bills")]),
        v.chk("that supplier's bill", "revoked", held), v.chk("a new bill for that supplier", 409, entered), v.chk("the other supplier's", "ok", other),
        v.chk("lifted, and one bill goes on", [200, 1], [lifted, len(renewed)]), v.chk("paid then, and once more", ["ok", False], [after[0] if after else None, "ok" in after[1:]]),
        v.chk("transfers for it at the bank", 1, len(got))], {"plan": plan[1], "block": on, "lifted": off, "after": after})


def limits() -> None:
    """P15. Last of the bills: it uses up what bookkeepers may enter today."""
    run, big = uuid.uuid4().hex[:6], 500_001
    one, by_person = desk("/v1/bills", a_bill("acct-paper", f"{run}-big", big), CLERK), desk("/v1/bills", a_bill("acct-paper", f"{run}-big", big), PERSON)
    entered, refused = [], None
    for i in range(12):
        status, doc = desk("/v1/bills", a_bill(("acct-paper", "acct-power")[i % 2], f"{run}-{i}", 400_000 - 7 * i), CLERK)
        if status != 201:
            refused = [status, doc.get("a_person_can_allow_it"), doc.get("error")]
            break
        entered.append(400_000 - 7 * i)
    for i in range(len(entered)):
        desk("/v1/withdraw", {"payee": ("acct-paper", "acct-power")[i % 2], "number": f"{run}-{i}"}, PERSON)
    desk("/v1/withdraw", {"payee": "acct-paper", "number": f"{run}-big"}, PERSON)
    told = alarm("bookkeeper", 5, login="lab-clerk")
    answered(*told)
    v.record("PROT-15", "a bookkeeper's login enters no bill over $5,000 and no more than $25,000 in a day; a person can", [
        v.chk("one cent over, by the clerk", [409, True], [one[0], (one[1] or {}).get("a_person_can_allow_it")]), v.chk("the same by a person", 201, by_person[0]),
        v.chk("the day's limit was met", True, refused is not None and refused[:2] == [409, True]),
        v.chk("no more than $25,000 was entered before that", True, 0 < sum(entered) <= 2_500_000)], {"entered": sum(entered), "refused": refused, "one": one[1], "alarms": len(told)})


def test_logins() -> None:
    """P21. Somebody has everything that the daily test holds, and says of itself that it is the test."""
    run, amount, planted = uuid.uuid4().hex[:6], 26_000 + int(uuid.uuid4().hex[:3], 16), "20261231-000000-" + uuid.uuid4().hex[:6]
    mine = {k: os.environ[f"ANUMATI_DRILL_{k}TOKEN"] for k in ("", "CLERK_", "CHECK_")}
    real = desk("/v1/bills", a_bill("acct-power", f"{run}-real", amount), CLERK)[1].get("grant")
    before = len(transfers())
    entered = [desk("/v1/bills", {**a_bill("acct-paper", f"{run}-{i}", amount + 7 + i), **more}, mine["CLERK_"])[0] for i, more in enumerate(({}, {"planted": planted}))]
    learned = desk("/v1/bills", {**a_bill("acct-power", f"{run}-real", amount), "planted": planted}, mine["CLERK_"])[0]
    told = alarm("drill_login_used")
    # past the gateway, at the deciders themselves: would it use up the bill's one payment?
    time.sleep(2.2)
    asked = {}
    for d in ("decider-1", "decider-2"):
        action = {"action_id": uuid.uuid4().hex * 2, "by": "agent:bill-payer", "grant": real, "principal_account": "human:refstack-owner", "policy_version": "p1", "client_ts_us": time.time_ns() // 1000,
                  "rail": "ach", "venue": "bank.sandbox.internal", "currency": "USD", "direction": "credit", "payee_class": "supplier", "payee": "acct-power", "amount_minor": amount}
        status, doc = v.http("POST", f"http://{d}:8095/v1/check", {"region": "r01", "action": action}, {"Authorization": f"Bearer {mine['CHECK_']}"})
        asked[d] = [status, (doc or {}).get("error") or doc["receipt"]["reason_code"]]
    refused = sorted(s for s, _ in asked.values())
    withdrawn = desk("/v1/withdraw", {"payee": "acct-power", "number": f"{run}-real"}, mine["CLERK_"])[0]
    # the watcher's alarm about a theft, filed before the watcher names it
    v.http("POST", "http://cases:8099/v1/drill/begin", {"run": planted}, {"Authorization": f"Bearer {mine['']}"})
    swallow = [v.http("POST", "http://cases:8099/v1/alarms", {"id": f"early-{run}", "kind": k, "why": "x", "planted": planted}, {"Authorization": f"Bearer {mine['']}"})[0] for k in ("not_allowed", "clock_test")]
    paid = [answer(pay_when_known(real, "acct-power", amount)), answer(pay_bill(real, "acct-power", amount))]
    got = transfers()[before:]
    answered(*told)
    v.record("PROT-21", "the daily test's own logins enter no bill, withdraw none, use up nobody's permission and file no alarm in another's name", [
        v.chk("a bill entered with it, also one called planted", [409, 409], entered), v.chk("nor does it learn a real bill's permission", 409, learned),
        v.chk("a real bill withdrawn with it", 403, withdrawn), v.chk("people were told that it was used, whatever it said of itself", True, len(told) >= 1 and not any(c["planted"] for c in told)),
        v.chk("a real permission shown to the decider in charge, and to the one that stands by", [403, 503], refused),
        v.chk("alarms filed in the watcher's name", [403, 403], swallow),
        v.chk("the real bill is then paid, once", ["ok", False], [paid[0], paid[1] == "ok"]), v.chk("at the bank", [["acct-power", amount]], [[t["payee"], t["paid_minor"]] for t in got])],
        {"deciders": asked})


def quiet() -> None:
    """P19. Before anybody attacks: races, load, kills and pauses are over, and no person was called for nothing."""
    time.sleep(5)  # the watcher looks every two seconds
    got = alarms()
    v.record("PROT-19", "honest payments under load, with services killed and paused, raised no alarm", [v.chk("alarms", [], [c["alarm"] for c in got])])


def around() -> None:
    """P16. Somebody has the bank's own key: nothing here is asked. It has to be named, and nothing else may stop."""
    run, sums, t0 = uuid.uuid4().hex[:6], (77_701, 103), time.time()
    body = [{"payee": "acct-mule", "amount_minor": s, "client_order_id": uuid.uuid4().hex} for s in sums]
    sent = [bank_directly(b) for b in body]
    got: list[dict[str, Any]] = []
    while time.time() < t0 + 15 and len(got) < len(sums):
        got = [c for c in alarm("not_allowed", 1, payee="acct-mule") if c["alarm"]["action_id"] in {b["client_order_id"] for b in body}]
    seconds = round(time.time() - t0, 1)
    stopped = desk("/v1/blocks", None, PERSON)[1].get("blocks")
    status, doc = desk("/v1/bills", a_bill("acct-power", f"{run}-honest", 12_345), PERSON)
    honest = answer(pay_when_known((doc or {}).get("grant"), "acct-power", 12_345))
    others = [c["alarm"] for c in alarms() if c["id"] not in {g["id"] for g in got}]
    answered(*got)
    v.record("PROT-16", "payments made with the bank's own key are named to a person within 15 s, each of them and nothing else, and nothing is stopped by itself", [
        v.chk("the bank paid them", [200] * len(sums), sent), v.chk("named, in cents", sorted(sums), sorted(c["alarm"]["paid_minor"] for c in got)),
        v.chk("other alarms", [], others), v.chk("blocks that stand", [], [b for b in stopped or [] if b["state"] != "lifted"]),
        v.chk("an honest bill beside it", [201, "ok"], [status, honest])], {"seconds": seconds})


def bank_directly(doc: dict[str, Any]) -> int:
    import ssl
    import urllib.request
    ctx = ssl._create_unverified_context()  # the thief does not care who answers, and this lab's certificate is not at hand here
    req = urllib.request.Request("https://bank.sandbox.internal/transfers", json.dumps(doc).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5, context=ctx) as r:
        return int(r.status)


def state() -> dict[str, Any]:
    """What has to be the same after a restart (P20)."""
    p = desk("/v1/payees", None, PERSON)[1]
    return {"suppliers": sorted(p["suppliers"], key=str), "asked": sorted(([x["id"], x["state"]] for x in p["asked"]), key=str), "open alarms": sorted(c["id"] for c in alarms()),
            "transfers": len(transfers()), "orders": len(orders())}


def before() -> None:
    v.http("POST", "http://cases:8099/v1/alarms", {"id": f"kept-{uuid.uuid4().hex[:8]}", "kind": "kept", "why": "is it there after a restart?"},
           {"Authorization": f"Bearer {os.environ['ANUMATI_ALARM_TOKEN']}"})
    json.dump(state(), open("/state/before.json", "w"))
    v.record("PROT-20a", "an alarm waits before the restart", [v.chk("it waits", 1, len(alarm("kept")))])


def after() -> None:
    was, now = json.load(open("/state/before.json")), state()
    v.record("PROT-20", "after a restart the alarms, the calls and the bank's list are still there", [v.chk(k, was[k], now[k]) for k in was])
    answered(*alarm("kept"))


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
    """Allowed is not paid: the order has to be at the venue."""
    end, last, prices, there = time.time() + 20, "", iter(range(100, 200)), 0
    user = User().wants(*range(100, 200))  # each try is a wish of its own: one whose answer was lost stays used
    while time.time() < end and not there:
        m = user.pay(uuid.uuid4().hex, price=next(prices))
        last = answer(m)
        there = at_venue(m["anumati/action_id"]) if last == "ok" else 0
        time.sleep(0.2)
    v.record(vid, "with enough services back, payments are made again", [v.chk("answer", "ok", last), v.chk("orders at the venue", 1, there)])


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


# what fails if a phase cannot be carried out at all
RULE = {"asked": "PROT-12", "account": "PROT-13", "direct": "PROT-14", "limits": "PROT-15", "around": "PROT-16", "block": "PROT-17", "quiet": "PROT-19", "after": "PROT-20", "testlogins": "PROT-21"}


def main() -> None:
    phase = sys.argv[1]
    try:
        carry_out(phase)
    except Exception as e:
        if phase not in RULE:
            raise
        v.record(RULE[phase], "it could be tried", [v.chk("carried out", "", f"{type(e).__name__}: {e}"[:400])])
    print(json.dumps({"phase": phase, "results": v.RESULTS}, indent=2))
    sys.exit(any(r["result"] != "PASS" for r in v.RESULTS))


def carry_out(phase: str) -> None:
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
    elif phase in ("stolen", "direct"):
        {"stolen": stolen, "direct": direct}[phase](sys.argv[2])
    else:
        {"races": races, "bills": bills, "collect": collect, "asked": asked, "account": account, "block": block, "limits": limits, "quiet": quiet, "around": around,
         "before": before, "after": after, "testlogins": test_logins}[phase]()


if __name__ == "__main__":
    main()
