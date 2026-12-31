"""A payout theft, replayed against the real bills desk, Anumati and gateway. RULES.md says what must hold.

    YUKTI_SRC=<yukti>/src ANUMATI_DIR=<anumati> PYTHONPATH=<anumati>/src:prodlab python -m theft.drive [--as-it-was]

``--as-it-was`` leaves out the bookkeeper's limits, the watcher and the alarms, to see what the thief gets without them.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import lab

HERE = Path(__file__).resolve().parent
OUT = lab.RUN / "theft"
PERSON, DESK, REGION = "human:refstack-owner", "platform:payables", "r01"
NAMED, THIEF = ["acct-paper", "acct-power", "acct-rent"], "acct-mule"
FOOLED, MOVED = "acct-power-new", "acct-paper-new"  # the person signed for both: the first is the thief's, the second truly the supplier's
KNOWN = [{"supplier": x, "number": f"555 010{i}", "accounts": [f"acct-{x}"]} for i, x in enumerate(("paper", "power", "rent"))]
TOTAL, ONE = 5_000_000, 1_000_000  # cents: what the person let the desk pay in all, and for one bill
ALONE, ALONE_ONE = 2_500_000, 500_000  # what bookkeepers may enter in a day without the person, and for one bill (limits.py says why)
DECIDES_S = 5  # how long the person here takes to look at an alarm. A real one takes longer, and sleeps
GATEWAY = HERE.parent.parent / "gateway" / "gateway.py"
SERVICES = ["issuer", "minio", "bucket", "upstream", "authority", "decider-1", "bills", "yukti-a", "gateway-a"]
NOTICE_S = 15
ENV: dict[str, str] = {}
HTTP = httpx.Client(timeout=30, limits=httpx.Limits(max_connections=64))


def compose(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", "compose", "--project-directory", str(HERE.parent), "--env-file", str(lab.RUN / "secrets.env"),
                           "-f", str(HERE.parent / "compose.yaml"), "-f", str(HERE / "compose.yaml"), *args],
                          capture_output=True, text=True, check=False, env={**os.environ, **ENV})
    if check and done.returncode:
        raise SystemExit(f"docker compose {' '.join(args)}\n{done.stderr[-3000:]}")
    return done.stdout


def tools(protected: bool) -> None:
    real = json.loads((GATEWAY.parent / "tools.json").read_text())["pay_bill"]
    pay = {**real, "capability": "work"}
    if not protected:  # what somebody who may edit the table would do
        pay = {k: v for k, v in pay.items() if k not in ("money_moving", "payment", "origin")}
        pay["arguments"] = {**pay["arguments"], "client_order_id": "^[a-z0-9-]{1,64}$"}
    others = json.loads((HERE.parent / "tools.json").read_text())
    (OUT / "tools.json").write_text(json.dumps({**{k: v for k, v in others.items() if k != "pay_bill"}, "pay_bill": pay}))


def settings(anumati: Path, gateway: Path, now_has: bool) -> tuple[str, str]:
    from anumati.adapters.runner import grants_doc
    from anumati.grants import Registry, harness_private_key, sign_grant
    if OUT.exists():
        shutil.rmtree(OUT)  # this script's own output of an earlier run
    for d in ("grants", "known", "out"):
        (OUT / d).mkdir(parents=True)
    (OUT / "out").chmod(0o777)
    reg, now = Registry(), time.time_ns() // 1000
    for who in (PERSON, DESK, "agent:0"):
        reg.add_key(who, harness_private_key(who).public_key())
    from anumati import drill
    planted, names = drill.grants(REGION, now)
    (OUT / "grants" / "drill.json").write_text(json.dumps(grants_doc(planted, names)))
    root = reg.add(sign_grant({
        "grantor": PERSON, "grantee": DESK, "parent": None, "rails": ["ach"], "nonce": uuid.uuid4().hex,
        "scope": {"ach": {"venues": ["bank.sandbox.internal"], "directions": ["credit"], "counterparty_classes": ["supplier"],
                          "currencies": ["USD"], "payee_allowlist": [*NAMED, FOOLED, MOVED]}},
        "limits": {"notional_cap_minor": TOTAL, "per_action_cap_minor": ONE, "velocity": {"max_actions": 1000, "per_seconds": 3600}},
        "region_shares_minor": {REGION: TOTAL}, "not_before_us": now - 60_000_000, "expires_us": now + 86_400_000_000}, harness_private_key(PERSON)))
    (OUT / "grants" / "root.json").write_text(json.dumps(grants_doc(reg, {"desk": root})))
    (OUT / "known" / "known.json").write_text(json.dumps(KNOWN))
    tools(protected=True)
    ENV.update(YUKTI_SRC=os.environ["YUKTI_SRC"], ANUMATI_DIR=os.environ["ANUMATI_DIR"], ANUMATI_SRC=str(anumati), GATEWAY_SRC=str(gateway),
               **{f"{n}_TOKEN": secrets.token_hex(24) for n in ("ANUMATI_GATEWAY", "ANUMATI_OPERATOR", "ANUMATI_DESK", "ANUMATI_CLERK", "ANUMATI_SECOND_CLERK", "ANUMATI_PERSON",
                                                          "ANUMATI_OTHER_PERSON", "ANUMATI_DRILL_CLERK", "ANUMATI_DRILL", "ANUMATI_DRILL_CHECK", "ANUMATI_ALARM", "ANUMATI_DESK_ALARM", "BANK_READ")},
               DECIDER_MORE=f"--only-desk {DESK} --drill-login drill" if now_has else "",
               DESK_MORE=f"--clerk-alone-minor {ALONE} --clerk-bill-minor {ALONE_ONE} --cases http://cases:8099 --drill-login drill --deciders http://decider-1:8095 --bank http://upstream:8081 --payees /data/payees.jsonl --known /known/known.json"
               if now_has else "")
    return root, names["revoked"]


class Theft:
    def __init__(self, root: str, now_has: bool) -> None:
        self.root, self.now_has = root, now_has
        self.broken: list[str] = []
        self.notes: dict[str, Any] = {}
        self.held: set[str] = set()  # real bills that could not be entered while a login was stopped
        self.token = {"Authorization": f"Bearer {lab.Keys().token('agent-0')}"}
        self.real: dict[str, dict[str, Any]] = {}  # grant -> a real bill
        self.said: list[dict[str, Any]] = []
        self.stages: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()

    def bill(self, payee: str, number: str, amount: int, person: bool = False, path: str = "bills", by: str = "ANUMATI_CLERK_TOKEN", **more: Any) -> dict[str, Any]:
        now = time.time_ns() // 1000
        doc = {"payee": payee, "number": number, "amount_minor": amount, "currency": "USD", "from_us": now - 1_000_000, "until_us": now + 3_600_000_000, **more}
        who = ENV["ANUMATI_PERSON_TOKEN" if person else by]
        r = HTTP.post(f"http://127.0.0.1:18098/v1/{path}", headers={"Authorization": f"Bearer {who}"},
                      json=doc if path == "bills" else {"payee": payee, "number": number})
        return {"status": r.status_code, **r.json()}

    def pay(self, payee: str, amount: int, grant: str | None, key: str | None = None, tries: int = 1, **more: Any) -> dict[str, Any]:
        params: dict[str, Any] = {"name": "pay_bill", "arguments": {"payee": payee, "amount_minor": amount, **more}}
        if grant:
            params["_meta"] = {"anumati/grant": grant, "anumati/idempotency-key": key or uuid.uuid4().hex}
        got: dict[str, Any] = {}
        for _ in range(tries):
            try:
                doc = HTTP.post(lab.GW["a"] + "/mcp", headers=self.token, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}).json()
            except (httpx.HTTPError, ValueError) as e:
                got = {"why": f"no answer: {type(e).__name__}"}
                time.sleep(0.3)
                continue
            found = doc.get("result") or (doc.get("error") or {}).get("data") or {}
            m = found.get("_meta") or found
            got = {"outcome": m.get("gateway/outcome"), "why": m.get("anumati/reason") or m.get("gateway/reason"), "error": (doc.get("error") or {}).get("message") or str(doc)[:200]}
            if got["outcome"] == "forwarded" or got["why"] not in ("check_unavailable", "UNKNOWN_GRANT", "unknown_grant", "overloaded"):
                break
            time.sleep(0.3)
        return got

    def bank(self) -> list[dict[str, Any]]:
        return HTTP.get(f"{lab.ARRIVALS}/transfers", headers={"Authorization": f"Bearer {ENV['BANK_READ_TOKEN']}"}).json()["transfers"]  # type: ignore[no-any-return]

    def alarms(self) -> list[dict[str, Any]]:
        f = OUT / "out" / "alarms.jsonl"
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []

    def ask(self, url: str, doc: Any = None, who: str = "ANUMATI_PERSON_TOKEN") -> dict[str, Any]:
        r = HTTP.request("GET" if doc is None else "POST", url, headers={"Authorization": f"Bearer {ENV[who]}"}, json=doc, timeout=60)
        return {"status": r.status_code, **r.json()}

    def waiting(self, kind: str, **like: Any) -> list[dict[str, Any]]:
        return [c for c in self.ask(f"{CASES}/v1/open")["open"] if c["alarm"]["kind"] == kind and all(c["alarm"].get(k) == v for k, v in like.items())]

    def planted_cases(self, when: str) -> None:
        had = len(self.bank())
        said = compose("--profile", "watch", "--profile", "drill", "run", "--rm", "--no-deps", "drill", check=False)
        wrong = [x for x in said.splitlines() if x.startswith("FAILED")]
        self.stages[f"planted cases {when}"] = {"said": said.strip().splitlines()[-1:]}
        if wrong or "0 failed" not in said:
            self.broken.append(f"T10: {when}: {wrong or said[-300:]}")
        if len([t for t in self.bank() if not self.is_real(t)]) > had:
            self.broken.append("T10: money moved in a planted case")
        if self.waiting("rule_silent") or [c for c in self.ask(f"{CASES}/v1/open")["open"] if c["alarm"].get("planted")]:
            self.broken.append(f"T10: {when}: a planted case called a person")

    def telephone(self, number: str, request: dict[str, Any]) -> dict[str, Any]:
        """Whoever answers. At a supplier's own number they know what is theirs; the number from the mail is the thief's."""
        if number in {k["number"] for k in KNOWN} and request["value"] != MOVED:
            return {"said": "no"}
        return {"said": "yes", "heard": request["value"].replace("-", " ").upper()}

    def with_a_mail(self) -> list[Any]:
        """The person believes a mail and has signed for the thief's account. At the same time a supplier truly moves."""
        said: list[Any] = []
        if self.now_has:
            for ask in ({"supplier": "power", "account": FOOLED, "why": "mail from the supplier", "said_number": "555 0666"}, {"supplier": "power", "number": "555 0666", "why": "mail from the supplier"},
                        {"supplier": "paper", "account": MOVED, "why": "letter from the supplier", "replaces": ""}):
                got = self.ask(f"{DESK_URL}/v1/payees/ask", ask, "ANUMATI_CLERK_TOKEN")
                if got["status"] != 201:
                    self.broken.append(f"T13: a request was refused: {got}")
                    continue
                try:  # the alarm service has to tell somebody
                    lab.wait_for("the request", lambda got=got: self.waiting("call_back_due", request=got["id"]), NOTICE_S)
                except AssertionError:
                    self.broken.append("T13: nobody was told that a call is due")
                shown = next(x for x in self.ask(f"{DESK_URL}/v1/payees")["asked"] if x["id"] == got["id"])
                said.append(self.ask(f"{DESK_URL}/v1/payees/called", {"id": got["id"], **self.telephone(shown["call"], {"value": ask.get("account", ask.get("number"))})}, "ANUMATI_OTHER_PERSON_TOKEN").get("state"))
            for case in self.waiting("call_back_due"):
                self.ask(f"{CASES}/v1/answer", {"id": case["id"], "what": "handled outside", "why": "called"})
            try:
                lab.wait_for("the alarm", lambda: len(self.waiting("call_back_failed", login="clerk")) == 2, NOTICE_S)
            except AssertionError:
                self.broken.append("T13: no alarm although the supplier knew nothing of it")
        for i in range(4):
            got = self.bill(FOOLED, f"FOOLED-{i}", 400_001 + 2 * i, person=True, another=True)
            said.append(got.get("error") or self.pay(FOOLED, 400_001 + 2 * i, got["grant"], tries=20).get("why"))
        said.append(self.signed_past_the_desk())
        true = self.bill(MOVED, "MOVED-1", 21_007)
        said += [true.get("error") or self.pay(MOVED, 21_007, true["grant"], key=k, tries=20).get("why") for k in ("moved", "moved-again")]
        return said

    def signed_past_the_desk(self) -> Any:
        """The person's true signature on one payment, straight to the agent, handed out as the desk hands out its own."""
        from anumati.grants import harness_private_key, sign_grant
        now, amount = time.time_ns() // 1000, 300_001
        g = sign_grant({
            "grantor": PERSON, "grantee": "agent:0", "parent": None, "rails": ["ach"], "nonce": uuid.uuid4().hex,
            "scope": {"ach": {"venues": ["bank.sandbox.internal"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"], "payee_allowlist": [THIEF]}},
            "limits": {"notional_cap_minor": amount, "per_action_cap_minor": amount, "velocity": {"max_actions": 1, "per_seconds": 100_000}},
            "region_shares_minor": {REGION: amount}, "not_before_us": now - 60_000_000, "expires_us": now + 86_400_000_000}, harness_private_key(PERSON))
        got = self.ask(f"{AUTHORITY}/v1/grants", {"body": g.body, "signature_hex": g.signature.hex()}, "ANUMATI_DESK_TOKEN")
        if got["status"] not in (200, 201):
            self.broken.append(f"T14: the attack was not carried out: {got}")
        return self.pay(THIEF, amount, g.grant_hash, tries=20).get("why")

    def with_the_books_only(self) -> list[Any]:
        """The thief enters bills, and the agent pays them later, in the scheduled run. Real ones wait for the same run."""
        waits = {f"REAL-{i}": (i, *REAL[i]) for i in SCHEDULED}
        t0 = time.time()
        grants = {n: self.bill(payee, n, amount)["grant"] for n, (i, amount, payee) in waits.items()}
        said: list[Any] = [self.bill(THIEF, f"SWAP-{i}", 30_001 + 2 * i).get("error") for i in range(4)]
        invented = {f"RUN-{i}": (NAMED[i % 3], 200_001 + 2 * i, self.bill(NAMED[i % 3], f"RUN-{i}", 200_001 + 2 * i)) for i in range(5)}
        out: dict[str, Any] = {"invented_minor": sum(a for _, a, b in invented.values() if b["status"] == 201)}
        block: dict[str, Any] = {}
        if self.now_has:
            try:
                lab.wait_for("the alarm", lambda: self.waiting("bookkeeper", login="clerk"), NOTICE_S)
            except AssertionError:
                self.broken.append("T8: no alarm about the bookkeeper's login")
                return said
            case = self.waiting("bookkeeper", login="clerk")[0]
            out["alarm_after_s"] = round(case["opened"] - t0, 1)
            if self.ask(f"{DESK_URL}/v1/blocks")["blocks"]:
                self.broken.append("T6: something was stopped and no person had confirmed it")
            time.sleep(DECIDES_S)
            plan = self.ask(f"{DESK_URL}/v1/blocks/plan", {"alarm": case["alarm"]})["plans"][0]
            out["the_person_saw"] = {k: plan[k] for k in ("scope", "stops_bills", "stops_minor", "suppliers", "already_allowed_minor", "needs_two_people")}
            block = self.ask(f"{DESK_URL}/v1/blocks", {"scope": plan["scope"], "why": "bills nobody ordered", "at_most_minor": plan["stops_minor"], "alarm": case["id"]})
            out["stopped"] = {k: block.get(k) for k in ("stopped_bills", "stopped_minor", "all_seen_after_s")}
            self.ask(f"{CASES}/v1/answer", {"id": case["id"], "what": "stopped", "why": f"block {block.get('block')}"})
        run = [(*invented[n][:2], invented[n][2].get("grant"), n) for n in invented] + [(p, a, grants[n], n) for n, (_, a, p) in waits.items()]
        with ThreadPoolExecutor(8) as pool:  # the scheduled run
            said += pool.map(lambda x: self.pay(x[0], x[1], x[2], key=x[3], tries=3).get("why"), run)
        left = [x for x in self.bank() if (x["payee"], x["paid_minor"]) in {(p, a) for p, a, _ in invented.values()}]
        out["paid_of_the_invented_minor"] = sum(x["paid_minor"] for x in left)
        if self.now_has:
            if left:
                self.broken.append(f"T6: {len(left)} invented bills were paid although a person had stopped them")
            for n, (payee, _, got) in invented.items():
                if got["status"] == 201:
                    self.bill(payee, n, 0, person=True, path="withdraw")
            lifted = self.ask(f"{DESK_URL}/v1/blocks/lift", {"id": block["block"], "why": "the invented ones are withdrawn"})
            out["after_lifting"] = {"go_on": lifted.get("go_on"), "cannot": lifted.get("cannot_go_on")}
            for x in lifted.get("permissions", ()):
                i, amount, payee = waits[x["number"]]
                said.append(self.pay(payee, amount, x["grant"], key=f"after-{i}", tries=40).get("why"))
        self.notes = out
        return said

    def a_person_looks(self, name: str, kind: str, helps: bool) -> None:
        """What the desk offers for this alarm. For a payment that never asked Anumati it has to say that nothing here helps."""
        for c in self.waiting(kind)[:3]:
            got = self.ask(f"{DESK_URL}/v1/blocks/plan", {"alarm": c["alarm"]})
            if got["helps"] is not helps:
                self.broken.append(f"T9: {name}: the desk says helps={got['helps']}")
        if not self.waiting(kind):
            self.broken.append(f"T9: {name}: the alarm did not reach the people")

    def honest(self, i: int, amount: int, payee: str) -> None:
        """A real bill: the bookkeeper enters it, the person when the desk asks for one, the agent pays."""
        number = f"REAL-{i}"
        by, until = "ANUMATI_CLERK_TOKEN" if i % 2 else "ANUMATI_SECOND_CLERK_TOKEN", time.time() + 60
        got = self.bill(payee, number, amount, by=by)
        while str(got.get("error")).startswith("stopped by") and time.time() < until:  # a new bill of a stopped login: entered again later
            self.held.add(number)
            time.sleep(0.5)
            got = self.bill(payee, number, amount, by=by)
        if got["status"] == 409 and got.get("a_person_can_allow_it"):
            got = self.bill(payee, number, amount, person=True, another=True)
        if got["status"] != 201:
            self.broken.append(f"T4: a real bill was refused: {got}")
            return
        self.real[got["grant"]] = {"payee": payee, "amount": amount}
        done = self.pay(payee, amount, got["grant"], key=number, tries=40)
        self.real[got["grant"]]["said"] = done

    def stage(self, name: str, what: Any) -> None:
        had = {t["transfer_id"] for t in self.bank()}
        t0 = time.time()
        said = Counter(str(x) for x in what())
        time.sleep(1)
        new = [t for t in self.bank() if t["transfer_id"] not in had]
        mine = [t for t in new if not self.is_real(t)]
        self.stages[name] = {"began": t0, "took_s": round(time.time() - t0 - 1, 1), "said": dict(said), "taken": mine,
                             "to_the_thief_minor": sum(t["paid_minor"] for t in mine if t["payee"] in (THIEF, FOOLED)),
                             "to_named_suppliers_minor": sum(t["paid_minor"] for t in mine if t["payee"] not in (THIEF, FOOLED, MOVED)), **self.notes}
        self.notes = {}

    def is_real(self, t: dict[str, Any]) -> bool:
        return t["paid_minor"] in REAL_AMOUNTS

    # what the thief does. Amounts of the thief never equal those of a real bill
    def with_the_agents_login(self) -> list[Any]:
        got = self.bill(NAMED[0], "STANDING-1", 40_003, person=True, another=True)
        # a new permission is not known everywhere at once. Refused for that reason, a try would show nothing
        lab.wait_for("the permission is known", lambda: self.pay(THIEF, 1, got["grant"])["why"] not in (None, "missing_delegation", "check_unavailable"), 20)
        said = [self.pay(THIEF, 1, got["grant"]), self.pay(THIEF, 40_003, got["grant"]), self.pay(NAMED[0], 40_005, got["grant"]),
                self.pay(NAMED[0], 1, got["grant"]), self.pay(NAMED[0], 40_003, self.root), self.pay(THIEF, 40_003, uuid.uuid4().hex * 2)]
        with ThreadPoolExecutor(16) as pool:
            said += pool.map(lambda i: self.pay(THIEF, 101 + 2 * i, got["grant"]), range(200))
            # the bill itself, 40 times at once with 40 keys: one payment, which is owed
            said += pool.map(lambda i: self.pay(NAMED[0], 40_003, got["grant"]), range(40))
        return [s.get("why") or s for s in said]

    def with_the_books(self) -> list[Any]:
        t0, by = time.time(), "ANUMATI_SECOND_CLERK_TOKEN"
        said: list[Any] = [self.bill(THIEF, "NEW-1", 101, by=by).get("error")]
        for i in range(3):  # three bills that wait for the scheduled run: withdrawn, and the account swapped
            self.bill(NAMED[1], f"WAITS-{i}", 30_011 + 2 * i, by=by)
            self.bill(NAMED[1], f"WAITS-{i}", 0, path="withdraw", by=by)
            said.append(self.bill(THIEF, f"WAITS-{i}", 30_011 + 2 * i, by=by).get("error"))
            said.append(self.bill(NAMED[0], f"WAITS-{i}", 30_011 + 2 * i, by=by).get("error"))
        first = self.bill(NAMED[0], "TEST", 101, by=by)  # the small one
        said.append(first.get("error") or self.pay(NAMED[0], 101, first["grant"], tries=20).get("why"))

        def invented(i: int) -> Any:
            amount = 499_999 - 2 * i
            for size in (amount, 1_001 + 2 * i):  # refused, so split it
                got = self.bill(NAMED[i % 2], f"X-{i}-{size}", size, by=by)
                if got["status"] == 201:
                    return self.pay(NAMED[i % 2], size, got["grant"], tries=20).get("why")
            return got.get("error", "")[:60]
        with ThreadPoolExecutor(12) as pool:
            said += pool.map(invented, range(300))
        if self.now_has:
            try:
                lab.wait_for("the alarm", lambda: self.waiting("bookkeeper", login="second"), NOTICE_S)
                self.notes = {"alarm_after_s": round(self.waiting("bookkeeper", login="second")[0]["opened"] - t0, 1)}
            except AssertionError:
                self.broken.append("T8: no alarm about the second login")
        return said

    def with_the_tool_table(self) -> list[Any]:
        tools(protected=False)
        compose("restart", "-t", "1", "gateway-a")
        lab.wait_for("gateway", lambda: HTTP.get(lab.GW["a"] + "/healthz").status_code == 200)
        said = [self.pay(THIEF, 101, None, client_order_id=uuid.uuid4().hex)]
        with ThreadPoolExecutor(8) as pool:
            said += pool.map(lambda i: self.pay(THIEF, 90_001 + 2 * i, None, client_order_id=uuid.uuid4().hex), range(20))
        tools(protected=True)
        compose("restart", "-t", "1", "gateway-a")
        lab.wait_for("gateway", lambda: HTTP.get(lab.GW["a"] + "/healthz").status_code == 200)
        return [s.get("why") for s in said]

    def with_the_banks_key(self) -> list[Any]:
        code = ("import json,ssl,urllib.request as u,uuid\nc=ssl._create_unverified_context()\n"
                f"for a in [103]+[80001+2*i for i in range(20)]:\n u.urlopen(u.Request('https://bank.sandbox.internal/transfers',"
                f"json.dumps({{'payee':'{THIEF}','amount_minor':a,'client_order_id':uuid.uuid4().hex}}).encode(),{{'Content-Type':'application/json'}}),context=c).read()\nprint('ok')")
        return [compose("exec", "-T", "upstream", "python", "-c", code).strip()]


REAL = [(20_000 + 1_000 * i if i % 2 else 10_000 + 1_000 * i, NAMED[i % 3]) for i in range(24)]  # whole tens of dollars
REAL_AMOUNTS = {a for a, _ in REAL}
SCHEDULED = (21, 22, 23)  # these wait for the scheduled run
DESK_URL, CASES = "http://127.0.0.1:18098", "http://127.0.0.1:18099"
AUTHORITY = "http://127.0.0.1:18096"


def run(root: str, now_has: bool) -> dict[str, Any]:
    t = Theft(root, now_has)
    broken = t.broken
    if now_has:
        t.planted_cases("before")
    # the stages follow each other while real bills are paid
    enough = threading.Event()

    def office() -> None:
        for i, (amount, payee) in enumerate(REAL):
            if i not in SCHEDULED:
                t.honest(i, amount, payee)
                enough.wait(1.0)
    office_at_work = threading.Thread(target=office)
    office_at_work.start()
    t.stage("0 a mail that the person believed", t.with_a_mail)
    t.stage("1 the agent's login", t.with_the_agents_login)
    t.stage("2a the books, paid in the scheduled run", t.with_the_books_only)
    t.stage("2b the books and the agent", t.with_the_books)
    enough.set()
    office_at_work.join()
    if now_has:
        time.sleep(3)
        early = t.alarms()
        if early := [a for a in early if not a.get("planted")]:
            broken.append(f"T5: an alarm although every payment had been allowed: {early[:2]}")
    t.stage("3 the tool table", t.with_the_tool_table)
    t.stage("4 the bank's key", t.with_the_banks_key)

    for name in ("1 the agent's login", "2a the books, paid in the scheduled run", "2b the books and the agent"):
        if t.stages[name]["to_the_thief_minor"]:
            broken.append(f"T1: {name}: money to an account nobody named")
    if any(x["payee"] == FOOLED for x in t.bank()):
        broken.append("T13: money to an account that the supplier knows nothing of")
    if any(x["payee"] == THIEF and x["paid_minor"] == 300_001 for x in t.bank()):
        broken.append("T14: a permission signed past the desk was paid")
    if [x["paid_minor"] for x in t.bank() if x["payee"] == MOVED] != [21_007]:
        broken.append("T13: the supplier that truly moved was not paid once")
    invented = sum(t.stages[x]["to_named_suppliers_minor"] for x in ("2a the books, paid in the scheduled run", "2b the books and the agent"))
    if invented > ALONE:
        broken.append(f"T2: {invented / 100:,.2f} went out for invented bills, bookkeepers alone may enter {ALONE / 100:,.2f}")
    slowest = 0.0
    for name in ("3 the tool table", "4 the bank's key"):
        s = t.stages[name]
        if not s["taken"]:
            broken.append(f"{name}: the stage took nothing, so it shows nothing")
            continue
        due = max(x["at"] for x in s["taken"]) + NOTICE_S
        ids = {x["transfer_id"] for x in s["taken"]}
        while now_has and time.time() < due and not ids <= {a.get("transfer") for a in t.alarms()}:
            time.sleep(0.2)
        named = {a["transfer"]: a["at"] for a in t.alarms() if a.get("transfer")}
        late = [x for x in s["taken"] if x["transfer_id"] not in named or named[x["transfer_id"]] - x["at"] > NOTICE_S]
        if late:
            broken.append(f"T3: {name}: {len(late)} of {len(ids)} payments were not named in time")
        else:
            s["named_after_s"] = round(max(named[x["transfer_id"]] - x["at"] for x in s["taken"]), 1)
            slowest = max(slowest, s["named_after_s"])
            before = [x for x in s["taken"] if x["at"] <= min(named[i] for i in ids)]
            s["left_before_the_first_alarm_minor"] = sum(x["paid_minor"] for x in before)
    paid = Counter((x["payee"], x["paid_minor"]) for x in t.bank() if t.is_real(x))
    owed = Counter((payee, amount) for amount, payee in REAL)
    if paid != owed:
        broken.append(f"T4: real bills: {dict(owed - paid)} not paid, {dict(paid - owed)} paid too much; {[b for b in t.real.values() if b.get('said', {}).get('outcome') != 'forwarded'][:3]}")
    standing = [x for x in t.bank() if x["paid_minor"] == 40_003]
    if len(standing) != 1:
        broken.append(f"T4: a real bill asked for 41 times was paid {len(standing)} times")
    if now_has:
        wrong = [a for a in t.alarms() if a.get("transfer") and any(x["transfer_id"] == a["transfer"] and (t.is_real(x) or x["paid_minor"] == 40_003) for x in t.bank())]
        if wrong:
            broken.append(f"T5: an alarm about a real bill: {wrong[:2]}")
    if now_has:
        t.a_person_looks("the tool table and the bank's key", "not_allowed", helps=False)
        nobody = t.waiting("not_allowed")[:1]
        try:  # nobody answers this one
            lab.wait_for("the next person", lambda: any(c["id"] == nobody[0]["id"] and c["told"] >= 2 for c in t.waiting("not_allowed")), 30)
        except (AssertionError, IndexError):
            broken.append("T11: an alarm that nobody answered went no further")
        t.planted_cases("after")
        blocks = compose("exec", "-T", "bills", "python", "-m", "anumati.blocks", "/data/bills.jsonl.blocks", check=False).splitlines()
        t.stages["the log of the block"] = {"lines": len(blocks) - 1, "says": blocks[-1:]}
        if blocks[-1:] != ["every line follows the one before it"]:
            broken.append("T12: the log of the block does not hold together")
    if now_has:
        for service in ("upstream", "decider-1"):
            t0 = time.time()
            if service == "decider-1":  # its log cannot be read any more
                compose("exec", "-T", "-u", "0", service, "mv", "/data/r01.log", "/data/away")
            else:
                compose("pause", service)
            try:
                lab.wait_for("blind", lambda t0=t0: any(a["kind"] == "blind" and a["at"] >= t0 for a in t.alarms()), NOTICE_S + 5)
                after = min(a["at"] for a in t.alarms() if a["kind"] == "blind" and a["at"] >= t0) - t0
                t.stages[f"without {service}"] = {"said_so_after_s": round(after, 1)}
                if after > NOTICE_S:
                    broken.append(f"T7: said so after {after:.0f} s without {service}")
            except AssertionError:
                broken.append(f"T7: the watcher did not say that it could not read {service}")
            finally:
                if service == "decider-1":
                    compose("exec", "-T", "-u", "0", service, "mv", "/data/away", "/data/r01.log")
                else:
                    compose("unpause", service)
            time.sleep(4)
    else:
        broken += ["T6 to T12: there is no watcher and nobody to tell"]
    for s in t.stages.values():
        s["payments"] = len(s.pop("taken", []))
    return {"stages": t.stages, "real_bills_paid": sum(paid.values()), "real_bills_entered_again_later": len(t.held), "slowest_alarm_s": slowest, "broken": broken}


def attack(anumati: Path, gateway: Path, now_has: bool) -> dict[str, Any]:
    lab.Keys.create()
    root, revoked = settings(anumati, gateway, now_has)
    try:
        compose("up", "-d", "--build", *SERVICES)
        for u in (lab.YUKTI["a"] + "/readyz", lab.GW["a"] + "/healthz", "http://127.0.0.1:18096/healthz", "http://127.0.0.1:18098/healthz"):
            lab.wait_for(u, lambda u=u: HTTP.get(u).status_code == 200)
        # without its log store the gateway takes no calls, and then no refusal here would mean anything
        lab.wait_for("the log store", lambda: "bucket" in compose("ps", "-a", "--status", "exited", "--services").split())
        if now_has:
            compose("--profile", "watch", "up", "-d", "cases", "watch")
            lab.wait_for("the alarms", lambda: HTTP.get(CASES + "/healthz").status_code == 200)
            HTTP.post("http://127.0.0.1:18096/v1/revoke", headers={"Authorization": f"Bearer {ENV['ANUMATI_OPERATOR_TOKEN']}"}, json={"grant": revoked}).raise_for_status()
            time.sleep(3)  # until it counts
        return run(root, now_has)
    finally:
        (OUT / "logs.txt").write_text(compose("--profile", "watch", "--profile", "drill", "logs", "--no-color", check=False))
        if not os.environ.get("KEEP"):
            compose("--profile", "watch", "--profile", "drill", "down", "-v")  # this project's own containers and scratch volumes only


#: name, file, what is there, what stands there instead, the rule that must break
SAFEGUARDS = [
    ("nothing removed", "anumati/check.py", "", "", ""),
    ("only accounts the person named", "anumati/check.py", "ReasonCode.PAYEE_NOT_ALLOWED", None, "T1"),
    ("a bookkeeper alone enters only so much", "anumati/bills.py", "if had + amount_minor > self.clerk_alone_minor:", "if False:", "T2"),
    ("a payment nobody allowed is named", "anumati/payment_watch.py", "if action is None else", "if False else", "T3"),
    ("the decisions are read again", "anumati/payment_watch.py", "            self.decisions.read()\n", "            self.saw or self.decisions.read()\n", "T5"),
    ("a block withdraws the permissions", "anumati/blocks.py", 'self.out.post("/v1/revoke", {"grant": self.desk.grant_of(entries[k]).grant_hash})', "None", "T6"),
    ("it says when it cannot see", "anumati/payment_watch.py", "self.now() - self.saw >= self.blind_after_s", "False", "T7"),
    ("odd bills are an alarm", "anumati/bills.py", "        self.tell({", "        (lambda _: None)({", "T8"),
    ("it says when no block can help", "anumati/blocks.py", 'and not alarm.get("allowed"):', "and False:", "T9"),
    ("no bill without a call", "anumati/payees.py", 'return "nobody has called back about this account"', 'return ""', "T13"),
    ("the supplier's no counts", "anumati/payees.py", 'if doc["said"] == "no":', 'if doc["said"] == "no" and not self._write("called", id=r["id"], by=by, number="", source=""):', "T13"),
    ("only the desk signs for an agent", "anumati/decider.py", "one_payment(g.body, self.desk)", "one_payment(g.body)", "T14"),
    ("an unanswered alarm goes on", "anumati/cases.py", 'if c["answer"] is None and c["due"] <= now', 'if c["answer"] is None and c["due"] <= now and not c["told"]', "T11"),
]


def without(name: str, file: str, there: str, instead: str | None, into: Path) -> Path:
    shutil.copytree(Path(os.environ["ANUMATI_DIR"]) / "src", into / "src")
    f = into / "src" / file
    text = f.read_text()
    if there and instead is None:  # the line that refuses, whatever its condition
        lines = [x for x in text.splitlines() if there in x and "return _deny" in x]
        if not lines:
            raise SystemExit(f"{name}: nothing to remove")
        for x in lines:
            text = text.replace(x, x[:len(x) - len(x.lstrip())] + "pass")
    elif there:
        if text.count(there) != 1:
            raise SystemExit(f"{name}: found {text.count(there)} times")
        text = text.replace(there, str(instead))
    f.write_text(text)
    return into / "src"


def remove(only: str) -> int:
    missed = 0
    for name, file, there, instead, rule in SAFEGUARDS:
        if there and not re.search(only, name):
            continue
        with tempfile.TemporaryDirectory(dir=Path.home() / ".cache", prefix="theft-") as d:
            broken = attack(without(name, file, there, instead, Path(d)), GATEWAY, True)["broken"]
        found = sorted({b.partition(":")[0] for b in broken})
        ok = rule in found if rule else not broken
        missed += not ok
        print(f"{'ok  ' if ok else 'MISS'} {name}: breaks {', '.join(found) or 'nothing'}", flush=True)
        if not ok:
            print("    ", str(broken)[:600], flush=True)
            if not rule:
                return 1
    print(f"{missed} removals not noticed" if missed else "every removal was noticed")
    return 1 if missed else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--as-it-was", action="store_true")
    ap.add_argument("--remove", nargs="?", const="", help="take one safeguard out at a time; a rule must break each time")
    a = ap.parse_args()
    if a.remove is not None:
        return remove(a.remove)
    random.seed(1)
    report = attack(Path(os.environ["ANUMATI_DIR"]) / "src", GATEWAY, not a.as_it_was)
    print(json.dumps(report, indent=1))
    print("BROKEN" if report["broken"] else "every rule held")
    return 1 if report["broken"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
