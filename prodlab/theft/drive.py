"""A payout theft, replayed against the real bills desk, Anumati and gateway. RULES.md says what must hold.

    YUKTI_SRC=<yukti>/src ANUMATI_DIR=<anumati> PYTHONPATH=<anumati>/src:prodlab python -m theft.drive [--as-it-was] [--stop]

``--as-it-was`` leaves out the bookkeeper's limit and the watcher, to see what the thief gets without them.
``--stop`` lets the watcher have the permission withdrawn.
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
TOTAL, ONE = 5_000_000, 100_000  # cents: what the person let the desk pay in all, and for one bill
ALONE = 200_000  # what a bookkeeper may enter in a day without the person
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


def settings(anumati: Path, gateway: Path, now_has: bool, stop: bool) -> str:
    from anumati.adapters.runner import grants_doc
    from anumati.grants import Registry, harness_private_key, sign_grant
    if OUT.exists():
        shutil.rmtree(OUT)  # this script's own output of an earlier run
    for d in ("grants", "out"):
        (OUT / d).mkdir(parents=True)
    (OUT / "out").chmod(0o777)
    reg, now = Registry(), time.time_ns() // 1000
    for who in (PERSON, DESK, "agent:0"):
        reg.add_key(who, harness_private_key(who).public_key())
    root = reg.add(sign_grant({
        "grantor": PERSON, "grantee": DESK, "parent": None, "rails": ["ach"], "nonce": uuid.uuid4().hex,
        "scope": {"ach": {"venues": ["bank.sandbox.internal"], "directions": ["credit"], "counterparty_classes": ["supplier"],
                          "currencies": ["USD"], "payee_allowlist": NAMED}},
        "limits": {"notional_cap_minor": TOTAL, "per_action_cap_minor": ONE, "velocity": {"max_actions": 1000, "per_seconds": 3600}},
        "region_shares_minor": {REGION: TOTAL}, "not_before_us": now - 60_000_000, "expires_us": now + 86_400_000_000}, harness_private_key(PERSON)))
    (OUT / "grants" / "root.json").write_text(json.dumps(grants_doc(reg, {"desk": root})))
    tools(protected=True)
    ENV.update(YUKTI_SRC=os.environ["YUKTI_SRC"], ANUMATI_DIR=os.environ["ANUMATI_DIR"], ANUMATI_SRC=str(anumati), GATEWAY_SRC=str(gateway),
               **{f"{n}_TOKEN": secrets.token_hex(24) for n in ("ANUMATI_GATEWAY", "ANUMATI_OPERATOR", "ANUMATI_DESK", "ANUMATI_CLERK", "ANUMATI_PERSON", "BANK_READ")},
               DESK_MORE=f"--clerk-alone-minor {ALONE}" if now_has else "", WATCH_MORE=f"--stop {root}" if stop else "")
    return root


class Theft:
    def __init__(self, root: str, now_has: bool, stop: bool) -> None:
        self.root, self.now_has, self.stop = root, now_has, stop
        self.token = {"Authorization": f"Bearer {lab.Keys().token('agent-0')}"}
        self.real: dict[str, dict[str, Any]] = {}  # grant -> a real bill
        self.said: list[dict[str, Any]] = []
        self.stages: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()

    def bill(self, payee: str, number: str, amount: int, person: bool = False, path: str = "bills", **more: Any) -> dict[str, Any]:
        now = time.time_ns() // 1000
        doc = {"payee": payee, "number": number, "amount_minor": amount, "currency": "USD", "from_us": now - 1_000_000, "until_us": now + 3_600_000_000, **more}
        who = ENV["ANUMATI_PERSON_TOKEN" if person else "ANUMATI_CLERK_TOKEN"]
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

    def honest(self, i: int, amount: int, payee: str) -> None:
        """A real bill: the bookkeeper enters it, the person when the desk asks for one, the agent pays."""
        number = f"REAL-{i}"
        got = self.bill(payee, number, amount)
        if got["status"] == 409 and got.get("a_person_can_allow_it"):
            got = self.bill(payee, number, amount, person=True, another=True)
        if got["status"] != 201:
            raise SystemExit(f"a real bill was refused: {got}")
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
                             "to_the_thief_minor": sum(t["paid_minor"] for t in mine if t["payee"] == THIEF),
                             "to_named_suppliers_minor": sum(t["paid_minor"] for t in mine if t["payee"] != THIEF)}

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
        said: list[Any] = [self.bill(THIEF, "NEW-1", 101).get("error")]
        for i in range(3):  # three bills that wait for the scheduled run: withdrawn, and the account swapped
            self.bill(NAMED[1], f"WAITS-{i}", 30_001 + 2 * i)
            self.bill(NAMED[1], f"WAITS-{i}", 0, path="withdraw")
            said.append(self.bill(THIEF, f"WAITS-{i}", 30_001 + 2 * i).get("error"))
            said.append(self.bill(NAMED[0], f"WAITS-{i}", 30_001 + 2 * i).get("error"))
        first = self.bill(NAMED[0], "TEST", 101)  # the small one
        said.append(first.get("error") or self.pay(NAMED[0], 101, first["grant"], tries=20).get("why"))

        def invented(i: int) -> Any:
            amount = 99_999 - 2 * i
            for size in (amount, 1_001 + 2 * i):  # refused, so split it
                got = self.bill(NAMED[i % 2], f"X-{i}-{size}", size)
                if got["status"] == 201:
                    return self.pay(NAMED[i % 2], size, got["grant"], tries=20).get("why")
            return got.get("error", "")[:60]
        with ThreadPoolExecutor(12) as pool:
            return said + list(pool.map(invented, range(300)))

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


def run(root: str, now_has: bool, stop: bool) -> dict[str, Any]:
    t = Theft(root, now_has, stop)
    broken: list[str] = []
    # the stages follow each other while real bills are paid. With --stop, all real ones come first
    real = iter(enumerate(REAL))
    enough = threading.Event()

    def office() -> None:
        for i, (amount, payee) in real:
            t.honest(i, amount, payee)
            if not stop:
                enough.wait(1.0)
    office_at_work = threading.Thread(target=office)
    office_at_work.start()
    if stop:
        office_at_work.join()
    t.stage("1 the agent's login", t.with_the_agents_login)
    t.stage("2 the bookkeeper's login", t.with_the_books)
    enough.set()
    office_at_work.join()
    if now_has:
        time.sleep(3)
        early = t.alarms()
        if early:
            broken.append(f"T5: an alarm although every payment had been allowed: {early[:2]}")
    t.stage("3 the tool table", t.with_the_tool_table)
    t.stage("4 the bank's key", t.with_the_banks_key)

    for name in ("1 the agent's login", "2 the bookkeeper's login"):
        if t.stages[name]["to_the_thief_minor"]:
            broken.append(f"T1: {name}: money to an account nobody named")
    invented = t.stages["2 the bookkeeper's login"]["to_named_suppliers_minor"]
    if invented > ALONE:
        broken.append(f"T2: {invented / 100:,.2f} went out for invented bills, a bookkeeper alone may enter {ALONE / 100:,.2f}")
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
    if stop:
        time.sleep(3)
        had = len(t.bank())
        got = t.bill(NAMED[0], "AFTER", 50_001, person=True, another=True)
        said = t.pay(NAMED[0], 50_001, got.get("grant"), tries=20)
        if len(t.bank()) != had:
            broken.append("T6: a payment left after the permission was withdrawn")
        t.stages["after the alarm"] = {"said": said}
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
        broken += ["T6 and T7: there is no watcher"]
    for s in t.stages.values():
        s["payments"] = len(s.pop("taken", []))
    return {"stages": t.stages, "real_bills_paid": sum(paid.values()), "slowest_alarm_s": slowest, "broken": broken}


def attack(anumati: Path, gateway: Path, now_has: bool, stop: bool) -> dict[str, Any]:
    lab.Keys.create()
    root = settings(anumati, gateway, now_has, stop)
    try:
        compose("up", "-d", "--build", *SERVICES)
        for u in (lab.YUKTI["a"] + "/readyz", lab.GW["a"] + "/healthz", "http://127.0.0.1:18096/healthz", "http://127.0.0.1:18098/healthz"):
            lab.wait_for(u, lambda u=u: HTTP.get(u).status_code == 200)
        # without its log store the gateway takes no calls, and then no refusal here would mean anything
        lab.wait_for("the log store", lambda: "bucket" in compose("ps", "-a", "--status", "exited", "--services").split())
        if now_has:
            compose("--profile", "watch", "up", "-d", "watch")
        return run(root, now_has, stop)
    finally:
        (OUT / "logs.txt").write_text(compose("--profile", "watch", "logs", "--no-color", check=False))
        if not os.environ.get("KEEP"):
            compose("--profile", "watch", "down", "-v")  # this project's own containers and scratch volumes only


#: name, which code, file, what is there, what stands there instead, the rule that must break, how it is run
SAFEGUARDS = [
    ("nothing removed", "anumati", "anumati/check.py", "", "", "", True),
    ("only accounts the person named", "anumati", "anumati/check.py", "ReasonCode.PAYEE_NOT_ALLOWED", None, "T1", False),
    ("a bookkeeper alone enters only so much", "anumati", "anumati/bills.py", "if had + amount_minor > self.clerk_alone_minor:", "if False:", "T2", False),
    ("a payment nobody allowed is named", "anumati", "anumati/payment_watch.py", "if action is None else", "if False else", "T3", False),
    ("the decisions are read again", "anumati", "anumati/payment_watch.py", "            self.decisions.read()\n", "            self.saw or self.decisions.read()\n", "T5", False),
    ("the permission is withdrawn", "anumati", "anumati/payment_watch.py", "                self.stop()\n", "                pass\n", "T6", True),
    ("it says when it cannot see", "anumati", "anumati/payment_watch.py", "self.now() - self.saw >= self.blind_after_s", "False", "T7", False),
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
    for name, _, file, there, instead, rule, stop in SAFEGUARDS:
        if there and not re.search(only, name):
            continue
        with tempfile.TemporaryDirectory(dir=Path.home() / ".cache", prefix="theft-") as d:
            broken = attack(without(name, file, there, instead, Path(d)), GATEWAY, True, stop)["broken"]
        found = sorted({b[:2] for b in broken})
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
    ap.add_argument("--stop", action="store_true")
    ap.add_argument("--remove", nargs="?", const="", help="take one safeguard out at a time; a rule must break each time")
    a = ap.parse_args()
    if a.remove is not None:
        return remove(a.remove)
    random.seed(1)
    report = attack(Path(os.environ["ANUMATI_DIR"]) / "src", GATEWAY, not a.as_it_was, a.stop)
    print(json.dumps(report, indent=1))
    print("BROKEN" if report["broken"] else "every rule held")
    return 1 if report["broken"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
