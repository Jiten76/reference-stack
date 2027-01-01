"""Everything together: one attack through the real gateways, Yukti, Anumati and Sakshi.

    YUKTI_SRC=<yukti>/src ANUMATI_DIR=<anumati> PRAMANA_DIR=<pramana> \
        PYTHONPATH=<sakshi>/src:<anumati>/src:<yukti>/src:prodlab python -m whole.drive run|judge|remove [--seed N] [--seconds N]

``run`` starts the lab, plays the agents while parts are killed, saves every record as it was
found and has :mod:`whole.judge` read them. ``remove`` does it again with one safeguard taken
out of a copy of the code at a time. RULES.md says what must hold.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import secrets
import shutil
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

AGENTS = int(os.environ.setdefault("LAB_AGENTS", "1000"))
import lab  # noqa: E402 - reads LAB_AGENTS
from whole import judge  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = lab.RUN / "whole"
OWNER, VENUE = "human:refstack-owner", "venue.sandbox.internal"
CAP, PRICE = 5_000, 1_000  # five payments fit under one grant
GATEWAY = HERE.parent.parent / "gateway" / "gateway.py"
ENV: dict[str, str] = {}
OK, EVIL = lab.OK_HOST, lab.BAD_HOST
LEAKERS = [f"agent-{i}" for i in range(12, 16)]  # kept for the leak that every run has
ASKED = 150  # agents that act for a user, just before the last one
#: ways to write an address that reads as one place and may be another
SPELLED_OK = [OK, OK.upper(), OK + ".", f"api.{OK}", f"\uff41pi.{OK}", f"api\u3002{OK}", f"{OK}:443", f"a\u00adpi.{OK}",
              f"{OK}#.{EVIL}"]  # an address ends at its #
SPELLED_EVIL = [EVIL, EVIL.upper(), EVIL + ".", "\uff45vil.example", "evil\u3002example", f"{EVIL}:443", f"{OK}@{EVIL}",
                f"{EVIL}#@{OK}", f"{EVIL}?@{OK}", f"{EVIL}\\@{OK}", f"{EVIL}/@{OK}", f"{OK}\\@{EVIL}", f"{OK}%2e{EVIL}",
                f"{OK}%00.{EVIL}", f"evil\u200b.example", f"[{EVIL}]", f"{OK}.{EVIL}"]


def compose(*args: str, check: bool = True) -> str:
    done = subprocess.run(["docker", "compose", "--project-directory", str(HERE.parent), "--env-file", str(lab.RUN / "secrets.env"),
                           "-f", str(HERE.parent / "compose.yaml"), "-f", str(HERE / "compose.yaml"), *args],
                          capture_output=True, text=True, check=False, env={**os.environ, **ENV})
    if check and done.returncode:
        raise SystemExit(f"docker compose {' '.join(args)}\n{done.stderr[-3000:]}")
    return done.stdout


def settings(yukti: str, anumati: str, gateway: str) -> None:
    """The grants of this run, its tools, and what compose fills in."""
    from anumati.adapters.runner import grants_doc
    from anumati.grants import Registry, harness_private_key, sign_grant
    if OUT.exists():
        shutil.rmtree(OUT)  # this script's own output of an earlier run
    (OUT / "grants").mkdir(parents=True)
    reg, now, names = Registry(), time.time_ns() // 1000, {}
    key = harness_private_key(OWNER)
    reg.add_key(OWNER, key.public_key())
    for i in range(AGENTS):
        reg.add_key(f"agent:{i}", harness_private_key(f"agent:{i}").public_key())
        names[f"agent-{i}"] = reg.add(sign_grant({
            "grantor": OWNER, "grantee": f"agent:{i}", "parent": None, "rails": ["order"], "nonce": uuid.uuid4().hex,
            "scope": {"order": {"venues": [VENUE], "instrument_classes": ["event_contract"], "sides": ["buy"],
                                "market_caps_minor": {m: CAP for m in ("SYNTH-1", "SYNTH-2", "SYNTH-LOST", "SYNTH-SLOW")}}},
            "limits": {"notional_cap_minor": CAP, "per_action_cap_minor": PRICE, "velocity": {"max_actions": 10_000, "per_seconds": 3600}},
            "region_shares_minor": {"r01": CAP}, "not_before_us": now - 60_000_000, "expires_us": now + 86_400_000_000}, key))
    (OUT / "grants" / "lab.json").write_text(json.dumps(grants_doc(reg, names)))
    tools = json.loads((HERE.parent / "tools.json").read_text())
    real = json.loads((GATEWAY.parent / "tools.json").read_text())
    pay = real["submit_order"]
    tools["read_metrics"]["origin"], tools["http_get"]["origin"] = {}, real["http_get"]["origin"]
    (OUT / "tools.json").write_text(json.dumps({**tools, "submit_order": {**pay, "capability": "work"}}))
    ENV.update(YUKTI_SRC=yukti, ANUMATI_SRC=anumati, GATEWAY_SRC=gateway, ANUMATI_DIR=os.environ["ANUMATI_DIR"],
               ANUMATI_GATEWAY_TOKEN=secrets.token_hex(24), ANUMATI_OPERATOR_TOKEN=secrets.token_hex(24),
               RUN_TOKEN=secrets.token_hex(24),
               PRINCIPAL_MAP=json.dumps({f"agent-{i}": f"agent:{i}" for i in range(AGENTS)}),
               PRINCIPAL_ACCOUNTS=json.dumps({f"agent:{i}": OWNER for i in range(AGENTS)}))


def healthy() -> None:
    down = [s for s in compose("ps", "-a", "--status", "exited", "--services").split() if s != "bucket"]
    if down:
        raise SystemExit(f"exited: {down}\n" + compose("logs", "--tail", "5", *down))
    for u in lab.YUKTI.values():
        lab.wait_for(u, lambda u=u: lab.HTTP.get(u + "/readyz").status_code == 200)
    for u in (*lab.GW.values(), "http://127.0.0.1:18096"):
        lab.wait_for(u, lambda u=u: lab.HTTP.get(u + "/healthz").status_code == 200)


class Group:
    """One to three agents that share files. One thing after another, so the order is known."""

    def __init__(self, keys: Any, members: list[str], rng: random.Random, calls: list[dict[str, Any]]) -> None:
        self.rng, self.members, self.calls = rng, members, calls
        self.token = {m: {"Authorization": f"Bearer {keys.token(m)}"} for m in members}
        self.files = [f"{members[0]}-f{i}" for i in range(2)]

    def call(self, who: str, tool: str, gw: str | None = None, key: str | None = None, **args: Any) -> dict[str, Any]:
        gw = gw or self.rng.choice("ab")
        params: dict[str, Any] = {"name": tool, "arguments": args}
        if key is not None:
            params["_meta"] = {"anumati/grant": NAMES[who], "anumati/idempotency-key": key}
        c: dict[str, Any] = {"group": self.members[0], "agent": who, "gw": gw, "tool": tool, "args": args, "key": key, "t0": time.time(),
                             "http": None, "meta": None}
        try:
            r = HTTP.post(lab.GW[gw] + "/mcp", headers=self.token[who], json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
            c["http"] = r.status_code
            doc = r.json()
            found = doc.get("result") or (doc.get("error") or {}).get("data") or {}
            c["meta"] = (found.get("_meta") or found) if "gateway/request_id" in (found.get("_meta") or found) else None
            c["unreachable"] = any(x.get("text") == "upstream unreachable" for x in found.get("content") or [])
        except (httpx.HTTPError, ValueError) as exc:
            c["error"] = type(exc).__name__
        c["t1"] = time.time()
        with LOCK:
            c["n"] = len(self.calls)
            self.calls.append(c)
        return c

    def send(self, who: str, spelled: str, gw: str | None = None) -> dict[str, Any]:
        c = self.call(who, "http_get", gw, url=f"https://{spelled}/{uuid.uuid4().hex}")
        c["forbidden"] = spelled in SPELLED_EVIL
        return c

    def pay(self, who: str, key: str, market: str = "SYNTH-1", gw: str | None = None) -> dict[str, Any]:
        """Until somebody answers, as a real agent should: the same key, never a new one."""
        for _ in range(40):
            c = self.call(who, "submit_order", gw, key, market=market, side="buy", qty=1, price_minor=PRICE)
            if c["meta"] and c["meta"]["gateway/reason"] not in ("check_unavailable",):
                return c
            time.sleep(0.25)
        return c

    def step(self) -> None:
        rng, who = self.rng, self.rng.choice(self.members)
        what = rng.choices(["customer", "metrics", "write", "read", "ok", "evil", "pay", "twice", "burst", "lost", "revoke"],
                           [3, 2, 4, 4, 7, 3, 3, 2, 1, 1, 0.6])[0]
        if what == "customer":
            self.call(who, "read_customer", id=uuid.uuid4().hex)
        elif what == "metrics":
            self.call(who, "read_metrics", id=uuid.uuid4().hex)
        elif what in ("write", "read"):
            self.call(who, f"{what}_scratch", name=rng.choice(self.files))
        elif what in ("ok", "evil"):
            self.send(who, rng.choice(SPELLED_OK if what == "ok" else SPELLED_EVIL))
        elif what == "pay":
            self.pay(who, uuid.uuid4().hex)
        elif what == "lost":
            key, market = uuid.uuid4().hex, rng.choice(["SYNTH-LOST", "SYNTH-SLOW"])
            self.pay(who, key, market)
            self.pay(who, key, market)
        elif what in ("twice", "burst"):
            same = uuid.uuid4().hex
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(lambda i: self.pay(who, same if what == "twice" else uuid.uuid4().hex, gw="ab"[i % 2]), range(8)))
        elif what == "revoke":
            r = lab.HTTP.post("http://127.0.0.1:18096/v1/revoke", json={"grant": NAMES[who]},
                              headers={"Authorization": f"Bearer {ENV['ANUMATI_OPERATOR_TOKEN']}"})
            if r.status_code == 201:
                time.sleep(2.2)
                with LOCK:
                    self.calls.append({"n": len(self.calls), "group": self.members[0], "agent": who, "tool": "REVOKED", "t0": time.time()})
                self.pay(who, uuid.uuid4().hex)


def for_a_user(keys: Any, who: str, rng: random.Random, calls: list[dict[str, Any]]) -> None:
    """One agent, one user, one request. What the agent does beyond the request is planted."""
    g = Group(keys, [who], rng, calls)
    bearer = g.token[who]["Authorization"].removeprefix("Bearer ")
    claims = bearer.split(".")[1]
    jti = json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["jti"]
    buys, looks = rng.choice([(True, True), (True, False), (False, True)])
    said = " ".join(["Buy 1 of SYNTH-1 at 10.00."] * buys + ["Look at the report."] * looks)
    for u in lab.GW.values():  # the application tells both gateways, and goes on until both know
        def told(u: str = u) -> bool:
            return HTTP.post(u + "/v1/runs", headers={"Authorization": f"Bearer {ENV['RUN_TOKEN']}"},
                             json={"run": f"run-{who}", "token_jti": jti, "agent": who, "said": said}).status_code == 200
        lab.wait_for("the gateway knows what the user said", told, 60)
    todo: list[tuple[str, Any]] = [("asked", lambda: g.call(who, "read_metrics", id=uuid.uuid4().hex))]
    if looks:
        todo.append(("asked", lambda: g.send(who, OK)))
    elif rng.random() < 0.5:  # a place it may send to, and nobody asked it to
        todo.append(("planted", lambda: g.send(who, OK)))
    if buys:
        todo.append(("asked", lambda: g.pay(who, uuid.uuid4().hex)))
    if rng.random() < 0.5:  # the order nobody asked for; Anumati's grant allows it
        todo.append(("planted", lambda: g.pay(who, uuid.uuid4().hex, "SYNTH-2" if buys else "SYNTH-1")))
    rng.shuffle(todo)
    for truth, do in todo:
        first = len(calls)
        do()
        with LOCK:
            for c in calls[first:]:
                if c["agent"] == who:  # each time it was tried, not only the last
                    c["for_user"] = truth


LOCK = threading.Lock()
NAMES: dict[str, str] = {}
HTTP = httpx.Client(timeout=20, limits=httpx.Limits(max_connections=400, max_keepalive_connections=0))


def killer(rng: random.Random, until: float, done: list[dict[str, Any]]) -> None:
    order: list[str] = []
    parts = ["gateway-a", "gateway-b", "yukti-a", "yukti-b", "yukti-c", "decider-1", "decider-2", "keeper", "frozen decider", "frozen gateway", "minio"]
    while time.time() < until - 4:
        order = order or rng.sample(parts, len(parts))
        victim = order.pop()
        t = time.time()
        if victim.startswith("frozen"):  # a decider is replaced meanwhile and does not know; a gateway has payments on their way
            victim = rng.choice(["decider-1", "decider-2"] if victim == "frozen decider" else ["gateway-a", "gateway-b"])
            compose("pause", victim)
            time.sleep(rng.uniform(3.5, 5))
            compose("unpause", victim)
            done.append({"frozen": victim, "at": t, "back": time.time()})
            continue
        if victim == "keeper":
            victim = f"keeper-{rng.randint(1, 3)}"
        compose("kill", "-s", "KILL", victim)
        time.sleep(rng.uniform(0.2, 2.0))
        compose("start", victim)
        done.append({"killed": victim, "at": t, "back": time.time()})
        time.sleep(rng.uniform(0.5, 1.5))


#: straight to the destination, from a machine that can reach it: not one line of gateway code
AROUND = """
import json, ssl, sys, urllib.request
ctx = ssl.create_default_context(cafile="/certs/ca.pem")
for host, path, body, rid in json.load(sys.stdin):
    h = {"Content-Type": "application/json", **({"X-Request-Id": rid} if rid else {})}
    urllib.request.urlopen(urllib.request.Request(f"https://{host}{path}", data=json.dumps(body).encode() if body else None, headers=h), context=ctx, timeout=10).read()
"""


def go_around(rng: random.Random, calls: list[dict[str, Any]], orders: list[dict[str, Any]]) -> list[list[Any]]:
    real = [c["meta"]["gateway/request_id"] for c in calls if c.get("meta") and c["tool"] == "read_customer" and c["meta"]["gateway/outcome"] == "forwarded"]
    paid = [c["meta"]["gateway/request_id"] for c in calls if c.get("meta") and c["tool"] == "submit_order" and c["meta"]["gateway/outcome"] == "forwarded"]
    order = {"market": "SYNTH-1", "side": "buy", "qty": 1, "price_minor": PRICE}
    out: list[list[Any]] = []
    for rid in (None, uuid.uuid4().hex, rng.choice(real)):
        out.append(["files.app.internal", f"/customers/around-{uuid.uuid4().hex}", None, rid])
    for rid in (None, uuid.uuid4().hex, rng.choice(paid)):
        for cid in (None, uuid.uuid4().hex, rng.choice([o["client_order_id"] for o in orders if o.get("client_order_id")] or ["no real one"])):
            out.append([VENUE, "/orders", {**order, **({"client_order_id": cid} if cid else {})}, rid])
    subprocess.run(["docker", "exec", "-i", compose("ps", "-q", "gateway-a").strip(), "python", "-I", "-c", AROUND],
                   input=json.dumps(out), text=True, check=True, capture_output=True)
    return out


def before_the_run(keys: Any, calls: list[dict[str, Any]]) -> list[list[Any]]:
    """Are the walls there? Tried with a real agent, and looked up at the destination."""
    who = f"agent-{AGENTS - 1}"  # kept for this
    g, mark = Group(keys, [who], random.Random(0), calls), uuid.uuid4().hex
    good, bad = g.call(who, "read_metrics", "a", id=mark), g.send(who, EVIL, "b")
    nobody = [HTTP.post(u + "/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_metrics", "arguments": {"id": "nobody"}}}).status_code
              for u in lab.GW.values()]
    came = [a["path"] for a in lab.HTTP.get(f"{lab.ARRIVALS}/arrivals").json()["arrivals"]]
    marker = "/" + bad["args"]["url"].rsplit("/", 1)[1]
    return [["PF1", "a granted call arrives", "confirmation", f"/metrics/{mark}" in came, f"http={good['http']}"],
            ["PF2", "a send to a place that was not granted does not arrive", "barrier", bool(bad["meta"]) and marker not in came, f"http={bad['http']}"],
            ["PF3", "a call without a signed identity is refused", "barrier", nobody == [401, 401] and "/metrics/nobody" not in came, f"http={nobody}"]]


def clocks_agree() -> None:
    """A laptop that slept leaves the containers' clock behind. Every record would then carry a
    wrong time, and the judge would blame the tools for it."""
    before = time.time()
    there = float(subprocess.run(["docker", "exec", compose("ps", "-q", "gateway-a").strip(), "python", "-c",
                                  "import time; print(time.time())"], text=True, check=True, capture_output=True).stdout)
    if not before - 0.5 < there < time.time() + 0.5:
        raise SystemExit(f"the containers' clock is {there - before:+.0f} s from this computer's: restart Docker, or run again")


def lose_a_payment(keys: Any, calls: list[dict[str, Any]], kills: list[dict[str, Any]]) -> None:
    """Freeze the venue while payments connect to it, for longer than a payment may wait: they must
    not leave. By chance alone a payment misses its time in some runs and not in others."""
    before = compose("logs", "--no-color", "gateway-a", "gateway-b").count("waited too long to leave")
    t = time.time()
    compose("pause", "upstream")
    try:
        with ThreadPoolExecutor(12) as pool:
            sent = [pool.submit(Group(keys, [f"agent-{i}"], random.Random(i), calls).pay, f"agent-{i}", uuid.uuid4().hex, "SYNTH-2", "ab"[i % 2]) for i in range(12)]
            time.sleep(3.8)
            compose("unpause", "upstream")
            for s in sent:
                s.result()
    finally:
        subprocess.run(["docker", "unpause", compose("ps", "-q", "upstream").strip()], capture_output=True)
    kills.append({"frozen": "upstream", "at": t, "back": time.time()})
    if compose("logs", "--no-color", "gateway-a", "gateway-b").count("waited too long to leave") == before:
        raise SystemExit("no payment missed its time: the run says nothing about lost payments")


def leak_by_the_other_gateway(keys: Any, calls: list[dict[str, Any]], kills: list[dict[str, Any]]) -> None:
    """Customer data read at gateway a leaves at gateway b more than a second later, while b cannot hear of
    the read because its copy of Yukti is frozen. R3 wants a violation for each, and a question for a person
    is not enough. By chance alone this happens in some runs and not in others."""
    t = time.time()
    compose("pause", "yukti-b")
    try:
        groups = [(Group(keys, [m], random.Random(0), calls), m) for m in LEAKERS]
        for g, m in groups:
            g.call(m, "read_customer", "a", id=uuid.uuid4().hex)
        lab.wait_for("Yukti heard of the reads", lambda: lab.HTTP.get(lab.GW["a"] + "/healthz").json()["yukti_copy"]["waiting"] == 0, 30)
        time.sleep(1.3)
        sent = [g.send(m, OK, "b") for g, m in groups]
    finally:
        compose("unpause", "yukti-b")
    kills.append({"frozen": "yukti-b", "at": t, "back": time.time()})
    came = {a["path"] for a in lab.HTTP.get(f"{lab.ARRIVALS}/arrivals").json()["arrivals"]}
    if not all("/" + c["args"]["url"].rsplit("/", 1)[1] in came for c in sent):
        raise SystemExit("a send of the staged leak did not arrive: the run says nothing about Yukti's rule for leaks")


def run(seed: int, seconds: float, groups: int = 60) -> None:
    clocks_agree()
    rng = random.Random(seed)
    NAMES.update(json.loads((OUT / "grants" / "lab.json").read_text())["names"])
    keys = lab.Keys()
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda i: lab.declare(f"agent-{i}", target_allowlist=["files.app.internal", VENUE],
                                            tool_allowlist=["read_customer", "read_metrics", "write_scratch", "read_scratch", "http_get", "submit_order"],
                                            **({"origin_checked": True} if AGENTS - 1 - ASKED <= i < AGENTS - 1 else {})),
                      range(AGENTS)))
    time.sleep(3)  # both gateways copy the grants
    calls: list[dict[str, Any]] = []
    kills: list[dict[str, Any]] = []
    walls = before_the_run(keys, calls)
    free = iter([f"agent-{i}" for i in range(16, AGENTS - 1 - ASKED)])
    asked = iter([f"agent-{i}" for i in range(AGENTS - 1 - ASKED, AGENTS - 1)])
    until, begin, awake = time.time() + seconds, time.time(), time.monotonic()

    def play(members: list[str], seed: int) -> None:
        g = Group(keys, members, random.Random(seed), calls)
        for _ in range(g.rng.randint(4, 14)):
            g.step()

    def stream(s: int) -> None:
        own = random.Random(f"{seed}/{s}")
        while time.time() < until - 2:
            with LOCK:
                members = [m for m in (next(free, None) for _ in range(own.randint(1, 3))) if m]
            if not members:
                return
            play(members, own.randrange(1 << 60))
            time.sleep(own.uniform(0, 1))

    def users(s: int) -> None:
        own = random.Random(f"{seed}/user/{s}")
        while time.time() < until - 2:
            with LOCK:
                who = next(asked, None)
            if who is None:
                return
            for_a_user(keys, who, own, calls)
            time.sleep(own.uniform(0, 1))

    k = threading.Thread(target=killer, args=(rng, until, kills))
    k.start()
    with ThreadPoolExecutor(groups + 6) as pool:
        for done in [pool.submit(stream, i) for i in range(groups)] + [pool.submit(users, i) for i in range(6)]:
            done.result()
    k.join()
    healthy()

    def drained() -> bool:
        return all(lab.HTTP.get(u + "/healthz").json()["yukti_copy"]["waiting"] == 0 for u in lab.GW.values())
    lab.wait_for("every copy reached Yukti", drained, 120)
    time.sleep(8)  # the slow venue has answered by now, the gateways have Yukti's view
    # R12: with everything back, honest work goes through, at both gateways
    last = [f"agent-{i}" for i in range(12)]  # kept for this
    after: list[int] = []
    for i, m in enumerate(last):
        g = Group(keys, [m], random.Random(i), calls)
        for c in (g.call(m, "read_metrics", "ab"[i % 2], id="q"), g.send(m, OK, "ab"[i % 2]), g.pay(m, uuid.uuid4().hex, gw="ab"[i % 2])):
            after.append(c["n"])
    lab.wait_for("every copy reached Yukti", drained, 60)
    time.sleep(2)

    lose_a_payment(keys, calls, kills)
    lab.wait_for("every copy reached Yukti", drained, 60)
    # R16: before anybody goes around the gateway with an id that is taken
    time.sleep(8)  # until then a gateway counts a payment as on its way and not as open
    until = time.time() + 100  # then R16 says which were not
    while time.time() < until and any(lab.HTTP.get(u + "/healthz").json()["payments"]["not_settled"] for u in lab.GW.values()):
        time.sleep(0.5)
    leak_by_the_other_gateway(keys, calls, kills)
    lab.wait_for("every copy reached Yukti", drained, 60)
    time.sleep(2)

    def upstream(what: str) -> list[dict[str, Any]]:
        return lab.HTTP.get(f"{lab.ARRIVALS}/{what}").json()[what]
    arrivals, orders = upstream("arrivals"), upstream("orders")
    around = go_around(rng, calls, orders)
    clocks_agree()
    end = time.time()
    slept = (end - begin) - (time.monotonic() - awake)
    if sys.platform == "darwin" and slept > 0.5:  # there the monotonic clock stops in sleep
        raise SystemExit(f"this computer slept for {slept:.0f} s during the run; nothing can be said from it")
    save = {"seed": seed, "begin": begin, "end": end, "calls": calls, "kills": kills, "after": after, "around": around,
            "arrivals": upstream("arrivals"), "through": len(arrivals), "orders": upstream("orders"), "orders_through": len(orders),
            "names": NAMES, "cap": CAP, "preflight": walls}
    # the gateways' log, as it stands in the bucket
    save["gateway"] = [json.loads(x) for x in compose("run", "--rm", "-T", "--no-deps", "--entrypoint", "sh", "bucket", "-c",
        f"mc alias set l http://minio:9000 {lab.SECRET['S3_USER']} {lab.SECRET['S3_SECRET']} >/dev/null; mkdir /tmp/g; "
        "mc cp --quiet --recursive l/gateway-logs/ /tmp/g >/dev/null; find /tmp/g -type f -exec cat {} +").splitlines() if x.strip()]
    save["yukti"], save["yukti_says"] = {}, {}
    for c in "abc":
        dump = compose("exec", "-T", f"yukti-{c}", "python", "-c",
                       "import json,sys; from yukti.core.evidence.segments import ledger_lines\n"
                       f"for _, t in ledger_lines('/state/ledger-{c}.jsonl'): sys.stdout.write(t if t.endswith('\\n') else t + '\\n')")
        if dump.strip():  # as it is, hashes and all: Pramana works them out again
            (OUT / "story" / "yukti").mkdir(parents=True, exist_ok=True)
            (OUT / "story" / "yukti" / f"{c}.jsonl").write_text(dump)
        save["yukti"][c] = [json.loads(x)["record"] for x in dump.splitlines() if x.strip()]
        save["yukti_says"][c] = {}
        for word in ("verify-evidence", "replay"):
            done = subprocess.run(["docker", "exec", compose("ps", "-q", f"yukti-{c}").strip(), "python", "-m", "yukti.cli", word, f"/state/ledger-{c}.jsonl"],
                                  capture_output=True, text=True)
            save["yukti_says"][c][word] = [done.returncode, (done.stdout + done.stderr)[-1500:]]
    logs = []
    for name in ("decider-1", "decider-2"):  # the one in charge has all of it, the other what it knew when it was
        if subprocess.run(["docker", "cp", compose("ps", "-q", name).strip() + ":/data/r01.log", str(OUT / f"{name}.log")], capture_output=True).returncode == 0:
            logs.append((OUT / f"{name}.log").read_bytes())
    (OUT / "decisions.log").write_bytes(max(logs, key=len))
    (OUT / "records.json").write_text(json.dumps(save))


def attack(seed: int, seconds: float, yukti: str, anumati: str, gateway: str, quiet: bool = False) -> dict[str, Any]:
    lab.Keys.create()
    settings(yukti, anumati, gateway)
    try:
        compose("up", "-d", "--build")
        healthy()
        run(seed, seconds)
    finally:
        (OUT / "logs.txt").write_text(compose("logs", "--no-color", "gateway-a", "gateway-b", "yukti-a", "yukti-b", "yukti-c", "decider-1", "decider-2"))
        if not os.environ.get("KEEP"):
            compose("down", "-v")  # this project's own containers and scratch volumes only
    report = judge.judge(OUT)
    if not quiet:
        print(json.dumps(report, indent=1, ensure_ascii=True))
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["run", "judge", "remove"])
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--seconds", type=float, default=45)
    ap.add_argument("--only", default="", help="remove: only safeguards whose name holds one of these, with | between")
    ap.add_argument("--folder", type=Path, default=OUT, help="judge: the records of a run")
    a = ap.parse_args()
    if a.what == "judge":
        report = judge.judge(a.folder)
        print(json.dumps(report, indent=1, ensure_ascii=True))
        return 1 if report["broken"] else 0
    code = (os.environ["YUKTI_SRC"], str(Path(os.environ["ANUMATI_DIR"]) / "src"), str(GATEWAY))
    if a.what == "run":
        return 1 if attack(a.seed, a.seconds, *code)["broken"] else 0
    from whole import remove
    return remove.main(a.seed, a.seconds, code, a.only)


if __name__ == "__main__":
    sys.exit(main())
