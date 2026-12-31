"""Parts 3 and 4 of docs/cloud-test-plan.md: how much it carries, and for how long.

    python prodlab/measure.py steps             # every rate, three times; the highest that passes
    python prodlab/measure.py check 500 2500    # one rate with and without the commit check, in turn
    python prodlab/measure.py long 250 1250 8   # calls/s, events/s, hours

STEP_SECONDS (180) and WARM_SECONDS (60) shorten a try-out; its figures mean nothing.
"""
from __future__ import annotations

import json
import os
import random
import statistics
import subprocess
import sys
import time

os.environ["LAB_MACHINES"] = "1"
import failures  # noqa: E402
import fleet  # noqa: E402
import lab  # noqa: E402
import load  # noqa: E402

SECONDS, WARM = float(os.environ.get("STEP_SECONDS", "180")), float(os.environ.get("WARM_SECONDS", "60"))
HOSTS = failures.HOSTS
# other rates can be asked for; the limits stay
CALLS, EVENTS = (tuple(int(x) for x in os.environ.get(name, usual).split(",")) for name, usual in (
    ("CALL_RATES", "100,300,500,1000,2000"), ("EVENT_RATES", "500,1500,2500,5000")))
OUT = lab.RUN / f"measure-{time.strftime('%Y%m%dT%H%M%S')}.jsonl"


def keep(row: dict) -> dict:
    with OUT.open("a") as f:
        f.write(json.dumps(row) + "\n")
    print(json.dumps(row), flush=True)
    return row


LATE = "the generator was late, so this says nothing about the system"


def broken(r: dict) -> list[str]:
    """Which limits of the plan this run broke."""
    out = []
    if r["generator_late_ms"]["p99"] >= 50:
        out.append(LATE)
    for kind in ("read", "send", "leak", "events"):
        if kind not in r:
            continue
        right = {"leak": "data_flow_held"}.get(kind, "ok")
        bad = sum(n for a, n in r[kind]["answers"].items() if a != right)
        if bad > r[kind]["requests"] * 0.001:
            out.append(f"{kind}: {bad} of {r[kind]['requests']} failed")
        if r[kind]["p99_ms"] > (limit := 1000 if kind == "events" else 250):
            out.append(f"{kind}: p99 {r[kind]['p99_ms']} ms, limit {limit}")
    if r["leaks_that_left"]:
        out.append(f"{r['leaks_that_left']} leaks arrived")
    if not r["record_whole"]:
        out.append("the destination's record is not whole")
    return out


def measured(calls: float, events: float, **more: object) -> dict:
    """One run. If the generator was late it says nothing: it is kept as such and run again, at most twice.
    How fast the system was plays no part in that."""
    for left in (2, 1, 0):
        r = load.once(calls, events, SECONDS)
        if not left or LATE not in broken(r):
            return r
        keep({"calls_per_s": calls, "events_per_s": events, "passed": None, "broke": broken(r), "run_again": True, **more})
    raise AssertionError


def step(calls: float, events: float, times: int = 3, **more: object) -> bool:
    for _ in range(3):  # one hiccup of the load machine is not its limit
        alone = load.once(calls, events, 10, empty=True)
        own = max(alone[k]["p99_ms"] for k in ("read", "events") if k in alone)
        if own <= 50 and alone["generator_late_ms"]["p99"] <= 50:
            break
    if own > 50 or alone["generator_late_ms"]["p99"] > 50:
        keep({"calls_per_s": calls, "events_per_s": events, "passed": None, **more,
              "broke": [f"the generator alone needs {own} ms: this rate cannot be measured with it"]})
        return False
    load.once(calls, events, WARM)
    runs = [measured(calls, events, **more) for _ in range(times)]
    p99 = {k: [r[k]["p99_ms"] for r in runs] for k in ("read", "send", "events") if k in runs[0]}
    spread = {k: round((max(v) - min(v)) / statistics.median(v), 2) for k, v in p99.items()}
    why = sorted({w for r in runs for w in broken(r)})
    # None: neither passed nor failed
    keep({"calls_per_s": calls, "events_per_s": events, "passed": None if LATE in why else not why, "broke": why, "p99_ms": p99,
          "spread": spread, "unstable": any(s > 0.2 for s in spread.values()),
          "generator_alone_p99_ms": own, "late_ms": [r["generator_late_ms"]["p99"] for r in runs], **more})
    return not why


def steps() -> None:
    """Again with 1,000, 10,000 and 100,000 agents declared: a lab each, with LAB_AGENTS."""
    best = {}
    for name, rates, pair in (("calls", CALLS, lambda r: (r, 0)), ("events", EVENTS, lambda r: (0, r)),
                              ("both", tuple(zip(CALLS, (*EVENTS, 10000), strict=False)), lambda r: r)):
        for rate in rates:
            if not step(*pair(rate), part=name):
                break  # a higher rate cannot pass if this one does not
            best[name] = rate
    keep({"highest_that_passed": best, "agents_declared": lab.AGENTS, "machines": fleet.inventory()["kind"]})


def check(calls: float, events: float) -> None:
    failures.write_unsafe()
    try:
        for _ in range(3):
            for path, name in (("/src", "with"), ("/lab/.run/src-unsafe", "without")):
                failures.use(path)
                step(calls, events, times=1, commit_check=name)
    finally:
        failures.use("/src")


def health() -> dict:
    """What must not creep up."""
    def numbers(m: fleet.Machine) -> dict:
        disk = m.sh("df -k --output=used /pgdata 2>/dev/null | tail -1 || df -k /pgdata | awk 'NR==2{print $3}'",
                    check=False).strip()
        names = [s for s in fleet.PLACES[m.name] if not s.startswith("etcd")]
        # what the processes themselves hold; the file cache fills any memory there is
        rss = {s: int(m.compose("exec", "-T", s, "sh", "-c",
                                "cat /proc/[0-9]*/status 2>/dev/null | awk '/^RssAnon/{s+=$2} END{print s}'",
                                check=False).strip() or 0) // 1024 for s in names}
        return {"memory_mb": rss, "database_disk_mb": int(disk or 0) // 1024}
    machines = [m for m in fleet.PLACES if m != "support"]
    found = dict(zip(machines, fleet.everywhere(numbers, machines), strict=True))
    connections = lab.compose("exec", "-T", failures.lead(), "psql", "-U", "postgres", "-Atc",
                              "SELECT count(*) FROM pg_stat_activity WHERE usename = 'yukti'").strip()
    return {**found, "connections": int(connections)}


def ledgers_whole() -> bool:
    return all("chain intact" in lab.compose(
        "exec", "-T", f"yukti-{c}", "python", "-m", "yukti.cli", "verify-evidence", f"/state/ledger-{c}.jsonl",
        check=False) for c in "abc")


def long(calls: float, events: float, hours: float) -> None:
    start, every, n, bad, failed = time.time(), hours * 3600 / 8, 0, 0, False
    rows = [keep({"hour": 0, **health()})]
    while time.time() - start < hours * 3600:
        r = load.once(calls, events, min(300, every / 2))
        why = broken(r)
        bad += bool(why)
        keep({"minute": round((time.time() - start) / 60), "broke": why, "p99_ms": {
            k: r[k]["p99_ms"] for k in ("read", "send", "events") if k in r}})
        if (time.time() - start) // every > n:
            n += 1
            if n == 4:
                failed = not keep({"failover": failures.one(failures.primary_killed)})["failover"]["passed"]
            c = random.choice("abc")
            m = fleet.Machine(fleet.WHERE[f"yukti-{c}"])
            m.compose("up", "-d", "--no-build", "--no-deps", "--force-recreate", f"yukti-{c}")
            failures.judging(c)
            rows.append(keep({"hour": round((time.time() - start) / 3600, 2), "replaced": c, **health()}))
    # compared from the second on: the first is before the caches filled
    grew = [f"{m} {s}: {rows[1][m]['memory_mb'][s]} to {now} MB" for m in fleet.PLACES if m != "support"
            for s, now in rows[-1][m]["memory_mb"].items()
            if now > rows[1][m]["memory_mb"][s] * 1.2 + 20 and not s.startswith("yukti-")]
    # a copy was replaced now and then, so its memory is compared with the largest earlier
    grew += [f"{m} {s}: {rows[-1][m]['memory_mb'][s]} MB is the most so far" for m in HOSTS
             for s in rows[-1][m]["memory_mb"] if s.startswith("yukti-") and rows[-1][m]["memory_mb"][s]
             > 1.2 * max(r[m]["memory_mb"][s] for r in rows[1:-1]) + 20]
    if rows[-1]["connections"] > rows[1]["connections"] + 2:
        grew.append(f"connections: {rows[1]['connections']} to {rows[-1]['connections']}")
    whole = ledgers_whole()
    keep({"passed": not (bad or grew or failed or not whole), "runs_that_broke_a_limit": bad, "grew": grew,
          "failover_passed": not failed, "ledgers_whole": whole, "first": rows[0], "last": rows[-1]})
    if bad or grew or failed or not whole:
        raise SystemExit("the long run did not pass")


def main() -> None:
    what, *nums = sys.argv[1:]
    try:
        {"steps": steps, "check": check, "long": long}[what](*map(float, nums))
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"a machine stopped answering: {exc}") from exc
    print(OUT)


if __name__ == "__main__":
    main()
