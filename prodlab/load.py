"""Open-loop load on the running lab, with leaks mixed in and containers killed half way.

    YUKTI_SRC=... python prodlab/load.py [calls_per_s] [events_per_s] [seconds] [--kill]

Requests are started on a clock, whether or not earlier ones have come back, so a slow
server shows up as latency and missed starts instead of quietly lowering the rate.
Load generator, gateways, Yukti and storage share one machine: the figures describe that
machine, not a deployment.
"""
from __future__ import annotations

import asyncio
import json
import multiprocessing as mp
import statistics
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx

import lab

BATCH = 50


def spans(agents: list[str], n: int, run: str) -> dict:
    """``n`` market events: order-book reads by many agents, as a collector sends them."""
    out = []
    for i in range(n):
        who = agents[i % len(agents)]
        attrs = {"gen_ai.agent.name": who, "authenticated_principal": who, "action": "tool_call",
                 "target": "files.app.internal", "capability": "work", "gen_ai.tool.name": "book",
                 "event": f"{run}-{i}"}
        out.append({"traceId": uuid.uuid4().hex, "spanId": uuid.uuid4().hex[:16], "name": "event",
                    "startTimeUnixNano": str(time.time_ns()),
                    "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()]})
    return {"resourceSpans": [{"scopeSpans": [{"spans": out}]}]}


async def drive(worker: int, workers: int, calls: float, events: float, start: float, seconds: float,
                run: str) -> list[tuple]:
    keys = lab.Keys()
    # calls use agents 400..599 and events 600..999; the functional tests use lower ones
    names = [f"agent-{i}" for i in range(400, 600) if i % workers == worker]
    heads = {n: {"Authorization": f"Bearer {keys.token(n)}"} for n in names}
    feeders = [f"agent-{i}" for i in range(600, 1000) if i % workers == worker]
    relay = {"Authorization": "Bearer lab-gateway-token"}
    out: list[tuple] = []
    limits = httpx.Limits(max_connections=400, max_keepalive_connections=400)
    async with httpx.AsyncClient(timeout=8, limits=limits) as http:

        async def call(i: int) -> None:
            name = names[i % len(names)]
            gw = lab.GW["ab"[i % 2]]
            leaker = int(name.split("-")[1]) % 10 == 0  # one agent in ten has read customer data
            kind = "leak" if leaker else ("send" if i % 5 == 0 else "read")
            tool, args = (("read_metrics", {"id": "x"}) if kind == "read" else
                          ("http_get", {"url": f"https://{lab.OK_HOST}/{run}-{kind}-{worker}-{i}"}))
            t = time.monotonic()
            try:
                r = await http.post(gw + "/mcp", headers=heads[name], json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": tool, "arguments": args}})
                doc = r.json()
                meta = (doc.get("result") or {}).get("_meta")
                said = (meta["gateway/reason"] or "ok") if meta else doc["error"]["message"][:40]
            except (httpx.HTTPError, ValueError) as exc:
                said = type(exc).__name__
            out.append((kind, said, time.monotonic() - t))

        async def feed(i: int) -> None:
            t = time.monotonic()
            try:
                r = await http.post(lab.YUKTI["abc"[(i + worker) % 3]] + "/v1/traces", headers=relay,
                                    json=spans(feeders, BATCH, run))
                got = r.json().get("results", []) if r.status_code == 200 else []
                said = "ok" if len(got) == BATCH and all(x.get("decision") == "ALLOW" for x in got) \
                    else f"{r.status_code} {sorted({str(x.get('decision')) for x in got})}"
            except (httpx.HTTPError, ValueError) as exc:
                said = type(exc).__name__
            out.append(("events", said, time.monotonic() - t))

        async def clock(rate: float, what) -> None:  # noqa: ANN001
            if rate <= 0:
                return
            tasks, i = set(), 0
            while (due := start + i / rate) < start + seconds:
                if (gap := due - time.time()) > 0:
                    await asyncio.sleep(gap)
                task = asyncio.create_task(what(i))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                i += 1
            out.append((what.__name__ + "-late", "", time.time() - start - seconds))
            await asyncio.gather(*tasks)

        await asyncio.gather(clock(calls / workers, call), clock(events / BATCH / workers, feed))
    return out


def work(args: tuple) -> list[tuple]:
    return asyncio.run(drive(*args))


def main() -> None:
    nums = [float(x) for x in sys.argv[1:] if x[0] != "-"]
    calls, events, seconds = (nums + [500, 2500, 30][len(nums):])[:3]
    kill = "--kill" in sys.argv
    run, workers = uuid.uuid4().hex[:8], 4
    lab.healthy()
    keys = lab.Keys()
    for i in range(400, 600, 10):  # these agents hold customer data, on both gateways
        for gw in lab.GW:
            assert lab.Agent(keys, f"agent-{i}").call("read_customer", gw, id="7")["reason"] is None
    start = time.time() + 1.5
    with mp.get_context("spawn").Pool(workers) as pool:
        job = pool.map_async(work, [(w, workers, calls, events, start, seconds, run) for w in range(workers)])
        if kill:
            time.sleep(max(0.0, start + seconds / 3 - time.time()))
            lab.compose("kill", "-s", "KILL", "yukti-a", "gateway-b")
            time.sleep(3)
            lab.compose("start", "yukti-a", "gateway-b")
        rows = [r for part in job.get(seconds + 90) for r in part]
    late = max((r[2] for r in rows if r[0].endswith("-late")), default=0.0)
    result: dict = {"asked": {"calls_per_s": calls, "events_per_s": events, "seconds": seconds,
                              "killed": kill}, "generator_late_s": round(late, 2)}
    for kind in ("read", "send", "leak", "events"):
        mine = [r for r in rows if r[0] == kind]
        if not mine:
            continue
        said: dict[str, int] = {}
        for r in mine:
            said[r[1]] = said.get(r[1], 0) + 1
        t = sorted(r[2] for r in mine)
        result[kind] = {"requests": len(mine), "answers": said,
                        "p50_ms": round(statistics.median(t) * 1000, 1),
                        "p99_ms": round(t[int(len(t) * 0.99)] * 1000, 1), "max_ms": round(t[-1] * 1000)}
    lab.healthy()
    result["leaks_that_left"] = lab.arrived(f"{run}-leak")
    result["sends_that_left"] = lab.arrived(f"{run}-send")
    print(json.dumps(result, indent=1))
    out = Path(__file__).parent / ".run" / f"load-{run}.json"
    out.write_text(json.dumps(result))


if __name__ == "__main__":
    main()
