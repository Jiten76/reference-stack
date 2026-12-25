"""Open-loop load on the running lab, with leaks mixed in and containers killed half way.

    YUKTI_SRC=... python prodlab/load.py [calls_per_s] [events_per_s] [seconds] [--kill]
    python prodlab/load.py 2000 5000 20 --empty    # the generator's own limit

Requests are started on a clock, whether or not earlier ones have come back, so a slow
server shows up as latency and missed starts instead of quietly lowering the rate. How late
each start was is measured: a late generator makes the server look faster than it is.
On a laptop generator, gateways, Yukti and storage share one machine: the figures describe
that machine, not a deployment.
"""
from __future__ import annotations

import asyncio
import json
import math
import multiprocessing as mp
import os
import statistics
import sys
import time
import uuid
from pathlib import Path

import httpx

import lab

BATCH = 50
WORKERS = int(os.environ.get("LOAD_WORKERS") or min(os.cpu_count() or 4, 8))
EMPTY = 18999


class Nothing(asyncio.Protocol):
    """Answers every request at once with what a good server would say."""

    def connection_made(self, transport) -> None:  # noqa: ANN001
        self.out, self.buf = transport, b""

    def data_received(self, data: bytes) -> None:
        self.buf += data
        while (end := self.buf.find(b"\r\n\r\n")) >= 0:
            head = self.buf[:end].lower()
            size = int(head.split(b"content-length:")[1].split(b"\r\n")[0]) if b"content-length:" in head else 0
            if len(self.buf) < end + 4 + size:
                return
            self.buf = self.buf[end + 4 + size:]
            say = EVENTS_OK if b"/v1/traces" in head else CALL_OK
            self.out.write(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: %d\r\n\r\n" % len(say) + say)


CALL_OK = b'{"jsonrpc":"2.0","id":1,"result":{"_meta":{"gateway/reason":null}}}'
EVENTS_OK = json.dumps({"results": [{"decision": "ALLOW"}] * BATCH}).encode()


def nothing(ready) -> None:  # noqa: ANN001
    async def serve() -> None:
        server = await asyncio.get_running_loop().create_server(Nothing, "127.0.0.1", EMPTY)
        ready.set()
        await server.serve_forever()
    asyncio.run(serve())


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
                run: str, empty: bool) -> list[tuple]:
    gws = [f"http://127.0.0.1:{EMPTY}"] * 2 if empty else [lab.GW[x] for x in "ab"]
    yuktis = [f"http://127.0.0.1:{EMPTY}"] * 3 if empty else [lab.YUKTI[x] for x in "abc"]
    keys = lab.Keys()
    # calls use agents 400..599 and events 600..999; the functional tests use lower ones
    names = [f"agent-{i}" for i in range(400, 600) if i % workers == worker]
    heads = {n: {"Authorization": f"Bearer {keys.token(n)}"} for n in names}
    feeders = [f"agent-{i}" for i in range(600, 1000) if i % workers == worker]
    relay = lab.RELAY
    out: list[tuple] = []
    limits = httpx.Limits(max_connections=400, max_keepalive_connections=400)
    async with httpx.AsyncClient(timeout=8, limits=limits) as http:

        async def call(i: int) -> None:
            name = names[i % len(names)]
            gw = gws[i % 2]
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
                r = await http.post(yuktis[(i + worker) % 3] + "/v1/traces", headers=relay,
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
                out.append(("late", "", max(0.0, time.time() - due)))
                task = asyncio.create_task(what(i))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                i += 1
            await asyncio.gather(*tasks)

        await asyncio.gather(clock(calls / workers, call), clock(events / BATCH / workers, feed))
    return out


def work(args: tuple) -> list[tuple]:
    return asyncio.run(drive(*args))


def at(values: list[float], share: float) -> float:
    """The value that this share of all requests did not exceed, in milliseconds."""
    return round(values[max(0, math.ceil(len(values) * share) - 1)] * 1000, 1)


def once(calls: float, events: float, seconds: float, *, kill: bool = False, empty: bool = False) -> dict:
    run = uuid.uuid4().hex[:8]
    if not empty:
        lab.healthy()
        keys = lab.Keys()
        for i in range(400, 600, 10):  # these agents hold customer data, on both gateways
            for gw in lab.GW:
                assert lab.Agent(keys, f"agent-{i}").call("read_customer", gw, id="7")["reason"] is None
    ctx = mp.get_context("spawn")
    with ctx.Manager() as shared, ctx.Pool(WORKERS) as pool:
        target = None
        if empty:
            ready = shared.Event()
            target = ctx.Process(target=nothing, args=(ready,), daemon=True)
            target.start()
            ready.wait(20)
        pool.map(time.sleep, [0.2] * WORKERS)  # every worker has started
        start = time.time() + 1.5
        job = pool.map_async(work, [(w, WORKERS, calls, events, start, seconds, run, empty) for w in range(WORKERS)])
        if kill:
            time.sleep(max(0.0, start + seconds / 3 - time.time()))
            lab.compose("kill", "-s", "KILL", "yukti-a", "gateway-b")
            time.sleep(3)
            lab.compose("start", "yukti-a", "gateway-b")
        rows = [r for part in job.get(seconds + 90) for r in part]
        if target:
            target.terminate()
    late = sorted(r[2] for r in rows if r[0] == "late")
    result: dict = {"asked": {"calls_per_s": calls, "events_per_s": events, "seconds": seconds, "killed": kill,
                              "empty_target": empty, "workers": WORKERS},
                    "generator_late_ms": {"p99": at(late, 0.99), "max": at(late, 1)}}
    for kind in ("read", "send", "leak", "events"):
        mine = [r for r in rows if r[0] == kind]
        if not mine:
            continue
        said: dict[str, int] = {}
        for r in mine:
            said[r[1]] = said.get(r[1], 0) + 1
        t = sorted(r[2] for r in mine)
        result[kind] = {"requests": len(mine), "answers": said, "p50_ms": round(statistics.median(t) * 1000, 1),
                        "p99_ms": at(t, 0.99), "max_ms": at(t, 1)}
    if not empty:
        lab.healthy()
        result["leaks_that_left"] = lab.arrived(f"{run}-leak")
        result["sends_that_left"] = lab.arrived(f"{run}-send")
        # the record that shows no leak must show what did leave
        sent = result.get("send", {"answers": {}})["answers"].get("ok", 0)
        result["record_whole"] = result["sends_that_left"] >= sent
    (Path(__file__).parent / ".run" / f"load-{run}.json").write_text(json.dumps(result))
    return result


def main() -> None:
    nums = [float(x) for x in sys.argv[1:] if x[0] != "-"]
    print(json.dumps(once(*(nums + [500, 2500, 30][len(nums):])[:3], kill="--kill" in sys.argv,
                          empty="--empty" in sys.argv), indent=1))


if __name__ == "__main__":
    main()
