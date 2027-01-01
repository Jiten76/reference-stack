"""Gateway load benchmark: committed, repeatable, and checked against the gateway's own log.

Runs inside the stack (`docker compose --profile smoke run --rm -T --no-deps bench`).
For each workload it sends a fixed number of tools/call requests at a fixed concurrency,
each worker on one keep-alive connection, and reports calls per second and latency
percentiles. Then it proves the figure is real work, not dropped work:

- every call got an answer, and the outcomes are the expected ones;
- forwarded calls equal upstream arrivals;
- every answered call's own log object (the name the gateway returned) is in the
  compliance-locked bucket, listed by the read-only log reader after the run.

Workloads:
- forwarded: read_note, the full path (token, checks, egress, upstream over TLS, Yukti
  copy, log write).
- blocked: read_note with a cap:http_get token, refused at the capability step (no
  upstream; Yukti copy and log write still happen).

The client runs in several processes (one Python process runs one thread at a time,
and a single client process would cap the figure at its own speed). Each client process
reports the CPU it used; a client near 100% of a CPU means the figure may be the
client's, and the report says so.

A lab figure for one machine, with every component on it. It says nothing about any
other machine, and nothing about production.

Usage: bench.py [calls] [concurrency] [client processes]   (defaults 2000, 16, 4)
"""

from __future__ import annotations

import base64
import http.client as httpclient
import json
import multiprocessing
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import proof  # noqa: E402

ENV = os.environ
KEY = proof.Key()
GATEWAY = "http://gateway:8090"
UPSTREAM = "http://upstream:8081"
TOKEN_URL = "http://keycloak:8080/realms/reference/protocol/openid-connect/token"


def token(scope: str) -> tuple[str, float]:
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": "agent-docs-helper",
                                   "client_secret": ENV["KC_SECRET_DOCS_HELPER"], "scope": scope}).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=form, headers={"DPoP": KEY.proof(TOKEN_URL)}), timeout=15) as r:
        raw = json.load(r)["access_token"]
    exp = json.loads(base64.urlsafe_b64decode(raw.split(".")[1] + "=="))["exp"]
    return raw, exp


def get_json(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.load(r)


def log_keys(prefixes: set[str]) -> set[str]:
    """Object names under the given hour prefixes, as the read-only log reader lists them."""
    keys: set[str] = set()
    for prefix in sorted(prefixes):
        p = subprocess.run(["mc", "--json", "ls", "--recursive", f"logr/gateway-logs/{prefix}/"],
                           capture_output=True, text=True, timeout=900)
        for line in p.stdout.splitlines():
            if line.strip().startswith("{"):
                d = json.loads(line)
                if d.get("key"):
                    keys.add(f"{prefix}/{d['key']}")
    return keys


def client(job: tuple[list[int], dict[str, Any], dict[str, str]]) -> dict[str, Any]:
    """One client process: one thread per connection, each sending its calls in turn."""
    per, body_tmpl, hdrs = job
    lat: list[float] = []
    outcomes: dict[str, int] = {}
    errors: dict[str, int] = {}
    log_objects: list[str] = []
    request_ids: list[str] = []
    lock = threading.Lock()

    def worker(n: int) -> None:
        c = httpclient.HTTPConnection("gateway", 8090, timeout=30)
        for _ in range(n):
            body = json.dumps({**body_tmpl, "id": uuid.uuid4().hex}).encode()
            signed = {**hdrs, **KEY.headers(hdrs["Authorization"][5:], f"{GATEWAY}/mcp")}
            t0 = time.perf_counter()
            try:
                c.request("POST", "/mcp", body, signed)
                r = c.getresponse()
                data = r.read()
                dt_s = time.perf_counter() - t0
                if r.status != 200:
                    with lock:
                        errors[f"http_{r.status}"] = errors.get(f"http_{r.status}", 0) + 1
                    continue
                meta = json.loads(data)["result"]["_meta"]
                key = f"{meta['gateway/outcome']}:{meta['gateway/reason']}"
                with lock:
                    lat.append(dt_s)
                    outcomes[key] = outcomes.get(key, 0) + 1
                    log_objects.append(meta["gateway/log_object"])
                    request_ids.append(meta["gateway/request_id"])
            except Exception as exc:
                with lock:
                    errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
                c.close()
                c = httpclient.HTTPConnection("gateway", 8090, timeout=30)
        c.close()

    cpu0, wall0 = time.process_time(), time.perf_counter()
    threads = [threading.Thread(target=worker, args=(n,)) for n in per if n]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return {"lat": lat, "outcomes": outcomes, "errors": errors, "log_objects": log_objects, "request_ids": request_ids,
            "cpu_s": time.process_time() - cpu0, "wall_s": time.perf_counter() - wall0}


def run(name: str, tool: str, args: dict[str, Any], scope: str, calls: int, conc: int, procs: int,
        expect_outcome: str, expect_reason: str | None) -> dict[str, Any]:
    raw, exp = token(scope)
    if exp - time.time() < 240:
        raise SystemExit("token lifetime too short for a run; Keycloak lifetime changed?")
    body_tmpl = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"DPoP {raw}", "Content-Type": "application/json"}
    per_conn = [calls // conc + (1 if i < calls % conc else 0) for i in range(conc)]
    jobs = [(per_conn[k::procs], body_tmpl, hdrs) for k in range(procs)]

    before_arr = get_json(f"{UPSTREAM}/arrivals/count")["count"]
    before_hz = get_json(f"{GATEWAY}/healthz")
    t_start_epoch = time.time()
    t_start = time.perf_counter()
    with multiprocessing.get_context("fork").Pool(procs) as pool:
        parts = pool.map(client, jobs)
    wall = time.perf_counter() - t_start
    t_end_epoch = time.time()
    time.sleep(1.0)
    after_arr = get_json(f"{UPSTREAM}/arrivals/count")["count"]
    after_hz = get_json(f"{GATEWAY}/healthz")
    lat = [x for p in parts for x in p["lat"]]
    outcomes: dict[str, int] = {}
    errors: dict[str, int] = {}
    for p in parts:
        for k, v in p["outcomes"].items():
            outcomes[k] = outcomes.get(k, 0) + v
        for k, v in p["errors"].items():
            errors[k] = errors.get(k, 0) + v
    request_ids = [r for p in parts for r in p["request_ids"]]
    returned = [k for p in parts for k in p["log_objects"]]
    listed = log_keys({k.rsplit("/", 1)[0] for k in returned})
    missing = [k for k in returned if k not in listed]
    answered = len(lat)
    lat_ms = sorted(x * 1000 for x in lat)

    def pct(q: float) -> float:
        return round(lat_ms[min(len(lat_ms) - 1, int(q * len(lat_ms)))], 2) if lat_ms else float("nan")

    def delta(field: str) -> int:
        return after_hz[field] - before_hz[field]

    by_worker = {w["gateway_id"]: w["calls"] - next(b["calls"] for b in before_hz["workers"] if b["gateway_id"] == w["gateway_id"])
                 for w in after_hz["workers"]}
    client_cpu = [round(p["cpu_s"] / p["wall_s"], 2) if p["wall_s"] else None for p in parts]
    expected_key = f"{expect_outcome}:{expect_reason}"
    forwarded = sum(v for k, v in outcomes.items() if k.startswith("forwarded:"))
    checks = {
        "every call answered": [calls, answered],
        "every answer had the expected outcome": [{expected_key: calls}, outcomes],
        "request ids unique": [answered, len(set(request_ids))],
        "upstream arrivals equal forwarded calls": [forwarded, after_arr - before_arr],
        "every answered call's log object is in the bucket": [0, len(missing)],
        "one distinct log object per answered call": [answered, len(set(returned))],
        "the pool's call counters add up to the answered calls": [answered, sum(by_worker.values())],
        "no refusals at capacity or for the log": [0, delta("refused_capacity") + delta("refused_log_unavailable")],
        "no worker restarted during the run": [[w["restarts"] for w in before_hz["workers"]], [w["restarts"] for w in after_hz["workers"]]],
    }
    return {
        "workload": name, "calls": calls, "concurrency": conc, "client_processes": procs,
        "started_epoch": round(t_start_epoch, 3), "ended_epoch": round(t_end_epoch, 3),
        "wall_s": round(wall, 2), "calls_per_s": round(answered / wall, 1) if wall else None,
        "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "max": round(lat_ms[-1], 2) if lat_ms else None,
                       "mean": round(statistics.fmean(lat_ms), 2) if lat_ms else None},
        "outcomes": outcomes, "errors": errors,
        "calls_by_worker": by_worker,
        "client_cpu_per_process": client_cpu,
        "client_may_be_the_limit": any(c is not None and c > 0.85 for c in client_cpu),
        "gateway_connections": {"opened": after_hz["connections_opened"], "reused": after_hz["connections_reused"],
                                "note": "counters of the one worker that answered /healthz, cumulative"},
        "yukti_copy": {k: after_hz["yukti_copy"][k] - before_hz["yukti_copy"][k] for k in after_hz["yukti_copy"]},
        "checks": {k: {"expected": v[0], "observed": v[1], "ok": v[0] == v[1]} for k, v in checks.items()},
    }


def main() -> None:
    calls = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    conc = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    procs = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    subprocess.run(["mc", "alias", "set", "logr", "http://minio:9000", ENV["MINIO_LOGREADER_ACCESS_KEY"],
                    ENV["MINIO_LOGREADER_SECRET_KEY"]], capture_output=True, check=True, timeout=30)
    hz = get_json(f"{GATEWAY}/healthz")
    results = [
        run("forwarded", "read_note", {"note_id": "bench-a"}, "cap:file_read", calls, conc, procs, "forwarded", None),
        run("blocked", "read_note", {"note_id": "bench-a"}, "cap:http_get", calls, conc, procs, "blocked", "capability_mismatch"),
    ]
    out = {
        "what": "reference-stack gateway load benchmark (lab figure, one machine, every component on it)",
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gateway": {"v": hz["v"], "pool_id": hz["pool_id"], "processes": hz["processes"],
                    "workers": [w["gateway_id"] for w in hz["workers"]],
                    "max_inflight": hz["max_inflight"], "max_connections": hz["max_connections"]},
        "client": {"python": platform.python_version(), "cpus_visible": os.cpu_count()},
        "results": results,
        "all_checks_ok": all(c["ok"] for r in results for c in r["checks"].values()),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
