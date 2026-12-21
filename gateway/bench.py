"""Gateway load benchmark: committed, repeatable, and checked against the gateway's own log.

Runs inside the stack (`docker compose --profile smoke run --rm -T --no-deps bench`).
For each workload it sends a fixed number of tools/call requests at a fixed concurrency,
each worker on one keep-alive connection, and reports calls per second and latency
percentiles. Then it proves the figure is real work, not dropped work:

- every call got an answer, and the outcomes are the expected ones;
- forwarded calls equal upstream arrivals;
- the gateway wrote exactly one log object per answered call, counted in the
  compliance-locked bucket by the read-only log reader.

Workloads:
- forwarded: read_note, the full path (token, checks, egress, upstream over TLS, Yukti
  copy, log write).
- blocked: read_note with a cap:http_get token, refused at the capability step (no
  upstream; Yukti copy and log write still happen).

A lab figure for one machine, with every component on it. It says nothing about any
other machine, and nothing about production.

Usage: bench.py [calls] [concurrency]   (defaults 2000 and 16)
"""

from __future__ import annotations

import base64
import http.client as httpclient
import json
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

ENV = os.environ
GATEWAY = "http://gateway:8090"
UPSTREAM = "http://upstream:8081"
TOKEN_URL = "http://keycloak:8080/realms/reference/protocol/openid-connect/token"


def token(scope: str) -> tuple[str, float]:
    form = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": "agent-docs-helper",
                                   "client_secret": ENV["KC_SECRET_DOCS_HELPER"], "scope": scope}).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=form), timeout=15) as r:
        raw = json.load(r)["access_token"]
    exp = json.loads(base64.urlsafe_b64decode(raw.split(".")[1] + "=="))["exp"]
    return raw, exp


def get_json(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=15) as r:
        return json.load(r)


def log_objects(prefixes: set[str]) -> int:
    """Objects under the given hour prefixes, excluding probe objects, as the log reader sees them."""
    n = 0
    for prefix in sorted(prefixes):
        p = subprocess.run(["mc", "--json", "ls", "--recursive", f"logr/gateway-logs/{prefix}"],
                           capture_output=True, text=True, timeout=300)
        n += sum(1 for line in p.stdout.splitlines() if line.strip().startswith("{") and '"key"' in line)
    return n


def run(name: str, tool: str, args: dict[str, Any], scope: str, calls: int, conc: int,
        expect_outcome: str, expect_reason: str | None) -> dict[str, Any]:
    raw, exp = token(scope)
    if exp - time.time() < 240:
        raise SystemExit("token lifetime too short for a run; Keycloak lifetime changed?")
    body_tmpl = {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": tool, "arguments": args}}
    hdrs = {"Authorization": f"Bearer {raw}", "Content-Type": "application/json"}
    lat: list[float] = []
    outcomes: dict[str, int] = {}
    errors: dict[str, int] = {}
    hours: set[str] = set()
    request_ids: set[str] = set()
    lock = threading.Lock()
    per = [calls // conc + (1 if i < calls % conc else 0) for i in range(conc)]

    def worker(n: int) -> None:
        c = httpclient.HTTPConnection("gateway", 8090, timeout=30)
        for _ in range(n):
            body = json.dumps({**body_tmpl, "id": uuid.uuid4().hex}).encode()
            t0 = time.perf_counter()
            try:
                c.request("POST", "/mcp", body, hdrs)
                r = c.getresponse()
                data = r.read()
                dt_s = time.perf_counter() - t0
                if r.status not in (200,):
                    with lock:
                        errors[f"http_{r.status}"] = errors.get(f"http_{r.status}", 0) + 1
                    continue
                meta = json.loads(data)["result"]["_meta"]
                key = f"{meta['gateway/outcome']}:{meta['gateway/reason']}"
                with lock:
                    lat.append(dt_s)
                    outcomes[key] = outcomes.get(key, 0) + 1
                    hours.add(meta["gateway/log_object"].rsplit("/", 1)[0])
                    request_ids.add(meta["gateway/request_id"])
            except Exception as exc:
                with lock:
                    errors[type(exc).__name__] = errors.get(type(exc).__name__, 0) + 1
                c.close()
                c = httpclient.HTTPConnection("gateway", 8090, timeout=30)
        c.close()

    before_arr = get_json(f"{UPSTREAM}/arrivals/count")["count"]
    before_hz = get_json(f"{GATEWAY}/healthz")
    # count objects before, in the hour prefixes this run will touch (the current hour, and
    # the next if the run crosses it), so other runs' objects are excluded
    now_hours = {f"gw-r01-a/{time.strftime('%Y-%m-%d/%H', time.gmtime(t))}" for t in (time.time(), time.time() + 600)}
    before_objs = log_objects(now_hours)
    threads = [threading.Thread(target=worker, args=(n,)) for n in per if n]
    t_start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t_start
    time.sleep(1.0)
    after_arr = get_json(f"{UPSTREAM}/arrivals/count")["count"]
    after_hz = get_json(f"{GATEWAY}/healthz")
    after_objs = log_objects(now_hours | hours)
    answered = len(lat)
    lat_ms = sorted(x * 1000 for x in lat)

    def pct(p: float) -> float:
        return round(lat_ms[min(len(lat_ms) - 1, int(p * len(lat_ms)))], 2) if lat_ms else float("nan")

    expected_key = f"{expect_outcome}:{expect_reason}"
    forwarded = sum(v for k, v in outcomes.items() if k.startswith("forwarded:"))
    checks = {
        "every call answered": [calls, answered],
        "every answer had the expected outcome": [{expected_key: calls}, outcomes],
        "request ids unique": [answered, len(request_ids)],
        "upstream arrivals equal forwarded calls": [forwarded, after_arr - before_arr],
        "one log object per answered call": [answered, after_objs - before_objs],
        "no refusals at capacity or for the log": [0, (after_hz["refused_capacity"] - before_hz["refused_capacity"])
                                                   + (after_hz["refused_log_unavailable"] - before_hz["refused_log_unavailable"])],
    }
    return {
        "workload": name, "calls": calls, "concurrency": conc,
        "wall_s": round(wall, 2), "calls_per_s": round(answered / wall, 1) if wall else None,
        "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "max": round(lat_ms[-1], 2) if lat_ms else None,
                       "mean": round(statistics.fmean(lat_ms), 2) if lat_ms else None},
        "outcomes": outcomes, "errors": errors,
        "yukti_copy": {k: after_hz["yukti_copy"][k] - before_hz["yukti_copy"][k] for k in after_hz["yukti_copy"]},
        "checks": {k: {"expected": v[0], "observed": v[1], "ok": v[0] == v[1]} for k, v in checks.items()},
    }


def main() -> None:
    calls = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    conc = int(sys.argv[2]) if len(sys.argv) > 2 else 16
    subprocess.run(["mc", "alias", "set", "logr", "http://minio:9000", ENV["MINIO_LOGREADER_ACCESS_KEY"],
                    ENV["MINIO_LOGREADER_SECRET_KEY"]], capture_output=True, check=True, timeout=30)
    hz = get_json(f"{GATEWAY}/healthz")
    results = [
        run("forwarded", "read_note", {"note_id": "bench-a"}, "cap:file_read", calls, conc, "forwarded", None),
        run("blocked", "read_note", {"note_id": "bench-a"}, "cap:http_get", calls, conc, "blocked", "capability_mismatch"),
    ]
    out = {
        "what": "reference-stack gateway load benchmark (lab figure, one machine, every component on it)",
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "gateway": {"v": hz["v"], "gateway_id": hz["gateway_id"], "max_inflight": hz["max_inflight"],
                    "max_connections": hz["max_connections"]},
        "client": {"python": platform.python_version(), "cpus_visible": os.cpu_count()},
        "results": results,
        "all_checks_ok": all(c["ok"] for r in results for c in r["checks"].values()),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
