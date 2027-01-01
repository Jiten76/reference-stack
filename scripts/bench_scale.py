"""Run the gateway benchmark at several pool sizes and record what every container used.

For each pool size: restart the gateway with GATEWAY_PROCESSES set, wait until every
worker is up, run gateway/bench.py inside the stack, and sample `docker stats` (CPU and
memory of every container, about once a second) for the whole run. The samples taken
while a workload ran are attached to that workload's result, so the report shows where
the CPU went: gateway, upstream, MinIO, Yukti, Keycloak, or the benchmark client.

Usage (repo root, stack up): python3 scripts/bench_scale.py [sizes] [calls] [concurrency] [client processes]
  defaults: "1,2,4" 6000 32 4
Writes results/local/bench-scale-<UTC stamp>/ (one JSON per size and summary.json).
Leaves the gateway running with the compose default afterwards.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(HERE)
SIZES = [int(x) for x in (sys.argv[1] if len(sys.argv) > 1 else "1,2,4").split(",")]
CALLS = sys.argv[2] if len(sys.argv) > 2 else "6000"
CONC = sys.argv[3] if len(sys.argv) > 3 else "32"
CLIENTS = sys.argv[4] if len(sys.argv) > 4 else "4"
STAMP = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
OUT = os.path.join("results", "local", f"bench-scale-{STAMP}")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def healthz() -> dict | None:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8090/healthz", timeout=3) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)
    except Exception:
        return None


def mib(s: str) -> float:
    m = re.match(r"([\d.]+)\s*([KMG]i?B|B)", s.strip())
    if not m:
        return float("nan")
    return float(m.group(1)) * {"B": 1 / 2**20, "KiB": 1 / 1024, "kB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}.get(m.group(2), 1)


class Sampler:
    """`docker stats` in streaming mode; every line stamped with the time it arrived."""

    def __init__(self) -> None:
        self.samples: list[tuple[float, str, float, float]] = []
        self.proc = subprocess.Popen(["docker", "stats", "--format", "{{json .}}"], stdout=subprocess.PIPE, text=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout
        for raw in self.proc.stdout:
            line = ANSI.sub("", raw).strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
                self.samples.append((time.time(), d["Name"], float(d["CPUPerc"].rstrip("%")), mib(d["MemUsage"].split("/")[0])))
            except Exception:
                continue

    def stop(self) -> None:
        self.proc.terminate()
        self.proc.wait(timeout=10)

    def window(self, t0: float, t1: float) -> dict[str, dict[str, float]]:
        by: dict[str, list[tuple[float, float]]] = {}
        for t, name, cpu, mem in self.samples:
            if t0 <= t <= t1:
                by.setdefault(name, []).append((cpu, mem))
        out = {}
        for name, v in sorted(by.items()):
            cpus = [c for c, _ in v]
            out[name.replace("refstack-", "")] = {
                "cpu_pct_mean": round(sum(cpus) / len(cpus), 1), "cpu_pct_max": round(max(cpus), 1),
                "mem_mib_max": round(max(m for _, m in v), 1), "samples": len(v)}
        return out


def up(n: int) -> None:
    # one agent makes all calls here, and its own limit is not what is measured
    env = {**os.environ, "GATEWAY_PROCESSES": str(n), "GATEWAY_AGENT_CALLS_PER_MIN": "1000000000"}
    subprocess.run(["docker", "compose", "up", "-d", "--wait", "--no-deps", "gateway"], env=env, check=True,
                   stdout=subprocess.DEVNULL)
    end = time.time() + 60
    while time.time() < end:
        h = healthz()
        if h and h.get("ok") and h.get("processes") == n:
            return
        time.sleep(0.5)
    raise SystemExit(f"gateway pool of {n} did not come up whole: {healthz()}")


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    os.environ.setdefault("GATEWAY_RUN", f"bench-{STAMP}")
    summary = []
    for n in SIZES:
        up(n)
        sampler = Sampler()
        time.sleep(2)
        p = subprocess.run(["docker", "compose", "--profile", "bench", "run", "--rm", "-T", "--no-deps", "bench",
                            CALLS, CONC, CLIENTS], capture_output=True, text=True)
        time.sleep(1)
        sampler.stop()
        if p.returncode != 0:
            raise SystemExit(f"bench at {n} processes failed: {p.stderr[-800:]}")
        doc = json.loads(p.stdout)
        for r in doc["results"]:
            r["containers"] = sampler.window(r["started_epoch"], r["ended_epoch"])
        doc["pool_size"] = n
        with open(os.path.join(OUT, f"processes-{n}.json"), "w") as f:
            json.dump(doc, f, indent=2)
            f.write("\n")
        for r in doc["results"]:
            gw = r["containers"].get("gateway-1", {})
            summary.append({"processes": n, "workload": r["workload"], "calls_per_s": r["calls_per_s"],
                            "p50_ms": r["latency_ms"]["p50"], "p99_ms": r["latency_ms"]["p99"],
                            "gateway_cpu_pct_mean": gw.get("cpu_pct_mean"), "gateway_mem_mib_max": gw.get("mem_mib_max"),
                            "busiest_other": max(((k, v["cpu_pct_mean"]) for k, v in r["containers"].items()
                                                  if k != "gateway-1"), key=lambda kv: kv[1], default=None),
                            "calls_by_worker": r["calls_by_worker"], "client_may_be_the_limit": r["client_may_be_the_limit"],
                            "checks_ok": all(c["ok"] for c in r["checks"].values())})
        print(json.dumps(summary[-2:]), flush=True)
    subprocess.run(["docker", "compose", "up", "-d", "--wait", "--no-deps", "gateway"], check=True, stdout=subprocess.DEVNULL)
    out = {"what": "gateway pool benchmark at several sizes (lab figure, one machine, every component on it)",
           "stamp": STAMP, "calls": int(CALLS), "concurrency": int(CONC), "client_processes": int(CLIENTS),
           "summary": summary, "all_checks_ok": all(s["checks_ok"] for s in summary)}
    with open(os.path.join(OUT, "summary.json"), "w") as f:
        json.dump(out, f, indent=2)
        f.write("\n")
    print(f"report: {OUT}")


if __name__ == "__main__":
    main()
