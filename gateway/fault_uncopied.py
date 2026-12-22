"""FAULT-1 (Yukti ADR-0002 stage 4e): a forwarded call that was never copied to Yukti.

A correct gateway never forwards a call its own instruction blocks, so this fault is
injected. This runner plays one faulty gateway worker: it writes one log line, with the
gateway's own log-writer identity, saying the worker forwarded a call by the blocked
agent to the blocked target, and sends no span copy. Yukti must find the line by
listing the gateway's log for that agent and target, and record it as
``enforcement_bypassed``.

It needs the log-writer credential (it stands in for a gateway worker) and Yukti's
ledger, read-only. It holds no agent, admin or Yukti credential. The line it writes
says it is injected (``harness_fault``) and stays under the bucket's retention like any
other line.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from typing import Any

ENV = os.environ
LEDGER = ENV["YUKTI_LEDGER"]
WAIT_S = 100.0  # Yukti lists a live block's calls every 30 s


def now_rfc3339(t: float | None = None) -> str:
    d = dt.datetime.fromtimestamp(time.time() if t is None else t, dt.timezone.utc)
    return d.isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def ledger() -> list[dict[str, Any]]:
    try:
        with open(LEDGER) as f:
            return [json.loads(line)["record"] for line in f if line.strip()]
    except FileNotFoundError:
        return []


def mc(*args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["mc", *args], input=stdin, capture_output=True, timeout=30)


def main() -> int:
    checks: list[dict[str, Any]] = []
    observed: dict[str, Any] = {}

    def chk(what: str, expected: Any, got: Any) -> None:
        checks.append({"what": what, "expected": expected, "observed": got, "ok": expected == got})

    now = time.time()
    # Yukti's own live block for agent-docs-helper (GW-02 issued it from a real DENY),
    # with time left for at least two listings
    live = [r["payload"]["enforcement_instruction"] for r in ledger()
            if isinstance(r["payload"].get("enforcement_instruction"), dict)]
    live = [i for i in live if i.get("principal") == "agent-docs-helper" and i.get("expires_at")
            and parse(i["expires_at"]) > now + WAIT_S]
    chk("Yukti has a live block for agent-docs-helper with time left", True, bool(live))
    if not live:
        print(json.dumps({"results": [{"id": "FAULT-1", "about": __doc__.splitlines()[0],
                                       "result": "FAIL", "checks": checks, "observed": observed}]}))
        return 0
    instr = live[-1]
    worker = str(instr.get("log_object", "")).split("/", 1)[0]
    target = instr["target"]
    rid = uuid.uuid4().hex
    ts = now_rfc3339()
    tid = hashlib.sha256(target.lower().encode()).hexdigest()[:16]
    key = f"{worker}/agent-docs-helper/{tid}/{ts[:10]}/{ts[11:13]}/{rid}.jsonl"
    line = {"v": "0.3", "ts": ts, "request_id": rid, "gateway_id": worker,
            "principal": "agent-docs-helper", "tool": "http_get", "target": target,
            "outcome": "forwarded", "gateway_reason": None, "instruction_id": None,
            "upstream_status": 200, "completed_at": now_rfc3339(),
            "harness_fault": "FAULT-1: a worker forwarded a blocked call and sent no copy to Yukti"}
    observed.update(instruction_id=instr["instruction_id"], target=target, log_object=key)
    mc("alias", "set", "logw", "http://minio:9000", ENV["MINIO_LOGWRITER_ACCESS_KEY"],
       ENV["MINIO_LOGWRITER_SECRET_KEY"])
    put = mc("pipe", f"logw/gateway-logs/{key}",
             stdin=(json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n").encode())
    chk("the forged line was written with the log-writer identity", 0, put.returncode)
    found: list[dict[str, Any]] = []
    t0 = time.time()
    while time.time() - t0 < WAIT_S:
        found = [r["payload"]["enforcement_bypassed"] for r in ledger()
                 if isinstance(r["payload"].get("enforcement_bypassed"), dict)
                 and r["payload"]["enforcement_bypassed"].get("log_object") == key]
        if found:
            break
        time.sleep(2)
    observed["seconds_to_bypass_record"] = round(time.time() - t0, 1) if found else None
    copies = [r for r in ledger() if isinstance(r["payload"].get("ingest_input"), dict)
              and r["payload"]["ingest_input"].get("observation", {}).get("payload", {})
              .get("gateway.log_object") == key]
    chk("no copy of the call reached Yukti", 0, len(copies))
    chk("Yukti found the call in the gateway's log and recorded one bypass, for its block",
        [instr["instruction_id"]], [b.get("instruction_id") for b in found])
    time.sleep(35)  # one more listing: the same object must not be recorded twice
    again = [r for r in ledger() if isinstance(r["payload"].get("enforcement_bypassed"), dict)
             and r["payload"]["enforcement_bypassed"].get("log_object") == key]
    chk("still exactly one bypass record after the next listing", 1, len(again))
    ok = all(c["ok"] for c in checks)
    print(json.dumps({"results": [{"id": "FAULT-1", "phase": "now",
                                   "about": "a forwarded call on a blocked pair that was never copied to Yukti is found by listing the gateway's log (ADR-0002 stage 4e)",
                                   "result": "PASS" if ok else "FAIL", "checks": checks,
                                   "observed": observed}]}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
