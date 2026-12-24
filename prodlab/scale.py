"""How the gateways' copy of the policy grows with the number of agents.

    PYTHONPATH=<yukti>/src <yukti>/.venv/bin/python prodlab/scale.py [agents ...]

One Yukti process, no network: declarations are put straight in the state file, then the
feed is asked for once in full and once for one change. One machine's figures.
"""
from __future__ import annotations

import json
import os
import resource
import sys
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

from yukti.core.policy.base import Decision
from yukti.serve.api import create_app
from yukti.serve.shared_state import SharedState


def one(n: int) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["YUKTI_STATE_PATH"] = f"{tmp}/state.db"
        os.environ["YUKTI_EVIDENCE_PATH"] = f"{tmp}/ledger.jsonl"
        names = [f"agent-{i}" for i in range(n)]

        def app():  # noqa: ANN202
            return create_app(run_simulator=False, unbound_agent_decision=Decision.GATE,
                              ingest_principals={"relay": "gw"}, operator_principals={"op": "op"},
                              relays={"gw": names})
        env = {"task": "t", "target_allowlist": ["files"], "egress_allowlist": ["ok.example"],
               "capability_grant": ["work"], "data_egress_grant": ["aggregate"], "tool_allowlist": ["x"]}
        with TestClient(app()) as http:
            http.post("/v1/envelopes", headers={"Authorization": "Bearer op"},
                      json={"agent": "agent-0", **env}).raise_for_status()
        db = SharedState(f"{tmp}/state.db")
        with db.transaction() as c:
            scope, digest, doc = c.execute("SELECT scope, digest, doc FROM envelopes").fetchone()
            c.executemany("INSERT OR IGNORE INTO envelopes VALUES (?,?,?,?,?,?,?)",
                          ((scope, a, digest, doc, "op", None, 1.0) for a in names))
        db.close()
        t = time.perf_counter()
        with TestClient(app()) as http:
            start = time.perf_counter() - t
            head = {"Authorization": "Bearer relay"}

            def ask(since: str) -> tuple[float, float, int, int, str]:
                """All pages: total and longest time, bytes, agents."""
                times, size, got, after, mark = [], 0, 0, "", ""
                while after is not None:
                    t = time.perf_counter()
                    r = http.get("/v1/flow-policy", headers=head,
                                 params={"since": since, "after": after, "limit": 1000})
                    r.raise_for_status()
                    times.append(time.perf_counter() - t)
                    doc = json.loads(r.content)
                    mark = mark or doc["as_of"]
                    size, got, after = size + len(r.content), got + len(doc["agents"]), doc["next"]
                return sum(times), max(times), size, got, mark
            full, longest, size, got, mark = ask("0")
            http.post("/v1/envelopes", headers={"Authorization": "Bearer op"},
                      json={"agent": "agent-7", **env, "task": "u"}).raise_for_status()
            delta, _, _, changed, _ = ask(mark)
        return {"agents": got, "start_s": round(start, 2), "full_copy_s": round(full, 2),
                "longest_page_ms": round(longest * 1000),
                "full_copy_mb": round(size / 1e6, 1), "one_change_ms": round(delta * 1000, 1), "changed": changed,
                "state_mb": round(Path(f"{tmp}/state.db").stat().st_size / 1e6, 1),
                "peak_memory_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1e6)}


for count in [int(x) for x in sys.argv[1:]] or [1000, 10000, 100000]:
    print(json.dumps(one(count)), flush=True)
