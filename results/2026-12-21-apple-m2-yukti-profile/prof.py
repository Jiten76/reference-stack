import cProfile, json, os, pstats, time, uuid, io
os.environ.update({"YUKTI_INGEST_TOKENS": "reference-gateway=tok-gw", "YUKTI_OPERATOR_TOKENS": "op=tok-op",
                   "YUKTI_MODE": "dataflow", "YUKTI_EVIDENCE_PATH": "/tmp/prof-ledger.jsonl"})
from fastapi.testclient import TestClient
from yukti.core.policy.base import Decision
from yukti.serve.api import create_app
app = create_app(run_simulator=False, unbound_agent_decision=Decision.GATE)
def span(i):
    rid = uuid.uuid4().hex
    attrs = {"gen_ai.tool.name": "read_note", "action": "tool_call", "capability": "file_read", "target": "notes.app.internal",
             "gateway.request_id": rid, "gateway.id": "gw-r01-a", "gateway.log_object": f"gw-r01-a/2026-12-21/19/{rid}.jsonl",
             "gateway.outcome": "forwarded", "gen_ai.agent.name": "agent-docs-helper", "authenticated_principal": "agent-docs-helper"}
    t = time.time_ns()
    return {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "reference-gateway"}}]},
            "scopeSpans": [{"scope": {"name": "reference-gateway", "version": "0.2.2"}, "spans": [{"traceId": rid, "spanId": rid[:16],
            "name": "gen_ai.execute_tool", "kind": 3, "startTimeUnixNano": str(t), "endTimeUnixNano": str(t),
            "attributes": [{"key": k, "value": {"stringValue": v}} for k, v in attrs.items()]}]}]}]}
H = {"Authorization": "Bearer tok-gw"}
with TestClient(app) as c:
    for i in range(200):  # warm up
        assert c.post("/v1/traces", json=span(i), headers=H).status_code < 300
    N = 3000
    bodies = [span(i) for i in range(N)]
    pr = cProfile.Profile()
    w0, c0 = time.perf_counter(), time.process_time()
    pr.enable()
    for b in bodies:
        c.post("/v1/traces", json=b, headers=H)
    pr.disable()
    w, cpu = time.perf_counter() - w0, time.process_time() - c0
    print(f"{N} spans: wall {w*1000/N:.2f} ms/span, cpu {cpu*1000/N:.2f} ms/span (includes the test client)")
    s = io.StringIO(); pstats.Stats(pr, stream=s).sort_stats("cumulative").print_stats(45); print(s.getvalue()[:9000])
    s = io.StringIO(); pstats.Stats(pr, stream=s).sort_stats("tottime").print_stats(25); print(s.getvalue()[:6000])
    print("ledger lines:", sum(1 for _ in open("/tmp/prof-ledger.jsonl")))
