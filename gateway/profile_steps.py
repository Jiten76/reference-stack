"""Time each gateway step alone, inside the gateway container. Not part of the smoke run.

Usage (from the repo root): docker cp gateway/profile_steps.py refstack-gateway-1:/tmp/ &&
  docker compose exec -T gateway python -I /tmp/profile_steps.py <a cap:file_read token>
Writes log and probe objects to the locked bucket (one day of retention each).
"""
import os, sys, time, json, urllib.request, urllib.parse, importlib.util
os.environ["GATEWAY_STATE_DIR"] = "/tmp/prof"
os.environ.pop("GATEWAY_WORKER", None)  # profile in this process alone, not as a pool worker
spec = importlib.util.spec_from_file_location("gw", "/app/gateway.py"); gw = importlib.util.module_from_spec(spec); spec.loader.exec_module(gw)
tok = sys.argv[1]
def t(name, fn, n=200):
    w0, c0 = time.perf_counter(), time.process_time()
    for _ in range(n): fn()
    w, c = (time.perf_counter()-w0)/n*1000, (time.process_time()-c0)/n*1000
    print(f"{name:34} wall {w:7.2f} ms  cpu {c:6.2f} ms")
spec_t = gw.TOOLS["read_note"]
rec = {"v":gw.V,"ts":gw.now_rfc3339(),"request_id":"0"*32,"gateway_id":gw.GATEWAY_ID,"principal":"agent-docs-helper","token_jti":"x","capability":"file_read","tool":"read_note","target":"notes.app.internal","args_sha256":"0","outcome":"forwarded","gateway_reason":None,"anumati":None,"instruction_id":None,"upstream_status":200,"upstream_address":"x","completed_at":None,"yukti_copy":True}
t("verify_token (RS256)", lambda: gw.verify_token(tok))
t("resolve_egress (DNS)", lambda: gw.resolve_egress("notes.app.internal"))
_, addr = gw.resolve_egress("notes.app.internal")
def fresh(fn):
    def run():
        for stack in gw.CONNS.idle.values():
            for c, _ in stack: c.close()
        gw.CONNS.idle.clear()
        fn()
    return run
t("forward, new TLS connection each", fresh(lambda: gw.forward(spec_t, {"note_id":"p"}, "notes.app.internal", addr, "profile")), 100)
t("forward, reused connection", lambda: gw.forward(spec_t, {"note_id":"p"}, "notes.app.internal", addr, "profile"), 100)
def put():
    r = dict(rec); r["request_id"] = os.urandom(16).hex(); r["ts"] = gw.now_rfc3339(); gw.GLOG.write(r)
t("log write, new connection each", fresh(put), 100)
t("log write, reused connection", put, 100)
t("span copy to Yukti, new connection each", fresh(lambda: gw.span_copy(dict(rec, request_id=os.urandom(16).hex()), "tool_call")), 100)
t("span copy to Yukti, reused connection", lambda: gw.span_copy(dict(rec, request_id=os.urandom(16).hex()), "tool_call"), 100)
t("instruction lookup (file size check)", lambda: gw.INSTRUCTIONS.match("agent-docs-helper", "notes.app.internal"), 2000)
