#!/bin/sh
# Bring the stack up and run every smoke check and every gateway vector. Writes one report
# to results/local/. Exit 1 if any check fails. PENDING checks do not fail the run, and are
# never PASS. Takes about 15 minutes: the expired-token vector waits for a real expiry.
set -eu
cd "$(dirname "$0")/.."
[ -e .env ] || sh scripts/gen-env.sh
sh scripts/gen-env.sh >/dev/null  # adds any keys a newer stack needs; never changes a value
# Each run gets a fresh gateway state directory, so instructions from earlier runs do not
# block this run's calls. Earlier directories stay in the volume, untouched.
GATEWAY_RUN="smoke-$(date -u +%Y%m%dT%H%M%SZ)"
export GATEWAY_RUN
# PAY-LOAD's 16 agents share one login and make about 200 calls a second, more than one agent may
# by default. Its load stays what it was. ID-5 checks the limit itself.
GATEWAY_AGENT_LIMITS='{"agent-trader": 60000}'
export GATEWAY_AGENT_LIMITS
# Yukti gets a fresh ledger and outbox for the same run (compose.yaml), so the
# instructions it believes are standing are the ones this gateway state holds.
YUKTI_RUN="$GATEWAY_RUN"
export YUKTI_RUN
# Anumati gets fresh logs, bills and permissions; its keys stay for the same run.
ANUMATI_RUN="$GATEWAY_RUN"
export ANUMATI_RUN
# Two steps. First everything the gateway needs, including the one-shot MinIO setup,
# run to completion. Then the gateway; a changed GATEWAY_RUN changes its configuration,
# so compose recreates it. In one step, Compose 5.8.1 recreated the gateway alongside the
# one-shot setup and left it Created, never started (seen 2026-12-21).
docker compose up -d --wait postgres keycloak minio yukti collector upstream >/dev/null
docker compose up --exit-code-from login-setup login-setup >/dev/null
docker compose up --exit-code-from minio-init minio-init >/dev/null
docker compose up --exit-code-from keys keys >/dev/null
docker compose up -d --wait --no-deps authority keeper-1 keeper-2 keeper-3 notary-1 notary-2 notary-3 >/dev/null
sh scripts/start-deciders.sh
# An alarm that nobody answers goes to the next person after 15 minutes. The checks wait for that, so here
# it is 10 s; the last lines of this script put it back and start the daily planted cases.
ANUMATI_ANSWER_WITHIN_S=10
export ANUMATI_ANSWER_WITHIN_S
docker compose up -d --wait --no-deps cases bills watch login-watch >/dev/null
# First with the gateway's data flow check off: Yukti alone has to find a leak after it
# happened and block the next one. Everything after that phase runs with the check on.
GATEWAY_FLOW_GUARD=off docker compose up -d --wait --no-deps gateway >/dev/null
GATEWAY_ADDR=$(docker compose port gateway 8090)
export GATEWAY_ADDR
mkdir -p results/local
out="results/local/smoke-$GATEWAY_RUN.json"
tmp="$out.d"
mkdir -p "$tmp"

# Postgres: each service role works in its own database and cannot open the other's.
pg() { docker compose exec -T -e PGPASSWORD="$2" postgres psql -q -h 127.0.0.1 -U "$1" -d "$3" -tAc "$4" 2>&1; }
. ./.env
PG1=$(pg yukti "$YUKTI_DB_PASSWORD" yukti "CREATE TABLE IF NOT EXISTS smoke(id serial, at timestamptz default now()); INSERT INTO smoke DEFAULT VALUES RETURNING id;" | tail -1)
PG2=$(pg yukti "$YUKTI_DB_PASSWORD" keycloak "select 1" || true)
case "$PG1" in ''|*[!0-9]*) pg1=FAIL ;; *) pg1=PASS ;; esac
case "$PG2" in *"permission denied"*) pg2=PASS ;; *) pg2=FAIL ;; esac

# Networks: the stand-in for the outside world cannot even resolve the control plane,
# while the gateway can (it needs the identity provider, the log bucket and Yukti).
resolves() { docker compose exec -T "$1" python -c "
import socket, sys
ok = []
for h in ('postgres', 'keycloak', 'minio', 'yukti'):
    try:
        socket.getaddrinfo(h, 0); ok.append(h)
    except OSError:
        pass
print(','.join(ok))" 2>&1 | tail -1; }
NET_UP=$(resolves upstream)
NET_GW=$(resolves gateway)
if [ -z "$NET_UP" ] && [ "$NET_GW" = "postgres,keycloak,minio,yukti" ]; then net1=PASS; else net1=FAIL; fi

# Gateway unit tests (no stack needed): instruction store shared by workers (with a real
# second process), log-object rules, shared counters, connection reuse, egress address
# rules, TLS context reuse, the queue of copies for Yukti, the data flow check.
if python3 -I gateway/test_units.py >/dev/null 2>"$tmp/units.err"; then unit1=PASS; else unit1=FAIL; fi
# What calls an attack on logins an attack, and what it does when it cannot look.
if python3 -I keycloak/test_login_watch.py >/dev/null 2>"$tmp/units2.err"; then unit2=PASS; else unit2=FAIL; fi
UNIT2=$(grep -E "^(Ran|OK|FAILED)" "$tmp/units2.err" | tr '\n' ' ')
# CONTRACT-1: Anumati's gateway contract is the pinned one (read from the Anumati checkout).
python3 -I scripts/check_contract.py > "$tmp/contract1.json" 2>"$tmp/contract1.err" || true
UNIT1=$(grep -E "^(Ran|OK|FAILED)" "$tmp/units.err" | tr '\n' ' ')

set +e
docker compose --profile smoke run --rm -T --no-deps smoke 2>"$tmp/smoke.err" > "$tmp/smoke.json"
docker compose --profile smoke run --rm -T --no-deps vectors loop 2>"$tmp/vectors-loop.err" > "$tmp/vectors-loop.json"
# FAULT-1: a forwarded call on Yukti's live block that never reached Yukti as a copy.
docker compose --profile smoke run --rm -T --no-deps fault 2>"$tmp/fault1.err" > "$tmp/fault1.json"
# YK-1: an operator lifts Yukti's live block through Yukti. Then Yukti is restarted with
# 60 s blocks (a real restart on the same ledger and outbox) for YK-2, and restored after.
docker compose --profile smoke run --rm -T --no-deps lifecycle lifecycle-lift 2>"$tmp/yk1.err" > "$tmp/yk1.json"
YUKTI_BLOCK_SECONDS=60 docker compose up -d --wait --no-deps yukti >/dev/null 2>&1
docker compose --profile smoke run --rm -T --no-deps lifecycle lifecycle-expiry 2>"$tmp/yk2.err" > "$tmp/yk2.json"
docker compose up -d --wait --no-deps yukti >/dev/null 2>&1
# The check on from here, as the stack runs by default.
docker compose up -d --wait --no-deps gateway >/dev/null 2>&1
sh scripts/leaks.sh "$tmp"
docker compose --profile smoke run --rm -T --no-deps vectors main 2>"$tmp/vectors-main.err" > "$tmp/vectors-main.json"
# Attacks on logins, tokens, keys, certificates and one agent's share of the gateway.
export KC_SECRET_DOCS_HELPER KC_SECRET_NOTES_READER KEYCLOAK_ADMIN_PASSWORD
python3 -I scripts/identity.py 2>"$tmp/identity.err" > "$tmp/identity.json"
# POOL-1: kill one worker outright; the supervisor must start a new one and the pool must
# be whole again, with that worker's counters kept and the other workers untouched. The
# phases after this one run against the restarted pool.
python3 - > "$tmp/pool1.json" 2>"$tmp/pool1.err" <<'PY'
import json, os, subprocess, time, urllib.error, urllib.request
def hz():
    try:
        with urllib.request.urlopen(f"http://{os.environ['GATEWAY_ADDR']}/healthz", timeout=3) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return json.load(e)
    except Exception:
        return None
h0 = hz()
victim = h0["workers"][-1]
others0 = {w["gateway_id"]: w["pid"] for w in h0["workers"][:-1]}
subprocess.run(["docker", "compose", "exec", "-T", "gateway", "python", "-c",
                f"import os, signal; os.kill({victim['pid']}, signal.SIGKILL)"], check=True, capture_output=True)
t0, back, w, h = time.time(), None, None, None
while time.time() - t0 < 15:
    h = hz()
    if h:
        w = next(x for x in h["workers"] if x["gateway_id"] == victim["gateway_id"])
        if h["ok"] and w["up"] and w["pid"] != victim["pid"]:
            back = round(time.time() - t0, 2)
            break
    time.sleep(0.2)
checks = [
    ("pool whole again within 15 s", True, back is not None),
    ("the worker has a new process", True, bool(w) and w["pid"] != victim["pid"]),
    ("its restart was counted once", victim["restarts"] + 1, w and w["restarts"]),
    ("its counters were kept", True, bool(w) and w["calls"] >= victim["calls"]),
    ("the other workers were untouched", others0, {x["gateway_id"]: x["pid"] for x in (h or {}).get("workers", [])[:-1]}),
]
print(json.dumps({"id": "POOL-1", "result": "PASS" if all(e == o for _, e, o in checks) else "FAIL",
                  "about": f"a killed worker ({victim['gateway_id']}) is restarted by the supervisor and the pool is whole again",
                  "checks": [{"what": a, "expected": e, "observed": o, "ok": e == o} for a, e, o in checks],
                  "observed": {"seconds_to_whole": back, "processes": h0["processes"]}}))
PY
# Payments under faults, each phase in its own report (gateway/payments.py).
sh scripts/payments.sh "$tmp"
# Yukti down for one phase. The trap unpauses it even if this script is interrupted.
trap 'docker compose unpause yukti >/dev/null 2>&1 || true' EXIT INT TERM
docker compose pause yukti >/dev/null
docker compose --profile smoke run --rm -T --no-deps vectors yukti-down 2>"$tmp/vectors-ydown.err" > "$tmp/vectors-ydown.json"
docker compose unpause yukti >/dev/null
docker compose --profile smoke run --rm -T --no-deps vectors yukti-back 2>"$tmp/vectors-yback.err" > "$tmp/vectors-yback.json"
docker compose --profile smoke run --rm -T --no-deps vectors expired 2>"$tmp/vectors-expired.err" > "$tmp/vectors-expired.json"
unset ANUMATI_ANSWER_WITHIN_S
docker compose up -d --wait --no-deps cases >/dev/null 2>&1
docker compose up -d --no-deps drill >/dev/null 2>&1
set -e

set +e
python3 - "$tmp" "$out" "$pg1" "$PG1" "$pg2" "$PG2" "$net1" "$NET_UP" "$NET_GW" "$GATEWAY_RUN" "$unit1" "$UNIT1" "$unit2" "$UNIT2" <<'PY'
import json, os, platform, subprocess, sys
tmp, dst, pg1, pg1d, pg2, pg2d, net1, net_up, net_gw, run, unit1, unit1d, unit2, unit2d = sys.argv[1:]

def load(name):
    path = os.path.join(tmp, name)
    try:
        return json.load(open(path))
    except Exception as exc:
        err = open(path.replace(".json", ".err")).read()[-400:] if os.path.exists(path.replace(".json", ".err")) else ""
        return {"error": f"{name}: {type(exc).__name__}: {exc} {err}"}

d = load("smoke.json")
if "checks" not in d:
    d = {"checks": [{"id": "SMOKE", "proves": "the smoke runner ran", "result": "FAIL", "detail": d.get("error")}]}
d["checks"][0:0] = [
    {"id": "PG-1", "proves": "the Yukti role can write and read its own database", "result": pg1, "detail": {"inserted_id": pg1d}},
    {"id": "PG-2", "proves": "the Yukti role cannot open the Keycloak database", "result": pg2, "detail": pg2d.strip()[-160:]},
    {"id": "NET-1", "proves": "the stand-in outside world cannot resolve the control plane; the gateway can",
     "result": net1, "detail": {"upstream_resolves": net_up or "none", "gateway_resolves": net_gw}},
    {"id": "UNIT-1", "proves": "gateway unit tests: instruction store shared by workers (incl. a real second process), log-object rules, shared counters, connection reuse, egress rules, TLS context reuse, the queue of copies for Yukti, the data flow check",
     "result": unit1, "detail": unit1d.strip()},
    {"id": "UNIT-2", "proves": "the watch over failed logins: who is being guessed at, one person's typing errors, names that do not exist, a list that is switched off or cannot be read",
     "result": unit2, "detail": unit2d.strip()},
]
c1 = load("contract1.json")
d["checks"].append({"id": "CONTRACT-1", "proves": c1.get("about", "Anumati contract pin"), "result": c1.get("result", "FAIL"),
                    "detail": {k: c1[k] for k in ("checks", "observed", "detail", "error") if c1.get(k)}})
p1 = load("pool1.json")
d["checks"].append({"id": "POOL-1", "proves": p1.get("about", "worker restart"), "result": p1.get("result", "FAIL"),
                    "detail": {k: p1[k] for k in ("checks", "observed", "error") if p1.get(k)}})
for name in ("vectors-loop.json", "fault1.json", "yk1.json", "yk2.json", "leak-stop.json", "leak-paused.json", "leak-killed.json", "leak-lost.json", "leak-granted.json", "vectors-main.json", "identity.json", "pay-races.json", "pay-load.json", "pay-paused.json", "pay-silent.json", "pay-recovered.json", "pay-bills.json", "pay-stolen.json", "pay-quiet.json", "pay-asked.json", "pay-account.json", "pay-direct.json", "pay-block.json", "pay-limits.json", "pay-testlogins.json", "pay-keepers.json", "pay-keepersback.json", "pay-before.json", "pay-restarted.json", "pay-after.json", "drill.json", "prot-host.json", "pay-collect.json", "prot-outside.json", "pay-around.json", "vectors-ydown.json", "vectors-yback.json", "vectors-expired.json"):
    v = load(name)
    if "results" not in v:
        d["checks"].append({"id": name, "proves": "the vector phase ran", "result": "FAIL", "detail": v.get("error")})
        continue
    for r in v["results"]:
        d["checks"].append({"id": r["id"], "proves": r.get("about", ""), "result": r["result"],
                            "detail": {k: r[k] for k in ("checks", "pending", "observed", "detail") if r.get(k)}})
a = load("pay-audit.json")
d["checks"].append({"id": "PAY-AUDIT", "proves": "every order at the venue has its own proven receipt for exactly that order, within the caps, and the gateway's log agrees",
                    "result": "PASS" if a.get("pass") is True and a.get("orders_matched", 0) > 100 else "FAIL", "detail": a})
b = load("pay-life.json")
owed = [x for x in b.get("bills", ()) if not x["withdrawn"]]
d["checks"].append({"id": "PAY-LIFE", "proves": "every bill is paid in full and once by the bank's own list, or named",
                    "result": "PASS" if b.get("pass") is True and len(owed) >= 5 and all(x["missing_minor"] == 0 for x in owed) else "FAIL", "detail": b})
d["gateway_run"] = run
d["gateway_processes"] = int(os.environ.get("GATEWAY_PROCESSES", "2"))
d["summary"] = {s: sum(c["result"] == s for c in d["checks"]) for s in ("PASS", "FAIL", "PENDING")}
info = json.loads(subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True, text=True).stdout)
d["machine"] = {"host_os": platform.platform(), "host_arch": platform.machine(),
                "docker_cpus": info.get("NCPU"), "docker_mem_bytes": info.get("MemTotal"),
                "docker_server": info.get("ServerVersion")}
json.dump(d, open(dst, "w"), indent=2); open(dst, "a").write("\n")
print(json.dumps(d["summary"]))
for c in d["checks"]:
    print(f'{c["result"]:8} {c["id"]:7} {c["proves"]}')
sys.exit(1 if d["summary"]["FAIL"] else 0)
PY
rc=$?
set -e
echo "report: $out (phase outputs in $tmp)"
exit $rc
