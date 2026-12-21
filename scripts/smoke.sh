#!/bin/sh
# Bring the stack up and run every smoke check and every gateway vector. Writes one report
# to results/local/. Exit 1 if any check fails. PENDING checks do not fail the run, and are
# never PASS. Takes about 8 minutes: the expired-token vector waits for a real expiry.
set -eu
cd "$(dirname "$0")/.."
[ -e .env ] || sh scripts/gen-env.sh
sh scripts/gen-env.sh >/dev/null  # adds any keys a newer stack needs; never changes a value
# Each run gets a fresh gateway state directory, so instructions from earlier runs do not
# block this run's calls. Earlier directories stay in the volume, untouched.
GATEWAY_RUN="smoke-$(date -u +%Y%m%dT%H%M%SZ)"
export GATEWAY_RUN
# Two steps. First everything the gateway needs, including the one-shot MinIO setup,
# run to completion. Then the gateway; a changed GATEWAY_RUN changes its configuration,
# so compose recreates it. In one step, Compose 5.8.1 recreated the gateway alongside the
# one-shot setup and left it Created, never started (seen 2026-12-21).
docker compose up -d --wait postgres keycloak minio yukti collector upstream >/dev/null
docker compose up --exit-code-from minio-init minio-init >/dev/null
docker compose up -d --wait --no-deps gateway >/dev/null
sh scripts/kc-add-missing-clients.sh >/dev/null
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

# Gateway unit tests (no stack needed): bounded span index, instruction lookup, egress
# address rules, TLS context reuse, Yukti backoff.
if python3 -I gateway/test_units.py >/dev/null 2>"$tmp/units.err"; then unit1=PASS; else unit1=FAIL; fi
UNIT1=$(grep -E "^(Ran|OK|FAILED)" "$tmp/units.err" | tr '\n' ' ')

set +e
docker compose --profile smoke run --rm -T --no-deps smoke 2>/dev/null > "$tmp/smoke.json"
docker compose --profile smoke run --rm -T --no-deps vectors main 2>"$tmp/vectors-main.err" > "$tmp/vectors-main.json"
# Yukti down for one phase. The trap unpauses it even if this script is interrupted.
trap 'docker compose unpause yukti >/dev/null 2>&1 || true' EXIT INT TERM
docker compose pause yukti >/dev/null
docker compose --profile smoke run --rm -T --no-deps vectors yukti-down 2>"$tmp/vectors-ydown.err" > "$tmp/vectors-ydown.json"
docker compose unpause yukti >/dev/null
docker compose --profile smoke run --rm -T --no-deps vectors expired 2>"$tmp/vectors-expired.err" > "$tmp/vectors-expired.json"
set -e

set +e
python3 - "$tmp" "$out" "$pg1" "$PG1" "$pg2" "$PG2" "$net1" "$NET_UP" "$NET_GW" "$GATEWAY_RUN" "$unit1" "$UNIT1" <<'PY'
import json, os, platform, subprocess, sys
tmp, dst, pg1, pg1d, pg2, pg2d, net1, net_up, net_gw, run, unit1, unit1d = sys.argv[1:]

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
    {"id": "UNIT-1", "proves": "gateway unit tests: bounded span index, instruction lookup, egress address rules, TLS context reuse, Yukti backoff",
     "result": unit1, "detail": unit1d.strip()},
]
for name in ("vectors-main.json", "vectors-ydown.json", "vectors-expired.json"):
    v = load(name)
    if "results" not in v:
        d["checks"].append({"id": name, "proves": "the vector phase ran", "result": "FAIL", "detail": v.get("error")})
        continue
    for r in v["results"]:
        d["checks"].append({"id": r["id"], "proves": r.get("about", ""), "result": r["result"],
                            "detail": {k: r[k] for k in ("checks", "pending", "observed", "detail") if r.get(k)}})
d["gateway_run"] = run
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
