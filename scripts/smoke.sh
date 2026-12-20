#!/bin/sh
# Bring the stack up and run every smoke check. Writes the report to results/local/.
# Exit 1 if any check fails. PENDING checks do not fail the run, and are never PASS.
set -eu
cd "$(dirname "$0")/.."
[ -e .env ] || sh scripts/gen-env.sh
docker compose up -d --wait postgres keycloak yukti collector minio >/dev/null
mkdir -p results/local
out="results/local/smoke-$(date -u +%Y%m%dT%H%M%SZ).json"

# Postgres: each service role works in its own database and cannot open the other's.
pg() { docker compose exec -T -e PGPASSWORD="$2" postgres psql -q -h 127.0.0.1 -U "$1" -d "$3" -tAc "$4" 2>&1; }
. ./.env
PG1=$(pg yukti "$YUKTI_DB_PASSWORD" yukti "CREATE TABLE IF NOT EXISTS smoke(id serial, at timestamptz default now()); INSERT INTO smoke DEFAULT VALUES RETURNING id;" | tail -1)
PG2=$(pg yukti "$YUKTI_DB_PASSWORD" keycloak "select 1" || true)
case "$PG1" in ''|*[!0-9]*) pg1=FAIL ;; *) pg1=PASS ;; esac
case "$PG2" in *"permission denied"*) pg2=PASS ;; *) pg2=FAIL ;; esac

set +e
docker compose --profile smoke run --rm -T smoke 2>/dev/null > "$out.tmp"
rc=$?
set -e
python3 - "$out.tmp" "$out" "$pg1" "$PG1" "$pg2" "$PG2" <<'PY'
import json, platform, subprocess, sys
src, dst, pg1, pg1d, pg2, pg2d = sys.argv[1:]
d = json.load(open(src))
d["checks"][0:0] = [
    {"id": "PG-1", "proves": "the Yukti role can write and read its own database", "result": pg1, "detail": {"inserted_id": pg1d}},
    {"id": "PG-2", "proves": "the Yukti role cannot open the Keycloak database", "result": pg2, "detail": pg2d.strip()[-160:]},
]
d["summary"] = {s: sum(c["result"] == s for c in d["checks"]) for s in ("PASS", "FAIL", "PENDING")}
info = json.loads(subprocess.run(["docker", "info", "--format", "{{json .}}"], capture_output=True, text=True).stdout)
d["machine"] = {"host_os": platform.platform(), "host_arch": platform.machine(),
                "docker_cpus": info.get("NCPU"), "docker_mem_bytes": info.get("MemTotal"),
                "docker_server": info.get("ServerVersion")}
json.dump(d, open(dst, "w"), indent=2); open(dst, "a").write("\n")
print(json.dumps(d["summary"]))
for c in d["checks"]:
    print(f'{c["result"]:8} {c["id"]:5} {c["proves"]}')
sys.exit(1 if d["summary"]["FAIL"] else 0)
PY
rm -f "$out.tmp"
echo "report: $out"
