#!/bin/sh
# Would the leak checks notice if the protection were gone? The same phases as leaks.sh with the
# gateway's data flow check switched off: LEAK-1 (honest work) has to pass, and every check that
# expects a leak to be stopped has to fail. Needs a stack that scripts/smoke.sh has started. It
# replaces the gateway and Yukti with fresh ones for about two minutes and then puts back the ones
# GATEWAY_RUN and YUKTI_RUN name.
set -eu
cd "$(dirname "$0")/.."
back_g=${GATEWAY_RUN:-}; back_y=${YUKTI_RUN:-}
GATEWAY_RUN="leaksoff-$(date -u +%Y%m%dT%H%M%SZ)"; YUKTI_RUN=$GATEWAY_RUN; GATEWAY_FLOW_GUARD=off
export GATEWAY_RUN YUKTI_RUN GATEWAY_FLOW_GUARD
out="results/local/$GATEWAY_RUN"; mkdir -p "$out"
both() { docker compose up -d --wait --no-deps yukti >/dev/null 2>&1 && docker compose up -d --wait --no-deps gateway >/dev/null 2>&1; }
restore() { unset GATEWAY_FLOW_GUARD; GATEWAY_RUN=$back_g; YUKTI_RUN=$back_y; both; }
trap restore EXIT INT TERM
both
sh scripts/leaks.sh "$out"
python3 - "$out" <<'PY'
import glob, json, sys
got = {}
for f in glob.glob(sys.argv[1] + "/leak-*.json"):
    for r in json.load(open(f))["results"]:
        got[r["id"]] = r["result"]
want = {f"LEAK-{n}": "PASS" if n == 1 else "FAIL" for n in range(1, 9)}
print("ok  the checks notice" if got == want else "BAD", dict(sorted(got.items())))
sys.exit(got != want)
PY
