#!/bin/sh
# Payments through a running stack while its parts are killed, paused and stopped, then an
# audit from three separate records. Writes one report per phase into the directory given.
# About two minutes. Needs GATEWAY_RUN, YUKTI_RUN and ANUMATI_RUN as smoke.sh sets them.
set -u
cd "$(dirname "$0")/.."
out=$1
phase() { name=$1; shift; docker compose --profile smoke run --rm -T --no-deps payments "$@" >"$out/pay-$name.json" 2>"$out/pay-$name.err"; }
trap 'docker compose unpause decider >/dev/null 2>&1; docker compose start authority >/dev/null 2>&1' EXIT INT TERM

[ -n "${SKIP_RACES:-}" ] || phase races races

# kill -9 the decider twice and a gateway worker once while 16 agents pay
phase load load 40 &
load=$!
sleep 10
for _ in 1 2; do
  docker compose kill -s KILL decider >/dev/null 2>&1
  sleep 1
  docker compose up -d --wait --no-deps decider >/dev/null 2>&1
  sleep 4
done
docker compose exec -T gateway python -c "
import json, os, signal, urllib.request
h = json.load(urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3))
os.kill(h['workers'][0]['pid'], signal.SIGKILL)" >/dev/null 2>"$out/pay-kill.err"
wait "$load"

docker compose pause decider >/dev/null 2>&1
phase paused paused
docker compose unpause decider >/dev/null 2>&1

docker compose stop -t 1 authority >/dev/null 2>&1
sleep 3
phase silent silent
docker compose start authority >/dev/null 2>&1
phase recovered recovered

# The last log lines are written before their answers, so collecting now misses none.
phase collect collect
gaps=$(python3 -c "
import json, sys
r = json.load(open(sys.argv[1]))['results'][0]
print(r['observed']['outcomes'].get('retried after no answer', 0))" "$out/pay-load.json" 2>/dev/null || echo 0)
docker compose --profile smoke run --rm -T --no-deps payment-audit python -m anumati.payment_audit \
  --log "/data/$ANUMATI_RUN/r01.log" --grants "/data/$ANUMATI_RUN/grants" --orders /state/orders.json --gateway /state/gateway.jsonl \
  --explained-gaps "$gaps" >"$out/pay-audit.json" 2>"$out/pay-audit.err"
