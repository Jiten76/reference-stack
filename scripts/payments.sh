#!/bin/sh
# Payments through a running stack while its parts are killed, paused and stopped, then the
# audits from separate records. Writes one report per phase into the directory given. About
# seven minutes. Needs GATEWAY_RUN, YUKTI_RUN and ANUMATI_RUN as smoke.sh sets them. The rules are
# in docs/protected-payments.md. ONLY names the steps to run: races load faults bills quiet asked
# account direct block limits testlogins keepers restart drill audits around. All of them if it is unset. The
# audits need races, which withdraws a permission. "around" comes last: after it money has moved that
# no audit could pass.
set -u
cd "$(dirname "$0")/.."
out=$1
dc() { docker compose "$@" >/dev/null 2>&1; }
phase() { name=$1; shift; docker compose --profile smoke run --rm -T --no-deps payments "$@" >"$out/pay-$name.json" 2>"$out/pay-$name.err"; }
audit() { name=$1; shift; docker compose --profile smoke run --rm -T --no-deps audit "$@" >"$out/$name.json" 2>"$out/$name.err"; }
anumati="keeper-1 keeper-2 keeper-3 notary-1 notary-2 notary-3 authority decider-1 decider-2 bills cases watch"
# shellcheck disable=SC2086
trap 'dc unpause decider-1; dc unpause decider-2; dc start $anumati' EXIT INT TERM

# the decider in charge, once there is one
in_charge() {
  for _ in $(seq 60); do
    for d in decider-1 decider-2; do
      if docker compose exec -T "$d" python -c "
import json, sys, urllib.request
h = json.load(urllib.request.urlopen('http://127.0.0.1:8095/healthz', timeout=2))
sys.exit(not (h['ok'] and 'standby' not in h))" >/dev/null 2>&1; then echo "$d"; return; fi
    done
    sleep 0.5
  done
  echo none
}
decisions() {
  docker compose exec -T "$1" python -c "
import json, urllib.request
print(json.load(urllib.request.urlopen('http://127.0.0.1:8095/healthz', timeout=2))['decisions'])" 2>/dev/null || echo 0
}
public_keys() { docker compose exec -T decider-1 sh -c 'cat /public/keys/*.pub' 2>/dev/null; }

want() { case " ${ONLY:-races load faults bills quiet asked account direct block limits testlogins keepers restart drill audits around} " in *" $1 "*) ;; *) return 1 ;; esac; }

if want races; then phase races races; fi

# While 16 agents pay: a keeper and a notary are lost, the decider in charge is killed twice,
# and a gateway worker once.
charge=""
if want load; then
phase load load 40 &
load=$!
sleep 8
dc kill -s KILL keeper-3
dc kill -s KILL notary-2
charge="$(in_charge)"
for _ in 1 2; do
  d=${charge##* }
  dc kill -s KILL "$d"
  charge="$charge $(in_charge)"
  dc up -d --no-deps "$d"
  sleep 4
done
docker compose exec -T gateway python -c "
import json, os, signal, urllib.request
h = json.load(urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3))
os.kill(h['workers'][0]['pid'], signal.SIGKILL)" >/dev/null 2>"$out/pay-kill.err"
wait "$load"
dc up -d --no-deps keeper-3 notary-2
fi

if want faults; then
dc pause decider-1
dc pause decider-2
phase paused paused
dc unpause decider-1
dc unpause decider-2
in_charge >/dev/null

dc stop -t 1 authority
sleep 3
phase silent silent
dc start authority
phase recovered recovered PAY-8
fi

# One bill, one payment (P3, P4, P6), then a stolen token (P5).
if want bills; then
phase bills bills
forged=$(docker compose --profile smoke run --rm -T --no-deps thief 2>"$out/thief.err" | python3 -c "import json, sys; print(json.load(sys.stdin)['grant'])" 2>/dev/null)
sleep 1
phase stolen stolen "${forged:-none}"
fi

# So far everybody was honest, but for a stolen token that paid nothing (P19).
if want quiet; then phase quiet quiet; fi
# The user's words, a new account, a permission past the desk, one supplier stopped, a bookkeeper's limits (P12 to P15, P17).
if want asked; then phase asked asked; fi
if want account; then phase account account; fi
if want direct; then
handed=$(docker compose --profile smoke run --rm -T --no-deps thief direct 2>"$out/direct.err" | python3 -c "import json, sys; print(json.load(sys.stdin)['grant'])" 2>/dev/null)
phase direct direct "${handed:-none}"
fi
if want block; then phase block block; fi
if want limits; then phase limits limits; fi
# A thief with everything that the daily test holds (P21).
if want testlogins; then phase testlogins testlogins; fi

# Two of three keepers lost (P8).
if want keepers; then
dc kill -s KILL keeper-1
dc kill -s KILL keeper-2
sleep 3
phase keepers keepers
dc up -d --no-deps keeper-1
phase keepersback recovered PROT-8b
dc up -d --no-deps keeper-2
fi

# A second start (P11, P20): the same keys, no decision, alarm or call lost; a lost key stops the start.
if want restart; then
phase before before
keys_before=$(public_keys)
n_before=$(decisions "$(in_charge)")
dc up --exit-code-from keys --no-deps keys
again=$?
# shellcheck disable=SC2086
dc restart $anumati upstream
n_after=$(decisions "$(in_charge)")
keys_after=$(public_keys)
mkdir -p "$out/empty"
docker compose run --rm -T --no-deps -v "$(cd "$out/empty" && pwd):/v/desk" keys >"$out/lostkey.out" 2>&1
lost=$?
# shellcheck disable=SC2086
dc up -d --wait --no-deps $anumati upstream
phase after after  # before anything is paid again: the lists have to be the same ones
phase restarted recovered PROT-11b
# Who can read which key (P1), as Docker mounts them.
# shellcheck disable=SC2046
mounts=$(docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}}{{range .Mounts}} {{.Name}}{{end}}' $(docker compose ps -q))
python3 - "$out" "$charge" "$again" "$lost" "$n_before" "$n_after" "$keys_before" "$keys_after" "$mounts" >"$out/prot-host.json" 2>"$out/prot-host.err" <<'PY'
import json, os, sys
out, charge, again, lost, before, after, k1, k2, mounts = sys.argv[1:]
KEY_VOLUMES = {"person-key", "authority-key", "desk-key", "notary-1", "notary-2", "notary-3"}
held = {}
for line in mounts.splitlines():
    service, *names = line.split()
    has = sorted({n.rsplit("_", 1)[-1] for n in names} & KEY_VOLUMES)
    if has:
        held[service] = has
results = []
def record(cid, about, checks, observed):
    results.append({"id": cid, "about": about, "result": "PASS" if all(e == o for _, e, o in checks) else "FAIL",
                    "checks": [{"what": w, "expected": e, "observed": o, "ok": e == o} for w, e, o in checks], "observed": observed})
record("PROT-1", "each service holds its own key and no other, and none that runs holds the person's", [
    ("key volumes by service", {"authority": ["authority-key"], "bills": ["desk-key"], **{f"notary-{i}": [f"notary-{i}"] for i in (1, 2, 3)}}, held)], {})
c = charge.split()
if c: record("PROT-7", "with a keeper and a notary lost, the decider in charge is killed twice and the other takes over (PAY-LOAD counts the payments)", [
    ("in charge, one after the other", True, len(c) == 3 and "none" not in c and c[0] != c[1] != c[2])], {"in_charge": c})
record("PROT-11", "a second start keeps the keys and every decision, and a lost key stops it", [
    ("the key step ran again", "0", again), ("the public keys are the same", True, bool(k1) and k1 == k2),
    ("no decision was lost", True, int(after) >= int(before) > 0), ("with a key gone the start is refused", True, lost != "0"),
    ("and it names the key", True, "keys of desk are gone" in open(os.path.join(out, "lostkey.out")).read())], {"decisions": [before, after]})
print(json.dumps({"phase": "host", "results": results}, indent=2))
PY
fi

# The daily planted cases, now, with whichever decider is in charge, and then with the other one (P18).
if want drill; then
dc up --no-deps --exit-code-from withdraw-planted withdraw-planted
sleep 3
for n in 1 2; do
  docker compose run --rm -T --no-deps drill sh /work/drill.sh once >"$out/drill-$n.out" 2>&1
  echo "$? $(in_charge)" >"$out/drill-$n.rc"
  if [ "$n" = 1 ]; then
    d=$(in_charge)
    dc kill -s KILL "$d"
    in_charge >/dev/null
    dc up -d --no-deps "$d"
    sleep 3
  fi
done
told=$(docker compose exec -T upstream python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/told', timeout=5).read().decode())" 2>/dev/null)
python3 - "$out" "$told" >"$out/drill.json" 2>"$out/drill.err" <<'PY'
import json, os, re, sys
out, told = sys.argv[1], json.loads(sys.argv[2])["told"]
runs = []
for n in "12":
    rc, charge = open(os.path.join(out, f"drill-{n}.rc")).read().split()
    text = open(os.path.join(out, f"drill-{n}.out")).read()
    runs.append({"rc": rc, "in_charge": charge, "tried": len(re.findall(r"^(?:ok     |FAILED )", text, re.M)), "failed": re.findall(r"^FAILED .*", text, re.M)})
clocks = [sorted({t["who"] for t in told if t["alarm"].get("alarm", t["alarm"]).get("kind") == "clock_test" and t["alarm"].get("id") == i})
          for i in dict.fromkeys(t["alarm"].get("id") for t in told if t["alarm"].get("alarm", t["alarm"]).get("kind") == "clock_test")]
checks = [("both runs passed", ["0", "0"], [r["rc"] for r in runs]), ("rules that let one pass", [], sum((r["failed"] for r in runs), [])),
          ("rules tried each time: fewer would say nothing about the rest", [31, 31], [r["tried"] for r in runs]), ("another decider was in charge the second time", True, runs[0]["in_charge"] != runs[1]["in_charge"]),
          ("an alarm that nobody answered reached the first person and the next", [["first", "next"]] * 2, clocks)]
print(json.dumps({"phase": "drill", "results": [{"id": "PROT-18", "about": "the planted cases pass whichever decider is in charge, and an unanswered alarm goes to the next person",
    "result": "PASS" if all(e == o for _, e, o in checks) else "FAIL", "checks": [{"what": w, "expected": e, "observed": o, "ok": e == o} for w, e, o in checks], "observed": {"runs": runs}}]}))
PY
fi

around() { if want around; then phase around around; fi; }
want audits || { around; exit 0; }

# The last log lines are written before their answers, so collecting now misses none.
phase collect collect
gaps=$(python3 -c "
import json, sys
r = json.load(open(sys.argv[1]))['results'][0]
print(r['observed']['outcomes'].get('retried after no answer', 0))" "$out/pay-load.json" 2>/dev/null || echo 0)
d=$(in_charge)
log="/$d/$ANUMATI_RUN/r01.log"
audit pay-audit -m anumati.payment_audit --log "$log" --grants "/public/$ANUMATI_RUN/grants" --handed-out "/authority/$ANUMATI_RUN/revocations.jsonl.grants" \
  --orders /state/orders.json --gateway /state/gateway.jsonl --explained-gaps "$gaps" --may-send-again
audit pay-life -m anumati.life --log "$log" --bills "/bills/$ANUMATI_RUN/bills.jsonl" --transfers /state/transfers.json
audit prot-outside /work/check_outside.py "$ANUMATI_RUN" "$d"

# Last, somebody with the bank's own key (P16).
around
