#!/usr/bin/env bash
# The rented test on Google, in a project of its own. Run it in Google Cloud Shell, where you are signed in.
#
#   bash test.sh prepare    creates the empty project and says whether Google allows enough machines; costs nothing
#   bash test.sh start      shows the price, asks, then creates the machines and starts the test
#   bash test.sh look       how far it is
#   bash test.sh finish     fetches the results, deletes everything, and checks that nothing is left (checks 1 and 2)
#   bash test.sh confirm    two days later: check 3
#
# Google deletes the machines itself at a fixed time (--termination-time), even if nobody comes back and this
# window is closed. "load", which holds the results, is deleted two hours after the others. Stopping a machine
# would cancel that time, so nothing here ever stops one.
set -uo pipefail
cd "$(dirname "$0")" || exit 2
REGION=${REGION:-us-central1}
ZONES=${ZONES:-a b c}        # which zones of the region play a, b and c
MINUTES=${MINUTES:-210}      # for all machines but "load"
KEEP_LOAD=120                # "load" stays this much longer
CORE_HOUR=0.0449             # c4a-standard, per core and hour, us-central1: third-party price pages, 2026-12-30
STATE=${STATE:-$HOME/.anumati-yukti-test}
CEILING=10
WAIT=${WAIT:-10}
{ [ "$MINUTES" -ge 30 ] && [ "$MINUTES" -le 210 ]; } 2>/dev/null || { echo "MINUTES is 30 to 210"; exit 2; }

say(){ printf '\n%s\n' "$*"; }
stop(){ say "STOPPED: $*"; exit 1; }
told(){ sed -n "s/^$1=//p" "$STATE" 2>/dev/null; }
g(){ local p; p=$(told project); [ -n "$p" ] || return 9; gcloud --quiet --project="$p" "$@"; }
zone(){
  local r; r=$(told region); r=${r:-$REGION}
  # shellcheck disable=SC2046,SC2086
  set -- "$1" $(told zones | grep . || echo $ZONES)
  case $1 in a) echo "$r-$2";; b) echo "$r-$3";; c) echo "$r-$4";; esac
}
# cores, addresses, disks (50 GB at $0.10 a month) and $1 for traffic between the zones
price(){ awk -v m="$MINUTES" -v k="$KEEP_LOAD" -v c="$CORE_HOUR" '
  {all += $3; n++; if ($1 == "load") load = $3; if ($1 ~ /^host/) disks++}
  END {h = m / 60; printf "%.2f", (all * c + n * 0.005 + (n + disks) * 50 * 0.10 / 730) * h + (load * c + 0.012) * k / 60 + 1}' machines.txt; }
on_load(){ g compute ssh ubuntu@load --zone="$(zone c)" --tunnel-through-iap --command="$1" < /dev/null; }
copy(){ g compute scp --zone="$(zone c)" --tunnel-through-iap "$1" "$2" < /dev/null; }
undo(){ say "$1. Deleting what was created."; delete; exit 1; }
utc(){ python3 -I -c 'import sys, datetime as d; print(d.datetime.fromtimestamp(int(sys.argv[1]), d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }

network(){
  g compute firewall-rules describe ssh-by-google > /dev/null 2>&1 && return  # from a start that failed
  g compute networks create lab --subnet-mode=custom \
    && g compute networks subnets create lab --network=lab --region="$REGION" --range=10.60.0.0/24 \
    && g compute firewall-rules create between-them --network=lab --source-ranges=10.60.0.0/24 --allow=tcp,udp,icmp \
    && g compute firewall-rules create ssh-by-google --network=lab --source-ranges=35.235.240.0/20 --allow=tcp:22
}

# What Google allows this project, where it tells: all cores together, and addresses. The limit for C4A alone
# is only on the quota page.
enough(){
  local all here
  all=$(g compute project-info describe --format=json) && here=$(g compute regions describe "$REGION" --format=json) || { echo "  the limits cannot be read"; return 1; }
  ALL=$all HERE=$here python3 -I limits.py machines.txt
}

prepare(){
  [ -e "$STATE" ] && stop "there is a project already ($(told project)). Run start, or finish to delete it"
  local account open count p
  open=$(gcloud billing accounts list --filter=open=true --format='value(name.basename())') || stop "your billing accounts cannot be read"
  account=${BILLING_ACCOUNT:-$open}
  count=$(echo "$account" | wc -w | tr -d ' ')
  [ "$count" = 1 ] || stop "found $count open billing accounts, and one is needed. With more than one, set BILLING_ACCOUNT"
  p="speed-test-$(date +%m%d)-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')"
  say "This creates the empty project $p on the billing account $account. An empty project costs nothing."
  read -r -p "Type YES to create it: " yes
  [ "$yes" = YES ] || stop "nothing was created"
  # written down first: whatever happens next, 'finish' knows what to delete
  ( umask 077; printf 'project=%s\naccount=%s\nregion=%s\nzones=%s\n' "$p" "$account" "$REGION" "$ZONES" > "$STATE" ) || stop "$STATE cannot be written"
  if ! gcloud --quiet projects create "$p"; then
    # an error is no proof that there is none
    gcloud projects describe "$p" > /dev/null 2>&1 && undo "creating the project gave an error"
    rm "$STATE"; stop "the project was not created, so nothing costs anything"
  fi
  gcloud --quiet billing projects link "$p" --billing-account="$account" > /dev/null || undo "billing could not be switched on"
  g services enable compute.googleapis.com iap.googleapis.com || undo "Compute Engine could not be switched on"
  say "The project $p is there, and empty. What Google allows it:"
  enough || echo "  NOT ENOUGH: ask for more on the page below"
  echo "Now look at console.cloud.google.com/iam-admin/quotas?project=$p"
  echo "Filter: CPUs per VM family, region $REGION, family C4A. It must be $(awk '{s += $3} END {print s}' machines.txt) or more. If not, ask for it there."
  echo "When it is enough: bash test.sh start. To give up: bash test.sh finish"
}

start(){
  [ -n "$(told project)" ] || stop "run first: bash test.sh prepare"
  [ -z "$(told end)" ] || stop "a test was started already ($(told project)). Run: bash test.sh finish"
  [ -s package.tgz ] || stop "package.tgz is missing"
  REGION=$(told region)
  enough || stop "Google does not allow enough yet. Nothing was created"
  say "$(grep -c . machines.txt) machines, $(awk '{s += $3} END {print s}' machines.txt) cores, in $REGION, for at most $MINUTES minutes ('load' $KEEP_LOAD more)."
  echo "The most this should cost, \$1 for traffic included, before tax: \$$(price)"
  awk -v p="$(price)" -v c="$CEILING" 'BEGIN {exit !(p < c)}' || stop "that is not under \$$CEILING"
  read -r -p "Type YES to create them: " yes
  [ "$yes" = YES ] || stop "nothing was created"

  local end last tmp name z cores ip until extra pids i bad=0
  end=$(( $(date +%s) + MINUTES * 60 )); last=$(( end + KEEP_LOAD * 60 )); pids=()
  echo "end=$end" >> "$STATE" || stop "$STATE cannot be written"
  network || undo "the network was not created"
  tmp=$(mktemp -d) && ssh-keygen -q -t ed25519 -N '' -C lab -f "$tmp/key" || undo "no key for the machines"
  while read -r name z cores ip; do
    [ -n "$name" ] || continue
    until=$end; [ "$name" = load ] && until=$last
    python3 -I fill_boot.py first-boot.sh machines.txt "$name" "$until" > "$tmp/$name.sh" || undo "the start script of $name was not made"
    extra=(); case $name in host-*) extra=(--create-disk="name=$name-data,size=50GB,type=hyperdisk-balanced,auto-delete=yes");; esac
    g compute instances create "$name" --zone="$(zone "$z")" --machine-type="c4a-standard-$cores" --subnet=lab --private-network-ip="$ip" \
      --image-family=ubuntu-2404-lts-arm64 --image-project=ubuntu-os-cloud --boot-disk-size=50GB --boot-disk-type=hyperdisk-balanced \
      ${extra[@]+"${extra[@]}"} --no-service-account --no-scopes \
      --termination-time="$(utc "$until")" --instance-termination-action=DELETE \
      --metadata=enable-oslogin=FALSE,ssh-keys="ubuntu:$(cat "$tmp/key.pub")" \
      --metadata-from-file=startup-script="$tmp/$name.sh" > "$tmp/$name.log" 2>&1 < /dev/null &
    pids+=($!)
  done < machines.txt
  for i in "${pids[@]}"; do wait "$i" || bad=1; done
  if [ $bad = 1 ]; then
    tail -n 3 "$tmp"/*.log
    say "Not every machine was created. Deleting those that were. The empty project stays, with the limits Google allowed it."
    gone || undo "something is left"
    grep -v '^end=' "$STATE" > "$STATE.new" && mv "$STATE.new" "$STATE"
    stop "nothing costs money now. If it says quota, ask for more C4A cores; if it says exhausted, run start again later. To give up: bash test.sh finish"
  fi
  # a machine that Google will not delete by itself must not stay
  local timed; timed=$(g compute instances list --format='value(scheduling.terminationTime)' | grep -c .)
  [ "$timed" = "${#pids[@]}" ] || undo "only $timed of ${#pids[@]} machines have a time at which Google deletes them"

  for i in $(seq 40); do on_load true > /dev/null 2>&1 && break; sleep "$WAIT"; done
  copy "$tmp/key" ubuntu@load:/home/ubuntu/key && copy package.tgz ubuntu@load:/home/ubuntu/package.tgz \
    && on_load "sudo mkdir -p /test /root/.ssh && sudo tar -xzf /home/ubuntu/package.tgz -C /test --no-same-owner \
      && sudo install -m 600 /home/ubuntu/key /test/key && sudo install -m 600 /home/ubuntu/key /root/.ssh/id_ed25519 && rm /home/ubuntu/key \
      && sudo systemd-run -q --unit=thetest --setenv=HOME=/root --setenv=TEST_END=$end python3 /test/stack/cloud/google/on_load.py" \
    || undo "the test could not be started on the machines"
  rm -f "$tmp"/key*
  say "Started. All machines but 'load' are deleted by Google at $(utc "$end"), 'load' with the results at $(utc "$last")."
  echo "Come back before that and run: bash test.sh finish"
}

look(){ on_load "sudo tail -n ${1:-15} /test/results/progress.log"; }

# The names of what is left of one kind. An answer that failed is not an empty answer.
left_of(){
  local found own=()
  [ "$1" = images ] && own=(--no-standard-images)
  if found=$(g compute "$1" list ${own[@]+"${own[@]}"} --format='value(name)' 2>&1); then echo $found; return; fi
  case $found in *SERVICE_DISABLED*|*"has not been used"*) ;; *) echo "NOT KNOWN ($(echo "$found" | head -1))";; esac
}

# Check 1. LEFT holds what is still there.
gone(){
  local p kind found n z try state
  p=$(told project); [ -n "$p" ] || stop "no test is known here"
  say "CHECK 1: no machine, disk or address is left in $p"
  state=$(gcloud projects describe "$p" --format='value(lifecycleState)' 2> /dev/null)
  for try in 1 2 3; do
    # a deleted project cannot be listed any more; check 2 below still has to find its billing off
    [ "$state" = DELETE_REQUESTED ] && { LEFT=""; echo "  the project is deleted already, with everything in it"; break; }
    g compute instances list --format='value(name,zone.basename())' 2> /dev/null | while read -r n z; do
      g compute instances delete "$n" --zone="$z" --delete-disks=all < /dev/null; done
    g compute disks list --format='value(name,zone.basename())' 2> /dev/null | while read -r n z; do
      g compute disks delete "$n" --zone="$z" < /dev/null; done
    LEFT=""
    for kind in instances disks addresses snapshots images; do
      found=$(left_of $kind); echo "  $kind: ${found:-none}"; [ -z "$found" ] || LEFT="$LEFT $kind"
    done
    [ -z "$LEFT" ] && break
    [ "$try" = 3 ] || sleep "$WAIT"
  done
  if [ -z "$LEFT" ]; then echo "CHECK 1 PASSED"; else echo "CHECK 1 FAILED:$LEFT"; return 1; fi
}

delete(){
  local p left on state; gone; left=$LEFT; p=$(told project)
  # also when check 1 failed: without billing nothing can be charged, and the project takes the rest with it
  say "CHECK 2: billing is off and the project is deleted"
  gcloud --quiet billing projects unlink "$p" > /dev/null
  on=$(gcloud billing projects describe "$p" --format='value(billingEnabled)' 2>&1); echo "  billing on: ${on:-False}"
  gcloud --quiet projects delete "$p" > /dev/null
  state=$(gcloud projects describe "$p" --format='value(lifecycleState)' 2>&1); echo "  project: $state"
  if { [ -z "$on" ] || [ "$on" = False ]; } && [ "$state" = DELETE_REQUESTED ]; then echo "CHECK 2 PASSED"
  else echo "CHECK 2 FAILED"; left="$left project"; fi
  if [ -n "$left" ]; then
    say "THIS MAY STILL COST MONEY:$left. Run 'bash test.sh finish' again. If it says this again, delete $p at"
    echo "console.cloud.google.com/cloud-resource-manager"
    return 1
  fi
  mv "$STATE" "$STATE.deleted-$p"
  say "Checks 1 and 2 passed. In two days run: bash test.sh confirm"
}

finish(){
  local out p; p=$(told project); [ -n "$p" ] || stop "no test is known here"
  out="$HOME/results-$p.tgz"
  # never started, or deleted already: there is nothing to fetch
  [ -n "$(told end)" ] || { delete; return; }
  [ "$(gcloud projects describe "$p" --format='value(lifecycleState)' 2> /dev/null)" = DELETE_REQUESTED ] && { delete; return; }
  if on_load "sudo tar -C /test -czf /home/ubuntu/results.tgz results && sudo chown ubuntu /home/ubuntu/results.tgz" \
     && copy ubuntu@load:/home/ubuntu/results.tgz "$out.new" && tar -tzf "$out.new" > /dev/null; then
    mv "$out.new" "$out"; say "Results saved: $out"; tar -xzOf "$out" results/progress.log | tail -n 5
  fi
  if [ ! -s "$out" ]; then
    read -r -p "The results could not be fetched. Type DELETE to delete everything without them: " yes
    [ "$yes" = DELETE ] || stop "nothing was deleted. The machines still cost money until their time"
  elif ! tar -tzf "$out" | grep -qx results/FINISHED; then
    read -r -p "The test has not finished. Type DELETE to end it now: " yes
    [ "$yes" = DELETE ] || stop "nothing was deleted. The machines still cost money until their time"
  fi
  delete
}

confirm(){
  local f p account on state bad=0
  [ -e "$STATE" ] && stop "the test $(told project) was not finished. Run: bash test.sh finish"
  say "CHECK 3"
  for f in "$STATE".deleted-*; do
    [ -e "$f" ] || stop "no finished test is known here"
    p=$(sed -n 's/^project=//p' "$f"); account=$(sed -n 's/^account=//p' "$f")
    state=$(gcloud projects describe "$p" --format='value(lifecycleState)' 2>&1)
    [ "$state" = DELETE_REQUESTED ] && echo "  $p: deleted" || { echo "  $p: NOT AS EXPECTED: $state"; bad=1; }
    if on=$(gcloud billing projects list --billing-account="$account" --filter=billingEnabled=true --format='value(projectId)' 2>&1); then
      echo "$on" | grep -qx "$p" && { echo "  $p still has billing"; bad=1; }
      echo "  projects that can cost money on this billing account: $(echo ${on:-none})"
    else echo "  billing: NOT KNOWN: $on"; bad=1; fi
  done
  if [ $bad = 0 ]; then echo "CHECK 3: this half passed."; else echo "CHECK 3 FAILED"; fi
  echo "The other half only you can see: console.cloud.google.com/billing, Reports, grouped by project. The speed-test"
  echo "project must be under \$$CEILING in all, with no cost on any day after the test. Bills can come a day or two late."
  return $bad
}

case "${1:-}" in prepare|start|look|finish|confirm) "$@";; *) sed -n '2,12p' "$0"; exit 2;; esac
