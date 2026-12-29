#!/bin/sh
# Customer data on its way out, through a running stack, while Yukti is paused, both services
# are killed and the gateway loses its disk. One report per phase into the directory given.
# Needs GATEWAY_RUN and YUKTI_RUN as smoke.sh sets them, with a Yukti that has seen no leak yet.
set -u
cd "$(dirname "$0")/.."
out=$1
dc() { docker compose "$@" >/dev/null 2>&1; }
phase() { name=$1; shift; docker compose --profile smoke run --rm -T --no-deps leaks "$@" >"$out/leak-$name.json" 2>"$out/leak-$name.err"; }
trap 'dc unpause yukti' EXIT INT TERM

phase stop stop
dc pause yukti; phase paused held paused; dc unpause yukti
dc kill -s KILL gateway yukti; dc up -d --wait --no-deps yukti; dc up -d --wait --no-deps gateway
phase killed held killed
# a gateway with an empty disk, then the one from before again
run=$GATEWAY_RUN
export GATEWAY_RUN="$run-lost"; dc up -d --wait --no-deps gateway
phase lost held lost-disk
export GATEWAY_RUN="$run"; dc up -d --wait --no-deps gateway
phase granted granted
