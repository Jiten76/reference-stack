#!/bin/sh
# Starts the two deciders, the second once the first is in charge. Started together, both see that
# nobody is in charge and both try. That is safe: the keepers believe one, and the other stops and
# starts again. But compose --wait takes that stop for a failed start (seen 2026-12-29).
set -eu
cd "$(dirname "$0")/.."
docker compose stop decider-2 >/dev/null 2>&1
docker compose up -d --wait --no-deps decider-1 >/dev/null
docker compose exec -T decider-1 python -c "
import json, sys, time, urllib.request
for _ in range(60):
    try:
        if 'standby' not in json.load(urllib.request.urlopen('http://127.0.0.1:8095/healthz', timeout=2)):
            sys.exit()
    except OSError:
        pass
    time.sleep(0.5)
sys.exit('decider-1 did not take charge within 30 s')"
docker compose up -d --wait --no-deps decider-2 >/dev/null
