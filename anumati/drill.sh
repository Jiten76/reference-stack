#!/bin/sh
# The planted cases, once or every day. A failed run is an alarm by itself, and so is a day without one,
# so a failure here does not end the loop.
planted() {
  python -m anumati.drill --region r01 --grants "$GRANTS" --decider http://decider-1:8095,http://decider-2:8095 \
    --cases http://cases:8099 --desk http://bills:8098 --call-back --bank http://upstream:8081 --planted /planted/planted.json \
    --clock-s "$((ANSWER_WITHIN_S + 100))"
}
if [ "$1" = daily ]; then
  while :; do planted; sleep 86400; done
fi
planted
