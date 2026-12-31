"""Says what Google allows the project (ALL and HERE hold Google's answers) and fails if it is too little."""
import json
import os
import sys

rows = [line.split() for line in open(sys.argv[1]) if line.strip()]
too_little = False
for answer, metric, need in (("ALL", "CPUS_ALL_REGIONS", sum(int(r[2]) for r in rows)), ("HERE", "IN_USE_ADDRESSES", len(rows))):
    limit = {q["metric"]: q["limit"] for q in json.loads(os.environ[answer]).get("quotas", [])}.get(metric)
    print(f"  {metric}: {'not told' if limit is None else f'{limit:.0f}'}, needed {need}")
    too_little = too_little or (limit is not None and limit < need)
sys.exit(too_little)
