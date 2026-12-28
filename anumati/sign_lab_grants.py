"""Sign this run's lab grants with synthetic keys. Runs once, inside Anumati's image.

Usage: sign_lab_grants.py TEST_VECTORS OUT. Writes nothing if OUT exists: the decision log of
a run needs the grants that run was decided under. Anyone can derive these keys. They show
the mechanism and protect nothing.
"""
import json
import os
import sys
import time
import uuid

from anumati.adapters.runner import grants_doc
from anumati.grants import Registry, harness_private_key, sign_grant

vectors, out = sys.argv[1:]
if os.path.exists(out):
    sys.exit(0)
d = json.load(open(vectors))["test_delegation"]
now = time.time_ns() // 1000
key = harness_private_key(d["root"])
reg = Registry()
for p in (d["root"], d["grantee"]):
    reg.add_key(p, harness_private_key(p).public_key())


def grant(markets: dict[str, int], cap: int, per_action: int, velocity: dict[str, int]) -> str:
    return reg.add(sign_grant({
        "grantor": d["root"], "grantee": d["grantee"], "parent": None, "rails": d["rails"], "nonce": uuid.uuid4().hex,
        "scope": {"order": {"venues": [d["venue"]], "instrument_classes": [d["instrument_class"]], "sides": d["sides"], "market_caps_minor": markets}},
        "limits": {"notional_cap_minor": cap, "per_action_cap_minor": per_action, "velocity": velocity},
        "region_shares_minor": {"r01": cap}, "not_before_us": now - 60_000_000, "expires_us": now + 7 * 86_400_000_000}, key))


fast = {"max_actions": 1_000_000, "per_seconds": 3600}
names = {
    "vectors": grant(d["market_caps_minor"], d["notional_cap_minor"], d["per_action_cap_minor"], d["velocity"]),
    "small": grant({"SYNTH-1": 100_000}, 100_000, 1_000, fast),
    "load": grant({m: 50_000_000 for m in ("SYNTH-1", "SYNTH-LOST", "SYNTH-SLOW")}, 50_000_000, 1_000, fast),
    "revocable": grant({"SYNTH-1": 100_000}, 100_000, 1_000, fast),
}
os.makedirs(os.path.dirname(out), exist_ok=True)
with open(out + ".new", "w") as f:
    json.dump({**grants_doc(reg, names), "signed_at": now / 1e6}, f, indent=1)
os.replace(out + ".new", out)
