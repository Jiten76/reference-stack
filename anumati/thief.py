"""Someone stole the bills desk's token, but not its key: they sign a bill with the key that anyone can derive.

Prints the hash of the permission and what the authority said to it. The authority hands it out, since it
vouches for nothing. Whether it pays for anything is for the deciders to say.
"""
import json
import os
import sys
import time
import urllib.request
import uuid

from anumati.grants import Grant, harness_private_key, sign_grant

doc = json.load(open(sys.argv[1]))
root = next(g for g in doc["grants"] if g["grant_hash"] == doc["names"]["desk"])
now, amount = time.time_ns() // 1000, 4_200
forged: Grant = sign_grant({
    "grantor": "platform:payables", "grantee": "agent:bill-payer", "parent": root["grant_hash"], "rails": ["ach"],
    "scope": {"ach": {**root["body"]["scope"]["ach"], "payee_allowlist": ["acct-paper"]}},
    "limits": {"notional_cap_minor": amount, "per_action_cap_minor": amount, "velocity": {"max_actions": 1, "per_seconds": 7_200}},
    "region_shares_minor": {"r01": amount}, "not_before_us": now, "expires_us": now + 3_600_000_000, "nonce": uuid.uuid4().hex,
}, harness_private_key("platform:payables"))
req = urllib.request.Request("http://authority:8096/v1/grants", json.dumps({"body": forged.body, "signature_hex": forged.signature.hex()}).encode(),
                             {"Authorization": f"Bearer {os.environ['ANUMATI_DESK_TOKEN']}"})
with urllib.request.urlopen(req, timeout=5) as r:
    print(json.dumps({"grant": forged.grant_hash, "status": r.status}))
