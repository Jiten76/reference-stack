"""Makes the keys once, and signs this run's permissions once. Runs inside Anumati's image, as root, with no network.

Usage: first_start.py TEST_VECTORS RUN

It has every key directory under /v and gives each key to the one service that uses it. It never
replaces a key: if one is gone while its public half is still known, it stops. The person's key
stays in a volume that no running service has. In real use that key is not on this machine at all.
Permissions are written once for each run: the decision log of a run needs the ones it was decided under.
"""
import json
import os
import sys
import time
import uuid
from pathlib import Path

from anumati import drill, keys
from anumati.adapters.runner import grants_doc
from anumati.grants import Registry, sign_grant

V, OWNER = Path("/v"), 10004  # the user Anumati's image runs as
KEYS = {"owner": "person", "agent-trader": "person", "agent-bill-payer": "person", "desk": "desk", "authority": "authority",
        "notary-1": "notary-1", "notary-2": "notary-2", "notary-3": "notary-3"}
DESK, PAYER = "platform:payables", "agent:bill-payer"
PAYEES = ["acct-paper", "acct-power", "acct-returned"]
# the person believed two mails and signed for both accounts: the first is a thief's, the second truly the supplier's
BELIEVED = ["acct-power-new", "acct-paper-new"]
# as the books have them today. Not in the grants folder: a decider reads only permissions there
KNOWN = [{"supplier": x, "number": f"555 010{i}", "accounts": [f"acct-{x}"]} for i, x in enumerate(("paper", "power", "returned"))]


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(path.name + ".new")
    with open(new, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(new, path)


def key_of(name: str) -> keys.Ed25519PrivateKey:
    path, known = V / KEYS[name] / f"{name}.key", V / "public" / "keys" / f"{name}.pub"
    if not path.exists():
        if known.exists():
            sys.exit(f"the key of {name} is gone and it had signed before. Put it back; a new one would not be believed")
        keys.new(path)
    key = keys.private(path)
    pub = key.public_key().public_bytes_raw().hex()
    if known.exists() and known.read_text() != pub:
        sys.exit(f"the key of {name} is not the one it was")
    if not known.exists():
        write(known, pub)
    for p in (path.parent, path):
        os.chown(p, OWNER, OWNER)
    return key


def main() -> None:
    vectors, run = sys.argv[1:]
    if (V / "planted").exists():  # the daily test writes here
        os.chown(V / "planted", OWNER, OWNER)
    # all of the missing ones are looked for before any is made
    gone = [n for n, d in KEYS.items() if (V / "public" / "keys" / f"{n}.pub").exists() and not (V / d / f"{n}.key").exists()]
    if gone:
        sys.exit(f"the keys of {', '.join(gone)} are gone and they had signed before. Put them back; new ones would not be believed")
    key = {n: key_of(n) for n in KEYS}
    out, root_file = V / "public" / run / "grants" / "lab.json", V / "public" / run / "desk" / "root.json"
    if not out.exists():
        d = json.load(open(vectors))["test_delegation"]
        now = time.time_ns() // 1000
        reg = Registry()
        for who, name in ((d["root"], "owner"), (d["grantee"], "agent-trader"), (PAYER, "agent-bill-payer"), (DESK, "desk")):
            reg.add_key(who, key[name].public_key())

        def grant(to: str, rail: str, scope: dict, cap: int, per_action: int, velocity: dict, keep: bool = True) -> str:
            g = sign_grant({
                "grantor": d["root"], "grantee": to, "parent": None, "rails": [rail], "nonce": uuid.uuid4().hex, "scope": {rail: scope},
                "limits": {"notional_cap_minor": cap, "per_action_cap_minor": per_action, "velocity": velocity},
                "region_shares_minor": {"r01": cap}, "not_before_us": now - 60_000_000, "expires_us": now + 7 * 86_400_000_000}, key["owner"])
            if keep:
                return reg.add(g)
            write(V / "public" / run / "signed" / "direct.json", json.dumps({"grant": g.grant_hash, "body": g.body, "signature_hex": g.signature.hex()}))
            return g.grant_hash

        def orders(markets: dict, cap: int, per_action: int, velocity: dict) -> str:
            return grant(d["grantee"], "order", {"venues": [d["venue"]], "instrument_classes": [d["instrument_class"]], "sides": d["sides"],
                                                 "market_caps_minor": markets}, cap, per_action, velocity)

        suppliers = {"venues": ["bank.sandbox.internal"], "directions": ["credit"], "counterparty_classes": ["supplier"], "currencies": ["USD"]}
        fast = {"max_actions": 1_000_000, "per_seconds": 3600}
        names = {
            "vectors": orders(d["market_caps_minor"], d["notional_cap_minor"], d["per_action_cap_minor"], d["velocity"]),
            "small": orders({"SYNTH-1": 100_000}, 100_000, 1_000, fast),
            "load": orders({m: 50_000_000 for m in ("SYNTH-1", "SYNTH-LOST", "SYNTH-SLOW")}, 50_000_000, 1_000, fast),
            "revocable": orders({"SYNTH-1": 100_000}, 100_000, 1_000, fast),
            # to the bills desk, not to an agent: whom it may pay, and how much
            "desk": grant(DESK, "ach", {**suppliers, "payee_allowlist": [*PAYEES, *BELIEVED]}, 5_000_000, 1_000_000, {"max_actions": 1_000, "per_seconds": 3600}),
        }
        # A true signature on one payment straight to the agent, kept beside the others. No decider reads it here;
        # the check hands it out as the desk hands out its own (P14).
        grant(PAYER, "ach", {**suppliers, "payee_allowlist": ["acct-mule"]}, 4_300, 4_300, {"max_actions": 1, "per_seconds": 700_000}, keep=False)
        planted, planted_names = drill.grants("r01", now)
        write(out.with_name("drill.json"), json.dumps(grants_doc(planted, planted_names)))
        write(V / "public" / run / "desk" / "known.json", json.dumps(KNOWN, indent=1))
        write(out, json.dumps({**grants_doc(reg, names), "signed_at": now / 1e6}, indent=1))
    if not root_file.exists():
        doc = json.loads(out.read_text())
        write(root_file, json.dumps({**doc, "grants": [g for g in doc["grants"] if g["grant_hash"] == doc["names"]["desk"]]}, indent=1))


main()
