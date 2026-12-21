"""CONTRACT-1: Anumati's gateway contract is the one pinned in docs/anumati-contract.pin.

Reads the file from the Anumati checkout (never a copy), checks its SHA-256 against the
pin, and recomputes every action_id derivation vector with an implementation written
here, independent of Anumati's code. Prints one JSON result. Result PENDING, never PASS,
if the Anumati checkout is not present.

Not yet checked here: that the gateway builds each case's action. The gateway has no
action builder until check() is wired (interface section 6, after Anumati M1).
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pin = dict(line.split("=", 1) for line in open(os.path.join(ROOT, "docs", "anumati-contract.pin")).read().split("\n")
           if "=" in line and not line.startswith("#"))
path = os.path.normpath(os.path.join(ROOT, pin["path"]))
out = {"id": "CONTRACT-1", "about": "Anumati's gateway contract matches the pinned hash, and its action_id vectors reproduce independently"}
if not os.path.exists(path):
    out.update(result="PENDING", detail=f"Anumati checkout not found at {pin['path']}")
else:
    raw = open(path, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    doc = json.loads(raw)
    a = doc["action_id"]
    ctx = bytes.fromhex(a["context_hex"])
    # canonical JSON as Anumati defines it: keys sorted, no spaces, ASCII only (\\u escapes)
    vec = [hashlib.sha256(ctx + json.dumps({"key": v["key"], "principal": v["principal"]}, sort_keys=True,
                                           separators=(",", ":"), ensure_ascii=True).encode()).hexdigest() == v["action_id"]
           for v in a["vectors"]]
    checks = [
        {"what": "SHA-256 equals the pin", "expected": pin["sha256"], "observed": got, "ok": got == pin["sha256"]},
        {"what": "context is anumati.action-id/0 and a 0x00 byte", "expected": "anumati.action-id/0\\x00",
         "observed": repr(ctx)[2:-1], "ok": ctx == b"anumati.action-id/0\x00"},
        {"what": "every action_id vector reproduces", "expected": [True] * len(vec), "observed": vec, "ok": all(vec)},
    ]
    out.update(result="PASS" if all(c["ok"] for c in checks) else "FAIL", checks=checks,
               observed={"cases": len(doc["cases"]), "schema": doc["schema"], "anumati_commit_pinned": pin["anumati_commit"]})
print(json.dumps(out))
sys.exit(1 if out["result"] == "FAIL" else 0)
