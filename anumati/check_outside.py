"""The outside audit of this stack's own logs, then of copies that an operator changed.

Usage: check_outside.py RUN DECIDER

The first has to find nothing. Each changed copy has to be found. Prints one JSON report like the other
checks. The changes are made in this container's memory: the real files are mounted read-only.
"""
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from anumati.decisionlog import frame, payload_of, read_frames
from anumati.receipt import seal
from anumati.revocation import make_record

RUN, DECIDER = sys.argv[1:]
PUB, TMP = Path("/public"), Path("/tmp")
LOG, OUT = Path(f"/{DECIDER}/{RUN}/r01.log"), Path(f"/authority/{RUN}/revocations.jsonl")
NOTARIES = ("notary-1", "notary-2", "notary-3")


def pub(name: str) -> str:
    return (PUB / "keys" / f"{name}.pub").read_text()


def seen(n: str, log: str) -> int:
    with urllib.request.urlopen(f"http://{n}:8099/v1/last?log={log}", timeout=3) as r:
        return int(json.load(r)["length"])


def outside(*more: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "anumati.outside_audit", "--region", "r01",
                           *(x for n in NOTARIES for x in ("--notary", f"{n}=http://{n}:8099={pub(n)}")), *more], capture_output=True, text=True)


def audit(log: Path, out: Path, *more: str) -> tuple[bool, list[str]]:
    p = outside("--log", str(log), "--withdrawals", str(out), "--policy", "/app/frozen/policy.json", "--grants", str(PUB / RUN / "grants"),
                "--handed-out", f"{OUT}.grants", "--authority-key", pub("authority"), *more)
    if not p.stdout:
        return False, [f"the audit did not run: {p.stderr[-300:]}"]
    got = json.loads(p.stdout)
    return got["pass"], got["failures"]


def main() -> None:
    results = []

    def record(cid: str, about: str, checks: list[tuple[str, object, object]], observed: object) -> None:
        results.append({"id": cid, "about": about, "result": "PASS" if all(e == o for _, e, o in checks) else "FAIL",
                        "checks": [{"what": w, "expected": e, "observed": o, "ok": e == o} for w, e, o in checks], "observed": observed})

    # on the running region, whose authority writes twice a second
    want = {"r01": len(read_frames(LOG.read_bytes())[0]), "withdrawals": OUT.read_bytes().count(b"\n")}
    end, told = time.time() + 20, {}
    while time.time() < end:
        told = {n: all(seen(n, log) >= k for log, k in want.items()) for n in NOTARIES}
        if all(told.values()):
            break
        time.sleep(0.5)
    ok, failures = audit(LOG, OUT)
    record("PROT-9", "every notary saw the whole log, and the outside audit finds nothing, lab keys included", [
        ("every notary has every record", dict.fromkeys(NOTARIES, True), told), ("the audit passes", True, ok)], {"records": want, "failures": failures[:10]})

    # copies, taken after the notaries were asked, as an auditor on another machine does it
    answers = str(TMP / "answers")
    if outside("--ask-first", answers).returncode:
        sys.exit("the notaries could not be asked")
    raw = LOG.read_bytes()
    docs, good, _ = read_frames(raw)
    lines = OUT.read_bytes()
    lines = lines[:lines.rfind(b"\n") + 1].splitlines()
    log, out = TMP / "r01.log", TMP / "revocations.jsonl"
    log.write_bytes(raw[:good])
    out.write_bytes(b"\n".join(lines) + b"\n")
    ok, failures = audit(log, out, "--answers", answers)
    record("PROT-10a", "copies that nobody changed pass, so what is found below is the change", [("the audit passes", True, ok)], {"failures": failures[:3]})

    receipts = [d["receipt"] for d in docs]
    paid = [i for i, r in enumerate(receipts) if r["decision"] == "allow"]
    hit = paid[len(paid) // 2]

    def changed(name: str, new: list[dict]) -> Path:
        path = TMP / f"{name}.log"
        path.write_bytes(b"".join(frame(payload_of(i, r)) for i, r in enumerate(new, 1)))
        return path

    body = {k: v for k, v in receipts[hit].items() if k not in ("receipt_id", "leaf_hash", "root_ref")}
    extra = seal({**body, "action": {**body["action"], "action_id": "ab" * 32}})
    revoked = next(i for i, x in enumerate(lines) if json.loads(x)["body"]["kind"] == "revoke")
    dropped = TMP / "dropped.jsonl"
    dropped.write_bytes(b"\n".join([*lines[:revoked], *lines[revoked + 1:]]) + b"\n")
    renumbered = TMP / "renumbered.jsonl"
    recs = [json.loads(x) for x in lines]
    # with the key that follows from the public source, which is how the authority signed until now
    recs[revoked:] = [make_record(b["seq"] - 1, b["issued_at_us"], b["kind"], b["grant"]) for b in (r["body"] for r in recs[revoked + 1:])]
    renumbered.write_bytes(b"\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() for r in recs) + b"\n")
    for what, args in {
        "one payment is taken out": (changed("out", receipts[:hit] + receipts[hit + 1:]), out),
        "one payment is written in": (changed("in", [*receipts[:hit + 1], extra, *receipts[hit + 1:]]), out),
        "the end is cut off": (changed("cut", receipts[:-3]), out),
        "a withdrawal is dropped": (log, dropped),
        "a withdrawal is dropped and the rest signed again with a derived key": (log, renumbered),
    }.items():
        ok, failures = audit(*args, "--answers", answers)
        real = [f for f in failures if not f.startswith("the audit did not run")]
        record("PROT-10", f"an operator changes the history: {what}", [("the audit fails", False, ok), ("it says why", True, bool(real))], {"failures": failures[:3]})
    print(json.dumps({"phase": "outside", "results": results}, indent=2))
    sys.exit(any(r["result"] != "PASS" for r in results))


main()
