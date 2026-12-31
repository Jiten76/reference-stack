"""Switch off one protection at a time and see that a rule in docs/protected-payments.md fails.

Usage: python3 scripts/protections_off.py [part of a name]

Needs a stack that scripts/smoke.sh has started. Each case gets logs, bills and keys of its own, in
volumes of its own, so the stack's are not touched; its Anumati services are replaced meanwhile, so
do not run it beside anything you need. Run scripts/smoke.sh again after it to have them back. The
first case changes nothing and has to pass, or the others would prove nothing. About twenty
minutes. The files are not edited: changed copies are mounted.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VOLUMES = ("anumati-public person-key authority-key authority desk-key bills decider-1 decider-2 keeper-1 keeper-2 keeper-3 "
           "notary-1 notary-2 notary-3 bankdata cases watch planted").split()
KEYS = (ROOT / "anumati" / "first_start.py").read_text()
CONFIG = json.loads(subprocess.run(["docker", "compose", "config", "--format", "json"], cwd=ROOT, env={**os.environ, "ANUMATI_RUN": "default"},
                                   check=True, capture_output=True, text=True).stdout)


def swap(text: str, *pairs: tuple[str, str]) -> str:
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"nothing to switch off: {old!r}")
        text = text.replace(old, new)
    return text


def deciders(*pairs: tuple[str, str]) -> dict:
    """Both deciders, started with a changed command."""
    # the run's name is filled in again when compose reads this file
    raw = CONFIG["services"]["decider-1"]["command"][2].replace("/default", "/${ANUMATI_RUN}")
    return {d: {"command": ["sh", "-c", swap(raw, *pairs)]} for d in ("decider-1", "decider-2")}


def without(service: str, *options: str) -> dict:
    """The service, started without these options and their values."""
    command = [x.replace("/default/", "/${ANUMATI_RUN}/") for x in CONFIG["services"][service]["command"]]
    for option in options:
        i = command.index(option)
        command = command[:i] + command[i + 2:]
    return {service: {"command": command}}


DERIVED = ("    keys.new(path)\n", "    __import__('anumati.grants'); path.write_text((__import__('anumati.grants', fromlist=['x']).harness_private_key('platform:payables')"
           " if name == 'desk' else keys.Ed25519PrivateKey.generate()).private_bytes_raw().hex()); path.chmod(0o600)\n")
OPEN = ('        write(out, json.dumps({**grants_doc', '''        names["load"] = grant(PAYER, "ach", {"venues": ["bank.sandbox.internal"], "directions": ["credit"], "counterparty_classes": ["supplier"],
                                             "currencies": ["USD"], "payee_allowlist": PAYEES}, 5_000_000, 100_000, fast)
        write(out, json.dumps({**grants_doc''')
# name: (services changed, first_start.py changed, steps of payments.sh, the checks that have to fail: these and no others)
ONE_DECIDER = swap((ROOT / "anumati" / "drill.sh").read_text(), ("http://decider-1:8095,http://decider-2:8095", "http://decider-1:8095"))
CASES: dict = {
    "nothing": ({}, KEYS, "races load bills quiet asked account direct block limits testlogins keepers restart drill audits around", ""),
    "the deciders tell no notary": ({d: {"environment": {"ANUMATI_NOTARIES": ""}} for d in ("decider-1", "decider-2")}, KEYS, "races bills audits", "PROT-9 PROT-10"),
    "withdrawals are signed with a derived key": ({**without("authority", "--key"), **deciders(('--authority-key "$$(cat /public/keys/authority.pub)"', ""))},
                                                  KEYS, "races bills audits", "PROT-9 PROT-10a"),
    "the desk signs with a derived key": ({}, swap(KEYS, DERIVED), "races bills audits", "PROT-5 PROT-9 PROT-10a"),
    "an agent holds a permission to pay any supplier": (deciders(("--region r01", "--region r01 --allow-open-grants"), (" --only-desk platform:payables", "")), swap(KEYS, OPEN), "bills", "PROT-3"),
    "no keepers": (deciders((" --keepers http://keeper-1:8097,http://keeper-2:8097,http://keeper-3:8097", "")), KEYS, "keepers", "PROT-8"),
    "one decider": ({"decider-2": {"command": ["sleep", "infinity"], "healthcheck": {"test": ["CMD", "true"]}}}, KEYS, "load restart", "PROT-7 PAY-LOAD"),
    "a decider can read the key for withdrawals": ({"decider-1": {"volumes": ["authority-key:/stray:ro"]}}, KEYS, "bills restart", "PROT-1"),
    "a lost key is replaced by a new one": ({}, swap(KEYS, ("    if gone:\n", "    if False:\n"), ("        if known.exists():\n            sys.exit", "        if known.exists():\n            known.unlink()\n        if False:\n            sys.exit")),
                                            "bills restart", "PROT-11"),
    "an order needs nobody's word": ({"gateway": {"environment": {"GATEWAY_ASKED_FOR": ""}}}, KEYS, "asked", "PROT-12"),
    "nobody calls about a new account": (without("bills", "--payees", "--known"), KEYS, "account drill", "PROT-13 PROT-18"),
    "a permission may go past the desk": (deciders((" --only-desk platform:payables", "")), KEYS, "direct", "PROT-14"),
    "a bookkeeper has no limits": (without("bills", "--clerk-bill-minor", "--clerk-alone-minor"), KEYS, "limits drill", "PROT-15 PROT-18"),
    "nobody watches the bank": ({"watch": {"command": ["sleep", "infinity"]}}, KEYS, "drill around", "PROT-16 PROT-18"),
    "an alarm goes to nobody else": (without("cases", "--tell-next"), KEYS, "drill", "PROT-18"),
    "the planted cases know one decider": ({"drill": {"volumes": ["DRILL:/work/drill.sh:ro"]}}, KEYS, "drill", "PROT-18"),
    "nobody knows the test's logins": ({**without("bills", "--drill-login"), **deciders((" --drill-login drill", ""))}, KEYS, "testlogins", "PROT-21"),
    "the bank's list is not kept": ({"upstream": {"environment": {"BANK_DATA": ""}}}, KEYS, "bills restart", "PROT-20"),
}


def main() -> None:
    wanted, bad = sys.argv[1] if len(sys.argv) > 1 else "", 0
    base = os.environ.get("COMPOSE_FILE", str(ROOT / "compose.yaml"))
    project = CONFIG["name"]
    for n, (name, (services, first_start, steps, must_fail)) in enumerate(CASES.items()):
        if wanted not in name:
            continue
        run = f"off{n}-{int(time.time())}"
        with tempfile.TemporaryDirectory(dir=ROOT / "results" / "local") as d:
            (Path(d) / "first_start.py").write_text(first_start)
            (Path(d) / "drill.sh").write_text(ONE_DECIDER)
            services = json.loads(json.dumps(services).replace("DRILL:", f"{d}/drill.sh:"))
            over = {"services": {**services, "keys": {"volumes": [f"{d}/first_start.py:/work/first_start.py:ro"]}},
                    "volumes": {v: {"name": f"{project}_{run}_{v}"} for v in VOLUMES}}
            (Path(d) / "off.json").write_text(json.dumps(over))
            env = {**os.environ, "COMPOSE_FILE": f"{base}{os.pathsep}{d}/off.json", "ANUMATI_RUN": run, "GATEWAY_RUN": run,
                   "ONLY": steps, "ANUMATI_ANSWER_WITHIN_S": "10"}

            def compose(*a: str) -> None:
                p = subprocess.run(["docker", "compose", *a], cwd=ROOT, env=env, capture_output=True, text=True)  # noqa: B023
                if p.returncode:
                    raise SystemExit(f"{name}: docker compose {' '.join(a[:3])}: {p.stderr[-600:]}")  # noqa: B023

            compose("up", "-d", "--wait", "--no-deps", "upstream")  # with an empty list: what an earlier case paid is not this one's
            compose("up", "--exit-code-from", "keys", "keys")
            compose("up", "-d", "--wait", "--no-deps", "authority", *(f"keeper-{i}" for i in (1, 2, 3)), *(f"notary-{i}" for i in (1, 2, 3)))
            p = subprocess.run(["sh", "scripts/start-deciders.sh"], cwd=ROOT, env=env, capture_output=True, text=True)
            if p.returncode:
                raise SystemExit(f"{name}: the deciders did not start: {p.stderr[-600:]}")
            compose("up", "-d", "--wait", "--no-deps", "cases", "bills", "watch")
            compose("up", "-d", "--wait", "--no-deps", "gateway")
            out = ROOT / "results" / "local" / run
            out.mkdir()
            env["YUKTI_RUN"] = env.get("YUKTI_RUN", "")
            subprocess.run(["sh", "scripts/payments.sh", str(out)], cwd=ROOT, env=env)
            got: dict = {}
            for f in sorted(out.glob("*.json")):
                try:
                    doc = json.loads(f.read_text())
                    found = [(r["id"], r["result"]) for r in doc.get("results", [])]
                    found += [(f.stem, "PASS" if doc["pass"] else "FAIL")] if "pass" in doc else []
                except ValueError:
                    found = []
                # a step that left no result has failed, and a pass never hides a failure with the same name
                for k, v in found or [(f"{f.stem} gave no result", "FAIL")]:
                    got[k] = v if got.get(k, "PASS") == "PASS" else got[k]
            # what this case made is removed: its containers first, then its volumes by their exact names
            compose("rm", "-sf", "keys", "withdraw-planted", "upstream", "watch", "cases", "authority", "decider-1", "decider-2", "bills", *(f"{k}-{i}" for k in ("keeper", "notary") for i in (1, 2, 3)))
            subprocess.run(["docker", "volume", "rm", *(f"{project}_{run}_{v}" for v in VOLUMES)], capture_output=True)
            failed = sorted(k for k, v in got.items() if v != "PASS")
            ok = bool(got) and failed == sorted(must_fail.split())
            bad += not ok
            print(f"{'ok  ' if ok else 'BAD '} {name}: {len(got)} checks, failed {failed or 'none'}" + f", needed {must_fail or 'none'}", flush=True)
    sys.exit(1 if bad else 0)


main()
