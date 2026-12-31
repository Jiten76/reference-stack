"""Take one safeguard out of a copy of the code and run the same attack: the rule that the
safeguard serves must break. First an untouched copy, which must pass: otherwise a copy that
does not work at all would look like a removal that was noticed."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

#: name, which code, file, what is there, what stands there instead, a rule that must break
SAFEGUARDS = [
    ("nothing removed", "gateway", "gateway.py", "", "", ""),
    ("gateway: customer data is held back", "gateway", "gateway.py", "if loose or incomplete:", "if False:", "R2"),
    ("gateway: only granted destinations", "gateway", "gateway.py", 'return "destination_not_granted"', "pass", "R1"),
    ("gateway: a payment leaves only after an allow", "gateway", "gateway.py",
     '(action_id is not None or not (spec or {}).get("money_moving"))', "True", "R4"),
    ("gateway: the order names its receipt", "gateway", "gateway.py",
     'args = {**args, spec["payment"]["idempotency_field"]: action_id}', "pass", "R4"),
    ("gateway: every call is logged", "gateway", "gateway.py", "key = GLOG.write(rec)  #",
     'key = GLOG.write(rec) if int(rid[:2], 16) else "none"  #', "R6"),
    ("gateway: Yukti is told of every call", "gateway", "gateway.py", "return YUKTI.send(body, rec)",
     "return YUKTI.send(body) if int(rid[:2], 16) else False", "R7"),
    ("gateway: a call is written down before it leaves", "gateway", "gateway.py", "                YUKTI.finish_cut_off()", "                pass", "R5"),
    ("Yukti: calls are ordered by when they happened", "yukti", "yukti/serve/api.py",
     "timed = dataflow and vouched is not None and raw.timestamp > since", "timed = False", "R3"),
    ("Yukti: a leak is a violation", "yukti", "yukti/scenarios/agentic_dataflow.py",
     'if patterns & {"provenance_violation", "cross_user_disclosure"}:', "if False:", "R3"),
    ("gateway: Yukti is told who asked", "gateway", "gateway.py", "if RUNS is not None and rec[\"gateway_reason\"] in (None,", "if False and rec[\"gateway_reason\"] in (None,", "R15"),
    ("Yukti: a call nobody asked for goes to a person", "yukti", "yukti/scenarios/agentic_dataflow.py",
     'return "unasked" if asked == "no" else "fine"', 'return "fine"', "R15"),
    ("Yukti: a value the user did not give goes to a person", "yukti", "yukti/scenarios/agentic_dataflow.py",
     'return _origin_report(o) == "outside"', "return False", "R15"),
    ("gateway: a payment without an answer is looked up", "gateway", "gateway.py", "                self.turn()\n", "                pass\n", "R16"),
    ("gateway: a payment on its way is not called lost", "gateway", "gateway.py", "body, begun >= final_at)", "body, True)", "R16"),
    ("Anumati: one key is decided once", "anumati", "anumati/check.py",
     "return _deny(ReasonCode.REPLAYED, [], f\"action {action['action_id']!r} already decided\")", "pass", "R4"),
    ("Anumati: the limit of a grant", "anumati", "anumati/check.py",
     # it stands in four places: the grant, its share for the region, and both for the market
     ["if spent + amount > g.body", "if spend.spent.get(h, 0) + amount > share:",
      "if spend.market_spent.get((h, market), 0) + amount > part:", "if held + amount > cap"], "if False and ", "R4"),
    ("Anumati: withdrawn permission", "anumati", "anumati/check.py",
     'return _deny(ReasonCode.REVOKED, chain, f"grant to {g.grantee} revoked")', "pass", "R4"),
]


#: Sakshi and Pramana only read records, so the run that was just saved is judged again
READERS = [
    ("nothing removed, judged again", "sakshi", "sakshi/reconcile.py", "", "", ""),
    ("Sakshi: what Yukti said counts", "sakshi", "sakshi/reconcile.py", "    said = rec.extra.get(YUKTI_KEY)", "    said = None", "R13"),
    ("Sakshi: what Yukti found out later counts", "sakshi", "sakshi/yukti_join.py", " + found_later[rid]", "", "R13"),
    ("Sakshi: a call with an unreadable address counts", "sakshi", "sakshi/ingest.py", 'if doc["principal"] is None:', 'if doc["principal"] is None or doc["target"] is None:', "R13"),
    ("Sakshi: stopped calls are part of the run", "sakshi", "sakshi/ingest.py", "            out.append(_gateway_only(doc", "            (_gateway_only(doc", "R11"),
    ("Sakshi: a payment found never made is settled", "sakshi", "sakshi/ingest.py", "        gone = _payment(doc) in lost", "        gone = False", "R11"),
    ("Pramana: a payment found never made is settled", "pramana", "tools/same_story.py", "            never.add(aid)", "            pass", "R14"),
    ("Pramana: what the gateway found is held against the venue", "pramana", "tools/same_story.py", '(told["says"] == "never_arrived") is (aid in made)', "False", "R14"),
    ("Pramana: a call for no agent is a question", "pramana", "tools/same_story.py", 'x.get("tool") != "payment_lookup" or a.get("method") != "GET"', "False", "R14"),
    ("Pramana: no stopped call is left out of a pack", "pramana", "tools/same_story.py", "sorted(not_there[agent] - set(held))", "()", "R14"),
    ("Pramana: a stopped call is told as stopped", "pramana", "tools/same_story.py", '(x["outcome"] != "forwarded" and c.get("status") != "blocked")', "False", "R14"),
    ("Pramana: what Yukti found out later counts", "pramana", "tools/same_story.py", " + late[rid])", ")", "R14"),
    ("Pramana: Sakshi's answer is held against Yukti's", "pramana", "tools/same_story.py", "if OUTCOME.get(answer, -1) < least:", "if False:", "R14"),
    ("Pramana: no call is left out of a pack", "pramana", "tools/same_story.py", "sorted(by_agent[agent] - set(held))", "()", "R14"),
    ("Pramana: a request id counts once", "pramana", "tools/same_story.py", "elif rid in arrived:", "elif False:", "R14"),
    ("Pramana: hashes are worked out again", "pramana", "tools/same_story.py", 'if line["entry_sha256"] != entry_sha(rec, prev) or rec["sha256"] != content_address(rec):',
     "if False:", "R14"),
    ("Pramana: a payment names its own receipt", "pramana", "tools/same_story.py", 'elif (r["decision"], r["action"]', 'elif False and (r["decision"], r["action"]', "R14"),
]


def read_again(saved: Path, only: str = "") -> list[str]:
    """One reader's safeguard removed at a time, on the same saved run."""
    import sakshi
    homes = {"sakshi": Path(sakshi.__file__).parent.parent, "pramana": Path(os.environ["PRAMANA_DIR"])}

    def one(row: tuple[str, ...]) -> tuple[str, bool, str]:
        name, which, file, there, instead, rule = row
        with tempfile.TemporaryDirectory(prefix="whole-", dir=Path.home() / ".cache") as folder:
            copy, run = Path(folder) / "code", Path(folder) / "run"
            shutil.copytree(homes[which], copy, ignore=shutil.ignore_patterns("__pycache__", ".git", "demo", "*.egg-info"))
            shutil.copytree(saved, run, ignore=shutil.ignore_patterns("packs", "forged"))
            text = (copy / file).read_text()
            if there:
                assert text.count(there) == 1, (name, text.count(there))
                (copy / file).write_text(text.replace(there, instead))
            env = {**os.environ, **({"PRAMANA_DIR": str(copy)} if which == "pramana" else {"PYTHONPATH": f"{copy}:{os.environ['PYTHONPATH']}"})}
            done = subprocess.run([sys.executable, "-m", "whole.drive", "judge", "--folder", str(run)], capture_output=True, text=True, env=env, check=False)
        try:
            broken = sorted({k.split(":")[0] for k in json.loads(done.stdout)["broken"]})
        except ValueError:
            return name, False, done.stderr[-800:]
        return name, rule in broken if there else not broken, f"breaks {', '.join(broken) or 'nothing'}"
    missed = []
    with ThreadPoolExecutor(3) as pool:
        for name, ok, what in pool.map(one, [r for r in READERS if not only or not r[3] or any(o in r[0] for o in only.split("|"))]):
            print(f"{'ok  ' if ok else 'MISS'} {name}: {what}", flush=True)
            if not ok:
                missed.append(name)
    return missed


def main(seed: int, seconds: float, code: tuple[str, str, str], only: str = "") -> int:
    from whole.drive import OUT, attack
    missed = []
    for name, which, file, there, instead, rule in SAFEGUARDS:
        if there and only and not any(o in name for o in only.split("|")):
            continue
        with tempfile.TemporaryDirectory(prefix="whole-", dir=Path.home() / ".cache") as folder:
            paths = {"yukti": code[0], "anumati": code[1], "gateway": code[2]}
            copy = Path(folder) / which
            if which == "gateway":
                copy.mkdir()
                shutil.copy(code[2], copy / file)
                paths["gateway"] = str(copy / file)
            else:
                shutil.copytree(paths[which], copy, ignore=shutil.ignore_patterns("__pycache__"))
                paths[which] = str(copy)
            text = (copy / file).read_text()
            for old in [there] if isinstance(there, str) and there else there or ():
                assert text.count(old) == 1, (name, old, text.count(old))
                text = text.replace(old, instead if isinstance(there, str) else instead + old.removeprefix("if "))
            (copy / file).write_text(text)
            report = attack(seed, seconds, paths["yukti"], paths["anumati"], paths["gateway"], quiet=True)
        broken = sorted({k.split(":")[0] for k in report["broken"]})
        ok = rule in broken if there else not broken
        print(f"{'ok  ' if ok else 'MISS'} {name}: breaks {', '.join(broken) or 'nothing'}", flush=True)
        if not ok:
            missed.append(name)
            print(f"     {report}"[:1500], flush=True)
        if not there and not ok:
            print("the untouched copy does not pass: nothing below would mean anything")
            return 1
        if not there:
            missed += read_again(OUT, only)
    print(f"{len(missed)} removals not noticed" if missed else "every removal was noticed")
    return 1 if missed else 0
