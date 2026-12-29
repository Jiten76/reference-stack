"""Take one safeguard out of a copy of the code and run the same attack: the rule that the
safeguard serves must break. First an untouched copy, which must pass: otherwise a copy that
does not work at all would look like a removal that was noticed."""
from __future__ import annotations

import shutil
import tempfile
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
    ("Anumati: one key is decided once", "anumati", "anumati/check.py",
     "return _deny(ReasonCode.REPLAYED, [], f\"action {action['action_id']!r} already decided\")", "pass", "R4"),
    ("Anumati: the limit of a grant", "anumati", "anumati/check.py",
     # it stands in four places: the grant, its share for the region, and both for the market
     ["if spent + amount > g.body", "if spend.spent.get(h, 0) + amount > share:",
      "if spend.market_spent.get((h, market), 0) + amount > part:", "if held + amount > cap"], "if False and ", "R4"),
    ("Anumati: withdrawn permission", "anumati", "anumati/check.py",
     'return _deny(ReasonCode.REVOKED, chain, f"grant to {g.grantee} revoked")', "pass", "R4"),
]


def main(seed: int, seconds: float, code: tuple[str, str, str], only: str = "") -> int:
    from whole.drive import attack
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
    print(f"{len(missed)} removals not noticed" if missed else "every removal was noticed")
    return 1 if missed else 0
