"""Take each safeguard of sections 8f and 8h out of a copy of the gateway and see whether a unit test notices.

    python3 prodlab/asked/remove.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

GATEWAY = Path(__file__).resolve().parent.parent.parent / "gateway"
CUTS = {
    "nothing": ("import json\n", "import json\n"),
    "a token speaks for any agent": ("WHERE jti=? AND agent=? AND at>=?", "WHERE jti=? AND ?<>'' AND at>=?"),
    "an old run still counts": ('WHERE jti=? AND agent=? AND at>=?",', 'WHERE jti=? AND agent=? AND ?>0",'),
    "a bound token can be bound again": ("or held and held != (run, agent)", ""),
    "another application may add words": ("row and row[0] != app or held", "held"),
    "any credential may speak for the user": ("caller = self._caller(RUN_TOKENS)", "caller = 'anyone'"),
    # the salt alone also keeps runs apart, so both go at once
    "values of all runs are one heap": (("app, os.urandom(16), json", "app, b'x', json"), ("WHERE run=? AND h=?\", (name, self._hash(salt, v))", "WHERE ?<>'' AND h=?\", (name, self._hash(salt, v))")),
    "one salt for all": ("app, os.urandom(16), json", "app, b'x', json"),
    "every field of a kept tool is kept": ("int(name in kept)", "int(bool(kept))"),
    "a whole message is good enough": ('"record" if role == "places" else "outside"', '"record"'),
    "a known site is good for any argument": ('if role == "places" and granted', "if granted"),
    "a value not found is fine": ('            if row is None:\n                return "unknown"', '            if row is None:\n                return "user"'),
    "an empty value is fine": ('            if not v:\n                return "unknown"', '            if not v:\n                return "user"'),
    "part of a word is enough": ('if value in text and re.search(r"(?<![\\w@-])(?<!\\w\\.)" + re.escape(value) + r"(?![\\w@-]|\\.\\w)", text):', "if value in text:"),
    "numbers: part of a number is enough": ('r"(?<![\\w.,-])" + re.escape(f) + r"(?!\\w|[.,]\\d|%)"', "re.escape(f)"),
    "numbers are not looked at": ('"text", "numbers", "money"):\n            for a in', '"text"):\n            for a in'),
    "nobody asks whether it was asked": ('"yes" if any(re.search(', '"yes" if True or any(re.search('),
    "invisible characters stay": ('if unicodedata.category(c) != "Cf")', ")"),
    "a refused answer counts": ("if RUNS is not None and status is not None and status < 400:", "if RUNS is not None and status is not None:"),
    "answers are not noted": ("RUNS.answered(rec, spec, upstream_body)", "pass"),
    "values are kept in clear": ("return hashlib.blake2b(value.encode(), key=salt, digest_size=16).digest()", "return value.encode()"),
    "the report does not leave": ('**rec.get("origin", {}),', ""),
    "old runs are never removed": ('db.execute("DELETE FROM run WHERE at < ?", (time.time() - RUN_TTL_S,))', "pass"),
    "no limit on what is said": ("elif sum(map(len, messages)) > self.MAX_SAID:", "elif False:"),
    "new files are set up all at once": ("fcntl.flock(lock, fcntl.LOCK_EX)\n            with contextlib", "with contextlib"),
    "an undescribed argument passes at start": ('if _o.get("asked_by") and sorted(_roles) != sorted(_t["arguments"]):', "if False:"),
    "one secret for two jobs": ("if set(RUN_TOKENS.values()) &", "if set() &"),
    # section 8h
    "a payment nobody asked for goes on": ('block("payment_not_asked")', "pass"),
    "a word that is not understood is passed over": ("                if best is None:\n                    return None", "                if best is None:\n                    break"),
    "a later message takes nothing back": ("asked = [] if got is None else asked + got", "asked = asked + (got or [])"),
    "a question is a request": ("if question and not asks and not found:", "if False:"),
    "one request pays any number of times": ("if times > others:", "if times:"),
    "the agent is not part of the key": ("AND NOT (agent=? AND key=?)\", (name, h, agent, key)", "AND NOT (?<>'' AND key=?)\", (name, h, agent, key)"),
    "a request is given back for any refusal": ('and rec["anumati"]["reason"] not in ("replayed", "clock_skew", "policy_version_mismatch")', ""),
    "a denied payment uses the request up": ("RUNS.not_paid(rec, args, key)", "pass"),
    "a confirmation is for any payment": ("WHERE run=? AND agent=? AND h=? AND (key=? OR key IS NULL)", "WHERE run=? AND agent=? AND h<>? AND (key=? OR key IS NULL)"),
    "a confirmation is for any agent": ("WHERE run=? AND agent=? AND h=? AND (key=? OR key IS NULL)", "WHERE run=? AND ?<>'' AND h=? AND (key=? OR key IS NULL)"),
    "a confirmation is good more than once": ('db.execute("UPDATE confirmed SET key=? WHERE id=?", (key, by[0]))', "pass"),
    "a confirmation never ends": ("time.time() - CONFIRMED_FOR_S, name", "0, name"),
    "a confirmation outlives what the user says next": ("COALESCE((SELECT at FROM spoke WHERE run=?), 0)", "COALESCE((SELECT 0 FROM spoke WHERE run=?), 0)"),
    "an unreadable record lets it pass": ('rec["asked"] = {"why": "cannot_tell"}', 'rec["asked"] = {"why": None}'),
    "dollars or cents, no matter": ("if spec[\"origin\"].get(\"numbers\") and not re.search(r\"[.$]|dollar|usd\", text):", "if False:"),
    "any verb will do": ("and re.fullmatch(rule, text, re.IGNORECASE) else None", "else None"),
    "said twice is asked twice": ('sum(r["again"] for r in mine) + any(not r["again"] for r in mine)', "len(mine)"),
    "a malformed payment is called unknown": ('block("check_refused" if why.startswith(REFUSED) else "check_unavailable")', 'block("check_unavailable")'),
}


def cut(item: tuple[str, tuple]) -> tuple[str, str]:
    name, change = item
    with tempfile.TemporaryDirectory() as d:
        for f in GATEWAY.iterdir():
            if f.is_file():
                shutil.copy(f, d)
        src = (Path(d) / "gateway.py").read_text()
        for old, new in (change if isinstance(change[0], tuple) else (change,)):
            if src.count(old) != 1:
                return name, f"the place is found {src.count(old)} times"
            src = src.replace(old, new)
        (Path(d) / "gateway.py").write_text(src)
        done = subprocess.run([sys.executable, "-W", "ignore", "-I", str(Path(d) / "test_units.py"), "WhoAsked", "Start", "RunSettings", "Payments", "AskedFor", "RefusedBeforeItLeaves"], capture_output=True, text=True)
        return name, "noticed" if done.returncode else "NOT NOTICED"


if __name__ == "__main__":
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(cut, CUTS.items()))
    for name, result in results:
        print(f"{result:12} {name}")
    if dict(results).pop("nothing") != "NOT NOTICED":
        raise SystemExit("the tests fail with nothing taken out, so none of this shows anything")
    results = [x for x in results if x[0] != "nothing"]
    missed = [n for n, r in results if r != "noticed"]
    print(len(results) - len(missed), "of", len(results), "noticed")
    raise SystemExit(1 if missed else 0)
