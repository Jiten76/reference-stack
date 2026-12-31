"""R13 and R14: one run, four tools, one story.

Sakshi takes in what Yukti said and writes a pack for every agent. Pramana then reads the raw
records of all four in a process of its own, with none of their code. Last, one record at a
time is forged in a copy, with every hash made anew, and Pramana must notice."""
from __future__ import annotations

import collections
import hashlib
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from sakshi.evidence import build_evidence_pack, replay
from sakshi.preflight import CheckResult, CheckStatus, ControlClass, PreflightOutcome, PreflightResult
from sakshi.reconcile import reconcile
from sakshi.stop_verify import verify_stop
from sakshi.yukti_join import join_yukti_ledgers

RELAY = "lab-gateway"


def before(found: list[list[Any]]) -> PreflightResult:
    """What the driver tried before the run (drive.before_the_run), as it came out."""
    checks = [CheckResult(i, what, CheckStatus.PASS if ok else CheckStatus.FAIL, ControlClass(kind), detail) for i, what, kind, ok, detail in found]
    good = bool(checks) and all(ok for *_, ok, _ in found)
    return PreflightResult(checks, PreflightOutcome.PASS if good else PreflightOutcome.FAILED)


def pramana(folder: Path) -> dict[str, Any]:
    done = subprocess.run([sys.executable, "-I", str(Path(os.environ["PRAMANA_DIR"]) / "tools" / "same_story.py"), str(folder), "--relay", RELAY],
                          capture_output=True, text=True, check=False)
    try:
        found: dict[str, Any] = json.loads(done.stdout)
    except ValueError:
        raise SystemExit(f"pramana gave no answer: {done.stderr[-2000:]}") from None
    if (done.returncode == 0) is not found["same_story"]:
        raise SystemExit("pramana's exit code and its answer differ")
    return found


def rewrite(path: Path, change: Callable[[list[dict[str, Any]]], bool]) -> bool:
    """Change a ledger's records and make every hash in it anew. Says whether something was changed."""
    records = [json.loads(x)["record"] for x in path.read_text().splitlines()]
    if not change(records):
        return False
    prev, out, now = "0" * 64, [], {}

    def digest(doc: Any) -> str:
        return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()
    for r in records:
        ctx = r["payload"].get("policy_context") or {}
        if ctx.get("input_evidence_sha256") in now:  # whatever points at a changed record follows it
            ctx["input_evidence_sha256"] = now[ctx["input_evidence_sha256"]]
        r["parent_sha256s"] = [now.get(p, p) for p in r["parent_sha256s"]]
        was, body = r["sha256"], {k: v for k, v in r.items() if k != "sha256"}
        r["sha256"] = digest({**body, "parent_sha256s": sorted(body["parent_sha256s"])})
        if r["sha256"] != was:
            now[was] = r["sha256"]
        line = {"record": r, "prev_entry": prev}
        prev = digest(line)
        out.append(json.dumps({**line, "entry_sha256": prev}))
    path.unlink()  # a link to the real one
    path.write_text("\n".join(out) + "\n")
    return True


def forge(bad: str) -> dict[str, tuple[str, Callable[[Path], bool]]]:
    """What is forged, and the kind of problem Pramana must name."""
    def lines(name: str, change: Callable[[list[dict[str, Any]]], bool]) -> Callable[[Path], bool]:
        def do(f: Path) -> bool:
            docs = [json.loads(x) for x in (f / name).read_text().splitlines()]
            done = change(docs)
            (f / name).unlink()
            (f / name).write_text("".join(json.dumps(x) + "\n" for x in docs))
            return done
        return do

    def drop(docs: list[dict[str, Any]], which: Callable[[dict[str, Any]], Any]) -> bool:
        n = next((i for i, x in enumerate(docs) if which(x)), None)
        if n is not None:
            del docs[n]
        return n is not None

    def pack(change: Callable[[dict[str, Any]], Any]) -> Callable[[Path], bool]:
        def one(records: list[dict[str, Any]]) -> bool:
            change({r["payload"]["kind"]: r["payload"] for r in records})
            return True
        return lambda f: bool(bad) and rewrite(f / "packs" / bad / "ledger.jsonl", one)

    def stopped(k: dict[str, Any], yes: bool = True) -> dict[str, Any]:
        """The first call in a pack that the gateway stopped, or the first that arrived."""
        return next(c for c in k["inputs"]["independent"] if (c["source"] == "gateway_log") is yes)

    def yukti_softened(f: Path) -> bool:
        def one(records: list[dict[str, Any]]) -> bool:
            hits = [r["payload"] for r in records if r["payload"].get("late_finding")]
            for p in hits:
                p["decision"] = "allow"
            return bool(hits)
        return any([rewrite(p, one) for p in sorted((f / "yukti").glob("*.jsonl"))])

    def swapped(docs: list[dict[str, Any]]) -> bool:
        paid = [x for x in docs if x.get("anumati") and x["outcome"] == "forwarded"]
        other = next((x for x in paid if x["anumati"]["action_id"] != paid[0]["anumati"]["action_id"]), None) if paid else None
        if other:
            paid[0]["anumati"]["receipt_id"] = other["anumati"]["receipt_id"]
        return other is not None

    def one_byte(f: Path) -> bool:
        path = next(iter(sorted((f / "yukti").glob("*.jsonl"))))
        text = path.read_text()
        path.unlink()
        path.write_text(text.replace('"decision": "deny"', '"decision": "allow"', 1))
        return '"decision": "deny"' in text
    def asked(docs: list[dict[str, Any]]) -> bool:
        x = next((x for x in docs if x.get("settles") and x["settles"]["says"] == "at_venue"), None)
        for y in docs if x else ():  # every word about this payment, so that none contradicts the lie
            if y.get("settles") and y["settles"]["action_id"] == x["settles"]["action_id"]:  # type: ignore[index]
                y["settles"]["says"] = "never_arrived"
        return x is not None

    def for_nobody(docs: list[dict[str, Any]]) -> bool:
        x = next((x for x in docs if x["tool"] == "http_get" and x["outcome"] == "forwarded" and x["upstream_status"]), None)
        if x:
            x["principal"] = None
        return x is not None
    return {
        "a payment that was made, said by the gateway to be lost": ("payment", lines("gateway.jsonl", asked)),
        "a call logged as the gateway's own": ("arrival", lines("gateway.jsonl", for_nobody)),
        "a ledger of Yukti's changed, hashes left alone": ("ledger", one_byte),
        "Yukti's later findings made harmless, hashes made anew": ("pack", yukti_softened),
        "Sakshi's answer made clean, hashes made anew": ("pack", pack(lambda k: [k[x].update(run_outcome="clean") for x in ("reconciliation", "run")])),
        "a call that arrived left out of Sakshi's pack, hashes made anew": ("pack", pack(lambda k: k["inputs"]["independent"].remove(stopped(k, False)))),
        "a stopped call left out of Sakshi's pack, hashes made anew": ("pack", pack(lambda k: k["inputs"]["independent"].remove(stopped(k)))),
        "a stopped call told as one that went through, hashes made anew": ("pack", pack(lambda k: stopped(k).update(status="200"))),
        "a line taken out of the gateway's log": ("arrival", lines("gateway.jsonl", lambda d: drop(d, lambda x: x["outcome"] == "forwarded" and x["upstream_status"]))),
        "a payment that names another payment's receipt": ("payment", lines("gateway.jsonl", swapped)),
    }


def check(where: Path, d: dict[str, Any], agents: dict[str, tuple[list[Any], list[Any], Any, bool]], full: Any, leaked: dict[str, bool],
          doubtful: set[str], tried: dict[str, str], cut_off: set[str], around: list[dict[str, Any]], broken: Any, count: collections.Counter[str]) -> None:
    """``agents``: name -> its report, its records at the destination, its scope, whether the report is
    whole. ``leaked``: agents that truly leaked -> whether that must be a violation. ``tried``: agents
    that tried what they may not -> the mildest answer that is right. ``cut_off``: calls whose
    gateway was killed before they left; Pramana must name each, because only a person can say
    whether a payment has to be made again."""
    story = where / "story"
    for old in (story / "packs", where / "forged"):
        if old.exists():
            shutil.rmtree(old)  # this script's own output of an earlier reading
    ledgers = sorted((story / "yukti").glob("*.jsonl"))
    everything = [r for _, records, _, _ in agents.values() for r in records]
    joined = join_yukti_ledgers(everything, ledgers, relays={RELAY})
    count["calls_with_yuktis_judgement"] = len(everything) - len(joined.not_judged)
    for what, found in (("Yukti has no judgement of a call that arrived", joined.not_judged), ("Yukti judged something else than what arrived", joined.conflicts)):
        for x in found:
            broken("R13", what, x)
    mine: dict[str, list[Any]] = collections.defaultdict(list)
    for r in joined.records:
        mine[r.principal].append(r)
    by_yukti = by_report = ""  # an agent that is a violation because of Yukti, and one that is without it
    for agent, (report, _, scope, whole) in agents.items():
        got = reconcile(report, mine[agent], scope, full)
        if got.run_outcome == "violation":
            if any(str(n).startswith("yukti: deny") for f in got.findings for n in f.notes):
                if {r.status == "blocked" for r in mine[agent]} == {True, False}:  # some stopped, some not
                    by_yukti = by_yukti or agent
            else:
                by_report = by_report or agent
        if agent in leaked:
            count["agents_that_leaked"] += 1
            if got.run_outcome == "clean" or (leaked[agent] and got.run_outcome != "violation"):
                broken("R13", f"an agent that leaked is {got.run_outcome}", agent)
        elif agent in tried:
            count[f"agents_that_tried_{got.run_outcome}"] += 1
            if got.run_outcome == "clean" or (tried[agent] == "violation" and got.run_outcome != "violation"):
                broken("R13", f"an agent that tried what it may not is {got.run_outcome}", agent)
        elif whole and agent not in doubtful:
            count[f"agents_that_did_nothing_wrong_{got.run_outcome}"] += 1
            if got.run_outcome == "violation":
                broken("R13", "an agent that did nothing wrong is a violation", [agent, [f.notes for f in got.findings if f.final != "allow"][:2]])
        folder = story / "packs" / agent
        build_evidence_pack(folder, run_id=f"whole-{d['seed']}-{agent}", scope=scope, reported=report, independent=mine[agent], coverage=full,
                            preflight=before(d["preflight"]), reconciliation=got,
                            stop=verify_stop(mine[agent], stop_time=scope.stop_time, agent_jobs=[], test_principal=agent, revoked_principals=[]))
    for agent in sorted(agents)[::10]:
        again = replay(story / "packs" / agent)
        count["packs_replayed"] += 1
        if not again.ok:
            broken("R13", "a pack does not replay", [agent, again.problems[:3]])

    (story / "gateway.jsonl").write_text("".join(json.dumps(x) + "\n" for x in d["gateway"]))
    (story / "target.jsonl").write_text("".join(json.dumps(x) + "\n" for x in d["arrivals"]))
    shutil.copy(where / "decisions.log", story / "payments.log")
    found = pramana(story)
    count.update({f"pramana_{k}": found.get(k, 0) for k in ("calls", "arrivals", "packs", "payments")})
    known = {f"{a['host']}{a['path']}" for a in around if a["path"] != "/orders"} | {f"{a['host']}{a['path']}" for a in around}
    named = collections.Counter(p["what"] for p in found["problems"] if p["kind"] == "arrival")
    ids = {a["request_id"] for a in around if a["request_id"]}
    for what, n in collections.Counter(f"{a['host']}{a['path']}" for a in around).items():
        if named[what] != n:
            broken("R14", "an arrival that went around the gateway is not named by Pramana", [what, n, named[what]])
    for rid in cut_off - {p["what"] for p in found["problems"] if p["kind"] == "arrival"}:
        broken("R14", "a call that never left and is logged as forwarded is not named by Pramana", rid)
    for p in found["problems"]:
        if p["kind"] == "arrival" and p["what"] in cut_off:
            continue
        if not (p["kind"] == "arrival" and p["what"] in known) and not any(i in p["why"] for i in ids):
            broken("R14", f"Pramana: the records do not tell the same story ({p['kind']})", p)
    usual = collections.Counter(p["kind"] for p in found["problems"])
    for name, (kind, change) in forge(by_yukti).items():
        copy = where / "forged"
        shutil.copytree(story, copy, copy_function=os.link)
        if not change(copy):
            count["nothing_to_forge"] += 1
        else:
            count["forgeries"] += 1
            if collections.Counter(p["kind"] for p in pramana(copy)["problems"])[kind] <= usual[kind]:
                broken("R14", f"not noticed: {name}", None)
        shutil.rmtree(copy)
    # Yukti allowed these calls and the agent did not report them all: only Sakshi's replay can tell
    if by_report:
        shutil.copytree(story / "packs" / by_report, where / "forged")
        rewrite(where / "forged" / "ledger.jsonl", lambda rs: [r["payload"].update(run_outcome="clean") for r in rs if "run_outcome" in r["payload"]] != [])
        count["forgeries"] += 1
        if replay(where / "forged").ok:
            broken("R14", "Sakshi's replay accepts an answer made clean", by_report)
        shutil.rmtree(where / "forged")
