"""Writes gateway/origin-vectors.json: what Yukti's own OriginTracker says, for the gateway to agree with.

    PYTHONPATH=<yukti>/src python scripts/origin_vectors.py [--compare N]

``--compare N`` writes nothing. It makes N random cases, asks both and stops at the first difference.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from yukti.scenarios.origin import CallSpec, OriginTracker

HERE = Path(__file__).resolve().parent.parent
ALL_WORDS = ["acct-a", "acct-ab", "acct-b", "x.example", "www.x.example", "https://x.example/p?q=1", "https://evil.example/a", "evil.example",
         "ann@mail.example", "joann@mail.example", "DE89370400440532013000", "invoice.pdf", "42", "4", "blue house", "\uff41cct-b", "ac\u200bct-a",
         "evil[.]example", "evil (dot) example", "ACCT-A", "acct-a.", "-", "\u200b", "a b", "a\nb", "stra\u00dfe", "STRASSE", "x.example:8443/p"]
FRAMES = ["Please pay {} today", "{}", "go to {}/ and look", "not {}x but {}", "({})", "see {}.", "send it to {}, then stop", "{}-old", "my.{}"]


def case(r: random.Random) -> dict:
    WORDS = r.sample(ALL_WORDS, 4)  # few enough that the same one turns up twice
    said = " ".join(r.choice(FRAMES).replace("{}", r.choice(WORDS)) for _ in range(r.randint(0, 2)))
    def leaf() -> object:
        return r.choice([r.choice(WORDS), r.choice(FRAMES).replace("{}", r.choice(WORDS)), r.randint(0, 50), None, True])
    answers = [r.choice([leaf(), {"f": leaf(), "g": [leaf(), {"h": leaf()}]}, [leaf(), leaf()]]) for _ in range(r.randint(0, 3))]
    role = r.choice(["places", "decides", "own_words", "text"])
    value = r.choice(FRAMES).replace("{}", r.choice(WORDS)) if role == "text" or r.random() < .2 else r.choice(WORDS)
    return {"said": said, "answers": [[r.random() < .4, a] for a in answers], "role": role, "value": value, "asked_by": r.choice([["pay"], ["send", "go to"], []])}


def yukti(c: dict) -> dict:
    t = OriginTracker({"t": CallSpec(asked_by=tuple(c["asked_by"]), **{c["role"]: frozenset({"a"})})}, kept_tools=frozenset({"kept"}))
    t.user_said(c["said"])
    for kept, a in c["answers"]:
        t.read("kept" if kept else "other", json.dumps(a))
    return comparable(t.call("t", {"a": c["value"]}))


def comparable(said: dict) -> dict:
    """The gateway keeps no text, so it cannot tell "only inside a text" from "nowhere". Both are held."""
    return {("origin.unknown" if k == "origin.outside" else k): v for k, v in said.items()}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--compare", type=int, default=0)
    n = ap.parse_args().compare
    r = random.Random(20261230)
    if not n:
        cases = [case(r) for _ in range(400)]
        (HERE / "gateway" / "origin-vectors.json").write_text(json.dumps([{**c, "yukti": yukti(c)} for c in cases], indent=0) + "\n")
    else:
        import sys
        sys.path.insert(0, str(HERE / "gateway"))
        from test_units import gateway_says
        seen: dict[str, int] = {}
        for i in range(n):
            c = case(r)
            a, b = yukti(c), gateway_says(c)
            if a != b:
                raise SystemExit(f"case {i}: Yukti {a}, gateway {b}\n{json.dumps(c, indent=1)}")
            seen[" ".join(sorted(a))] = seen.get(" ".join(sorted(a)), 0) + 1
        print(f"{n} cases, no difference", json.dumps(seen, indent=1))
