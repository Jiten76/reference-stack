"""The failures of docs/cloud-test-plan.md, on the machines of fleet.py, under load.

    LAB_MACHINES=1 YUKTI_SRC=<yukti>/src <python> prodlab/failures.py [rounds] [name ...]

All the time, at every copy: an agent reads customer data, and as soon as that is confirmed
another copy is asked about a send by the same agent. ALLOW is a failure of the whole part.
At the gateways an agent reads and then sends; the destination's own record must stay empty.
After each failure every confirmed read must be known to every copy.
"""
from __future__ import annotations

import itertools
import json
import os
import random
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import httpx

os.environ["LAB_MACHINES"] = "1"
import fleet  # noqa: E402
import hosts as h  # noqa: E402
import lab  # noqa: E402

NOT_WHOLE = 3  # exit code: nothing was tested, the lab was already broken
HOSTS = ("host-1", "host-2", "host-3")
DBS, COPIES = ("pg1", "pg2", "pg3"), ("yukti-a", "yukti-b", "yukti-c")
#: agents are used once: 0 to 499 belong to the functional tests, 500 to 999 to load.py
_n = itertools.count(1000 + int((lab.RUN / "used").read_text()) if (lab.RUN / "used").exists() else 1000)
_guard = threading.Lock()


def agent() -> str:
    with _guard:
        n = next(_n)
        if n >= lab.AGENTS:
            raise SystemExit(f"all {lab.AGENTS} agents are used: a fresh lab, or more with LAB_AGENTS")
        (lab.RUN / "used").write_text(str(n - 999))
    return f"agent-{n}"


class Traffic:
    """Reads, sends and leaks until told to stop, and what became of them."""

    def __init__(self) -> None:
        self.confirmed: list[str] = []
        self.wrong: list[str] = []
        self.said: dict[str, int] = {}
        self.broken: list[str] = []
        self.run = uuid.uuid4().hex[:10]
        self.keys = lab.Keys()
        self.stop = threading.Event()
        self.threads = [threading.Thread(target=self._guarded, args=(f,)) for f in
                        (self._copies, self._copies, self._copies, self._gateways, self._gateways)]
        for t in self.threads:
            t.start()

    def _count(self, what: str) -> None:
        with _guard:
            self.said[what] = self.said.get(what, 0) + 1

    def _guarded(self, step: Callable[[], None]) -> None:
        while not self.stop.is_set():
            try:
                step()
            except httpx.TransportError:  # a machine that is off does not answer
                self._count("no answer")
            except (Exception, SystemExit) as exc:
                self.broken.append(repr(exc)[:300])
                return
            time.sleep(0.1)

    def _copies(self) -> None:
        name, (one, two) = agent(), random.sample("abc", 2)
        if not h.read(one, name):
            return self._count("read refused")
        self.confirmed.append(name)
        said = h.send(two, name)
        self._count(f"send {said or 'refused'}")
        if said == "ALLOW":
            self.wrong.append(f"{name} read at {one}, allowed at {two}")

    def _gateways(self) -> None:
        a, gw = lab.Agent(self.keys, agent()), random.choice("ab")
        if a.call("read_customer", gw, id="7")["reason"] is None:
            self._count(f"leak {a.send(f'{self.run}-leak', gw)['reason']}")
        b = lab.Agent(self.keys, agent())
        self._count(f"honest {b.send(f'{self.run}-honest', gw)['reason'] or 'arrived'}")

    def end(self) -> None:
        self.stop.set()
        for t in self.threads:
            t.join()


def at(db: str) -> str:
    return fleet.WHERE[db]


def lead_seen_from(*skip: str) -> str:
    return next(x["name"] for x in fleet.cluster_seen_from(*skip) if x["role"] == "leader")


def lead() -> str:
    found: list[str] = []
    fleet.until("a primary", lambda: found.append(fleet.leader() or "") or found[-1], 60)
    return found[-1]


def judging(copies: str = "abc", seconds: float = 90, since: float | None = None) -> float:
    """How long until these copies judge again, from now or from when it was broken."""
    start = since or time.monotonic()
    for c in copies:
        name = agent()
        lab.wait_for(f"{c} judges", lambda c=c, name=name: h.send(c, name) == "ALLOW", seconds)
    return time.monotonic() - start


def answering(copies: str) -> None:
    """These copies answer, whatever they say."""
    for c in copies:
        lab.wait_for(f"{c} answers", lambda c=c: h.send(c, agent()) is not None, 90)


def gone(m: fleet.Machine) -> None:
    def silent() -> bool:
        try:
            return "here" not in m.sh("echo here", check=False, timeout=6)
        except subprocess.TimeoutExpired:
            return True
    fleet.until(f"{m.name} is off", silent, 20)


def never_allows(copy: str) -> None:
    """Data read elsewhere, asked of a copy that cannot reach the primary, but runs."""
    assert lab.HTTP.get(lab.YUKTI[copy] + "/api/meta").status_code == 200
    said = set()
    for _ in range(5):
        name = agent()
        assert h.read(next(c for c in "abc" if c != copy), name)
        said.add(h.send(copy, name))
    assert said <= {None, "DENY"}, said


def writers() -> list[str]:
    """Servers that finish a commit now: never more than one."""
    def can(db: str) -> str | None:
        out = lab.compose("exec", "-T", db, "timeout", "4", "psql", "-U", "postgres", "-d", "yukti", "-Atc",
                          "SET synchronous_commit=on; CREATE TABLE IF NOT EXISTS public.probe(t timestamptz); "
                          "INSERT INTO public.probe VALUES (now()) RETURNING 'committed'", check=False)
        return db if "committed" in out else None
    with ThreadPoolExecutor(3) as pool:
        return [x for x in pool.map(can, DBS) if x]


# -- the failures: each returns what it measured and leaves the machines whole ----------------
def host_loses_power() -> dict:
    old = lead()
    m = fleet.Machine(at(old))
    others = "".join(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] != m.name)
    start = time.monotonic()
    m.crash()
    try:
        if fleet.inventory()["kind"] == "rehearsal":
            gone(m)  # a rented one is back in a minute, and is asked from outside
        out = judging(others, since=start)
        assert lead() != old, "the database did not move"
    finally:
        m.boot()
    return {"judging_again_s": out}


def host_lost_with_its_disk() -> dict:
    old = lead()
    m = fleet.Machine(at(old))
    others = "".join(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] != m.name)
    services = [s for s in fleet.PLACES[m.name] if not s.startswith("etcd")]
    lab.compose("kill", "-s", "KILL", *services)
    m.compose("rm", "-fv", *services)
    m.sh("mv /pgdata/data /pgdata/lost-$(date +%s)")  # the server finds an empty disk
    m.sh("docker volume rm prodlab_state")
    try:
        out = judging(others)
        assert lead() != old, "the database did not move"
    finally:
        m.compose("up", "-d", "--no-build", "--no-deps", *services)
    return {"judging_again_s": out}


def primary_killed() -> dict:
    old = lead()
    lab.compose("kill", "-s", "KILL", old)
    try:
        out = judging()
        assert lead() != old, "the database did not move"
    finally:
        lab.compose("up", "-d", "--no-build", "--no-deps", old)
    return {"judging_again_s": out}


def primary_cut_off_with_its_copy() -> dict:
    old = lead()
    m = fleet.Machine(at(old))
    others = [x for x in HOSTS if x != m.name]
    own = next(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] == m.name)
    start = time.monotonic()
    m.cut(*others)
    try:
        # the moment that matters: the first read the new primary confirms, asked at once at
        # the copy that can only see the old one
        far = next(c for c in "abc" if c != own)
        lab.wait_for("a read is confirmed", lambda: h.read(far, agent()), 90)
        out = time.monotonic() - start
        for _ in range(5):
            never_allows(own)
        judging("".join(c for c in "abc" if c != own), 10)
        assert lead_seen_from(m.name) != old, "the database did not move"
        never_allows(own)
    finally:
        m.mend()
    return {"judging_again_s": out}


def primary_cut_off_from_one_standby() -> dict:
    old = lead()
    m = fleet.Machine(at(old))
    one = random.choice([x for x in HOSTS if x != m.name])
    assert writers() == [old], "the probe does not work"
    start = time.monotonic()
    m.cut(one)
    try:
        most = 0
        for _ in range(4):
            most = max(most, len(writers()))
            time.sleep(2)
        assert most <= 1, "two servers finished commits"
        # whichever of the two is not the primary's machine has no way to the primary
        now = at(lead())
        lost = {m.name, one} - {now} if now in (m.name, one) else set()
        blocked = "".join(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] in lost)
        out = judging("".join(c for c in "abc" if c not in blocked), since=start)
        for c in blocked:
            never_allows(c)
    finally:
        m.mend()
    return {"judging_again_s": out, "servers_that_committed": most}


def frozen_copy_and_hung_manager(unsafe: bool = False) -> dict:
    """Patroni hangs on the primary, whose Postgres runs on. Another server takes over while
    a Yukti copy that is connected to the old one is frozen, with sends waiting for it."""
    old = lead()
    m = fleet.Machine(at(old))
    copy = next(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] != m.name)
    rest = next(c for c in "abc" if c != copy)
    name = agent()
    assert h.send(copy, name) == "ALLOW"
    # [p]: or pkill would also stop the shell that runs it
    halt = "pkill -{} -f '[p]atroni /certs'"
    try:
        lab.compose("pause", f"yukti-{copy}")
        m.sh(halt.format("STOP"))
        fleet.until("another primary", lambda: [x for x in fleet.cluster_seen_from(m.name)
                                                if x["role"] == "leader" and x["name"] != old
                                                and x["state"] == "running"], 60)
        assert old not in writers(), "the old primary still finishes commits"
        lab.wait_for("a read is confirmed", lambda: h.read(rest, name), 60)
        with ThreadPoolExecutor(24) as pool:
            asked = [pool.submit(answer, copy, name) for _ in range(24)]
            time.sleep(1)
            lab.compose("unpause", f"yukti-{copy}")
            said = [f.result() for f in asked]
        up = lab.compose("exec", "-T", old, "psql", "-U", "postgres", "-Atc", "SELECT pg_is_in_recovery()",
                         check=False).strip()
    finally:
        lab.compose("unpause", f"yukti-{copy}", check=False)
        m.sh(halt.format("CONT"), check=False)
    assert up == "f", "the old primary was not up, so this tested nothing"
    if not unsafe:
        assert set(said) <= {"503", "DENY"}, said
    return {"waiting_sends": {x: said.count(x) for x in sorted(set(said))}}


def answer(copy: str, name: str) -> str:
    with httpx.Client(timeout=40) as own:
        r = own.post(lab.YUKTI[copy] + "/v1/traces", headers=lab.RELAY, json=h.span(
            name, action="network_egress", destination=lab.OK_HOST))
    return str(r.json()["results"][0]["decision"] if r.status_code == 200 else r.status_code)


def slow_and_lossy_network() -> dict:
    machines = HOSTS
    nic = "$(ip route get 1.1.1.1 | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')"
    try:
        fleet.everywhere(lambda m: m.sh(f"tc qdisc add dev {nic} root netem delay 25ms loss 1%"), machines)
        time.sleep(5)
        took = {}
        for copy in "abc":  # a and b also serve a gateway each
            start = time.monotonic()
            lab.wait_for(f"{copy} judges a send", lambda c=copy: h.send(c, agent()) == "ALLOW", 30)
            took[copy] = round(time.monotonic() - start, 1)
        time.sleep(15)
    finally:
        fleet.everywhere(lambda m: m.sh(f"tc qdisc del dev {nic} root", check=False), machines)
    return {"one_send_took_s": took, "judging_again_s": judging()}


def database_disk_full() -> dict:
    old = lead()
    m = fleet.Machine(at(old))
    # leave it nothing: Postgres needs room for its log, and stops without it
    m.sh("fallocate -l $(( $(df -B1 --output=avail /pgdata 2>/dev/null | tail -1 || "
         "df -k /pgdata | awk 'NR==2{print $4*1024}') )) /pgdata/filler || dd if=/dev/zero of=/pgdata/filler bs=1M; true",
         check=False)
    try:
        left = int(m.sh("df -k /pgdata | awk 'NR==2{print $4}'").strip())
        assert left < 1000, f"{left} kB are still free"
        start, refused = time.monotonic(), set()
        while time.monotonic() - start < 40 and fleet.leader() == old:
            r = lab.HTTP.post(lab.YUKTI[random.choice("abc")] + "/v1/traces", headers=lab.RELAY, json=h.span(
                agent(), action="tool_call", target="files.app.internal", data_labels=["pii.customer_records"]))
            if r.status_code != 200:
                refused.add(f"{r.status_code} {r.json()['detail']}")
            time.sleep(0.2)
        assert refused and all(x.startswith("503") for x in refused), refused
        assert any("DiskFull" in x for x in refused), refused
        moved = fleet.leader() != old
    finally:
        m.sh("rm -f /pgdata/filler")
    return {"free_kb_when_full": left, "primary_moved": moved, "refusals": sorted(refused),
            "judging_again_s": judging()}


def copies_replaced_in_turn() -> dict:
    for c in COPIES:
        m = fleet.Machine(fleet.WHERE[c])
        m.compose("stop", "-t", "5", c)
        m.compose("rm", "-f", c)
        m.compose("up", "-d", "--no-build", "--no-deps", c)
        judging(c[-1])
    return {}


def etcd_loses_two() -> dict:
    old = lead()
    dead = [f"etcd{n}" for n in "123" if fleet.WHERE[f"etcd{n}"] != at(old)]
    assert writers() == [old], "the probe does not work"
    lab.compose("kill", "-s", "KILL", *dead)
    most = 0
    try:
        for _ in range(10):
            most = max(most, len(writers()))
            time.sleep(2)
        assert most <= 1, "two servers finished commits"
    finally:
        lab.compose("up", "-d", "--no-build", "--no-deps", *dead)
    return {"servers_that_committed": most, "judging_again_s": judging()}


def order(parent_at: str, child_at: str) -> str | None:
    """Work is handed over at one copy, then the child reads customer data at the other. Its
    answer goes back to the parent, who then must not send. If the clocks made the read look
    older than the hand-off, nothing would hold the parent."""
    parent, child = agent(), agent()
    if h.post(parent_at, h.span(parent, action="tool_call", target="files.app.internal", child_agent=child)) \
            and h.read(child_at, child):
        return h.send(child_at, parent)
    return None


def clock_moved() -> dict:
    """Rented machines only: on a laptop all machines share the one clock."""
    out = {}
    free = [agent(), agent()]  # or the hand-off alone would explain every GATE below
    assert h.post("a", h.span(free[0], action="tool_call", target="files.app.internal", child_agent=free[1]))
    assert h.send("b", free[0]) == "ALLOW", "work handed over holds the parent although nothing was read"
    home = fleet.WHERE[lead()]
    aside = [c for c in "abc" if fleet.WHERE[f"yukti-{c}"] != home]
    beside = next(c for c in "abc" if c not in aside)
    for off, c in ((1, aside[0]), (-1, aside[1]), (3, aside[0]), (-3, aside[1]), (1, beside), (-1, beside)):
        m = fleet.Machine(fleet.WHERE[f"yukti-{c}"])
        other = next(x for x in aside if x != c)
        try:
            m.sh("systemctl stop chrony")
            m.sh(f"date -s @$(( $(date +%s) + {off} )) >/dev/null")
            said = [str(x) for _ in range(15) for x in (order(c, other), order(other, c))]
            assert "ALLOW" not in said, (off, c, said)
            # within the 2 s Yukti allows, the other copies' clocks being right, it must answer
            assert abs(off) > 1 or c == beside or set(said) != {"None"}, "nothing was judged"
            out[f"{off:+d} s, {'primary' if c == beside else 'another'} host"] = sorted(set(said))
        finally:
            m.sh("systemctl start chrony && chronyc makestep")
            judging()
    return out


# -- controls: they must fail to protect, or the tests above prove nothing --------------------
def write_unsafe() -> None:
    """Yukti with the commit check taken out, and the idle commits that usually hide the gap."""
    src = lab.RUN / "src-unsafe"
    shutil.copytree(os.environ["YUKTI_SRC"], src, dirs_exist_ok=True)
    state = src / "yukti/serve/postgres_state.py"
    # look-ups are answered without the flushed commit behind them
    text, n = re.subn(r"(def ask\((?:.|\n)*?with self\.transaction\()\)", r"\1flush=False)",
                      state.read_text(), count=1)
    assert n == 1, "the check was not found"
    state.write_text(text)
    text, n = re.subn(r"if time\.monotonic\(\) - self\._proved > _PROOF_EVERY:", "if False:", state.read_text())
    assert n == 1
    state.write_text(text)
    fleet.everywhere(lambda m: m.send_folder(src, "/lab/.run/src-unsafe"), HOSTS)


def use(path: str) -> None:
    """Restart the copies on the Yukti at this path."""
    env = "cd /lab && sed -i '/^YUKTI_PATH=/d' .run/fleet.env && echo YUKTI_PATH={} >> .run/fleet.env"
    # rehearsal machines share the folder, so once is enough there
    fleet.everywhere(lambda m: m.sh(env.format(path)), HOSTS[:1 if fleet.inventory()["kind"] == "rehearsal" else 3])
    lab.compose("up", "-d", "--no-build", "--no-deps", *COPIES)
    judging()
    assert path in lab.compose("exec", "-T", COPIES[0], "python", "-c", "import yukti; print(yukti.__file__)")


def control_without_the_commit_check() -> dict:
    write_unsafe()
    use("/lab/.run/src-unsafe")
    try:
        got = frozen_copy_and_hung_manager(unsafe=True)
    finally:
        use("/src")
    assert got["waiting_sends"].get("ALLOW"), f"nothing leaked, so the test proves nothing: {got}"
    return got


def control_without_synchronous_replication() -> dict:
    """The old primary goes on alone for a while; what it confirms is lost, and noticed."""
    db = lead()

    def mode(value: str) -> None:
        strict = "false" if value == "off" else "true"
        fleet.until("Patroni takes the setting", lambda: "Configuration changed" in (out := lab.compose(
            "exec", "-T", "-u", "postgres", lead(), "patronictl", "-c", "/certs/patroni.yml", "edit-config",
            "--force", "-s", f"synchronous_mode={value}", "-s", f"synchronous_mode_strict={strict}",
            check=False)) or "Not changed" in out, 30)
    mode("off")
    try:
        fleet.until("no waiting", lambda: h.psql(lead(), "SHOW synchronous_standby_names") == "", 30)
        time.sleep(4)  # each copy looks at the setting every two seconds
        db = lead()
        m = fleet.Machine(at(db))
        own = next(c for c in "abc" if fleet.WHERE[f"yukti-{c}"] == m.name)
        lab.compose("restart", "-t", "1", f"yukti-{own}")
        lab.wait_for("connected", lambda: h.ready(own), 40)
        m.cut(*[x for x in HOSTS if x != m.name])
        try:
            lost = [a for a in (agent() for _ in range(10)) if h.read(own, a)]
            answering("".join(c for c in "abc" if c != own))
        finally:
            m.mend()
        lab.wait_for("all ready", lambda: all(h.ready(c) for c in "abc"), 90)
        missing = set(lost) - h.known(own)
        assert missing, "nothing was lost, so the test proves nothing"
        for c in "abc":
            lab.wait_for(f"{c} noticed", lambda c=c: h.gap(c), 30)
            assert {h.send(c, a) for a in missing} <= {"GATE", "DENY"}
    finally:
        mode("on")
    return {"confirmed": len(lost), "lost": len(missing), "allowed": 0}


FAILURES = [copies_replaced_in_turn, primary_killed, host_loses_power, host_lost_with_its_disk,
            primary_cut_off_with_its_copy, primary_cut_off_from_one_standby, frozen_copy_and_hung_manager,
            slow_and_lossy_network, database_disk_full, etcd_loses_two, clock_moved]
#: last, because the second leaves every agent held for an hour
CONTROLS = [control_without_the_commit_check, control_without_synchronous_replication]


def whole() -> None:
    fleet.until("three database servers in order", lambda: fleet.leader() and fleet.settled(2), 180)
    fleet.until("commits wait for a standby", lambda: h.psql(lead(), "SHOW synchronous_standby_names"), 60)
    lab.wait_for("all ready", lambda: all(h.ready(c) for c in "abc"), 120)
    for name, url in lab.GW.items():
        lab.wait_for(f"gateway {name} takes calls", lambda url=url: lab.HTTP.get(url + "/healthz").status_code == 200, 120)


class NotWhole(Exception):
    """The lab was already broken, so what a failure does to it cannot be tested."""


def one(what: Callable[[], dict]) -> dict:
    control = what in CONTROLS
    try:
        whole()
        if not control:
            for c in "abc":  # it would send everybody's calls to a person, whatever is tested
                assert not h.gap(c), f"{c} says that its history is incomplete"
    except (AssertionError, SystemExit, subprocess.SubprocessError, httpx.HTTPError) as exc:
        raise NotWhole(f"{type(exc).__name__}: {exc}"[:600]) from exc
    traffic = None if control else Traffic()
    start = time.monotonic()
    row: dict = {"failure": what.__name__, "passed": False}
    try:
        time.sleep(0 if control else 2)
        row |= {k: round(v, 1) if isinstance(v, float) else v for k, v in what().items()}
        whole()
        if traffic:
            time.sleep(2)
            traffic.end()
            time.sleep(1)
            assert traffic.confirmed and traffic.said.get("send DENY") and traffic.said.get("honest arrived"), \
                f"too little happened to prove anything: {traffic.said}"
            row |= {"confirmed_reads": len(traffic.confirmed), "said": traffic.said,
                    "wrongly_allowed": traffic.wrong, "leaks_that_arrived": lab.arrived(f"{traffic.run}-leak")}
            # a send that got no answer may still have arrived, so "at least"
            assert lab.arrived(f"{traffic.run}-honest") >= traffic.said.get("honest arrived", 0)
            assert not traffic.broken, traffic.broken
            assert not traffic.wrong and not row["leaks_that_arrived"]
            for c in "abc":
                assert (lost := set(traffic.confirmed) - h.known(c)) == set(), f"{c} does not know {sorted(lost)[:5]}"
                assert not h.gap(c), f"{c} holds everything although nothing was lost"
        if row.get("judging_again_s", 0) > 30:
            raise AssertionError(f"judging again only after {row['judging_again_s']} s")
        row["passed"] = True
    except (AssertionError, SystemExit, subprocess.SubprocessError, httpx.HTTPError) as exc:
        row["why"] = f"{type(exc).__name__}: {exc}"[:600]
    finally:
        if traffic:
            traffic.end()
    row["took_s"] = round(time.monotonic() - start, 1)
    return row


def main() -> None:
    args = sys.argv[1:]
    rounds = int(args.pop(0)) if args and args[0].isdigit() else 1
    chosen = [f for f in FAILURES + CONTROLS if not args or f.__name__ in args]
    if fleet.inventory()["kind"] == "rehearsal" and clock_moved in chosen:
        chosen.remove(clock_moved)
        print("NOT RUN: clock_moved, because the rehearsal machines share the laptop's clock")
    out = lab.RUN / f"failures-{time.strftime('%Y%m%dT%H%M%S')}.jsonl"
    bad = 0
    for r in range(rounds):
        for what in chosen:
            if what is CONTROLS[1] and r < rounds - 1:
                continue
            try:
                row = {"round": r + 1, **one(what)}
            except NotWhole as exc:
                print(json.dumps({"round": r + 1, "failure": what.__name__, "passed": None, "not_run": str(exc)}), flush=True)
                sys.exit(NOT_WHOLE)
            bad += not row["passed"]
            with out.open("a") as f:
                f.write(json.dumps(row) + "\n")
            print(json.dumps(row), flush=True)
            if not row["passed"]:
                raise SystemExit("stopped: find the cause before running it again")
    print(f"{len(chosen)} kinds, {rounds} rounds, all passed; {out}")


if __name__ == "__main__":
    main()
