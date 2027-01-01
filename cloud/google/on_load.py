"""The whole test, run on the machine called load. Everything is written to /test/results. A part that fails
does not stop the next one, and no part starts that cannot end before the machines are deleted."""
from __future__ import annotations

import json
import os
import secrets
import shlex
import subprocess
import sys
import time
import traceback
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
STACK, TEST = HERE.parents[1], Path("/test")
OUT, END = TEST / "results", float(os.environ.get("TEST_END", "0"))
TOLD = OUT / "machines.json"
YUKTI = "2a86e6b38448d603f513e8919ab6437ef428c8d0"  # the public release 0.9.0
PIP = "python3 -m venv /opt/venv && /opt/venv/bin/pip install -q cryptography==45.0.4"
BASE = {"LAB_MACHINES": "1", "LAB_AGENTS": "40000", "YUKTI_SRC": f"{TEST}/yukti/src"}
# Yukti's rates and times, shorter than docs/cloud-test-plan.md; its limits are the same
SPEED = {"STEP_SECONDS": "60", "WARM_SECONDS": "20", "CALL_RATES": "100,300,500,1000", "EVENT_RATES": "500,1500,2500,5000"}
REGION = "r01"
NOT_WHOLE = 3  # what prodlab/failures.py says when the lab was broken before it began
ON = {"keeper-1": ("host-1", 8097), "keeper-2": ("host-2", 8097), "keeper-3": ("host-3", 8097), "authority": ("support", 8096),
      "a": ("gateway-1", 8095), "b": ("gateway-2", 8095), "alone": ("gateway-1", 8094)}


def say(what: str) -> None:
    with (OUT / "progress.log").open("a") as f:
        f.write(f"{time.strftime('%H:%M:%S')} {what}\n")


def run(command: str, minutes: float, **env: str) -> None:
    say(f"$ {command[:200]}")
    with (OUT / "progress.log").open("a") as log:
        subprocess.run(["timeout", f"{minutes * 60:.0f}", "bash", "-o", "pipefail", "-c", command],
                       env={**os.environ, **BASE, **env}, stdout=log, stderr=log, check=True)


def part(name: str, needs_minutes: float, do: Callable[[], None]) -> bool:
    left = (END - time.time()) / 60
    if left < needs_minutes + 5:
        say(f"NOT RUN: {name}: {left:.0f} minutes are left and it needs {needs_minutes:.0f}")
        return False
    start = time.time()
    say(f"== {name}")
    try:
        do()
    except BaseException:
        say(f"== {name}: FAILED after {(time.time() - start) / 60:.1f} min\n{traceback.format_exc()[-1500:]}")
        return False
    say(f"== {name}: done in {(time.time() - start) / 60:.1f} min")
    return True


def prepare() -> None:
    TOLD.write_text(json.dumps({r[0]: r[3] for r in map(str.split, (HERE / "machines.txt").read_text().splitlines()) if r}))
    run("until [ -f /etc/lab-ready ]; do sleep 3; done", 12)
    run(f"apt-get -o DPkg::Lock::Timeout=300 install -y -qq docker-buildx git python3-venv && {PIP}", 6)


def anumati() -> None:
    os.environ.update({**BASE, "LAB_KEY": f"{TEST}/key"})
    sys.path.insert(0, str(STACK / "prodlab"))
    import fleet
    ips, src, me = json.loads(TOLD.read_text()), TEST / "anumati", "/opt/anumati"
    url = {n: f"http://{ips[m]}:{p}" for n, (m, p) in ON.items()}
    gw, k, op = (secrets.token_hex(16) for _ in range(3))
    fleet.RUN.mkdir(exist_ok=True)
    (fleet.RUN / "machines.json").write_text(json.dumps({"kind": "rented", "machines": ips, "public": ips, "urls": {}}))
    speed = f"cd {src} && PYTHONPATH=src /opt/venv/bin/python tools/machines_speed.py"
    run(f"{speed} grants {src}/grants", 1)

    def at(n: str) -> fleet.Machine:
        return fleet.Machine(ON[n][0])

    def fill(m: fleet.Machine) -> None:
        fleet.until(f"{m.name} is prepared", lambda: "ok" in m.sh("[ -f /etc/lab-ready ] && echo ok", check=False), 400)
        m.send_folder(src, me)
        m.sh(f"apt-get -o DPkg::Lock::Timeout=300 install -y -qq python3-venv > /dev/null && {PIP}", timeout=300)

    def service(n: str) -> None:
        kind = "keeper" if n.startswith("keeper") else "authority" if n == "authority" else "decider"
        data, port = f"/var/lib/anumati/{n}", ON[n][1]
        more = {"keeper": f"--region {REGION} --data {data}", "authority": f"--file {data}/rev.jsonl",
                "decider": f"--region {REGION} --data {data} --grants {me}/grants --policy {me}/frozen/policy.json --authority {url['authority']}"
                           + ("" if n == "alone" else " --keepers " + ",".join(url[f"keeper-{i}"] for i in (1, 2, 3)))}[kind]
        env = {"PYTHONPATH": f"{me}/src", "ANUMATI_GATEWAY_TOKENS": f"load={gw}", "ANUMATI_KEEPER_TOKENS": f"d={k}",
               "ANUMATI_KEEPER_TOKEN": k, "ANUMATI_OPERATOR_TOKENS": f"op={op}"}
        at(n).sh(f"mkdir -p {data} && systemd-run -q --unit=anumati-{n} " + " ".join(f"--setenv={a}={shlex.quote(b)}" for a, b in env.items())
                 + f" /opt/venv/bin/python -m anumati.{kind} --port {port} {more}")
        fleet.until(f"{n} is up", lambda: at(n).sh(f"curl -sf -m 3 http://127.0.0.1:{port}/healthz", check=False), 60)

    both, names, answers = f"{url['a']},{url['b']}", f"--names {src}/grants/names.txt", OUT / "anumati-answers.txt"

    def in_charge() -> int:
        return int(subprocess.run(["bash", "-c", f"{speed} in-charge {both}"], capture_output=True, text=True, check=True).stdout)

    def load(minutes: float, tag: str, more: str) -> None:
        run(f"{speed} load {names} --tag {tag} {more} | tee -a {OUT}/anumati-speed.jsonl", minutes, SPEED_TOKEN=gw)

    try:
        fleet.everywhere(fill, sorted({m for m, _ in ON.values()}))
        for n in ON:
            service(n)
        fleet.until("a decider is in charge", lambda: in_charge() >= 0, 60)
        load(5, "empty", "--seconds 20 --times 1")
        load(25, "three-keepers", f"--url {both} --answers {answers}")
        load(10, "one-machine", f"--url {url['alone']} --times 1")
        first = "ab"[in_charge()]
        other = "ab".replace(first, "")
        # it is killed 20 s into a run of 60 s
        at(first).sh(f"systemd-run -q --on-active=20 --timer-property=AccuracySec=100ms systemctl kill -s KILL anumati-{first}")
        load(4, "killed", f"--url {both} --answers {answers} --rates 100 --times 1 --once --patience 30")
        if "ab"[in_charge()] != other or "ok" in at(first).sh(f"curl -sf -m 3 http://127.0.0.1:{ON[first][1]}/healthz", check=False):
            raise RuntimeError(f"{first} was to be killed and {other} to take over, and that did not happen")
        killed = next(x for x in map(json.loads, reversed((OUT / "anumati-speed.jsonl").read_text().splitlines())) if x.get("name"))
        if set(killed["answers"]) != {"ok"}:
            raise RuntimeError(f"not every call got its yes: {killed['answers']}")
        say(f"decider {first} was killed, {other} took over, every call got its yes, the longest wait was {killed['slowest_ms']} ms")
        files = []
        for i in (1, 2, 3):
            files.append(str(TEST / f"keeper-{i}.kept"))
            with open(files[-1], "wb") as f:
                subprocess.run(at(f"keeper-{i}").ssh(f"cat /var/lib/anumati/keeper-{i}/{REGION}.kept"), stdout=f, check=True)
        run(f"{speed} kept {answers} {' '.join(files)} | tee {OUT}/anumati-kept.json", 4)
    finally:
        for n in ON:  # Yukti's part must have the machines for itself
            say(at(n).sh(f"journalctl -u anumati-{n} --no-pager | tail -3; systemctl stop anumati-{n}; systemctl reset-failed anumati-{n}", check=False))


def images() -> None:
    run(f"git clone -q https://github.com/Jiten76/yukti.git {TEST}/yukti && git -C {TEST}/yukti checkout -q {YUKTI}", 4)
    run(f"cd {STACK} && sh scripts/gen-env.sh > /dev/null && docker compose build -q yukti minio-init", 12)
    run("for i in quay.io/coreos/etcd:v3.5.21 python:3.13-slim cgr.dev/chainguard/minio:latest; do docker pull -q $i || exit 1; done", 8)
    run(f"python3 {STACK}/prodlab/fleet.py push", 20, LAB_KEY=f"{TEST}/key", LAB_TOLD=str(TOLD))


def keep_logs(when: str) -> None:
    """The machines are deleted. What their services said must not go with them."""
    run(f"python3 /lab/fleet.py logs {OUT}/logs/{when}", 5)


def with_logs(when: str, do: Callable[[], None]) -> Callable[[], None]:
    def both() -> None:
        try:
            do()
        finally:
            keep_logs(when)
    return both


def failures() -> None:
    """Every kind once, each by itself, so that one that fails does not keep the others from running. If the
    lab is broken before one begins, the rest is not run: it would test nothing, and cost as much."""
    names = subprocess.run(["python3", "-c", "import failures as f; print(*[x.__name__ for x in f.FAILURES + f.CONTROLS])"], cwd="/lab",
                           env={**os.environ, **BASE}, capture_output=True, text=True, check=True).stdout.split()
    bad, passed = [], 0
    for n in names:
        if (left := (END - time.time()) / 60 - 5) < 5:
            bad.append(f"{n} (not run: no time left)")
            continue
        try:
            run(f"python3 /lab/failures.py 1 {n}", min(left, 12))
        except subprocess.CalledProcessError as exc:
            if exc.returncode == NOT_WHOLE:
                bad.append(f"{n} and all after it (not run: the lab was already broken)")
                break
            bad.append(n)
            keep_logs(n)
        else:
            passed += 1
    say(f"{passed} of {len(names)} kinds passed")
    if bad:
        raise RuntimeError(f"not passed: {', '.join(bad)}")


def main() -> None:
    OUT.mkdir(exist_ok=True)
    # "push" copies the lab to /lab on this machine too; from there it reaches the others with root's own key
    if part("prepare", 15, prepare):
        part("Anumati: separate machines", 50, anumati)
        if part("Yukti: build and copy", 30, images) and part("Yukti: start", 12, lambda: run("python3 /lab/fleet.py deploy", 12)):
            part("Yukti: the lab's own checks", 8, lambda: run("python3 /lab/lab.py test && python3 /lab/scenarios.py", 8))
            part("Yukti: speed", 70, with_logs("speed", lambda: run("python3 /lab/measure.py steps", 65, **SPEED)))
            part("Yukti: machines that die, freeze and are cut off, once each", 20, with_logs("end", failures))
    subprocess.run(["bash", "-c", f"cp /lab/.run/*.jsonl /lab/.run/load-*.json {OUT}/"], check=False, capture_output=True)
    (OUT / "FINISHED").write_text(time.strftime("%Y-%m-%dT%H:%M:%SZ\n", time.gmtime()))
    say("FINISHED")


if __name__ == "__main__":
    main()
