"""The lab on several machines.

    LAB_MACHINES=1 YUKTI_SRC=<yukti>/src <python> prodlab/fleet.py rehearse   # on a laptop
    LAB_MACHINES=1 YUKTI_SRC=<yukti>/src LAB_KEY=<private key> <python> prodlab/fleet.py push
                                       # to rented ones, which cloud/main.tf describes; the
                                       # rest is run on the machine called load
    LAB_MACHINES=1 <python> prodlab/fleet.py logs <folder>   # what every service said
    LAB_MACHINES=1 <python> prodlab/fleet.py down

Everything done to a machine is a command run on it as root: over SSH for a rented one, with
``docker exec`` for a rehearsal machine, which is a container with a Docker of its own, its
own disk and its own address. The rehearsal machines share one kernel and one clock.
"""
from __future__ import annotations

import gzip
import json
import os
import re
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE / ".run"
PLACES = {
    "host-1": ["etcd1", "pg1", "yukti-a"], "host-2": ["etcd2", "pg2", "yukti-b"],
    "host-3": ["etcd3", "pg3", "yukti-c"], "gateway-1": ["gateway-a"], "gateway-2": ["gateway-b"],
    "support": ["issuer", "minio", "bucket", "upstream"]}
WHERE = {s: m for m, services in PLACES.items() for s in services}
#: the names the upstream answers for, said once, in compose.yaml
OUTSIDE = re.search(r'EXTRA_NAMES: "([^"]+)"', (HERE / "compose.yaml").read_text())[1].split()
IMAGES = {"host": ["prodlab-patroni:local", "quay.io/coreos/etcd:v3.5.21", "prodlab-yukti:local"],
          "gateway": ["prodlab-gateway:local"],
          "support": ["python:3.13-slim", "cgr.dev/chainguard/minio:latest", "refstack-tools:local",
                      "prodlab-upstream:local"]}
NET, SUBNET = "prodfleet", "10.243.0"


def inventory() -> dict:
    return json.loads((RUN / "machines.json").read_text())


def names(ips: dict[str, str]) -> dict[str, str]:
    """Every name a service is found by, and its address."""
    return {**{s: ips[m] for s, m in WHERE.items()}, **{n: ips["support"] for n in OUTSIDE}}


class Machine:
    def __init__(self, name: str) -> None:
        told = inventory()
        self.name, self.kind, self.ip = name, told["kind"], told["machines"][name]
        # the owner's laptop reaches rented machines from outside, "load" from inside
        self.at = told["public"][name] if os.environ.get("LAB_KEY") else self.ip

    def ssh(self, command: str) -> list[str]:
        key = os.environ.get("LAB_KEY")
        return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={RUN}/known_hosts",
                *(["-i", key, "-o", "IdentitiesOnly=yes"] if key else []),
                f"ubuntu@{self.at}", "sudo sh -c " + shlex.quote(command)]

    def sh(self, command: str, *, check: bool = True, timeout: float = 180) -> str:
        """Run a shell command on this machine as root."""
        argv = (["docker", "exec", "-i", f"{NET}-{self.name}", "sh", "-c", command]
                if self.kind == "rehearsal" else
                self.ssh(command))
        done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=timeout)
        if check and done.returncode:
            raise SystemExit(f"{self.name}: {command[:200]}\n{(done.stderr or done.stdout)[-2000:]}")
        return done.stdout

    def compose(self, *args: str, check: bool = True) -> str:
        return self.sh("cd /lab && YUKTI_SRC=/src docker compose --env-file .run/secrets.env "
                       "$([ -f .run/fleet.env ] && echo --env-file .run/fleet.env) "
                       "-f compose.yaml -f fleet.yaml " + shlex.join(args), check=check)

    def send_folder(self, folder: Path, to: str, *without: str) -> None:
        if self.kind != "rehearsal":  # there it is the same folder
            self.feed(["tar", "-C", str(folder), "--no-xattrs", *[f"--exclude={w}" for w in without], "-cf", "-", "."],
                      f"mkdir -p {to} && tar -C {to} --no-same-owner -xf -")

    def feed(self, source: list[str], command: str) -> None:
        """What one command here writes goes to another there."""
        with subprocess.Popen(source, stdout=subprocess.PIPE) as out:
            subprocess.run(self.ssh(command), stdin=out.stdout, check=True, stdout=subprocess.DEVNULL)
        if out.returncode:
            raise SystemExit(f"{source[0]} failed")

    def crash(self) -> None:
        """As when the power fails: nothing gets to finish."""
        if self.kind == "rehearsal":
            subprocess.run(["docker", "kill", f"{NET}-{self.name}"], check=True, capture_output=True)
        else:  # the kernel resets at once, without writing anything to disk
            self.sh("echo 1 > /proc/sys/kernel/sysrq; "
                    "nohup sh -c 'sleep 0.3; echo b > /proc/sysrq-trigger' >/dev/null 2>&1 </dev/null &")

    def boot(self) -> None:
        if self.kind == "rehearsal":
            subprocess.run(["docker", "start", f"{NET}-{self.name}"], check=True, capture_output=True)
        until(f"{self.name} up", lambda: "ok" in self.sh("docker info >/dev/null 2>&1 && echo ok",
                                                         check=False, timeout=20), 240)

    def cut(self, *others: str) -> None:
        """No packet passes between this machine and those, in either direction."""
        for o in others:
            ip = inventory()["machines"][o]
            self.sh(f"iptables -I INPUT -s {ip} -j DROP; iptables -I OUTPUT -d {ip} -j DROP")

    def mend(self) -> None:
        self.sh("while iptables -D INPUT -j DROP $(iptables -S INPUT | grep -m1 -o -- '-s [0-9./]*') 2>/dev/null; do :; done; "
                "while iptables -D OUTPUT -j DROP $(iptables -S OUTPUT | grep -m1 -o -- '-d [0-9./]*') 2>/dev/null; do :; done")


def until(what: str, ready, seconds: float) -> float:  # noqa: ANN001
    start = time.monotonic()
    while time.monotonic() - start < seconds:
        try:
            if ready():
                return time.monotonic() - start
        except (subprocess.TimeoutExpired, OSError):
            pass
        time.sleep(0.3)
    raise AssertionError(f"{what}: not within {seconds:.0f} s")


def everywhere(do, machines=PLACES) -> list:  # noqa: ANN001
    with ThreadPoolExecutor(len(machines)) as pool:
        return list(pool.map(do, [Machine(m) for m in machines]))


def compose(*args: str, check: bool = True) -> str:
    """The lab's docker compose calls, each at the machine that runs the service."""
    if args[:2] == ("up", "-d") and not set(args) & set(WHERE):
        deploy()
        return ""
    if args[0] == "down":
        down()
        return ""
    named = [a for a in args if a in WHERE]
    if not named:
        return "".join(everywhere(lambda m: m.compose(*args, check=check)))
    if args[0] in ("exec", "run"):
        return Machine(WHERE[named[0]]).compose(*args, check=check)
    flags = [a for a in args if a not in WHERE]
    by: dict[str, list[str]] = {}
    for s in named:
        by.setdefault(WHERE[s], []).append(s)
    return "".join(everywhere(lambda m: m.compose(*flags, *by[m.name], check=check), by))


def rehearse() -> None:
    """Make the machines out of containers, then deploy to them as to rented ones."""
    ips = {m: f"{SUBNET}.{10 + i}" for i, m in enumerate(PLACES)}
    ports = {"host-1": {8000: 18001}, "host-2": {8000: 18002}, "host-3": {8000: 18003},
             "gateway-1": {8090: 18091}, "gateway-2": {8090: 18092}, "support": {8081: 18081}}
    url = {"yukti-a": 18001, "yukti-b": 18002, "yukti-c": 18003, "gateway-a": 18091,
           "gateway-b": 18092, "arrivals": 18081}
    RUN.mkdir(exist_ok=True)
    (RUN / "machines.json").write_text(json.dumps({"kind": "rehearsal", "machines": ips, "urls": {
        k: f"http://127.0.0.1:{p}" for k, p in url.items()}}))
    (RUN / "fleet.env").write_text("PG_WAL_KEEP=64MB\nPG_WAL_MAX=256MB\nPG_BUFFERS=64MB\n")
    import lab  # makes the secrets, which compose wants even to build
    lab.Keys.create()
    build()
    subprocess.run(["docker", "build", "-q", "-t", "prodlab-machine:local", "-f", str(HERE / "Dockerfile.machine"),
                    str(HERE)], check=True, capture_output=True)
    subprocess.run(["docker", "network", "create", "--subnet", f"{SUBNET}.0/24", NET], check=True, capture_output=True)
    hosts = [f"--add-host={n}:{ip}" for n, ip in names(ips).items()]

    def make(name: str) -> None:
        subprocess.run(["docker", "run", "-d", "--privileged", "--name", f"{NET}-{name}", "--hostname", name,
                        "--network", NET, "--ip", ips[name], "--memory", "1500m", *hosts,
                        *[f"-p=127.0.0.1:{out}:{inside}" for inside, out in ports[name].items()],
                        "-v", f"{NET}-{name}:/var/lib/docker", "-v", f"{HERE}:/lab",
                        "-v", f"{os.environ['YUKTI_SRC']}:/src:ro", "--tmpfs=/run",
                        "prodlab-machine:local"], check=True, capture_output=True)
        until(f"docker on {name}", lambda: "ok" in Machine(name).sh("docker info >/dev/null 2>&1 && echo ok",
                                                                    check=False), 60)
        images = IMAGES[name.split("-")[0]]
        subprocess.run(f"docker save {' '.join(images)} | docker exec -i {NET}-{name} docker load -q",
                       shell=True, check=True, capture_output=True)

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(make, PLACES))


def withheld(name: str) -> list[str]:
    """Files a machine does not need. Only "load" gets the keys that sign for agents."""
    if name == "load":
        return []
    out = ["issuer.pem", "human", "approval-*", "secrets.env"]
    if name.startswith("host"):
        return out + [f"pg{n}.key" for n in "123" if n != name[-1]]
    return [*out, "./.run/pg"]


def secrets_for(name: str, all_of_them: dict[str, str]) -> dict[str, str]:
    need = {"gateway": ("S3_", "GATEWAY_"), "support": ("S3_",)}.get(name.split("-")[0], ("",))
    return {k: v for k, v in all_of_them.items() if k.startswith(need)}


def push() -> None:
    """Copy the lab to rented machines."""
    if given := os.environ.get("LAB_TOLD"):  # cloud/google runs this on "load", which reaches all from inside
        ips = public = json.loads(Path(given).read_text())
    else:
        told = json.loads(subprocess.run(["terraform", f"-chdir={HERE.parent / 'cloud'}", "output", "-json"],
                                         check=True, capture_output=True, text=True).stdout)
        ips, public = told["machines"]["value"], told["public"]["value"]
    port = {"yukti": 8000, "gateway": 8090}
    RUN.mkdir(exist_ok=True)
    (RUN / "machines.json").write_text(json.dumps({"kind": "rented", "machines": ips, "public": public, "urls": {
        **{s: f"http://{ips[m]}:{port[s.split('-')[0]]}" for s, m in WHERE.items() if s.split("-")[0] in port},
        "arrivals": f"http://{ips['support']}:8081"}}))
    (RUN / "fleet.env").write_text("PG_WAL_KEEP=2GB\nPG_WAL_MAX=8GB\nPG_BUFFERS=4GB\nYUKTI_MEM=6g\nGATEWAY_PROCESSES=4\n")
    import lab
    lab.Keys.create()
    build()
    lines = "\n".join(f"{ip} {n}" for n, ip in names(ips).items())

    def fill(m: Machine) -> None:
        until(f"{m.name} is prepared", lambda: "ok" in m.sh("[ -f /etc/lab-ready ] && echo ok", check=False), 400)
        driver = m.name == "load"
        m.send_folder(HERE, "/lab", *withheld(m.name), "failures-*", "load-*", "measure-*",
                      "src-unsafe", "__pycache__", "known_hosts", "upstream-ca", "used")
        if not driver:
            mine = "".join(f"{k}={v}\n" for k, v in secrets_for(m.name, lab.SECRET).items())
            subprocess.run(m.ssh("umask 077 && cat > /lab/.run/secrets.env"), input=mine, text=True, check=True)
        m.sh(f"grep -q yukti-a /etc/hosts || echo {shlex.quote(lines)} >> /etc/hosts")
        if driver or m.name.startswith("host"):
            m.send_folder(Path(os.environ["YUKTI_SRC"]), "/src", "__pycache__")
        if driver:
            m.feed(["cat", os.environ["LAB_KEY"]], "umask 077 && mkdir -p /root/.ssh && cat > /root/.ssh/id_ed25519")
        else:
            m.feed(["docker", "save", *IMAGES[m.name.split("-")[0]]], "docker load -q")

    everywhere(fill, ips)
    print("now on load:  sudo LAB_MACHINES=1 YUKTI_SRC=/src python3 /lab/fleet.py deploy")


def build() -> None:
    subprocess.run(["docker", "compose", "--env-file", str(RUN / "secrets.env"), "-f", str(HERE / "compose.yaml"),
                    "-f", str(HERE / "fleet.yaml"), "build", "-q", "yukti-a", "gateway-a", "upstream", "pg1"],
                   check=True)


def deploy() -> None:
    """Start every service at its place, in the order they need one another."""
    (RUN / "upstream-ca").mkdir(exist_ok=True)
    support = Machine("support")
    support.sh("mkdir -p /lab/.run/upstream-ca && chmod 777 /lab/.run/upstream-ca")

    def start(*services: str):  # noqa: ANN202
        return lambda m: m.compose("up", "-d", "--no-build", "--no-deps", *[
            s for s in PLACES[m.name] if s.rstrip("123-abc") in services or s in services])

    hosts = [m for m in PLACES if m.startswith("host")]
    everywhere(start("etcd", "pg", "issuer", "minio", "bucket", "upstream"), [*hosts, "support"])
    until("the upstream's certificate", lambda: "BEGIN" in support.sh(
        "cat /lab/.run/upstream-ca/ca.pem", check=False), 60)
    if support.kind != "rehearsal":  # there the folder is shared
        ca = support.sh("cat /lab/.run/upstream-ca/ca.pem")
        for g in ("gateway-1", "gateway-2"):
            Machine(g).sh(f"mkdir -p /lab/.run/upstream-ca && echo {shlex.quote(ca)} > /lab/.run/upstream-ca/ca.pem")
    until("a primary with a standby", lambda: leader() and settled(2), 120)
    everywhere(start("yukti", "gateway"), [m for m in PLACES if m != "support"])


def cluster() -> list[dict]:
    """What Patroni says of its members, asked at whichever machine answers."""
    return cluster_seen_from()


def cluster_seen_from(*skip: str) -> list[dict]:
    """The same, not asking at the machines named: a cut-off one tells an old story."""
    for m in (x for x in ("host-1", "host-2", "host-3") if x not in skip):
        try:
            said = Machine(m).sh("wget -qO- -T 3 http://127.0.0.1:8008/cluster 2>/dev/null || "
                                 "curl -sm 3 http://127.0.0.1:8008/cluster", check=False, timeout=15)
            if said:
                return json.loads(said)["members"]
        except (subprocess.TimeoutExpired, ValueError, KeyError):
            pass
    return []


def leader() -> str | None:
    return next((m["name"] for m in cluster() if m["role"] == "leader" and m["state"] == "running"), None)


def settled(standbys: int = 2) -> bool:
    good = [m for m in cluster() if m["role"] != "leader" and m["state"] == "streaming"]
    return len(good) >= standbys


def logs(to: Path) -> None:
    """What every service on every machine said so far, and how it is. Rented machines are deleted,
    and on 2026-12-30 the reason why the gateways had stopped went with them."""
    to.mkdir(parents=True, exist_ok=True)

    def take(m: Machine) -> None:
        said = m.sh("docker ps -a --format '{{.Names}} {{.Status}}'; docker stats --no-stream; free -m; df -h /; "
                    "dmesg 2>/dev/null | grep -i 'out of memory\\|killed process' | tail -20; "
                    "for c in $(docker ps -aq); do echo; echo \"== $(docker inspect -f '{{.Name}} restarts={{.RestartCount}} "
                    "oom={{.State.OOMKilled}} exit={{.State.ExitCode}} started={{.State.StartedAt}}' $c)\"; "
                    "docker logs -t --tail 20000 $c 2>&1 | tail -c 8000000; done", check=False)
        with gzip.open(to / f"{m.name}.txt.gz", "wt") as f:
            f.write(said)

    everywhere(take)


def down() -> None:
    if inventory()["kind"] != "rehearsal":
        everywhere(lambda m: m.compose("down", "-v", check=False))
        return
    for m in PLACES:  # these containers and volumes were made by rehearse()
        subprocess.run(["docker", "rm", "-fv", f"{NET}-{m}"], capture_output=True, check=False)
        subprocess.run(["docker", "volume", "rm", f"{NET}-{m}"], capture_output=True, check=False)
    subprocess.run(["docker", "network", "rm", NET], capture_output=True, check=False)


def main() -> None:
    what = sys.argv[1]
    if what == "rehearse":
        rehearse()
    if what == "push":
        push()
    if what in ("rehearse", "deploy"):
        import lab
        lab.up()
    if what == "logs":
        logs(Path(sys.argv[2]))
    if what == "down":
        down()
        (RUN / "secrets.env").unlink(missing_ok=True)
        (RUN / "used").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
