"""../first-boot.sh, a Terraform template, filled in for one machine on Google.

    python3 fill_boot.py first-boot.sh machines.txt NAME UNTIL

Google runs a start script at every start, so it ends at once when the machine is ready. The machine's own
timer comes 20 minutes after the time at which Google deletes it: powering off earlier would cancel that time.
"""
import sys


def filled(boot: str, machines: str, name: str, until: int) -> str:
    rows = [line.split() for line in machines.splitlines() if line.strip()]
    changes = {
        "#!/bin/bash\n": "#!/bin/bash\n[ -f /etc/lab-ready ] && exit 0\n",
        "$(( $(date +%s) + ${minutes} * 60 ))": str(until + 1200),
        "shutdown -P +${minutes}": "shutdown -P +400",
        "${name}": name,
        "${hosts}": "\n".join(f"{r[3]} {r[0]}" for r in rows),
        # the delay test needs it, the rest does not: a kernel without the package must not stop the machine
        'install -y -qq "linux-modules-extra-$(uname -r)" docker.io': 'install -y -qq "linux-modules-extra-$(uname -r)" || true\n'
                                                                       "apt-get $wait_for install -y -qq docker.io",
    }
    for old, new in changes.items():
        if old not in boot:
            raise SystemExit(f"first-boot.sh has changed: {old!r} is not in it")
        boot = boot.replace(old, new)
    if "${" in boot:
        raise SystemExit("something in first-boot.sh was not filled in")
    return boot


if __name__ == "__main__":
    print(filled(open(sys.argv[1]).read(), open(sys.argv[2]).read(), sys.argv[3], int(sys.argv[4])), end="")
