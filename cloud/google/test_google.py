"""test.sh against a pretend Google that refuses, forgets and hides. No network, no account, no cost.

    python3 cloud/google/test_google.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # on_load.py, wherever the tests are started from
FAKE = r'''#!/usr/bin/env python3
import fcntl, json, os, sys, tarfile, io
a = [x for x in sys.argv[1:] if x != "--quiet"]
flag = {x.split("=", 1)[0]: x.split("=", 1)[1] for x in a if x.startswith("--") and "=" in x}
word = [x for x in a if not x.startswith("--")]
bad = os.environ.get("FAKE", "").split(",")
f = open(os.environ["FAKE_STATE"], "r+"); fcntl.flock(f, fcntl.LOCK_EX); s = json.load(f)
def end(code=0, out="", err=""):
    f.seek(0); f.truncate(); json.dump(s, f); f.flush()
    if out: print(out)
    if err: print(err, file=sys.stderr)
    sys.exit(code)
s["log"].append(" ".join(a)[:300])
two, three = " ".join(word[:2]), " ".join(word[:3])
P = s["project"]
if three == "billing accounts list": end(out="A1\nA2" if "two-accounts" in bad else "A1")
if two == "projects create":
    if "no-project" in bad: end(1, err="ERROR")
    P.update(id=word[2], state="ACTIVE", billing=False); end(1 if "project-error" in bad else 0)
if two == "projects describe":
    end(out=P["state"]) if P.get("id") == word[2] else end(1, err="ERROR: not found")
if two == "projects delete":
    if "project-stays" in bad: end(1, err="ERROR: a lien")
    P["state"] = "DELETE_REQUESTED"; s["instances"], s["disks"] = {}, {}; end()
if three == "billing projects link":
    if "no-billing" in bad: end(1, err="ERROR")
    P["billing"] = True; end()
if three == "billing projects unlink":
    if "billing-stays" in bad: end(1, err="ERROR")
    P["billing"] = False; end()
if three == "billing projects describe":
    if "billing-hidden" in bad: end(1, err="ERROR: permission")
    end(out=str(P["billing"]))
if three == "billing projects list":
    if "billing-hidden" in bad: end(1, err="ERROR: permission")
    end(out="\n".join(["other"] + ([P["id"]] if P["billing"] or "billing-back" in bad else [])))
if P["state"] != "ACTIVE" or flag.get("--project") != P["id"]: end(1, err="ERROR: project deleted or not named")
if word[0] == "services":
    if "no-api" in bad: end(1, err="ERROR")
    s["api"] = True; end()
if not s["api"]: end(1, err="ERROR: SERVICE_DISABLED")
kind, what = word[1], word[2]
if kind == "project-info": end(out=json.dumps({"quotas": [{"metric": "CPUS_ALL_REGIONS", "limit": 12.0 if "small" in bad else 200.0}]}))
if kind == "regions": end(out=json.dumps({"quotas": [{"metric": "IN_USE_ADDRESSES", "limit": 8.0}]}))
if kind in ("networks", "firewall-rules"): end(1 if "no-network" in bad else 0)
if kind == "instances" and what == "create":
    n = word[3]
    if "quota" in bad and n == "host-3": end(1, err="ERROR: Quota 'C4A' exceeded")
    s["instances"][n] = {"zone": flag["--zone"], "ends": "" if "no-timer" in bad and n == "support" else flag["--termination-time"],
                         "action": flag.get("--instance-termination-action"), "flags": sorted(flag)}
    s["disks"][n] = flag["--zone"]
    if "--create-disk" in flag: s["disks"][n + "-data"] = flag["--zone"]
    end()
if what == "list":
    if "list-fails" in bad and kind == "disks": end(1, err="ERROR: backend error")
    have = s.get(kind, {})
    fmt = flag["--format"]
    if "terminationTime" in fmt: end(out="\n".join(v["ends"] for v in have.values()))
    if "zone" in fmt: end(out="\n".join(f"{n}\t{v if isinstance(v, str) else v['zone']}" for n, v in have.items()))
    end(out="\n".join(have))
if what == "delete":
    n = word[3]
    if "disk-stays" in bad and n == "host-1-data": end(1, err="ERROR")
    if kind == "instances":
        s["instances"].pop(n); s["disks"].pop(n, None)
        if "disk-stays" not in bad: s["disks"].pop(n + "-data", None)
    else: s["disks"].pop(n, None)
    end()
if kind == "ssh": end(1 if "no-ssh" in bad else 0)
if kind == "scp":
    if "load:" in word[3]: end(1 if "no-ssh" in bad else 0)
    if "no-results" in bad: end(1, err="ERROR")
    with tarfile.open(word[3], "w:gz") as t:
        for name in ["results/progress.log"] + ([] if "early" in bad else ["results/FINISHED"]):
            i = tarfile.TarInfo(name); i.size = 3; t.addfile(i, io.BytesIO(b"hi\n"))
    end()
end(3, err="the pretend Google does not know: " + " ".join(a))
'''


class Google(unittest.TestCase):
    def setUp(self) -> None:
        self.d = Path(tempfile.mkdtemp())
        (self.d / "bin").mkdir()
        (self.d / "bin/gcloud").write_text(FAKE)
        (self.d / "bin/gcloud").chmod(0o755)
        self.state = self.d / "google.json"
        self.state.write_text(json.dumps({"log": [], "api": False, "project": {"id": "", "state": "", "billing": False}, "instances": {}, "disks": {}}))
        self.here = self.d / "google-test"
        self.here.mkdir()
        for f in (HERE / "test.sh", HERE / "fill_boot.py", HERE / "limits.py", HERE / "machines.txt", HERE.parent / "first-boot.sh"):
            (self.here / f.name).write_bytes(f.read_bytes())
        (self.here / "package.tgz").write_text("x")

    def sh(self, what: str, said: str = "", fake: str = "", **env: str) -> tuple[int, str]:
        done = subprocess.run(["bash", str(self.here / "test.sh"), what], input=said, text=True, capture_output=True, timeout=60, env={
            "PATH": f"{self.d / 'bin'}:{os.environ['PATH']}", "HOME": str(self.d), "FAKE": fake, "FAKE_STATE": str(self.state), "WAIT": "0", **env})
        return done.returncode, done.stdout + done.stderr

    def now(self) -> dict:
        return json.loads(self.state.read_text())

    def prepared(self) -> None:
        code, out = self.sh("prepare", "YES\n")
        self.assertEqual((code, self.now()["project"]["billing"], self.now()["instances"]), (0, True, {}), out)

    def started(self) -> None:
        self.prepared()
        code, out = self.sh("start", "YES\n")
        self.assertEqual((code, len(self.now()["instances"])), (0, 7), out)

    def clean(self) -> None:
        s = self.now()
        self.assertEqual((s["instances"], s["disks"], s["project"]["billing"], s["project"]["state"]), ({}, {}, False, "DELETE_REQUESTED"))

    def known(self) -> bool:
        return (self.d / ".anumati-yukti-test").exists()

    def test_all_goes_well(self) -> None:
        self.started()
        s = self.now()
        ends = {n: datetime.fromisoformat(v["ends"].replace("Z", "+00:00")).timestamp() - time.time() for n, v in s["instances"].items()}
        for n, left in ends.items():
            self.assertAlmostEqual(left, (330 if n == "load" else 210) * 60, delta=60)
            self.assertEqual(s["instances"][n]["action"], "DELETE")
        self.assertEqual({v["zone"] for v in s["instances"].values()}, {"us-central1-a", "us-central1-b", "us-central1-c"})
        code, out = self.sh("finish")
        self.assertEqual(code, 0, out)
        self.assertIn("CHECK 1 PASSED", out)
        self.assertIn("CHECK 2 PASSED", out)
        self.clean()
        code, out = self.sh("confirm")
        self.assertEqual(code, 0, out)
        self.assertFalse([x for x in self.now()["log"] if re.search(r"instances (stop|suspend)", x)])

    def test_under_ten_dollars_and_no_longer_than_planned(self) -> None:
        self.prepared()
        _, out = self.sh("start", "no\n")
        self.assertLess(float(re.search(r"before tax: \$([0-9.]+)", out)[1]), 10)
        self.assertEqual(self.now()["instances"], {})
        for minutes in ("211", "600", "0", "x"):
            self.assertEqual(self.sh("start", "YES\n", MINUTES=minutes)[0], 2)
        script = self.here / "test.sh"
        script.write_text(script.read_text().replace("CORE_HOUR=0.0449", "CORE_HOUR=0.0600"))
        code, out = self.sh("start", "YES\n")
        self.assertEqual((code, self.now()["instances"]), (1, {}), out)
        self.assertIn("not under $10", out)

    def test_two_billing_accounts_need_a_choice(self) -> None:
        self.assertEqual(self.sh("prepare", "YES\n", "two-accounts")[0], 1)
        self.assertEqual(self.now()["project"]["id"], "")

    def test_a_start_that_fails_leaves_nothing(self) -> None:
        for fake in ("project-error", "no-billing", "no-api", "no-network", "no-timer", "no-ssh"):
            with self.subTest(fake):
                self.setUp()
                first = fake in ("project-error", "no-billing", "no-api")
                if not first:
                    self.prepared()
                code, out = self.sh("prepare" if first else "start", "YES\n", fake)
                self.assertEqual(code, 1, out)
                self.assertIn("CHECK 2 PASSED", out)
                self.clean()
                self.assertFalse(self.known())

    def test_no_project_at_all(self) -> None:
        self.assertEqual(self.sh("prepare", "YES\n", "no-project")[0], 1)
        self.assertFalse(self.known())

    def test_a_machine_that_google_has_not_got(self) -> None:
        self.prepared()
        code, out = self.sh("start", "YES\n", "quota")
        self.assertEqual((code, self.now()["instances"], self.now()["disks"], self.now()["project"]["state"]), (1, {}, {}, "ACTIVE"), out)
        code, out = self.sh("start", "YES\n")  # the same project, later
        self.assertEqual((code, len(self.now()["instances"])), (0, 7), out)
        self.assertEqual(self.sh("finish")[0], 0)
        self.clean()

    def test_a_machine_that_google_has_not_got_and_a_disk_that_stays(self) -> None:
        self.prepared()
        code, out = self.sh("start", "YES\n", "quota,disk-stays")
        self.assertEqual((code, self.now()["project"]["state"]), (1, "DELETE_REQUESTED"), out)
        self.assertIn("MAY STILL COST MONEY", out)
        self.assertTrue(self.known())

    def test_too_few_machines_allowed(self) -> None:
        self.assertIn("NOT ENOUGH", self.sh("prepare", "YES\n", "small")[1])
        self.assertEqual(self.sh("start", "YES\n", "small")[0], 1)
        self.assertEqual(self.now()["instances"], {})
        code, out = self.sh("finish")  # given up
        self.assertEqual(code, 0, out)
        self.clean()

    def test_no_project_without_a_yes(self) -> None:
        self.assertEqual(self.sh("prepare", "no\n")[0], 1)
        self.assertEqual(self.sh("start", "YES\n")[0], 1)
        self.assertEqual(self.now()["project"]["id"], "")
        self.assertFalse(self.known())

    def test_what_is_left_is_said_and_not_forgotten(self) -> None:
        for fake, check in (("disk-stays", "CHECK 1 FAILED"), ("list-fails", "CHECK 1 FAILED"), ("billing-stays", "CHECK 2 FAILED"),
                            ("billing-hidden", "CHECK 2 FAILED"), ("project-stays", "CHECK 2 FAILED")):
            with self.subTest(fake):
                self.setUp()
                self.started()
                code, out = self.sh("finish", fake=fake)
                self.assertEqual(code, 1, out)
                self.assertIn(check, out)
                self.assertIn("MAY STILL COST MONEY", out)
                self.assertTrue(self.known())
                code, out = self.sh("finish")
                self.assertEqual(code, 0, out)
                self.clean()

    def test_nothing_is_thrown_away_without_a_yes(self) -> None:
        for fake in ("no-results", "early"):
            with self.subTest(fake):
                self.setUp()
                self.started()
                self.assertEqual(self.sh("finish", "no\n", fake)[0], 1)
                self.assertEqual(len(self.now()["instances"]), 7)
                self.assertEqual(self.sh("finish", "DELETE\n", fake)[0], 0)
                self.clean()

    def test_the_third_check_can_fail(self) -> None:
        self.started()
        self.assertEqual(self.sh("confirm")[0], 1)  # not finished yet
        self.sh("finish")
        for fake in ("billing-back", "billing-hidden"):
            self.assertEqual(self.sh("confirm", fake=fake)[0], 1, fake)

    def test_a_second_start_is_refused(self) -> None:
        self.started()
        self.assertEqual(self.sh("start", "YES\n")[0], 1)
        self.assertEqual(len(self.now()["instances"]), 7)

    def test_the_start_script(self) -> None:
        until = 2_000_000_000
        done = subprocess.run([sys.executable, HERE / "fill_boot.py", HERE.parent / "first-boot.sh", HERE / "machines.txt", "host-2", str(until)],
                              capture_output=True, text=True, check=True).stdout
        self.assertEqual(subprocess.run(["bash", "-n"], input=done, text=True).returncode, 0)
        self.assertIn(f"echo {until + 1200} > /etc/end-at", done)
        self.assertIn("10.60.0.40 load", done)
        self.assertIn("case host-2 in host-*)", done)


class OnLoad(unittest.TestCase):
    """What the machine called load does with a lab that breaks."""

    def failures(self, codes: dict[str, int]) -> tuple[list[str], str]:
        import on_load
        ran: list[str] = []

        def run(command: str, minutes: float, **env: str) -> None:
            ran.append(command.split()[-1])
            if code := codes.get(ran[-1], 0):
                raise subprocess.CalledProcessError(code, command)
        said: list[str] = []
        with mock.patch.multiple(on_load, run=run, say=said.append, END=time.time() + 9999, OUT=Path("/r")), \
                mock.patch.object(on_load.subprocess, "run", return_value=mock.Mock(stdout="one two three")):
            try:
                on_load.with_logs("end", on_load.failures)()
            except RuntimeError as exc:
                said.append(str(exc))
        return ran, " ".join(said)

    def test_the_rest_is_run_after_one_that_fails_and_the_logs_are_kept(self) -> None:
        ran, said = self.failures({"two": 1})
        self.assertEqual(ran, ["one", "two", "/r/logs/two", "three", "/r/logs/end"])
        self.assertIn("2 of 3 kinds passed", said)

    def test_nothing_is_run_on_a_lab_that_is_already_broken(self) -> None:
        ran, said = self.failures({"two": 3})
        self.assertEqual(ran, ["one", "two", "/r/logs/end"])
        self.assertIn("1 of 3 kinds passed", said)
        self.assertIn("already broken", said)

    def test_both_sides_mean_the_same_exit_code(self) -> None:
        import on_load
        text = (HERE.parents[1] / "prodlab/failures.py").read_text()
        self.assertEqual(int(re.search(r"^NOT_WHOLE = (\d+)", text, re.M)[1]), on_load.NOT_WHOLE)


if __name__ == "__main__":
    unittest.main()
