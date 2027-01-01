"""What the watch over failed logins calls an attack. Standard library only: ``python3 -I keycloak/test_login_watch.py``."""
from __future__ import annotations

import http.server
import json
import os
import sys
import threading
import time
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import login_watch as w  # noqa: E402

NOW = 1_800_000_000.0


def failed(n, agent=None, person=None, error="invalid_client_credentials", ago=10.0, ip="10.0.0.9"):
    one = {"time": int((NOW - ago) * 1000), "ipAddress": ip, "error": error, "clientId": agent or "admin-cli", "type": "CLIENT_LOGIN_ERROR"}
    if person:
        one.update(type="LOGIN_ERROR", userId="u-" + person, details={"username": person})
    return [dict(one) for _ in range(n)]


class Judge(unittest.TestCase):
    def kinds(self, *events, now=NOW):
        return [(a["kind"], a.get("agent") or a.get("person"), a["times"]) for a in w.judge("reference", sum(events, []), now)]

    def test_guessing(self):
        self.assertEqual(self.kinds(failed(10, agent="a")), [("login_guessing", "a", 10)])
        self.assertEqual(self.kinds(failed(12, person="maria", error="invalid_user_credentials")), [("login_guessing", "maria", 12)])
        self.assertEqual(self.kinds(failed(10, agent="a"), failed(10, person="a")), [("login_guessing", "a", 10)] * 2)

    def test_what_is_none(self):
        self.assertEqual(self.kinds(), [])
        self.assertEqual(self.kinds(failed(9, agent="a"), failed(9, person="maria"), failed(9, agent="b")), [])
        self.assertEqual(self.kinds(failed(99, agent="a", ago=301)), [])

    def test_from_many_addresses_is_one_attack(self):
        some = [x for i in range(20) for x in failed(1, agent="a", ip=f"10.0.1.{i}")]
        self.assertEqual(self.kinds(some), [("login_guessing", "a", 20)])

    def test_a_few_tries_at_everybody(self):
        self.assertEqual(self.kinds(*(failed(1, person=f"p{i}") for i in range(50))), [("login_spread", None, 50)])
        self.assertEqual(self.kinds(*(failed(1, person=f"p{i}") for i in range(49))), [])

    def test_made_up_names_do_not_bury_the_real_one(self):
        made_up = [failed(20, agent=f"x{i}", error="client_not_found") for i in range(200)]
        self.assertEqual(self.kinds(*made_up, failed(10, agent="a")), [("login_guessing", "a", 10), ("login_spread", None, 4010)])

    def test_it_says_who_is_locked_out(self):
        a = w.judge("master", failed(10, person="admin", error="invalid_user_credentials") + failed(5, person="admin", error="user_temporarily_disabled"), NOW)[0]
        self.assertEqual((a["locked"], a["from_addresses"]), (True, {"10.0.0.9": 15}))


class Server(http.server.BaseHTTPRequestHandler):
    """Keycloak and the place for alarms in one."""

    kept, events, up = ["CLIENT_LOGIN_ERROR", "LOGIN_ERROR"], [], True
    alarms, alive = [], 0

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        self.say({"eventsEnabled": bool(Server.kept), "enabledEventTypes": Server.kept} if url.path.endswith("/config")
                 else Server.events[int(q["first"]):][:int(q["max"])] if "/reference/" in url.path else [])

    def do_POST(self):
        doc = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/v1/alarms":
            Server.alarms += json.loads(doc)["alarms"]
        elif self.path == "/v1/alive":
            Server.alive += 1
        self.say({"access_token": "t"})

    def say(self, doc):
        body = json.dumps(doc).encode()
        self.send_response(200 if Server.up or self.path.startswith("/v1/") else 503)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Stop(BaseException):
    pass


class Looking(unittest.TestCase):
    def setUp(self):
        Server.kept, Server.events, Server.up, Server.alarms, Server.alive = ["CLIENT_LOGIN_ERROR", "LOGIN_ERROR"], [], True, [], 0
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.now = NOW
        here = f"http://127.0.0.1:{srv.server_port}"
        for p in (mock.patch.multiple(w, KC=here, CASES=here, time=mock.Mock(wraps=time, time=lambda: self.now, sleep=self.sleep)),
                  mock.patch.dict(os.environ, KC_SECRET_LOGIN_WATCH="s", LOGIN_ALARM_TOKEN="t"), mock.patch.object(w.sys, "stderr"), mock.patch("builtins.print")):
            p.start()
            self.addCleanup(p.stop)

    def sleep(self, s):
        self.now += s
        self.left -= 1
        if not self.left:
            raise Stop

    def run_for(self, looks):
        self.left = looks
        with self.assertRaises(Stop):
            w.main()

    def test_all_quiet(self):
        self.run_for(20)
        self.assertEqual((Server.alarms, Server.alive), ([], 20))

    def test_an_attack_longer_than_a_page(self):
        Server.events = failed(2500, agent="a", ago=-1)
        self.run_for(1)
        self.assertEqual([(a["kind"], a["times"]) for a in Server.alarms], [("login_guessing", 2500), ("login_spread", 2500)])

    def told(self, *when):
        """How many alarms, and how many different ones, for an attack during each of these times (from, to)."""
        Server.events = [e for a, z in when for t in range(a, z, 20) for e in failed(1, agent="a", ago=-t)]
        here = Server.events
        with mock.patch.object(w.Watch, "events", lambda _, realm, now: [e for e in here if realm == "reference" and e["time"] <= now * 1000]):
            self.run_for(1700)  # 8500 s
        return len(Server.alarms), len({a["id"] for a in Server.alarms})

    def test_one_attack_is_one_alarm(self):
        n, ids = self.told((3400, 3900))  # over the full hour
        self.assertEqual((n > 50, ids), (True, 1))

    def test_an_attack_that_goes_on_is_told_every_hour(self):
        self.assertEqual(self.told((0, 8400))[1], 3)

    def test_a_second_attack_is_told_whatever_was_answered(self):
        self.assertEqual(self.told((0, 400), (1000, 1400))[1], 2)

    def test_somebody_switched_the_list_off(self):
        for kept in ([], ["LOGIN_ERROR"]):
            Server.kept, Server.alarms, Server.alive = kept, [], 0
            self.run_for(20)
            self.assertEqual(({a["kind"] for a in Server.alarms}, len({a["id"] for a in Server.alarms}), Server.alive), ({"logins_unseen"}, 1, 0))

    def test_a_login_server_that_is_away(self):
        Server.up = False
        self.run_for(13)  # a minute: it may just be starting
        self.assertEqual((Server.alarms, Server.alive), ([], 0))
        self.run_for(20)
        self.assertEqual({a["kind"] for a in Server.alarms}, {"logins_unseen"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
