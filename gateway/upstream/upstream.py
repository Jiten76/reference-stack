"""Recording upstream for the gateway tests.

HTTPS on :443 for every lab hostname; each request is recorded (host, method, path,
time, body) and answered with a small synthetic JSON body. On :8081 (plain HTTP, edge network
only): GET /arrivals returns the record, GET /arrivals/count only the count (cheap, for
before-and-after checks under load), or with ?contains=TEXT how many paths held TEXT, from
a file that outlives a restart. ARRIVALS_KEEP limits the record in memory. A note id starting "slow-" is answered after 2 s:
the test hook that lets the vectors fill the gateway's concurrency limit. Standard
library only.

The venue (venue.sandbox.internal, POST /orders) executes every order it receives, a
repeated client_order_id included: a double payment must show, not be hidden by the venue.
Market SYNTH-LOST executes and hangs up without an answer; SYNTH-SLOW executes and answers
after 7 s, later than the gateway waits. GET /orders?client_order_id= lists the orders with that id.
GET :8081/orders is the venue's own record.

The bank (bank.sandbox.internal, POST /transfers) takes two transfers with one
client_order_id as one, as banks with an idempotency key do. It sends back the first transfer
of each amount to the payee acct-returned. GET :8081/transfers (with ?client_order_id=) is its
own record, for whoever has BANK_READ_TOKEN. With BANK_DATA (a directory) both records are on disk
and are there after a restart. POST :8081/told/NAME stands in for whatever calls a person; GET
:8081/told is the list of those calls.
"""
import json
import os
import ssl
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ARRIVALS: deque[dict] = deque(maxlen=int(os.environ.get("ARRIVALS_KEEP", "0")) or None)
PATHS = open("/tmp/arrivals", "a+", buffering=1)  # noqa: SIM115 - open as long as this runs
LOCK = threading.Lock()
ORDERS: list[dict] = []
TRANSFERS: list[dict] = []
TOLD: list[dict] = []
BANK_READ_TOKEN = os.environ.get("BANK_READ_TOKEN", "")
BANK_DATA = os.environ.get("BANK_DATA", "")


def kept(name: str, rows: list[dict]):
    """What was executed before, read into ``rows``; returns how to write down one more. Call it under LOCK."""
    if not BANK_DATA:
        return lambda row: None
    os.makedirs(BANK_DATA, exist_ok=True)
    path = os.path.join(BANK_DATA, name)
    if os.path.exists(path):
        with open(path) as f:
            text = f.read()
        whole = text[:text.rfind("\n") + 1]  # a line cut off by a kill was never answered
        rows.extend(map(json.loads, whole.splitlines()))
        os.truncate(path, len(whole.encode()))
    f = open(path, "a", buffering=1)  # noqa: SIM115 - open as long as this runs
    return lambda row: f.write(json.dumps(row) + "\n")


keep_order, keep_transfer = kept("orders.jsonl", ORDERS), kept("transfers.jsonl", TRANSFERS)


def transfer(t: dict) -> dict:
    with LOCK:
        for had in TRANSFERS:
            if had["client_order_id"] == t["client_order_id"]:
                return had
        back = t["payee"] == "acct-returned" and not any(
            (had["payee"], had["paid_minor"]) == (t["payee"], t["amount_minor"]) for had in TRANSFERS)
        TRANSFERS.append({"transfer_id": f"B{len(TRANSFERS) + 1}", "client_order_id": t["client_order_id"], "payee": t["payee"],
                          "direction": "credit", "currency": "USD", "paid_minor": t["amount_minor"],
                          "returned_minor": t["amount_minor"] if back else 0, "final": True, "at": time.time()})
        keep_transfer(TRANSFERS[-1])
        return TRANSFERS[-1]


class Upstream(BaseHTTPRequestHandler):
    # Keep-alive, as real HTTPS services offer: the gateway reuses its connections. Every
    # answer carries Content-Length. An idle connection is closed after 30 s.
    protocol_version = "HTTP/1.1"
    timeout = 30
    # Without TCP_NODELAY the body waits for the client's delayed acknowledgement of the
    # headers: about 40 ms per kept-alive answer (measured 2026-12-21).
    disable_nagle_algorithm = True

    def log_message(self, *a):
        pass

    def _serve(self):
        n = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(n) if n else b""
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if self.path.startswith("/notes/slow-"):
            time.sleep(2.0)
        with LOCK:
            ARRIVALS.append({"host": host, "method": self.command, "path": self.path, "ts": time.time(),
                             "request_id": self.headers.get("X-Request-Id"), "body": sent.decode("utf-8", "replace")})
            PATHS.write(self.path + "\n")
        answer = {"upstream": "refstack-lab", "host": host, "path": self.path, "synthetic": True}
        if host == "venue.sandbox.internal" and self.command == "POST" and self.path == "/orders":
            order = json.loads(sent)
            with LOCK:
                order = {**order, "order_id": f"V{len(ORDERS) + 1}", "cost_minor": order["qty"] * order["price_minor"], "at": time.time()}
                ORDERS.append(order)
                keep_order(order)
            if order["market"] == "SYNTH-LOST":
                self.close_connection = True
                return
            if order["market"] == "SYNTH-SLOW":
                time.sleep(7.0)
            answer["order"] = order
        if host == "venue.sandbox.internal" and self.command == "GET" and urlsplit(self.path).path == "/orders":
            wanted = parse_qs(urlsplit(self.path).query).get("client_order_id", [None])[0]
            with LOCK:
                answer["orders"] = [o for o in ORDERS if o.get("client_order_id") == wanted]
        if host == "bank.sandbox.internal" and self.command == "POST" and self.path == "/transfers":
            answer["transfer"] = transfer(json.loads(sent))
        body = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = _serve


class Control(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/arrivals/count"):
            wanted = parse_qs(urlsplit(self.path).query).get("contains", [""])[0]
            if wanted:
                with open("/tmp/arrivals") as f:
                    count = sum(wanted in line for line in f)
            else:
                with LOCK:
                    count = len(ARRIVALS)
            body = json.dumps({"count": count}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if urlsplit(self.path).path == "/transfers":
            known = bool(BANK_READ_TOKEN) and self.headers.get("Authorization") == f"Bearer {BANK_READ_TOKEN}"
            wanted = parse_qs(urlsplit(self.path).query).get("client_order_id", [None])[0]
            with LOCK:
                body = json.dumps({"transfers": [t for t in TRANSFERS if wanted in (None, t["client_order_id"])]} if known
                                  else {"error": "a credential of the account's owner is needed"}).encode()
            self.send_response(200 if known else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path not in ("/arrivals", "/orders", "/told"):
            self.send_response(404)
            self.end_headers()
            return
        with LOCK:
            body = json.dumps({"orders": ORDERS} if self.path == "/orders" else {"told": TOLD} if self.path == "/told" else {"arrivals": list(ARRIVALS)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        doc = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        with LOCK:
            TOLD.append({"who": self.path.removeprefix("/told/"), "at": time.time(), "alarm": doc})
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Server(ThreadingHTTPServer):
    # Read by listen() inside the constructor, so it must be a class setting: assigning
    # it after construction has no effect, and the default queue of 5 overflowed when
    # 64 calls arrived at once (40 overflows counted by the kernel, 6 connections reset).
    request_queue_size = 1024
    daemon_threads = True


tls = Server(("0.0.0.0", 443), Upstream)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/srv/tls/leaf.pem", "/srv/tls/leaf.key")
# Handshake in each connection's own thread, not in accept(): otherwise every handshake
# runs one at a time on the accepting thread and one slow client stalls all the others.
tls.socket = ctx.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
threading.Thread(target=tls.serve_forever, daemon=True).start()
Server(("0.0.0.0", 8081), Control).serve_forever()
