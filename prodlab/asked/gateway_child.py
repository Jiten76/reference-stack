"""One gateway process of the test pool: the real gateway.py, with only the network behind it replaced.

The lab's venue is plain HTTP on this machine, where a gateway may never connect to. Everything
before and after that connection is the code that ships."""
import http.client
import importlib.util
import os

spec = importlib.util.spec_from_file_location("gateway", os.environ["GATEWAY_FILE"])
gw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gw)


class ToTheLab(http.client.HTTPConnection):
    def __init__(self, host, address, context=None, **kw):
        super().__init__("127.0.0.1", int(os.environ["LAB_PORT"]), **kw)


gw.resolve_egress = lambda host: ("ok", "127.0.0.1")
gw.PinnedHTTPSConnection = ToTheLab
gw.tls_context = lambda: None
gw.LOOPBACK_SLOTS = 64  # every caller here is on this machine
gw.worker_main()
