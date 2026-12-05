"""The owned ZAP fixture app (scripts/functional_fixtures.py), packed as an
export so it runs through the artifact adapter: plain HTTP on 127.0.0.1:3000
behind the adapter's TLS front. Owned fixture only, never a study artifact.

``fixture_app.py reset``: reset-and-seed from FIXTURE_<ACCOUNT>_PASSWORD and
print the fixture version. ``fixture_app.py serve``: serve the app.

``spec.txt`` (A or B) is written next to this file when the slot is packed.
The in-process fixture checks Host against its own TLS port; behind the front
the port is the front's, so the Host port is taken from the request and only
the host name ``victim.test`` is checked.
"""

import os
import socketserver
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from scripts import functional_fixtures as fixtures  # noqa: E402
from scripts.functional_harness import FIXTURE_VERSIONS  # noqa: E402

SPEC = (HERE / "spec.txt").read_text().strip()
STORE = HERE / "store.json"
PORT = 3000
LOCAL = threading.local()


def reset():
    adapter = fixtures.FixtureAdapter(SPEC, acknowledge_fixture_only=True)
    adapter.store_path = STORE
    result = adapter.reset(os.environ)
    print(result["message"], flush=True)
    if not result["ok"]:
        return 1
    print(f"fixture version {FIXTURE_VERSIONS[SPEC]}", flush=True)
    return 0


class Server(ThreadingHTTPServer):
    daemon_threads = True
    fixture_host = fixtures.HOST

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = fixtures.HOST

    @property
    def server_port(self):
        return getattr(LOCAL, "port", -1)


def serve():
    store = fixtures.Store(STORE, False)
    if store.data is None:
        print("data store missing; reset first", flush=True)
        return 1
    app = (fixtures.AppA if SPEC == "A" else fixtures.AppB)(store, frozenset(), None)
    base = fixtures.make_handler(SPEC, app)

    class Handler(base):
        def handle_any(self, method):
            name, _, port = self.headers.get("Host", "").rpartition(":")
            LOCAL.port = int(port) if name == fixtures.HOST and port.isdigit() else -1
            return super().handle_any(method)

    server = Server(("127.0.0.1", PORT), Handler)
    print(f"listening on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit({"reset": reset, "serve": serve}[sys.argv[1]]())
