"""S2 build proxy: the build container's only route out (harness-owned).

Runs alone in its own container (standard library only). It tunnels CONNECT to
``<host>:443`` only when ``host`` is exactly in the S2 allow-list of the egress
policy (stack-neutral registries plus Google Fonts, J-2). Every other request
(other hosts, other ports, plain HTTP, malformed targets) gets ``403`` with
``X-IS542-Egress: blocked``. Every request, allowed or not, is appended as one
JSON line to the log file; the host turns the blocked ones into
``is542.egress-blocked.v1`` records of the S2 step that was running.

usage: artifact_s2_proxy.py POLICY_JSON LOG_JSONL [PORT]
"""

import datetime
import json
import os
import re
import select
import socket
import socketserver
import sys
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

ALLOWED_PORT = 443


def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def load_allowed(policy_path):
    with open(policy_path, encoding="utf-8") as handle:
        policy = json.load(handle)
    return frozenset(policy["stages"]["S2"]["allowed_external_hosts"])


UNSAFE_HOST_CHARS = re.compile(r"[^A-Za-z0-9._:\-\[\]]")


def recorded_host(text):
    """The host as recorded: unsafe characters become '_'; an empty host keeps a
    piece of the raw request target so the attempt is still recorded."""
    text = UNSAFE_HOST_CHARS.sub("_", text)[:253]
    return text or "_"


def port_number(text):
    """A port in 0..65535, or None (out of range or not a number)."""
    try:
        number = int(text)
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= 65535 else None


def decide(allowed, target):
    """(host, port, decision) for a CONNECT target ``host:port``."""
    host, _, port = target.rpartition(":")
    host = host.strip("[]").lower().rstrip(".")
    number = port_number(port)
    if host in allowed and number == ALLOWED_PORT:
        return host, number, "allowed"
    return recorded_host(host or target), number, "blocked"


def make_server(allowed, log_path, port):
    lock = threading.Lock()

    def log(host, port, protocol, decision):
        line = json.dumps(
            {
                "ts_utc": utc_now(),
                "host": host,
                "port": port,
                "protocol": protocol,
                "decision": decision,
            }
        )
        with lock:
            descriptor = os.open(
                log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600
            )
            try:
                os.write(descriptor, (line + "\n").encode())
            finally:
                os.close(descriptor)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def refuse(self):
            body = b"blocked by IS542 S2 egress policy"
            self.send_response_only(403)
            self.send_header("X-IS542-Egress", "blocked")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "CONNECT":
                self.wfile.write(body)
            self.close_connection = True

        def do_CONNECT(self):
            host, port, decision = decide(allowed, self.path)
            log(host, port, "https", decision)
            if decision != "allowed":
                return self.refuse()
            try:
                upstream = socket.create_connection((host, port), timeout=30)
            except OSError:
                self.send_error(502)
                return
            self.send_response_only(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            relay(self.connection, upstream)

        def other(self):
            parts = urlsplit(self.path)
            scheme = (parts.scheme or "http")[:16]
            try:
                port = parts.port  # raises for an out-of-range port
            except ValueError:
                port = None
            else:
                port = port or (443 if scheme == "https" else 80)
            log(
                recorded_host(parts.hostname or self.path),
                port,
                UNSAFE_HOST_CHARS.sub("_", scheme) or "http",
                "blocked",
            )
            self.refuse()

        do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = other

    class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server(("0.0.0.0", port), Handler)


def relay(client, upstream):
    sockets = [client, upstream]
    try:
        while True:
            readable, _, broken = select.select(sockets, [], sockets, 120)
            if broken or not readable:
                return
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                (upstream if source is client else client).sendall(data)
    except OSError:
        return
    finally:
        upstream.close()


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__, file=sys.stderr)
        return 2
    allowed = load_allowed(argv[0])
    server = make_server(allowed, argv[1], int(argv[2]) if len(argv) == 3 else 3128)
    print(json.dumps({"ready": True, "allowed": sorted(allowed)}), flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
