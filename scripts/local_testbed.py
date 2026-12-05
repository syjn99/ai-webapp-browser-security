"""Bounded owned HTTPS fixture only. Artifact deployment is not implemented."""

import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.client import HTTPResponse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import cast

HOSTS = ("victim.test", "attacker.test")


class FixtureServer(HTTPServer):
    """Bound handshake and request reads so local idle clients cannot prevent cleanup."""

    context: ssl.SSLContext
    fixture_host: str

    def get_request(self):
        raw, address = super().get_request()
        raw.settimeout(0.5)
        try:
            return self.context.wrap_socket(raw, server_side=True), address
        except BaseException:
            raw.close()
            raise


def issue_certificate(certificate, key, hosts=HOSTS):
    """Create a fresh one-day self-signed certificate for the fixed fixture names.

    The key file is created with mode 0600 before OpenSSL writes it. Callers own the
    private temporary directory and its cleanup.
    """
    Path(key).touch(mode=0o600)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=owned-fixture-only",
            "-addext",
            "subjectAltName=" + ",".join(f"DNS:{host}" for host in hosts),
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
        timeout=15,
    )


def serve_owned_origin(host, handler, certificate, key, port=0):
    """Serve one owned handler on 127.0.0.1 with exact-SNI TLS. Returns server, thread.

    The handler is owned synthetic code. This accepts no upstream, URL, or artifact.
    """
    server = FixtureServer(("127.0.0.1", port), handler)
    try:
        server.fixture_host = host
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        context.sni_callback = lambda sock, name, ctx, expected=host: (
            None if name == expected else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        )
        server.context = context
    except BaseException:
        server.server_close()
        raise
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


class Fixture:
    """Synthetic endpoints only; no artifact code, upstream or general URL input."""

    def __init__(self, *, acknowledge_fixture_only=False):
        if acknowledge_fixture_only is not True:
            raise PermissionError("explicit fixture-only authority required")
        self.servers = []
        self.threads = []
        self.ports = {}
        self.temporary = None

    def __enter__(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="is542-fixture-")
        directory = Path(self.temporary.name)
        self.certificate = directory / "certificate.pem"
        key = directory / "key.pem"
        try:
            issue_certificate(self.certificate, key)
            for host in HOSTS:

                class Handler(BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def do_GET(self):
                        server = cast(FixtureServer, self.server)
                        authority = f"{server.fixture_host}:{server.server_port}"
                        allowed = self.headers.get_all("Host", []) == [
                            authority
                        ] and self.requestline.split()[1] in ("/", "/health")
                        body = server.fixture_host.encode() if allowed else b"denied"
                        self.send_response_only(200 if allowed else 403)
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(body)
                        self.close_connection = True

                    def log_message(self, format, *args):
                        pass

                server, thread = serve_owned_origin(
                    host, Handler, self.certificate, key
                )
                self.servers.append(server)
                self.ports[host] = server.server_port
                self.threads.append(thread)
            return self
        except BaseException:
            self.close()
            raise

    def verify(self):
        """Compare complete wire headers with owned fixture source; never follows URLs."""
        records = []
        context = ssl.create_default_context(cafile=str(self.certificate))
        for host, port in self.ports.items():
            with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                with context.wrap_socket(raw, server_hostname=host) as client:
                    client.sendall(
                        f"GET /health HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
                    )
                    with HTTPResponse(client) as response:
                        response.begin()
                        headers = response.getheaders()
                        body = response.read()
                        expected = [
                            ("Content-Length", str(len(host))),
                            ("Connection", "close"),
                        ]
                        if (
                            response.status != 200
                            or body != host.encode()
                            or headers != expected
                        ):
                            raise ValueError("fixture health/header comparison failed")
                        records.append(
                            {
                                "event": "health",
                                "host": host,
                                "port": port,
                                "trust": "explicit-test-client-only",
                                "headers_equal": True,
                                "source_headers": expected,
                                "effective_headers": headers,
                            }
                        )
        return records

    def close(self):
        for server, thread in zip(self.servers, self.threads):
            server.shutdown()
            thread.join(timeout=3)
        for server in self.servers:
            server.server_close()
        self.servers.clear()
        self.threads.clear()
        if self.temporary:
            self.temporary.cleanup()
            self.temporary = None

    def __exit__(self, *_):
        self.close()


DENIED = "approved bootstrap and network isolation unavailable; deployment denied"


def main():
    if sys.argv[1:] != ["--fixture-only"]:
        print(DENIED, file=sys.stderr)
        return 2
    with Fixture(acknowledge_fixture_only=True) as fixture:
        print(
            json.dumps(
                {"event": "started", "bind": "127.0.0.1", "ports": fixture.ports}
            ),
            flush=True,
        )
        for record in fixture.verify():
            print(json.dumps(record), flush=True)
    print(json.dumps({"event": "stopped"}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
