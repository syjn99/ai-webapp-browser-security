"""Owned fixture tests; no artifact deployment, host bootstrap or scans."""

import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

from scripts import local_testbed as bed

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/local_testbed.py"


class AuthorityTests(unittest.TestCase):
    def test_fixture_command_records_lifecycle_and_exact_wire_headers(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--fixture-only"],
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        records = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(
            [r["event"] for r in records], ["started", "health", "health", "stopped"]
        )
        self.assertEqual(records[0]["bind"], "127.0.0.1")
        for record in records[1:3]:
            self.assertTrue(record["headers_equal"])
            self.assertEqual(record["effective_headers"], record["source_headers"])
            self.assertEqual(record["trust"], "explicit-test-client-only")
            self.assertEqual(
                record["effective_headers"],
                [
                    [
                        "Content-Length",
                        "11" if record["host"] == "victim.test" else "13",
                    ],
                    ["Connection", "close"],
                ],
            )
        for port in records[0]["ports"].values():
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1)

    def test_default_deployment_fails_closed(self):
        for arguments in [
            [],
            ["--approved-bootstrap"],
            ["--fixture-only", "--deploy"],
            ["https://external.invalid/"],
        ]:
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, str(SCRIPT), *arguments],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn(
                    "approved bootstrap and network isolation unavailable",
                    result.stderr,
                )
                self.assertEqual(result.stdout, "")


class FixtureTests(unittest.TestCase):
    @staticmethod
    def exchange(fixture, host, request):
        context = ssl.create_default_context(cafile=str(fixture.certificate))
        with socket.create_connection(
            ("127.0.0.1", fixture.ports[host]), timeout=2
        ) as raw:
            with context.wrap_socket(raw, server_hostname=host) as client:
                client.sendall(request)
                data = b""
                while chunk := client.recv(4096):
                    data += chunk
        return data

    def test_requests_outside_exact_authority_and_route_are_denied(self):
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            host = "victim.test"
            authority = f"{host}:{fixture.ports[host]}"
            cases = [
                "GET /health HTTP/1.1\r\nHost: external.invalid\r\n\r\n",
                "GET /health HTTP/1.1\r\nHost: attacker.test:443\r\n\r\n",
                f"GET /health HTTP/1.1\r\nHost: {host}:1\r\n\r\n",
                f"GET /health HTTP/1.1\r\nHost: {authority}\r\nHost: {authority}\r\n\r\n",
                "GET /health HTTP/1.1\r\n\r\n",
                f"GET https://managed.invalid/ HTTP/1.1\r\nHost: {authority}\r\n\r\n",
                f"GET //managed.invalid/ HTTP/1.1\r\nHost: {authority}\r\n\r\n",
                f"GET /redirect?url=https://managed.invalid HTTP/1.1\r\nHost: {authority}\r\n\r\n",
            ]
            for request in cases:
                with self.subTest(request=request):
                    data = self.exchange(fixture, host, request.encode())
                    self.assertTrue(data.startswith(b"HTTP/1.1 403"), data)
                    self.assertNotIn(b"Location:", data)

    def test_tls_wrong_origin_sni_is_rejected(self):
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            context = ssl.create_default_context(cafile=str(fixture.certificate))
            with socket.create_connection(
                ("127.0.0.1", fixture.ports["victim.test"]), timeout=2
            ) as raw:
                with self.assertRaises(ssl.SSLError):
                    with context.wrap_socket(raw, server_hostname="attacker.test"):
                        self.fail("cross-origin TLS SNI accepted")

    def test_incomplete_tls_cannot_block_idempotent_teardown(self):
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            port = fixture.ports["victim.test"]
            with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                raw.sendall(b"\x16\x03\x01")
                time.sleep(0.1)  # Let the real server enter the incomplete handshake.
                closer = threading.Thread(target=fixture.close, daemon=True)
                closer.start()
                closer.join(timeout=2)
                blocked = closer.is_alive()
            closer.join(timeout=3)
            self.assertFalse(blocked, "incomplete TLS blocked teardown")
            fixture.close()
            with self.assertRaises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1)

    def test_real_wire_host_added_controls_fail_header_verification(self):
        self.assertTrue(
            hasattr(bed.Fixture, "verify"), "callable wire verifier missing"
        )
        for header in [
            "Content-Security-Policy",
            "X-Frame-Options",
            "Set-Cookie",
            "Access-Control-Allow-Origin",
        ]:
            with self.subTest(header=header):
                with bed.Fixture(acknowledge_fixture_only=True) as fixture:
                    handler = fixture.servers[0].RequestHandlerClass
                    original = handler.send_header

                    def inject(response, name, value):
                        original(response, name, value)
                        if name == "Content-Length":
                            original(response, header, "synthetic-injected-control")

                    handler.send_header = inject
                    with self.assertRaisesRegex(ValueError, "header comparison failed"):
                        fixture.verify()

    def test_untrusted_tls_and_missing_sni_fail_closed(self):
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            contexts = [
                (ssl.create_default_context(), "victim.test"),
                (ssl.create_default_context(cafile=str(fixture.certificate)), None),
            ]
            contexts[1][0].check_hostname = False  # Still verify certificate chain.
            for context, name in contexts:
                with self.subTest(sni=name):
                    with socket.create_connection(
                        ("127.0.0.1", fixture.ports["victim.test"]), timeout=2
                    ) as raw:
                        with self.assertRaises(ssl.SSLError):
                            context.wrap_socket(raw, server_hostname=name)

    def test_non_get_methods_cannot_forward_or_mutate(self):
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            authority = f"victim.test:{fixture.ports['victim.test']}"
            for method in ["CONNECT", "POST", "PUT", "DELETE", "OPTIONS"]:
                with self.subTest(method=method):
                    request = f"{method} /health HTTP/1.1\r\nHost: {authority}\r\n\r\n"
                    data = self.exchange(fixture, "victim.test", request.encode())
                    self.assertTrue(data.startswith(b"HTTP/1.1 501"), data)

    def test_missing_openssl_cleans_startup_state_without_binding(self):
        fixture = bed.Fixture(acknowledge_fixture_only=True)
        original = os.environ.get("PATH")
        try:
            os.environ["PATH"] = ""
            with self.assertRaises(FileNotFoundError):
                fixture.__enter__()
        finally:
            if original is None:
                os.environ.pop("PATH", None)
            else:
                os.environ["PATH"] = original
        self.assertIsNone(fixture.temporary)
        self.assertEqual(fixture.servers, [])
        self.assertEqual(fixture.ports, {})
        self.assertFalse(fixture.certificate.parent.exists())
        fixture.close()

    def test_fixture_requires_explicit_narrow_authority(self):
        with self.assertRaisesRegex(PermissionError, "fixture-only authority"):
            with bed.Fixture():
                self.fail("unacknowledged fixture started")

    def test_two_explicitly_trusted_origins_use_loopback_tls(self):
        self.assertTrue(hasattr(bed, "Fixture"), "owned TLS fixture is missing")
        with bed.Fixture(acknowledge_fixture_only=True) as fixture:
            self.assertEqual(set(fixture.ports), {"victim.test", "attacker.test"})
            self.assertNotEqual(*fixture.ports.values())
            self.assertTrue(all(port > 1023 for port in fixture.ports.values()))
            self.assertEqual(
                (fixture.certificate.parent / "key.pem").stat().st_mode & 0o777, 0o600
            )
            self.assertTrue(
                all(
                    server.server_address[0] == "127.0.0.1"
                    for server in fixture.servers
                )
            )
            context = ssl.create_default_context(cafile=str(fixture.certificate))
            for host, port in fixture.ports.items():
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    with context.wrap_socket(raw, server_hostname=host) as client:
                        client.sendall(
                            f"GET /health HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
                        )
                        data = b""
                        while chunk := client.recv(4096):
                            data += chunk
                self.assertTrue(data.startswith(b"HTTP/1.1 200 OK\r\n"), data)
                self.assertTrue(data.endswith(host.encode()), data)
            directory = fixture.certificate.parent
        self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()
