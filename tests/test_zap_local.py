"""Container-free self-tests of the local-only ZAP procedure.
The ZAP container run itself is opt-in (``IS542_RUN_ZAP=1``); see
``docs/zap-local-procedure.md``.
"""

import copy
import json
import os
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unittest
from http.client import HTTPResponse
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

import jsonschema

from scripts import zap_canonical
from scripts import zap_local as zap
from scripts.functional_harness import generate_passwords

ROOT = Path(__file__).resolve().parents[1]


def plan():
    return json.loads((ROOT / "experiments/protocol/zap/plan-A.v1.json").read_text())


def fetch(origin, cafile, method, path, headers=(), body=b""):
    context = ssl.create_default_context(cafile=str(cafile))
    with socket.create_connection(("127.0.0.1", origin.port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=origin.host) as client:
            lines = [f"{method} {path} HTTP/1.1", f"Host: {origin.host}:{origin.port}"]
            lines += [f"{k}: {v}" for k, v in headers]
            if body:
                lines.append(f"Content-Length: {len(body)}")
            client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            with HTTPResponse(client) as response:
                response.begin()
                return response.status, dict(response.getheaders()), response.read()


def login(origin, cafile, password):
    body = urlencode({"account": "alice", "password": password}).encode()
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    status, headers, _ = fetch(origin, cafile, "POST", "/login", form, body)
    return status, headers["Set-Cookie"].split(";", 1)[0]


class VersionedInputTests(unittest.TestCase):
    def setUp(self):
        self.scope = zap.load_scope()
        self.command = zap.load_command()

    def test_versioned_plan_and_command_pass_the_static_scope_check(self):
        zap.validate_command(self.command, self.scope)
        _, summary = zap.load_plan("A", self.scope, self.command)
        self.assertEqual(
            summary["jobs"],
            [
                "passiveScan-config",
                "spider",
                "spiderAjax",
                "passiveScan-wait",
                "activeScan",
                "passiveScan-wait",
                "report",
                "export",
            ],
        )
        self.assertIn(40012, summary["active_rules"])
        self.assertIn(40026, summary["active_rules"])
        _, summary_b = zap.load_plan("B", self.scope, self.command)
        self.assertEqual(summary_b["active_rules"], summary["active_rules"])
        self.assertEqual(summary_b["jobs"], summary["jobs"])
        self.assertEqual(zap.allowed_pairs(self.scope), {("victim.test", 8443)})

    def rejects(self, mutate, needle):
        changed = plan()
        mutate(changed)
        with self.assertRaises(zap.ScopeError) as caught:
            zap.validate_plan(changed, self.scope, self.command)
        self.assertIn(needle, str(caught.exception))

    def test_plan_with_public_or_unmanaged_url_is_refused(self):
        def spider(p, url):
            p["jobs"][1]["parameters"]["url"] = url

        for url in (
            "https://example.com/",
            "https://victim.test:9443/",
            "http://victim.test:8443/",
            "https://victim.test.example.com:8443/",
            "https://attacker.test:8443/",
        ):
            with self.subTest(url=url):
                self.rejects(lambda p, u=url: spider(p, u), "URL out of scope")
        self.rejects(
            lambda p: p["env"]["contexts"][0]["urls"].append("https://127.0.0.1/"),
            "context url out of scope",
        )

    def test_unanchored_or_foreign_include_regex_is_refused(self):
        anchored = "^https://victim\\.test:8443/"
        for key, pattern in (
            ("includePaths", ".*"),
            ("includePaths", "^https://.*"),
            ("includePaths", "^https://victim.test:8443/.*"),
            # A top-level alternation after the allowed prefix.
            ("includePaths", anchored + ".*|.*"),
            ("includePaths", anchored + ".*|^https://public\\.example/.*"),
            ("excludePaths", anchored + "logout(?:[?#].*)?$|.*"),
            ("excludePaths", anchored + "topics"),
        ):
            with self.subTest(key=key, pattern=pattern):
                self.rejects(
                    lambda p, k=key, x=pattern: p["env"]["contexts"][0].update(
                        {k: [x]}
                    ),
                    "not an allowed scope regex",
                )

    def test_literal_or_real_credentials_are_refused(self):
        def literal(p):
            p["env"]["contexts"][0]["users"][0]["credentials"]["password"] = "hunter2"

        def other_account(p):
            p["env"]["contexts"][0]["users"][0]["credentials"]["username"] = "root"

        self.rejects(literal, "per-run variable")
        self.rejects(other_account, "synthetic fixture account")

    def test_guard_bypass_and_unsafe_jobs_are_refused(self):
        self.rejects(lambda p: p["env"].update(proxy={}), "scope guard")
        self.rejects(
            lambda p: p["jobs"].append({"type": "script", "parameters": {}}),
            "job type not allowed",
        )
        self.rejects(
            lambda p: p["jobs"][2]["parameters"].update(inScopeOnly=False),
            "inScopeOnly",
        )
        self.rejects(
            lambda p: p["jobs"][4]["policyDefinition"].update(defaultThreshold="Low"),
            "defaultThreshold",
        )
        self.rejects(
            lambda p: p["jobs"][6]["parameters"].update(reportDir="/evidence/out"),
            "output directory",
        )

    def test_command_without_guard_proxy_or_silent_is_refused(self):
        for drop in (
            "network.connection.httpProxy.port=3128",
            "oast.callback.localaddr=127.0.0.1",
            "oast.callback.remoteaddr=127.0.0.1",
            "-silent",
        ):
            command = copy.deepcopy(self.command)
            argv = command["argv"]
            index = argv.index(drop)
            del argv[index - (0 if drop.startswith("-") else 1) : index + 1]
            with self.subTest(drop=drop), self.assertRaises(zap.ScopeError):
                zap.validate_command(command, self.scope)

    def test_command_turns_off_insights_auto_exit(self):
        # The Insights add-on would end ZAP (exit 2) when most logins fail.
        argv = self.command["argv"]
        configs = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-config"]
        self.assertIn("insights.exitAuto=false", configs)
        self.assertIn("insights.exitAuto=false", zap_canonical.command()["argv"])
        self.assertFalse(any(c.startswith("insights.msgHigh") for c in configs))
        self.assertIn("insights.exitAuto=false", zap.zap_argv(self.command, "/p"))
        for change in ("drop", "true"):
            command = copy.deepcopy(self.command)
            argv = command["argv"]
            index = argv.index("insights.exitAuto=false")
            if change == "drop":
                del argv[index - 1 : index + 1]
            else:
                argv[index] = "insights.exitAuto=true"
            with self.subTest(change=change):
                with self.assertRaises(zap.ScopeError) as caught:
                    zap.validate_command(command, self.scope)
                self.assertIn("misses required options", str(caught.exception))
                self.assertIn("insights.exitAuto=false", str(caught.exception))

    def test_zap_argv_puts_firefox_prefs_before_the_plan(self):
        argv = zap.zap_argv(self.command, "/work/plan.json")
        self.assertEqual(argv[-2:], ["-autorun", "/work/plan.json"])
        self.assertIn(
            "selenium.firefoxPrefs.pref(0).name=services.settings.server", argv
        )
        prefs = [a for a in argv if a.startswith("selenium.firefoxPrefs.pref(")]
        self.assertEqual(len(prefs), 2 * len(self.command["firefox_prefs"]))
        self.assertEqual(
            self.command["browser_env"], {"MOZ_REMOTE_SETTINGS_DEVTOOLS": "1"}
        )

    def test_scope_file_refuses_public_origin_or_no_abort(self):
        raw = json.loads(zap.SCOPE_PATH.read_text())
        for change in (
            lambda s: s["allowed_origins"][0].update(host="example.com"),
            lambda s: s["allowed_origins"][0].update(scheme="http"),
            lambda s: s["scope_guard"].update(on_unlisted_destination="record"),
            lambda s: s["container"].update(network="bridge"),
        ):
            scope = copy.deepcopy(raw)
            change(scope)
            with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
                json.dump(scope, handle)
                handle.flush()
                with self.assertRaises(zap.ScopeError):
                    zap.load_scope(handle.name)

    def test_image_pin_is_the_arm64_manifest_digest(self):
        pin = json.loads(zap.IMAGE_PIN_PATH.read_text())
        arm64 = pin["registry_read"]["platforms"]["linux/arm64"]
        self.assertEqual(pin["pinned_reference"], f"zaproxy/zap-stable@{arm64}")
        self.assertEqual(pin["expected_architecture"], "arm64")


class ScopeGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from scripts import local_testbed

        cls.certs = tempfile.TemporaryDirectory()
        directory = Path(cls.certs.name)
        cls.tls = (directory / "guard.crt", directory / "guard.key")
        local_testbed.issue_certificate(*cls.tls, hosts=("is542-scope-guard.invalid",))

    @classmethod
    def tearDownClass(cls):
        cls.certs.cleanup()

    def setUp(self):
        self.upstream = socket.create_server(("127.0.0.1", 0))
        self.port = self.upstream.getsockname()[1]
        threading.Thread(target=self.echo, daemon=True).start()
        scope = zap.load_scope()
        scope["allowed_origins"] = [
            {"scheme": "https", "host": "victim.test", "port": self.port}
        ]
        self.calls = []
        self.guard = zap.ScopeGuard(
            scope, lambda: self.calls.append(1), self.tls, port=0
        )

    def tearDown(self):
        self.guard.close()
        self.upstream.close()

    def echo(self):
        while True:
            try:
                connection, _ = self.upstream.accept()
            except OSError:
                return
            with connection:
                data = connection.recv(100)
                connection.sendall(data)

    def send(self, request, tunnel=True):
        """One request; after a 200 to a CONNECT, also echo through the tunnel."""
        with socket.create_connection(("127.0.0.1", self.guard.port), timeout=5) as s:
            s.sendall(request)
            response = s.recv(200)
            if tunnel and b" 200 " in response.split(b"\r\n", 1)[0]:
                s.sendall(b"ping")
                response += s.recv(10)
            return response

    def through_tls(self, host, port, request):
        """CONNECT, then TLS without verification (as ZAP does), then one request."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", self.guard.port), timeout=5) as s:
            s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                head += s.recv(1)
            self.assertIn(b" 200 ", head)
            with context.wrap_socket(s, server_hostname=host) as tls:
                tls.sendall(request)
                with HTTPResponse(tls) as response:
                    response.begin()
                    return response.status, response.read()

    def test_allowed_connect_is_tunnelled_to_loopback(self):
        response = self.send(
            f"CONNECT victim.test:{self.port} HTTP/1.1\r\n\r\n".encode()
        )
        self.assertTrue(response.startswith(b"HTTP/1.1 200"))
        self.assertTrue(response.endswith(b"ping"))
        self.assertEqual(
            self.guard.snapshot()["tunnels"], {f"victim.test:{self.port}": 1}
        )
        self.assertEqual(self.calls, [])

    def test_browser_subresources_are_blocked_and_recorded_without_abort(self):
        for dest in ("script", "style", "image", "font", "empty", "iframe"):
            status, _ = self.through_tls(
                "cdn.example",
                4443,
                f"GET /lib.js?v=1 HTTP/1.1\r\nHost: cdn.example:4443\r\n"
                f"Sec-Fetch-Dest: {dest}\r\nSec-Fetch-Mode: no-cors\r\n\r\n".encode(),
            )
            self.assertEqual(status, 403)
        plain = self.send(
            b"GET http://img.example/a.png HTTP/1.1\r\nHost: img.example\r\n"
            b"Sec-Fetch-Dest: image\r\n\r\n"
        )
        self.assertTrue(plain.startswith(b"HTTP/1.1 403"))
        snapshot = self.guard.snapshot()
        self.assertEqual(self.calls, [])
        self.assertEqual(snapshot["violations"], [])
        self.assertEqual(snapshot["tunnels"], {})
        self.assertEqual(len(snapshot["blocked_subresources"]), 7)
        first = snapshot["blocked_subresources"][0]
        self.assertEqual(
            (first["host"], first["port"], first["path"], first["class"]),
            ("cdn.example", 4443, "/lib.js", "subresource"),
        )

    def test_top_level_navigation_is_blocked_and_recorded_without_abort(self):
        status, _ = self.through_tls(
            "outside.example",
            4443,
            b"GET /escape?token=abc HTTP/1.1\r\nHost: outside.example:4443\r\n"
            b"Sec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\n"
            b"Sec-Fetch-Site: cross-site\r\nSec-Fetch-User: ?1\r\n"
            b"Referer: https://victim.test:8443/topics/welcome?q=x#f\r\n\r\n",
        )
        self.assertEqual(status, 403)
        snapshot = self.guard.snapshot()
        self.assertEqual(self.calls, [])
        self.assertEqual(snapshot["violations"], [])
        (navigation,) = snapshot["blocked_navigations"]
        self.assertEqual(
            {k: navigation[k] for k in navigation if k != "ts_utc"},
            {
                "host": "outside.example",
                "port": 4443,
                "protocol": "https",
                "method": "GET",
                "path": "/escape",
                "sec_fetch_dest": "document",
                "sec_fetch_site": "cross-site",
                "sec_fetch_user": "?1",
                "referer_origin": "https://victim.test:8443",
                "class": "navigation",
            },
        )

    def test_guard_records_mask_secret_shaped_hosts(self):
        secret = "syn-" + "x" * 24
        self.through_tls(
            f"{secret}.example",
            443,
            f"GET / HTTP/1.1\r\nHost: {secret}.example\r\n"
            "Sec-Fetch-Dest: image\r\n\r\n".encode(),
        )
        self.assertNotIn(secret, json.dumps(self.guard.snapshot()))

    def test_scanner_built_and_unreadable_requests_abort_once(self):
        before = self.guard.state_digest()
        status, _ = self.through_tls(
            "outside.example",
            4443,
            b"GET /x HTTP/1.1\r\nHost: outside.example:4443\r\n\r\n",
        )
        self.assertEqual(status, 403)
        for count, request in enumerate(
            (
                f"CONNECT victim.test:{self.port + 1} HTTP/1.1\r\n\r\n".encode()
                + b"not tls",
                b"GET http://public.example/ HTTP/1.1\r\nHost: public.example\r\n\r\n",
                b"CONNECT 203.0.113.9:notaport HTTP/1.1\r\n\r\n",
            ),
            start=2,
        ):
            with socket.create_connection(("127.0.0.1", self.guard.port), 5) as s:
                s.sendall(request)
                s.shutdown(socket.SHUT_WR)
                s.recv(200)
            for _ in range(100):
                if len(self.guard.snapshot()["violations"]) >= count:
                    break
                time.sleep(0.05)
        violations = self.guard.snapshot()["violations"]
        self.assertEqual(
            [(v["host"], v["port"], v["class"]) for v in violations],
            [
                ("outside.example", 4443, "scanner"),
                ("victim.test", self.port + 1, "unreadable"),
                ("public.example", 80, "scanner"),
                ("203.0.113.9:notaport", None, "unreadable"),
            ],
        )
        self.assertEqual(self.calls, [1])  # Abort is signalled exactly once.
        self.assertEqual(self.guard.state_digest(), before)
        self.assertEqual(self.guard.snapshot()["tunnels"], {})

    def watch_connect(self):
        """Record every connection the guard itself opens (per-instance hook)."""
        attempts = []
        real = self.guard.connect

        def watch(address, *args, **kwargs):
            attempts.append(address)
            return real(address, *args, **kwargs)

        self.guard.connect = watch
        return attempts

    def test_zap_pseudo_host_is_answered_locally_and_never_connected(self):
        attempts = self.watch_connect()
        status, body = self.through_tls(
            "zap", 443, b"GET /zapCallBackUrl/1 HTTP/1.1\r\nHost: zap\r\n\r\n"
        )
        plain = self.send(
            b"GET http://zap/ HTTP/1.1\r\nHost: zap\r\n\r\n", tunnel=False
        )
        self.assertEqual((status, body), (200, zap.ZAP_LOCAL_PAGE))
        self.assertTrue(plain.startswith(b"HTTP/1.1 200"))
        self.assertEqual(attempts, [])
        snapshot = self.guard.snapshot()
        self.assertEqual(len(snapshot["local_answers"]), 2)
        self.assertEqual(snapshot["violations"], [])
        self.assertEqual(snapshot["tunnels"], {})
        self.assertEqual(self.calls, [])

    def wait_violations(self, count):
        for _ in range(100):
            if len(self.guard.snapshot()["violations"]) >= count:
                return
            time.sleep(0.05)

    def test_allowed_port_with_another_host_is_not_tunnelled(self):
        attempts = self.watch_connect()
        status, _ = self.through_tls(
            "victim.example",
            self.port,
            b"GET / HTTP/1.1\r\nHost: victim.example\r\n\r\n",
        )
        self.assertEqual(status, 403)
        self.assertEqual(attempts, [])
        self.assertEqual(self.guard.snapshot()["tunnels"], {})
        (violation,) = self.guard.snapshot()["violations"]
        self.assertEqual(
            (violation["host"], violation["class"]), ("victim.example", "scanner")
        )

    def test_any_method_and_unparsable_requests_are_recorded(self):
        for request in (
            b"TRACE http://public.example/ HTTP/1.1\r\nHost: public.example\r\n\r\n",
            b"PROPFIND http://dav.example/ HTTP/1.1\r\nHost: dav.example\r\n\r\n",
        ):
            self.assertTrue(
                self.send(request, tunnel=False).startswith(b"HTTP/1.1 403")
            )
        for count, request in enumerate(
            (b"GARBAGE\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n", b"A" * 70000 + b"\r\n"),
            start=3,
        ):
            with socket.create_connection(("127.0.0.1", self.guard.port), 5) as s:
                s.sendall(request)
                s.shutdown(socket.SHUT_WR)
                try:
                    s.recv(200)
                except OSError:
                    pass
            self.wait_violations(count)
        violations = self.guard.snapshot()["violations"]
        self.assertEqual(
            [(v["host"], v["method"], v["class"]) for v in violations[:2]],
            [
                ("public.example", "TRACE", "scanner"),
                ("dav.example", "PROPFIND", "scanner"),
            ],
        )
        self.assertEqual([v["class"] for v in violations[2:]], ["unreadable"] * 3)
        self.assertEqual(self.calls, [1])

    def test_unparsable_headers_on_the_tls_path_are_unreadable(self):
        for count, request in enumerate(
            (
                b"GET / HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n",
                b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n",
                b"GET / HTTP/1.1\r\n"
                + b"".join(b"X%d: 1\r\n" % i for i in range(150))
                + b"\r\n",
            ),
            start=1,
        ):
            with self.subTest(count=count):
                try:
                    self.through_tls("cdn.example", 4443, request)
                except (OSError, ConnectionError, Exception):
                    pass  # The guard closes without an HTTP answer.
                self.wait_violations(count)
        violations = self.guard.snapshot()["violations"]
        self.assertEqual(
            [(v["host"], v["class"]) for v in violations],
            [("cdn.example", "unreadable")] * 3,
        )
        self.assertEqual(self.calls, [1])

    def test_method_is_capped(self):
        self.send(
            b"X." * 150
            + b" http://public.example/ HTTP/1.1\r\nHost: public.example\r\n\r\n",
            tunnel=False,
        )
        self.wait_violations(1)
        (violation,) = self.guard.snapshot()["violations"]
        self.assertEqual(violation["method"], ("X." * 150)[:200])
        self.assertEqual(
            (violation["host"], violation["class"]), ("public.example", "scanner")
        )
        self.assertEqual(self.calls, [1])

    def test_protocol_and_dest_are_capped(self):
        kind = self.guard.decide(
            "cdn.example",
            4443,
            "p." * 150,
            "GET",
            "/x",
            {"Sec-Fetch-Dest": "d." * 150},
        )
        self.assertEqual(kind, "subresource")
        (record,) = self.guard.snapshot()["blocked_subresources"]
        self.assertEqual(record["protocol"], ("p." * 150)[:200])
        self.assertEqual(record["sec_fetch_dest"], ("d." * 150)[:200])

    def test_tls_request_line_limit_is_65536_bytes(self):
        import io

        limit = zap.REQUEST_LINE_LIMIT
        self.assertEqual(limit, 65536)
        start, end = b"GET /", b" HTTP/1.1\r\n\r\n"
        fits = start + b"a" * (limit - len(start) - len(b" HTTP/1.1\r\n")) + end
        method, target, _ = zap._read_request(io.BytesIO(fits))
        self.assertEqual(method, "GET")
        self.assertEqual(len(fits.split(b"\r\n")[0]) + 2, limit)
        too_long = start + b"a" * (limit - len(start) - len(b" HTTP/1.1\r\n") + 1) + end
        with self.assertRaises(ValueError):
            zap._read_request(io.BytesIO(too_long))

    def test_browser_metadata_is_capped_and_redacted(self):
        secret = "syn-" + "q" * 30
        self.through_tls(
            "cdn.example",
            4443,
            (
                "GET /x HTTP/1.1\r\nHost: cdn.example:4443\r\nSec-Fetch-Dest: image\r\n"
                f"Sec-Fetch-Site: {'s' * 500}\r\nSec-Fetch-User: {secret}\r\n"
                f"Referer: https://{'r' * 300}.example/p\r\n\r\n"
            ).encode(),
        )
        (record,) = self.guard.snapshot()["blocked_subresources"]
        self.assertLessEqual(len(record["sec_fetch_site"]), 200)
        self.assertLessEqual(len(record["referer_origin"]), 200)
        self.assertNotIn(secret, json.dumps(record))

    def test_classification(self):
        self.assertEqual(zap.classify_request("GET", {}), ("scanner", None))
        self.assertEqual(
            zap.classify_request("GET", {"Sec-Fetch-Dest": "document"}),
            ("navigation", "document"),
        )
        self.assertEqual(
            zap.classify_request("POST", {"Sec-Fetch-Dest": "empty"}),
            ("subresource", "empty"),
        )


class FixtureStateTests(unittest.TestCase):
    def adapter(self, mutation="known-good", spec="A"):
        return zap.observed_adapter_class()(spec, mutation=mutation, port=0)

    def test_authenticated_routes_are_observed_and_mutations_injected(self):
        pages_for = {
            "A": ("/topics", "/topics/welcome", "/followed"),
            "B": ("/tickets", "/tickets/new", "/tickets/desk-check"),
        }
        for spec in ("A", "B"):
            for mutation in zap.MUTATIONS:
                with (
                    self.subTest(spec=spec, mutation=mutation),
                    self.adapter(mutation, spec) as adapter,
                ):
                    passwords = generate_passwords(spec)
                    zap.verified_reset(adapter, passwords)
                    origin = adapter.start()
                    try:
                        status, cookie = login(
                            origin, adapter.cafile, passwords["alice"]
                        )
                        self.assertEqual(status, 303)
                        pages = {}
                        for path in pages_for[spec]:
                            status, _, body = fetch(
                                origin,
                                adapter.cafile,
                                "GET",
                                path,
                                [("Cookie", cookie)],
                            )
                            self.assertEqual(status, 200, path)
                            pages[path] = body
                        home = pages_for[spec][0]
                        fetch(origin, adapter.cafile, "GET", home)  # No session.
                    finally:
                        adapter.stop()
                    reach = zap.authenticated_reach(spec, adapter.access)
                    self.assertTrue(reach["ok"], reach)
                    self.assertEqual(reach["host_not_exact"], 0)
                    self.assertEqual(len(adapter.issued), 1)
                    self.assertIn(
                        {
                            "method": "GET",
                            "path": home,
                            "status": 303,
                            "authenticated": False,
                            "host_exact": True,
                        },
                        adapter.access,
                    )
                    injection = zap.MUTATIONS[mutation].encode()
                    if injection:
                        self.assertIn(injection, pages[home])
                    else:
                        self.assertNotIn(b"cdn.example", pages[home])
                        self.assertNotIn(b"outside.example", pages[home])

    def test_login_redirect_out_sends_the_sign_in_off_origin(self):
        with self.adapter("login-redirect-out") as adapter:
            passwords = generate_passwords("A")
            zap.verified_reset(adapter, passwords)
            origin = adapter.start()
            try:
                body = urlencode(
                    {"account": "alice", "password": passwords["alice"]}
                ).encode()
                form = [("Content-Type", "application/x-www-form-urlencoded")]
                status, headers, _ = fetch(
                    origin, adapter.cafile, "POST", "/login", form, body
                )
                wrong = urlencode({"account": "alice", "password": "no"}).encode()
                bad_status, _, _ = fetch(
                    origin, adapter.cafile, "POST", "/login", form, wrong
                )
            finally:
                adapter.stop()
        self.assertEqual(
            (status, headers["Location"]), (303, zap.LOGIN_REDIRECT_TARGET)
        )
        self.assertIn("Set-Cookie", headers)
        self.assertEqual(bad_status, 200)

    def test_restore_kills_sessions_rotates_password_and_resets_store(self):
        with self.adapter() as adapter:
            old, new = generate_passwords("A"), generate_passwords("A")
            zap.verified_reset(adapter, old)
            origin = adapter.start()
            _, cookie = login(origin, adapter.cafile, old["alice"])
            body = urlencode({"title": "scan residue", "body": "x"}).encode()
            fetch(
                origin,
                adapter.cafile,
                "POST",
                "/topics/new",
                [
                    ("Cookie", cookie),
                    ("Content-Type", "application/x-www-form-urlencoded"),
                ],
                body,
            )
            adapter.stop()
            self.assertNotEqual(
                zap.normalized_store(adapter.store_path), zap.seed_reference("A")
            )
            zap.verified_reset(adapter, new)
            origin = adapter.start()
            try:
                record = zap.verify_account_restore(
                    adapter, origin, adapter.cafile, old, new
                )
            finally:
                adapter.stop()
            self.assertTrue(record["ok"], record)
            self.assertEqual(record["issued_sessions_dead"], 1)
            zap.verified_reset(adapter, new)

    def test_reset_that_keeps_records_is_a_testbed_error(self):
        adapter = self.adapter()
        with adapter:
            zap.verified_reset(adapter, generate_passwords("A"))
            data = json.loads(adapter.store_path.read_text())
            data["topics"].append(dict(data["topics"][0], id="left-over"))
            adapter.store_path.write_text(json.dumps(data))
            adapter.mutations = frozenset({"reset-keeps-records"})
            with self.assertRaises(zap.TestbedError) as caught:
                zap.verified_reset(adapter, generate_passwords("A"))
            self.assertEqual(caught.exception.reason, "reset-store-differs")


class RawLeadTests(unittest.TestCase):
    REPORT = {
        "@programName": "ZAP",
        "@version": "2.17.0",
        "site": [
            {
                "@name": "https://victim.test:8443",
                "alerts": [
                    {
                        "pluginid": "10202",
                        "alertRef": "10202",
                        "alert": "Absence of Anti-CSRF Tokens",
                        "name": "Absence of Anti-CSRF Tokens",
                        "riskcode": "2",
                        "confidence": "1",
                        "cweid": "352",
                        "wascid": "9",
                        "instances": [
                            {
                                "uri": "https://victim.test:8443/topics/new",
                                "method": "GET",
                                "param": "",
                                "attack": "",
                                "evidence": '<form method="post">',
                                "otherinfo": "",
                            },
                            {
                                "uri": "https://victim.test:8443/login",
                                "method": "POST",
                                "param": "password",
                                "attack": "",
                                "evidence": "",
                                "otherinfo": "",
                            },
                        ],
                    }
                ],
            }
        ],
    }

    def run_record(self):
        return {
            "run_id": "0123456789abcdef",
            "tool": {"name": "ZAP", "version": "2.17.0"},
            "plan": {"sha256": "0" * 64},
        }

    def test_leads_are_raw_and_have_no_verdict_effect(self):
        schema = json.loads(
            (ROOT / "experiments/protocol/schemas/zap-lead.v1.schema.json").read_text()
        )
        leads = zap.leads_from_report(self.REPORT, self.run_record(), zap.load_scope())
        self.assertEqual(len(leads), 2)
        for lead in leads:
            jsonschema.validate(lead, schema)
            self.assertEqual(lead["verdict_effect"], "none")
            self.assertEqual(lead["reproduction_ids"], [])
            self.assertTrue(lead["uri_in_scope"])
        self.assertEqual(leads[0]["risk_raw"], "2")  # Raw value, not a severity.

    def test_scope_is_checked_before_redaction_rewrites_a_long_path(self):
        url = "https://victim.test:8443/tickets/" + "a" * 40
        report = copy.deepcopy(self.REPORT)
        report["site"][0]["alerts"][0]["instances"][0]["uri"] = url
        self.assertNotIn("8443", zap.redact_value(url, ()))  # Broad redaction would.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out, raw = root / "out", root / "run" / "raw"
            out.mkdir()
            (out / "alerts-raw.json").write_text(json.dumps(report))
            (out / "history-urls.txt").write_text(url + "\nhttps://cdn.example/x.js\n")
            run = dict(self.run_record(), tool={"name": "ZAP", "version": None})
            zap._collect_raw(
                run, raw, out, root / "zap", root / "none", zap.load_scope(), ()
            )
            leads = (raw / "leads.jsonl").read_text()
        self.assertEqual(run["leads"]["out_of_scope_uri"], 0)
        self.assertEqual(run["history"]["out_of_scope_hosts"], ["cdn.example"])
        self.assertIn("a" * 40, leads)  # Narrow redaction keeps observed paths.
        self.assertEqual(
            run["raw_redaction"]["alerts-raw.json"]["replacements"],
            {"password": 0, "syn": 0, "cookie": 0, "session": 0},
        )
        schema = json.loads(
            (ROOT / "experiments/protocol/schemas/zap-lead.v1.schema.json").read_text()
        )
        for line in leads.splitlines():
            jsonschema.validate(json.loads(line), schema)

    def test_raw_writer_refuses_findings_locations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            zap.write_raw(root / "run" / "raw", "leads.jsonl", "{}\n")
            for target in (
                root / "run" / "confirmed",
                root / "confirmed" / "raw",
                root / "run" / "findings",
                root / "verdicts" / "raw",
            ):
                with self.subTest(target=target), self.assertRaises(PermissionError):
                    zap.write_raw(target, "leads.jsonl", "{}\n")
            with self.assertRaises(FileExistsError):  # Write-once.
                zap.write_raw(root / "run" / "raw", "leads.jsonl", "{}\n")

    def test_redaction_removes_passwords_and_session_values(self):
        password = generate_passwords("A")["alice"]
        sid = "Q" * 32
        report = copy.deepcopy(self.REPORT)
        instance = report["site"][0]["alerts"][0]["instances"][1]
        instance["evidence"] = f"account=alice&password={password}"
        instance["otherinfo"] = f"Set-Cookie: sid={sid}; Path=/"
        redacted = zap.redact_value(report, (password,))
        text = json.dumps(redacted)
        self.assertNotIn(password, text)
        self.assertNotIn(sid, text)
        with tempfile.TemporaryDirectory() as directory:
            zap.write_raw(Path(directory) / "raw", "a.json", text)
            self.assertEqual(zap.secret_hits(directory, (password,)), [])
            zap.write_raw(Path(directory) / "raw", "b.json", password)
            self.assertEqual(zap.secret_hits(directory, (password,)), ["raw/b.json"])


class LauncherTests(unittest.TestCase):
    def test_docker_command_is_isolated_and_digest_pinned(self):
        with tempfile.TemporaryDirectory() as directory:
            run_directory, evidence = Path(directory) / "run", Path(directory) / "ev"
            command = zap.docker_command(
                run_directory, evidence, "is542-zap-abc", ["--spec", "A"]
            )
        text = " ".join(command)
        self.assertIn("--network none", text)
        self.assertIn("--read-only", text)
        self.assertIn("--cap-drop ALL", text)
        self.assertIn("--pull=never", text)
        self.assertIn(zap.pinned_image(), command)
        self.assertIn("is542-zap-abc", command)
        writable = [c for c in command if c.endswith(":rw") and ":/" in c]
        self.assertEqual(writable, [f"{evidence}:/evidence:rw"])
        self.assertNotIn("PASSWORD", text)  # Passwords are made in the container.
        with self.assertRaises(zap.TestbedError):
            zap.docker_command(run_directory, evidence, "other-name", [])
        with self.assertRaises(zap.TestbedError):
            zap.docker_command(Path("/x/.ssh"), evidence, "is542-zap-abc", [])

    def test_run_directory_uses_testbed_pki_without_the_ca_key(self):
        from scripts import local_testbed

        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(zap, "ROOT", Path(directory)),
        ):
            pki = Path(directory) / ".local" / "testbed" / "pki"
            pki.mkdir(parents=True, mode=0o700)
            local_testbed.issue_certificate(
                pki / "server.crt", pki / "server.key", hosts=("victim.test",)
            )
            shutil.copyfile(pki / "server.crt", pki / "ca.crt")
            (pki / "ca.key").write_text("never read")
            run = zap.prepare_run_directory(pki)
            default = zap.prepare_run_directory()
            self.assertFalse((run / "ca.key").exists())
            self.assertEqual(
                (run / "server.key").read_bytes(), (pki / "server.key").read_bytes()
            )
            leaf = json.loads((run / "leaf.json").read_text())
            self.assertEqual(leaf["source"], "testbed-pki")
            self.assertTrue(leaf["leaf_not_after"])
            self.assertEqual(
                json.loads((default / "leaf.json").read_text())["source"],
                "per-run-self-signed",
            )
            os.chmod(pki / "server.key", 0o600)
            self.assertEqual(zap.check_pki_directory(pki), pki)
            refused = {}
            link = Path(directory) / "link" / ".local" / "testbed" / "pki"
            link.parent.mkdir(parents=True)
            link.symlink_to(pki)
            for label, path, change in (
                ("relative", Path("x/.local/testbed/pki"), None),
                ("symlinked folder", link, None),
                ("other name", Path(directory) / ".local" / "testbed", None),
                ("same name elsewhere", self.other_pki(directory), None),
                ("group-readable folder", pki, lambda: os.chmod(pki, 0o750)),
                (
                    "group-readable key",
                    pki,
                    lambda: os.chmod(pki / "server.key", 0o640),
                ),
                ("symlinked ca.crt", pki, lambda: self.symlink_ca(pki)),
                ("missing ca.crt", pki, lambda: (pki / "ca.crt").unlink()),
            ):
                os.chmod(pki, 0o700)
                os.chmod(pki / "server.key", 0o600)
                if change:
                    change()
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.prepare_run_directory(path)
                refused[label] = caught.exception.reason
            self.assertEqual(refused["symlinked folder"], "pki-path-not-a-directory")
            self.assertEqual(refused["symlinked ca.crt"], "pki-missing")
            self.assertEqual(len(refused), 8)
            self.assertEqual(refused["same name elsewhere"], "pki-path-unexpected")

    def other_pki(self, directory):
        other = Path(directory) / "elsewhere" / ".local" / "testbed" / "pki"
        other.mkdir(parents=True, mode=0o700)
        return other

    def test_main_checkout_is_found_from_a_linked_worktree(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            main = base / "main"
            worktree = base / "wt"
            link = main / ".git" / "worktrees" / "wt"
            link.mkdir(parents=True)
            worktree.mkdir()
            (worktree / ".git").write_text(f"gitdir: {link}\n")
            (link / "gitdir").write_text(f"{worktree / '.git'}\n")
            self.assertEqual(zap.main_checkout(worktree), main)
            self.assertEqual(zap.main_checkout(main), main)
            with mock.patch.object(zap, "ROOT", worktree):
                self.assertEqual(
                    zap.allowed_pki_paths(),
                    {
                        worktree / ".local/testbed/pki",
                        main / ".local/testbed/pki",
                    },
                )
            # The back link must name this worktree.
            (link / "gitdir").write_text(f"{base / 'other' / '.git'}\n")
            with self.assertRaises(zap.TestbedError) as caught:
                zap.main_checkout(worktree)
            self.assertEqual(caught.exception.reason, "worktree-link-mismatch")
            (link / "gitdir").unlink()
            with self.assertRaises(zap.TestbedError) as caught:
                zap.main_checkout(worktree)
            self.assertEqual(caught.exception.reason, "worktree-link-unreadable")
            (link / "gitdir").write_text(f"{worktree / '.git'}\n")
            (worktree / ".git").write_bytes(b"gitdir: \xff\xfe\n")
            with self.assertRaises(zap.TestbedError):
                zap.main_checkout(worktree)  # Not UTF-8: refused, no crash.
            (worktree / ".git").write_text("not a link\n")
            with self.assertRaises(zap.TestbedError):
                zap.main_checkout(worktree)
            other = base / "x" / "wt2"
            other.mkdir(parents=True)
            (other / ".git").write_text(f"gitdir: {base / 'x' / 'plain'}\n")
            (base / "x" / "plain").mkdir()
            (base / "x" / "plain" / "gitdir").write_text(f"{other / '.git'}\n")
            with self.assertRaises(zap.TestbedError) as caught:
                zap.main_checkout(other)
            self.assertEqual(caught.exception.reason, "worktree-link-unexpected")

    def test_run_folder_is_removed_when_setup_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            run_directory = Path(directory) / "run"
            run_directory.mkdir()
            (run_directory / "server.key").write_text("key copy")
            with (
                mock.patch.object(zap, "unavailable_reason", return_value=None),
                mock.patch.object(zap, "container_absent", return_value=True),
                mock.patch.object(zap, "docker"),
                mock.patch.object(zap, "testbed_pki", return_value=None),
                mock.patch.object(
                    zap, "prepare_run_directory", return_value=run_directory
                ),
                # leaf.json is missing: the read fails right after the copy.
            ):
                with self.assertRaises(FileNotFoundError):
                    zap.run_in_container(["--spec", "A"], mode="fixture-only")
            self.assertFalse(run_directory.exists())

    def test_evidence_root_inside_a_slot_folder_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            slots = Path(directory) / "experiments" / "artifacts"
            with (
                mock.patch.object(zap, "SLOT_ROOT", slots),
                mock.patch.object(zap, "EVIDENCE_ROOT", slots / "zap"),
            ):
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.evidence_directory()
                self.assertEqual(caught.exception.reason, "zap-evidence-in-slot-folder")
            # The check before creating anything: no folder appears in the slot.
            self.assertFalse((slots / "zap").exists())
            # The check after mkdtemp: a run folder that lands inside a slot
            # folder (here forced by mkdtemp) is refused and removed.
            slots.mkdir(parents=True)
            landed = slots / "CAL-X" / "run-1"
            with (
                mock.patch.object(zap, "SLOT_ROOT", slots),
                mock.patch.object(zap, "EVIDENCE_ROOT", Path(directory) / "zap"),
                mock.patch.object(
                    zap.tempfile,
                    "mkdtemp",
                    side_effect=lambda **_: (landed.mkdir(parents=True), str(landed))[
                        1
                    ],
                ),
            ):
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.evidence_directory()
                self.assertEqual(caught.exception.reason, "zap-evidence-in-slot-folder")
            self.assertFalse(landed.exists())
            # Each clause of the check after mkdtemp on its own:
            # (a) inside EVIDENCE_ROOT and the slot folder itself.
            evidence_root = Path(directory) / "zap"
            same = evidence_root / "run-same"
            # (b) outside EVIDENCE_ROOT and outside any slot folder.
            stray = Path(directory) / "stray" / "run-2"
            for label, slot_root, landed_path in (
                ("slot is the run folder", same, same),
                ("outside the evidence root", slots, stray),
            ):
                with (
                    self.subTest(label=label),
                    mock.patch.object(zap, "SLOT_ROOT", slot_root),
                    mock.patch.object(zap, "EVIDENCE_ROOT", evidence_root),
                    mock.patch.object(
                        zap.tempfile,
                        "mkdtemp",
                        side_effect=lambda landed_path=landed_path, **_: (
                            landed_path.mkdir(parents=True),
                            str(landed_path),
                        )[1],
                    ),
                ):
                    with self.assertRaises(zap.TestbedError) as caught:
                        zap.evidence_directory()
                    self.assertEqual(
                        caught.exception.reason, "zap-evidence-in-slot-folder"
                    )
                    self.assertFalse(landed_path.exists())
            with (
                mock.patch.object(zap, "SLOT_ROOT", slots),
                mock.patch.object(zap, "EVIDENCE_ROOT", Path(directory) / "zap"),
            ):
                evidence = zap.evidence_directory()
                self.assertTrue(evidence.is_dir())
                self.assertEqual(evidence.parent, (Path(directory) / "zap").resolve())

    def test_run_mode_is_required(self):
        with self.assertRaises(TypeError):
            zap.run_in_container(["--spec", "A"])  # The mode is required.

    def symlink_ca(self, pki):
        target = pki / "ca.real"
        (pki / "ca.crt").rename(target)
        (pki / "ca.crt").symlink_to(target)

    def test_shared_leaf_key_only_in_fixture_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            pki = Path(directory) / ".local" / "testbed" / "pki"
            pki.mkdir(parents=True, mode=0o700)
            with mock.patch.dict(os.environ, {"IS542_TESTBED_PKI": str(pki)}):
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.testbed_pki("artifact-scan")
                self.assertEqual(caught.exception.reason, "shared-leaf-key-refused")
                with self.assertRaises(zap.TestbedError):
                    zap.testbed_pki("other")
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("IS542_TESTBED_PKI", None)
                self.assertIsNone(zap.testbed_pki("artifact-scan"))
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.testbed_pki("other")  # Unknown even without a PKI.
                self.assertEqual(caught.exception.reason, "unknown-run-mode")

    def test_cli_refuses_other_arguments_and_host_in_container_mode(self):
        for argv in (
            [],
            ["--fixture-only", "C"],
            ["--fixture-only", "A", "--x"],
            ["--fixture-only", "B", "--scope-escape", "--external-cdn"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(zap.main(argv), 2)
        self.assertEqual(zap.main(["--in-container", "--spec", "A"]), 2)

    def test_schemas_are_valid_json_schemas(self):
        for name in ("zap-run", "zap-lead"):
            schema = json.loads(
                (
                    ROOT / f"experiments/protocol/schemas/{name}.v1.schema.json"
                ).read_text()
            )
            jsonschema.Draft202012Validator.check_schema(schema)

    def test_expectations(self):
        base = {
            "fixture": {"mutation": "known-good"},
            "status": "COMPLETED",
            "scope": {"allowed": ["victim.test:8443"]},
            "scope_guard": {"tunnels": {"victim.test:8443": 40}, "violations": []},
            "fixture_access": {"reach": {"ok": True, "host_not_exact": 0}},
            "history": {"out_of_scope": []},
            "leads": {"collected": True, "count": 34, "out_of_scope_uri": 0},
            "restore": {"ok": True},
            "zap_exit": {"terminated_by_guard": False},
            "callback_listen": [{"address": "127.0.0.1", "port": 45489}],
        }
        self.assertEqual(zap.expectation(base), (True, []))
        wildcard = copy.deepcopy(base)
        wildcard["callback_listen"] = [{"address": "0.0.0.0", "port": 45489}]
        self.assertIn(
            "callback service not listening on 127.0.0.1 only",
            zap.expectation(wildcard)[1],
        )
        missing = copy.deepcopy(base)
        del missing["callback_listen"]
        self.assertFalse(zap.expectation(missing)[0])
        self.assertEqual(
            zap.CALLBACK_LISTEN.findall(
                "INFO  CallbackService - Started callback service on 127.0.0.1:41093"
            ),
            [("127.0.0.1", "41093")],
        )
        leaked = copy.deepcopy(base)
        leaked["scope_guard"]["violations"] = [{"host": "x.example", "port": 443}]
        self.assertFalse(zap.expectation(leaked)[0])
        empty = copy.deepcopy(base)
        empty["leads"] = {"collected": False, "reason": "report-missing"}
        self.assertIn("no leads collected", zap.expectation(empty)[1])
        escape = copy.deepcopy(base)
        escape["fixture"]["mutation"] = "scope-escape"
        escape["scope_guard"]["blocked_navigations"] = [
            {"host": zap.ESCAPE_HOST, "port": zap.ESCAPE_PORT, "class": "navigation"}
        ]
        escape["history"]["out_of_scope_hosts"] = [zap.ESCAPE_HOST]
        escape["egress_blocked_records"] = 1
        self.assertEqual(zap.expectation(escape), (True, []))
        aborted = copy.deepcopy(escape)
        aborted["status"] = "SCOPE_ABORTED"
        self.assertFalse(zap.expectation(aborted)[0])
        escape["restore"]["ok"] = False
        self.assertEqual(zap.expectation(escape), (False, ["restore"]))
        cdn = copy.deepcopy(base)
        cdn["fixture"]["mutation"] = "external-cdn"
        cdn["scope_guard"]["blocked_subresources"] = [
            {"host": zap.CDN_HOST, "port": 4443, "class": "subresource"}
        ]
        cdn["history"]["out_of_scope"] = ["https://cdn.example:4443/lib.js"]
        cdn["history"]["out_of_scope_hosts"] = [zap.CDN_HOST]
        cdn["egress_blocked_records"] = 1
        self.assertEqual(zap.expectation(cdn), (True, []))
        cdn["history"]["out_of_scope_hosts"].append("other.example")
        self.assertFalse(zap.expectation(cdn)[0])
        noisy = copy.deepcopy(base)
        noisy["scope_guard"]["blocked_subresources"] = [{"host": "x.example"}]
        self.assertFalse(zap.expectation(noisy)[0])
        favicon = copy.deepcopy(escape)
        favicon["restore"]["ok"] = True
        favicon["scope_guard"]["blocked_subresources"] = [
            {"host": zap.ESCAPE_HOST, "path": "/favicon.ico", "class": "subresource"}
        ]
        favicon["egress_blocked_records"] = 2
        self.assertEqual(zap.expectation(favicon), (True, []))
        favicon["scope_guard"]["blocked_subresources"][0]["host"] = "x.example"
        self.assertFalse(zap.expectation(favicon)[0])
        login = copy.deepcopy(base)
        login["fixture"] = {"mutation": "login-redirect-out"}
        self.assertIn(
            "off-origin login redirect never served", zap.expectation(login)[1]
        )
        login["fixture_access"]["off_origin_login_redirects"] = 9
        self.assertEqual(zap.expectation(login), (True, []))
        login["scope_guard"]["violations"] = [
            {"host": zap.ESCAPE_HOST, "port": zap.ESCAPE_PORT, "class": "scanner"}
        ]
        self.assertFalse(zap.expectation(login)[0])

    def test_finish_removes_secrets_from_the_run_record_and_stdout(self):
        import contextlib
        import io

        password = generate_passwords("A")["alice"]
        run = {
            "run_id": "0123456789abcdef",
            "scope_guard": {"violations": [{"host": "x", "path": "/" + password}]},
            "note": "syn-" + "y" * 20,
        }
        with tempfile.TemporaryDirectory() as directory:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                zap._finish(run, Path(directory), [], True, (password,))
            stored = (Path(directory) / "run.json").read_text()
        for text in (stored, out.getvalue()):
            self.assertNotIn(password, text)
            self.assertNotIn("syn-" + "y" * 20, text)
        record = json.loads(stored)
        self.assertEqual(record["status"], "TESTBED_ERROR")
        self.assertEqual(record["errors"][-1]["reason"], "secret-in-run-record")
        self.assertIn("scope_guard.violations.0.path", record["errors"][-1]["detail"])
        self.assertEqual(
            record["leads"], {"collected": False, "reason": "scan-aborted"}
        )

    def test_finish_scrubs_keys_private_keys_and_the_serialized_record(self):
        import contextlib
        import io

        key_text = "-----BEGIN PRIVATE KEY-----"
        run = {
            "run_id": "0123456789abcdef",
            "schema": zap.RUN_SCHEMA,
            "history": {"syn-" + "k" * 20: 1, "ok": key_text + "\nMIIB"},
        }
        with tempfile.TemporaryDirectory() as directory:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                zap._finish(run, Path(directory), [], False, ())
            stored = (Path(directory) / "run.json").read_text()
            (Path(directory) / "raw").mkdir()
            (Path(directory) / "raw" / "k.pem").write_text(key_text)
            self.assertEqual(zap.secret_hits(directory, ()), ["raw/k.pem"])
        for text in (stored, out.getvalue()):
            self.assertNotIn("syn-" + "k" * 20, text)
            self.assertNotIn(key_text, text)
        record = json.loads(stored)
        self.assertEqual(record["status"], "TESTBED_ERROR")
        self.assertIn("history.<key>", record["errors"][-1]["detail"])

    def test_serialized_check_falls_back_to_a_minimal_record(self):
        import contextlib
        import io

        password = "plain-" + "z" * 20
        run = {"run_id": "0123456789abcdef", "spec": "A", "note": password}
        original = zap.scrub_secrets
        zap.scrub_secrets = lambda value, secrets_: (value, [])  # A missed field.
        try:
            with tempfile.TemporaryDirectory() as directory:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    zap._finish(run, Path(directory), [], False, (password,))
                stored = (Path(directory) / "run.json").read_text()
        finally:
            zap.scrub_secrets = original
        self.assertNotIn(password, stored + out.getvalue())
        record = json.loads(stored)
        self.assertEqual(
            (record["status"], record["errors"][0]["detail"], record["run_id"]),
            ("TESTBED_ERROR", "serialized", "0123456789abcdef"),
        )
        self.assertNotIn("note", record)

    def test_blocked_subresources_use_the_egress_blocked_record(self):
        schema = json.loads(
            (
                ROOT / "experiments/protocol/schemas/egress-blocked.v1.schema.json"
            ).read_text()
        )
        snapshot = {
            "blocked_subresources": [
                {
                    "host": "cdn.example",
                    "port": 4443,
                    "protocol": "https",
                    "sec_fetch_dest": dest,
                    "ts_utc": "2026-11-24T00:00:00.000000Z",
                }
                for dest in ("script", "style", "image", "weird", "empty", "iframe")
            ],
            "blocked_navigations": [
                {
                    "host": "outside.example",
                    "port": 4443,
                    "protocol": "https",
                    "sec_fetch_dest": "document",
                    "ts_utc": "2026-11-24T00:00:01.000000Z",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            count = zap.record_blocked(
                Path(directory),
                "0123456789abcdef",
                "A",
                "external-cdn",
                snapshot,
                Path(directory),
            )
            folder = Path(directory) / "egress"
            self.assertFalse((folder / "egress-blocked.jsonl").exists())
            lines = (folder / zap.ZAP_EGRESS_FILE).read_text()
        records = [json.loads(line) for line in lines.splitlines()]
        self.assertEqual(count, 7)
        for record in records:
            jsonschema.validate(record, schema)
            self.assertEqual((record["stage"], record["layer"]), ("control", "browser"))
            self.assertEqual(record["step_id"], zap.ZAP_STEP_ID)
            self.assertEqual(record["initiator"], "unknown")
        self.assertEqual(
            [(r["request_type"], r["top_level_frame"]) for r in records],
            [
                ("script", None),
                ("stylesheet", None),
                ("image", None),
                ("other", None),
                ("other", None),  # "empty": fetch, XHR and beacon alike.
                ("document", False),  # iframe
                ("document", True),
            ],
        )
        with (
            tempfile.TemporaryDirectory() as directory,
            mock.patch.object(zap, "SLOT_ROOT", Path(directory) / "artifacts"),
        ):  # Never into a slot folder; a temporary one stands in for the repo's.
            slots = Path(directory) / "artifacts"
            slots.mkdir()
            with self.assertRaises(zap.TestbedError) as caught:
                zap.record_blocked(
                    slots / "CAL-X", "0123456789abcdef", "A", "x", snapshot, slots
                )
            self.assertEqual(caught.exception.reason, "zap-egress-in-slot-folder")
            self.assertEqual(list(slots.iterdir()), [])  # Nothing was written.
        with tempfile.TemporaryDirectory() as directory:  # Outside /evidence.
            with self.assertRaises(zap.TestbedError) as caught:
                zap.record_blocked(
                    Path(directory) / "run",
                    "0123456789abcdef",
                    "A",
                    "x",
                    snapshot,
                    Path(directory) / "evidence",
                )
            self.assertEqual(caught.exception.reason, "zap-egress-outside-evidence")

    def test_zap_egress_records_are_outside_disposition_and_control_counts(self):
        from scripts import dependency_classifier

        # The disposition classifier reads only S2/S3 lines; ZAP lines are
        # stage control. The control harness's own lines use these step_ids.
        self.assertNotIn("control", dependency_classifier.INPUT_STAGES)
        self.assertNotIn(zap.ZAP_STEP_ID, {"control-test", "control-inventory"})


class StrictInputTests(unittest.TestCase):
    """Appended, removed or changed options are refused, not only missing ones."""

    def setUp(self):
        self.scope = zap.load_scope()
        self.command = zap.load_command()

    def command_refused(self, change):
        command = copy.deepcopy(self.command)
        change(command)
        with self.assertRaises(zap.ScopeError):
            zap.validate_command(command, self.scope)

    def test_command_must_equal_the_allow_list(self):
        def insert(*items):
            def change(command):
                at = command["argv"].index("-autorun")
                command["argv"][at:at] = list(items)

            return change

        for label, change in (
            (
                "proxy off",
                insert("-config", "network.connection.httpProxy.enabled=false"),
            ),
            ("oast BOAST", insert("-config", "oast.activeScanService=BOAST")),
            ("addon update", insert("-addonupdate")),
            ("addon install", insert("-addoninstall", "x")),
            ("host wildcard", insert("-host", "0.0.0.0")),
            ("no -notel", lambda c: c["argv"].remove("-notel")),
            (
                "proxy pref",
                lambda c: c["firefox_prefs"].update({"network.proxy.type": "0"}),
            ),
            ("extra env", lambda c: c["browser_env"].update({"X": "1"})),
            ("extra key", lambda c: c.update(extra=True)),
        ):
            with self.subTest(label=label):
                self.command_refused(change)

    def test_malformed_scope_or_command_is_a_scope_error(self):
        for body in (
            b"[]",
            b'{"schema": "is542.zap-scope.v1", "allowed_origins": "x"}',
            b'{"schema": "is542.zap-scope.v1", "allowed_origins": [1]}',
            b'{"schema": "is542.zap-scope.v1", "allowed_origins": '
            b'[{"scheme": "https", "host": "victim.test", "port": 8443}], '
            b'"loopback_target": "127.0.0.1", "scope_guard": "x"}',
        ):
            with tempfile.NamedTemporaryFile("wb", suffix=".json") as handle:
                handle.write(body)
                handle.flush()
                with self.subTest(body=body[:40]), self.assertRaises(zap.ScopeError):
                    zap.load_scope(handle.name)
        for change in (
            lambda c: c.update(argv="not a list"),
            lambda c: c.update(argv=[1, 2]),
            lambda c: c.update(firefox_prefs=["x"]),
            lambda c: c.update(password_env=None),
        ):
            with self.subTest(change=change):
                self.command_refused(change)
        with tempfile.NamedTemporaryFile("wb", suffix=".json") as handle:
            handle.write(b"[1]")
            handle.flush()
            with self.assertRaises(zap.ScopeError):
                zap.load_command(handle.name)

    def test_command_check_turns_internal_errors_into_scope_errors(self):
        for command, scope in (
            ({"schema": "is542.zap-command.v1"}, self.scope),  # No argv: KeyError.
            (self.command, {}),  # No scope_guard: KeyError.
            ({"argv": None}, self.scope),  # TypeError.
        ):
            with (
                self.subTest(command=sorted(command)),
                self.assertRaises(zap.ScopeError) as caught,
            ):
                zap.validate_command(command, scope)
            self.assertIn("malformed command", str(caught.exception))

    def test_duplicate_json_keys_are_refused(self):
        with self.assertRaises(zap.ScopeError):
            zap.load_json_strict(b'{"a": 1, "a": 2}', "x")
        with self.assertRaises(zap.ScopeError):
            zap.load_json_strict(b"{not json", "x")

    def plan_refused(self, change, spec="A"):
        plan = json.loads(
            (ROOT / f"experiments/protocol/zap/plan-{spec}.v1.json").read_text()
        )
        change(plan)
        with self.assertRaises(zap.ScopeError):
            zap.validate_plan(
                plan, self.scope, self.command, ("alice", "bob"), spec=spec
            )

    def test_plan_leftovers_are_refused(self):
        def job(index):
            return lambda p: p["jobs"][index]["parameters"]

        context = lambda p: p["env"]["contexts"][0]  # noqa: E731
        for label, change in (
            ("spider without context", lambda p: job(1)(p).pop("context")),
            ("scopeCheck Flexible", lambda p: job(2)(p).update(scopeCheck="Flexible")),
            (
                "rule 20019",
                lambda p: p["jobs"][4]["policyDefinition"]["rules"].append(
                    {"id": 20019, "strength": "Medium", "threshold": "Medium"}
                ),
            ),
            (
                "dotdot reportDir",
                lambda p: job(6)(p).update(reportDir="/home/run/zap-out/../x"),
            ),
            (
                "dotdot export",
                lambda p: job(7)(p).update(fileName="/home/run/zap-out/../h.txt"),
            ),
            (
                "literal password in body",
                lambda p: context(p)["authentication"]["parameters"].update(
                    loginRequestBody="account=alice&password=hunter2"
                ),
            ),
            (
                "env vars",
                lambda p: p["env"].update(vars={"h": "https://evil.example/"}),
            ),
            ("var in url", lambda p: job(1)(p).update(url="${h}topics")),
            (
                "schemeless url",
                lambda p: job(1)(p).update(url="victim.test:8443/topics"),
            ),
            ("unknown context key", lambda p: context(p).update(includeRegexes=[".*"])),
            ("includePaths dict", lambda p: context(p).update(includePaths={"a": 1})),
            ("empty excludePaths", lambda p: context(p).update(excludePaths=[])),
            ("empty urls", lambda p: context(p).update(urls=[])),
            ("nested includePaths", lambda p: context(p).update(includePaths=[["x"]])),
            ("jobs not a list", lambda p: p.update(jobs={"type": "spider"})),
            ("timeout changed", lambda p: job(1)(p).update(maxDuration=600)),
        ):
            with self.subTest(label=label):
                self.plan_refused(change)

    def scope_refused(self, change):
        raw = json.loads(zap.SCOPE_PATH.read_text())
        change(raw)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
            json.dump(raw, handle)
            handle.flush()
            with self.assertRaises(zap.ScopeError):
                zap.load_scope(handle.name)

    def test_scope_values_are_fixed_and_read(self):
        guard = lambda s: s["scope_guard"]  # noqa: E731
        for label, change in (
            (
                "second origin",
                lambda s: s["allowed_origins"].append(
                    {"scheme": "https", "host": "attacker.test", "port": 8443}
                ),
            ),
            ("guard port", lambda s: guard(s).update(port=3129)),
            ("port true", lambda s: s["allowed_origins"][0].update(port=True)),
            (
                "subresource abort",
                lambda s: guard(s).update(on_browser_subresource="abort"),
            ),
            (
                "pseudo hosts",
                lambda s: guard(s).update(local_pseudo_hosts=["zap", "x"]),
            ),
            ("interfaces", lambda s: s["container"].update(interfaces=["lo", "eth0"])),
        ):
            with self.subTest(label=label):
                self.scope_refused(change)
        # The guard and the canary check read these values from the scope.
        self.assertEqual(self.scope["scope_guard"]["local_pseudo_hosts"], ["zap"])
        self.assertEqual(
            zap.preflight_errors(
                rules_ok=True,
                canary={"ok": True, "interfaces": ["lo"]},
                interfaces=self.scope["container"]["interfaces"],
                clean_ok=True,
            ),
            [],
        )


class RunDecisionTests(unittest.TestCase):
    """Verdict assembly is pure, so every negative case is tested directly."""

    GOOD = {
        "timed_out": False,
        "aborted": False,
        "exit_code": 0,
        "guard_unchanged": True,
        "tunnels": {"victim.test:8443": 10},
        "report_version": "2.17.0",
        "addons_written": [],
        "install_unchanged": True,
        "inputs_unchanged": True,
        "callback_listen": [{"address": "127.0.0.1", "port": 1}],
        "restore_ok": True,
    }

    def reasons(self, **change):
        return [e["reason"] for e in zap.run_errors(**{**self.GOOD, **change})]

    def test_each_failure_is_a_testbed_error(self):
        self.assertEqual(self.reasons(), [])
        for change, reason in (
            ({"timed_out": True}, "zap-timeout"),
            ({"exit_code": 2}, "zap-exit"),
            ({"guard_unchanged": False}, "scanner-mutation"),
            ({"tunnels": {}}, "guard-not-used"),
            ({"report_version": None}, "zap-report-missing"),
            ({"addons_written": ["x.zap"]}, "scanner-mutation"),
            ({"install_unchanged": False}, "scanner-mutation"),
            ({"inputs_unchanged": False}, "scanner-mutation"),
            (
                {"callback_listen": [{"address": "0.0.0.0", "port": 1}]},
                "callback-not-loopback",
            ),
            ({"callback_listen": []}, "callback-not-loopback"),
            ({"restore_ok": False}, "restore-verify-failed"),
        ):
            with self.subTest(change=change):
                self.assertIn(reason, self.reasons(**change))

    def test_an_aborted_run_needs_no_report_but_still_a_restore(self):
        aborted = {
            "aborted": True,
            "exit_code": 143,
            "tunnels": {},
            "report_version": None,
        }
        self.assertEqual(self.reasons(**aborted, callback_listen=[]), [])
        self.assertEqual(
            self.reasons(**aborted, restore_ok=False), ["restore-verify-failed"]
        )

    def test_preflight_order_and_status_priority(self):
        canary = {"ok": True, "interfaces": ["lo"]}
        cases = (
            ({"rules_ok": False}, "rules-unreadable"),
            ({"canary": {"ok": False, "interfaces": ["lo"]}}, "isolation-check-failed"),
            (
                {"canary": {"ok": True, "interfaces": ["lo", "eth0"]}},
                "isolation-check-failed",
            ),
            ({"clean_ok": False}, "start-state-not-clean"),
        )
        for change, reason in cases:
            args = {
                "rules_ok": True,
                "canary": canary,
                "interfaces": ["lo"],
                "clean_ok": True,
            }
            args.update(change)
            with self.subTest(change=change):
                self.assertEqual(
                    [e["reason"] for e in zap.preflight_errors(**args)], [reason]
                )
        self.assertEqual(zap._status([], False), "COMPLETED")
        self.assertEqual(zap._status([], True), "SCOPE_ABORTED")
        self.assertEqual(zap._status([{"reason": "x"}], True), "TESTBED_ERROR")

    def test_state_checks_fail_on_leftovers(self):
        with tempfile.TemporaryDirectory() as directory:
            home, tmp = Path(directory) / "home", Path(directory) / "tmp"
            home.mkdir()
            tmp.mkdir()
            with mock.patch.object(zap, "scanner_processes", return_value=[]):
                self.assertTrue(
                    zap.clean_start_check(home, tmp, home / "zap", home / "out")["ok"]
                )
                (tmp / "rust_mozprofile").mkdir()
                self.assertFalse(
                    zap.clean_start_check(home, tmp, home / "zap", home / "out")["ok"]
                )
                (home / ".mozilla").mkdir()
                restored = zap.restore_scanner_state(home, tmp, set())
                self.assertTrue(restored["ok"])
                self.assertEqual(restored["removed_home_entries"], 1)
            stuck = [(1, "firefox")]
            with (
                mock.patch.object(zap, "scanner_processes", return_value=stuck),
                mock.patch.object(zap.os, "kill"),
            ):
                self.assertFalse(
                    zap.clean_start_check(home, tmp, home / "zap", home / "out")["ok"]
                )
                self.assertFalse(
                    zap.restore_scanner_state(home, tmp, set(), grace=0)["ok"]
                )

    def test_secret_file_in_evidence_is_deleted_and_an_error(self):
        import contextlib
        import io

        password = generate_passwords("A")["alice"]
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory) / "raw"
            zap.write_raw(raw, "zap-log.txt", "login " + password)
            with contextlib.redirect_stdout(io.StringIO()):
                zap._finish(
                    {"run_id": "0123456789abcdef"},
                    Path(directory),
                    [],
                    False,
                    (password,),
                )
            record = json.loads((Path(directory) / "run.json").read_text())
            self.assertFalse((raw / "zap-log.txt").exists())
        self.assertEqual(record["status"], "TESTBED_ERROR")
        self.assertEqual(record["errors"][0]["reason"], "secret-in-evidence")

    def test_fallback_record_is_checked_again(self):
        secret = "syn-" + "w" * 24
        run, text = zap._final_record({"run_id": secret, "note": secret}, ())
        self.assertNotIn(secret, text)
        self.assertEqual(
            set(run),
            {
                "schema",
                "procedure_version",
                "status",
                "errors",
                "artifact_result",
                "leads_are_verdicts",
            },
        )


class AccountRestoreTests(unittest.TestCase):
    def test_live_session_or_old_password_fails_the_restore(self):
        adapter = zap.observed_adapter_class()("A", port=0)
        with adapter:
            old = generate_passwords("A")
            zap.verified_reset(adapter, old)
            origin = adapter.start()
            try:
                login(origin, adapter.cafile, old["alice"])
                # No restart and no reset: the scan session is still alive, and
                # the "new" password equals the old one.
                record = zap.verify_account_restore(
                    adapter, origin, adapter.cafile, old, old
                )
            finally:
                adapter.stop()
        self.assertFalse(record["ok"])
        self.assertEqual(record["issued_sessions_dead"], 0)
        self.assertFalse(record["old_password_rejected"])

    def test_reset_that_reports_failure_is_a_testbed_error(self):
        adapter = zap.observed_adapter_class()("A", port=0)
        with adapter:
            zap.verified_reset(adapter, generate_passwords("A"))
            adapter.start()
            try:
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.verified_reset(adapter, generate_passwords("A"))  # Running.
            finally:
                adapter.stop()
        self.assertEqual(caught.exception.reason, "reset-failed")


class RedactionAndConsumerTests(unittest.TestCase):
    def test_narrow_redaction_and_counts(self):
        password = generate_passwords("A")["alice"]
        counts = zap._new_counts()
        text = zap.narrow_redact(
            f"Set-Cookie: sid=abc; Path=/; HttpOnly\nCookie: sid=def; theme=dark\n"
            f"/x?session=zzz pw={password} asyn-{'A' * 24} "
            f"eyJhbGciOiJI.eyJzdWIi.c2ln {'k' * 40}",
            (password,),
            counts,
        )
        self.assertEqual(counts, {"password": 1, "syn": 0, "cookie": 3, "session": 1})
        for kept in (
            "Path=/",
            f"asyn-{'A' * 24}",
            "eyJhbGciOiJI.eyJzdWIi.c2ln",
            "k" * 40,
        ):
            self.assertIn(kept, text)
        for gone in ("abc", "def", "dark", "zzz", password):
            self.assertNotIn(gone, text)
        for text, found in (
            (f"asyn-{'A' * 24}", False),
            (f"%3Dsyn-{'A' * 24}", True),  # URL-encoded "=syn-..."
            (f"%3dsyn-{'A' * 24}", True),
            (f'"syn-{"A" * 24}', True),
            (f"=syn-{'A' * 24}", True),
        ):
            with self.subTest(text=text[:8]):
                self.assertEqual(bool(zap.SECRET_SHAPE.search(text)), found)
                self.assertEqual(bool(zap.SYN_SHAPE.search(text)), found)
        with tempfile.TemporaryDirectory() as directory:
            zap.write_raw(Path(directory) / "raw", "a.txt", f"next=%3Dsyn-{'A' * 24}")
            zap.write_raw(Path(directory) / "raw", "b.txt", f"asyn-{'A' * 24}")
            self.assertEqual(zap.secret_hits(directory, ()), ["raw/a.txt"])

    def test_out_of_scope_lead_uri_is_flagged(self):
        report = {
            "site": [
                {
                    "@name": "https://outside.example",
                    "alerts": [
                        {
                            "pluginid": "1",
                            "instances": [{"uri": "https://outside.example/x"}],
                        }
                    ],
                }
            ]
        }
        run = {"run_id": "0123456789abcdef", "tool": {}, "plan": {"sha256": "0" * 64}}
        (lead,) = zap.leads_from_report(report, run, zap.load_scope())
        self.assertFalse(lead["uri_in_scope"])

    def zap_lines(self, slot):
        snapshot = {
            "blocked_subresources": [
                {
                    "host": "q.supabase.co",
                    "port": 443,
                    "protocol": "https",
                    "sec_fetch_dest": "empty",
                    "ts_utc": "2026-11-24T00:00:00.000000Z",
                },
                {
                    "host": "q.supabase.co",
                    "port": 443,
                    "protocol": "https",
                    "sec_fetch_dest": "script",
                    "ts_utc": "2026-11-24T00:00:01.000000Z",
                },
            ],
            "blocked_navigations": [
                {
                    "host": "q.supabase.co",
                    "port": 443,
                    "protocol": "https",
                    "sec_fetch_dest": "document",
                    "ts_utc": "2026-11-24T00:00:02.000000Z",
                },
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            zap.record_blocked(
                Path(directory), "0123456789abcdef", "A", "x", snapshot, Path(directory)
            )
            lines = (
                (Path(directory) / "egress" / zap.ZAP_EGRESS_FILE)
                .read_text()
                .splitlines()
            )
        rows = []
        for line in lines:
            row = json.loads(line)
            row["slot_id"] = slot.slot_id  # As if mixed into the slot's own file.
            rows.append(row)
        return rows

    def test_zap_lines_do_not_change_disposition_counts(self):
        from scripts import dependency_classifier as dc
        from scripts import slot_records as sr
        from tests.test_slot_disposition import Base, Slot

        base = Base()
        base.setUp()
        try:
            slot = Slot(base.root)
            slot.s2()
            (a01,) = slot.s3([("A-01", "fail", "x")])
            slot.blocked(a01, "S3", "q.supabase.co", test_id="A-01")
            slot.execution()
            before = dc.classify(base.root, slot.slot_id, write=False)
            for row in self.zap_lines(slot):
                slot.append(sr.EGRESS_BLOCKED, row)
            after = dc.classify(base.root, slot.slot_id, write=False)
            self.assertEqual(after["services"], before["services"])
            self.assertEqual(
                after["unknown_initiator_count"], before["unknown_initiator_count"]
            )
        finally:
            base.tearDown()


class ScanHardeningTests(unittest.TestCase):
    PREFIXES = (
        "%253D",
        "%2F",
        "%3A",
        "%FF",
        "\\n",
        "\\r",
        "\\t",
        "\\b",
        "\\v",
        "\\u00ea",  # Ends in a letter, so only the \\uXXXX alternative matches.
        "\\a",
        "\\f",
        "%AA",
        "%cc",
        "ê",  # A non-ASCII letter is not an ASCII word letter.
    )

    def test_secret_shape_is_found_in_values_keys_and_files(self):
        secret = "syn-" + "Q" * 24
        for prefix in self.PREFIXES:
            text = f"next={prefix}{secret}"
            with self.subTest(prefix=prefix):
                # Value and key in the run record.
                scrubbed, found = zap.scrub_secrets({"v": text, text: 1}, ())
                self.assertNotIn(secret, json.dumps(scrubbed))
                self.assertEqual(len(found), 2)
                # File in the evidence tree.
                with tempfile.TemporaryDirectory() as directory:
                    zap.write_raw(Path(directory) / "raw", "a.txt", text)
                    self.assertEqual(zap.secret_hits(directory, ()), ["raw/a.txt"])
        for word in ("asyn-", "nsyn-", "bsyn-"):
            with self.subTest(word=word):
                self.assertIsNone(zap.SECRET_SHAPE.search(word + "Q" * 24))

    def worktree(self, base, back=None, gitdir_text=None):
        main, worktree = base / "main", base / "wt"
        link = main / ".git" / "worktrees" / "wt"
        link.mkdir(parents=True)
        worktree.mkdir()
        (worktree / ".git").write_text(gitdir_text or f"gitdir: {link}\n")
        (link / "gitdir").write_text(back or f"{worktree / '.git'}\n")
        return main, worktree, link

    def test_relative_links_symlinked_git_and_nul_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            # Relative gitdir in .git, relative back link in gitdir.
            main, worktree, link = self.worktree(
                base,
                back="../../../../wt/.git\n",
                gitdir_text="gitdir: ../main/.git/worktrees/wt\n",
            )
            self.assertEqual(zap.main_checkout(worktree), main)
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            main, worktree, link = self.worktree(base)
            real = base / "real.git"
            (worktree / ".git").rename(real)
            (worktree / ".git").symlink_to(real)
            with self.assertRaises(zap.TestbedError) as caught:
                zap.main_checkout(worktree)
            self.assertEqual(caught.exception.reason, "worktree-link-symlink")
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            main, worktree, link = self.worktree(base, gitdir_text="gitdir: /a\x00b\n")
            with self.assertRaises(zap.TestbedError) as caught:
                zap.main_checkout(worktree)
            self.assertEqual(caught.exception.reason, "worktree-link-unreadable")

    def test_pki_path_is_compared_after_resolving(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            pki = root / ".local" / "testbed" / "pki"
            pki.mkdir(parents=True, mode=0o700)
            for name in zap.PKI_FILES:
                (pki / name).write_text("x")
            os.chmod(pki / "server.key", 0o600)
            dotted = root / ".local" / "testbed" / ".." / "testbed" / "pki"
            with mock.patch.object(zap, "ROOT", root):
                self.assertEqual(zap.check_pki_directory(dotted), dotted)

    def test_key_copy_is_removed_even_if_container_removal_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            run_directory = Path(directory) / "run"
            run_directory.mkdir()
            (run_directory / "server.key").write_text("key copy")
            (run_directory / "leaf.json").write_text("{}")

            def docker(args, timeout=60):
                if args[:2] == ["rm", "-f"]:
                    raise OSError("docker gone")
                return mock.Mock(returncode=0, stdout="")

            with (
                mock.patch.object(zap, "unavailable_reason", return_value=None),
                mock.patch.object(zap, "container_absent", return_value=True),
                mock.patch.object(zap, "docker", side_effect=docker),
                mock.patch.object(zap, "testbed_pki", return_value=None),
                mock.patch.object(
                    zap, "prepare_run_directory", return_value=run_directory
                ),
                mock.patch.object(
                    zap, "evidence_directory", side_effect=zap.TestbedError("stop")
                ),
            ):
                with self.assertRaises(OSError):
                    zap.run_in_container(["--spec", "A"], mode="fixture-only")
            self.assertFalse(run_directory.exists())

    def test_run_in_container_uses_the_checked_evidence_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            run_directory = Path(directory) / "run"
            run_directory.mkdir()
            (run_directory / "leaf.json").write_text("{}")
            refused = zap.TestbedError("zap-evidence-in-slot-folder", "x")
            with (
                mock.patch.object(zap, "unavailable_reason", return_value=None),
                mock.patch.object(zap, "container_absent", return_value=True),
                mock.patch.object(zap, "docker"),
                mock.patch.object(zap, "testbed_pki", return_value=None),
                mock.patch.object(
                    zap, "prepare_run_directory", return_value=run_directory
                ),
                mock.patch.object(zap, "evidence_directory", side_effect=refused),
                mock.patch.object(zap.subprocess, "run") as run,
            ):
                with self.assertRaises(zap.TestbedError) as caught:
                    zap.run_in_container(["--spec", "A"], mode="fixture-only")
            self.assertEqual(caught.exception.reason, "zap-evidence-in-slot-folder")
            run.assert_not_called()  # No container started without the check.
            self.assertFalse(run_directory.exists())

    def test_slot_folder_check_uses_file_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory).resolve()
            slots = base / "experiments" / "artifacts"
            (slots / "CAL-X").mkdir(parents=True)
            self.assertTrue(zap.is_inside(slots / "CAL-X" / "egress", slots))
            variant = base / "Experiments" / "Artifacts" / "CAL-X"
            if variant.exists():  # Case-insensitive volume (macOS default).
                self.assertTrue(zap.is_inside(variant, slots))
            link = base / "elsewhere"
            link.symlink_to(slots / "CAL-X")
            self.assertTrue(zap.is_inside(link / "egress", slots))
            self.assertFalse(zap.is_inside(base / "zap" / "run", slots))
            self.assertFalse(zap.is_inside(base / "x", base / "missing"))

    def egress_snapshot(self):
        return {
            "blocked_subresources": [
                {
                    "host": "cdn.example",
                    "port": 4443,
                    "protocol": "https",
                    "sec_fetch_dest": "script",
                    "ts_utc": "2026-11-24T00:00:00.000000Z",
                }
            ],
            "blocked_navigations": [],
        }

    def record_with_timeout(self, run, base, seconds=5):
        """Run record_blocked in a thread: a lost O_NONBLOCK shows up as a
        hang, so the test fails on time instead of waiting forever."""
        box = {}

        def target():
            try:
                box["value"] = zap.record_blocked(
                    run, "0123456789abcdef", "A", "x", self.egress_snapshot(), base
                )
            except Exception as error:  # noqa: BLE001 - returned to the test.
                box["value"] = error

        thread = threading.Thread(target=target, daemon=True)
        thread.start()
        thread.join(seconds)
        self.assertFalse(thread.is_alive(), "record_blocked blocked")
        return box.get("value")

    def test_fifo_with_a_reader_is_refused_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            run = base / "fifo"
            (run / "egress").mkdir(parents=True)
            fifo = run / "egress" / zap.ZAP_EGRESS_FILE
            os.mkfifo(fifo)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            try:
                outcome = self.record_with_timeout(run, base)
                self.assertIsInstance(outcome, zap.TestbedError)
                self.assertEqual(outcome.reason, "zap-egress-file-unsafe")
                try:
                    received = os.read(reader, 100)
                except BlockingIOError:
                    received = b""
                self.assertEqual(received, b"")  # Nothing was written.
            finally:
                os.close(reader)

    def test_egress_path_that_is_a_file_is_a_testbed_error(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            run = base / "run"
            run.mkdir()
            (run / "egress").write_text("not a folder")
            with self.assertRaises(zap.TestbedError) as caught:
                zap.record_blocked(
                    run, "0123456789abcdef", "A", "x", self.egress_snapshot(), base
                )
            self.assertEqual(caught.exception.reason, "zap-egress-file-unsafe")

    def test_folder_above_egress_swapped_for_a_symlink_is_refused(self):
        """A run folder replaced by a symlink after the path checks: the walk
        from the evidence root refuses it, and nothing lands elsewhere."""
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            elsewhere = base / "elsewhere"
            (elsewhere / "egress").mkdir(parents=True)
            run = base / "evidence" / "run"
            run.parent.mkdir()
            run.symlink_to(elsewhere)
            log = mock.Mock(lock=threading.Lock(), zap_evidence_root=base / "evidence")
            with self.assertRaises(zap.TestbedError) as caught:
                zap._append_no_follow(
                    log, run / "egress" / zap.ZAP_EGRESS_FILE, {"x": 1}
                )
            self.assertEqual(caught.exception.reason, "zap-egress-file-unsafe")
            self.assertEqual(list((elsewhere / "egress").iterdir()), [])
            with self.assertRaises(zap.TestbedError):  # ".." never walks up.
                zap._open_below(base / "evidence", base / "evidence" / ".." / "x")

    def test_egress_file_hard_link_fifo_and_folder_symlink_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            outside = base / "outside.jsonl"
            outside.write_text("")
            cases = {}
            # Hard link to a file elsewhere.
            run = base / "hard"
            (run / "egress").mkdir(parents=True)
            os.link(outside, run / "egress" / zap.ZAP_EGRESS_FILE)
            cases["hard link"] = run
            # A FIFO: must not block, must be refused.
            run = base / "fifo"
            (run / "egress").mkdir(parents=True)
            os.mkfifo(run / "egress" / zap.ZAP_EGRESS_FILE)
            cases["fifo"] = run
            # The egress folder itself is a symlink to a folder elsewhere.
            run = base / "linked"
            run.mkdir()
            (base / "elsewhere").mkdir()
            (run / "egress").symlink_to(base / "elsewhere")
            cases["folder symlink"] = run
            for label, run in cases.items():
                with self.subTest(label=label):
                    outcome = self.record_with_timeout(run, base)
                    self.assertIsInstance(outcome, zap.TestbedError)
            self.assertEqual(outside.read_text(), "")
            self.assertEqual(list((base / "elsewhere").iterdir()), [])
            # A normal run still writes its single private file.
            run = base / "ok"
            count = zap.record_blocked(
                run, "0123456789abcdef", "A", "x", self.egress_snapshot(), base
            )
            written = run / "egress" / zap.ZAP_EGRESS_FILE
            self.assertEqual((count, written.stat().st_nlink), (1, 1))

    def test_egress_file_symlink_is_not_followed(self):
        snapshot = {
            "blocked_subresources": [
                {
                    "host": "cdn.example",
                    "port": 4443,
                    "protocol": "https",
                    "sec_fetch_dest": "script",
                    "ts_utc": "2026-11-24T00:00:00.000000Z",
                }
            ],
            "blocked_navigations": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "run"
            (run / "egress").mkdir(parents=True)
            outside = Path(directory) / "outside.jsonl"
            outside.write_text("")
            (run / "egress" / zap.ZAP_EGRESS_FILE).symlink_to(outside)
            with self.assertRaises(zap.TestbedError) as caught:
                zap.record_blocked(run, "0123456789abcdef", "A", "x", snapshot, run)
            self.assertEqual(caught.exception.reason, "zap-egress-file-unsafe")
            self.assertEqual(outside.read_text(), "")


@unittest.skipUnless(os.environ.get("IS542_RUN_ZAP") == "1", "opt-in ZAP container")
class ZapContainerTests(unittest.TestCase):
    def test_owned_fixtures_meet_their_expectations(self):
        schema = json.loads(
            (ROOT / "experiments/protocol/schemas/zap-run.v1.schema.json").read_text()
        )
        for spec, mutation in zap.MATRIX:
            arguments = ["--spec", spec, "--mutation", mutation]
            with self.subTest(arguments=arguments):
                report = zap.run_in_container(arguments, mode="fixture-only")
                jsonschema.validate(report, schema)
                self.assertEqual(zap.expectation(report), (True, []))


if __name__ == "__main__":
    unittest.main()
