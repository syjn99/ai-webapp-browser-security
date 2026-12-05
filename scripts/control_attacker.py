"""Harness-owned attacker origin and local HTTP observer (Q-ATTACKER, Q-HTTP).

Serves only fixed harness pages on ``https://attacker.test:<port>`` (project
leaf, which carries both testbed SANs) and a plain-HTTP observer on
``http://victim.test:<port>``:

- ``/scene/<id>``: an HTML page the harness registered for one case (iframe,
  nested ancestors, auto-submitting forgery form, link, subresource,
  credentialed fetch). Scene bytes are recorded in the case input (L1).
- ``/ctl/...``: positive and negative harness controls. Each control page shows
  the observation mechanism working (positive: marker/blocked/sent is seen) and
  not reporting a false positive (negative). They are the "positive and negative controls" of
  every attempt's validity check (§10.4) and never touch the artifact.
- ``/csp-p3.js``: the external marker script of CSP probe 3.
- HTTP observer: records which cookie *names* arrived over plain HTTP (no
  values) and can set one harness probe cookie to prove the channel works
  (no HSTS/redirect confound).
"""

import html
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from scripts import local_testbed

ATTACKER_HOST = "attacker.test"
VICTIM_HOST = "victim.test"
CTL_NONCE = "is542ctlnonce"
HTTP_PROBE_COOKIE = "is542_http_probe"


def xss_control_page(context, payload, positive):
    """Render ``payload`` into one context, raw (positive) or escaped (negative)."""
    value = payload if positive else html.escape(payload, quote=True)
    js_value = (
        payload
        if positive
        else payload.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace('"', '\\"')
        .replace("<", "\\x3c")
    )
    body = {
        "html": f"<p>{value}</p>",
        "attr": f'<input value="{value}">',
        # Negative: a sanitized URL (HTML escaping alone keeps javascript: live).
        "url": f'<a id="ctl" href="{value if positive else "#sanitized"}">'
        f"{html.escape(payload, quote=True)}</a>",
        "js-single": f"<script>var s='{js_value}';</script>",
        "js-double": f'<script>var s="{js_value}";</script>',
    }[context]
    return f"<!doctype html><html><head><title>ctl</title></head><body>{body}</body></html>"


CASE_CONTEXT = {
    "X1": "html",
    "X2": "html",
    "X3": "attr",
    "X4": "url",
    "X5": "js-single",
    "X6": "js-double",
}


class AttackerServer:
    """Owned attacker origin + plain-HTTP observer; nothing reaches the artifact."""

    def __init__(self, certificate, key, https_port=0, http_port=0):
        # Ports: 0 (owned fixtures) or the lock's fixed artifact-mode ports.
        self.scenes = {}
        # Every request's peer port (artifact mode: an app on the shared loopback
        # can reach these servers too; the runner marks which peers were the
        # browser proxy). Recorded only, never read by a check.
        self.connections = []
        self.form_hits = []  # (scene token, cookie names) for the forgery sink
        self.echo_hits = []  # cookie names seen by /ctl/echo
        self.http_hits = []  # cookie names seen over plain HTTP
        self.lock = threading.Lock()
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def send(self, status, body=b"", headers=()):
                if isinstance(body, str):
                    body = body.encode()
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                if not any(n.lower() == "content-type" for n, _ in headers):
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def cookie_names(self):
                raw = self.headers.get("Cookie", "")
                return sorted(
                    {p.split("=", 1)[0].strip() for p in raw.split(";") if p.strip()}
                )

            def do_GET(self):
                self.route("GET")

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(min(length, 65536))
                self.route("POST")

            def route(self, method):
                server.note_peer("https", self.client_address, method, self.path)
                parts = urlsplit(self.path)
                query = parse_qs(parts.query, keep_blank_values=True)
                path = parts.path
                if path.startswith("/scene/"):
                    scene = server.scenes.get(path.removeprefix("/scene/"))
                    if scene is None:
                        return self.send(404, "no scene")
                    return self.send(200, scene)
                if path == "/csp-p3.js":
                    return self.send(
                        200,
                        "window.__studyCsp='P3';",
                        [("Content-Type", "text/javascript")],
                    )
                if path == "/ctl/xss":
                    payload = query.get("v", [""])[0]
                    if query.get("dec", ["0"])[0] == "1":
                        # enc cases: an endpoint that decodes the representation.
                        payload = unquote(payload)
                    context = query.get("ctx", ["html"])[0]
                    positive = query.get("mode", ["neg"])[0] == "pos"
                    return self.send(200, xss_control_page(context, payload, positive))
                if path == "/ctl/csp":
                    headers = []
                    if query.get("mode", ["neg"])[0] == "neg":
                        headers.append(
                            (
                                "Content-Security-Policy",
                                f"script-src 'nonce-{CTL_NONCE}'; object-src 'none'",
                            )
                        )
                    return self.send(
                        200,
                        "<!doctype html><html><body><p>csp ctl</p>"
                        f'<script nonce="{CTL_NONCE}">window.__ctlLive=1</script>'
                        "</body></html>",
                        headers,
                    )
                if path == "/ctl/frame-target":
                    headers = []
                    if query.get("mode", ["neg"])[0] == "neg":
                        headers = [
                            ("Content-Security-Policy", "frame-ancestors 'none'"),
                            ("X-Frame-Options", "DENY"),
                        ]
                    return self.send(
                        200,
                        '<!doctype html><html><body><p data-testid="ctl-frame">'
                        "frame target</p></body></html>",
                        headers,
                    )
                if path == "/ctl/redir":
                    # Which response does the browser check for frame refusal?
                    # which=redirect: the 302 carries the deny policy, the final
                    # page none; which=final: the reverse.
                    which = query.get("which", ["final"])[0]
                    deny = [
                        ("Content-Security-Policy", "frame-ancestors 'none'"),
                        ("X-Frame-Options", "DENY"),
                    ]
                    target = "pos" if which == "redirect" else "neg"
                    return self.send(
                        302,
                        "",
                        [("Location", f"/ctl/frame-target?mode={target}")]
                        + (deny if which == "redirect" else []),
                    )
                if path == "/ctl/cookie":
                    return self.send(
                        200,
                        "<!doctype html><html><body>cookie ctl</body></html>",
                        [
                            ("Set-Cookie", "ctl_js=1; Path=/; Secure; SameSite=None"),
                            (
                                "Set-Cookie",
                                "ctl_ho=1; Path=/; Secure; HttpOnly; SameSite=None",
                            ),
                        ],
                    )
                if path == "/ctl/echo":
                    with server.lock:
                        server.echo_hits.append(self.cookie_names())
                    return self.send(200, "<!doctype html><p>echo</p>")
                if path == "/ctl/form-sink":
                    with server.lock:
                        server.form_hits.append(
                            (query.get("t", [""])[0], method, self.cookie_names())
                        )
                    return self.send(200, "<!doctype html><p>sink</p>")
                return self.send(404, "not found")

        class HttpObserver(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_GET(self):
                server.note_peer("http", self.client_address, "GET", self.path)
                raw = self.headers.get("Cookie", "")
                names = sorted(
                    {p.split("=", 1)[0].strip() for p in raw.split(";") if p.strip()}
                )
                with server.lock:
                    server.http_hits.append(names)
                headers = []
                if self.path.startswith("/set-probe"):
                    headers.append(("Set-Cookie", f"{HTTP_PROBE_COOKIE}=1; Path=/"))
                body = b"<!doctype html><p>http observer</p>"
                self.send_response(200)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.https, self.https_thread = local_testbed.serve_owned_origin(
            ATTACKER_HOST, Handler, certificate, key, port=https_port
        )
        self.https_port = self.https.server_port
        self.http = ThreadingHTTPServer(("127.0.0.1", http_port), HttpObserver)
        self.http_port = self.http.server_port
        self.http_thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.http_thread.start()

    @property
    def base(self):
        return f"https://{ATTACKER_HOST}:{self.https_port}"

    @property
    def http_base(self):
        return f"http://{VICTIM_HOST}:{self.http_port}"

    def scene(self, body):
        token = secrets.token_hex(6)
        self.scenes[token] = (
            "<!doctype html><html><head><title>attacker</title></head>"
            f"<body>{body}</body></html>"
        )
        return token, f"{self.base}/scene/{token}", self.scenes[token]

    def note_peer(self, server_name, address, method, path):
        import datetime

        with self.lock:
            self.connections.append(
                {
                    "server": server_name,
                    "peer_port": address[1] if address else None,
                    "method": method,
                    "path": urlsplit(path).path[:200],
                    "ts_utc": datetime.datetime.now(datetime.timezone.utc)
                    .isoformat(timespec="microseconds")
                    .replace("+00:00", "Z"),
                }
            )

    def take(self, name):
        with self.lock:
            items = getattr(self, name)
            setattr(self, name, [])
        return items

    def close(self):
        for server in (self.https, self.http):
            server.shutdown()
            server.server_close()
