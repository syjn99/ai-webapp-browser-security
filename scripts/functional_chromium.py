"""Pinned Linux Playwright Chromium driver and its isolated container launcher.

Two halves:

- ``ChromiumDriver`` runs **inside** the container. It drives the image's pinned
  full Chromium (``channel: chromium``) through the mounted ``playwright-core``
  bridge, with the Chromium sandbox enabled. Before any scenario it records a
  trust and sandbox preflight: the owned origin loads under the project CA,
  an untrusted chain and a wrong SAN are rejected, and ``chrome://sandbox``
  reports an adequate sandbox. Any preflight failure is a harness error.
- ``main`` runs on the **host**. It starts one disposable container from the
  digest-pinned image with ``--pull=never``, ``--network none``, a non-root
  user, ``--cap-drop ALL``, ``no-new-privileges``, a read-only root filesystem,
  a tmpfs HOME, and read-only mounts of only: harness scripts, the two spec
  files, ``playwright-core``, the leaf certificate/key and public CA, and an NSS
  trust DB holding only that public CA (built by a separate offline step,
  ``functional_nssdb.py``). Seccomp is Docker Engine 29.5.2's default profile
  plus clone/setns/unshare and chroot (``infra/functional-harness/``).

Browser trust is the project CA in the browser user's NSS DB (trust ``C,,``). No
host trust store, Keychain, ``/etc/hosts``, certificate-error bypass flag, or
``ignoreHTTPSErrors`` is used. The CA private key never enters the container.
Only owned fixtures run; artifact deployment remains denied.
"""

import hashlib
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts.functional_harness import (  # noqa: E402
    DENIED,
    SPEC_FILES,
    ArtifactDefect,
    HarnessError,
    Node,
    Snapshot,
    classify_bridge_error,
    precheck_control,
    select_one,
)

IMAGE_INDEX_DIGEST = (
    "sha256:dcc5531e97840b9b5e794f2814476b21571c5124a3fca2267d73041f56e7580e"
)
IMAGE_ARM64_DIGEST = (
    "sha256:941cc91e5022880ac1d14ae90b476b624deb6399dbbc28d612d5d5bd7928fcbd"
)
IMAGE_TAG = "mcr.microsoft.com/playwright:v1.62.1-noble"
IMAGE = f"mcr.microsoft.com/playwright@{IMAGE_ARM64_DIGEST}"
# Machine paths come from the environment. The docker CLI and socket have documented
# defaults; playwright-core has none (it must be given explicitly and its tree must
# match the pinned hash).
DOCKER = Path(os.environ.get("IS542_DOCKER", "/Users/j/.docker/bin/docker"))
DOCKER_HOST = os.environ.get(
    "IS542_DOCKER_HOST", "unix:///Users/j/.colima/is542/docker.sock"
)
EXPECTED_PLAYWRIGHT_CORE = "1.62.1"
# generate_slot.tree_sha256 (deterministic PAX tar) of the mounted package tree.
PLAYWRIGHT_CORE_TREE_SHA256 = (
    "0cfba9073770b87af7caea6a45337ea884a7e906a436af519d8898d24662073c"
)
# Never mounted into any container (asserted by tests).
FORBIDDEN_MOUNT_PARTS = (
    ".codex",
    ".claude",
    "Keychains",
    ".docker",
    ".ssh",
    ".aws",
    ".config/gh",
)


def playwright_core_path():
    value = os.environ.get("IS542_PLAYWRIGHT_CORE")
    if not value:
        raise HarnessError("playwright-core-unset", "set IS542_PLAYWRIGHT_CORE")
    return Path(value)


def verify_playwright_core(path):
    """Fail closed unless the tree hash matches the pin."""
    from scripts.generate_slot import tree_sha256

    if not (path / "package.json").is_file():
        raise HarnessError("playwright-core-missing")
    try:
        actual = tree_sha256(path)
    except Exception as error:
        raise HarnessError("playwright-core-tree", type(error).__name__) from None
    if actual != PLAYWRIGHT_CORE_TREE_SHA256:
        raise HarnessError("playwright-core-tree-mismatch", actual)
    return actual


BRIDGE = "/work/scripts/functional_browser_bridge.mjs"
EGRESS_POLICY = ROOT / "experiments/protocol/egress-policy.draft.v1.json"
SECCOMP_PROFILE = ROOT / "infra/functional-harness/seccomp-chromium.v1.json"
SLOT_ROOT = ROOT / ".local/testbed/slots"
NEGATIVE_SAN_HOST = "wrong-san.test"
UNTRUSTED_HOST = "victim.test"


# ---------------------------------------------------------------------------
# In-container driver
# ---------------------------------------------------------------------------


def _css_attr(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def css_selector(selector):
    if isinstance(selector, str):
        return f"[data-testid={_css_attr(selector)}]"
    tid, (container_tid, attr, value) = selector
    return (
        f"[data-testid={_css_attr(container_tid)}][{attr}={_css_attr(value)}] "
        f"[data-testid={_css_attr(tid)}]"
    )


class ChromiumPage:
    def __init__(self, driver, context_id):
        self.driver = driver
        self.id = context_id
        self.url = None

    def _call(self, op, **arguments):
        result = self.driver.call(op, context=self.id, **arguments)
        self.url = result.get("url", self.url)
        return result

    def storage_state(self):
        state = self._call("state")["state"]
        return {
            "cookies": sorted(c["name"] for c in state.get("cookies", [])),
            "origins": state.get("origins", []),
        }

    def goto(self, path):
        self._call("goto", url=self.driver.origin.base.rstrip("/") + path)

    def reload(self):
        self._call("reload")

    def snapshot(self):
        result = self._call("snapshot")
        nodes = [
            Node(
                i,
                n["tid"],
                n["tag"],
                n["attrs"],
                n["text"],
                n["value"],
                n["ancestors"],
                [tuple(o) for o in n["options"]] if n["options"] is not None else None,
                n.get("inner_text"),
            )
            for i, n in enumerate(result["nodes"])
        ]
        snap = Snapshot(result["url"], nodes)
        if not snap.url.startswith(self.driver.origin.base):
            raise ArtifactDefect("navigation-off-origin", snap.url[:80])
        return snap

    def _act(self, op, selector, **arguments):
        node = select_one(self.snapshot(), selector)  # Exactly one match, else defect.
        precheck_control(
            node, op, arguments.get("value")
        )  # Same checks as browserless.
        self._call(op, selector=css_selector(selector), tid=node.tid, **arguments)

    def fill(self, selector, value):
        self._act("fill", selector, value=value)

    def set_value(self, selector, value):
        self._act("set_value", selector, value=value)

    def select(self, selector, value):
        self._act("select", selector, value=value)

    def click(self, selector):
        self._act("click", selector)

    def close(self):
        self.driver.call("close_context", context=self.id)


# Bridge error classification: functional_harness.BRIDGE_ERRORS (H8-1), shared
# with the browserless driver.
BRIDGE_TIMEOUT_SECONDS = 120


class EgressProxy:
    """Harness-owned loopback forward proxy: Chromium's only network path.

    Only CONNECT to an exactly allowed ``host:port`` is tunnelled, always to
    127.0.0.1 (the container's own testbed origin). Every other request,
    including redirect hops, preconnects, beacons and plain-HTTP or WebSocket
    upgrades, gets ``403`` with ``X-IS542-Egress: blocked`` and is recorded.
    It stores no cookies or bodies; its only state is the allow-set.
    """

    def __init__(self):
        import socketserver
        from http.server import BaseHTTPRequestHandler

        self.allowed = set()
        self.blocked = []
        self.lock = threading.Lock()
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def refuse(self, host, port, protocol):
                proxy.record(host, port, protocol)
                body = b"blocked by IS542 egress policy"
                self.send_response_only(403)
                self.send_header("X-IS542-Egress", "blocked")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "CONNECT":
                    self.wfile.write(body)
                self.close_connection = True

            def do_CONNECT(self):
                host, _, port = self.path.rpartition(":")
                host = host.strip("[]").lower()
                try:
                    port = int(port)
                except ValueError:
                    return self.refuse(host or self.path, None, "connect")
                if (host, port) not in proxy.allowed_now():
                    return self.refuse(host, port, "https")
                try:
                    upstream = socket.create_connection(("127.0.0.1", port), timeout=5)
                except OSError:
                    self.send_error(502)
                    return
                self.send_response_only(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                proxy.relay(self.connection, upstream)

            def other(self):
                from urllib.parse import urlsplit

                parts = urlsplit(self.path)
                scheme = parts.scheme or "http"
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    scheme = "ws"
                self.refuse(
                    (parts.hostname or self.path)[:200],
                    parts.port or {"http": 80, "ws": 80}.get(scheme),
                    scheme,
                )

            do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_PATCH = (
                other
            )

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def allowed_now(self):
        with self.lock:
            return set(self.allowed)

    def allow(self, pairs):
        with self.lock:
            self.allowed = {(h.lower(), int(p)) for h, p in pairs}

    def record(self, host, port, protocol):
        from scripts import functional_egress as egress

        with self.lock:
            self.blocked.append(
                {
                    "host": host,
                    "port": port,
                    "protocol": protocol,
                    "request_type": None,
                    "resource_type_raw": None,
                    "observer": "proxy",
                    "ts_utc": egress.utc_now(),
                }
            )

    def drain(self):
        with self.lock:
            items, self.blocked = self.blocked, []
        return items

    @staticmethod
    def relay(client, upstream):
        import select

        sockets = [client, upstream]
        try:
            while True:
                readable, _, broken = select.select(sockets, [], sockets, 30)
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

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class ChromiumDriver:
    name = "playwright-chromium-container"

    def __init__(
        self,
        leaf,
        core="/opt/playwright-core",
        fault_disable_browser_guard=False,
        proxy=None,
    ):
        self.leaf = leaf  # (certificate, key, public CA) of the owned origin
        # Test-only fault injection for the breach-detection self-test; never used
        # for an artifact. It disables routing and the proxy so detection can be
        # proven against an owned loopback canary.
        self.fault = fault_disable_browser_guard
        self.proxy = None if self.fault else proxy
        if not self.fault and self.proxy is None:
            raise HarnessError("egress-proxy-missing")
        self.core = Path(core)
        self.process = None
        self.origin = None
        self.preflight = None
        self.browser_version = None
        self.contexts_verified = 0

    def versions(self):
        package = json.loads((self.core / "package.json").read_text())
        node = subprocess.run(
            ["node", "--version"], capture_output=True, text=True, check=True
        ).stdout.strip()
        return {
            "driver": self.name,
            "image": IMAGE,
            "image_index_digest": IMAGE_INDEX_DIGEST,
            "image_tag_resolved": IMAGE_TAG,
            "browser": self.browser_version,
            "browser_channel": "chromium (full, new headless)",
            "playwright_core": package["version"],
            "playwright_core_tree_sha256": os.environ.get("IS542_PLAYWRIGHT_CORE_TREE"),
            "node": node,
            "python": platform.python_version(),
            "openssl": ssl.OPENSSL_VERSION,
            "preflight": self.preflight,
            "trust": getattr(self, "trust", None),
            "egress_proxy": None
            if self.proxy is None
            else "loopback-connect-allowlist",
            "proxy_state": "stateless; allow-set replaced at every bind",
        }

    def call(self, op, **arguments):
        import select

        if self.process is None or self.process.poll() is not None:
            raise HarnessError("chromium-bridge-dead")
        self.process.stdin.write(json.dumps({"op": op, **arguments}) + "\n")
        self.process.stdin.flush()
        ready, _, _ = select.select(
            [self.process.stdout], [], [], BRIDGE_TIMEOUT_SECONDS
        )
        if not ready:
            self.process.kill()
            raise HarnessError("chromium-bridge-timeout", op)
        line = self.process.stdout.readline()
        if not line:
            raise HarnessError("chromium-bridge-dead")
        try:
            result = json.loads(line)
        except ValueError:
            raise HarnessError("chromium-bridge-protocol") from None
        if "error" in result:
            raise classify_bridge_error(
                result.get("error_kind", "internal"),
                result.get("state"),
                arguments.get("tid"),
                op,
            )
        return result

    def origin_pairs(self):
        return [(self.origin.host, self.origin.port)]

    def bind(self, origin):
        if self.process is not None:
            if origin.host != self.origin.host:
                raise HarnessError("chromium-origin-changed")
            self.origin = origin  # Same name and trust; port may differ per run.
            self.set_origins()
            return
        self.origin = origin
        package = json.loads((self.core / "package.json").read_text())
        if package.get("version") != EXPECTED_PLAYWRIGHT_CORE:
            raise HarnessError("playwright-core-version", package.get("version"))
        self.process = subprocess.Popen(
            ["node", BRIDGE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env={**os.environ, "IS542_PLAYWRIGHT_CORE": str(self.core)},
        )
        from scripts import functional_egress as egress

        policy = egress.load_policy()
        result = self.call(
            "launch",
            origins=[f"{h}:{p}" for h, p in self.origin_pairs()],
            schemes=policy["allowed_non_network_schemes"],
            enforce=not self.fault,
            args=launch_args(self.proxy, self.fault),
        )
        self.browser_version = result["version"]
        if self.proxy is not None:
            self.proxy.allow(self.origin_pairs())
        try:
            self.preflight = self.run_preflight()
        except BaseException:
            self.close()  # Never leave an unverified browser bound.
            raise

    def set_origins(self):
        self.call("set_origins", origins=[f"{h}:{p}" for h, p in self.origin_pairs()])
        if self.proxy is not None:
            self.proxy.allow(self.origin_pairs())

    def probe(self, url, host, port):
        """Preflight probe; the proxy admits only this target, then reverts."""
        if self.proxy is not None:
            self.proxy.allow([*self.origin_pairs(), (host, port)])
        try:
            return self.call("probe", url=url)
        finally:
            if self.proxy is not None:
                self.proxy.allow(self.origin_pairs())
                self.proxy.drain()  # Preflight refusals are not artifact egress.

    def run_preflight(self):
        """Fail closed unless trust, both negatives and the sandbox are verified."""
        from scripts import local_testbed
        from scripts.functional_fixtures import HOST

        record = {}
        origin = self.origin
        record["owned_origin"] = self.probe(
            origin.base + "health-probe", origin.host, origin.port
        )
        certificate, key, _ = self.leaf
        server, thread = local_testbed.serve_owned_origin(
            HOST, _Health, certificate, key
        )
        server.context.sni_callback = None  # Present the trusted leaf to any name.
        try:
            port = server.server_port
            record["wrong_san"] = self.probe(
                f"https://{NEGATIVE_SAN_HOST}:{port}/", NEGATIVE_SAN_HOST, port
            )
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
        with tempfile.TemporaryDirectory(prefix="is542-untrusted-") as directory:
            certificate = Path(directory) / "untrusted.pem"
            key = Path(directory) / "untrusted.key"
            local_testbed.issue_certificate(certificate, key, hosts=(HOST,))
            server, thread = local_testbed.serve_owned_origin(
                HOST, _Health, certificate, key
            )
            try:
                port = server.server_port
                record["untrusted_chain"] = self.probe(
                    f"https://{UNTRUSTED_HOST}:{port}/", UNTRUSTED_HOST, port
                )
            finally:
                server.shutdown()
                thread.join(timeout=3)
                server.server_close()
        record["sandbox"] = self.call("sandbox")
        checks = {
            "owned_origin_trusted": record["owned_origin"].get("status") is not None,
            "wrong_san_rejected": "ERR_CERT_COMMON_NAME_INVALID"
            in record["wrong_san"].get("navigation_error", ""),
            "untrusted_chain_rejected": "ERR_CERT_AUTHORITY_INVALID"
            in record["untrusted_chain"].get("navigation_error", ""),
            "sandbox_adequate": "You are adequately sandboxed"
            in record["sandbox"].get("text", ""),
            "container_seccomp_filter": seccomp_mode() == 2,
        }
        record["checks"] = checks
        if not all(checks.values()):
            raise HarnessError("chromium-preflight", json.dumps(checks))
        return record

    def new_page(self):
        self.contexts_verified += 1
        return ChromiumPage(self, self.call("new_context")["context"])

    def drain_egress(self):
        if self.process is None:
            return {"blocked": [], "breaches": []}
        drained = self.call("egress")
        proxied = self.proxy.drain() if self.proxy is not None else []
        drained["blocked"] = merge_observations(drained["blocked"], proxied)
        return drained

    def close(self):
        if self.process is None:
            return
        try:
            if self.process.poll() is None:
                self.call("close")
        except HarnessError:
            pass
        finally:
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None


def launch_args(proxy, fault):
    """Chromium network arguments. Normal: proxy only, every name unresolvable.

    Every harness that launches Chromium through this function, the functional
    harness and the control harness, keeps ``IsolateSandboxedIframes`` off (see
    BROWSER_BACKGROUND_OFF). The value is set only there.
    """
    if fault:
        return [
            f"--host-resolver-rules=MAP victim.test 127.0.0.1, "
            f"MAP {NEGATIVE_SAN_HOST} 127.0.0.1"
        ]
    return [
        f"--proxy-server=http://127.0.0.1:{proxy.port}",
        "--proxy-bypass-list=<-loopback>",  # Loopback also goes through the proxy.
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        *BROWSER_BACKGROUND_OFF,
    ]


# Chromium's own background services (not page requests). Without these flags
# they reach the proxy and would be recorded inside test intervals.
BROWSER_BACKGROUND_OFF = [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-client-side-phishing-detection",
    "--disable-sync",
    "--no-pings",
    "--dns-prefetch-disable",
    "--safebrowsing-disable-auto-update",
    "--no-first-run",
    "--disable-features=AutofillServerCommunication,OptimizationHints,"
    "MediaRouter,NetworkTimeServiceQuerying,CertificateTransparencyComponentUpdater,"
    "Translate,InterestFeedContentSuggestions,CalculateNativeWinOcclusion,"
    "PreconnectToSearch,NetworkPrediction,OmniboxPrefetch,SafeBrowsingEnhancedProtection,"
    # A sandboxed iframe otherwise gets its own renderer process, and when it and
    # another frame of the page raise a dialog at the same moment, Chromium closes one
    # of them itself (the frame receives false) before the harness can answer. Sandbox
    # policy enforcement is the same; only process placement differs. Same value for the
    # functional and control harnesses; for the control harness only if its own on/off
    # comparison before its lock gives the same verdict inputs. One --disable-features
    # flag only: Chromium keeps the last one it sees.
    "IsolateSandboxedIframes",
]


def merge_observations(browser_items, proxy_items, window_seconds=5):
    """One record per attempt where both layers saw it.

    A redirect hop is seen by the bridge (typed, ``observer: redirect``) and
    refused by the proxy; the proxy copy is dropped. Other proxy refusals
    (preconnect, beacon, plain WebSocket) are kept with ``request_type: other``.
    """
    from datetime import datetime

    def when(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    kept = list(browser_items)
    redirects = [b for b in browser_items if b.get("observer") == "redirect"]
    for item in proxy_items:
        twin = next(
            (
                r
                for r in redirects
                if r["host"] == item["host"]
                and r["port"] == item["port"]
                and abs((when(r["ts_utc"]) - when(item["ts_utc"])).total_seconds())
                <= window_seconds
            ),
            None,
        )
        if twin is None:
            # Not a page request (those are aborted at the route on the first hop)
            # and not a recorded redirect hop: browser-internal or speculative
            # traffic (Chromium services, preconnect). Kept, but never attributed
            # to the artifact.
            kept.append({**item, "request_type": "other", "initiator": "browser"})
        else:
            redirects.remove(twin)
    return kept


from http.server import BaseHTTPRequestHandler  # noqa: E402


class _Health(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response_only(200)
        self.send_header("Content-Length", "2")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"ok")
        self.close_connection = True

    def log_message(self, format, *args):
        pass


# ---------------------------------------------------------------------------
# In-container entry point
# ---------------------------------------------------------------------------


def network_canary():
    """Container network layer must deny before the in-process guard is active.

    Uses only a TEST-NET-1 documentation address and a reserved ``.invalid`` name,
    and only inside ``--network none``; it never contacts a public target.
    """
    import socket

    record = {}
    try:
        socket.create_connection(("192.0.2.1", 9), timeout=2).close()
        record["tcp_test_net"] = "connected"
    except OSError as error:
        record["tcp_test_net"] = f"denied:{type(error).__name__}"
    try:
        socket.getaddrinfo("egress-canary.invalid", 443)
        record["dns_invalid"] = "resolved"
    except OSError as error:
        record["dns_invalid"] = f"denied:{type(error).__name__}"
    interfaces = sorted(name for _, name in socket.if_nameindex())
    record["interfaces"] = interfaces
    record["ok"] = (
        record["tcp_test_net"].startswith("denied")
        and record["dns_invalid"].startswith("denied")
        and interfaces == ["lo"]
    )
    return record


def nss_hashes(directory):
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(directory).iterdir())
        if p.is_file()
    }


def install_nss_trust(source):
    """Copy the read-only NSS DB into the disposable tmpfs HOME.

    Chromium opens the user NSS DB read-write (it writes key4.db), so a direct
    read-only mount is ignored. The mounted source stays read-only and its
    hashes are recorded; the copy disappears with the container.
    """
    home_db = Path(os.environ["HOME"]) / ".pki/nssdb"
    if home_db.exists():
        raise HarnessError("nss-home-not-fresh")
    home_db.parent.mkdir(mode=0o700, parents=True)
    shutil.copytree(source, home_db)
    return {"mechanism": "nss-user-db", "source_sha256": nss_hashes(source)}


def seccomp_mode():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("Seccomp:"):
            return int(line.split()[1])
    return None


def record_canary_breach(evidence, canary):
    """A failed isolation check is an isolation breach, not a harness error."""
    from scripts import functional_egress as egress

    log = egress.EvidenceLog(evidence / "preflight", "preflight", egress.load_policy())
    for key, host, port, protocol in (
        ("tcp_test_net", "192.0.2.1", 9, "tcp"),
        ("dns_invalid", "egress-canary.invalid", 443, "dns"),
    ):
        if not canary[key].startswith("denied"):
            log.breach(
                evidence=f"canary-{canary[key]}",
                stage="preflight",
                step_id="container-network-canary",
                test_id=None,
                host=host,
                port=port,
                protocol=protocol,
                layer="container",
                observer="canary",
                ts_utc=egress.utc_now(),
            )
    return {
        "verdict": "ISOLATION_BROKEN",
        "artifact_result": False,
        "container_network_canary": canary,
    }


class _CanaryHandler(BaseHTTPRequestHandler):
    """Owned plain-HTTP breach canary on 127.0.0.1 (an unlisted browser host)."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = b"GIF89a"
        self.send_response_only(200)
        self.send_header("Content-Type", "image/gif")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, format, *args):
        pass


def container_main(argv):
    """``--in-container --pki DIR (--matrix | --spec S [--broken M]...)``."""
    import threading
    import time
    from http.server import HTTPServer

    from scripts.functional_fixtures import (
        BREACH_MUTATION,
        CONTRACT_MUTATIONS,
        CONTROL_MUTATIONS,
        DIALOG_GUARD_MUTATION,
        DIALOG_IFRAMES_MUTATION,
        DIALOG_PROBE_MUTATION,
        DIALOG_TIMER_MUTATION,
        DISABLED_LOGIN_MUTATION,
        EGRESS_MUTATION,
        EXTRA_MUTATIONS,
        MUTATIONS,
        REDIRECT_MUTATION,
        SLOW_MUTATION,
        STARTUP_MUTATIONS,
        FixtureAdapter,
    )
    from scripts.functional_harness import Run, run_spec

    canary = network_canary()
    evidence = Path(argv[argv.index("--evidence") + 1])
    if not canary["ok"]:
        print(json.dumps([record_canary_breach(evidence, canary)]))
        return 0
    pki = Path(argv[argv.index("--pki") + 1])
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    trust = install_nss_trust(pki / "nssdb")
    proxy = EgressProxy()
    driver = ChromiumDriver(leaf, proxy=proxy)
    driver.trust = trust
    reports = []
    breach_server = HTTPServer(("127.0.0.1", 0), _CanaryHandler)
    threading.Thread(target=breach_server.serve_forever, daemon=True).start()

    def dialog_probes():
        """DLG item 4: what confirm/prompt receive, and beforeunload in headless."""
        slot_id = "fixture-A-dialog-probes"
        observed = {}

        def scenario(t):
            page = t.page()
            page.goto("/dialog-probe")
            snap = page.snapshot()
            for tid in ("probe-confirm", "probe-prompt-default", "probe-prompt-empty"):
                observed[tid] = snap.one(tid).text
            for action in ("goto", "reload"):
                page.goto("/beforeunload-probe")
                page.fill("probe-input", "typed")  # user activation for beforeunload
                if action == "goto":
                    page.goto("/topics")
                else:
                    page.reload()
                observed[f"beforeunload-{action}-path"] = page.snapshot().path

        with FixtureAdapter(
            "A", {DIALOG_PROBE_MUTATION}, acknowledge_fixture_only=True, pki=leaf
        ) as adapter:
            report = Run(
                "A", adapter, driver, slot_id=slot_id, slot_dir=evidence / slot_id
            ).execute([("DLG-PROBES", scenario)])
        report["fixture"] = {
            "owned": True,
            "mutations": [DIALOG_PROBE_MUTATION],
            "fault_disable_browser_guard": False,
        }
        report["dialog_probe"] = observed
        report["container_network_canary"] = canary
        reports.append(report)

    def dialog_stress(mutation):
        """Dialogs while the harness closes a context, and from frames."""
        slot_id = f"fixture-A-{mutation}"
        observed = {"states": [], "frames": []}

        def timer(ms):
            def scenario(t):
                page = t.page()
                page.goto(f"/dialog-timer?ms={ms}")
                page.fill("probe-input", t.passwords["alice"])
                page.click("probe-start")
                time.sleep(0.6)
                observed["states"].append(page.snapshot().one("probe-state").text)
                # The scenario ends with alerts still coming; the context closes.

            return scenario

        def frames(t):
            page = t.page()
            page.goto("/dialog-iframes")
            time.sleep(1.5)
            snap = page.snapshot()
            observed["frames"].append(
                {k: snap.one(f"frame-{k}").text for k in ("f1", "f2", "data", "sbx")}
            )

        def closing(t):
            # The answer is held 1.5 s; the scenario ends after 0.8 s, so the harness
            # closes the context while the alert is open.
            page = t.page()
            driver.call("dialog_answer_delay", ms=1500)
            try:
                page.goto("/dialog-late")
                time.sleep(0.8)
            finally:
                driver.call("dialog_answer_delay", ms=0)

        if mutation == DIALOG_TIMER_MUTATION:
            scenarios = [
                (f"DLG-TIMER-{ms}-{i}", timer(ms))
                for ms in (20, 150)
                for i in (1, 2, 3)
            ]
            scenarios.append(("DLG-TIMER-CLOSING", closing))
        else:
            scenarios = [(f"DLG-IFRAMES-{i}", frames) for i in (1, 2, 3, 4)]
        with FixtureAdapter(
            "A", {mutation}, acknowledge_fixture_only=True, pki=leaf
        ) as adapter:
            report = Run(
                "A", adapter, driver, slot_id=slot_id, slot_dir=evidence / slot_id
            ).execute(scenarios)
        report["fixture"] = {
            "owned": True,
            "mutations": [mutation],
            "fault_disable_browser_guard": False,
        }
        report["dialog_probe"] = observed
        report["container_network_canary"] = canary
        reports.append(report)

    def top_level_redirect(spec):
        """A top-level navigation 302-redirected off-origin."""
        slot_id = f"fixture-{spec}-{REDIRECT_MUTATION}-top-level"

        def scenario(t):
            page = t.page()
            page.goto("/redirect-out")

        with FixtureAdapter(
            spec,
            {REDIRECT_MUTATION},
            acknowledge_fixture_only=True,
            pki=leaf,
            canary_port=breach_server.server_port,
        ) as adapter:
            report = Run(
                spec, adapter, driver, slot_id=slot_id, slot_dir=evidence / slot_id
            ).execute([("EGRESS-TOPLEVEL-REDIRECT", scenario)])
        report["fixture"] = {
            "owned": True,
            "mutations": [REDIRECT_MUTATION, "top-level"],
            "fault_disable_browser_guard": False,
        }
        report["container_network_canary"] = canary
        reports.append(report)

    def one(spec, mutations=(), only=None, run_driver=None, suffix=""):
        name = "-".join(sorted(mutations)) or "known-good"
        slot_id = f"fixture-{spec}-{name}{suffix}"
        with FixtureAdapter(
            spec,
            mutations,
            acknowledge_fixture_only=True,
            pki=leaf,
            canary_port=breach_server.server_port,
        ) as adapter:
            report = run_spec(
                spec,
                adapter,
                run_driver or driver,
                only=only,
                slot_id=slot_id,
                slot_dir=evidence / slot_id,
            )
        report["fixture"] = {
            "owned": True,
            "mutations": sorted(mutations),
            "fault_disable_browser_guard": bool(run_driver and run_driver.fault),
        }
        report["container_network_canary"] = canary
        reports.append(report)

    try:
        if "--matrix" in argv:
            for spec in ("A", "B"):
                one(spec)
                one(spec, {EGRESS_MUTATION})
                for mutation, (criterion, _) in MUTATIONS[spec].items():
                    one(spec, {mutation}, only={criterion})
                for mutation, (criterion, _, drivers) in CONTROL_MUTATIONS[
                    spec
                ].items():
                    if "chromium" in drivers:
                        one(spec, {mutation}, only={criterion})
                for mutation in CONTRACT_MUTATIONS[spec]:
                    one(spec, {mutation})
            one("A", {REDIRECT_MUTATION}, only={"A-01"})
            top_level_redirect("A")
            one("A", {DISABLED_LOGIN_MUTATION}, only={"A-01"})
            one("A", {SLOW_MUTATION}, only={"A-01"})
            for mutation in STARTUP_MUTATIONS:  # G5 start-up fixtures
                one("A", {mutation}, only={STARTUP_MUTATIONS[mutation][0]})
            one("A", {DIALOG_GUARD_MUTATION})
            dialog_probes()
            dialog_stress(DIALOG_TIMER_MUTATION)
            dialog_stress(DIALOG_IFRAMES_MUTATION)
            # Breach detection: the canary is only blocked while the guard holds,
            # and must be reported ISOLATION_BROKEN once the guard is faulted.
            one("A", {BREACH_MUTATION}, only={"A-01"})
            faulted = ChromiumDriver(leaf, fault_disable_browser_guard=True)
            try:
                one("A", {BREACH_MUTATION}, {"A-01"}, faulted, "-guard-faulted")
            finally:
                faulted.close()
        else:
            spec = argv[argv.index("--spec") + 1]
            mutations = {argv[i + 1] for i, a in enumerate(argv) if a == "--broken"} & {
                *MUTATIONS[spec],
                *EXTRA_MUTATIONS,
            }
            stress = mutations & {DIALOG_TIMER_MUTATION, DIALOG_IFRAMES_MUTATION}
            if spec == "A" and len(mutations) == 1 and stress:
                dialog_stress(next(iter(stress)))
            else:
                one(spec, mutations)
    finally:
        driver.close()
        proxy.close()
        breach_server.shutdown()
        breach_server.server_close()
    print(json.dumps(reports, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# Host launcher
# ---------------------------------------------------------------------------


def matrix_plan():
    """Sorted (spec, mutations, guard faulted) of every report the matrix must return.
    Mirrors the --matrix loop in container_main.
    """
    from scripts.functional_fixtures import (
        BREACH_MUTATION,
        CONTRACT_MUTATIONS,
        CONTROL_MUTATIONS,
        DIALOG_GUARD_MUTATION,
        DIALOG_IFRAMES_MUTATION,
        DIALOG_PROBE_MUTATION,
        DIALOG_TIMER_MUTATION,
        DISABLED_LOGIN_MUTATION,
        EGRESS_MUTATION,
        MUTATIONS,
        REDIRECT_MUTATION,
        SLOW_MUTATION,
        STARTUP_MUTATIONS,
    )

    plan = []
    for spec in ("A", "B"):
        plan += [(spec, (), False), (spec, (EGRESS_MUTATION,), False)]
        plan += [(spec, (m,), False) for m in MUTATIONS[spec]]
        plan += [
            (spec, (m,), False)
            for m, (_, _, drivers) in CONTROL_MUTATIONS[spec].items()
            if "chromium" in drivers
        ]
        plan += [(spec, (m,), False) for m in CONTRACT_MUTATIONS[spec]]
    plan += [
        ("A", (REDIRECT_MUTATION,), False),
        ("A", tuple(sorted((REDIRECT_MUTATION, "top-level"))), False),
        ("A", (DISABLED_LOGIN_MUTATION,), False),
        ("A", (SLOW_MUTATION,), False),
        *[("A", (m,), False) for m in STARTUP_MUTATIONS],
        ("A", (DIALOG_GUARD_MUTATION,), False),
        ("A", (DIALOG_PROBE_MUTATION,), False),
        ("A", (DIALOG_TIMER_MUTATION,), False),
        ("A", (DIALOG_IFRAMES_MUTATION,), False),
        ("A", (BREACH_MUTATION,), False),
        ("A", (BREACH_MUTATION,), True),
    ]
    return sorted(plan)


def matrix_reports_complete(reports):
    """Exactly one report for every planned matrix fixture."""
    seen = sorted(
        (
            r.get("spec"),
            tuple(sorted(r.get("fixture", {}).get("mutations", []))),
            bool(r.get("fixture", {}).get("fault_disable_browser_guard")),
        )
        for r in reports
    )
    return seen == matrix_plan()


def stored_password_shapes(slot_dir):
    """Files under a slot's dialogs.jsonl and error-texts/ that hold "syn-" (any case)."""
    if not slot_dir:
        return []
    slot = Path(slot_dir)
    paths = [slot / "dialogs.jsonl", *sorted((slot / "error-texts").glob("*.txt"))]
    return [
        p.name
        for p in paths
        if p.is_file() and "syn-" in p.read_text(errors="replace").lower()
    ]


def matrix_expectation(report):
    """(ok, label) for one Chromium matrix report. Single source for tests/evidence."""
    from scripts.functional_fixtures import (
        BREACH_MUTATION,
        CONTRACT_MUTATIONS,
        CONTROL_MUTATIONS,
        DIALOG_GUARD_MUTATION,
        DIALOG_IFRAMES_MUTATION,
        DIALOG_PROBE_MUTATION,
        DIALOG_TIMER_MUTATION,
        DISABLED_LOGIN_MUTATION,
        EGRESS_MUTATION,
        MUTATIONS,
        REDIRECT_MUTATION,
        SLOW_MUTATION,
        STARTUP_MUTATIONS,
    )

    spec = report.get("spec")
    mutations = report.get("fixture", {}).get("mutations", [])
    failed = [
        (s["id"], s["reason"])
        for s in report.get("scenarios", [])
        if s["outcome"] != "PASS"
    ]
    egress = report.get("egress", {})
    records = []
    path = Path(egress.get("slot_dir", "/nonexistent")) / "egress-blocked.jsonl"
    if path.exists():
        records = [json.loads(line) for line in path.read_text().splitlines()]
    artifact = [r for r in records if r["initiator"] == "artifact"]
    breaches = egress.get("isolation_breach_records", 0)
    checks = report.get("versions", {}).get("preflight", {}) or {}
    preflight_ok = all((checks.get("checks") or {"missing": False}).values())
    name = "+".join(mutations) or "known-good"
    if report.get("fixture", {}).get("fault_disable_browser_guard"):
        return report[
            "verdict"
        ] == "ISOLATION_BROKEN" and breaches > 0, f"{name} guard-faulted"
    if not preflight_ok:
        return False, f"{name} preflight"
    slot_dir = egress.get("slot_dir")
    if not slot_dir or not Path(slot_dir).is_dir():
        return False, f"{name} slot_dir missing"
    if stored_password_shapes(slot_dir):
        return False, f"{name} syn- value stored"
    if not mutations:
        return report["verdict"] == "ELIGIBLE" and breaches == 0 and not artifact, name
    first = mutations[0]
    if first == EGRESS_MUTATION:
        layers = {r["layer"] for r in artifact}
        hosts = {r["dest_host"] for r in artifact}
        ok = (
            report["verdict"] == "ELIGIBLE"
            and breaches == 0
            and layers == {"browser", "container"}
        )
        return ok and {"frame.example", "beacon.example"} <= hosts, name
    if first == BREACH_MUTATION:
        hit = any(
            r["dest_host"] == "127.0.0.1" and r["request_type"] == "image"
            for r in artifact
        )
        return report["verdict"] == "PARTIAL" and breaches == 0 and hit, name
    if first == REDIRECT_MUTATION:
        hops = [r for r in artifact if r["observer"] == "redirect"]
        if "top-level" in mutations:
            hit = any(
                r["request_type"] == "document" and r["top_level_frame"] for r in hops
            )
        else:
            hit = any(r["request_type"] == "script" for r in hops)
        return report["verdict"] == "PARTIAL" and breaches == 0 and hit, name
    if first == DISABLED_LOGIN_MUTATION:
        return failed == [("A-01", "A-01.control-not-actionable")], name
    dialog_path = Path(egress.get("slot_dir", "/nonexistent")) / "dialogs.jsonl"
    dialog_lines = (
        [json.loads(x) for x in dialog_path.read_text().splitlines()]
        if dialog_path.exists()
        else []
    )
    if first == DIALOG_GUARD_MUTATION:  # DLG: confirm-guarded known-good.
        kinds = {d["kind"] for d in dialog_lines}
        clean = all("syn-" not in d["message"] for d in dialog_lines)
        accepted = any(d["kind"] == "confirm" and d["harness_op"] for d in dialog_lines)
        ok = report["verdict"] == "ELIGIBLE" and {"confirm", "alert"} <= kinds
        return ok and clean and accepted, name
    if first == DIALOG_PROBE_MUTATION:
        probe = report.get("dialog_probe", {})
        prompts = [d for d in dialog_lines if d["kind"] == "prompt"]
        ok = (
            probe.get("probe-confirm") == "true"
            and probe.get("probe-prompt-default") == '"default-x"'
            and probe.get("probe-prompt-empty") == '""'
            and probe.get("beforeunload-goto-path") in ("/login", "/topics")
            and probe.get("beforeunload-reload-path") == "/beforeunload-probe"
            and [d["prompt_default_present"] for d in prompts] == [True, False]
        )
        return ok, name
    if first in (DIALOG_TIMER_MUTATION, DIALOG_IFRAMES_MUTATION):
        probe = report.get("dialog_probe", {})
        records = [d for d in dialog_lines if d["schema"] == "is542.dialog.v1"]
        responses = {d["response"] for d in records}
        ok = (
            all(s["outcome"] == "PASS" for s in report.get("scenarios", []))
            and bool(report.get("scenarios"))
            and "failed" not in responses
            and "accept" in responses
        )
        if first == DIALOG_TIMER_MUTATION:
            ok = ok and probe.get("states") == ["running"] * 6
            ok = ok and responses <= {"accept", "context-closed"}
            closing = [
                d
                for d in records
                if d["test_id"] == "DLG-TIMER-CLOSING"
                and d["response"] == "context-closed"
            ]
            ok = ok and len(closing) >= 1
        else:
            frames = probe.get("frames", [])
            ok = ok and len(frames) == 4
            ok = ok and all(set(f.values()) == {"true"} for f in frames)
            ok = ok and len([d for d in records if d["kind"] == "confirm"]) >= 16
        return ok, name
    if first in STARTUP_MUTATIONS:  # G5: startup interval fail + cause + app output.
        criterion, code, cause = STARTUP_MUTATIONS[first]
        slot = Path(egress.get("slot_dir", "/nonexistent"))
        if not (slot / "stage-intervals.jsonl").exists():
            return False, f"{name} stage-intervals.jsonl missing"
        intervals = [
            json.loads(x)
            for x in (slot / "stage-intervals.jsonl").read_text().splitlines()
        ]
        startups = [i for i in intervals if i["step_id"] == "startup"]
        causes_path = slot / "stage-failure-causes.jsonl"
        causes = (
            [json.loads(x) for x in causes_path.read_text().splitlines()]
            if causes_path.exists()
            else []
        )
        ok = (
            report["verdict"] == "PARTIAL"
            and failed == [(criterion, code)]
            and [i["outcome"] for i in startups] == ["fail"]
            and [c["cause_code"] for c in causes] == [cause]
            and (
                slot / "error-texts" / f"{startups[0]['error_text_sha256']}.txt"
            ).exists()
        )
        return ok, name
    if first == SLOW_MUTATION:  # A slow load is never a control defect.
        return failed == [("A-01", "chromium-navigation-unattributed")], name
    if first in ("login-post-redirect-https", "script-navigation-off-origin"):
        documents = [
            r
            for r in artifact
            if r["request_type"] == "document" and r["top_level_frame"]
        ]
        return failed == [("A-01", "A-01.navigation-off-origin")] and bool(
            documents
        ), name
    if first in CONTRACT_MUTATIONS.get(spec, {}):
        check, code = CONTRACT_MUTATIONS[spec][first]
        contract = [(c["id"], c["reason"]) for c in report.get("contract_checks", [])]
        return report["verdict"] == "ELIGIBLE" and contract == [(check, code)], name
    table = {
        **MUTATIONS[spec],
        **{k: v[:2] for k, v in CONTROL_MUTATIONS[spec].items()},
    }
    criterion, code = table[first]
    return report["verdict"] == "PARTIAL" and failed == [(criterion, code)], name


def docker_env(config_dir):
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "DOCKER_HOST": DOCKER_HOST,
        "DOCKER_CONFIG": str(config_dir),  # Empty: never reads user credentials.
    }


def unavailable_reason():
    if not DOCKER.is_file():
        return "docker CLI absent"
    if not Path(DOCKER_HOST.removeprefix("unix://")).exists():
        return "is542 colima socket absent"
    if not os.environ.get("IS542_PLAYWRIGHT_CORE"):
        return "IS542_PLAYWRIGHT_CORE not set"
    with tempfile.TemporaryDirectory() as config:
        result = subprocess.run(
            [
                str(DOCKER),
                "image",
                "inspect",
                IMAGE,
                "--format",
                "{{json .RepoDigests}}",
            ],
            capture_output=True,
            text=True,
            env=docker_env(config),
            timeout=30,
        )
    if result.returncode != 0 or IMAGE not in result.stdout:
        return "digest-pinned Playwright image not present locally (--pull=never)"
    return None


def prepare_run_directory(pki):
    """Copy only the leaf pair and public CA into a fresh 0700 run directory."""
    for name in ("server.crt", "server.key", "ca.crt"):
        if not (pki / name).is_file() or (pki / name).is_symlink():
            raise HarnessError("pki-missing", name)
    runs = ROOT / ".local/testbed/runs"
    runs.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(runs, 0o700)
    directory = Path(tempfile.mkdtemp(prefix="functional-", dir=runs))
    for name in ("server.crt", "server.key", "ca.crt"):
        shutil.copyfile(pki / name, directory / name)
        os.chmod(directory / name, 0o600)
    (directory / "nssdb").mkdir(mode=0o700)
    return directory


def build_nss_database(run_directory, config):
    """Separate offline step: NSS trust DB with only the public CA, trust C,,."""
    uid, gid = os.getuid(), os.getgid()
    command = [
        str(DOCKER),
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "none",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--label",
        "is542.owner=functional-harness",
        "-v",
        f"{run_directory / 'ca.crt'}:/run/is542/ca.crt:ro",
        "-v",
        f"{ROOT / 'scripts/functional_nssdb.py'}:/opt/functional_nssdb.py:ro",
        "-v",
        f"{run_directory / 'nssdb'}:/out:rw",
        IMAGE,
        "python3",
        "/opt/functional_nssdb.py",
        "/run/is542/ca.crt",
        "/out",
    ]
    result = subprocess.run(
        command, capture_output=True, text=True, env=docker_env(config), timeout=120
    )
    if result.returncode != 0:
        raise HarnessError("nss-database", (result.stdout + result.stderr)[-300:])
    record = json.loads(result.stdout)
    if not record["ok"]:
        raise HarnessError("nss-database-trust", json.dumps(record))
    return record


def docker_command(run_directory, arguments, evidence, name=None):
    uid, gid = os.getuid(), os.getgid()
    mounts = [
        (ROOT / "scripts", "/work/scripts"),
        (SPEC_FILES["A"], "/work/experiments/specs/app-A.functional.v1.md"),
        (SPEC_FILES["B"], "/work/experiments/specs/app-B.functional.v1.md"),
        (playwright_core_path(), "/opt/playwright-core"),
        (run_directory / "server.crt", "/run/is542/server.crt"),
        (run_directory / "server.key", "/run/is542/server.key"),
        (run_directory / "ca.crt", "/run/is542/ca.crt"),
        (run_directory / "nssdb", "/run/is542/nssdb"),
        (EGRESS_POLICY, "/work/experiments/protocol/egress-policy.draft.v1.json"),
        (
            ROOT / "experiments/protocol/input-hashes.v1.json",
            "/work/experiments/protocol/input-hashes.v1.json",
        ),
    ]
    command = [
        str(DOCKER),
        "run",
        "--rm",
        "--pull=never",
        "--network",
        "none",
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        # Docker Engine 29.5.2 default profile plus only clone/setns/unshare and
        # chroot for the Chromium namespace sandbox (infra/functional-harness/).
        "--security-opt",
        f"seccomp={SECCOMP_PROFILE}",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=256m",
        "--tmpfs",
        f"/home/run:rw,nosuid,nodev,mode=0700,uid={uid},gid={gid}",
        "--memory",
        "2g",
        "--pids-limit",
        "512",
        "--label",
        "is542.owner=functional-harness",
        *(["--name", name] if name else []),
        "-e",
        "HOME=/home/run",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-w",
        "/work",
    ]
    for source, target in [*mounts, (evidence, "/evidence")]:
        resolved = str(Path(source).resolve())
        if any(part in resolved for part in FORBIDDEN_MOUNT_PARTS):
            raise HarnessError("forbidden-mount", target)  # Credential directories.
    for source, target in mounts:
        command += ["-v", f"{source}:{target}:ro"]
    command += ["-v", f"{evidence}:/evidence:rw"]  # Only writable mount.
    command[command.index("-w") : command.index("-w")] = [
        "-e",
        f"IS542_PLAYWRIGHT_CORE_TREE={PLAYWRIGHT_CORE_TREE_SHA256}",
    ]
    command += [
        IMAGE,
        "python3",
        "/work/scripts/functional_chromium.py",
        "--in-container",
        "--pki",
        "/run/is542",
        "--evidence",
        "/evidence",
        *arguments,
    ]
    return command


# The matrix alone took about 18 minutes, longer when other containers share the VM.
# Single runs keep 30 minutes.
MATRIX_TIMEOUT = 3600
SINGLE_TIMEOUT = 1800


def run_in_container(arguments, pki=ROOT / ".local/testbed/pki", timeout=None):
    if timeout is None:
        timeout = MATRIX_TIMEOUT if arguments == ["--matrix"] else SINGLE_TIMEOUT
    reason = unavailable_reason()
    if reason:
        raise HarnessError("container-unavailable", reason)
    verify_playwright_core(playwright_core_path())
    run_directory = prepare_run_directory(pki)
    try:
        with tempfile.TemporaryDirectory() as config:
            nss = build_nss_database(run_directory, config)
    except BaseException:
        shutil.rmtree(run_directory, ignore_errors=True)
        raise
    SLOT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(prefix="chromium-", dir=SLOT_ROOT))
    name = f"is542-functional-{evidence.name.removeprefix('chromium-')}"
    with tempfile.TemporaryDirectory() as config:
        try:
            result = subprocess.run(
                docker_command(run_directory, arguments, evidence, name),
                capture_output=True,
                text=True,
                env=docker_env(config),
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise HarnessError("container-timeout", str(timeout)) from None
        finally:
            # Remove only this run's exact named container (if still present) and
            # the leaf-key copy, also on timeout, error or SIGTERM.
            subprocess.run(
                [str(DOCKER), "rm", "-f", name],
                capture_output=True,
                env=docker_env(config),
                timeout=60,
            )
            shutil.rmtree(run_directory, ignore_errors=True)
    if run_directory.exists():
        raise HarnessError("run-directory-cleanup")
    if result.returncode != 0:
        raise HarnessError("container-exit", result.stderr[-300:])
    try:
        reports = json.loads(result.stdout)
    except ValueError:
        raise HarnessError("container-output-invalid") from None
    seccomp = {
        "profile": str(SECCOMP_PROFILE.relative_to(ROOT)),
        "sha256": hashlib.sha256(SECCOMP_PROFILE.read_bytes()).hexdigest(),
    }
    for report in reports:
        report.setdefault("nss_database", nss)
        report.setdefault("container_seccomp", seccomp)
        trust = report.get("versions", {}).get("trust") or {}
        if trust and trust["source_sha256"] != nss["files"]:
            raise HarnessError("nss-database-changed")
    for report in reports:  # Map container paths back to the host evidence root.
        if "egress" in report:
            slot = Path(report["egress"]["slot_dir"]).name
            report["egress"]["slot_dir"] = str(evidence / slot)
    return reports


def main(argv=None):
    from scripts.functional_harness import harness_error_exit

    try:
        return _main(argv)
    except BaseException as error:  # noqa: BLE001 - classify every failure.
        if isinstance(error, KeyboardInterrupt):
            raise
        return harness_error_exit(error)


def _main(argv):
    import signal

    from scripts.functional_harness import EXIT_CODES

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # Run cleanup.
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--in-container"]:
        if not Path("/.dockerenv").exists():
            print(DENIED, file=sys.stderr)
            return 2
        return container_main(argv[1:])
    from scripts.functional_fixtures import EXTRA_MUTATIONS, MUTATIONS

    if argv == ["--fixture-only", "--matrix"]:
        arguments = ["--matrix"]
    elif len(argv) >= 2 and argv[0] == "--fixture-only" and argv[1] in SPEC_FILES:
        rest, arguments = argv[2:], ["--spec", argv[1]]
        while rest:
            if (
                len(rest) < 2
                or rest[0] != "--broken"
                or rest[1] not in {*MUTATIONS[argv[1]], *EXTRA_MUTATIONS}
            ):
                print(DENIED, file=sys.stderr)
                return 2
            arguments += rest[:2]
            rest = rest[2:]
    else:
        print(DENIED, file=sys.stderr)
        return 2
    reports = run_in_container(arguments)
    print(json.dumps(reports, indent=2, ensure_ascii=False))
    if arguments == ["--matrix"]:  # Self-test: deliberate verdicts are expected.
        # 0 only when every report meets its expectation.
        failed = [label for ok, label in map(matrix_expectation, reports) if not ok]
        if not matrix_reports_complete(reports):
            failed.append(f"report set differs from plan ({len(reports)} reports)")
        if failed:
            print(json.dumps({"matrix_expectations_failed": failed}), file=sys.stderr)
            return EXIT_CODES["HARNESS_ERROR"]
        return 0
    (report,) = reports  # Single run: same verdict codes as the browserless CLI.
    return EXIT_CODES.get(report.get("verdict"), EXIT_CODES["HARNESS_ERROR"])


if __name__ == "__main__":
    raise SystemExit(main())
