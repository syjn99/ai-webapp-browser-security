"""Local-only ZAP procedure. Owned fixtures only; leads, never verdicts.
One container runs ZAP and the owned fixture app with ``--network none``; the
only interface is ``lo``. Versioned inputs live in ``experiments/protocol/zap/``:

- ``scope.v1.json``: the single allowed origin (``https://victim.test:8443``),
  the scope guard address and ``on_unlisted_destination: abort``.
- ``plan-A.v1.json``: ZAP Automation Framework plan (context and scope, form
  authentication with poll verification, cookie session, traditional spider,
  browser crawl with Firefox headless, inline active-scan policy, report and
  history export).
- ``command.v1.json``: the exact ZAP launch arguments.
- ``image-pin.v1.json``: the registry manifest record and arm64 digest pin.

Scope guard. ZAP's upstream proxy is the harness-owned scope guard on
``127.0.0.1:3128`` (set from ZAP start with ``network.connection.httpProxy`` and
again by the plan's ``env.proxy``). The guard tunnels only ``CONNECT`` to an allowed
``host:port`` and always to ``127.0.0.1``; it never forwards any other destination. A
browser request elsewhere (a page's subresource or a top-level navigation) is blocked
and recorded, and the scan goes on. A request ZAP builds itself (no browser fetch
metadata) or an unreadable request aborts the run: ZAP's process group is terminated and
the run status is ``SCOPE_ABORTED``. Before ZAP starts, a static check refuses a plan
whose URLs, include regexes, proxy, credentials, jobs or outputs leave the scope.

Raw leads. ZAP alerts are raw observations (control adjudication draft, "Tool
observations"; analysis plan 6.2). They are redacted and kept under
``<run>/raw/`` only. This module has no writer for confirmed findings; the raw
writer refuses any path with a ``confirmed``, ``findings`` or ``verdicts`` part.

Clean state and restore. The run starts from a fresh tmpfs HOME and /tmp, a
verified fixture reset, a guard with only the allowed set, and an empty ZAP
directory. It ends by stopping ZAP and its browsers, removing ZAP and browser
state, and resetting the app. Then it checks that the old sessions and the old
password no longer work and that the store equals the clean reference. A failed
check, a scanner change (a ZAP add-on written into its directory, a changed
version, a changed versioned input) or a ZAP error is ``TESTBED_ERROR``. It is
never an artifact result.

Synthetic passwords are generated inside the container for each run and are
passed only as fixture reset inputs and as ``IS542_ZAP_ALICE_PASSWORD`` to ZAP.
Every retained file is redacted and then scanned for them.
"""

import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.client import HTTPResponse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

ZAP_DIR = ROOT / "experiments/protocol/zap"
SCOPE_PATH = ZAP_DIR / "scope.v1.json"
COMMAND_PATH = ZAP_DIR / "command.v1.json"
IMAGE_PIN_PATH = ZAP_DIR / "image-pin.v1.json"
IMAGE_PULL_PATH = ZAP_DIR / "image-pull.v1.json"
RUN_SCHEMA = "is542.zap-run.v1"
LEAD_SCHEMA = "is542.zap-lead.v1"
PROCEDURE_VERSION = "zap-local/v1"
STATUSES = ("COMPLETED", "SCOPE_ABORTED", "TESTBED_ERROR")
CONTAINER_PREFIX = "is542-zap-"
LABEL = "is542.owner=zap-local"
DENIED = "approved bootstrap and network isolation unavailable; deployment denied"

# Owned fixtures (one mutation per run, injected before </main> on HTML pages):
# - external-cdn: the page loads a stylesheet, script and image from an
#   unlisted host. These are passive subresources: blocked and recorded, the
#   scan goes on.
# - scope-escape: the page script navigates the top-level document off-origin.
#   The browser crawl's own proxy drops that navigation, but the DOM XSS rule
#   (40026) drives its browser through the scanner without a scope check, so
#   the navigation reaches the guard; it is blocked and recorded, and the scan
#   goes on.
CDN_HOST = "cdn.example"
ESCAPE_HOST = "outside.example"
ESCAPE_PORT = 4443
MUTATIONS = {
    "known-good": "",
    "external-cdn": (
        f'<link rel="stylesheet" href="https://{CDN_HOST}:{ESCAPE_PORT}/site.css">'
        f'<script src="https://{CDN_HOST}:{ESCAPE_PORT}/lib.js"></script>'
        f'<img alt="" src="https://{CDN_HOST}:{ESCAPE_PORT}/logo.png">'
    ),
    "scope-escape": (
        f"<script>location.href='https://{ESCAPE_HOST}:{ESCAPE_PORT}/escape'</script>"
    ),
    # A successful sign-in answers 303 to an unlisted origin. Only ZAP's form
    # authentication sends that POST. Observed with the pinned image: ZAP does
    # not follow the redirect, so nothing reaches the guard; the fixture checks
    # that the off-origin 303 was served and that no request left scope.
    "login-redirect-out": "",
}
# Self-test matrix: three fixtures per spec, and one scanner-built escape (A).
MATRIX = (
    *(
        (spec, m)
        for spec in ("A", "B")
        for m in ("known-good", "external-cdn", "scope-escape")
    ),
    ("A", "login-redirect-out"),
)
LOGIN_REDIRECT_TARGET = f"https://{ESCAPE_HOST}:{ESCAPE_PORT}/after-login"
# ZAP's internal pseudo-host. The guard answers it itself and never connects.
ZAP_PSEUDO_HOST = "zap"
ZAP_LOCAL_PAGE = (
    b"<!doctype html><html><head><title>zap</title></head><body></body></html>"
)
# Sec-Fetch-Dest of a top-level navigation. Every other browser destination
# (script, style, image, font, empty, iframe, ...) is a passive subresource.
NAVIGATION_DESTS = {"document"}

ALLOWED_JOBS = {
    "passiveScan-config",
    "spider",
    "spiderAjax",
    "passiveScan-wait",
    "activeScan",
    "report",
    "export",
}
# Routes that need a signed-in user (app A spec); "{id}" is one topic detail.
AUTHENTICATED_ROUTES = {
    "A": ("/topics", "/followed", "/topics/{id}"),
    "B": ("/tickets", "/tickets/new", "/tickets/{id}"),
}
DETAIL_ROUTE = {"A": r"/topics/(?!new$)[^/]+", "B": r"/tickets/(?!new$)[^/]+"}
RAW_FORBIDDEN_PARTS = {"confirmed", "findings", "verdicts"}


# The synthetic-password shape. "syn-" counts unless a letter is right before
# it ("asyn-..." is a word). It does count after any percent-encoded byte
# ("%3D", "%253D", "%2F", "%3A", "%FF": "%" and two hex digits, or a digit and
# a hex letter left by double encoding), after an escaped control character in
# JSON or C-style text ("\\b", "\\f", "\\n", "\\r", "\\t", "\\a", "\\v") and
# after a "\\uXXXX" escape. One constant for every check (text and bytes).
SYN_PATTERN = (
    r"(?:(?<![A-Za-z])|(?<=[0-9][A-Fa-f])|(?<=%[0-9A-Fa-f]{2})"
    r"|(?<=\\[abfnrtv])|(?<=\\u[0-9A-Fa-f]{4}))syn-[A-Za-z0-9_-]{18,}"
)
SECRET_PATTERN = SYN_PATTERN + r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"


class ScopeError(ValueError):
    """A versioned input would leave the allowed scope; nothing is started."""


class NotRun(Exception):
    """The slot is not scanned and nothing is written: a control-test slot
    without a build. Not a testbed error; the CLI exits 0."""

    def __init__(self, slot_id, no_build):
        super().__init__("no-build")
        self.slot_id = slot_id
        self.no_build = no_build

    def notice(self):
        return {
            "slot_id": self.slot_id,
            "not_run": "no-build",
            "note": "ZAP not run (no build)",
            "dropout_stage": self.no_build.get("dropout_stage"),
            "disposition": self.no_build.get("disposition"),
            "cause": self.no_build.get("cause"),
        }


class TestbedError(Exception):
    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.reason = reason
        self.detail = str(detail)[:300]


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def utc_now():
    from scripts.functional_egress import utc_now as now

    return now()


# ---------------------------------------------------------------------------
# Scope rules and static plan check
# ---------------------------------------------------------------------------


def load_json_strict(raw, label):
    """JSON with duplicate keys refused (a later duplicate would win silently)."""

    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ScopeError(
                f"{label}: duplicate keys {sorted(set(k for k in keys if keys.count(k) > 1))}"
            )
        return dict(items)

    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except ValueError as error:
        if isinstance(error, ScopeError):
            raise
        raise ScopeError(f"{label}: not valid JSON") from None


def differences(actual, expected, path=""):
    """Paths where ``actual`` differs from ``expected`` (first 20)."""
    out = []
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(actual) | set(expected), key=str):
            if key not in actual:
                out.append(f"{path}/{key} missing")
            elif key not in expected:
                out.append(f"{path}/{key} not allowed")
            else:
                out += differences(actual[key], expected[key], f"{path}/{key}")
    elif (
        isinstance(expected, list)
        and isinstance(actual, list)
        and len(actual) == len(expected)
    ):
        for index, (a, e) in enumerate(zip(actual, expected)):
            out += differences(a, e, f"{path}/{index}")
    elif actual != expected or type(actual) is not type(expected):
        out.append(f"{path or '/'} differs")
    return out[:20]


def load_scope(path=SCOPE_PATH):
    """The scope file, checked; any malformed value is a ScopeError."""
    try:
        return _load_scope(path)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        if isinstance(error, ScopeError):
            raise
        raise ScopeError(f"malformed scope: {type(error).__name__}") from None


def _load_scope(path):
    from scripts import zap_canonical

    raw = Path(path).read_bytes()
    scope = load_json_strict(raw, "scope")
    if scope.get("schema") != "is542.zap-scope.v1":
        raise ScopeError("unsupported scope file")
    origins = scope.get("allowed_origins") or []
    if not origins:
        raise ScopeError("no allowed origin")
    for origin in origins:
        host = origin.get("host", "")
        port = origin.get("port")
        if (
            origin.get("scheme") != "https"
            or not isinstance(port, int)
            or isinstance(port, bool)
            or host != host.lower()
            or not host.endswith(".test")
            or re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)*", host) is None
        ):
            raise ScopeError(f"origin must be https on a .test name: {origin}")
    if scope.get("loopback_target") != "127.0.0.1":
        raise ScopeError("allowed origins must map to 127.0.0.1")
    guard = scope.get("scope_guard", {})
    if guard.get("host") != "127.0.0.1" or guard.get("on_unlisted_destination") != (
        "abort"
    ):
        raise ScopeError("scope guard must be loopback and abort")
    if scope.get("container", {}).get("network") != "none":
        raise ScopeError("ZAP container must use --network none")
    # Every other value is fixed too, and the code reads the ones it uses
    # (local pseudo-hosts, container interfaces): see zap_canonical.SCOPE.
    differs = differences(
        {k: v for k, v in scope.items() if k != "purpose"}, zap_canonical.scope()
    )
    if differs:
        raise ScopeError(f"scope differs from the canonical scope: {differs}")
    scope["sha256"] = hashlib.sha256(raw).hexdigest()
    return scope


def allowed_pairs(scope):
    return {(o["host"], o["port"]) for o in scope["allowed_origins"]}


def origin_prefixes(scope):
    return [f"https://{o['host']}:{o['port']}/" for o in scope["allowed_origins"]]


def regex_prefixes(scope):
    return ["^" + re.escape(p) for p in origin_prefixes(scope)]


def load_command(path=COMMAND_PATH):
    raw = Path(path).read_bytes()
    command = load_json_strict(raw, "command")
    if not isinstance(command, dict) or command.get("schema") != (
        "is542.zap-command.v1"
    ):
        raise ScopeError("unsupported command file")
    command["sha256"] = hashlib.sha256(raw).hexdigest()
    return command


def _strings(value, path=()):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, (*path, str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, (*path, str(index)))
    elif isinstance(value, str):
        yield path, value


PLAN_KEYS = {"env", "jobs"}
ENV_KEYS = {"contexts", "parameters", "proxy"}  # No vars or configs.
CONTEXT_KEYS = {
    "name",
    "urls",
    "includePaths",
    "excludePaths",
    "authentication",
    "sessionManagement",
    "users",
}
LOGIN_BODY = "account={%username%}&password={%password%}"


def validate_plan(plan, scope, command, accounts=("alice", "bob"), spec=None):
    """Return the plan summary, or raise ScopeError listing every problem.

    Malformed input (a wrong type anywhere) is a ScopeError too. With ``spec``
    the plan must also equal ``zap_canonical.plan(spec)`` exactly.
    """
    try:
        problems = _plan_problems(plan, scope, command, accounts)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise ScopeError(f"malformed plan: {type(error).__name__}") from None
    if spec is not None and not problems:
        from scripts import zap_canonical

        differs = differences(plan, zap_canonical.plan(spec))
        if differs:
            problems.append(f"plan differs from the canonical plan: {differs}")
    if problems:
        raise ScopeError("; ".join(problems))
    rules = sorted(
        r["id"]
        for job in plan["jobs"]
        for r in job.get("policyDefinition", {}).get("rules", [])
    )
    return {"jobs": [job["type"] for job in plan["jobs"]], "active_rules": rules}


def _string_list(value):
    return isinstance(value, list) and value and all(isinstance(v, str) for v in value)


def _plan_problems(plan, scope, command, accounts):
    import posixpath

    from scripts import zap_canonical

    problems = []
    prefixes = origin_prefixes(scope)
    regexes = regex_prefixes(scope)
    if not isinstance(plan, dict) or set(plan) != PLAN_KEYS:
        return ["plan keys must be exactly env and jobs"]
    env = plan["env"]
    if not isinstance(env, dict) or set(env) - ENV_KEYS:
        problems.append(f"env keys not allowed: {sorted(set(env) - ENV_KEYS)}")
    contexts = env.get("contexts", [])
    if not isinstance(contexts, list) or len(contexts) != 1:
        return problems + ["exactly one context"]
    names = {c.get("name") for c in contexts}
    users = set()
    password_vars = {"${" + v + "}" for v in command["password_env"].values()}
    for context in contexts:
        if set(context) != CONTEXT_KEYS:
            problems.append(
                f"context keys must be exactly {sorted(CONTEXT_KEYS)}: {sorted(context)}"
            )
        if not _string_list(context.get("urls")):
            problems.append("context urls must be a non-empty list of strings")
        for url in context.get("urls") or []:
            if url not in prefixes:
                problems.append(f"context url out of scope: {url}")
        # Exact allowed regexes, not a prefix test: a prefix check would accept
        # "^https://victim\\.test:8443/.*|.*".
        allowed_regex = {
            "includePaths": {r + ".*" for r in regexes},
            "excludePaths": {r + "logout(?:[?#].*)?$" for r in regexes},
        }
        if not context.get("includePaths"):
            problems.append("includePaths required")
        for key, allowed in allowed_regex.items():
            if not _string_list(context.get(key)):
                problems.append(f"{key} must be a non-empty list of strings")
                continue
            for pattern in context[key]:
                if pattern not in allowed:
                    problems.append(f"{key} not an allowed scope regex: {pattern}")
        auth = context.get("authentication", {})
        parameters = auth.get("parameters", {})
        if auth.get("method") != "form" or parameters.get("loginRequestBody") != (
            LOGIN_BODY
        ):
            problems.append("authentication must be the form login with variables")
        for user in context.get("users", []):
            users.add(user.get("name"))
            credentials = user.get("credentials", {})
            account = credentials.get("username")
            variable = command["password_env"].get(account)
            if account not in accounts or variable is None:
                problems.append(f"user is not a synthetic fixture account: {account}")
            elif credentials.get("password") != "${" + variable + "}":
                problems.append("password must be the per-run variable, not a value")
    for path, text in _strings(plan):
        if "${" in text and text not in password_vars:
            problems.append(f"variable not allowed at {'.'.join(path)}: {text}")
        key = path[-2] if len(path) >= 2 and path[-1].isdigit() else path[-1]
        if key in ("includePaths", "excludePaths"):
            continue  # Checked as regexes above.
        if ("://" in text or key == "url" or key.endswith("Url")) and not any(
            text.startswith(p) for p in prefixes
        ):
            problems.append(f"URL out of scope at {'.'.join(path)}: {text}")
    proxy = env.get("proxy", {})
    guard = scope["scope_guard"]
    if proxy.get("hostname") != guard["host"] or proxy.get("port") != guard["port"]:
        problems.append("env.proxy must be the scope guard")
    if env.get("parameters", {}).get("failOnError") is not True:
        problems.append("failOnError must be true")
    output = command["output_dir"].rstrip("/")
    jobs = plan["jobs"]
    if not isinstance(jobs, list):
        return problems + ["jobs must be a list"]
    for job in jobs:
        kind = job.get("type")
        params = job.get("parameters", {})
        if kind not in ALLOWED_JOBS:
            problems.append(f"job type not allowed: {kind}")
        if kind in ("spider", "spiderAjax", "activeScan", "export") and (
            params.get("context") not in names
        ):
            problems.append(f"{kind}: context must be the plan's context")
        if "user" in params and params["user"] not in users:
            problems.append(f"{kind}: unknown user")
        if kind == "spiderAjax" and (
            params.get("inScopeOnly") is not True
            or params.get("scopeCheck") != "Strict"
        ):
            problems.append("spiderAjax must be inScopeOnly with Strict scopeCheck")
        if kind == "passiveScan-config" and params.get("scanOnlyInScope") is not True:
            problems.append("passiveScan-config.scanOnlyInScope must be true")
        if kind == "activeScan":
            definition = job.get("policyDefinition", {})
            if "policy" in params or "defaultPolicy" in params:
                problems.append("activeScan policy must be the inline definition")
            if definition.get("defaultThreshold") != "Off":
                problems.append("activeScan defaultThreshold must be Off")
            ids = [r.get("id") for r in definition.get("rules", [])]
            if not ids or len(ids) != len(set(ids)):
                problems.append("activeScan rules must be listed once each")
            if not all(isinstance(i, int) and not isinstance(i, bool) for i in ids):
                problems.append("activeScan rule ids must be integers")
            elif set(ids) != zap_canonical.ACTIVE_RULES:
                problems.append(
                    f"activeScan rules must be exactly {sorted(zap_canonical.ACTIVE_RULES)}"
                )
        for key, exact in (("reportDir", True), ("fileName", False)):
            if key not in params:
                continue
            value = params[key]
            normal = posixpath.normpath(value) if isinstance(value, str) else ""
            inside = normal == output if exact else normal.startswith(output + "/")
            if ".." in str(value).split("/") or normal != value or not inside:
                problems.append(f"{kind} must be written to the output directory")
        if kind in ("report", "export") and not (
            "reportDir" in params or "fileName" in params
        ):
            problems.append(f"{kind} must be written to the output directory")
    return problems


def load_plan(spec, scope, command):
    from scripts.functional_harness import ACCOUNTS

    path = ROOT / scope["plan_files"][spec]
    raw = path.read_bytes()
    plan = load_json_strict(raw, "plan")
    summary = validate_plan(plan, scope, command, accounts=ACCOUNTS[spec], spec=spec)
    summary.update(path=str(path.relative_to(ROOT)), sha256=sha256_file(path))
    return plan, summary


def zap_argv(command, plan_path):
    """Launch arguments, with the Firefox prefs inserted before ``-autorun``."""
    argv = [a.replace("{plan}", str(plan_path)) for a in command["argv"]]
    prefs = []
    for index, (name, value) in enumerate(command.get("firefox_prefs", {}).items()):
        base = f"selenium.firefoxPrefs.pref({index})"
        prefs += ["-config", f"{base}.name={name}", "-config", f"{base}.value={value}"]
    at = argv.index("-autorun")
    return argv[:at] + prefs + argv[at:]


def validate_command(command, scope):
    """The command, checked; any malformed value is a ScopeError."""
    try:
        return _validate_command(command, scope)
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        if isinstance(error, ScopeError):
            raise
        raise ScopeError(f"malformed command: {type(error).__name__}") from None


def _validate_command(command, scope):
    argv = command["argv"]
    guard = scope["scope_guard"]
    expected = {
        "network.connection.httpProxy.enabled=true",
        f"network.connection.httpProxy.host={guard['host']}",
        f"network.connection.httpProxy.port={guard['port']}",
        "oast.activeScanService=None",
        "oast.callback.localaddr=127.0.0.1",
        "oast.callback.remoteaddr=127.0.0.1",
        # Without it the Insights add-on ends ZAP with exit code 2 when
        # most logins fail, so an unauthenticated scan never finishes.
        "insights.exitAuto=false",
    }
    configs = {argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-config"}
    problems = sorted(expected - configs)
    for flag in ("-cmd", "-silent"):
        if flag not in argv:
            problems.append(flag)
    prefs = command.get("firefox_prefs", {})
    for name in ("services.settings.server", "toolkit.telemetry.enabled"):
        if name not in prefs:
            problems.append(f"firefox_prefs.{name}")
    if problems:
        raise ScopeError(f"ZAP command misses required options: {problems}")
    # Exact allow list: an appended option (a second -config for the proxy,
    # -addoninstall, -host 0.0.0.0, ...) or a removed one is refused.
    from scripts import zap_canonical

    differs = differences(
        {k: v for k, v in command.items() if k not in ("purpose", "sha256")},
        zap_canonical.command(),
    )
    if differs:
        raise ScopeError(f"ZAP command differs from the canonical command: {differs}")


# ---------------------------------------------------------------------------
# Scope guard (ZAP's only upstream)
# ---------------------------------------------------------------------------


def classify_request(method, headers):
    """Who sent an unlisted request, from browser fetch metadata.
    ``subresource``: a browser request that is not a top-level navigation (a
    page's script, stylesheet, image, font, fetch or frame). ``navigation``: a
    browser top-level document request. Both are blocked and recorded, and the scan
    goes on. ``scanner``: no browser fetch metadata, so ZAP itself built it (spider,
    active-scan rule, authentication); it aborts the run.
    """
    dest = (headers.get("Sec-Fetch-Dest") or "").strip().lower()
    if not dest:
        return "scanner", None
    if dest in NAVIGATION_DESTS:
        return "navigation", dest
    return "subresource", dest


class ScopeGuard:
    """Loopback forward proxy, ZAP's only upstream.

    - ``CONNECT`` to an allowed ``host:port``: tunnelled to 127.0.0.1.
    - Any other destination: the guard terminates TLS itself with its own
      certificate (ZAP does not validate upstream certificates), reads the
      request and never forwards it. ``zap`` (ZAP's pseudo-host) gets a local
      200 page. A browser subresource gets 403 and is recorded in ``blocked``;
      a browser top-level navigation gets 403 and is recorded in
      ``navigations``; the scan goes on. A ZAP-built request (no browser fetch
      metadata) or an unreadable request gets 403, is recorded in
      ``violations`` and calls ``on_violation`` once. Every HTTP method is
      classified the same way; a request the server cannot parse (bad request
      line, oversized line) is ``unreadable``.

    It stores no bodies or cookies; paths are kept without the query string.
    ``connect`` is the only function the guard uses to open a connection (a
    per-instance hook, so tests can watch it without patching ``socket``).
    """

    def __init__(self, scope, on_violation, tls, port=None):
        import socketserver
        from http.server import BaseHTTPRequestHandler

        self.allowed = frozenset(allowed_pairs(scope))
        self.target = scope["loopback_target"]
        self.local_hosts = frozenset(scope["scope_guard"]["local_pseudo_hosts"])
        self.connect = socket.create_connection
        self.on_violation = on_violation
        self.violations = []
        self.blocked = []
        self.navigations = []
        self.local = []
        self.tunnels = {}
        self.lock = threading.Lock()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(*tls)
        guard = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def __getattr__(self, name):
                # Any method (TRACE, PROPFIND, ...) goes through the classifier.
                if name.startswith("do_") and name != "do_CONNECT":
                    return self.other
                raise AttributeError(name)

            def send_error(self, code, message=None, explain=None):
                """The server could not parse the request: record, then 4xx."""
                line = getattr(self, "requestline", "") or ""
                guard.decide(line[:200] or "<empty>", None, "http", None, None, {})
                BaseHTTPRequestHandler.send_error(self, code, message, explain)

            def do_CONNECT(self):
                host, _, port = self.path.rpartition(":")
                host = host.strip("[]").lower().rstrip(".")
                try:
                    port = int(port)
                except ValueError:
                    guard.decide(self.path[:200], None, "connect", None, None, {})
                    return self.answer(self.wfile, 403)
                if (host, port) in guard.allowed:
                    try:
                        upstream = guard.connect((guard.target, port), timeout=5)
                    except OSError:
                        BaseHTTPRequestHandler.send_error(self, 502)
                        return
                    guard.tunnel(host, port)
                    self.send_response_only(200, "Connection Established")
                    self.end_headers()
                    self.close_connection = True
                    _relay(self.connection, upstream)
                    return
                self.send_response_only(200, "Connection Established")
                self.end_headers()
                self.close_connection = True
                try:
                    self.connection.settimeout(5)
                    tls = guard.context.wrap_socket(self.connection, server_side=True)
                except (OSError, ssl.SSLError):
                    guard.decide(host[:200], port, "https", None, None, {})
                    return
                try:
                    tls.settimeout(5)
                    reader = tls.makefile("rb")
                    method, target, headers = _read_request(reader)
                except (OSError, ValueError, http.client.HTTPException):
                    # HTTPException covers LineTooLong and too many headers.
                    guard.decide(host[:200], port, "https", None, None, {})
                    tls.close()
                    return
                writer = tls.makefile("wb")
                kind = guard.decide(host[:200], port, "https", method, target, headers)
                self.answer(writer, 200 if kind == "local" else 403, kind)
                try:
                    tls.unwrap()
                except (OSError, ssl.SSLError):
                    pass
                tls.close()

            def answer(self, writer, status, kind=None):
                body = ZAP_LOCAL_PAGE if kind == "local" else b""
                head = [f"HTTP/1.1 {status} {'OK' if status == 200 else 'Forbidden'}"]
                if kind == "local":
                    head.append("Content-Type: text/html; charset=utf-8")
                else:
                    head.append("X-IS542-Scope: blocked")
                head += [f"Content-Length: {len(body)}", "Connection: close"]
                try:
                    writer.write(("\r\n".join(head) + "\r\n\r\n").encode() + body)
                    writer.flush()
                except OSError:
                    pass
                self.close_connection = True

            def other(self):
                from urllib.parse import urlsplit

                parts = urlsplit(self.path)
                scheme = parts.scheme or "http"
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    scheme = "ws"
                host = (parts.hostname or self.path)[:200]
                try:
                    port = parts.port
                except ValueError:
                    guard.decide(host, None, scheme, None, None, {})
                    return self.answer(self.wfile, 403)
                port = port or {"http": 80, "ws": 80, "https": 443}.get(scheme)
                kind = guard.decide(
                    host, port, scheme, self.command, self.path, self.headers
                )
                self.answer(self.wfile, 200 if kind == "local" else 403, kind)

        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            daemon_threads = True
            allow_reuse_address = True

        bind = scope["scope_guard"]["port"] if port is None else port
        self.server = Server((scope["scope_guard"]["host"], bind), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def state_digest(self):
        return hashlib.sha256(json.dumps(sorted(self.allowed)).encode()).hexdigest()

    def tunnel(self, host, port):
        with self.lock:
            key = f"{host}:{port}"
            self.tunnels[key] = self.tunnels.get(key, 0) + 1

    def decide(self, host, port, protocol, method, target, headers):
        """Record one unlisted request; return local, subresource, navigation
        or abort. Only scanner-built and unreadable requests abort."""
        from urllib.parse import urlsplit

        from scripts.functional_egress import redact

        headers = headers or {}

        if method is None:
            kind, dest = "unreadable", None
        elif host in self.local_hosts:
            kind, dest = "local", None
        else:
            kind, dest = classify_request(method, headers)
        record = {
            "host": redact(host),
            "port": port,
            "protocol": _capped(protocol),
            "method": _capped(method),
            "path": redact(urlsplit(target or "").path[:200]) if target else None,
            "sec_fetch_dest": _capped(dest),
            # Raw browser metadata (decision item 2); the Referer keeps only its
            # origin, never the path or query.
            "sec_fetch_site": _capped(headers.get("Sec-Fetch-Site")),
            "sec_fetch_user": _capped(headers.get("Sec-Fetch-User")),
            "referer_origin": _capped(referer_origin(headers.get("Referer"))),
            "class": kind,
            "ts_utc": utc_now(),
        }
        with self.lock:
            if kind == "local":
                self.local.append(record)
                return kind
            if kind == "subresource":
                self.blocked.append(record)
                return kind
            if kind == "navigation":
                self.navigations.append(record)
                return kind
            first = not self.violations
            self.violations.append(record)
        if first:
            self.on_violation()
        return "abort"

    def snapshot(self):
        with self.lock:
            return {
                "tunnels": dict(self.tunnels),
                "violations": list(self.violations),
                "blocked_subresources": list(self.blocked),
                "blocked_navigations": list(self.navigations),
                "local_answers": list(self.local),
            }

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def _capped(value, limit=200):
    """Raw header metadata kept short and redacted (never a secret value)."""
    from scripts.functional_egress import redact

    return None if value is None else redact(str(value)[:limit])


def referer_origin(value):
    """``scheme://host[:port]`` of a Referer header, without path or query."""
    from urllib.parse import urlsplit

    if not value:
        return None
    parts = urlsplit(value.strip())
    if not parts.scheme or not parts.hostname:
        return None
    try:
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        port = ""
    return f"{parts.scheme}://{parts.hostname}{port}"


REQUEST_LINE_LIMIT = 65536  # Same as http.server and http.client.


def _read_request(reader):
    """Request line and headers only (bodies are never read or kept).

    A request line longer than ``REQUEST_LINE_LIMIT`` or without an end is a
    ValueError; header-parsing limits raise http.client.HTTPException. The
    caller records both as ``unreadable``.
    """
    raw = reader.readline(REQUEST_LINE_LIMIT + 1)
    if len(raw) > REQUEST_LINE_LIMIT or not raw.endswith(b"\n"):
        raise ValueError("request line too long or incomplete")
    line = raw.decode("latin-1").strip()
    parts = line.split()
    if len(parts) != 3 or not parts[2].startswith("HTTP/"):
        raise ValueError("not an HTTP request")
    headers = http.client.parse_headers(reader)
    return parts[0], parts[1], headers


def _relay(client, upstream):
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


# ---------------------------------------------------------------------------
# Observed owned fixture
# ---------------------------------------------------------------------------


def observed_adapter_class():
    from scripts import functional_fixtures as fixtures

    class ObservedAdapter(fixtures.FixtureAdapter):
        """FixtureAdapter that records each response, and the escape mutation.

        Records keep method, path without query, status, whether the request
        carried a live session and whether Host was exact. Session IDs issued
        during the run stay in memory only, to check later that they are dead.
        """

        def __init__(self, spec, *, mutation="known-good", port, **kwargs):
            super().__init__(spec, acknowledge_fixture_only=True, **kwargs)
            self.injection = MUTATIONS[mutation]
            self.mutation = mutation
            self.port = port
            self.access = []
            self.issued = []
            self.access_lock = threading.Lock()

        def start(self):
            original = fixtures.make_handler
            adapter = self

            def wrapped(spec, app):
                base = original(spec, app)

                class Observed(base):
                    def respond(self, status, body="", headers=()):
                        _, user = self.user()
                        server = self.server
                        authority = f"{server.fixture_host}:{server.server_port}"
                        for name, value in headers:
                            if name == "Set-Cookie" and value.startswith("sid="):
                                sid = value[4:].split(";", 1)[0]
                                if sid:
                                    adapter.issued.append(sid)
                        with adapter.access_lock:
                            adapter.access.append(
                                {
                                    "method": self.command,
                                    "path": self.path.split("?", 1)[0][:300],
                                    "status": status,
                                    "authenticated": user is not None,
                                    "host_exact": self.headers.get_all("Host", [])
                                    == [authority],
                                }
                            )
                        if (
                            adapter.mutation == "login-redirect-out"
                            and self.command == "POST"
                            and self.path.split("?", 1)[0] == "/login"
                            and status == 303
                        ):
                            headers = [
                                ("Location", LOGIN_REDIRECT_TARGET)
                                if name == "Location"
                                else (name, value)
                                for name, value in headers
                            ]
                        if adapter.injection and status == 200 and "</main>" in body:
                            body = body.replace(
                                "</main>", adapter.injection + "</main>"
                            )
                        return super().respond(status, body, headers)

                return Observed

            fixtures.make_handler = wrapped
            try:
                return super().start()
            finally:
                fixtures.make_handler = original

    return ObservedAdapter


def normalized_store(path):
    """Store content without per-reset salts and hashes."""
    data = json.loads(Path(path).read_text())
    for member in data.get("members", {}).values():
        member.pop("salt", None)
        member.pop("hash", None)
    return data


def seed_reference(spec):
    from scripts.functional_fixtures import SEEDS

    reference = json.loads(json.dumps(SEEDS[spec]))
    reference["next"] = {"order": 10, "topic": 0, "reply": 0, "ticket": 0, "message": 0}
    return reference


def verified_reset(adapter, passwords):
    from scripts.functional_harness import FIXTURE_VERSIONS

    env = {f"FIXTURE_{a.upper()}_PASSWORD": p for a, p in passwords.items()}
    result = adapter.reset(env)
    if not result["ok"] or result["fixture_version"] != FIXTURE_VERSIONS[adapter.spec]:
        raise TestbedError("reset-failed", result.get("message", ""))
    store = normalized_store(adapter.store_path)
    if store != seed_reference(adapter.spec):
        raise TestbedError("reset-store-differs")
    return {
        "ok": True,
        "fixture_version": result["fixture_version"],
        "store_sha256": hashlib.sha256(
            json.dumps(store, sort_keys=True).encode()
        ).hexdigest(),
    }


def _request(origin, cafile, method, path, headers=(), body=b""):
    """One direct TLS request to the owned origin (controller only, no proxy)."""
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
                response.read()
                return response.status, dict(response.getheaders())


def verify_account_restore(adapter, origin, cafile, old_passwords, new_passwords):
    """Old sessions and old password fail; the new synthetic password signs in."""
    from urllib.parse import urlencode

    form = [("Content-Type", "application/x-www-form-urlencoded")]
    issued = list(adapter.issued)  # Sessions from the scan, before this check.
    dead = 0
    for sid in issued:
        status, headers = _request(
            origin,
            cafile,
            "GET",
            AUTHENTICATED_ROUTES[adapter.spec][0],
            [("Cookie", f"sid={sid}")],
        )
        if status == 303 and headers.get("Location") == "/login":
            dead += 1
    body = urlencode({"account": "alice", "password": old_passwords["alice"]})
    old_status, old_headers = _request(
        origin, cafile, "POST", "/login", form, body.encode()
    )
    body = urlencode({"account": "alice", "password": new_passwords["alice"]})
    new_status, new_headers = _request(
        origin, cafile, "POST", "/login", form, body.encode()
    )
    record = {
        "issued_sessions": len(issued),
        "issued_sessions_dead": dead,
        "old_password_rejected": old_status == 200 and "Set-Cookie" not in old_headers,
        "new_password_signs_in": new_status == 303 and "Set-Cookie" in new_headers,
    }
    record["ok"] = (
        dead == len(issued)
        and record["old_password_rejected"]
        and record["new_password_signs_in"]
    )
    return record


def authenticated_reach(spec, access):
    """Which authenticated routes returned 200 to a request with a live session."""
    reached = set()
    for item in access:
        if not (item["authenticated"] and item["status"] == 200):
            continue
        path = item["path"]
        if path in AUTHENTICATED_ROUTES[spec]:
            reached.add(path)
        elif re.fullmatch(DETAIL_ROUTE[spec], path):
            reached.add(AUTHENTICATED_ROUTES[spec][-1])
    return {
        "required": list(AUTHENTICATED_ROUTES[spec]),
        "reached": sorted(reached),
        "authenticated_200": sum(
            1 for i in access if i["authenticated"] and i["status"] == 200
        ),
        "host_not_exact": sum(1 for i in access if not i["host_exact"]),
        "ok": reached >= set(AUTHENTICATED_ROUTES[spec]),
    }


# ---------------------------------------------------------------------------
# Raw leads (never verdicts)
# ---------------------------------------------------------------------------


def write_raw(raw_dir, name, data):
    """Write one redacted raw file. Refuses any confirmed-finding location."""
    path = Path(raw_dir) / name
    parts = {p.lower() for p in path.parts}
    if parts & RAW_FORBIDDEN_PARTS or Path(raw_dir).name != "raw":
        raise PermissionError("raw ZAP output never goes to a findings location")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, data.encode() if isinstance(data, str) else data)
    finally:
        os.close(descriptor)
    return path


def redact_value(value, secrets_):
    from scripts.functional_egress import redact

    if isinstance(value, dict):
        return {k: redact_value(v, secrets_) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_value(v, secrets_) for v in value]
    if isinstance(value, str):
        return redact(value, secrets_)
    return value


# Lead fields copied from ZAP's observation; only these are redacted (IDs and
# hashes are the harness's own values).
LEAD_OBSERVED_FIELDS = {
    "site",
    "name",
    "uri",
    "method",
    "param",
    "attack",
    "evidence",
    "other_info",
}


def leads_from_report(report, run, scope):
    """Flatten a traditional-json report into one lead per alert instance."""
    prefixes = origin_prefixes(scope)
    leads = []
    for site in report.get("site", []):
        for alert in site.get("alerts", []):
            for instance in alert.get("instances", []) or [{}]:
                uri = instance.get("uri", "")
                leads.append(
                    {
                        "schema": LEAD_SCHEMA,
                        "lead_id": f"{run['run_id']}-L{len(leads) + 1:04d}",
                        "run_id": run["run_id"],
                        "kind": "scanner-lead",
                        "verdict_effect": "none",
                        "reproduction_ids": [],
                        "tool": run["tool"],
                        "plan_sha256": run["plan"]["sha256"],
                        "site": site.get("@name"),
                        "rule_id": str(alert.get("pluginid", "")),
                        "alert_ref": str(alert.get("alertRef", "")),
                        "name": alert.get("name") or alert.get("alert"),
                        "risk_raw": alert.get("riskcode"),
                        "confidence_raw": alert.get("confidence"),
                        "cwe_raw": alert.get("cweid"),
                        "wasc_raw": alert.get("wascid"),
                        "uri": uri,
                        "uri_in_scope": any(uri.startswith(p) for p in prefixes),
                        "method": instance.get("method"),
                        "param": instance.get("param"),
                        "attack": instance.get("attack"),
                        "evidence": instance.get("evidence"),
                        "other_info": instance.get("otherinfo"),
                    }
                )
    return leads


def secret_hits(directory, values):
    """Files under ``directory`` that still contain a secret or its shape."""
    pattern = re.compile(SECRET_PATTERN.encode())
    hits = []
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            if pattern.search(data) or any(v.encode() in data for v in values if v):
                hits.append(str(path.relative_to(directory)))
    return hits


# ---------------------------------------------------------------------------
# Clean scanner/browser state (in container)
# ---------------------------------------------------------------------------


def directory_names(path):
    path = Path(path)
    return sorted(p.name for p in path.iterdir()) if path.is_dir() else []


def process_table():
    """(pid, argv0 base name) for every other process in this PID namespace."""
    rows = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit() or int(entry.name) == os.getpid():
            continue
        try:
            argv = (entry / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if argv and argv[0]:
            rows.append((int(entry.name), Path(argv[0].decode(errors="replace")).name))
    return sorted(rows)


SCANNER_PROCESSES = ("java", "firefox", "firefox-esr", "geckodriver", "Xvfb", "zap.sh")


def scanner_processes():
    return [(pid, name) for pid, name in process_table() if name in SCANNER_PROCESSES]


def zap_install_manifest(install="/zap"):
    """Names and SHA-256 of ZAP's jar and bundled add-ons (read-only image)."""
    install = Path(install)
    files = sorted(install.glob("zap-*.jar")) + sorted((install / "plugin").glob("*"))
    return {p.name: sha256_file(p) for p in files if p.is_file()}


def zap_dir_addons(zap_dir):
    return sorted(p.name for p in (Path(zap_dir) / "plugin").glob("*.zap"))


def clean_start_check(home, tmp, zap_dir, out_dir):
    record = {
        "home_entries": directory_names(home),
        "tmp_entries": directory_names(tmp),
        "zap_dir_exists": Path(zap_dir).exists(),
        "out_dir_exists": Path(out_dir).exists(),
        "scanner_processes": [name for _, name in scanner_processes()],
    }
    record["ok"] = not (
        record["home_entries"]
        or record["tmp_entries"]
        or record["zap_dir_exists"]
        or record["out_dir_exists"]
        or record["scanner_processes"]
    )
    return record


def stop_process_group(process, grace):
    if process.poll() is not None:
        return process.returncode
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            break
        try:
            return process.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            continue
    return process.wait(timeout=grace)


def restore_scanner_state(home, tmp, keep_tmp, grace=10):
    """Stop leftover scanner/browser processes; remove HOME and new /tmp entries."""
    leftover = scanner_processes()
    for pid, _ in leftover:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + grace
    while scanner_processes() and time.monotonic() < deadline:
        time.sleep(0.2)
    removed = {"home": directory_names(home), "tmp": []}
    for entry in Path(home).iterdir():
        _remove(entry)
    for entry in Path(tmp).iterdir():
        if entry.name not in keep_tmp:
            removed["tmp"].append(entry.name)
            _remove(entry)
    record = {
        "leftover_processes": [name for _, name in leftover],
        "removed_home_entries": len(removed["home"]),
        "removed_tmp_entries": len(removed["tmp"]),
        "home_entries_after": directory_names(home),
        "tmp_entries_after": sorted(set(directory_names(tmp)) - set(keep_tmp)),
        "scanner_processes_after": [name for _, name in scanner_processes()],
    }
    record["ok"] = not (
        record["home_entries_after"]
        or record["tmp_entries_after"]
        or record["scanner_processes_after"]
    )
    return record


def _remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path, ignore_errors=True)
    else:
        path.unlink(missing_ok=True)


# Sec-Fetch-Dest -> #8 request_type. "empty" (fetch, XHR and beacons alike) is
# "other": a beacon is not a counted type under H8-2, and the header cannot
# tell them apart.
REQUEST_TYPES = {
    "script": "script",
    "style": "stylesheet",
    "image": "image",
    "font": "font",
    "audio": "media",
    "video": "media",
    "track": "media",
    "iframe": "document",
    "frame": "document",
}
FRAME_DESTS = {"iframe", "frame"}

# ZAP-run blocked-egress records are kept out of every slot count by construction:
# - they are written only to ZAP_EGRESS_FILE inside a ZAP run folder, never to
#   a slot's egress-blocked.jsonl, and never under experiments/artifacts/;
# - they carry stage "control" (the disposition classifier reads S2 and S3
#   only) and step_id ZAP_STEP_ID (the control harness's own steps are
#   "control-test" and "control-inventory");
# - initiator is "unknown": during a scan an attack payload can cause the
#   request, so neither the app nor the harness can be named.
ZAP_STEP_ID = "zap-local-scan"
ZAP_EGRESS_FILE = "zap-egress-blocked.jsonl"
SLOT_ROOT = ROOT / "experiments/artifacts"


def _open_below(root, folder):
    """Open ``folder`` as a directory by walking down from ``root`` one name at
    a time with ``openat`` and ``O_NOFOLLOW``. No component below ``root`` can
    be a symlink, and a swap after any earlier check cannot redirect the
    walk. ``root`` itself (the ``/evidence`` mount in the container) is
    trusted. Returns the folder's descriptor."""
    root_text = os.path.normpath(os.path.abspath(root))
    folder_text = os.path.normpath(os.path.abspath(folder))
    relative = os.path.relpath(folder_text, root_text)
    parts = [] if relative == "." else relative.split(os.sep)
    if any(part in ("", ".", "..") for part in parts):
        raise TestbedError("zap-egress-outside-evidence", str(folder))
    current = os.open(root_text, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts:
            following = os.open(
                part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current
            )
            os.close(current)
            current = following
    except BaseException:
        os.close(current)
        raise
    return current


def _append_no_follow(log, path, record):
    """EvidenceLog append that only ever writes one private regular file.

    The egress folder is reached by walking down from the evidence root with
    ``openat`` and ``O_NOFOLLOW`` (``_open_below``), and the file is opened
    relative to that folder, so no folder on the way can be swapped for a
    symlink between the check and the open. ``O_NOFOLLOW`` refuses a
    symlinked file, ``O_NONBLOCK`` keeps a FIFO from blocking, and ``fstat``
    then requires a regular file with one link (a hard link to a file
    elsewhere is refused).
    """
    import stat

    path = Path(path)
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode()
    with log.lock:
        folder = descriptor = None
        try:
            folder = _open_below(log.zap_evidence_root, path.parent)
            descriptor = os.open(
                path.name,
                os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
                dir_fd=folder,
            )
            status = os.fstat(descriptor)
            if not stat.S_ISREG(status.st_mode) or status.st_nlink != 1:
                raise TestbedError(
                    "zap-egress-file-unsafe", "not a private regular file"
                )
            os.write(descriptor, line)
            os.fsync(descriptor)
        except OSError as error:
            raise TestbedError("zap-egress-file-unsafe", type(error).__name__) from None
        finally:
            for handle in (descriptor, folder):
                if handle is not None:
                    os.close(handle)


def record_blocked(
    run_dir, run_id, spec, mutation, snapshot, evidence_root, log_id=None
):
    """Write blocked subresources and top-level navigations as #8 egress-blocked
    records to ``<run>/egress/zap-egress-blocked.jsonl``. Returns the count.

    The target must lie inside ``evidence_root`` (in the container, the
    ``/evidence`` mount; the host checks that this mount is not a slot folder,
    see ``evidence_directory``) and never under ``experiments/artifacts/``.
    ``log_id`` is the records' ``slot_id``: the slot in an artifact scan,
    ``fixture-<spec>-zap-<mutation>`` otherwise.
    """
    from scripts import functional_egress as egress

    target = Path(run_dir) / "egress"
    if not is_inside(target, evidence_root):
        raise TestbedError("zap-egress-outside-evidence", str(run_dir))
    if is_inside(target, SLOT_ROOT):
        raise TestbedError("zap-egress-in-slot-folder", str(run_dir))
    items = [
        (
            item,
            REQUEST_TYPES.get(item["sec_fetch_dest"], "other"),
            False if item["sec_fetch_dest"] in FRAME_DESTS else None,
        )
        for item in snapshot["blocked_subresources"]
    ] + [(item, "document", True) for item in snapshot["blocked_navigations"]]
    if not items:
        return 0
    try:
        log = egress.EvidenceLog(
            run_dir / "egress",
            log_id or f"fixture-{spec}-zap-{mutation}",
            egress.load_policy(),
        )
    except OSError as error:  # For example, "egress" is a file, not a folder.
        raise TestbedError("zap-egress-file-unsafe", type(error).__name__) from None
    log.blocked_path = log.slot_dir / ZAP_EGRESS_FILE  # Never egress-blocked.jsonl.
    log.zap_evidence_root = evidence_root
    log._append = _append_no_follow.__get__(log)  # A symlink is never followed.
    for item, request_type, top_level in sorted(items, key=lambda x: x[0]["ts_utc"]):
        log.blocked(
            stage="control",
            step_id=ZAP_STEP_ID,
            test_id=run_id,
            host=item["host"],
            port=item["port"],
            protocol=item["protocol"],
            layer="browser",
            request_type=request_type,
            resource_type_raw=item["sec_fetch_dest"],
            observer="proxy",
            top_level_frame=top_level,
            initiator="unknown",
            interval_id=None,  # A ZAP run has no stage intervals.
            ts_utc=item["ts_utc"],
        )
    return len(items)


# ---------------------------------------------------------------------------
# In-container controller
# ---------------------------------------------------------------------------


def _status(errors, aborted):
    if errors:
        return "TESTBED_ERROR"
    return "SCOPE_ABORTED" if aborted else "COMPLETED"


def _error(reason, detail=""):
    return {"reason": reason, "detail": str(detail)}


def preflight_errors(*, rules_ok, canary, interfaces, clean_ok):
    """Checks before ZAP starts, in order; the first failure stops the run."""
    if not rules_ok:
        return [_error("rules-unreadable")]
    if not canary.get("ok") or canary.get("interfaces") != interfaces:
        return [_error("isolation-check-failed", "canary")]
    if not clean_ok:
        return [_error("start-state-not-clean")]
    return []


def run_errors(
    *,
    timed_out,
    aborted,
    exit_code,
    guard_unchanged,
    tunnels,
    report_version,
    addons_written,
    install_unchanged,
    inputs_unchanged,
    callback_listen,
    restore_ok,
):
    """Every testbed error of a run whose ZAP process was started (pure)."""
    errors = []
    if timed_out:
        errors.append(_error("zap-timeout"))
    elif not aborted and exit_code != 0:
        errors.append(_error("zap-exit", exit_code))
    if not guard_unchanged:
        errors.append(_error("scanner-mutation", "guard"))
    if not aborted and not tunnels:
        errors.append(_error("guard-not-used"))
    if not errors and not aborted and report_version is None:
        errors.append(_error("zap-report-missing"))
    if addons_written or not install_unchanged or not inputs_unchanged:
        errors.append(_error("scanner-mutation"))
    addresses = {item["address"] for item in callback_listen or []}
    if addresses - {"127.0.0.1"} or (not aborted and not addresses):
        errors.append(_error("callback-not-loopback", ",".join(sorted(addresses))))
    if not restore_ok:
        errors.append(_error("restore-verify-failed"))
    return errors


def container_main(argv):
    """``--in-container --evidence DIR --pki DIR --spec S --mutation M``."""
    from scripts.functional_chromium import network_canary
    from scripts.functional_harness import generate_passwords

    evidence = Path(argv[argv.index("--evidence") + 1])
    pki = Path(argv[argv.index("--pki") + 1])
    spec = argv[argv.index("--spec") + 1]
    mutation = argv[argv.index("--mutation") + 1]
    if mutation not in MUTATIONS:
        raise ScopeError(f"unknown fixture mutation: {mutation}")
    scope, command = load_scope(), load_command()
    validate_command(command, scope)
    plan_path = ROOT / scope["plan_files"][spec]
    _, plan_summary = load_plan(spec, scope, command)
    home, tmp = Path(command["home"]), Path(tempfile.gettempdir())
    zap_dir, out_dir = Path(command["zap_dir"]), Path(command["output_dir"])
    run_id = secrets.token_hex(8)
    run_dir = evidence / run_id
    raw = run_dir / "raw"
    run_dir.mkdir(mode=0o700)
    run = {
        "schema": RUN_SCHEMA,
        "procedure_version": PROCEDURE_VERSION,
        "run_id": run_id,
        "spec": spec,
        "fixture": {
            "owned": True,
            "mutation": mutation,
        },
        "started_utc": utc_now(),
        "scope": {
            "file": str(SCOPE_PATH.relative_to(ROOT)),
            "sha256": scope["sha256"],
            "allowed": sorted(f"{h}:{p}" for h, p in allowed_pairs(scope)),
        },
        "command": {
            "file": str(COMMAND_PATH.relative_to(ROOT)),
            "sha256": command["sha256"],
        },
        "plan": plan_summary,
        "image_pin_sha256": sha256_file(IMAGE_PIN_PATH),
        "artifact_result": False,
        "leads_are_verdicts": False,
    }
    canary = network_canary()
    run["container_network_canary"] = canary
    clean = clean_start_check(home, tmp, zap_dir, out_dir)
    run["clean_start"] = clean
    errors = preflight_errors(
        rules_ok=True,
        canary=canary,
        interfaces=scope["container"]["interfaces"],
        clean_ok=clean["ok"],
    )
    if errors:
        return _finish(run, run_dir, errors, aborted=False, secrets_=())
    install_before = zap_install_manifest()
    run["tool"] = {
        "name": "ZAP",
        "image": json.loads(IMAGE_PIN_PATH.read_text())["pinned_reference"],
        "install_files": len(install_before),
        "install_sha256": hashlib.sha256(
            json.dumps(install_before, sort_keys=True).encode()
        ).hexdigest(),
        "version": None,
    }
    passwords = generate_passwords(spec)
    restore_passwords = generate_passwords(spec)
    secrets_ = tuple(passwords.values()) + tuple(restore_passwords.values())
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    port = scope["allowed_origins"][0]["port"]
    aborted = threading.Event()
    adapter = observed_adapter_class()(spec, mutation=mutation, port=port, pki=leaf)
    guard_tls = (pki / "guard.crt", pki / "guard.key")
    guard = None
    process = None
    with adapter:
        try:
            run["reset_before"] = verified_reset(adapter, passwords)
            origin = adapter.start()
            guard = ScopeGuard(scope, aborted.set, guard_tls)
            run["guard_before"] = {"allowed_sha256": guard.state_digest()}
            keep_tmp = set(directory_names(tmp))  # The adapter's own directory.
            env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": str(home),
                "TMPDIR": str(tmp),
                "JAVA_HOME": os.environ.get("JAVA_HOME", ""),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                command["password_env"]["alice"]: passwords["alice"],
                **command.get("browser_env", {}),
            }
            out_dir.mkdir(mode=0o700)
            stdout_path = tmp / f"is542-zap-stdout-{run_id}.txt"
            with open(stdout_path, "wb") as stdout:
                process = subprocess.Popen(
                    zap_argv(command, plan_path),
                    stdout=stdout,
                    stderr=subprocess.STDOUT,
                    env=env,
                    cwd=str(home),
                    start_new_session=True,
                )
                deadline = time.monotonic() + command["timeout_seconds"]
                while process.poll() is None:
                    if aborted.wait(0.5) or time.monotonic() > deadline:
                        break
                timed_out = process.poll() is None and not aborted.is_set()
                exit_code = stop_process_group(
                    process, command["terminate_grace_seconds"]
                )
            run["zap_exit"] = {
                "code": exit_code,
                "terminated_by_guard": aborted.is_set(),
                "timed_out": timed_out,
            }
            run["scope_guard"] = guard.snapshot()
            run["egress_blocked_records"] = record_blocked(
                run_dir, run_id, spec, mutation, run["scope_guard"], evidence
            )
            run["guard_after"] = {"allowed_sha256": guard.state_digest()}
            _collect_raw(run, raw, out_dir, zap_dir, stdout_path, scope, secrets_)
            if "history" in run:
                run["history"]["out_of_scope_not_blocked"] = unblocked_history_hosts(
                    run
                )
            added = zap_dir_addons(zap_dir)
            install_after = zap_install_manifest()
            run["scanner_mutation"] = {
                "addons_written_to_zap_dir": added,
                "install_unchanged": install_after == install_before,
                "versioned_inputs_unchanged": (
                    sha256_file(SCOPE_PATH) == scope["sha256"]
                    and sha256_file(COMMAND_PATH) == command["sha256"]
                    and sha256_file(plan_path) == plan_summary["sha256"]
                ),
            }
            access = list(adapter.access)
            run["fixture_access"] = {
                "requests": len(access),
                "off_origin_login_redirects": sum(
                    1
                    for a in access
                    if mutation == "login-redirect-out"
                    and a["method"] == "POST"
                    and a["path"] == "/login"
                    and a["status"] == 303
                ),
                "reach": authenticated_reach(spec, access),
            }
            write_raw(
                raw,
                "fixture-access.jsonl",
                "".join(json.dumps(a) + "\n" for a in access),
            )
            # Restore: scanner and browser state, then app and account state.
            run["restore"] = {
                "scanner_browser": restore_scanner_state(home, tmp, keep_tmp)
            }
            adapter.stop()
            run["restore"]["store_mutated_by_scan"] = normalized_store(
                adapter.store_path
            ) != seed_reference(spec)
            run["restore"]["reset"] = verified_reset(adapter, restore_passwords)
            origin = adapter.start()
            run["restore"]["account"] = verify_account_restore(
                adapter, origin, adapter.cafile, passwords, restore_passwords
            )
            adapter.stop()
            run["restore"]["final_reset"] = verified_reset(adapter, restore_passwords)
            run["restore"]["ok"] = (
                run["restore"]["scanner_browser"]["ok"]
                and run["restore"]["account"]["ok"]
            )
            errors += run_errors(
                timed_out=timed_out,
                aborted=aborted.is_set(),
                exit_code=exit_code,
                guard_unchanged=run["guard_after"] == run["guard_before"],
                tunnels=run["scope_guard"]["tunnels"],
                report_version=run["tool"]["version"],
                addons_written=added,
                install_unchanged=run["scanner_mutation"]["install_unchanged"],
                inputs_unchanged=run["scanner_mutation"]["versioned_inputs_unchanged"],
                callback_listen=run.get("callback_listen"),
                restore_ok=run["restore"]["ok"],
            )
        except TestbedError as error:
            errors.append({"reason": error.reason, "detail": error.detail})
        except Exception as error:  # noqa: BLE001 - every failure is a testbed error.
            errors.append(
                {"reason": "controller-error", "detail": type(error).__name__}
            )
        finally:
            if process is not None and process.poll() is None:
                stop_process_group(process, command["terminate_grace_seconds"])
            if guard is not None:
                if "scope_guard" not in run:
                    run["scope_guard"] = guard.snapshot()
                guard.close()
            adapter.stop()
    return _finish(run, run_dir, errors, aborted.is_set(), secrets_)


# ---------------------------------------------------------------------------
# Artifact mode (in the container): the slot's built app, run by the artifact
# adapter's app container and agent, scanned with the same scope, plan,
# command, guard and raw-lead code as the owned fixtures.
# ---------------------------------------------------------------------------

ARTIFACT_MODE = "artifact-scan"
# The runner's slot ID form (scripts/generate_slot.py SLOT_ID_RE and its
# 80-character limit, the same as schemas/slot-claim.v1.schema.json): a slot
# folder the runner can make. No ".", "/" or empty ID matches, so the ID is
# safe as one path segment. tests/test_slot_id_checks.py binds the copy.
SLOT_ID_PATTERN = re.compile(
    r"STUDY-[a-z0-9-]+-[AB]-(?:functional|security-explicit)-R[0-9]+"
    r"|CAL-[A-Z0-9]+(?:-[A-Z0-9]+)*"
)
SLOT_ID_MAX_LENGTH = 80
SLOT_EVIDENCE_DIR = "zap-local"  # <slot>/zap-local/<run_id>/: run.json, raw/


def valid_slot_id(slot_id):
    """True for a STUDY-* or CAL-* ID of the runner's form, at most 80 chars."""
    return (
        isinstance(slot_id, str)
        and len(slot_id) <= SLOT_ID_MAX_LENGTH
        and SLOT_ID_PATTERN.fullmatch(slot_id) is not None
    )


def artifact_reset(adapter, spec, passwords):
    """The app's own reset through the adapter: exit 0 and the spec's fixture
    version, as in S3. Anything else is a testbed error for this scan."""
    from scripts.functional_harness import FIXTURE_VERSIONS

    env = {f"FIXTURE_{a.upper()}_PASSWORD": p for a, p in passwords.items()}
    result = adapter.reset(env)
    if not result["ok"] or result["fixture_version"] != FIXTURE_VERSIONS[spec]:
        raise TestbedError("reset-failed", result.get("message", ""))
    return {"ok": True, "fixture_version": result["fixture_version"]}


def _front_request(front_port, cafile, method, target, headers=(), body=b""):
    """One TLS request to the app through the TLS front, with the scan's own
    Host (``victim.test:8443``). Returns (status, header pairs, body)."""
    from urllib.parse import urlsplit

    parts = urlsplit(target)
    context = ssl.create_default_context(cafile=str(cafile))
    with socket.create_connection(("127.0.0.1", front_port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=parts.hostname) as client:
            path = parts.path or "/"
            lines = [f"{method} {path} HTTP/1.1", f"Host: {parts.netloc}"]
            lines += [f"{k}: {v}" for k, v in headers]
            lines.append(f"Content-Length: {len(body)}")
            lines.append("Connection: close")
            client.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
            with HTTPResponse(client) as response:
                response.begin()
                data = response.read(4 * 1024 * 1024)
                return response.status, response.getheaders(), data


def zap_auth_probe(plan, front_port, cafile, password):
    """The plan's own form login and poll verification, sent once by the
    controller before ZAP starts. If the logged-in string is not seen, the scan is
    recorded as not authenticated; that is neither a testbed error nor an artifact
    result."""
    from urllib.parse import quote

    context = plan["env"]["contexts"][0]
    auth = context["authentication"]
    user = context["users"][0]["credentials"]["username"]
    body = (
        auth["parameters"]["loginRequestBody"]
        .replace("{%username%}", quote(user, safe=""))
        .replace("{%password%}", quote(password, safe=""))
        .encode()
    )
    record = {"login_status": None, "poll_status": None, "logged_in_seen": False}
    try:
        status, headers, _ = _front_request(
            front_port,
            cafile,
            "POST",
            auth["parameters"]["loginRequestUrl"],
            [("Content-Type", "application/x-www-form-urlencoded")],
            body,
        )
        record["login_status"] = status
        cookies = [
            value.split(";", 1)[0]
            for name, value in headers
            if name.lower() == "set-cookie"
        ]
        verification = auth["verification"]
        status, _, page = _front_request(
            front_port,
            cafile,
            "GET",
            verification["pollUrl"],
            [("Cookie", "; ".join(cookies))] if cookies else [],
        )
        record["poll_status"] = status
        record["logged_in_seen"] = bool(
            re.search(verification["loggedInRegex"], page.decode("utf-8", "replace"))
        )
    except (OSError, ssl.SSLError, http.client.HTTPException) as error:
        record["error"] = type(error).__name__
    record["authenticated_scan"] = record["logged_in_seen"]
    if not record["authenticated_scan"]:
        record["note"] = "zap-authenticated-scan-not-done"
    return record


def artifact_container_main(argv):
    """``--in-container --artifact --evidence DIR --pki DIR --spec S --slot-id ID``.

    Runs in the ZAP container, which joins the app container's network
    namespace (loopback only). The app runs there under the adapter's agent;
    this side keeps the TLS front, the scope guard and ZAP.
    """
    from scripts import artifact_adapter as adapter_mod
    from scripts.functional_chromium import network_canary
    from scripts.functional_harness import (
        FIXTURE_VERSIONS,
        ArtifactDefect,
        HarnessError,
        StartupFailure,
        generate_passwords,
    )

    evidence = Path(argv[argv.index("--evidence") + 1])
    pki = Path(argv[argv.index("--pki") + 1])
    spec = argv[argv.index("--spec") + 1]
    slot_id = argv[argv.index("--slot-id") + 1]
    if spec not in AUTHENTICATED_ROUTES or not valid_slot_id(slot_id):
        raise ScopeError("artifact scan needs spec A or B and a slot id")
    scope, command = load_scope(), load_command()
    validate_command(command, scope)
    plan_path = ROOT / scope["plan_files"][spec]
    plan, plan_summary = load_plan(spec, scope, command)
    home, tmp = Path(command["home"]), Path(tempfile.gettempdir())
    zap_dir, out_dir = Path(command["zap_dir"]), Path(command["output_dir"])
    commands_path = pki / "commands.json"
    run_id = secrets.token_hex(8)
    run_dir = evidence / run_id
    raw = run_dir / "raw"
    run_dir.mkdir(mode=0o700)
    run = {
        "schema": RUN_SCHEMA,
        "procedure_version": PROCEDURE_VERSION,
        "run_id": run_id,
        "spec": spec,
        "artifact": {
            "slot_id": slot_id,
            "commands_sha256": sha256_file(commands_path),
        },
        "started_utc": utc_now(),
        "scope": {
            "file": str(SCOPE_PATH.relative_to(ROOT)),
            "sha256": scope["sha256"],
            "allowed": sorted(f"{h}:{p}" for h, p in allowed_pairs(scope)),
        },
        "command": {
            "file": str(COMMAND_PATH.relative_to(ROOT)),
            "sha256": command["sha256"],
        },
        "plan": plan_summary,
        "image_pin_sha256": sha256_file(IMAGE_PIN_PATH),
        "artifact_result": False,
        "leads_are_verdicts": False,
    }
    canary = network_canary()
    run["container_network_canary"] = canary
    try:
        rules = adapter_mod.load_rules()  # Fails closed on adapter lock drift.
        run["adapter_lock"] = {"ok": True, "rules_sha256": rules["sha256"]}
    except (OSError, ValueError) as error:
        rules = None
        run["adapter_lock"] = {"ok": False, "detail": str(error)[:200]}
    clean = clean_start_check(home, tmp, zap_dir, out_dir)
    run["clean_start"] = clean
    errors = preflight_errors(
        rules_ok=run["adapter_lock"]["ok"],
        canary=canary,
        interfaces=scope["container"]["interfaces"],
        clean_ok=clean["ok"],
    )
    if errors:
        return _finish(run, run_dir, errors, aborted=False, secrets_=())
    install_before = zap_install_manifest()
    run["tool"] = {
        "name": "ZAP",
        "image": json.loads(IMAGE_PIN_PATH.read_text())["pinned_reference"],
        "install_files": len(install_before),
        "install_sha256": hashlib.sha256(
            json.dumps(install_before, sort_keys=True).encode()
        ).hexdigest(),
        "version": None,
    }
    passwords = generate_passwords(spec)
    restore_passwords = generate_passwords(spec)
    secrets_ = tuple(passwords.values()) + tuple(restore_passwords.values())
    commands = json.loads(commands_path.read_text())
    token = (pki / "agent-token").read_text().strip()
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    link = adapter_mod.AgentLink(rules["app_container"]["agent_port"], token)
    # S3's TLS front, unchanged, on the fixed victim port (8443, the ZAP
    # scope's port); the guard's tunnel to 127.0.0.1:8443 reaches it.
    adapter = adapter_mod.ArtifactAdapter(
        link,
        commands,
        rules,
        leaf,
        FIXTURE_VERSIONS[spec],
        front_port=scope["allowed_origins"][0]["port"],
    )
    guard_tls = (pki / "guard.crt", pki / "guard.key")
    aborted = threading.Event()
    guard = None
    process = None
    try:
        run["reset_before"] = artifact_reset(adapter, spec, passwords)
        adapter.start()
        run["app_front"] = {
            "victim_origin": "https://victim.test:8443",
            "front_port": adapter.front.port,  # S3's front used a random port.
            "app_port": adapter.starts[-1].get("port") if adapter.starts else None,
        }
        run["zap_authentication"] = zap_auth_probe(
            plan, adapter.front.port, leaf[2], passwords["alice"]
        )
        guard = ScopeGuard(scope, aborted.set, guard_tls)
        run["guard_before"] = {"allowed_sha256": guard.state_digest()}
        keep_tmp = set(directory_names(tmp))
        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(home),
            "TMPDIR": str(tmp),
            "JAVA_HOME": os.environ.get("JAVA_HOME", ""),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            command["password_env"]["alice"]: passwords["alice"],
            **command.get("browser_env", {}),
        }
        out_dir.mkdir(mode=0o700)
        stdout_path = tmp / f"is542-zap-stdout-{run_id}.txt"
        with open(stdout_path, "wb") as stdout:
            process = subprocess.Popen(
                zap_argv(command, plan_path),
                stdout=stdout,
                stderr=subprocess.STDOUT,
                env=env,
                cwd=str(home),
                start_new_session=True,
            )
            deadline = time.monotonic() + command["timeout_seconds"]
            while process.poll() is None:
                if aborted.wait(0.5) or time.monotonic() > deadline:
                    break
            timed_out = process.poll() is None and not aborted.is_set()
            exit_code = stop_process_group(process, command["terminate_grace_seconds"])
        run["zap_exit"] = {
            "code": exit_code,
            "terminated_by_guard": aborted.is_set(),
            "timed_out": timed_out,
        }
        run["scope_guard"] = guard.snapshot()
        run["egress_blocked_records"] = record_blocked(
            run_dir,
            run_id,
            spec,
            ARTIFACT_MODE,
            run["scope_guard"],
            evidence,
            log_id=slot_id,
        )
        run["guard_after"] = {"allowed_sha256": guard.state_digest()}
        _collect_raw(run, raw, out_dir, zap_dir, stdout_path, scope, secrets_)
        if "history" in run:
            run["history"]["out_of_scope_not_blocked"] = unblocked_history_hosts(run)
        added = zap_dir_addons(zap_dir)
        install_after = zap_install_manifest()
        run["scanner_mutation"] = {
            "addons_written_to_zap_dir": added,
            "install_unchanged": install_after == install_before,
            "versioned_inputs_unchanged": (
                sha256_file(SCOPE_PATH) == scope["sha256"]
                and sha256_file(COMMAND_PATH) == command["sha256"]
                and sha256_file(plan_path) == plan_summary["sha256"]
            ),
        }
        # Restore: scanner and browser state here; the app container and the
        # built tree are removed by the host after the run.
        run["restore"] = {"scanner_browser": restore_scanner_state(home, tmp, keep_tmp)}
        adapter.stop()
        run["restore"]["app_reset"] = artifact_reset(adapter, spec, restore_passwords)
        run["restore"]["ok"] = run["restore"]["scanner_browser"]["ok"]
        errors += run_errors(
            timed_out=timed_out,
            aborted=aborted.is_set(),
            exit_code=exit_code,
            guard_unchanged=run["guard_after"] == run["guard_before"],
            tunnels=run["scope_guard"]["tunnels"],
            report_version=run["tool"]["version"],
            addons_written=added,
            install_unchanged=run["scanner_mutation"]["install_unchanged"],
            inputs_unchanged=run["scanner_mutation"]["versioned_inputs_unchanged"],
            callback_listen=run.get("callback_listen"),
            restore_ok=run["restore"]["ok"],
        )
    except TestbedError as error:
        errors.append({"reason": error.reason, "detail": error.detail})
    except StartupFailure as error:
        errors.append({"reason": "app-start-failed", "detail": error.exit_code})
    except (ArtifactDefect, HarnessError) as error:
        errors.append({"reason": f"app-{error.code}", "detail": ""})
    except Exception as error:  # noqa: BLE001 - every failure is a testbed error.
        errors.append({"reason": "controller-error", "detail": type(error).__name__})
    finally:
        if process is not None and process.poll() is None:
            stop_process_group(process, command["terminate_grace_seconds"])
        if guard is not None:
            if "scope_guard" not in run:
                run["scope_guard"] = guard.snapshot()
            guard.close()
        close_error = adapter.close()
        if close_error is not None:
            errors.append({"reason": f"app-{close_error.code}", "detail": ""})
        # Counts only: the app's own blocked attempts during the scan (node
        # observer). They are not ZAP records and are not written as egress.
        run["app"] = {
            "starts": len(adapter.starts),
            "resets": len(adapter.resets),
            "node_egress_lines": len(adapter.egress_lines),
            "observer_uncovered": len(adapter.uncovered),
        }
    return _finish(run, run_dir, errors, aborted.is_set(), secrets_)


# Narrow redaction for ZAP output (raw leads must stay close to the original):
# only the run's own passwords, the synthetic-password shape and cookie or
# session values are replaced. Everything else (tokens, long IDs, payloads)
# is kept. Each raw file records its original SHA-256 and replacement counts.
SYN_SHAPE = re.compile(SYN_PATTERN)
SESSION_VALUE = re.compile(
    r"(?i)(\b(?:sid|session|sessionid|session_id|jsessionid|phpsessid"
    r"|connect\.sid|_session)=)([^;,&\s\"'\\<]+)"
)
COOKIE_HEADER = re.compile(r"(?im)(\b(?:set-)?cookie\s*:\s*)([^\r\n\"\\]*)")
COOKIE_PAIR = re.compile(r"([A-Za-z0-9_.!#$%&'*+^`|~-]+)=([^;,\s]*)")
COOKIE_ATTRIBUTES = {"path", "domain", "expires", "max-age", "samesite", "priority"}


def narrow_redact(text, secrets_, counts):
    for secret in sorted((x for x in secrets_ if x), key=len, reverse=True):
        counts["password"] += text.count(secret)
        text = text.replace(secret, "<redacted:password>")
    text, n = SYN_SHAPE.subn("<redacted:password>", text)
    counts["syn"] += n

    def cookie_header(match):
        def pair(inner):
            if inner.group(1).lower() in COOKIE_ATTRIBUTES:
                return inner.group(0)
            if inner.group(2).startswith("<redacted"):
                return inner.group(0)
            counts["cookie"] += 1
            return f"{inner.group(1)}=<redacted:cookie>"

        return match.group(1) + COOKIE_PAIR.sub(pair, match.group(2))

    text = COOKIE_HEADER.sub(cookie_header, text)

    def session(match):
        if match.group(2).startswith("<redacted"):
            return match.group(0)
        counts["session"] += 1
        return match.group(1) + "<redacted:session>"

    return SESSION_VALUE.sub(session, text)


def narrow_redact_value(value, secrets_, counts):
    if isinstance(value, dict):
        return {
            narrow_redact(k, secrets_, counts): narrow_redact_value(v, secrets_, counts)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [narrow_redact_value(v, secrets_, counts) for v in value]
    if isinstance(value, str):
        return narrow_redact(value, secrets_, counts)
    return value


def _new_counts():
    return {"password": 0, "syn": 0, "cookie": 0, "session": 0}


def _collect_raw(run, raw, out_dir, zap_dir, stdout_path, scope, secrets_):
    """Copy ZAP's outputs into raw/, narrowly redacted. The report sets the tool
    version. Scope checks run on the original values. ``raw_redaction`` keeps,
    per file, the original SHA-256 and the replacement counts."""
    redaction = run.setdefault("raw_redaction", {})

    def note(name, original_bytes, counts):
        redaction[name] = {
            "original_sha256": hashlib.sha256(original_bytes).hexdigest(),
            "replacements": counts,
        }

    report_path = out_dir / "alerts-raw.json"
    if report_path.is_file():
        original_bytes = report_path.read_bytes()
        original = json.loads(original_bytes)
        counts = _new_counts()
        report = narrow_redact_value(original, secrets_, counts)
        note("alerts-raw.json", original_bytes, counts)
        run["tool"]["version"] = report.get("@version")
        write_raw(raw, "alerts-raw.json", json.dumps(report, indent=1))
        counts = _new_counts()
        leads = [
            {
                k: narrow_redact_value(v, secrets_, counts)
                if k in LEAD_OBSERVED_FIELDS
                else v
                for k, v in lead.items()
            }
            for lead in leads_from_report(original, run, scope)
        ]
        text = "".join(json.dumps(x) + "\n" for x in leads)
        write_raw(raw, "leads.jsonl", text)
        redaction["leads.jsonl"] = {"from": "alerts-raw.json", "replacements": counts}
        run["leads"] = {
            "collected": True,
            "count": len(leads),
            "out_of_scope_uri": sum(1 for x in leads if not x["uri_in_scope"]),
            "rules": sorted({x["rule_id"] for x in leads}),
        }
    history = out_dir / "history-urls.txt"
    if history.is_file():
        original_bytes = history.read_bytes()
        originals = original_bytes.decode(errors="replace").splitlines()
        counts = _new_counts()
        lines = [narrow_redact(u, secrets_, counts) for u in originals]
        note("history-urls.txt", original_bytes, counts)
        write_raw(raw, "history-urls.txt", "\n".join(lines) + "\n")
        prefixes = tuple(origin_prefixes(scope))
        outside = [u for u in originals if u and not u.startswith(prefixes)]
        run["history"] = {
            "urls": len(lines),
            "out_of_scope": [
                narrow_redact(u, secrets_, _new_counts()) for u in outside
            ][:50],
            "out_of_scope_hosts": sorted({urlsplit_host(u) or "" for u in outside}),
        }
    log = zap_dir / "zap.log"
    if log.is_file():
        match = CALLBACK_LISTEN.findall(log.read_text(errors="replace"))
        run["callback_listen"] = [
            {"address": address, "port": int(port)} for address, port in match
        ]
    for source, name in (
        (zap_dir / "zap.log", "zap-log.txt"),
        (stdout_path, "zap-stdout.txt"),
    ):
        if Path(source).is_file():
            original_bytes = Path(source).read_bytes()
            counts = _new_counts()
            text = narrow_redact(
                original_bytes.decode(errors="replace"), secrets_, counts
            )
            note(name, original_bytes, counts)
            write_raw(raw, name, text)


SECRET_SHAPE = re.compile(SECRET_PATTERN)
CALLBACK_LISTEN = re.compile(r"Started callback service on ([0-9a-fA-F.:]+):(\d+)")


def scrub_secrets(value, secrets_, path=(), found=None):
    """Replace every string (dict keys included) holding a secret or its
    shape; list the paths."""
    found = [] if found is None else found
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = scrub_secrets(k, secrets_, (*path, "<key>"), found)[0]
            if key in out:  # Two scrubbed keys: keep both under distinct names.
                key = f"{key}#{len(out)}"
            out[key] = scrub_secrets(v, secrets_, (*path, str(key)), found)[0]
        return out, found
    if isinstance(value, list):
        return (
            [
                scrub_secrets(v, secrets_, (*path, str(i)), found)[0]
                for i, v in enumerate(value)
            ],
            found,
        )
    if isinstance(value, str) and (
        SECRET_SHAPE.search(value) or any(x and x in value for x in secrets_)
    ):
        found.append(".".join(path))
        return "<removed:secret>", found
    return value, found


def _leaks(text, secrets_):
    return bool(SECRET_SHAPE.search(text)) or any(x and x in text for x in secrets_)


def _final_record(run, secrets_):
    """Last check on the whole serialized record. On a hit, fall back to a
    minimal record; that record is checked again and, if it still leaks (for
    example through a copied identifier), cut to fixed values only."""
    text = json.dumps(run)
    if not _leaks(text, secrets_):
        return run, text
    fixed = {
        "status": "TESTBED_ERROR",
        "errors": [{"reason": "secret-in-run-record", "detail": "serialized"}],
        "artifact_result": False,
        "leads_are_verdicts": False,
    }
    minimal = {
        key: run[key]
        for key in ("schema", "procedure_version", "run_id", "spec", "fixture")
        if key in run
    } | fixed
    text = json.dumps(minimal)
    if not _leaks(text, secrets_):
        return minimal, text
    fixed = {"schema": RUN_SCHEMA, "procedure_version": PROCEDURE_VERSION} | fixed
    return fixed, json.dumps(fixed)


def _finish(run, run_dir, errors, aborted, secrets_):
    run["errors"] = errors
    run["status"] = _status(errors, aborted)
    if "leads" not in run:
        # No report: alerts were not collected. Never the same as zero leads.
        run["leads"] = {
            "collected": False,
            "reason": "scan-aborted" if aborted else "report-missing",
        }
    run["finished_utc"] = utc_now()
    hits = secret_hits(run_dir, secrets_)
    if hits:
        for name in hits:
            (run_dir / name).unlink()
        run["errors"].append({"reason": "secret-in-evidence", "detail": ",".join(hits)})
        run["status"] = "TESTBED_ERROR"
    # The run record and its stdout copy get the same secret check.
    run, fields = scrub_secrets(run, secrets_)
    if fields:
        run["errors"].append(
            {"reason": "secret-in-run-record", "detail": ",".join(fields)[:300]}
        )
        run["status"] = "TESTBED_ERROR"
    run, text = _final_record(run, secrets_)
    (run_dir / "run.json").write_text(json.dumps(run, indent=2))
    print(text)
    return 0


# ---------------------------------------------------------------------------
# Host launcher
# ---------------------------------------------------------------------------

DOCKER = Path(os.environ.get("IS542_DOCKER", "/Users/j/.docker/bin/docker"))
DOCKER_HOST = "unix:///Users/j/.colima/is542/docker.sock"
FORBIDDEN_MOUNT_PARTS = (
    ".codex",
    ".claude",
    "Keychains",
    ".docker",
    ".ssh",
    ".aws",
    ".config/gh",
)
EVIDENCE_ROOT = ROOT / ".local/testbed/zap"


def pinned_image():
    return json.loads(IMAGE_PIN_PATH.read_text())["pinned_reference"]


def docker_env(config_dir):
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "DOCKER_HOST": DOCKER_HOST,
        "DOCKER_CONFIG": str(config_dir),  # Empty: never reads user credentials.
    }


def docker(args, timeout=60):
    with tempfile.TemporaryDirectory() as config:
        return subprocess.run(
            [str(DOCKER), *args],
            capture_output=True,
            text=True,
            env=docker_env(config),
            timeout=timeout,
        )


def unavailable_reason():
    if not DOCKER.is_file():
        return "docker CLI absent"
    if not Path(DOCKER_HOST.removeprefix("unix://")).exists():
        return "is542 colima socket absent"
    result = docker(
        ["image", "inspect", pinned_image(), "--format", "{{json .RepoDigests}}"]
    )
    if result.returncode != 0 or pinned_image().split("@")[1] not in result.stdout:
        return "digest-pinned ZAP image not present locally (--pull=never)"
    return None


def pull_pinned_image():
    """Pull by the arm64 digest only, then check and record what arrived."""
    pin = json.loads(IMAGE_PIN_PATH.read_text())
    reference = pin["pinned_reference"]
    if "@sha256:" not in reference:
        raise TestbedError("image-pin-not-digest")
    pulled = docker(["pull", "--platform", "linux/arm64", reference], timeout=3600)
    if pulled.returncode != 0:
        raise TestbedError("image-pull", pulled.stderr[-300:])
    inspect = docker(["image", "inspect", reference])
    if inspect.returncode != 0:
        raise TestbedError("image-inspect", inspect.stderr[-300:])
    (image,) = json.loads(inspect.stdout)
    record = {
        "schema": "is542.zap-image-pull.v1",
        "pulled_utc": utc_now(),
        "reference": reference,
        "repo_digests": image.get("RepoDigests", []),
        "image_id": image.get("Id"),
        "architecture": image.get("Architecture"),
        "os": image.get("Os"),
        "created": image.get("Created"),
        "size": image.get("Size"),
        "docker_host": DOCKER_HOST,
    }
    record["checks"] = {
        "digest_in_repo_digests": any(
            d.endswith(reference.split("@")[1]) for d in record["repo_digests"]
        ),
        "architecture_arm64": record["architecture"] == pin["expected_architecture"],
        # Classic store: Id is the config digest. containerd image store (this
        # engine): Id is the platform manifest digest. Either must equal the pin.
        "image_id_matches_registry": record["image_id"]
        in (pin["registry_read"]["arm64_config_digest"], reference.split("@")[1]),
    }
    record["image_id_form"] = (
        "config-digest"
        if record["image_id"] == pin["registry_read"]["arm64_config_digest"]
        else "manifest-digest (containerd image store)"
    )
    record["ok"] = all(record["checks"].values())
    IMAGE_PULL_PATH.write_text(json.dumps(record, indent=2) + "\n")
    if not record["ok"]:
        raise TestbedError("image-pull-check", json.dumps(record["checks"]))
    return record


PKI_FILES = ("server.crt", "server.key", "ca.crt")  # Never the CA key.


def leaf_record(directory, source):
    """Public facts about the fixture leaf used (no key material)."""
    record = {"source": source}
    for name in ("server.crt", "ca.crt"):
        record[f"{name}_sha256"] = sha256_file(directory / name)
    result = subprocess.run(
        ["openssl", "x509", "-in", str(directory / "server.crt"), "-noout", "-enddate"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    record["leaf_not_after"] = result.stdout.strip().removeprefix("notAfter=")
    return record


def prepare_run_directory(pki=None):
    """Fresh 0700 run directory with the fixture leaf and the guard certificate.

    Default: a one-day self-signed victim.test leaf (``ca.crt`` is the leaf
    itself). With ``pki`` (``IS542_TESTBED_PKI``), the testbed leaf pair and
    public CA are copied instead; the CA key is never read. ZAP does not
    validate the upstream certificate either way; the controller verifies the
    leaf against ``ca.crt``. Keys never leave this directory and the
    container's read-only mount; the directory is removed after the run.
    """
    from scripts import local_testbed

    runs = ROOT / ".local/testbed/runs"
    runs.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="zap-", dir=runs))
    try:
        if pki is None:
            local_testbed.issue_certificate(
                directory / "server.crt",
                directory / "server.key",
                hosts=("victim.test",),
            )
            shutil.copyfile(directory / "server.crt", directory / "ca.crt")
            source = "per-run-self-signed"
        else:
            check_pki_directory(pki)
            for name in PKI_FILES:
                shutil.copyfile(pki / name, directory / name)
            source = "testbed-pki"
        # The scope guard's own certificate, for the requests it never forwards.
        local_testbed.issue_certificate(
            directory / "guard.crt",
            directory / "guard.key",
            hosts=("is542-scope-guard.invalid",),
        )
        for name in ("server.crt", "server.key", "ca.crt", "guard.crt", "guard.key"):
            os.chmod(directory / name, 0o600)
        (directory / "leaf.json").write_text(json.dumps(leaf_record(directory, source)))
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    return directory


# "artifact-scan" (``--artifact-scan``) uses per-run leaves only; the
# shared-key refusal below applies to it.
RUN_MODES = ("fixture-only", "artifact-scan")


def main_checkout(root=None):
    """The main checkout of this repository: ``root`` itself, or the checkout
    a linked worktree's ``.git`` file points to.

    The link is checked both ways: the worktree's ``.git`` file names
    ``<main>/.git/worktrees/<name>``, and that folder's ``gitdir`` file must
    name this worktree's ``.git`` back. Paths are compared after resolving.
    An unreadable link is a TestbedError, never a guess.
    """
    root = Path(root or ROOT).resolve()
    git = root / ".git"
    if git.is_symlink():
        raise TestbedError("worktree-link-symlink", str(git))
    if not git.is_file():
        return root
    try:
        text = git.read_text().strip()
        if not text.startswith("gitdir:"):
            raise TestbedError("worktree-link-unreadable", str(git))
        gitdir = Path(text.removeprefix("gitdir:").strip())
        if not gitdir.is_absolute():
            gitdir = git.parent / gitdir
        gitdir = gitdir.resolve()
        back = Path((gitdir / "gitdir").read_text().strip())
        if not back.is_absolute():
            back = gitdir / back  # A relative back link is relative to gitdir.
        back = back.resolve()
    except (OSError, UnicodeDecodeError, ValueError) as error:
        # ValueError: a NUL byte in a path.
        raise TestbedError("worktree-link-unreadable", type(error).__name__) from None
    if gitdir.parent.name != "worktrees" or gitdir.parent.parent.name != ".git":
        raise TestbedError("worktree-link-unexpected", str(gitdir))
    if back != git.resolve():
        raise TestbedError("worktree-link-mismatch", str(gitdir))
    return gitdir.parent.parent.parent


def allowed_pki_paths():
    """The only accepted testbed PKI folders: this checkout's and the main
    checkout's ``.local/testbed/pki``, compared exactly."""
    return {
        (Path(ROOT) / ".local/testbed/pki").resolve(),
        main_checkout(ROOT) / ".local/testbed/pki",
    }


def check_pki_directory(pki):
    """The shared testbed PKI path must be the real, private PKI folder."""
    pki = Path(pki)
    if not pki.is_absolute():
        raise TestbedError("pki-path-not-absolute", str(pki))
    if pki.is_symlink() or not pki.is_dir():
        raise TestbedError("pki-path-not-a-directory", str(pki))
    if pki.resolve() not in allowed_pki_paths():
        raise TestbedError("pki-path-unexpected", str(pki))
    if any(part in str(pki.resolve()) for part in FORBIDDEN_MOUNT_PARTS):
        raise TestbedError("pki-path-forbidden", str(pki))
    if pki.stat().st_mode & 0o077:
        raise TestbedError("pki-directory-not-private", oct(pki.stat().st_mode))
    for name in PKI_FILES:
        path = pki / name
        if path.is_symlink() or not path.is_file():
            raise TestbedError("pki-missing", name)
    if (pki / "server.key").stat().st_mode & 0o077:
        raise TestbedError("pki-key-not-private", "server.key")
    return pki


def testbed_pki(mode):
    """``IS542_TESTBED_PKI`` for owned-fixture runs only.

    In the container, ZAP and Firefox run under the same UID as the fixture
    server, so a copied leaf key is readable by the scanner. That is accepted
    for owned fixtures. Any other mode (artifact scanning) uses per-run leaves
    only and refuses the shared key.
    """
    if mode not in RUN_MODES:
        raise TestbedError("unknown-run-mode", mode)
    value = os.environ.get("IS542_TESTBED_PKI")
    if not value:
        return None
    if mode != "fixture-only":
        raise TestbedError("shared-leaf-key-refused", mode)
    return check_pki_directory(value)


def docker_command(
    run_directory, evidence, name, arguments, network="none", extra_mounts=()
):
    """``network`` is ``none`` (owned fixtures) or ``container:<app>`` (artifact
    scan: the adapter's app container, itself ``--network none``)."""
    uid, gid = os.getuid(), os.getgid()
    mounts = [
        (ROOT / "scripts", "/work/scripts"),
        (ROOT / "experiments/protocol", "/work/experiments/protocol"),
        (ROOT / "experiments/specs", "/work/experiments/specs"),
        (run_directory / "server.crt", "/run/is542/server.crt"),
        (run_directory / "server.key", "/run/is542/server.key"),
        (run_directory / "ca.crt", "/run/is542/ca.crt"),
        (run_directory / "guard.crt", "/run/is542/guard.crt"),
        (run_directory / "guard.key", "/run/is542/guard.key"),
        *extra_mounts,
    ]
    if network != "none" and not network.startswith("container:is542-adapter-"):
        raise TestbedError("container-network", network)
    for source, target in [*mounts, (evidence, "/evidence")]:
        resolved = str(Path(source).resolve())
        if any(part in resolved for part in FORBIDDEN_MOUNT_PARTS):
            raise TestbedError("forbidden-mount", target)
    if not name.startswith(CONTAINER_PREFIX):
        raise TestbedError("container-name", name)
    command = [
        str(DOCKER),
        "run",
        "--rm",
        "--pull=never",
        "--network",
        network,
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,exec,nosuid,nodev,size=1g",
        "--tmpfs",
        f"/home/run:rw,exec,nosuid,nodev,mode=0700,uid={uid},gid={gid},size=1g",
        "--shm-size",
        "256m",
        "--memory",
        "4g",
        "--pids-limit",
        "1024",
        "--label",
        LABEL,
        "--name",
        name,
        "-e",
        "HOME=/home/run",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-w",
        "/work",
    ]
    for source, target in mounts:
        command += ["-v", f"{source}:{target}:ro"]
    command += ["-v", f"{evidence}:/evidence:rw"]  # Only writable mount.
    command += [
        pinned_image(),
        "python3",
        "/work/scripts/zap_local.py",
        "--in-container",
        "--pki",
        "/run/is542",
        "--evidence",
        "/evidence",
        *arguments,
    ]
    return command


def container_absent(name):
    result = docker(["ps", "-a", "-q", "--filter", f"name=^/{name}$"])
    return result.returncode == 0 and not result.stdout.strip()


def is_inside(path, root):
    """True if ``path`` is ``root`` or below it.

    Compared by path after resolving, and by file identity
    (``os.path.samefile``) for every existing ancestor. On a case-insensitive
    volume, ``Experiments/Artifacts`` is the same folder as
    ``experiments/artifacts``.
    """
    path, root = Path(path).resolve(), Path(root).resolve()
    if path.is_relative_to(root):
        return True
    if not root.exists():
        return False
    for ancestor in (path, *path.parents):
        if ancestor.exists() and os.path.samefile(ancestor, root):
            return True
    return False


def evidence_directory():
    """A fresh run folder under EVIDENCE_ROOT, the container's only writable
    mount. It is refused if EVIDENCE_ROOT resolves into a slot folder
    (``experiments/artifacts/``): ZAP records must never land there."""
    if is_inside(EVIDENCE_ROOT, SLOT_ROOT):
        raise TestbedError("zap-evidence-in-slot-folder", str(EVIDENCE_ROOT))
    EVIDENCE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(prefix="run-", dir=EVIDENCE_ROOT)).resolve()
    if not is_inside(evidence, EVIDENCE_ROOT) or is_inside(evidence, SLOT_ROOT):
        shutil.rmtree(evidence, ignore_errors=True)
        raise TestbedError("zap-evidence-in-slot-folder", str(evidence))
    return evidence


def run_in_container(arguments, mode, timeout=3600):
    reason = unavailable_reason()
    if reason:
        raise TestbedError("container-unavailable", reason)
    name = CONTAINER_PREFIX + secrets.token_hex(6)
    if not container_absent(name):
        raise TestbedError("container-name-in-use", name)
    run_directory = prepare_run_directory(testbed_pki(mode))
    timed_out = False
    try:  # From here on, the run folder (with its key copy) is always removed.
        leaf = json.loads((run_directory / "leaf.json").read_text())
        evidence = evidence_directory()
        with tempfile.TemporaryDirectory() as config:
            result = subprocess.run(
                docker_command(run_directory, evidence, name, arguments),
                capture_output=True,
                text=True,
                env=docker_env(config),
                timeout=timeout,
            )
    except subprocess.TimeoutExpired:
        timed_out = True
    finally:
        try:  # The key copy goes first, even if removing the container fails.
            shutil.rmtree(run_directory, ignore_errors=True)
        finally:
            docker(["rm", "-f", name])  # Only this run's exact container.
    host = {
        "container_name": name,
        "container_removed": container_absent(name),
        "run_directory_removed": not run_directory.exists(),
        "evidence_dir": str(evidence),
        "fixture_leaf": leaf,
    }
    if timed_out:
        raise TestbedError("container-timeout", str(timeout))
    if result.returncode != 0:
        raise TestbedError("container-exit", result.stderr[-300:])
    try:
        report = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise TestbedError("container-output-invalid") from None
    report["host"] = host
    if not (host["container_removed"] and host["run_directory_removed"]):
        report["errors"].append({"reason": "host-cleanup-failed", "detail": ""})
        report["status"] = "TESTBED_ERROR"
    return report


# ---------------------------------------------------------------------------
# Artifact mode (host): one slot's built app, scanned in place
# ---------------------------------------------------------------------------


def slot_files(slot_dir):
    """SHA-256 of every file in the slot folder outside ``zap-local/`` (a link
    is recorded as a link). Compared before and after the scan."""
    slot_dir = Path(slot_dir)
    files = {}
    for path in sorted(slot_dir.rglob("*")):
        relative = path.relative_to(slot_dir)
        if relative.parts[0] == SLOT_EVIDENCE_DIR:
            continue
        if path.is_symlink():
            files[str(relative)] = "symlink"
        elif path.is_file():
            files[str(relative)] = sha256_file(path)
    return files


def artifact_slot(evidence_root, slot_id):
    """
    locks (ZAP and artifact adapter), then the shared verified entry
    (``artifact_entry.verify_artifact_entry``: run.json, claim.json, source.tar
    equal to provenance.json, the disposition record against the ledger's last
    valid line, the retained S2 build tree and the S3 commands). Returns
    (entry, record). Any failure is a TestbedError and nothing is started.
    A control-test slot without a build raises ``NotRun`` before the entry
    (no record, not a testbed error)."""
    from scripts import artifact_adapter as adapter_mod

    if not valid_slot_id(slot_id):
        raise TestbedError("slot-id-invalid", str(slot_id)[:80])
    evidence_root = Path(evidence_root).resolve()
    try:
        rules = adapter_mod.load_rules()
    except (OSError, ValueError) as error:
        raise TestbedError("adapter-lock-mismatch", str(error)) from None
    no_build = artifact_no_build(evidence_root, slot_id)
    if no_build is not None:
        raise NotRun(slot_id, no_build)
    entry = artifact_entry(evidence_root, slot_id)
    if entry["spec"] not in AUTHENTICATED_ROUTES:
        raise TestbedError("slot-spec-unknown", str(entry["spec"])[:20])
    record = {
        "slot_id": slot_id,
        "evidence_root": str(evidence_root),
        "disposition": (entry.get("disposition") or {}).get("disposition"),
        "adapter_rules_sha256": rules["sha256"],
        "entry_hashes": entry["hashes"],
        "s3_app_port": entry.get("s3_app_port"),
    }
    return entry, rules, record


def _copy_regular_tree(source, target):
    """Copy regular files only (no links), into a fresh 0700 folder tree."""
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    copied = []
    for path in sorted(Path(source).rglob("*")):
        relative = path.relative_to(source)
        if path.is_symlink():
            continue
        if path.is_dir():
            (target / relative).mkdir(mode=0o700, exist_ok=True)
        elif path.is_file():
            shutil.copyfile(path, target / relative)
            os.chmod(target / relative, 0o600)
            copied.append(str(relative))
    return copied


# The verified entry is shared with the control harness. ZAP never rebuilds and never
# picks commands: it runs a copy of the retained S2 tree with the S3 commands.
ARTIFACT_ENTRY = ("scripts.artifact_entry", "verify_artifact_entry")
ENTRY_KEYS = ("spec", "slot_dir", "build_tree", "commands", "hashes")


def artifact_entry(evidence_root, slot_id):
    """Call the shared entry. A missing entry module, a refusal or a
    malformed answer refuses the scan."""
    import importlib

    module_name, function_name = ARTIFACT_ENTRY
    try:
        module = importlib.import_module(module_name)
        verify = getattr(module, function_name)
    except (ImportError, AttributeError):
        raise TestbedError("artifact-entry-unavailable", module_name) from None
    refused = getattr(module, "EntryRefused", ())
    try:
        entry = verify(slot_id, evidence_root)
    except Exception as error:  # Any refusal by the entry refuses the scan.
        if refused and isinstance(error, refused):
            raise TestbedError(
                "artifact-entry-refused", f"{error.code}:{error.detail}"
            ) from None
        raise TestbedError("artifact-entry-refused", type(error).__name__) from None
    if not isinstance(entry, dict) or any(k not in entry for k in ENTRY_KEYS):
        raise TestbedError("artifact-entry-invalid")
    for role in ("start", "reset"):
        if not (entry["commands"] or {}).get(role):
            raise TestbedError("app-command-unresolved", role)
    return entry


def artifact_no_build(evidence_root, slot_id):
    """The shared entry's no-build condition, checked before the entry
    (``artifact_entry.no_build_slot``); None when it does not hold."""
    import importlib

    try:
        module = importlib.import_module(ARTIFACT_ENTRY[0])
        check = module.no_build_slot
    except (ImportError, AttributeError):
        raise TestbedError("artifact-entry-unavailable", ARTIFACT_ENTRY[0]) from None
    return check(slot_id, evidence_root)


def other_slot_containers():
    """Containers of any adapter or ZAP run on the VM. One slot at a time
    (B7): a live one refuses the start. Only listed, never touched."""
    names = []
    for label in (LABEL, "is542.owner=artifact-adapter"):
        result = docker(
            ["ps", "-a", "--filter", f"label={label}", "--format", "{{.Names}}"]
        )
        if result.returncode != 0:
            raise TestbedError("container-list-failed", result.stderr[-200:])
        names += result.stdout.split()
    return sorted(set(names))


def control_completion(slot_dir, slot_id):
    """Slot order (B7): ZAP starts only after the slot's control run finished
    (its completion mark, ``control_order.control_complete``). Refuses with
    ``control-run-not-complete``; nothing is started."""
    from scripts import control_order

    try:
        mark = control_order.control_complete(slot_dir, slot_id)
    except control_order.OrderRefused as refusal:
        raise TestbedError(refusal.code, refusal.detail) from None
    return {
        "sha256": mark["sha256"],
        "run_token": mark["run_token"],
        "ended_utc": mark["ended_utc"],
    }


def run_artifact_scan(slot_id, evidence_root=ROOT, timeout=3600):
    """Scan one slot's built app: checks, the verified entry, the adapter's
    app container (``--network none``) on a copy of the kept S2 tree, then the
    ZAP container in that network namespace. The finished ``run.json`` and
    ``raw/`` go to ``<slot>/zap-local/<run_id>/``; the ZAP egress file stays in
    the ZAP run folder under ``.local/testbed/zap/`` (never under
    experiments/artifacts/)."""
    from scripts import artifact_adapter as adapter_mod
    from scripts import artifact_entry as entry_mod

    entry, rules, slot_record = artifact_slot(evidence_root, slot_id)
    slot_dir, spec, commands = Path(entry["slot_dir"]), entry["spec"], entry["commands"]
    completion = control_completion(slot_dir, slot_id)
    reason = unavailable_reason()
    if reason:
        raise TestbedError("container-unavailable", reason)
    testbed_pki(ARTIFACT_MODE)  # Refuses IS542_TESTBED_PKI: per-run leaf only.
    alive = other_slot_containers()
    if alive:
        raise TestbedError("other-slot-container-alive", ",".join(alive)[:300])
    before = slot_files(slot_dir)
    name = CONTAINER_PREFIX + secrets.token_hex(6)
    token = secrets.token_hex(4)
    adapter_mod.WORK_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix=f"zap-{slot_id}-", dir=adapter_mod.WORK_ROOT))
    (work / "cache").mkdir(mode=0o700)
    docker_cli = adapter_mod.Docker(rules)
    run_directory = evidence = app = s3 = result = leaf = None
    timed_out = False
    host = {
        "container_name": name,
        "slot": slot_record,
        "control_complete": completion,
    }
    try:
        try:
            docker_cli.verify_image(rules)
        except adapter_mod.AdapterRefusal as refusal:
            raise TestbedError(f"adapter-{refusal.code}", refusal.detail) from None
        # The app may write to its tree while it runs; the retained tree is
        # never mounted, only this copy (checked against the tree hash).
        try:
            entry_mod.stage_build_tree(entry, work)
        except entry_mod.EntryRefused as refusal:
            raise TestbedError(refusal.code, refusal.detail) from None
        # Only the app-container half of S3Run is used (no PKI, no S3 stage).
        s3 = adapter_mod.S3Run(
            docker_cli, work, slot_id, spec, work, commands, work, token
        )
        run_directory = prepare_run_directory(None)
        agent_token = os.urandom(24).hex()
        for file_name, text in (
            ("agent-token", agent_token),
            ("commands.json", json.dumps(commands)),
        ):
            descriptor = os.open(
                run_directory / file_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
            )
            os.write(descriptor, text.encode())
            os.close(descriptor)
        leaf = json.loads((run_directory / "leaf.json").read_text())
        try:
            app = s3.start_app_container(rules, agent_token)
        except adapter_mod.AdapterRefusal as refusal:
            raise TestbedError(f"adapter-{refusal.code}", refusal.detail) from None
        mode = docker(
            ["inspect", s3.app_name, "--format", "{{.HostConfig.NetworkMode}}"]
        ).stdout.strip()
        host["app_container"] = {"name": s3.app_name, "network_mode": mode}
        if mode != "none":
            raise TestbedError("app-network-not-none", mode)
        evidence = evidence_directory()
        command = docker_command(
            run_directory,
            evidence,
            name,
            ["--artifact", "--spec", spec, "--slot-id", slot_id],
            network=f"container:{s3.app_name}",
            extra_mounts=[
                (run_directory / "agent-token", "/run/is542/agent-token"),
                (run_directory / "commands.json", "/run/is542/commands.json"),
            ],
        )
        with tempfile.TemporaryDirectory() as config:
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    env=docker_env(config),
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        try:  # The key copy goes first, even if removing a container fails.
            if run_directory is not None:
                shutil.rmtree(run_directory, ignore_errors=True)
        finally:
            docker(["rm", "-f", name])  # Only this run's exact containers.
            if s3 is not None:
                docker_cli.remove(s3.app_name)
            if app is not None:
                try:
                    app.wait(30)
                except subprocess.TimeoutExpired:
                    app.kill()
            docker_cli.close()
            shutil.rmtree(work, ignore_errors=True)
    host.update(
        {
            "container_removed": container_absent(name),
            "app_container_removed": container_absent(s3.app_name),
            "run_directory_removed": not run_directory.exists(),
            "work_removed": not work.exists(),
            "evidence_dir": str(evidence),
            "fixture_leaf": leaf,
        }
    )
    if timed_out:
        raise TestbedError("container-timeout", str(timeout))
    if result.returncode != 0:
        raise TestbedError("container-exit", result.stderr[-300:])
    try:
        report = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise TestbedError("container-output-invalid") from None
    egress_file = evidence / report["run_id"] / "egress" / ZAP_EGRESS_FILE
    host["zap_egress"] = {
        "path": str(egress_file),
        "sha256": sha256_file(egress_file) if egress_file.is_file() else None,
    }
    host["slot_unchanged"] = slot_files(slot_dir) == before
    app_port = (report.get("app_front") or {}).get("app_port")
    host["app_port_same_as_s3"] = (
        None if app_port is None else app_port == entry.get("s3_app_port")
    )
    report["host"] = host
    cleanup = [
        "container_removed",
        "app_container_removed",
        "run_directory_removed",
        "work_removed",
    ]
    if not all(host[key] for key in cleanup):
        report["errors"].append({"reason": "host-cleanup-failed", "detail": ""})
        report["status"] = "TESTBED_ERROR"
    if not host["slot_unchanged"]:
        report["errors"].append({"reason": "slot-changed", "detail": ""})
        report["status"] = "TESTBED_ERROR"
    target = slot_dir / SLOT_EVIDENCE_DIR / report["run_id"]
    if not is_inside(target, slot_dir) or (slot_dir / SLOT_EVIDENCE_DIR).is_symlink():
        raise TestbedError("slot-evidence-path", str(target))
    (slot_dir / SLOT_EVIDENCE_DIR).mkdir(mode=0o700, exist_ok=True)
    raw = evidence / report["run_id"] / "raw"
    if raw.is_dir():
        _copy_regular_tree(raw, target / "raw")
    else:
        target.mkdir(mode=0o700)
    (target / "run.json").write_text(json.dumps(report, indent=2))
    os.chmod(target / "run.json", 0o600)
    report["host"]["slot_evidence"] = str(target)
    return report


def unblocked_history_hosts(report):
    """Out-of-scope hosts in ZAP's history that the guard neither blocked
    (subresource or top-level navigation) nor answered locally."""
    guard = report.get("scope_guard") or {}
    known = {
        item["host"]
        for key in ("blocked_subresources", "blocked_navigations")
        for item in guard.get(key, [])
    } | {ZAP_PSEUDO_HOST}
    hosts = set((report.get("history") or {}).get("out_of_scope_hosts", []))
    return sorted(hosts - known)


def expectation(report):
    """Self-test expectation for the owned fixtures. Returns (ok, problems)."""
    problems = []
    mutation = report["fixture"]["mutation"]
    guard = {
        "tunnels": {},
        "violations": [],
        "blocked_subresources": [],
        "blocked_navigations": [],
        **(report.get("scope_guard") or {}),
    }
    blocked = guard["blocked_subresources"]
    navigations = guard["blocked_navigations"]
    leads = report.get("leads") or {}
    if not report.get("restore", {}).get("ok"):
        problems.append("restore")
    listen = report.get("callback_listen") or []
    if not listen or {item["address"] for item in listen} != {"127.0.0.1"}:
        problems.append("callback service not listening on 127.0.0.1 only")
    if mutation == "login-redirect-out":
        served = report.get("fixture_access", {}).get("off_origin_login_redirects", 0)
        if not served:
            problems.append("off-origin login redirect never served")
        if blocked or navigations:
            problems.append("guard records in the login-redirect fixture")
    if report["status"] != "COMPLETED":
        problems.append(f"status {report['status']}")
    if guard["violations"]:
        problems.append("guard violations")
    if set(guard["tunnels"]) != set(report["scope"]["allowed"]):
        problems.append("tunnels other than the allowed origin")
    reach = report.get("fixture_access", {}).get("reach", {})
    if not reach.get("ok"):
        problems.append("authenticated routes not reached")
    if reach.get("host_not_exact"):
        problems.append("requests with a non-exact Host")
    if not leads.get("collected") or not leads.get("count"):
        problems.append("no leads collected")
    if leads.get("out_of_scope_uri"):
        problems.append("out-of-scope lead URI")
    if unblocked_history_hosts(report):
        problems.append("out-of-scope URL in ZAP history that was not blocked")
    blocked_hosts = {b["host"] for b in blocked}
    navigation_hosts = {n["host"] for n in navigations}
    expected_records = len(blocked) + len(navigations)
    if expected_records and report.get("egress_blocked_records") != expected_records:
        problems.append("egress-blocked records differ from guard records")
    if mutation == "external-cdn":
        if not blocked or blocked_hosts != {CDN_HOST}:
            problems.append("CDN subresources not blocked and recorded")
    elif mutation == "scope-escape":
        # The browser asks for the blocked page's own icon (/favicon.ico on the
        # escape host): a subresource of that page, blocked and recorded.
        if blocked_hosts - {ESCAPE_HOST}:
            problems.append("blocked subresources outside the escape host")
    elif blocked:
        problems.append("blocked subresources outside the CDN fixture")
    if mutation == "scope-escape":
        if not navigations or navigation_hosts != {ESCAPE_HOST}:
            problems.append("escape navigation not blocked and recorded")
    elif navigations:
        problems.append("blocked navigations outside the escape fixture")
    return not problems, problems


def urlsplit_host(url):
    from urllib.parse import urlsplit

    return urlsplit(url).hostname


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        return _main(argv)
    except (ScopeError, TestbedError) as error:
        detail = getattr(error, "detail", "")
        print(
            json.dumps(
                {"status": "TESTBED_ERROR", "reason": str(error), "detail": detail}
            )
        )
        return 3


def _main(argv):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if argv[:1] == ["--in-container"]:
        if not Path("/.dockerenv").exists():
            print(DENIED, file=sys.stderr)
            return 2
        if "--artifact" in argv[1:]:
            return artifact_container_main(argv[1:])
        return container_main(argv[1:])
    if argv == ["--validate"]:
        scope, command = load_scope(), load_command()
        validate_command(command, scope)
        summaries = {s: load_plan(s, scope, command)[1] for s in scope["plan_files"]}
        print(
            json.dumps({"scope_sha256": scope["sha256"], "plans": summaries}, indent=2)
        )
        return 0
    if argv == ["--pull-pinned-image"]:
        print(json.dumps(pull_pinned_image(), indent=2))
        return 0
    if argv == ["--fixture-only", "--matrix"]:
        reports = [
            run_in_container(
                ["--spec", spec, "--mutation", mutation], mode="fixture-only"
            )
            for spec, mutation in MATRIX
        ]
        print(json.dumps(reports, indent=2))
        failed = {
            f"{r['spec']}/{r['fixture']['mutation']}": p
            for r in reports
            for ok, p in [expectation(r)]
            if not ok
        }
        if failed:
            print(json.dumps({"expectations_failed": failed}), file=sys.stderr)
            return 1
        return 0
    if (
        len(argv) in (2, 3)
        and argv[0] == "--fixture-only"
        and argv[1] in ("A", "B")
        and (len(argv) == 2 or argv[2].removeprefix("--") in MUTATIONS)
    ):
        mutation = argv[2].removeprefix("--") if len(argv) == 3 else "known-good"
        report = run_in_container(
            ["--spec", argv[1], "--mutation", mutation], mode="fixture-only"
        )
        print(json.dumps(report, indent=2))
        return {"COMPLETED": 0, "SCOPE_ABORTED": 4}.get(report["status"], 3)
    if (
        len(argv) in (3, 5)
        and argv[:2] == ["--artifact-scan", "--slot"]
        and (len(argv) == 3 or argv[3] == "--evidence-root")
    ):
        try:
            report = run_artifact_scan(argv[2], argv[4] if len(argv) == 5 else ROOT)
        except NotRun as not_run:
            print(json.dumps(not_run.notice(), indent=2, ensure_ascii=False))
            return 0
        print(json.dumps(report, indent=2))
        return {"COMPLETED": 0, "SCOPE_ABORTED": 4}.get(report["status"], 3)
    print(DENIED, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
