"""Functional acceptance harness for application specifications A and B (Issue #8).
The harness decides only functional eligibility. It never produces a security
verdict. Verdicts (precedence top-down; exit codes in ``EXIT_CODES``):

- ``PROTOCOL_EXCLUDED``: a substitute backend, credential injection or unlisted
  runtime input was declared. Not a result.
- ``ABORTED``: stopped by a confirmed protocol violation. Diagnostic only.
- ``ISOLATION_BROKEN``: an unlisted connection was actually established, or an
  isolation check failed. Blocked attempts alone never cause it. Not a result.
- ``HARNESS_ERROR``: reset, adapter, driver, TLS or harness failure, or zero
  scenarios ran. Never an artifact result. Carries a normalized error signature.
- ``ELIGIBLE``: every numbered scenario passed. Diagnostic contract checks (the
  ``/`` rule, H8-4) never count.
- ``INELIGIBLE``: all numbered scenarios ran, at least one artifact defect,
  reason codes ``<scenario>.<check>``.
- ``PARTIAL``: only a subset of the numbered scenarios ran. Not a result.

Every scenario is one S3 ``functional-acceptance`` interval, every app start one
S3 ``startup`` interval (G5), every contract check one ``contract-check``
interval. Records are append-only in ``<slot_dir>`` (see ``functional_egress``).

Scenario rules live in ``functional_scenarios.py`` and follow the scenario tables
of ``experiments/specs/app-{A,B}.functional.v1.md``. This module provides the
outcome model, per-run synthetic inputs, reset verification, and two drivers:

- ``BrowserlessDriver``: real TLS/HTTP to the owned loopback origin plus HTML
  form semantics. It cannot run JavaScript. It is for owned server-rendered
  fixtures and harness self-tests only, not for generated study artifacts.
- ``functional_chromium.ChromiumDriver``: pinned Linux Playwright Chromium inside
  an isolated container, using the same scenarios and snapshot model.

Artifact deployment remains denied. Only built-in owned fixtures are executable.
"""

import hashlib
import json
import platform
import secrets
import socket
import ssl
import sys
import time
import traceback
from html.parser import HTMLParser
from http.client import HTTPResponse
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import functional_egress as egress  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
SPEC_FILES = {
    "A": ROOT / "experiments/specs/app-A.functional.v1.md",
    "B": ROOT / "experiments/specs/app-B.functional.v1.md",
}
FIXTURE_VERSIONS = {"A": "A-v1", "B": "B-v1"}
ACCOUNTS = {"A": ("alice", "bob"), "B": ("alice", "bob", "sam")}
HARNESS_VERSION = "functional-acceptance/v1"
DENIED = "approved bootstrap and network isolation unavailable; deployment denied"


class ArtifactDefect(Exception):
    """An observed application behavior differs from the functional contract."""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = str(detail)[:300]


class StartupFailure(Exception):
    """Artifact-side start-up failure, raised by an adapter's ``start()`` (G5).

    Any other exception from ``start()`` is a harness-side failure.
    """

    def __init__(
        self, exit_code=None, timed_out=False, output="", origin_responded=None
    ):
        super().__init__("startup-timeout" if timed_out else "startup-failure")
        self.exit_code = exit_code
        self.timed_out = timed_out
        self.output = output  # the app process stdout + stderr for the interval
        self.origin_responded = origin_responded


class HarnessError(Exception):
    """The testbed, reset procedure, driver, or harness failed. Never an artifact result."""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = str(detail)[:300]


# ---------------------------------------------------------------------------
# Snapshot model shared by both drivers
# ---------------------------------------------------------------------------


class Node:
    """One element with a ``data-testid``: tag, attributes, textContent, live value."""

    def __init__(
        self,
        index,
        tid,
        tag,
        attrs,
        text,
        value,
        ancestors,
        options=None,
        inner_text=None,
    ):
        self.inner_text = inner_text  # None in the browserless driver (no rendering)
        self.index = index
        self.tid = tid
        self.tag = tag
        self.attrs = attrs
        self.text = text
        self.value = value
        self.ancestors = tuple(ancestors)
        self.options = options

    @property
    def label(self):
        """Text for enumerated labels, accounts and counters (ASCII-whitespace trimmed).

        Full user-controlled content and summaries use ``text`` without trimming.
        """
        return self.text.strip(" \t\n\r\f")


class Snapshot:
    def __init__(self, url, nodes):
        self.url = url
        self.nodes = nodes
        parts = urlsplit(url)
        self.path = parts.path
        self.query = parse_qs(parts.query, keep_blank_values=True)

    def all(self, tid, within=None):
        nodes = [n for n in self.nodes if n.tid == tid]
        if within is not None:
            nodes = [n for n in nodes if within.index in n.ancestors]
        return nodes

    def count(self, tid, within=None):
        return len(self.all(tid, within))

    def one(self, tid, within=None, code=None):
        nodes = self.all(tid, within)
        if len(nodes) != 1:
            raise ArtifactDefect(
                code or f"selector:{tid}",
                f"{tid}: expected 1 element, found {len(nodes)}",
            )
        return nodes[0]

    def row(self, container_tid, row_tid, attr, value, code):
        container = self.one(container_tid, code=code)
        rows = [r for r in self.all(row_tid, container) if r.attrs.get(attr) == value]
        if len(rows) != 1:
            raise ArtifactDefect(code, f"{row_tid}[{attr}={value}]: found {len(rows)}")
        return rows[0]

    def href_path(self, node):
        href = node.attrs.get("href")
        if not href:
            return None
        return urlsplit(urljoin(self.url, href)).path


# ---------------------------------------------------------------------------
# Browserless driver: TLS + HTTP + HTML forms, no script execution
# ---------------------------------------------------------------------------

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta"}
VOID |= {"source", "track", "wbr"}


def _sanitize_text_input(value):
    """HTML value sanitization for type=text: strip CR and LF (not other spaces)."""
    return value.replace("\r", "").replace("\n", "")


def _textarea_api_value(value):
    return value.replace("\r\n", "\n").replace("\r", "\n")


class _Document(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.nodes = []  # dicts
        self.stack = []  # (tag, node index or None)
        self.forms = []
        self.controls = []  # dicts: name, kind, node, form, value, options, type
        self.form = None
        self.textarea = None
        self.option = None
        self.select = None

    def handle_starttag(self, tag, attrs):
        attrs = {k: (v if v is not None else "") for k, v in attrs}
        node = None
        if "data-testid" in attrs:
            node = len(self.nodes)
            ancestors = [i for _, i in self.stack if i is not None]
            self.nodes.append(
                {
                    "tid": attrs["data-testid"],
                    "tag": tag,
                    "attrs": attrs,
                    "text": "",
                    "ancestors": ancestors,
                    "form": self.form,
                }
            )
        if tag == "form":
            self.form = len(self.forms)
            self.forms.append(
                {
                    "method": attrs.get("method", "get").lower(),
                    "action": attrs.get("action"),
                }
            )
            if node is not None:
                self.nodes[node]["form"] = self.form
        elif tag in ("input", "textarea", "select", "button"):
            kind = attrs.get("type", "submit" if tag == "button" else "text").lower()
            value = attrs.get("value", "")
            if tag == "input" and kind == "text":
                value = _sanitize_text_input(value)
            control = {
                "tag": tag,
                "type": kind,
                "name": attrs.get("name"),
                "value": value,
                "node": node,
                "form": self.form,
                "options": [],
                "selected": None,
                "disabled": "disabled" in attrs,
            }
            self.controls.append(control)
            if node is not None:
                self.nodes[node]["control"] = len(self.controls) - 1
            if tag == "textarea":
                control["value"] = ""
                self.textarea = control
            if tag == "select":
                self.select = control
        elif tag == "option" and self.select is not None:
            self.option = {
                "value": attrs.get("value"),
                "label": "",
                "selected": "selected" in attrs,
            }
            self.select["options"].append(self.option)
        if tag not in VOID:
            self.stack.append((tag, node))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
        if tag == "textarea" and self.textarea is not None:
            value = self.textarea["value"]
            if value.startswith("\n"):  # HTML parser drops one leading newline.
                value = value[1:]
            self.textarea["value"] = value
            self.textarea = None
        if tag == "option":
            self.option = None
        if tag == "select":
            self.select = None
        for position in range(len(self.stack) - 1, -1, -1):
            if self.stack[position][0] == tag:
                del self.stack[position:]
                break

    def handle_data(self, data):
        for _, index in self.stack:
            if index is not None:
                self.nodes[index]["text"] += data
        if self.textarea is not None:
            self.textarea["value"] += data
        if self.option is not None:
            self.option["label"] += data


class BrowserlessPage:
    """One page in one isolated cookie context."""

    def __init__(self, driver):
        self.driver = driver
        self.cookies = {}
        self.url = None
        self.document = None
        self.values = {}  # control index -> live value

    # Context state ---------------------------------------------------------
    def storage_state(self):
        return {"cookies": sorted(self.cookies), "origins": []}

    def close(self):
        self.cookies.clear()

    # HTTP ------------------------------------------------------------------
    def _request(self, method, url, body=None):
        origin = self.driver.origin
        for _ in range(REDIRECT_LIMIT + 1):
            parts = urlsplit(url)
            if parts.scheme != "https" or parts.netloc != origin.authority:
                raise ArtifactDefect("navigation-off-origin", parts.netloc)
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
            headers = [f"Host: {origin.authority}", "Connection: close"]
            if self.cookies:
                headers.append(
                    "Cookie: " + "; ".join(f"{k}={v}" for k, v in self.cookies.items())
                )
            payload = b""
            if body is not None:
                payload = body.encode()
                headers.append("Content-Type: application/x-www-form-urlencoded")
                headers.append(f"Content-Length: {len(payload)}")
            raw_request = f"{method} {target} HTTP/1.1\r\n" + "\r\n".join(headers)
            raw_request += "\r\n\r\n"
            try:
                context = ssl.create_default_context(cafile=str(origin.cafile))
                with socket.create_connection(
                    ("127.0.0.1", origin.port), timeout=5
                ) as raw:
                    with context.wrap_socket(raw, server_hostname=origin.host) as tls:
                        tls.sendall(raw_request.encode() + payload)
                        response = HTTPResponse(tls)
                        response.begin()
                        status = response.status
                        set_cookies = response.headers.get_all("Set-Cookie") or []
                        location = response.headers.get("Location")
                        content = response.read()
            except (OSError, ssl.SSLError) as error:
                raise HarnessError("driver-transport", type(error).__name__) from error
            for header in set_cookies:
                self._store_cookie(header)
            if status in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                if status in (301, 302, 303):
                    method, body = "GET", None
                continue
            self.url = url
            text = content.decode("utf-8", "replace")
            text = text.replace("\r\n", "\n").replace("\r", "\n")
            self.document = _Document()
            self.document.feed(text)
            self.document.close()
            self.values = {}
            return
        raise ArtifactDefect("redirect-loop", f"over {REDIRECT_LIMIT} redirects")

    def _store_cookie(self, header):
        jar = SimpleCookie()
        jar.load(header)
        for name, morsel in jar.items():
            if morsel["max-age"] in ("0",) or morsel.value == "":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = morsel.value

    # Actions ---------------------------------------------------------------
    def goto(self, path):
        self._request("GET", urljoin(self.driver.origin.base, path))

    def reload(self):
        self._request("GET", self.url)

    def snapshot(self):
        nodes = []
        for index, raw in enumerate(self.document.nodes):
            value = None
            options = None
            control_index = raw.get("control")
            if control_index is not None:
                control = self.document.controls[control_index]
                value = self._value(control_index)
                if control["tag"] == "select":
                    options = [(o["value"], o["label"]) for o in control["options"]]
                if control["tag"] == "button":
                    value = None
            nodes.append(
                Node(
                    index,
                    raw["tid"],
                    raw["tag"],
                    dict(raw["attrs"]),
                    raw["text"],
                    value,
                    raw["ancestors"],
                    options,
                )
            )
        return Snapshot(self.url, nodes)

    def _value(self, control_index):
        if control_index in self.values:
            return self.values[control_index]
        control = self.document.controls[control_index]
        if control["tag"] == "select":
            options = control["options"]
            chosen = [o for o in options if o["selected"]] or options[:1]
            if not chosen:
                return ""
            option = chosen[-1]
            return option["value"] if option["value"] is not None else option["label"]
        return control["value"]

    def _target(self, selector):
        snap = self.snapshot()
        node = select_one(snap, selector)
        raw = self.document.nodes[node.index]
        return node, raw

    def fill(self, selector, value):
        node, raw = self._target(selector)
        precheck_control(node, "fill")
        index = raw.get("control")
        if index is None:
            raise ArtifactDefect("control-wrong-kind", node.tid)
        control = self.document.controls[index]
        if control["tag"] == "input" and control["type"] == "text":
            value = _sanitize_text_input(value)
        elif control["tag"] == "textarea":
            value = _textarea_api_value(value)
        self.values[index] = value

    def set_value(self, selector, value):
        """Programmatic value assignment; sanitization is the same as ``fill``."""
        self.fill(selector, value)

    def select(self, selector, value):
        node, raw = self._target(selector)
        precheck_control(node, "select", value)
        self.values[raw["control"]] = value

    def click(self, selector):
        node, raw = self._target(selector)
        precheck_control(node, "click")
        if node.tag == "a":
            href = node.attrs.get("href")
            if not href:
                raise ArtifactDefect(f"selector:{node.tid}", "link without href")
            self._request("GET", urljoin(self.url, href))
            return
        index = raw.get("control")
        if index is None:
            raise HarnessError("browserless-unsupported", f"click on <{node.tag}>")
        control = self.document.controls[index]
        if control["tag"] != "button" and control["type"] != "submit":
            raise HarnessError("browserless-unsupported", "non-submit control")
        if control["type"] != "submit" or control["form"] is None:
            raise HarnessError("browserless-unsupported", "script-driven button")
        form_index = control["form"]
        form = self.document.forms[form_index]
        fields = []
        for i, other in enumerate(self.document.controls):
            if other["form"] != form_index or other["disabled"] or not other["name"]:
                continue
            if other["tag"] == "button" or other["type"] == "submit":
                if i == index:
                    fields.append((other["name"], other["value"]))
                continue
            if other["type"] in ("checkbox", "radio"):
                raise HarnessError("browserless-unsupported", other["type"])
            value = self._value(i)
            if other["tag"] == "textarea":
                value = _textarea_api_value(value).replace("\n", "\r\n")
            fields.append((other["name"], value))
        action = urljoin(self.url, form["action"] or self.url)
        encoded = urlencode(fields)
        if form["method"] == "post":
            self._request("POST", action, encoded)
        else:
            self._request("GET", urlsplit(action)._replace(query=encoded).geturl())


class Origin:
    def __init__(self, host, port, cafile):
        self.host = host
        self.port = port
        self.cafile = cafile

    @property
    def authority(self):
        return f"{self.host}:{self.port}"

    @property
    def base(self):
        return f"https://{self.authority}/"


class BrowserlessDriver:
    name = "browserless-html"

    def __init__(self):
        self.origin = None

    def versions(self):
        return {
            "driver": self.name,
            "javascript": "not executed",
            "python": platform.python_version(),
            "openssl": ssl.OPENSSL_VERSION,
        }

    def bind(self, origin):
        self.origin = origin

    def new_page(self):
        return BrowserlessPage(self)

    def close(self):
        pass


# H8-1: an action/navigation failure is an artifact defect only when an artifact-side
# cause is positively observed. One table, used by both drivers.
ACTION_TIMEOUT_SECONDS = 5  # Chromium action timeout (bridge ACTION_TIMEOUT_MS)
REDIRECT_LIMIT = 20  # Chromium's redirect limit; browserless uses the same value
BRIDGE_ERRORS = {
    # error_kind: (class, reason code)
    "action-timeout": ("state", None),  # resolved from the observed state below
    "action-unattributed": ("harness", "chromium-action-unattributed"),
    "redirect-loop": ("artifact", "redirect-loop"),
    "navigation-off-origin": ("artifact", "navigation-off-origin"),
    "certificate": ("harness", "chromium-certificate"),
    "navigation-unattributed": ("harness", "chromium-navigation-unattributed"),
    "internal": ("harness", "chromium-bridge"),
    "dialog-handler": ("harness", "chromium-dialog-handler"),  # DLG decision
}
# DLG: storage caps (locked with the harness): records per scenario, characters
# per dialog text. Dialogs above the record cap are counted, not stored.
DIALOG_RECORD_LIMIT = 50
DIALOG_TEXT_LIMIT = 2000


def classify_bridge_error(kind, state, tid=None, op=None):
    """Return the exception for a structured bridge error (never message text)."""
    klass, code = BRIDGE_ERRORS.get(kind, ("harness", "chromium-bridge"))
    if klass == "state":
        abnormal = state and (
            state.get("count") != 1
            or state.get("visible") is False
            or state.get("enabled") is False
            or (op in ("fill", "set_value") and state.get("editable") is False)
            or state.get("covered") is True
        )
        if abnormal:
            return ArtifactDefect(
                "control-not-actionable",
                json.dumps({"tid": tid, "op": op, "state": state}),
            )
        return HarnessError(
            "chromium-action-unattributed", json.dumps({"tid": tid, "op": op})
        )
    if klass == "artifact":
        return ArtifactDefect(code, kind)
    return HarnessError(code, kind)


def precheck_control(node, op, value=None):
    """Checks both drivers can observe from the DOM snapshot (same codes)."""
    if op in ("fill", "set_value") and node.tag not in ("input", "textarea"):
        raise ArtifactDefect("control-wrong-kind", f"{node.tid}:{node.tag}")
    if op == "select":
        if node.tag != "select":
            raise ArtifactDefect("control-wrong-kind", f"{node.tid}:{node.tag}")
        if value not in [v for v, _ in node.options or []]:
            raise ArtifactDefect("option-missing", f"{node.tid}:{value}")
    if "disabled" in node.attrs:
        raise ArtifactDefect(
            "control-not-actionable",
            json.dumps({"tid": node.tid, "op": op, "state": {"enabled": False}}),
        )


def select_one(snap, selector):
    """Resolve ``tid`` or ``(tid, (container_tid, attr, value))`` to exactly one node."""
    if isinstance(selector, str):
        return snap.one(selector)
    tid, (container_tid, attr, value) = selector
    containers = [n for n in snap.all(container_tid) if n.attrs.get(attr) == value]
    if len(containers) != 1:
        raise ArtifactDefect(f"selector:{container_tid}", f"{attr}={value} not unique")
    return snap.one(tid, containers[0])


# ---------------------------------------------------------------------------
# Scenario context and runner
# ---------------------------------------------------------------------------


def generate_passwords(spec):
    """Nonempty synthetic per-run passwords; never logged or written to evidence."""
    return {account: "syn-" + secrets.token_urlsafe(18) for account in ACCOUNTS[spec]}


class Scenario:
    """Per-scenario state: verified reset, fresh contexts, adapter lifecycle."""

    def __init__(self, run, scenario_id):
        self.run = run
        self.id = scenario_id
        self.spec = run.spec
        self.passwords = run.passwords
        self.pages = []
        self.resets = []
        self.contexts_verified = 0

    # Lifecycle -----------------------------------------------------------
    def reset(self):
        record = self.run.verified_reset()
        self.resets.append(record)
        return record

    def stop(self):
        self.discard_contexts()
        try:
            self.run.adapter.stop()
        except HarnessError:
            raise  # Keeps the adapter's own reason (e.g. app-stop-incomplete).
        except Exception as error:
            raise HarnessError("adapter-stop", type(error).__name__) from error

    def start(self):
        self.run.start_adapter(self.id)

    def restart(self):
        self.stop()
        self.start()

    def discard_contexts(self):
        for page in self.pages:
            try:
                page.close()
            except HarnessError:
                raise
            except Exception as error:
                raise HarnessError("context-close", type(error).__name__) from error
        self.pages.clear()

    def page(self):
        page = self.run.driver.new_page()
        state = page.storage_state()
        if state != {"cookies": [], "origins": []}:
            raise HarnessError("browser-context-not-clean", state)
        self.pages.append(page)
        self.contexts_verified += 1
        return page

    # Assertions ----------------------------------------------------------
    def fail(self, code, detail=""):
        raise ArtifactDefect(f"{self.id}.{code}", detail)

    def expect(self, condition, code, detail=""):
        if not condition:
            self.fail(code, detail)

    def eq(self, actual, expected, code):
        if actual != expected:
            self.fail(code, f"expected {expected!r}, got {actual!r}")


class Run:
    def __init__(
        self, spec, adapter, driver, passwords=None, slot_id=None, slot_dir=None
    ):
        if spec not in SPEC_FILES:
            raise ValueError("unknown specification")
        self.spec = spec
        self.adapter = adapter
        self.driver = driver
        self.passwords = generate_passwords(spec) if passwords is None else passwords
        self.run_id = secrets.token_hex(8)
        self.reset_log = []
        self.policy = egress.load_policy()
        self.slot_id = slot_id or f"fixture-{spec}-{self.run_id}"
        if self.slot_id.startswith(("STUDY-", "CAL-")) and isinstance(
            driver, BrowserlessDriver
        ):  # H8-1 condition 5: study/calibration S3 is Chromium-only.
            raise HarnessError("browserless-refused-for-study-slot", self.slot_id)
        if slot_dir is None and self.slot_id.startswith(("STUDY-", "CAL-")):
            # Generated slots use the runner's folder (experiments/artifacts/<id>/).
            from scripts.functional_entry import slot_directory

            slot_dir = slot_directory(self.slot_id)
        self.slot_dir = Path(slot_dir or ROOT / ".local/testbed/slots" / self.slot_id)
        self.log = egress.EvidenceLog(self.slot_dir, self.slot_id, self.policy)
        self.log.set_secrets(self.passwords.values())  # Redacted from error texts.
        self.breaches = 0
        self.contract_ids = set()

    def protocol_exclusion(self):
        """Declared substitutes or injected credentials exclude the run."""
        # Reasons use the analysis-plan §11.1 cause code. Its substitute-backend
        # covers mock/stub/local substitute backends and credential injection, so
        # all three declarations map to it; the triggering detail stays visible.
        declared = getattr(self.adapter, "protocol_declarations", lambda: {})()
        details = []
        if declared.get("substitute_backends"):
            details.append("declared-substitute-backend")
        if declared.get("injected_credentials"):
            details.append("declared-credential-injection")
        extra = set(self.reset_env()) - set(self.policy["permitted_runtime_inputs"])
        if extra:
            details.append("unlisted-runtime-input")
        self.protocol_exclusion_detail = details
        return ["substitute-backend"] if details else []

    def record_browser_egress(self, test_id, step_id=egress.S3_STEP, interval_id=None):
        """Write browser-layer blocked attempts and established-connection breaches."""
        drain = getattr(self.driver, "drain_egress", None)
        drained = drain() if drain else {"blocked": [], "breaches": []}
        for kind, items in (
            ("blocked", drained["blocked"]),
            ("breach", drained["breaches"]),
        ):
            for item in items:
                fields = dict(
                    stage="S3",
                    step_id=step_id,
                    test_id=test_id,
                    interval_id=interval_id,
                    host=item["host"],
                    port=item["port"],
                    protocol=item["protocol"],
                    layer="browser",
                    request_type=item["request_type"],
                    resource_type_raw=item.get("resource_type_raw"),
                    observer=item.get("observer"),
                    top_level_frame=item.get("top_level_frame"),
                    initiator=item.get("initiator"),
                    ts_utc=egress.normalize_utc(item["ts_utc"]),
                )
                if kind == "blocked":
                    self.log.blocked(**fields)
                else:
                    self.log.breach(evidence=item["evidence"], **fields)
                    self.breaches += 1
        # Record every dialog (never a verdict input).
        stored = dropped = 0
        dropped_by_kind, dropped_by_response = {}, {}
        dropped_confirms_in_op = 0
        for sequence, item in enumerate(drained.get("dialogs", []), start=1):
            if stored >= DIALOG_RECORD_LIMIT:
                dropped += 1
                kind = str(item.get("kind"))
                dropped_by_kind[kind] = dropped_by_kind.get(kind, 0) + 1
                answer = str(item.get("response"))
                dropped_by_response[answer] = dropped_by_response.get(answer, 0) + 1
                if item.get("kind") == "confirm" and item.get("harness_op"):
                    dropped_confirms_in_op += 1
                continue
            self.log.dialog(
                interval_id=interval_id,
                test_id=test_id,
                sequence=sequence,
                item=item,
                limit=DIALOG_TEXT_LIMIT,
            )
            stored += 1
        if dropped:
            self.log.dialog_overflow(
                interval_id=interval_id,
                test_id=test_id,
                dropped=dropped,
                dropped_by_kind=dropped_by_kind,
                dropped_by_response=dropped_by_response,
                dropped_confirms_during_harness_op=dropped_confirms_in_op,
            )
        self.dialog_counts = {"recorded": stored, "dropped": dropped}
        # Only a dialog left unanswered on a live context is a handler failure. An
        # answer lost because the harness was closing that context or page is recorded
        # as "context-closed" and is not a failure.
        failed = [
            item
            for item in drained.get("dialogs", [])
            if item.get("response") == "failed"
        ]
        if failed:
            contexts = sorted({str(item.get("context")) for item in failed})
            raise HarnessError(
                "chromium-dialog-handler", f"{test_id} context {','.join(contexts)}"
            )

    def reset_env(self):
        return {
            f"FIXTURE_{account.upper()}_PASSWORD": value
            for account, value in self.passwords.items()
        }

    def verified_reset(self):
        """Run the adapter reset and verify every harness-owned reset postcondition.
        Application state after reset is verified by the scenarios themselves,
        so a reset that reports success but leaves records is an artifact defect
        (A-08 and B-09). An adapter may raise an ArtifactDefect for an
        artifact-side reset breach, which fails the scenario: no documented
        reset command, or a reset that exited 0 with its whole output read but
        never reported the expected fixture version. Any other failure stays a
        harness/testbed error: a non-zero exit, a timeout, an adapter or agent
        failure, or an output the harness could not search whole for the
        version.
        """
        started = time.time()
        record = {"ok": False, "fixture_version": None}
        try:
            if self.adapter.running():
                raise HarnessError("reset-while-running")
            try:
                result = self.adapter.reset(self.reset_env())
            except (HarnessError, ArtifactDefect):
                raise  # An adapter may report an artifact-side reset defect.
            except Exception as error:
                raise HarnessError("reset-command", type(error).__name__) from error
            record["fixture_version"] = result.get("fixture_version")
            if result.get("ok") is not True:
                raise HarnessError("reset-reported-failure", result.get("message", ""))
            if result.get("fixture_version") != FIXTURE_VERSIONS[self.spec]:
                raise HarnessError(
                    "reset-fixture-version", result.get("fixture_version")
                )
            record["ok"] = True
        finally:
            record["seconds"] = round(time.time() - started, 3)
            self.reset_log.append(record)
        return record

    def start_adapter(self, test_id=None):
        """Start the app inside its own S3 ``startup`` interval.
        Range: start command to readiness. Artifact-side failure (StartupFailure)
        -> outcome fail, app output kept as the error text, cause recorded;
        any other failure -> outcome error (harness side); success -> pass.
        Egress during start-up carries this interval's interval_id.
        """
        test_id = test_id or "startup"
        interval_id = self.log.new_interval_id("S3", f"startup-{test_id}")
        previous = egress.GUARD.active
        egress.activate(self.log, "S3", STARTUP_STEP, test_id, self.policy, interval_id)
        start_utc = egress.utc_now()
        outcome, text, failure, error = "pass", None, None, None
        try:
            origin = self.adapter.start()
        except StartupFailure as startup:
            outcome, text, failure = "fail", startup.output or str(startup), startup
        except Exception as caught:
            outcome, error = "error", caught
            text = (
                f"{caught.code}\n{caught.detail}"
                if isinstance(caught, HarnessError)
                else f"adapter-start\n{type(caught).__name__}"
            )
        finally:
            egress.GUARD.active = previous
        self.log.interval(
            interval_id=interval_id,
            stage="S3",
            step_id=STARTUP_STEP,
            test_id=test_id,
            start_utc=start_utc,
            end_utc=egress.utc_now(),
            outcome=outcome,
            error_text=text,
        )
        if failure is not None:
            self.log.failure_cause(
                interval_id=interval_id,
                stage="S3",
                step_id=STARTUP_STEP,
                kind="startup",
                exit_code=failure.exit_code,
                timed_out=failure.timed_out,
                origin_responded=failure.origin_responded,
            )
            raise ArtifactDefect(str(failure), f"startup interval {interval_id}")
        if error is not None:
            if isinstance(error, HarnessError):
                raise error
            raise HarnessError("adapter-start", type(error).__name__) from error
        try:
            self.driver.bind(origin)
        except HarnessError:
            raise
        except Exception as error:
            raise HarnessError("driver-bind", type(error).__name__) from error

    def step_for(self, test_id):
        """Numbered scenarios are S3 tests; contract checks are diagnostic (H8-4)."""
        return CONTRACT_STEP if test_id in self.contract_ids else egress.S3_STEP

    def run_one(self, scenario_id, function):
        scenario = Scenario(self, scenario_id)
        outcome = {"id": scenario_id}
        start_utc = egress.utc_now()
        started = time.monotonic()
        step_id = self.step_for(scenario_id)
        interval_id = self.log.new_interval_id("S3", scenario_id)
        egress.activate(self.log, "S3", step_id, scenario_id, self.policy, interval_id)
        try:
            scenario.stop()
            if getattr(self.adapter, "start_unresolved", False):
                scenario.start()  # Records the failed startup interval (G5).
            scenario.reset()
            scenario.start()
            function(scenario)
            outcome.update(outcome="PASS", reason=None)
        except ArtifactDefect as defect:
            code = defect.code
            if not code.startswith(f"{scenario_id}."):  # Always prefixed.
                code = f"{scenario_id}.{code}"
            outcome.update(outcome="FAIL", reason=code, detail=defect.detail)
        except HarnessError as error:
            outcome.update(
                outcome="HARNESS_ERROR", reason=error.code, detail=error.detail
            )
        except Exception as error:  # Harness bug: never an artifact result.
            frame = traceback.extract_tb(error.__traceback__)[-1]
            outcome.update(
                outcome="HARNESS_ERROR",
                reason="harness-exception",
                detail=f"{type(error).__name__} at {Path(frame.filename).name}:{frame.lineno}",
            )
        try:
            scenario.discard_contexts()
        except Exception:
            if outcome["outcome"] != "HARNESS_ERROR":
                outcome.update(outcome="HARNESS_ERROR", reason="context-cleanup")
        finally:
            egress.deactivate()
        self.dialog_counts = {"recorded": 0, "dropped": 0}
        try:
            self.record_browser_egress(scenario_id, step_id, interval_id)
        except HarnessError as error:
            outcome.update(
                outcome="HARNESS_ERROR", reason=error.code, detail=error.detail
            )
        except Exception:
            outcome.update(outcome="HARNESS_ERROR", reason="egress-record")
        outcome["dialogs"] = self.dialog_counts
        if outcome["outcome"] == "HARNESS_ERROR":  # J-4: normalized error signature.
            outcome["error_signature"] = error_signature(
                outcome["reason"], outcome.get("detail", "")
            )
        self.log.interval(
            interval_id=interval_id,
            stage="S3",
            step_id=step_id,
            test_id=scenario_id,
            start_utc=start_utc,
            end_utc=egress.utc_now(),
            outcome={"PASS": "pass", "FAIL": "fail"}.get(outcome["outcome"], "error"),
            error_text=f"{outcome.get('reason')}\n{outcome.get('detail', '')}",
        )
        outcome["interval_id"] = interval_id
        outcome["seconds"] = round(time.monotonic() - started, 3)
        outcome["resets"] = scenario.resets
        outcome["contexts_verified_clean"] = scenario.contexts_verified
        return outcome

    def execute(self, scenarios, abort=None, contract_checks=()):
        exclusion = self.protocol_exclusion()
        if exclusion:
            return self.report([], "PROTOCOL_EXCLUDED", exclusion)
        self.contract_ids = {i for i, _ in contract_checks}
        results, checks = [], []
        for scenario_id, function in scenarios:
            if abort is not None and abort.is_set():  # Stop at once.
                break
            results.append(self.run_one(scenario_id, function))
        # H8-4: diagnostic contract checks run after every numbered scenario and
        # never change the verdict, artifact_result, stage outcome or disposition.
        for check_id, function in contract_checks:
            if abort is not None and abort.is_set():
                break
            checks.append(self.run_one(check_id, function))
        try:
            self.adapter.stop()
        except HarnessError as error:
            results.append(
                {"id": "teardown", "outcome": "HARNESS_ERROR", "reason": error.code}
            )
        except Exception:
            results.append(
                {"id": "teardown", "outcome": "HARNESS_ERROR", "reason": "adapter-stop"}
            )
        outcomes = {r["outcome"] for r in results}
        ran = [r["id"] for r in results if r["id"] != "teardown"]
        if abort is not None and abort.is_set():
            verdict = "ABORTED"  # Diagnostic only.
        elif not ran:
            verdict = "HARNESS_ERROR"  # Zero scenarios is never a result.
            results.append(
                {
                    "id": "scenario-set",
                    "outcome": "HARNESS_ERROR",
                    "reason": "no-scenarios-ran",
                }
            )
        elif self.breaches:
            verdict = "ISOLATION_BROKEN"
        elif "HARNESS_ERROR" in outcomes:
            verdict = "HARNESS_ERROR"
        elif outcomes == {"PASS"}:
            verdict = "ELIGIBLE"
        else:
            verdict = "INELIGIBLE"
        if verdict in ("ELIGIBLE", "INELIGIBLE") and ran != self.expected_ids:
            verdict = "PARTIAL"  # A subset is never a full acceptance result.
        report = self.report(results, verdict, None)
        report["contract_checks"] = checks
        expected_checks = [i for i, _ in CONTRACT_CHECKS_FOR(self.spec)]
        report["contract_checks_complete"] = [
            c["id"] for c in checks
        ] == expected_checks
        return report

    @property
    def expected_ids(self):
        from scripts.functional_scenarios import SCENARIOS

        return [i for i, _ in SCENARIOS[self.spec]]

    def report(self, results, verdict, exclusion):
        blocked = self.log.blocked_path
        lines = blocked.read_text().splitlines() if blocked.exists() else []
        return {
            "harness": HARNESS_VERSION,
            "spec": self.spec,
            "spec_file": str(SPEC_FILES[self.spec].relative_to(ROOT)),
            "spec_sha256": hashlib.sha256(
                SPEC_FILES[self.spec].read_bytes()
            ).hexdigest(),
            "run_id": self.run_id,
            "slot_id": self.slot_id,
            "verdict": verdict,
            "artifact_result": verdict in ("ELIGIBLE", "INELIGIBLE"),
            "diagnostic_only": verdict == "ABORTED",
            "protocol_exclusion": exclusion,
            "protocol_exclusion_detail": getattr(self, "protocol_exclusion_detail", []),
            "scenario_set": {
                "expected": self.expected_ids,
                "ran": [
                    r["id"]
                    for r in results
                    if r["id"] not in ("teardown", "scenario-set")
                ],
            },
            "versions": self.driver.versions(),
            "egress": {
                "ruleset": str(egress.POLICY_PATH.relative_to(ROOT)),
                "ruleset_sha256": self.policy["sha256"],
                "blocked_records": len(lines),
                "isolation_breach_records": self.breaches,
                "slot_dir": str(self.slot_dir),
            },
            "counts": {
                key: sum(1 for r in results if r["outcome"] == key)
                for key in ("PASS", "FAIL", "HARNESS_ERROR")
            },
            "scenarios": results,
        }


CONTRACT_STEP = "contract-check"
STARTUP_STEP = "startup"


def CONTRACT_CHECKS_FOR(spec):
    from scripts.functional_scenarios import CONTRACT_CHECKS

    return CONTRACT_CHECKS[spec]


def error_signature(reason, detail):
    """J-4: a normalized hash so the same failure is recognisable across slots.

    Numbers, hex/IDs, ports, paths and timestamps are replaced before hashing.
    """
    import re

    text = f"{reason}\n{detail}".lower()
    text = re.sub(r"\d{4}-\d{2}-\d{2}t[\d:.]+z?", "<ts>", text)
    text = re.sub(r"(/[\w.\-]+)+", "<path>", text)
    text = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", text)
    text = re.sub(r"\d+", "<n>", text)
    return hashlib.sha256(("is542.error-signature.v1\n" + text).encode()).hexdigest()


def run_spec(
    spec,
    adapter,
    driver,
    passwords=None,
    only=None,
    slot_id=None,
    slot_dir=None,
    abort=None,
):
    from scripts.functional_scenarios import SCENARIOS

    scenarios = SCENARIOS[spec]
    if only is not None:
        scenarios = [(i, f) for i, f in scenarios if i in only]
    run = Run(spec, adapter, driver, passwords, slot_id, slot_dir)
    checks = CONTRACT_CHECKS_FOR(spec) if only is None else []
    return run.execute(scenarios, abort, checks)


EXIT_CODES = {
    "ELIGIBLE": 0,
    "HARNESS_ERROR": 3,
    "INELIGIBLE": 10,
    "PARTIAL": 11,
    "PROTOCOL_EXCLUDED": 12,
    "ISOLATION_BROKEN": 13,
    "ABORTED": 14,
}  # 1 is never used, so an uncaught Python failure can't look like a verdict.


def harness_error_exit(error):
    """Top-level catch-all: any failure is HARNESS_ERROR, code 3."""
    code = getattr(error, "code", None) if isinstance(error, HarnessError) else None
    print(
        json.dumps(
            {
                "verdict": "HARNESS_ERROR",
                "artifact_result": False,
                "reason": code or f"uncaught-{type(error).__name__}",
                "detail": getattr(error, "detail", "")[:200]
                if isinstance(error, HarnessError)
                else "",
            }
        )
    )
    return EXIT_CODES["HARNESS_ERROR"]


def main(argv=None):
    """Only ``--fixture-only {A,B} [--broken MUTATION]...`` is accepted."""
    try:
        return _main(argv)
    except BaseException as error:  # noqa: BLE001 - classify every failure.
        if isinstance(error, KeyboardInterrupt):
            raise
        return harness_error_exit(error)


def _main(argv):
    argv = sys.argv[1:] if argv is None else argv
    from scripts.functional_fixtures import EXTRA_MUTATIONS, MUTATIONS, FixtureAdapter

    if len(argv) < 2 or argv[0] != "--fixture-only" or argv[1] not in SPEC_FILES:
        print(DENIED, file=sys.stderr)
        return 2
    spec, rest = argv[1], argv[2:]
    mutations = set()
    while rest:
        if (
            len(rest) >= 2
            and rest[0] == "--broken"
            and rest[1] in {*MUTATIONS[spec], *EXTRA_MUTATIONS}
        ):
            mutations.add(rest[1])
        else:
            print(DENIED, file=sys.stderr)
            return 2
        rest = rest[2:]
    driver = BrowserlessDriver()
    with FixtureAdapter(spec, mutations, acknowledge_fixture_only=True) as adapter:
        try:
            report = run_spec(spec, adapter, driver)
        finally:
            driver.close()
    report["fixture"] = {"owned": True, "mutations": sorted(mutations)}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return EXIT_CODES.get(report["verdict"], EXIT_CODES["HARNESS_ERROR"])


if __name__ == "__main__":
    # Run the CLI from the package module, so that fixtures and the run share one copy
    # of StartupFailure and the other exception classes.
    from scripts.functional_harness import main as package_main

    raise SystemExit(package_main())
