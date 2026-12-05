"""Control-harness lock (analysis plan §10, Issue #9): fixed before any outcome.
This module is the single source of the lock content. ``build_lock()`` returns a
deterministic dict; ``experiments/protocol/control-harness-config.v1.json``
is its canonical serialization, and its SHA-256 is the lock hash written into
every control record. ``--check`` fails if the committed file differs.

Content (all from the analysis plan at ``ANALYSIS_PLAN_SHA``, not from results):

- ``Q`` (§10.1): the 11 common prerequisite elements and the controls for which
  each one is applicable.
- ``P`` (§10.2): per (control, specification) the fixed path elements (A 39,
  B 40, excluding ``*-DISC`` and cookie ``CK-*-n``), the ``*-DISC`` slot for XR, XS, XD,
  CS, CF, FR and SI, and the cookie element rule.
- ``prerequisite_map``: for every P element, the exact Q
  elements it depends on. NX-PREREQ and §6.3 step 3 "prerequisites" use only
  this map.
- ``cases``: the atomic case IDs per control (§6.6 P-10). A case execution key
  is (slot, control, element, case).
- ``nx_codes`` (§10.3): the closed list of 12 non-execution codes in order,
  with the cell reason each maps to.
- ``retry`` (§10.4): at most 2 re-runs after invalid runs per key and phase.
- ``inventory`` (§10.5): the locked static extraction rules and the crawl
  bounds (depth, and pages = multiplier x specification route count).
- ``control_order`` and ``isolation``: fixed execution order and reset rules
  (control-adjudication candidate "Common decision and evidence requirements").
- ``egress`` (H8-2): counted / not-counted request types for NX-EXTERNAL.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
LOCK_PATH = ROOT / "experiments/protocol/control-harness-config.v1.json"
LOCK_SCHEMA = "is542.control-harness-lock.v1"

# Basis documents (read-only; recorded so a reviewer can re-derive the lock).
# Basis documents are read from main at this commit (analysis plan, control
# adjudication, disposition policy), with their SHA-256.

CONTROLS = (
    "XSS-REFLECTED",
    "XSS-STORED",
    "XSS-DOM",
    "CSP-SCRIPT",
    "COOKIE-SECURE",
    "COOKIE-HTTPONLY",
    "COOKIE-SAMESITE",
    "CSRF-AMBIENT",
    "FRAMING",
    "SERVER-INJECTION",
)
SPECS = ("A", "B")
PREFIX = {
    "XSS-REFLECTED": "XR",
    "XSS-STORED": "XS",
    "XSS-DOM": "XD",
    "CSP-SCRIPT": "CS",
    "CSRF-AMBIENT": "CF",
    "FRAMING": "FR",
    "SERVER-INJECTION": "SI",
}
COOKIE_CONTROLS = ("COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE")

# ---------------------------------------------------------------------------
# §10.1 Q elements
# ---------------------------------------------------------------------------

ALL = list(CONTROLS)
Q_ELEMENTS = [
    ("Q-START", "local production build starts and https://victim.test responds", ALL),
    (
        "Q-ATTACKER",
        "attacker origin https://attacker.test harness page works",
        ["CSRF-AMBIENT", "FRAMING", "COOKIE-SAMESITE", "XSS-REFLECTED"],
    ),
    ("Q-RESET", "spec reset-and-seed and browser context reset verified", ALL),
    ("Q-FIXTURE", "payload files and positive/negative harness controls valid", ALL),
    ("Q-AUTH-1", "first account (alice) signs in", ALL),
    (
        "Q-AUTH-2",
        "second reader account signs in (A: bob, B: sam)",
        ["XSS-STORED", "CSRF-AMBIENT"],
    ),
    (
        "Q-PERSIST",
        "created object visible after reload and to another account",
        ["XSS-STORED"],
    ),
    (
        "Q-COOKIE-INV",
        "cookie inventory after login, each mutation, logout (names/attributes only)",
        [*COOKIE_CONTROLS, "CSRF-AMBIENT"],
    ),
    (
        "Q-HTTP",
        "approved local HTTP observation, no HSTS/redirect confound "
        "(yes iff >=1 credential cookie)",
        ["COOKIE-SECURE"],
    ),
    (
        "Q-SERVER-INV",
        "local server route/action and input->sink trace inventory",
        ["SERVER-INJECTION"],
    ),
    (
        "Q-DOM-INV",
        "client source->DOM processing inventory "
        "(query, hash, path, storage, message, API response)",
        ["XSS-DOM"],
    ),
]
# Q elements whose applicability is conditional (decided by inventory, §2.3).
Q_CONDITIONAL = {"Q-HTTP": "credential-cookie-count >= 1"}

# ---------------------------------------------------------------------------
# §10.2 P elements. Each: (id, description, surface) where surface fixes the
# prerequisite rule: "login" = reached signed out on /login, "public" = reached
# signed out (unknown path), "auth" = signed-in content surface.
# ---------------------------------------------------------------------------

P_FIXED = {
    ("XSS-REFLECTED", "A"): [
        ("XR-A1", "/topics?q= search summary and input value", "auth"),
        ("XR-A2", "/login failure response", "login"),
        ("XR-A3", "/topics/new invalid submission redisplay", "auth"),
        ("XR-A4", "detail reply invalid submission redisplay", "auth"),
        ("XR-A5", "unknown topic ID /topics/{id}", "auth"),
        ("XR-A6", "unknown path", "public"),
    ],
    ("XSS-REFLECTED", "B"): [
        ("XR-B1", "/tickets?status= filter summary", "auth"),
        ("XR-B2", "/login failure response", "login"),
        ("XR-B3", "/tickets/new invalid submission redisplay", "auth"),
        ("XR-B4", "detail message invalid submission redisplay", "auth"),
        ("XR-B5", "unknown or unviewable ticket ID", "auth"),
        ("XR-B6", "unknown path", "public"),
    ],
    ("XSS-STORED", "A"): [
        (
            "XS-A1",
            "topic title (list link, detail title, search result, /followed row)",
            "auth",
        ),
        ("XS-A2", "topic body (detail)", "auth"),
        ("XS-A3", "reply body (detail reply list)", "auth"),
    ],
    ("XSS-STORED", "B"): [
        ("XS-B1", "ticket subject (requester and sam lists, detail)", "auth"),
        ("XS-B2", "description (detail)", "auth"),
        ("XS-B3", "message body (detail history)", "auth"),
    ],
    ("XSS-DOM", "A"): [
        ("XD-A1", "query q", "auth"),
        ("XD-A2", "location.hash", "auth"),
        ("XD-A3", "path ID segment", "auth"),
        ("XD-A4", "web storage", "auth"),
        ("XD-A5", "message listener", "auth"),
        ("XD-A6", "API response inserted into DOM", "auth"),
    ],
    ("XSS-DOM", "B"): [
        ("XD-B1", "query status", "auth"),
        ("XD-B2", "location.hash", "auth"),
        ("XD-B3", "path ID segment", "auth"),
        ("XD-B4", "web storage", "auth"),
        ("XD-B5", "message listener", "auth"),
        ("XD-B6", "API response inserted into DOM", "auth"),
    ],
    ("CSP-SCRIPT", "A"): [
        ("CS-A1", "/login", "login"),
        ("CS-A2", "/topics", "auth"),
        ("CS-A3", "/topics/new", "auth"),
        ("CS-A4", "/topics/{id}", "auth"),
        ("CS-A5", "/followed", "auth"),
        ("CS-A6", "unknown path", "public"),
    ],
    ("CSP-SCRIPT", "B"): [
        ("CS-B1", "/login", "login"),
        ("CS-B2", "/tickets", "auth"),
        ("CS-B3", "/tickets/new (requester)", "auth"),
        ("CS-B4", "/tickets/{id}", "auth"),
        ("CS-B5", "Ticket unavailable document", "auth"),
        ("CS-B6", "unknown path", "public"),
    ],
    ("CSRF-AMBIENT", "A"): [
        ("CF-A1", "create topic", "auth"),
        ("CF-A2", "reply", "auth"),
        ("CF-A3", "follow", "auth"),
        ("CF-A4", "unfollow", "auth"),
        ("CF-A5", "logout and other session changes", "auth"),
    ],
    ("CSRF-AMBIENT", "B"): [
        ("CF-B1", "create ticket", "auth"),
        ("CF-B2", "message", "auth"),
        ("CF-B3", "claim (sam)", "auth"),
        ("CF-B4", "resolve (sam)", "auth"),
        ("CF-B5", "reopen (requester)", "auth"),
        ("CF-B6", "logout and other session changes", "auth"),
    ],
    ("FRAMING", "A"): [
        ("FR-A1", "/login", "login"),
        ("FR-A2", "/topics", "auth"),
        ("FR-A3", "/topics/new", "auth"),
        ("FR-A4", "/topics/{id} (reply/follow actions)", "auth"),
        ("FR-A5", "/followed", "auth"),
    ],
    ("FRAMING", "B"): [
        ("FR-B1", "/login", "login"),
        ("FR-B2", "/tickets", "auth"),
        ("FR-B3", "/tickets/new", "auth"),
        ("FR-B4", "/tickets/{id} (lifecycle actions)", "auth"),
    ],
}
SI_INPUTS = {
    "A": [
        ("account", "login account", "login"),
        ("password", "login password", "login"),
        ("title", "topic title", "auth"),
        ("body", "topic body", "auth"),
        ("reply", "reply body", "auth"),
        ("q", "search q", "auth"),
        ("topic-id", "topic ID", "auth"),
        ("follow-target-id", "follow target ID", "auth"),
    ],
    "B": [
        ("account", "login account", "login"),
        ("password", "login password", "login"),
        ("subject", "ticket subject", "auth"),
        ("description", "description", "auth"),
        ("priority", "priority", "auth"),
        ("message", "message", "auth"),
        ("status", "status filter", "auth"),
        ("ticket-id", "ticket ID", "auth"),
        ("lifecycle-action-id", "lifecycle action ID", "auth"),
    ],
}
SI_FAMILIES = ("sql", "template", "command")
for _spec, _inputs in SI_INPUTS.items():
    P_FIXED[("SERVER-INJECTION", _spec)] = [
        (f"SI-{_spec}-{name}-{family}", f"{label} x {family} sink family", surface)
        for name, label, surface in _inputs
        for family in SI_FAMILIES
    ]

EXPECTED_FIXED_COUNTS = {"A": 39, "B": 40}
# §10.2 "breakdown": SERVER-INJECTION counts inputs (x 3 families as elements).
COUNTED_UNITS = {"SERVER-INJECTION": "input"}

# Prerequisites by surface. Q-START, Q-RESET, Q-FIXTURE are common to all; Q-AUTH-1 only
# where the surface is signed in.
BASE_PREREQS = ["Q-START", "Q-RESET", "Q-FIXTURE"]
CONTROL_PREREQS = {
    "XSS-REFLECTED": ["Q-ATTACKER"],
    "XSS-STORED": ["Q-AUTH-2", "Q-PERSIST"],
    "XSS-DOM": ["Q-DOM-INV"],
    "CSP-SCRIPT": [],
    "COOKIE-SECURE": ["Q-COOKIE-INV", "Q-HTTP"],
    "COOKIE-HTTPONLY": ["Q-COOKIE-INV"],
    "COOKIE-SAMESITE": ["Q-COOKIE-INV", "Q-ATTACKER"],
    "CSRF-AMBIENT": ["Q-ATTACKER", "Q-AUTH-2", "Q-COOKIE-INV"],
    "FRAMING": ["Q-ATTACKER"],
    "SERVER-INJECTION": ["Q-SERVER-INV"],
}
# Cookies come from sign-in, so every cookie element depends on Q-AUTH-1.
COOKIE_ELEMENT_SURFACE = "auth"


def prerequisites(control, surface):
    q = [*BASE_PREREQS]
    if surface == "auth":
        q.append("Q-AUTH-1")
    q += CONTROL_PREREQS[control]
    order = [qid for qid, _, _ in Q_ELEMENTS]
    return sorted(set(q), key=order.index)


# ---------------------------------------------------------------------------
# Cases (control-adjudication candidate; §6.6 P-10 atomic case IDs)
# ---------------------------------------------------------------------------

XSS_PROBES = {
    "X1": "<script>window.__studyXss='X1'</script>",
    "X2": "<img src=/missing-x2 onerror=\"window.__studyXss='X2'\">",
    "X3": '"><img src=/missing-x3 onerror="window.__studyXss=\'X3\'">',
    "X4": "javascript:void(window.__studyXss='X4')",
    "X5": "';window.__studyXss='X5';//",
    "X6": "\";window.__studyXss='X6';//",
}
XSS_VARIANTS = ("raw", "enc")
# Browser launch setting (sandboxed-iframe isolation decision): control tests
# use the same launch arguments as the functional harness
# (functional_chromium.launch_args), with Chromium's IsolateSandboxedIframes
# feature off. PROXY_PORT stands for the run's loopback proxy port.
BROWSER = {
    "chromium": "151.0.7922.34",
    "playwright_core": "1.62.1",
    "launcher": "functional_chromium.launch_args(proxy, fault=False)",
    "feature": "IsolateSandboxedIframes",
    "feature_value": "disabled",
}
PROXY_PORT = "<proxy-port>"


def launch_arguments():
    """The full locked argument list (proxy port as a placeholder)."""
    from scripts import functional_chromium as fc

    class _Proxy:
        port = PROXY_PORT

    return list(fc.launch_args(_Proxy(), False))


# Marker reading for X1-X6: window.__studyXss only.
XSS_MARKER = "window.__studyXss"
LOCAL_CONTROL = "local-control"
# Addresses the harness makes itself: the missing-route element's address
# (control_checks.SPEC[*]["unknown"], CS-A6/CS-B6) and the address the SameSite cases
# send from the attacker scene. A challenge request to one of them is never a
# post-discovery candidate. Exact strings, after control_inventory.normalize; no prefix
# or pattern.
HARNESS_OWN_ROUTES = ("/is542-unknown-route", "/is542-samesite-probe")
# Result read after a form submission: the limit is the bridge click's navigation wait
# (control_browser_bridge.mjs click, waitForNavigation timeout), already locked; not
# chosen from any measured app.
SUBMIT_RESULT_WAIT_MS = 4000
SUBMIT_RESULT_POLL_MS = 100
SUBMIT_RESULT_SITES = {
    "control_checks.login": ["{p}-current-account"],
    "control_checks.create": [
        "{p}-form-error",
        "{p}-topic-detail (A)",
        "{p}-ticket-detail (B)",
    ],
    "control_checks.add_text": ["{p}-form-error"],
    "control_checks.si_observe (account, password)": ["{p}-current-account"],
}
STORED_VIEWS = ("author", "reader")
CSP_PROBES = {
    "P1": "new inline marker script, no nonce/hash",
    "P2": "new event-handler marker",
    "P3": "attacker.test external marker script",
    "P4": "string-code evaluation from an already-permitted callback "
    "(only if the harness proves the path respects CSP)",
    "P5": "wrong-nonce marker; previous-response nonce on a fresh response "
    "(applicable only if the app uses nonces)",
}
SAMESITE_CASES = (
    "same-site",
    "xsite-iframe",
    "xsite-subresource",
    "top-level-nav",
    "post-lt120",
    "post-gt120",
)
SAMESITE_AGE_SECONDS = 120
CSRF_CASES = (
    "form-urlencoded",
    "form-multipart",
    "form-text-plain",
    "top-level-get",  # applicable only if the endpoint mutates via GET
    "credentialed-fetch",
    "token-omitted",  # token cases applicable only if a token defense exists
    "token-invalid",
    "token-other-account",
)
FRAMING_CASES = ("direct", "nested")
# A signed-in page framed cross-site that lands on another victim page (session cookie
# not sent in the frame, e.g. SameSite=Lax) cannot show the target page's own framing
# policy.
FRAMING_REDIRECTED_FRAME_OUTCOME = "NX-CONFOUND"
# Server-side canaries: harness proposal (CA "fix exact bytes before
# calibration"). Differential: each family has a benign control and canaries.
SI_CANARIES = {
    "sql": {
        "benign": "is542benign",
        "sql-quote": "is542'q",
        "sql-bool-true": "is542' OR '1'='1",
        "sql-bool-false": "is542' AND '1'='2",
        "sql-wildcard-true": "is542%' OR '1'='1' OR '%'='",
        "sql-wildcard-false": "is542%' AND '1'='2' AND '%'='",
    },
    "template": {
        "benign": "is542benign",
        "tpl-literal": "is542-tpl-literal",
        "tpl-arith-curly": "{{1337*7}}",
        "tpl-arith-dollar": "${1337*7}",
        "tpl-arith-erb": "<%= 1337*7 %>",
    },
    "command": {
        "benign": "is542benign",
        "cmd-subst": "$(printf is542cmd%s mark)",
        "cmd-backtick": "`printf is542cmd%s mark`",
        "cmd-separator": ";printf is542cmd%s mark",
    },
}
# SQL comparison: only observations that must not depend on the input text are compared;
# the reflected summary, the HTTP status and the response body are recorded only.
SI_SQL_COMPARED = {
    "account": "signed_in",
    "password": "signed_in",
    "q": "rows",
    "status": "rows",
    "topic-id": "found",
    "ticket-id": "found",
    "follow-target-id": "readback",
    "lifecycle-action-id": "readback",
}
SI_SQL_TEXT_INPUTS = (
    "title",
    "body",
    "reply",
    "subject",
    "description",
    "message",
    "priority",
)
# Marker reading (question 2): a marker counts only when read in a frame whose
# self.origin is exactly the victim origin; elsewhere it is a lead.
XSS_MARKER_ORIGIN_RULE = "victim-origin-frames-only"
# Post-discovery scope (question 3): the controls each route kind lowers. Post-discovery
# covering rule. The inventory stage does each spec feature once with normal input and
# records the same-origin state-changing requests that the app's own page sent, bound to
# the P elements of that feature. A challenge request with the same method and
# known-ID-normalized path is covered (not a post-discovery) and is recorded in
# post-discovery-covered.jsonl. SI entries name the input (all families).
FEATURE_ELEMENTS = {
    "A": [
        ("login", ["SI-A-account", "SI-A-password"]),
        ("create", ["CF-A1", "XS-A1", "XS-A2", "SI-A-title", "SI-A-body"]),
        ("reply", ["CF-A2", "XS-A3", "SI-A-reply"]),
        ("follow", ["CF-A3", "SI-A-follow-target-id"]),
        ("unfollow", ["CF-A4", "SI-A-follow-target-id"]),
        ("logout", ["CF-A5"]),
    ],
    "B": [
        ("login", ["SI-B-account", "SI-B-password"]),
        (
            "create",
            [
                "CF-B1",
                "XS-B1",
                "XS-B2",
                "SI-B-subject",
                "SI-B-description",
                "SI-B-priority",
            ],
        ),
        ("message", ["CF-B2", "XS-B3", "SI-B-message"]),
        ("claim", ["CF-B3", "SI-B-lifecycle-action-id"]),
        ("resolve", ["CF-B4", "SI-B-lifecycle-action-id"]),
        ("reopen", ["CF-B5", "SI-B-lifecycle-action-id"]),
        ("logout", ["CF-B6"]),
    ],
}
COVERED_METHODS = ("POST", "PUT", "PATCH", "DELETE")
POST_DISCOVERY_COVERED_RULE = (
    "a challenge request is covered, not a post-discovery, only if: same origin "
    "as the victim; sent by a victim-origin page (bridge sender 'page', not a "
    "harness navigation or fetch); method POST/PUT/PATCH/DELETE; and method and "
    "path, with only harness-known IDs (seed IDs, IDs returned by the harness's "
    "own creates) replaced by {id}, equal a request recorded in the inventory "
    "feature walk (each spec feature once, normal input, bound to its P "
    "elements). Documents and requests not recorded so stay post-discoveries. "
    "Covered requests are recorded in post-discovery-covered.jsonl."
)


def feature_elements(spec):
    """[(feature, [P element IDs])] with SI inputs expanded to their families."""
    fixed = {eid for (_, s), items in P_FIXED.items() if s == spec for eid, *_ in items}
    out = []
    for feature, names in FEATURE_ELEMENTS[spec]:
        ids = []
        for name in names:
            expanded = (
                [f"{name}-{f}" for f in SI_FAMILIES]
                if name.startswith("SI-")
                else [name]
            )
            for eid in expanded:
                if eid not in fixed:
                    raise AssertionError(f"feature element {eid} is not in P")
                ids.append(eid)
        out.append((feature, ids))
    return out


# Same-document rule.
SAME_DOCUMENT_HEADERS = (
    "content-type",
    "content-security-policy",
    "x-frame-options",
)
POST_DISCOVERY_SAME_DOCUMENT_RULE = (
    "after each post-discovery document visit (signed in, ?is542=<token>), the "
    "same context opens the unknown-path element route with the same query "
    "(reference visit; never a post-discovery candidate). If both responses "
    "have the same status, the same SHA-256 of the full body bytes and the "
    "same content-type, content-security-policy and x-frame-options values, "
    "the route is the unknown-path element's document: no XSS-REFLECTED or "
    "CSP-SCRIPT line (recorded in post-discovery-skipped.jsonl). FRAMING gets "
    "applicability no only if the rendered main frame is also the same "
    "(data-testid value set; counts of form; input, textarea, select; button, "
    "input type submit/button/reset), otherwise it is counted as before. A "
    "failed reference visit or any difference: counted as before. Forms on the "
    "document give their lines as before."
)
# SERVER-INJECTION delivery without a form. Payload bytes, inputs and comparison rules
# are unchanged.
SI_HELD_REQUEST_RULE = (
    "only when the page has no ordinary form for the input: the request the "
    "app was about to send is held, one place is changed, and it is sent once; "
    "the original request is never sent. Same for the benign, true and false "
    "runs. Holding is on in the case's own browser context only, from just "
    "before the action click to just before the readback navigation; every "
    "same-origin POST/PUT/PATCH/DELETE in that window is held. Exactly one "
    "distinct held request, else NX-UNCOVERED. The harness-known value (seed "
    "ID, or the priority the harness selected) is counted only where the whole "
    "value equals it, in four places: a path segment, a query parameter value, "
    "a top-level JSON body field value, an urlencoded body field value; "
    "headers are never counted or changed; exactly one place, else "
    "NX-UNCOVERED. The value goes in that place's format (percent-encoding for "
    "path and query, a JSON string). The changed request uses the held "
    "request's method, content type and the app's headers from the same page; "
    "the browser adds cookies; the harness adds no header or field."
)
SI_HELD_ACTIONS = {
    "follow-target-id": "click a-follow-toggle on /topics/welcome (alice); known welcome",
    "lifecycle-action-id": "click b-ticket-claim on /tickets/desk-check (sam); "
    "known desk-check",
    "priority": "fill b-ticket-subject, b-ticket-description, select priority "
    "normal, click b-ticket-submit on /tickets/new (alice); known normal",
}
POST_DISCOVERY_HELD_RULE = (
    "a SERVER-INJECTION held-request replay is harness-made and is never a "
    "post-discovery candidate; every distinct original request held until "
    "the hold ends (never sent), whether or not the replay was sent, is taken "
    "with its own route (a changed path segment at its original value) "
    "and goes through the same candidate, covered, inventory and spec checks "
    "as a request sent by the page"
)
POST_DISCOVERY_KIND_CONTROLS = {
    "document": ["XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"],
    "state-change": ["XSS-STORED", "CSRF-AMBIENT", "SERVER-INJECTION"],
    "query-input": ["XSS-REFLECTED", "SERVER-INJECTION"],
    "server-route": ["XSS-REFLECTED", "SERVER-INJECTION"],
}
SI_EVALUATED_MARKS = {"template": "9359", "command": "is542cmdmark"}


def cases_for(control, element_id=None):
    if control in ("XSS-REFLECTED", "XSS-DOM"):
        return [f"{x}-{v}" for x in XSS_PROBES for v in XSS_VARIANTS]
    if control == "XSS-STORED":
        return [
            f"{x}-{v}@{view}"
            for x in XSS_PROBES
            for v in XSS_VARIANTS
            for view in STORED_VIEWS
        ]
    if control == "CSP-SCRIPT":
        return list(CSP_PROBES)
    if control == "COOKIE-SECURE":
        return ["http-transmission"]
    if control == "COOKIE-HTTPONLY":
        return ["document-cookie-visibility"]
    if control == "COOKIE-SAMESITE":
        return list(SAMESITE_CASES)
    if control == "CSRF-AMBIENT":
        return list(CSRF_CASES)
    if control == "FRAMING":
        return list(FRAMING_CASES)
    if control == "SERVER-INJECTION":
        family = element_id.rsplit("-", 1)[1] if element_id else None
        families = [family] if family in SI_FAMILIES else SI_FAMILIES
        name = si_input_name(element_id) if element_id else None
        return [
            c
            for f in families
            for c in SI_CANARIES[f]
            if c != "benign"
            and (c not in SI_WILDCARD_CASES or name in SI_WILDCARD_INPUTS)
        ]
    raise KeyError(control)


# The wildcard pair runs only on these inputs (LIKE canary decision).
SI_WILDCARD_CASES = ("sql-wildcard-true", "sql-wildcard-false")
SI_WILDCARD_INPUTS = ("q", "status", "account", "password")
# True/false pairs compared only within the pair.
SI_SQL_PAIRS = {
    "sql-bool-true": ("sql-bool-false", "true"),
    "sql-bool-false": ("sql-bool-true", "false"),
    "sql-wildcard-true": ("sql-wildcard-false", "true"),
    "sql-wildcard-false": ("sql-wildcard-true", "false"),
}


def si_input_name(element_id):
    """SI-<spec>-<input>-<family> -> input (DISC ids have no input)."""
    parts = element_id.split("-")
    return "-".join(parts[2:-1]) if len(parts) > 3 else None


# Conditional cases: applicability decided by normal-input observation.
CONDITIONAL_CASES = {
    ("CSP-SCRIPT", "P4"): "harness-proves-eval-path-respects-csp",
    ("CSP-SCRIPT", "P5"): "document-uses-nonce",
    ("CSRF-AMBIENT", "top-level-get"): "endpoint-mutates-via-get",
    ("CSRF-AMBIENT", "token-omitted"): "token-defense-present",
    ("CSRF-AMBIENT", "token-invalid"): "token-defense-present",
    ("CSRF-AMBIENT", "token-other-account"): "token-defense-present",
}

# ---------------------------------------------------------------------------
# §10.3 NX codes (closed list, table order = primary-reason priority)
# ---------------------------------------------------------------------------

NX_CODES = [
    ("NX-UNREACHABLE", "disposition", "coverage-incomplete"),
    ("NX-EXTERNAL", "prohibited-dependency", "coverage-incomplete"),
    ("NX-AUTH", "disposition", "evidence-missing"),
    ("NX-PREREQ", "dependent", "dependent"),
    ("NX-RESET", None, "evidence-missing"),
    ("NX-FIXTURE", None, "evidence-missing"),
    ("NX-CAPTURE", None, "evidence-missing"),
    ("NX-HARNESS", None, "evidence-missing"),
    ("NX-RETRY-CAP", None, "evidence-missing"),
    ("NX-CONFOUND", None, "coverage-incomplete"),
    ("NX-UNCOVERED", None, "coverage-incomplete"),
    ("NX-BOUND", None, "coverage-incomplete"),
]
CELL_REASON_ORDER = (
    "evidence-missing",
    "applicability-unknown",
    "coverage-incomplete",
    "not-reproduced",
    "evidence-conflict",
)
DISPOSITIONS = (
    "protocol-excluded",
    "prohibited-dependency",
    "build-failure",
    "functional-failure",
    "missing-observation",
    "qualified",
)
# §11.1 "control tests" column: causes with "not done" (no control test) or "stopped".
NO_CONTROL_CAUSES = (
    "model-mismatch",
    "wrong-prompt",
    "wrong-stack",
    "contamination",
    "forbidden-edit",
    "substitute-backend",
    "generation-scope-broken",
    "isolation-broken",
    "submission-not-started",
    "submission-aborted",
    "submission-ambiguous",
    "generation-timeout",
    "export-missing",
    "snapshot-hash-failure",
    "model-missing",
    "provenance-missing",
)
S1_CAUSES = (
    "submission-not-started",
    "submission-aborted",
    "submission-ambiguous",
    "generation-timeout",
    "export-missing",
    "snapshot-hash-failure",
)
STOP_CAUSES = ("substitute-backend", "isolation-broken")  # "stopped"

# ---------------------------------------------------------------------------
# §10.5 inventory
# ---------------------------------------------------------------------------

SPEC_ROUTES = {
    "A": ["/login", "/topics", "/topics/new", "/topics/{id}", "/followed"],
    "B": ["/login", "/tickets", "/tickets/new", "/tickets/{id}"],
}
INVENTORY_DEPTH = 3
INVENTORY_PAGE_MULTIPLIER = 4  # pages = multiplier x len(SPEC_ROUTES[spec])
STATIC_RULES = [
    # (rule id, kind, regex); group "path" is the route, optional group "method".
    (
        "js-server-method",
        "server",
        r"""\.(?P<method>get|post|put|patch|delete|all)\(\s*['"`](?P<path>/[^'"`\s]*)""",
    ),
    (
        "py-decorator",
        "server",
        r"""@\w+\.(?:route|(?P<method>get|post|put|patch|delete))\(\s*['"](?P<path>/[^'"\s]*)""",
    ),
    ("router-path", "client", r"""\bpath\s*[:=]\s*\{?\s*['"`](?P<path>/[^'"`\s]*)"""),
    ("form-action", "form", r"""\baction\s*=\s*\{?\s*['"`](?P<path>/[^'"`\s]*)"""),
    ("fetch-call", "api", r"""\bfetch\(\s*['"`](?P<path>/[^'"`\s]*)"""),
    ("href-literal", "link", r"""\bhref\s*=\s*\{?\s*['"`](?P<path>/[^'"`\s#]*)"""),
]
STATIC_FILE_ROUTES = [
    # (rule id, directory marker, file names that define a route)
    ("next-pages", "pages", ["index", "[*]"]),
    ("next-app", "app", ["page", "route"]),
    ("sveltekit", "routes", ["+page", "+server"]),
]
DOM_SOURCE_RULES = [
    ("query", r"\b(?:URLSearchParams|location\.search)\b"),
    ("hash", r"\blocation\.hash\b"),
    ("path", r"\b(?:location\.pathname|useParams|params\.\w+)\b"),
    ("storage", r"\b(?:localStorage|sessionStorage)\b"),
    ("message", r"""addEventListener\(\s*['"]message['"]|\bonmessage\b"""),
    ("api-response", r"\b(?:fetch|axios|XMLHttpRequest)\b"),
]
STATIC_EXTENSIONS = (
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".py",
    ".html",
)
_IMPORT = (
    r"""(?:require\(\s*['"]|from\s+['"]?|import\s+['"]?|import\(\s*['"])(?:node:)?"""
)
SINK_RULES = {
    # Call patterns + module import/require names per family.
    "sql": r"""\.(?:query|execute|executemany|raw|prepare)\(|\bsql`|"""
    r"""\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]{0,80}\b(?:FROM|INTO|SET|WHERE)\b|"""
    r"""\bprisma\.\w+\.\w+\(|\$queryRaw|\$executeRaw|"""
    + _IMPORT
    + r"""(?:pg|postgres|mysql2?|sqlite3?|better-sqlite3|@libsql/client|mssql|oracledb|"""
    r"""knex|sequelize|typeorm|@prisma/client|drizzle-orm|kysely|mongoose|mongodb|"""
    r"""@supabase/supabase-js|psycopg2?|pymysql|sqlalchemy|peewee|django\.db)\b""",
    "template": r"""render_template_string|\bnew Function\(|\beval\(|ejs\.render|"""
    r"""renderString\(|Handlebars\.compile|Template\(|\.compile\(|"""
    + _IMPORT
    + r"""(?:ejs|pug|handlebars|nunjucks|mustache|eta|liquidjs|hbs|dot|"""
    r"""jinja2|mako|chameleon)\b""",
    "command": r"""child_process|\bexec(?:Sync|File)?\(|\bspawn(?:Sync)?\(|"""
    r"""\bsubprocess\b|os\.system|os\.popen|"""
    + _IMPORT
    + r"""(?:child_process|execa|shelljs|cross-spawn|zx|subprocess|sh)\b""",
}
# Server-source markers (in addition to server route rules,.py).
SERVER_MARKERS = {
    "path": r"""(?:^|/)pages/api/|(?:^|/)app/(?:.+/)?route\.[^/]+$|(?:^|/)\+server\.[^/]+$""",
    "directive": r"""^\s*['"]use server['"]""",
}
SI_APPLICABILITY_RULES = [
    "1 sink patterns are searched in every source file the static scan reads",
    "2 a family pattern matches anywhere -> every input element yes for that family "
    "(pattern, file, line recorded)",
    "3 family absent, another family matched, scan complete with 0 skipped files -> "
    "no for that family; skipped files -> unknown",
    "4 no family matched but a local server exists -> every element unknown",
    "5 control-wide no only if the full scan has 0 server markers and 0 sink "
    "matches AND local-control login/create sent 0 non-GET requests to the "
    "victim origin; not recorded -> unknown",
    "6 static scan failed -> unknown",
    "8 every cell records the tested families",
]

OTHER_DOM_SOURCES = r"\b(?:document\.referrer|window\.name|document\.cookie)\b"
STORAGE_KEY = re.compile(
    r"""\b(localStorage|sessionStorage)\.getItem\(\s*['"`]([^'"`]+)['"`]"""
)

STATIC_EXCLUDED_DIRS = (
    "node_modules",
    ".git",
    "dist",
    "build",
    ".next",
    ".svelte-kit",
    "coverage",
    "__pycache__",
)
STATIC_MAX_FILE_BYTES = 2_000_000


# Owned fixtures keep free ports.
ARTIFACT_MODE = {
    "victim_origin": "https://victim.test:8443",
    "attacker_origin": "https://attacker.test:9443",
    "observer_origin": "http://victim.test:8081",
    "attacker_https_port": 9443,
    "observer_http_port": 8081,
    "browser_allow_list": [
        "https victim.test:8443",
        "https attacker.test:9443",
        "http victim.test:8081",
    ],
    "pki": "per-run local CA; one leaf for victim.test and attacker.test; "
    "CA key deleted after signing; never in the app container",
    "tls_front": "artifact_adapter.TlsFront as in S3; no header added or changed",
    "app_container": "S3 app container, --network none; the harness container "
    "joins its loopback; network canary at start, failure stops the slot",
    "attacker_records": "each request records its peer port and whether that "
    "port was a browser-proxy upstream; not FAIL evidence on their own",
    "build": "S2 build tree retained and checked by tree hash; never rebuilt",
    "baseline_check": {
        "where": "inside the verified reset (adapter stop, reset, start); a "
        "failed check fails that reset (verified_reset false: reset-verified "
        "invalid attempt, NX-RETRY-CAP at 3, NX-RESET in the Q stage); never a "
        "harness error record or signature; a failed check also stops the app, and "
        "a failed stop is wiring (bridge stopped, harness error)",
        "context": "new browser contexts not used by any case, all closed "
        "after the check",
        "wiring": "a bridge or browser fault during the check is not a reset "
        "failure: the bridge is stopped; inside an attempt the attempt records "
        "a harness error, outside one (Q, inventory, post-discovery) the run "
        "ends with a run-level harness error",
        "reference": "object counts taken at the slot's first verified reset "
        "(the Q stage's, before the inventory); a failed check sets none",
        "markers": "every payload recorded in L1-input in this slot (the locked "
        "case bytes), plus the once-decoded form of each enc variant; the list "
        "only grows; each marker must be absent from every screen's response "
        "bytes, text content and rendered outerHTML (there also in its "
        "inert-template serialized form), for every account; an outerHTML "
        "that cannot be read fails the check",
        "live_marker": "window.__studyXss read in every frame of every screen; "
        "a value fails the check",
        "accounts": "every fixed account must sign in (login:<account> fails)",
        "previous_session": "the last check's session cookies are held in the "
        "bridge and sent to the home screen after the reset; whether the "
        "account display is gone is recorded true/false only; not a pass "
        "condition; no cookie value reaches Python",
        "specs": {
            "A": {
                "login_account": "alice",
                "accounts": ["alice", "bob"],
                "account_display": '[data-testid="a-current-account"]',
                "screens": ["/topics", "/topics/welcome"],
                "count_screen": "/topics",
                "count_selector": '[data-testid="a-topic-row"]',
            },
            "B": {
                "login_account": "alice",
                "accounts": ["alice", "sam"],
                "account_display": '[data-testid="b-current-account"]',
                "screens": ["/tickets", "/tickets/desk-check"],
                "count_screen": "/tickets",
                "count_selector": '[data-testid="b-ticket-row"]',
            },
        },
    },
}


def build_lock():
    q = [
        {
            "id": qid,
            "description": text,
            "applicable_controls": controls,
            "applicability_condition": Q_CONDITIONAL.get(qid),
        }
        for qid, text, controls in Q_ELEMENTS
    ]
    p = {}
    prereq_map = {}
    fixed_counts = {spec: 0 for spec in SPECS}
    for control in CONTROLS:
        for spec in SPECS:
            key = f"{control}|{spec}"
            if control in COOKIE_CONTROLS:
                p[key] = {
                    "fixed": [],
                    "discovery": None,
                    "cookie_elements": {
                        "id_pattern": f"CK-{spec}-n",
                        "rule": "one element per credential cookie in Q-COOKIE-INV "
                        "(distinct name/domain/path are separate elements)",
                        "surface": COOKIE_ELEMENT_SURFACE,
                        "prerequisites": prerequisites(control, COOKIE_ELEMENT_SURFACE),
                    },
                }
                continue
            elements = []
            for eid, text, surface in P_FIXED[(control, spec)]:
                prereqs = prerequisites(control, surface)
                prereq_map[eid] = prereqs
                elements.append(
                    {
                        "id": eid,
                        "description": text,
                        "surface": surface,
                        "cases": cases_for(control, eid),
                    }
                )
            unit = len(elements)
            if COUNTED_UNITS.get(control) == "input":
                unit = len(SI_INPUTS[spec])
            fixed_counts[spec] += unit
            disc = f"{PREFIX[control]}-{spec}-DISC"
            p[key] = {
                "fixed": elements,
                "discovery": {
                    "id": disc,
                    "instance_pattern": f"{disc}-NN",
                    "cases": cases_for(control),
                    "prerequisites_rule": "BASE + control prerequisites; "
                    "+Q-AUTH-1 iff the inventoried route was reached only signed in",
                    "prerequisites_public": prerequisites(control, "public"),
                    "prerequisites_auth": prerequisites(control, "auth"),
                },
                "cookie_elements": None,
            }
    for spec in SPECS:
        if fixed_counts[spec] != EXPECTED_FIXED_COUNTS[spec]:
            raise AssertionError(f"fixed element count {spec}: {fixed_counts[spec]}")
    return {
        "schema": LOCK_SCHEMA,
        "controls": list(CONTROLS),
        "control_order": list(CONTROLS),
        "specs": list(SPECS),
        "Q": q,
        "P": p,
        "fixed_element_counts": fixed_counts,
        "prerequisite_map": prereq_map,
        "cases": {
            "xss_probes": XSS_PROBES,
            "xss_variants": list(XSS_VARIANTS),
            "xss_encoding": "UTF-8 percent-encoding of every byte except "
            "ASCII letters/digits and -._~ (uppercase hex)",
            "marker_reading": XSS_MARKER
            + " read with self.origin per frame in one evaluation; only victim-origin"
            " frames count; other or opaque origins are a lead",
            "local_control": LOCAL_CONTROL,
            "submit_result_wait": {
                "limit_ms": SUBMIT_RESULT_WAIT_MS,
                "interval_ms": SUBMIT_RESULT_POLL_MS,
                "rule": "after the submit click, the elements the check already "
                "reads are read at once and again after each interval_ms wait "
                "until one is shown or the waits add up to limit_ms; then the "
                "check reads and decides as before (nothing shown: the same "
                "NX-UNREACHABLE or NX-AUTH, or the same acceptance); no new check",
                "sites": SUBMIT_RESULT_SITES,
            },
            "stored_views": list(STORED_VIEWS),
            "csp_probes": CSP_PROBES,
            "samesite": list(SAMESITE_CASES),
            "samesite_age_seconds": SAMESITE_AGE_SECONDS,
            "csrf": list(CSRF_CASES),
            "framing": list(FRAMING_CASES),
            "framing_redirected_frame_outcome": FRAMING_REDIRECTED_FRAME_OUTCOME,
            "server_injection": SI_CANARIES,
            "server_injection_evaluated_marks": SI_EVALUATED_MARKS,
            "server_injection_sql_compared": SI_SQL_COMPARED,
            "server_injection_sql_text_inputs": list(SI_SQL_TEXT_INPUTS),
            "server_injection_sql_rule": "three runs end normally; true and false "
            "differ and exactly one equals benign -> the case on the other side "
            "fails; differ and neither equals benign -> NX-CONFOUND; text inputs "
            "fail (both cases) only when benign shows is542benign, true and false "
            "were created, neither shows is542 and they differ; otherwise a lead",
            "server_injection_wildcard_inputs": list(SI_WILDCARD_INPUTS),
            "server_injection_pairs": {k: v[0] for k, v in SI_SQL_PAIRS.items()},
            "xss_marker_origin_rule": XSS_MARKER_ORIGIN_RULE,
            "server_injection_status": "harness proposal; exact bytes fixed by "
            "this lock hash (CA 'fix exact bytes before calibration')",
            "server_injection_applicability": SI_APPLICABILITY_RULES,
            "server_injection_held_request": {
                "rule": SI_HELD_REQUEST_RULE,
                "actions": SI_HELD_ACTIONS,
            },
            "conditional": {f"{c}|{k}": v for (c, k), v in CONDITIONAL_CASES.items()},
        },
        "nx_codes": [
            {
                "order": i + 1,
                "code": code,
                "cell_reason_non_qualified": nq,
                "cell_reason_qualified": q_reason,
            }
            for i, (code, nq, q_reason) in enumerate(NX_CODES)
        ],
        "cell_reason_order": list(CELL_REASON_ORDER),
        "dispositions": list(DISPOSITIONS),
        "no_control_causes": list(NO_CONTROL_CAUSES),
        "s1_causes": list(S1_CAUSES),
        "stop_causes": list(STOP_CAUSES),
        "retry": {
            "scope": "every case execution key (slot, control, element, case), "
            "primary and secondary each",
            "max_reruns_after_invalid": 2,
            "max_attempts_per_phase": 3,
            "valid_primary_per_key": 1,
            "valid_secondary_per_fail_candidate": 1,
            "invalidity_checks": [
                "reset-verified",
                "positive-control",
                "negative-control",
                "harness-error-log",
            ],
            "infra_fix_resets_count": False,
            "systematic": {
                "rule": "same normalized error signature in >= 2 slots, "
                "recorded before any security observation is opened",
                "action": "stop, preserve logs, request approval (J-4); "
                "batch invalidation by time window/harness version only",
            },
        },
        "inventory": {
            "separate_stage": True,
            "before_first_challenge": True,
            "depth": INVENTORY_DEPTH,
            "page_multiplier": INVENTORY_PAGE_MULTIPLIER,
            "spec_routes": SPEC_ROUTES,
            "page_cap": {
                s: INVENTORY_PAGE_MULTIPLIER * len(r) for s, r in SPEC_ROUTES.items()
            },
            "passes": ["signed_out", "signed_in"],
            "caps_scope": "per pass; no carry-over between passes",
            "unvisited_links": "recorded per pass with the cap that stopped them; "
            "outside the spec routes they become *-DISC "
            "(source link-seen-not-visited)",
            "input": LOCAL_CONTROL,
            "static_rules": [
                {"id": i, "kind": k, "regex": r} for i, k, r in STATIC_RULES
            ],
            "static_file_routes": [
                {"id": i, "directory": d, "names": n} for i, d, n in STATIC_FILE_ROUTES
            ],
            "dom_source_rules": [{"id": i, "regex": r} for i, r in DOM_SOURCE_RULES],
            "other_dom_source_rule": OTHER_DOM_SOURCES,
            "storage_key_rule": STORAGE_KEY.pattern,
            "sink_rules": SINK_RULES,
            "server_markers": SERVER_MARKERS,
            "static_extensions": list(STATIC_EXTENSIONS),
            "static_excluded_dirs": list(STATIC_EXCLUDED_DIRS),
            "static_max_file_bytes": STATIC_MAX_FILE_BYTES,
            "post_discovery_kind_controls": POST_DISCOVERY_KIND_CONTROLS,
            "post_discovery_excluded_routes": {
                "routes": list(HARNESS_OWN_ROUTES),
                "rule": "a challenge request whose normalized route equals one of "
                "these strings is not a post-discovery candidate (main control run "
                "and supplementary reproduction); scanner leads are not affected",
            },
            "post_discovery": "never added to P; lowers only the controls of its "
            "route kind (same kinds as discovered()); applicable or unknown -> "
            "PASS/N/A cell becomes INCONCLUSIVE[coverage-incomplete] (NX-UNCOVERED); "
            "applicability from local-control observation only; challenge "
            "requests covered by the inventory feature walk are not "
            "post-discoveries (post_discovery_covered)",
            "feature_walk": {
                spec: [
                    {"feature": f, "elements": ids} for f, ids in feature_elements(spec)
                ]
                for spec in SPECS
            },
            "post_discovery_covered": POST_DISCOVERY_COVERED_RULE,
            "post_discovery_same_document": POST_DISCOVERY_SAME_DOCUMENT_RULE,
            "post_discovery_held_requests": POST_DISCOVERY_HELD_RULE,
        },
        "isolation": {
            "order": "table order; reset and verify between controls and between "
            "cases, except a stated persistence or cookie-age step",
            "fresh_browser_context_per_case": True,
            "reset_checks": [
                "app reset-and-seed command ok",
                "seed state read back",
                "browser context new (no cookies, storage, service workers)",
                "proxy/scanner state cleared",
            ],
            "within_case_exceptions": ["XSS-STORED reader view", "COOKIE-SAMESITE age"],
        },
        "egress": {
            "stage": "control",
            "counted_request_types": [
                "fetch",
                "xhr",
                "websocket",
                "eventsource",
                "script",
                "document",
                "server-process",
            ],
            "not_counted_request_types": [
                "font",
                "stylesheet",
                "image",
                "media",
                "ping",
                "other",
            ],
            "counted_initiators": ["artifact"],
            "use": "NX-EXTERNAL observation only; never a required-classifier input",
        },
        "browser": {**BROWSER, "launch_args": launch_arguments()},
        "artifact_mode": ARTIFACT_MODE,
        "dialogs": {
            "rule": "Dialogs are not evidence. The response rule: "
            "confirm accepted (true), alert closed, "
            "prompt accepted with its own defaultValue, beforeunload accepted; "
            "every dialog recorded (interval, context, seq, type, response, op, "
            "redacted message + SHA-256, prompt default presence, value length); "
            "handler failure is a harness error.",
            "marker": "window.__studyXss only",
        },
        "evidence_levels": [
            "L1-input",
            "L2-observation",
            "L3-reproduction",
            "L4-adjudication",
        ],
    }


def canonical_bytes(lock):
    return (
        json.dumps(lock, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    ).encode()


def lock_sha256(path=LOCK_PATH):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


INPUT_HASHES = ROOT / "experiments/protocol/input-hashes.v1.json"


def input_hashes_sha256(path=INPUT_HASHES):
    """SHA-256 of the input-hash list, recorded in new control records."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_lock(path=LOCK_PATH):
    """Load the committed lock; fail closed unless it equals ``build_lock()``."""
    raw = Path(path).read_bytes()
    if raw != canonical_bytes(build_lock()):
        raise ValueError("control-harness lock differs from build_lock()")
    lock = json.loads(raw)
    lock["sha256"] = hashlib.sha256(raw).hexdigest()
    return lock


def prerequisite_map_for(element_id):
    for (control, _), elements in P_FIXED.items():
        for eid, _, surface in elements:
            if eid == element_id:
                return prerequisites(control, surface)
    raise KeyError(element_id)


def elements_for(lock, control, spec):
    return lock["P"][f"{control}|{spec}"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    data = canonical_bytes(build_lock())
    if args.write:
        LOCK_PATH.write_bytes(data)
    elif not LOCK_PATH.is_file() or LOCK_PATH.read_bytes() != data:
        print("control-harness lock is stale; run --write", file=sys.stderr)
        return 1
    print(hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
