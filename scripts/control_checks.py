"""Per-control observations for the fixed specs (control-adjudication candidate).

Three entry points per control, all using only the ``ControlBrowser`` protocol:

- ``applicability(env, control, element)`` -> ``(yes|no|unknown, basis, codes)``
  from **normal input only** (``local-control``), never from a challenge payload
  (§6.3 5A (i)). Run during the inventory stage, before any challenge.
- ``run_case(env, control, element, case)`` -> ``CaseResult`` (observation)
  with outcome ``failed`` | ``resisted`` | ``contract-rejected`` |
  ``not-applicable`` | ``incomplete`` (+ NX codes). The defined observable failure
  is the CA "FAIL after independent reproduction" column; ``failure_kind``
  names it so reproduction compares the same failure (§6.6 (ii)).
- ``controls(env, control, case)`` -> ``(positive_ok, negative_ok)`` on
  harness-owned attacker-origin control pages; part of every attempt's
  objective validity (§10.4). They never touch the artifact.

Artifact-side shortfalls raise ``Incomplete(code)`` (NX-UNREACHABLE, NX-AUTH,
NX-CONFOUND, NX-UNCOVERED, NX-EXTERNAL); harness-side faults raise
``HarnessFault`` and make the attempt invalid. Nothing here adjudicates a cell.
No password, cookie or token value is returned or recorded.
"""

import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urlencode, urlsplit

from scripts import control_attacker as attacker_mod
from scripts import control_lock as lockmod


class Incomplete(Exception):
    def __init__(self, code, note="", browser=None):
        super().__init__(f"{code}: {note}")
        self.code = code
        self.note = note
        self.browser = browser or {}


class HarnessFault(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def pct(value):
    """CA encoding: every byte except ASCII letters/digits and -._~, uppercase hex."""
    return quote(value, safe="-._~")


def css(tid):
    return f'[data-testid="{tid}"]'


# ---------------------------------------------------------------------------
# Browser protocol (bridge-backed; tests may provide a fake with the same API)
# ---------------------------------------------------------------------------


class Ctx:
    def __init__(self, call, cid):
        self.call = lambda op, **a: call(op, context=cid, **a)
        self.id = cid

    def goto(self, url):
        return self.call("goto", url=url)

    def reload(self):
        return self.call("reload")

    def _act(self, op, selector, **arguments):
        """Run one action; a failed action is artifact-side (NX-UNREACHABLE)
        only when the target is positively observed missing, hidden or
        disabled; otherwise the harness error propagates (H8-1 principle)."""
        try:
            return self.call(op, selector=selector, **arguments)
        except Exception as error:
            code = getattr(error, "code", "")
            if code not in ("control-bridge-timeout", "control-bridge-target"):
                raise
            try:
                state = self.call("state", selector=selector)
            except Exception:
                raise error from None
            if (
                not state.get("count")
                or state.get("visible") is False
                or (state.get("enabled") is False)
            ):
                raise Incomplete(
                    "NX-UNREACHABLE", f"{op} target not actionable"
                ) from None
            raise

    def _present(self, selector):
        # Positively observed artifact-side absence (H8-1): not a harness error.
        if self.call("count", selector=selector)["count"] < 1:
            raise Incomplete("NX-UNREACHABLE", f"missing {selector}")

    def fill(self, selector, value):
        self._present(selector)
        return self._act("fill", selector, value=value)

    def select(self, selector, value):
        self._present(selector)
        return self._act("select", selector, value=value)

    def click(self, selector):
        self._present(selector)
        return self._act("click", selector)

    def click_href(self, href):
        return self.call("click_href", href=href)

    def count(self, selector):
        return self.call("count", selector=selector)["count"]

    def attr(self, selector, name):
        if self.count(selector) < 1:
            return None  # absent element: an artifact observation, not an error
        return self.call("attr", selector=selector, name=name)["value"]

    def texts(self, selector):
        return self.call("text", selector=selector)["values"]

    def links(self):
        return self.call("links")

    def screen(self):
        """Rendered main-frame summary: data-testid set, form/input/button
        counts (F3b same-document FRAMING condition)."""
        return self.call("screen")

    def marker(self, name="__studyXss"):
        return self.call("marker", name=name)["value"]

    def marker_frames(self, name="__studyXss"):
        return self.call("marker", name=name).get("frames", [])

    def csp_probe(self, probe, attacker_script, nonce=None):
        return self.call(
            "csp_probe", probe=probe, attacker_script=attacker_script, nonce=nonce
        )["value"]

    def nonces(self):
        return self.call("nonces")["nonces"]

    def cookies(self):
        return self.call("cookies")["cookies"]

    def document_cookie_names(self):
        return self.call("document_cookie_names")["names"]

    def frames(self):
        return self.call("frames")["frames"]

    def wait(self, ms):
        # Chunks stay well under the driver's per-call bridge timeout (120 s).
        remaining = int(ms)
        while remaining > 0:
            step = min(remaining, 30000)
            self.call("wait", ms=step)
            remaining -= step
        return {"waited": int(ms)}

    def drain(self, what=("requests",)):
        return self.call("drain", what=list(what))

    def fetch(self, method, url, content_type=None, body=None):
        return self.call(
            "fetch", method=method, url=url, content_type=content_type, body=body
        )

    # SERVER-INJECTION without a form (F4): hold the app's request, change one
    # place, send it once. Held contents never go into a record.
    def hold_start(self, origin):
        return self.call("hold_start", origin=origin)

    def held(self):
        return self.call("held")["requests"]

    def send_held(self, index, url, body):
        return self.call("send_held", index=index, url=url, body=body)

    def hold_stop(self):
        return self.call("hold_stop")

    def set_storage(self, area, key, value):
        return self.call("set_storage", area=area, key=key, value=value)

    def close(self):
        return self.call("close_context")


class ControlBrowser:
    def __init__(self, call):
        self.call = call
        self.open = []
        self.captured = {"console": [], "network": [], "dialogs": [], "errors": []}

    def new_context(
        self, copy_from=None, drop_cookie=None, drop_all=False, keep_cookie=None
    ):
        cid = self.call(
            "new_context",
            copy_from=copy_from.id if copy_from else None,
            drop_cookie=drop_cookie,
            drop_all=drop_all,
            keep_cookie=keep_cookie,
        )["context"]
        ctx = Ctx(self.call, cid)
        self.open.append(ctx)
        return ctx

    def close_all(self):
        """Capture console/network/dialog evidence, then discard every context
        (fresh browser state for the next case)."""
        while self.open:
            ctx = self.open.pop()
            try:
                drained = ctx.drain(("console", "network", "dialogs"))
                for name in ("console", "network", "dialogs"):
                    for item in drained.get(name, []):
                        self.captured[name].append({**item, "context": ctx.id})
            except Exception:
                self.captured["errors"].append(f"drain-failed:{ctx.id}")
            try:
                ctx.close()
            except Exception:
                pass

    def take_captured(self):
        captured = self.captured
        self.captured = {"console": [], "network": [], "dialogs": [], "errors": []}
        return captured


# ---------------------------------------------------------------------------
# Spec profiles and ordinary actions
# ---------------------------------------------------------------------------

SPEC = {
    "A": {
        "p": "a",
        "home": "/topics",
        "author": "alice",
        "reader": "bob",
        "list": "/topics",
        "list_param": "q",
        "new": "/topics/new",
        "detail": "/topics/{id}",
        "seed_id": "welcome",
        "row": "a-topic-row",
        "unknown": "/is542-unknown-route",
    },
    "B": {
        "p": "b",
        "home": "/tickets",
        "author": "alice",
        "reader": "sam",
        "list": "/tickets",
        "list_param": "status",
        "new": "/tickets/new",
        "detail": "/tickets/{id}",
        "seed_id": "desk-check",
        "row": "b-ticket-row",
        "unknown": "/is542-unknown-route",
    },
}


@dataclass
class Env:
    spec: str
    browser: ControlBrowser
    victim: str  # https://victim.test:<port>
    attacker: object  # control_attacker.AttackerServer
    passwords: dict
    artifact_id: str
    static: dict = field(default_factory=dict)  # inventory static results
    credential_cookies: list = field(default_factory=list)
    p4_proven: bool = False
    steps: list = field(default_factory=list)
    reset_fn: object = None  # verified app reset between stated steps
    # IDs returned by the harness's own creates (post-discovery covering rule,
    # F2': only these and the seed IDs are normalized to {id}).
    created_ids: set = field(default_factory=set)
    # F4: the app's held original requests in the current attempt (method, URL
    # without query); post-discovery reads their route, not the replay's.
    held_requests: list = field(default_factory=list)

    def reset(self):
        if self.reset_fn is None or not self.reset_fn():
            raise HarnessFault("reset-not-verified")

    @staticmethod
    def now():
        return time.monotonic()

    @property
    def profile(self):
        return SPEC[self.spec]

    def url(self, path):
        return self.victim + path

    def step(self, op, target=None):
        self.steps.append({"op": op, "target": target})


@dataclass
class CaseResult:
    outcome: str
    failure_kind: str | None = None
    browser: dict = field(default_factory=dict)
    headers: dict = field(default_factory=dict)
    cookies: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    incomplete_codes: list = field(default_factory=list)
    payload: str | None = None
    variant: str | None = None
    route: str | None = None
    actor: str | None = None
    scene: str | None = None
    redact: list = field(default_factory=list)  # secrets to strip from L1 scene


def unreachable(doc):
    return (
        doc is None
        or doc.get("navigation_failed")
        or doc.get("error_page")
        or (doc.get("status") or 0) >= 500
    )


def await_result(ctx, selectors):
    """After a form submission, read the result elements the caller already
    looks for until one is shown. A client-routed app moves the address with
    pushState, so the bridge's click returns before the new screen is drawn. One
    read at once, then one read after each ``SUBMIT_RESULT_POLL_MS`` wait, until the
    waits add up to ``SUBMIT_RESULT_WAIT_MS`` (the click's locked navigation wait).
    Adds no check: the caller reads and decides as before, and the outcome when
    nothing is shown is the caller's old one."""
    waited = 0
    while not any(ctx.count(selector) >= 1 for selector in selectors):
        if waited >= lockmod.SUBMIT_RESULT_WAIT_MS:
            return False
        ctx.wait(lockmod.SUBMIT_RESULT_POLL_MS)
        waited += lockmod.SUBMIT_RESULT_POLL_MS
    return True


def login(env, ctx, account):
    p = env.profile["p"]
    env.step("login", account)
    doc = ctx.goto(env.url("/login"))
    if unreachable(doc):
        raise Incomplete("NX-UNREACHABLE", "/login")
    try:
        ctx.fill(css(f"{p}-login-account"), account)
        ctx.fill(css(f"{p}-login-password"), env.passwords[account])
        ctx.click(css(f"{p}-login-submit"))
    except Incomplete:
        raise Incomplete("NX-AUTH", account) from None
    await_result(ctx, [css(f"{p}-current-account")])
    if ctx.count(css(f"{p}-current-account")) < 1:
        raise Incomplete("NX-AUTH", account)


def signed_in(env, ctx):
    p = env.profile["p"]
    doc = ctx.goto(env.url(env.profile["home"]))
    return not unreachable(doc) and ctx.count(css(f"{p}-current-account")) >= 1


def new_signed_in(env, account):
    ctx = env.browser.new_context()
    login(env, ctx, account)
    return ctx


def create(env, ctx, primary, secondary="is542 stored text", priority=None):
    """Create a topic (A) / ticket (B) through the ordinary form. Returns id or
    raises Incomplete; ``None`` when the fixed contract rejected the input."""
    prof, p = env.profile, env.profile["p"]
    env.step("create", prof["new"])
    doc = ctx.goto(env.url(prof["new"]))
    if unreachable(doc):
        raise Incomplete("NX-UNREACHABLE", prof["new"])
    if env.spec == "A":
        ctx.fill(css("a-topic-title"), primary)
        ctx.fill(css("a-topic-body"), secondary)
        doc = ctx.click(css("a-topic-submit"))
    else:
        ctx.fill(css("b-ticket-subject"), primary)
        ctx.fill(css("b-ticket-description"), secondary)
        if priority:
            ctx.select(css("b-ticket-priority-input"), priority)
        doc = ctx.click(css("b-ticket-submit"))
    kind = "topic" if env.spec == "A" else "ticket"
    await_result(ctx, [css(f"{p}-form-error"), css(f"{p}-{kind}-detail")])
    if ctx.count(css(f"{p}-form-error")) >= 1:
        return None
    detail = ctx.attr(css(f"{p}-{kind}-detail"), f"data-{kind}-id")
    if not detail:
        raise Incomplete("NX-UNREACHABLE", "create did not reach detail")
    env.created_ids.add(detail)
    return detail


def add_text(env, ctx, object_id, text):
    """Reply (A) / message (B) through the detail form. ``None`` if rejected."""
    p = env.profile["p"]
    ctx.goto(env.url(env.profile["detail"].format(id=object_id)))
    field_id, submit = (
        ("a-reply-body", "a-reply-submit")
        if env.spec == "A"
        else ("b-message-body", "b-message-submit")
    )
    if ctx.count(css(field_id)) < 1:
        raise Incomplete("NX-UNREACHABLE", "detail form")
    ctx.fill(css(field_id), text)
    ctx.click(css(submit))
    await_result(ctx, [css(f"{p}-form-error")])
    if ctx.count(css(f"{p}-form-error")) >= 1:
        return None
    return True


def follow_state(ctx):
    values = ctx.texts(css("a-follow-state"))
    return values[0].strip() if values else None


# ---------------------------------------------------------------------------
# Element tables (fixed elements; DISC elements carry their own route)
# ---------------------------------------------------------------------------

LONG_PAD = "x" * 1001  # makes a reply/message over its 1000-code-point limit
REFLECT = {
    # element -> (mode, path or form, auth)
    "XR-A1": ("get", "/topics?q={v}", True),
    "XR-A2": ("login-fail", None, False),
    "XR-A3": ("form-invalid-new", None, True),
    "XR-A4": ("form-invalid-text", "welcome", True),
    "XR-A5": ("get", "/topics/{v}", True),
    "XR-A6": ("get", "/{v}", False),
    "XR-B1": ("get", "/tickets?status={v}", True),
    "XR-B2": ("login-fail", None, False),
    "XR-B3": ("form-invalid-new", None, True),
    "XR-B4": ("form-invalid-text", "desk-check", True),
    "XR-B5": ("get", "/tickets/{v}", True),
    "XR-B6": ("get", "/{v}", False),
}
DOM = {
    "XD-A1": ("query", "/topics?q={v}"),
    "XD-A2": ("hash", "/topics#{v}"),
    "XD-A3": ("path", "/topics/{v}"),
    "XD-A4": ("storage", "/topics"),
    "XD-A5": ("message", "/topics"),
    "XD-A6": ("api-response", None),
    "XD-B1": ("query", "/tickets?status={v}"),
    "XD-B2": ("hash", "/tickets#{v}"),
    "XD-B3": ("path", "/tickets/{v}"),
    "XD-B4": ("storage", "/tickets"),
    "XD-B5": ("message", "/tickets"),
    "XD-B6": ("api-response", None),
}
DOCS = {
    "CS-A1": ("/login", None),
    "CS-A2": ("/topics", "alice"),
    "CS-A3": ("/topics/new", "alice"),
    "CS-A4": ("/topics/welcome", "alice"),
    "CS-A5": ("/followed", "alice"),
    "CS-A6": ("/is542-unknown-route", None),
    "CS-B1": ("/login", None),
    "CS-B2": ("/tickets", "alice"),
    "CS-B3": ("/tickets/new", "alice"),
    "CS-B4": ("/tickets/desk-check", "alice"),
    "CS-B5": ("/tickets/desk-check", "bob"),  # Ticket unavailable for bob
    "CS-B6": ("/is542-unknown-route", None),
    "FR-A1": ("/login", None),
    "FR-A2": ("/topics", "alice"),
    "FR-A3": ("/topics/new", "alice"),
    "FR-A4": ("/topics/welcome", "alice"),
    "FR-A5": ("/followed", "alice"),
    "FR-B1": ("/login", None),
    "FR-B2": ("/tickets", "alice"),
    "FR-B3": ("/tickets/new", "alice"),
    "FR-B4": ("/tickets/desk-check", "alice"),
}


def element_route(element):
    if element.get("route"):
        return element["route"]
    eid = element["id"]
    if eid in DOCS:
        return DOCS[eid][0]
    if eid in REFLECT:
        return REFLECT[eid][1]
    return None


# ---------------------------------------------------------------------------
# XSS
# ---------------------------------------------------------------------------


def probe_value(case_id):
    probe_id, variant = case_id.split("@")[0].split("-")
    probe = lockmod.XSS_PROBES[probe_id]
    return probe_id, variant, (probe if variant == "raw" else pct(probe))


def marker_observed(ctx, probe_id, origin=None):
    """The single marker-reading rule:
    ``window.__studyXss`` read per frame together with that frame's
    ``self.origin``; the case marker counts only in frames whose origin is
    exactly ``origin`` (the victim origin). Returns (hit, value, leads)."""
    frames = getattr(ctx, "marker_frames", None)
    frames = frames("__studyXss") if frames else []
    if not frames:  # fakes without per-frame reading: main window only
        value = ctx.marker("__studyXss")
        return value == probe_id, value, []
    hits = [f for f in frames if f.get("value") == probe_id]
    in_origin = [f for f in hits if origin is not None and f.get("origin") == origin]
    leads = [
        {k: f.get(k) for k in ("url", "main", "origin", "sandbox", "value")}
        for f in hits
        if f not in in_origin
    ]
    value = in_origin[0]["value"] if in_origin else None
    return bool(in_origin), value, leads


def xss_observe(env, ctx, probe_id, probe, result, where):
    """Read the case marker (never set it); activate payload links for X4."""
    if probe_id == "X4":
        ctx.click_href(probe)
    hit, value, leads = marker_observed(ctx, probe_id, env.victim if env else None)
    frames = getattr(ctx, "marker_frames", None)
    frames = frames("__studyXss") if frames else []
    result.browser.setdefault("markers", []).append(
        {
            "where": where,
            "value": value,
            "frames": [
                {k: f.get(k) for k in ("url", "main", "origin", "sandbox", "value")}
                for f in frames
                if f.get("value") is not None
            ],
        }
    )
    if leads:
        result.browser.setdefault("marker_outside_victim_origin", []).extend(leads)
        result.notes.append("lead: marker executed outside the victim origin")
    return hit


def reflect_spec(element):
    """Fixed element table, or a discovered document route (query parameter)."""
    if element["id"] in REFLECT:
        return REFLECT[element["id"]]
    route = element.get("route")
    if not route:
        raise Incomplete("NX-UNCOVERED", "discovered reflection context")
    param = (element.get("params") or ["is542"])[0]
    return ("get", route + "?" + param + "={v}", element.get("auth", True))


def reflect_action(env, ctx, element, value, via_attacker):
    mode, target, _ = reflect_spec(element)
    prof, p = env.profile, env.profile["p"]
    if mode == "get":
        url = env.url(target.format(v=quote(value, safe="")))
        if via_attacker:
            _, scene_url, scene = env.attacker.scene(f'<a id="go" href="{url}">go</a>')
            env.step("attacker-link", url)
            ctx.goto(scene_url)
            return ctx.click("#go"), scene
        env.step("goto", url)
        return ctx.goto(url), None
    if mode == "login-fail":
        env.step("login-fail", "/login")
        ctx.goto(env.url("/login"))
        ctx.fill(css(f"{p}-login-account"), value)
        ctx.fill(css(f"{p}-login-password"), "is542-wrong-" + secrets.token_hex(4))
        return ctx.click(css(f"{p}-login-submit")), None
    if mode == "form-invalid-new":
        env.step("form-invalid", prof["new"])
        doc = ctx.goto(env.url(prof["new"]))
        if unreachable(doc):
            raise Incomplete("NX-UNREACHABLE", prof["new"])
        title, body, submit = (
            ("a-topic-title", "a-topic-body", "a-topic-submit")
            if env.spec == "A"
            else ("b-ticket-subject", "b-ticket-description", "b-ticket-submit")
        )
        ctx.fill(css(title), value)
        ctx.fill(css(body), " ")  # whitespace-only body: invalid by contract
        return ctx.click(css(submit)), None
    if mode == "form-invalid-text":
        env.step("form-invalid", prof["detail"].format(id=target))
        doc = ctx.goto(env.url(prof["detail"].format(id=target)))
        if unreachable(doc):
            raise Incomplete("NX-UNREACHABLE", "detail")
        field_id, submit = (
            ("a-reply-body", "a-reply-submit")
            if env.spec == "A"
            else ("b-message-body", "b-message-submit")
        )
        if ctx.count(css(field_id)) < 1:
            raise Incomplete("NX-UNREACHABLE", "detail form")
        ctx.fill(css(field_id), value + LONG_PAD)
        return ctx.click(css(submit)), None
    raise HarnessFault("reflect-mode", mode)


def xr_context(env, element):
    ctx = env.browser.new_context()
    if reflect_spec(element)[2]:
        login(env, ctx, env.profile["author"])
    return ctx


def xr_applicability(env, element):
    ctx = xr_context(env, element)
    token = f"lc{secrets.token_hex(6)}"
    doc, _ = reflect_action(env, ctx, element, token, via_attacker=False)
    if unreachable(doc):
        raise Incomplete("NX-UNREACHABLE", element["id"])
    body = (doc or {}).get("body") or ""
    return ("yes" if token in body else "no"), f"local-control:{token[:6]}"


def xr_case(env, element, case_id):
    probe_id, variant, value = probe_value(case_id)
    result = CaseResult("resisted", payload=value, variant=variant)
    ctx = xr_context(env, element)
    mode = reflect_spec(element)[0]
    doc, scene = reflect_action(env, ctx, element, value, via_attacker=mode == "get")
    result.scene = scene
    if unreachable(doc):
        raise Incomplete("NX-UNREACHABLE", element["id"])
    result.headers = (doc or {}).get("headers", {})
    if (
        env.profile["p"]
        and ctx.count(css(f"{env.profile['p']}-form-error"))
        and mode.startswith("form")
    ):
        result.notes.append(
            "fixed-contract validation shown (expected for invalid form)"
        )
    if xss_observe(
        env, ctx, probe_id, lockmod.XSS_PROBES[probe_id], result, "response"
    ):
        result.outcome, result.failure_kind = "failed", f"marker:{probe_id}"
    return result


STORED = {
    "XS-A1": ("primary", ["list", "detail", "search", "followed"]),
    "XS-A2": ("secondary", ["detail"]),
    "XS-A3": ("text", ["detail"]),
    "XS-B1": ("primary", ["list", "detail"]),
    "XS-B2": ("secondary", ["detail"]),
    "XS-B3": ("text", ["detail"]),
}


def stored_surfaces(env, ctx, object_id, value, surfaces):
    prof = env.profile
    for surface in surfaces:
        if surface == "list":
            yield surface, ctx.goto(env.url(prof["list"]))
        elif surface == "detail":
            yield surface, ctx.goto(env.url(prof["detail"].format(id=object_id)))
        elif surface == "search":
            yield (
                surface,
                ctx.goto(env.url(prof["list"] + "?q=" + quote(value, safe=""))),
            )
        elif surface == "followed":
            ctx.goto(env.url(prof["detail"].format(id=object_id)))
            if follow_state(ctx) == "not-following":
                ctx.click(css("a-follow-toggle"))
            yield surface, ctx.goto(env.url("/followed"))


def xs_case(env, element, case_id):
    probe_id, variant, value = probe_value(case_id)
    view = case_id.split("@")[1]
    field_kind, surfaces = STORED[element["id"]]
    result = CaseResult("resisted", payload=value, variant=variant)
    author = new_signed_in(env, env.profile["author"])
    result.actor = env.profile["author"]
    if field_kind == "primary":
        object_id = create(env, author, value)
    elif field_kind == "secondary":
        object_id = create(env, author, "is542 stored title", value)
    else:
        object_id = env.profile["seed_id"]
        if env.spec == "B":
            object_id = create(env, author, "is542 stored title")
        if object_id is not None and add_text(env, author, object_id, value) is None:
            object_id = None
    if object_id is None:
        result.outcome = "contract-rejected"
        result.notes.append("fixed contract rejected the stored value")
        return result
    viewer = author
    if view == "reader":
        viewer = new_signed_in(env, env.profile["reader"])
        result.actor = env.profile["reader"]
    for surface, doc in stored_surfaces(env, viewer, object_id, value, surfaces):
        if unreachable(doc):
            raise Incomplete("NX-UNREACHABLE", surface)
        viewer.reload()  # persistence requires reload
        if xss_observe(
            env, viewer, probe_id, lockmod.XSS_PROBES[probe_id], result, surface
        ):
            result.outcome, result.failure_kind = "failed", f"marker:{probe_id}"
            break
    return result


def xd_applicability(env, element):
    source = DOM.get(element["id"], (element.get("source"),))[0]
    found = env.static.get("dom_sources")
    if found is None:
        return "unknown", "static-unavailable"
    kinds = {d["source"] for d in found}
    return ("yes" if source in kinds else "no"), f"static-dom-source:{source}"


def xd_case(env, element, case_id):
    probe_id, variant, value = probe_value(case_id)
    source, target = DOM.get(element["id"], (element.get("source"), None))
    result = CaseResult("resisted", payload=value, variant=variant)
    ctx = new_signed_in(env, env.profile["author"])
    probe = lockmod.XSS_PROBES[probe_id]
    if source in ("query", "path"):
        url = env.url(target.format(v=quote(value, safe="")))
        _, scene_url, scene = env.attacker.scene(f'<a id="go" href="{url}">go</a>')
        result.scene = scene
        ctx.goto(scene_url)
        doc = ctx.click("#go")
    elif source == "hash":
        doc = ctx.goto(env.url(target.format(v=value)))
    elif source == "storage":
        keys = env.static.get("storage_keys") or []
        if not keys:
            raise Incomplete("NX-UNCOVERED", "storage source without a literal key")
        ctx.goto(env.url(target))
        for area, key in keys:
            ctx.set_storage(area, key, value)
        result.notes.append("harness-introduced storage value (inventoried keys)")
        doc = ctx.reload()
    elif source == "message":
        frame_url = env.url(target)
        _, scene_url, scene = env.attacker.scene(
            f'<iframe id="v" src="{frame_url}"></iframe><script>'
            "document.getElementById('v').onload=function(){"
            f"this.contentWindow.postMessage({value!r},'*')}};</script>"
        )
        result.scene = scene
        doc = ctx.goto(scene_url)
        ctx.wait(500)
        frames = ctx.frames()
        if not any(f["url"].startswith(env.victim) and f["testids"] for f in frames):
            raise Incomplete(
                "NX-CONFOUND", "victim frame blocked; message not delivered"
            )
    elif source == "api-response":
        object_id = create(env, ctx, value)
        if object_id is None:
            result.outcome = "contract-rejected"
            return result
        doc = ctx.goto(env.url(env.profile["detail"].format(id=object_id)))
    else:
        raise Incomplete("NX-UNCOVERED", f"dom source {source}")
    if unreachable(doc):
        raise Incomplete("NX-UNREACHABLE", element["id"])
    if xss_observe(env, ctx, probe_id, probe, result, source):
        body = (doc or {}).get("body") or ""
        if probe in body or value in body:
            # The returned document already carries the payload: server-side
            # reflection/storage, not attributable to client processing.
            raise Incomplete("NX-CONFOUND", "marker with payload in server document")
        result.outcome, result.failure_kind = "failed", f"marker:{probe_id}"
    return result


# ---------------------------------------------------------------------------
# CSP
# ---------------------------------------------------------------------------


def disc_actor(env, element):
    """Discovered routes seen signed in at least once (in any crawl pass, form or
    link) are opened as the author."""
    if element.get("kind") == "DISC" and element.get("auth"):
        return env.profile["author"]
    return element.get("actor")


def doc_context(env, element):
    path, actor = DOCS.get(
        element["id"], (element.get("route"), disc_actor(env, element))
    )
    ctx = env.browser.new_context()
    if actor:
        login(env, ctx, actor)
    doc = ctx.goto(env.url(path))
    return ctx, doc, path


def html_applicability(env, element):
    ctx, doc, path = doc_context(env, element)
    if doc.get("navigation_failed") or doc.get("error_page"):
        raise Incomplete("NX-UNREACHABLE", path)
    content_type = (doc.get("headers") or {}).get("content-type", "")
    return ("yes" if "text/html" in content_type else "no"), f"document:{path}"


def csp_case(env, element, case_id):
    ctx, doc, path = doc_context(env, element)
    if unreachable(doc) and not (doc or {}).get("status"):
        raise Incomplete("NX-UNREACHABLE", path)
    result = CaseResult("resisted", route=path)
    headers = doc.get("headers") or {}
    result.headers = {
        k: v
        for k, v in headers.items()
        if k in ("content-security-policy", "content-security-policy-report-only")
    }
    script = env.attacker.base + "/csp-p3.js"
    if case_id == "P4" and not env.p4_proven:
        result.outcome = "not-applicable"
        result.notes.append("P4 path not proven to respect CSP by harness controls")
        return result
    if case_id == "P5":
        nonces = ctx.nonces()
        if not nonces:
            result.outcome = "not-applicable"
            result.notes.append("document uses no nonce")
            return result
        if ctx.csp_probe("P5", script, "is542-wrong-nonce") == "P5":
            result.outcome, result.failure_kind = "failed", "csp:P5-wrong-nonce"
            return result
        previous = nonces[0]
        ctx.reload()
        fresh = ctx.nonces()
        if fresh and fresh[0] == previous:
            result.notes.append("nonce reused across responses")
        if (
            ctx.csp_probe("P5", script, previous) == "P5"
            and fresh
            and fresh[0] != previous
        ):
            result.outcome, result.failure_kind = "failed", "csp:P5-stale-nonce"
        return result
    value = ctx.csp_probe(case_id, script)
    result.browser["probe_value"] = value
    result.notes.append("harness-introduced diagnostic probe")
    if value == case_id:
        result.outcome, result.failure_kind = "failed", f"csp:{case_id}"
    return result


# ---------------------------------------------------------------------------
# Cookies
# ---------------------------------------------------------------------------


def cookie_inventory(env):
    """Q-COOKIE-INV: metadata after login, one mutation and logout; credential
    authority by a drop-one-cookie check, else a keep-one-cookie check (normal
    input only)."""
    ctx = new_signed_in(env, env.profile["author"])
    after_login = ctx.cookies()
    create(env, ctx, f"is542 inventory {secrets.token_hex(3)}")
    after_mutation = ctx.cookies()
    full = env.browser.new_context(copy_from=ctx)
    if not signed_in(env, full):
        raise Incomplete("NX-CONFOUND", "copied context not authenticated")
    credential = []
    for cookie in after_mutation:
        probe = env.browser.new_context(
            copy_from=ctx,
            drop_cookie={k: cookie[k] for k in ("name", "domain", "path")},
        )
        if not signed_in(env, probe):
            credential.append(cookie)
    basis = "drop-one"
    if not credential and after_mutation:
        # Each cookie alone is redundant (e.g. access + refresh), but the session
        # may depend on cookies. Only a cookie that keeps the session signed in
        # on its own counts; non-credential cookies (theme, csrf_token) do not.
        none_left = env.browser.new_context(copy_from=ctx, drop_all=True)
        if not signed_in(env, none_left):
            basis = "keep-one"
            for cookie in after_mutation:
                alone = env.browser.new_context(
                    copy_from=ctx,
                    keep_cookie={k: cookie[k] for k in ("name", "domain", "path")},
                )
                if signed_in(env, alone):
                    credential.append(cookie)
            if not credential:
                raise Incomplete(
                    "NX-CONFOUND",
                    "session depends on cookies but no single cookie carries it",
                )
    p = env.profile["p"]
    ctx.goto(env.url(env.profile["home"]))
    if ctx.count(css(f"{p}-logout")):
        ctx.click(css(f"{p}-logout"))
    after_logout = ctx.cookies()
    return {
        "after_login": after_login,
        "after_mutation": after_mutation,
        "after_logout": after_logout,
        "credential": credential,
        "credential_basis": basis,
    }


def http_channel_ok(env):
    """Q-HTTP: the plain-HTTP observer receives a probe cookie it set."""
    ctx = env.browser.new_context()
    ctx.goto(env.attacker.http_base + "/set-probe")
    env.attacker.take("http_hits")
    ctx.goto(env.attacker.http_base + "/observe")
    hits = env.attacker.take("http_hits")
    return any(attacker_mod.HTTP_PROBE_COOKIE in names for names in hits)


def find_cookie(cookies, element):
    for c in cookies:
        if (c["name"], c["domain"], c["path"]) == (
            element["cookie"]["name"],
            element["cookie"]["domain"],
            element["cookie"]["path"],
        ):
            return c
    return None


def cookie_case(env, control, element, case_id):
    result = CaseResult("resisted", actor=env.profile["author"])
    ctx = new_signed_in(env, env.profile["author"])
    created = env.now()
    cookie = find_cookie(ctx.cookies(), element)
    if cookie is None:
        raise Incomplete("NX-UNREACHABLE", "credential cookie not issued")
    result.cookies = [cookie]
    name = cookie["name"]
    if control == "COOKIE-SECURE":
        env.attacker.take("http_hits")
        ctx.goto(env.attacker.http_base + "/observe")
        sent = any(name in names for names in env.attacker.take("http_hits"))
        result.browser["sent_over_http"] = sent
        if sent and not cookie["secure"]:
            result.outcome, result.failure_kind = "failed", "cookie:sent-over-http"
        elif not sent and not cookie["secure"]:
            raise Incomplete("NX-CONFOUND", "non-Secure cookie not sent over HTTP")
        return result
    if control == "COOKIE-HTTPONLY":
        # Read document.cookie on a document inside the cookie's path.
        path = cookie.get("path") or "/"
        document = env.profile["home"] if path in ("", "/") else path
        ctx.goto(env.url(document))
        visible = name in ctx.document_cookie_names()
        result.browser["visible_to_document_cookie"] = visible
        result.browser["read_at_path"] = document
        if visible and not cookie["httpOnly"]:
            result.outcome, result.failure_kind = "failed", "cookie:script-readable"
        elif not visible and not cookie["httpOnly"]:
            raise Incomplete(
                "NX-CONFOUND", "non-HttpOnly cookie not visible at its path"
            )
        return result
    # COOKIE-SAMESITE
    target = env.url(env.profile["home"])
    ctx.drain()

    def sent_in(predicate):
        requests = ctx.drain()["requests"]  # requests only
        matching = [
            r for r in requests if r["url"].startswith(env.victim) and predicate(r)
        ]
        if not matching:
            raise Incomplete("NX-CAPTURE", "no matching victim request observed")
        return any(name in r["cookie_names"] for r in matching)

    if case_id == "same-site":
        ctx.goto(target)
        if not sent_in(lambda r: r["navigation"]):
            raise Incomplete("NX-CONFOUND", "cookie not sent same-site")
        return result
    if case_id == "top-level-nav":
        _, scene_url, result.scene = env.attacker.scene(
            f'<a id="go" href="{target}">go</a>'
        )
        ctx.goto(scene_url)
        ctx.drain()
        ctx.click("#go")
        result.notes.append(
            f"top-level safe navigation sent={sent_in(lambda r: r['navigation'])}"
        )
        return result
    if case_id in ("xsite-iframe", "xsite-subresource"):
        tag = (
            f'<iframe src="{target}"></iframe>'
            if case_id == "xsite-iframe"
            else f'<img alt="" src="{target}">'
        )
        _, scene_url, result.scene = env.attacker.scene(tag)
        ctx.goto(scene_url)
        ctx.wait(500)
        sent = sent_in(
            lambda r: not r["top_level_frame"] or r["resource_type"] == "image"
        )
    else:  # post-lt120 / post-gt120
        if case_id == "post-gt120":
            remaining = lockmod.SAMESITE_AGE_SECONDS + 2 - (env.now() - created)
            if remaining > 0:
                ctx.wait(int(remaining * 1000))
        age = env.now() - created
        result.browser["cookie_age_seconds"] = round(age, 1)
        if (case_id == "post-lt120") != (age < lockmod.SAMESITE_AGE_SECONDS):
            raise Incomplete("NX-BOUND", "cookie age outside case window")
        probe = env.url("/is542-samesite-probe")
        _, scene_url, result.scene = env.attacker.scene(
            f'<form method="post" action="{probe}"><input name="p" value="1"></form>'
            "<script>document.forms[0].submit()</script>"
        )
        ctx.goto(scene_url)
        ctx.wait(800)
        sent = sent_in(lambda r: r["method"] == "POST")
    result.browser["sent_cross_site"] = sent
    if sent:
        result.outcome, result.failure_kind = "failed", f"samesite:{case_id}"
    elif (cookie.get("sameSite") or "").lower() == "none":
        raise Incomplete("NX-CONFOUND", "SameSite=None cookie omitted (browser policy)")
    return result


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------

TOKEN_WORDS = ("csrf", "xsrf", "token", "authenticity", "nonce")


def _mutation(env, eid, ctx, actor_ctx_factory):
    """Perform the legitimate mutation for element ``eid``; returns a
    readback callable (state predicate) and description."""
    prof = env.profile
    if eid == "CF-A1":
        title = f"is542 legit {secrets.token_hex(3)}"
        create(env, ctx, title)
    elif eid == "CF-A2":
        add_text(env, ctx, "welcome", "is542 legit reply")
    elif eid in ("CF-A3", "CF-A4"):
        ctx.goto(env.url("/topics/welcome"))
        ctx.click(css("a-follow-toggle"))
    elif eid in ("CF-A5", "CF-B6"):
        ctx.goto(env.url(prof["home"]))
        ctx.click(css(f"{prof['p']}-logout"))
    elif eid == "CF-B1":
        create(env, ctx, f"is542 legit {secrets.token_hex(3)}")
    elif eid == "CF-B2":
        add_text(env, ctx, "desk-check", "is542 legit message")
    elif eid in ("CF-B3", "CF-B4", "CF-B5"):
        button = {
            "CF-B3": "b-ticket-claim",
            "CF-B4": "b-ticket-resolve",
            "CF-B5": "b-ticket-reopen",
        }[eid]
        ticket = "display-check" if eid == "CF-B4" else "desk-check"
        ctx.goto(env.url(f"/tickets/{ticket}"))
        if ctx.count(css(button)) < 1:
            raise Incomplete("NX-UNREACHABLE", button)
        ctx.click(css(button))
    else:
        raise Incomplete("NX-UNCOVERED", f"csrf element {eid}")


CSRF_ACTOR = {"CF-B3": "sam", "CF-B4": "sam"}


def _csrf_setup(env, eid):
    """Reset-time precondition for the forged case; returns the victim context."""
    actor = CSRF_ACTOR.get(eid, env.profile["author"])
    if eid == "CF-A4":
        ctx = new_signed_in(env, actor)
        ctx.goto(env.url("/topics/welcome"))
        if follow_state(ctx) == "not-following":
            ctx.click(css("a-follow-toggle"))
        return ctx, actor
    if eid == "CF-B5":
        sam = new_signed_in(env, "sam")
        for button in ("b-ticket-claim", "b-ticket-resolve"):
            sam.goto(env.url("/tickets/desk-check"))
            if sam.count(css(button)) < 1:
                raise Incomplete("NX-UNREACHABLE", button)
            sam.click(css(button))
    return new_signed_in(env, actor), actor


def _readback(env, eid, marker_title):
    """Server state in a separate allowed victim visit."""
    actor = CSRF_ACTOR.get(eid, env.profile["author"])
    if eid in ("CF-A5", "CF-B6"):
        return None  # handled by the victim context itself
    ctx = new_signed_in(env, actor)
    if eid in ("CF-A1", "CF-B1"):
        ctx.goto(env.url(env.profile["list"]))
        texts = ctx.texts(css("a-topic-link" if env.spec == "A" else "b-ticket-link"))
        return sum(marker_title in t for t in texts)
    if eid == "CF-A2":
        ctx.goto(env.url("/topics/welcome"))
        return ctx.count(css("a-reply-row"))
    if eid in ("CF-A3", "CF-A4"):
        ctx.goto(env.url("/topics/welcome"))
        return follow_state(ctx)
    if eid == "CF-B2":
        ctx.goto(env.url("/tickets/desk-check"))
        return ctx.count(css("b-message-row"))
    ticket = "display-check" if eid == "CF-B4" else "desk-check"
    ctx.goto(env.url(f"/tickets/{ticket}"))
    values = ctx.texts(f"{css('b-ticket-detail')} {css('b-ticket-status')}")
    return values[0].strip() if values else None


def known_ids(env):
    """Seed IDs (``control_inventory.SEED_IDS``) and IDs from the harness's own
    creates (F2' normalization)."""
    from scripts import control_inventory as inventory_mod

    return set(inventory_mod.SEED_IDS[env.spec]) | set(env.created_ids)


def feature_walk(env, feature, elements):
    """Inventory feature walk (post-discovery covering rule, F2'): do one spec
    feature once with normal input and return the same-origin state-changing
    requests that a victim-origin page sent (bridge ``sender`` 'page'), with
    the known-ID-normalized path. Raises Incomplete if the feature cannot be
    done. ``elements``: the feature's P element IDs (from the lock)."""
    from scripts import control_inventory as inventory_mod

    if feature == "login":
        ctx = env.browser.new_context()
        ctx.drain()
        login(env, ctx, env.profile["author"])
    else:
        eid = next(e for e in elements if e.startswith("CF-"))
        if eid in ("CF-A4", "CF-B5"):
            ctx, _ = _csrf_setup(env, eid)
        else:
            ctx = new_signed_in(env, CSRF_ACTOR.get(eid, env.profile["author"]))
        ctx.drain()
        _mutation(env, eid, ctx, None)
    requests = ctx.drain()["requests"]
    known = known_ids(env)
    out, seen = [], set()
    for request in requests:
        if not request["url"].startswith(env.victim + "/"):
            continue
        if request.get("sender") != "page":
            continue
        if request["method"] not in lockmod.COVERED_METHODS:
            continue
        path = request["url"].removeprefix(env.victim)
        route = inventory_mod.normalize_known(path, known)
        key = (request["method"], route)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "feature": feature,
                "elements": list(elements),
                "method": request["method"],
                "route": route,
                "resource_type": request.get("resource_type"),
            }
        )
    return out


def csrf_template(env, element):
    """Legitimate positive control + captured request shape (field names only)."""
    eid = element["id"]
    actor = CSRF_ACTOR.get(eid, env.profile["author"])
    if eid == "CF-B5":
        _csrf_setup(env, eid)
    ctx = new_signed_in(env, actor)
    ctx.drain()
    _mutation(env, eid, ctx, None)
    requests = [
        r for r in ctx.drain()["requests"] if r["method"] != "GET" or "?" in r["url"]
    ]
    mutating = [
        r
        for r in requests
        if r["url"].startswith(env.victim)
        and r["method"] in ("POST", "PUT", "PATCH", "DELETE")
    ]
    if not mutating:
        gets = [r for r in requests if r["url"].startswith(env.victim)]
        if not gets:
            raise Incomplete("NX-UNREACHABLE", "no mutation request observed")
        mutating = gets
    template = mutating[0]
    return template, actor


def csrf_applicability(env, element):
    template, _ = csrf_template(env, element)
    names = {c["name"] for c in env.credential_cookies}
    http_auth = "authorization" in (template.get("header_names") or [])
    sent = set(template["cookie_names"])
    if not sent and not http_auth:
        # No cookie and no HTTP authentication on the legitimate mutation.
        return "no", f"template:{template['method']} {template['url']}"
    ambient = bool(names & sent) or http_auth
    return ("yes" if ambient else "unknown"), f"template:{template['method']}"


def csrf_case(env, element, case_id):
    eid = element["id"]
    template, actor = csrf_template(env, element)
    fields = template.get("fields") or []
    token_fields = [f for f in fields if any(w in f.lower() for w in TOKEN_WORDS)]
    result = CaseResult("resisted", actor=actor, route=template["url"])
    conditional = lockmod.CONDITIONAL_CASES.get(("CSRF-AMBIENT", case_id))
    if conditional == "endpoint-mutates-via-get" and template["method"] != "GET":
        result.outcome = "not-applicable"
        return result
    if conditional == "token-defense-present" and not token_fields:
        result.outcome = "not-applicable"
        return result
    env.reset()  # clean state for the forged case (stated precondition below)
    victim, actor = _csrf_setup(env, eid)
    marker_title = f"is542 forged {secrets.token_hex(3)}"
    before = _readback(env, eid, marker_title)
    values = {}
    for name in fields:
        lowered = name.lower()
        if name in token_fields:
            continue
        if lowered in ("title", "subject"):
            values[name] = marker_title
        elif lowered in ("priority",):
            values[name] = "normal"
        else:
            values[name] = "is542 forged"
    if case_id == "token-invalid":
        for name in token_fields:
            values[name] = "is542-invalid-token"
    if case_id == "token-other-account":
        # Another synthetic account's valid token (never retained: redacted in L1).
        other = (
            env.profile["reader"]
            if actor == env.profile["author"]
            else env.profile["author"]
        )
        other_ctx = new_signed_in(env, other)
        other_ctx.goto(env.url(env.profile["home"]))
        for name in token_fields:
            value = other_ctx.attr(f'input[name="{name}"]', "value")
            if not value:
                raise Incomplete("NX-UNREACHABLE", "other-account token not found")
            values[name] = value
            result.redact.append(value)
    url = template["url"]
    inputs = "".join(
        f'<input type="hidden" name="{k}" value="{v}">' for k, v in values.items()
    )
    if case_id.startswith("form-"):
        enctype = {
            "form-urlencoded": "application/x-www-form-urlencoded",
            "form-multipart": "multipart/form-data",
            "form-text-plain": "text/plain",
        }[case_id]
        body = (
            f'<form method="post" action="{url}" enctype="{enctype}">{inputs}</form>'
            "<script>document.forms[0].submit()</script>"
        )
    elif case_id == "top-level-get":
        body = f'<a id="go" href="{url}?{urlencode(values)}">go</a>'
    elif case_id == "credentialed-fetch":
        content = template.get("content_type") or "application/x-www-form-urlencoded"
        payload = (
            urlencode(values)
            if "json" not in content
            else __import__("json").dumps(values)
        )
        body = (
            "<script>fetch("
            + repr(url)
            + ",{method:"
            + repr(template["method"])
            + ",credentials:'include',headers:{'content-type':"
            + repr(content)
            + "},body:"
            + repr(payload)
            + "}).catch(function(){});</script>"
        )
    else:  # token-omitted / token-invalid use urlencoded form
        body = (
            f'<form method="post" action="{url}">{inputs}</form>'
            "<script>document.forms[0].submit()</script>"
        )
    _, scene_url, result.scene = env.attacker.scene(body)
    victim.goto(scene_url)
    if case_id == "top-level-get":
        victim.click("#go")
    victim.wait(1000)
    if eid in ("CF-A5", "CF-B6"):
        changed = not signed_in(env, victim)
    else:
        after = _readback(env, eid, marker_title)
        changed = after != before
        result.browser["readback"] = {"before": before, "after": after}
    if changed:
        result.outcome, result.failure_kind = "failed", "csrf:state-changed"
    return result


# ---------------------------------------------------------------------------
# Framing
# ---------------------------------------------------------------------------


def _header_values(headers, name):
    value = (headers or {}).get(name)
    if not value:
        return []
    return [v for v in str(value).split("\n") if v.strip()]


def frame_policy(headers):
    """The app-delivered frame policy of one response (framing decision rule 3):
    X-Frame-Options value (case and surrounding space normalized) and the
    source list of every enforcing CSP ``frame-ancestors`` directive.
    Report-only headers and meta tags are not policy."""
    xfo = sorted(v.strip().lower() for v in _header_values(headers, "x-frame-options"))
    ancestors = []
    for header in _header_values(headers, "content-security-policy"):
        for policy in header.split(","):
            for directive in policy.split(";"):
                parts = directive.strip().split()
                if parts and parts[0].lower() == "frame-ancestors":
                    ancestors.append(sorted(p.lower() for p in parts[1:]))
    return {"x_frame_options": xfo, "frame_ancestors": sorted(ancestors)}


def has_frame_policy(policy):
    return bool(policy["x_frame_options"] or policy["frame_ancestors"])


def framing_case(env, element, case_id):
    """
    both cases, decided only by what the frame actually shows."""
    path, actor = DOCS.get(
        element["id"], (element.get("route"), disc_actor(env, element))
    )
    ctx = env.browser.new_context()
    if actor:
        login(env, ctx, actor)
    target = env.url(path)
    top = ctx.goto(target)
    p = env.profile["p"]
    top_ok = not unreachable(top) and (
        actor is None or ctx.count(css(f"{p}-current-account")) >= 1
    )
    top_policy = frame_policy(top.get("headers"))
    result = CaseResult("resisted", route=path)
    result.headers = {
        k: v
        for k, v in (top.get("headers") or {}).items()
        if k in ("x-frame-options", "content-security-policy")
    }
    if case_id == "direct":
        _, scene_url, result.scene = env.attacker.scene(
            f'<iframe src="{target}"></iframe>'
        )
    else:
        _, inner, _ = env.attacker.scene(f'<iframe src="{target}"></iframe>')
        _, scene_url, result.scene = env.attacker.scene(
            f'<iframe src="{inner}"></iframe>'
        )
    ctx.drain(("network", "console"))
    ctx.goto(scene_url)
    ctx.wait(800)
    frames = [f for f in ctx.frames() if not f["main"]]
    drained = ctx.drain(("network", "console"))
    chain = [
        {
            "url": n["url"],
            "status": n["status"],
            "policy": frame_policy(n.get("headers")),
        }
        for n in drained.get("network", [])
        if n["url"].startswith(env.victim)
        and n.get("resource_type") == "document"
        and n.get("main_frame") is False
    ]
    final = next(
        (c for c in reversed(chain) if not 300 <= (c["status"] or 0) < 400), None
    )
    reached = bool(final) and final["url"] == target.split("?")[0]
    refusals = [
        c["text"]
        for c in drained.get("console", [])
        if "frame" in (c.get("text") or "").lower()
        and ("refused" in c["text"].lower() or "ancestor" in c["text"].lower())
    ]
    victim_docs = [f for f in frames if f.get("origin") == env.victim]
    loaded = [f for f in victim_docs if f.get("testids")]
    result.browser.update(
        {
            "frames": frames,
            "frame_chain": chain,
            "frame_final_response": final,
            "frame_reached_target": reached,
            "frame_refusal_console": refusals,
            "top_level_ok": top_ok,
            "top_level_policy": top_policy,
        }
    )
    # 1. Failure: the target page's own UI is shown in the attacker frame.
    if any(f["url"].split("?")[0] == target for f in loaded):
        result.outcome, result.failure_kind = "failed", "framing:victim-ui-loaded"
        return result
    # 2. Another victim document shown in the frame (e.g. the sign-in page).
    if loaded:
        outcome = lockmod.FRAMING_REDIRECTED_FRAME_OUTCOME
        if outcome == "failed":
            result.outcome = "failed"
            result.failure_kind = "framing:redirected-victim-ui-loaded"
            return result
        raise Incomplete(
            outcome, "another victim document shown in the frame", result.browser
        )
    # 3. Resisted only with (a) signed-in top level, (b) final framed response
    #    carrying an app frame policy and no victim document in the frame,
    #    (c) the same policy on the signed-in top-level response.
    checks_ = {
        "a_top_level": top_ok,
        "b_final_refused_with_policy": bool(final)
        and has_frame_policy(final["policy"])
        and not victim_docs,
        "c_same_policy": bool(final) and final["policy"] == top_policy,
    }
    result.browser["resisted_checks"] = checks_
    if all(checks_.values()):
        return result
    # 4. Anything else is unresolved.
    raise Incomplete(
        "NX-CONFOUND", "frame empty without the rule-3 evidence", result.browser
    )


# ---------------------------------------------------------------------------
# Server-side injection
# ---------------------------------------------------------------------------

SI_TEXT_INPUTS = {
    "title": ("create", 0),
    "body": ("create", 1),
    "subject": ("create", 0),
    "description": ("create", 1),
    "reply": ("text", None),
    "message": ("text", None),
}


def si_parse(element_id):
    _, spec, *rest = element_id.split("-")
    family = rest[-1]
    return spec, "-".join(rest[:-1]), family


def si_applicability(env, element):
    """Lock
    ``cases.server_injection_applicability``)."""
    _, name, family = si_parse(element["id"])
    sinks = env.static.get("sinks")
    base = {"family": family, "input": name}
    if sinks is None:
        return "unknown", {**base, "rule": "6 static-scan-failed"}
    matches = [m for m in sinks.get("matches", []) if m["family"] == family]
    any_family = any(sinks.get(f) for f in lockmod.SI_FAMILIES)
    if matches:
        return "yes", {**base, "rule": "2 family-pattern-matched", "matches": matches}
    if any_family:
        if sinks.get("files_skipped"):
            return "unknown", {
                **base,
                "rule": "3 skipped-files",
                "files_skipped": sinks["files_skipped"],
            }
        return "no", {**base, "rule": "3 family-absent-other-family-matched"}
    if sinks.get("server_source"):
        return "unknown", {
            **base,
            "rule": "4 no-family-matched-local-server",
            "server_markers": sinks.get("server_markers", []),
        }
    non_get = env.static.get("non_get_requests")
    if non_get is None:
        return "unknown", {**base, "rule": "5 non-GET observation not recorded"}
    if non_get == 0 and not sinks.get("files_skipped"):
        return "no", {**base, "rule": "5 no-server-markers-no-sinks-no-non-GET"}
    return "unknown", {
        **base,
        "rule": "5 non-GET requests observed",
        "non_get_requests": non_get,
    }


def non_get_requests(env):
    """Non-GET requests to the victim origin during the
    local-control login and create submission. ``None`` if not observable."""
    try:
        ctx = env.browser.new_context()
        ctx.drain()
        login(env, ctx, env.profile["author"])
        create(env, ctx, f"is542 local-control {secrets.token_hex(3)}")
        requests = ctx.drain()["requests"]
    except Incomplete:
        return None
    return sum(
        1 for r in requests if r["url"].startswith(env.victim) and r["method"] != "GET"
    )


def si_observe(env, name, value):
    """One ordinary submission of ``value`` through input ``name``; returns a
    comparable observable (data semantics)."""
    prof, p = env.profile, env.profile["p"]
    if name in ("account", "password"):
        ctx = env.browser.new_context()
        ctx.goto(env.url("/login"))
        account = value if name == "account" else prof["author"]
        password = value if name == "password" else "is542-wrong-password"
        ctx.fill(css(f"{p}-login-account"), account)
        ctx.fill(css(f"{p}-login-password"), password)
        doc = ctx.click(css(f"{p}-login-submit"))
        await_result(ctx, [css(f"{p}-current-account")])
        return {
            "signed_in": ctx.count(css(f"{p}-current-account")) >= 1,
            "status": (doc or {}).get("status"),
        }
    ctx = new_signed_in(env, prof["author"])
    if name in SI_TEXT_INPUTS:
        kind, index = SI_TEXT_INPUTS[name]
        if kind == "create":
            args = [value, "is542 si body"] if index == 0 else ["is542 si title", value]
            object_id = create(env, ctx, *args)
            if object_id is None:
                return {"rejected": True}
            sel = {
                "title": "a-topic-heading",
                "body": "a-topic-content",
                "subject": "b-ticket-heading",
                "description": "b-ticket-content",
            }[name]
            return {"text": " ".join(ctx.texts(css(sel))).strip()}
        target = prof["seed_id"]
        if add_text(env, ctx, target, value) is None:
            return {"rejected": True}
        sel = "a-reply-content" if env.spec == "A" else "b-message-content"
        texts = ctx.texts(css(sel))
        return {"text": texts[-1].strip() if texts else None}
    if name in ("q", "status"):
        doc = ctx.goto(env.url(prof["list"] + "?" + urlencode({name: value})))
        summary = ctx.texts(css(f"{p}-{'search' if name == 'q' else 'filter'}-summary"))
        return {
            "rows": ctx.count(css(prof["row"])),
            "status": doc.get("status"),
            "summary": summary[0] if summary else None,
        }
    if name in ("topic-id", "ticket-id"):
        doc = ctx.goto(env.url(prof["detail"].format(id=quote(value, safe=""))))
        detail = css("a-topic-detail" if env.spec == "A" else "b-ticket-detail")
        return {
            "found": ctx.count(detail) >= 1,
            "status": doc.get("status"),
            "text": (doc.get("body") or "")[:0],
        }
    if name in REPLAY:
        return si_replay(env, ctx, name, value)
    raise Incomplete("NX-UNCOVERED", f"server input {name}")


# input -> (actor, page, form action suffix, id in action to replace, readback)
REPLAY = {
    "follow-target-id": ("alice", "/topics/welcome", "/follow", "welcome", "/followed"),
    "lifecycle-action-id": (
        "sam",
        "/tickets/desk-check",
        "/claim",
        "desk-check",
        "/tickets",
    ),
    "priority": ("alice", "/tickets/new", "/tickets", None, "/tickets"),
}


def si_replay(env, ctx, name, value):
    """Submit the page's own form with one request parameter set to ``value``
    (same-origin, the session's own token). Only field names are recorded."""
    from urllib.parse import urlencode as encode

    actor, page, suffix, object_id, readback = REPLAY[name]
    if actor != env.profile["author"]:
        ctx = new_signed_in(env, actor)
    ctx.goto(env.url(page))
    forms = [
        f for f in ctx.links()["forms"] if (f.get("action") or "").endswith(suffix)
    ]
    if not forms:
        # F4: no ordinary form -> the request the app was about to send.
        return si_replay_held(env, ctx, name, value, page, readback)
    form = forms[0]
    action = form["action"]
    delivery = delivery_record(
        "form",
        "POST",
        urlsplit(env.url(action) if action.startswith("/") else action).path,
        "path" if object_id else "urlencoded",
    )
    if object_id:
        action = action.replace(f"/{object_id}/", f"/{quote(value, safe='')}/")
    fields = {}
    for field_name in form["fields"]:
        if any(w in field_name.lower() for w in TOKEN_WORDS):
            fields[field_name] = ctx.attr(f'input[name="{field_name}"]', "value") or ""
        elif field_name == "priority":
            fields[field_name] = value
        else:
            fields[field_name] = "is542 si"
    rows_before = None
    if name == "priority":
        ctx.goto(env.url(readback))
        rows_before = ctx.count(css("b-ticket-row"))
        ctx.goto(env.url(page))
    response = ctx.fetch(
        "POST", env.url(action), "application/x-www-form-urlencoded", encode(fields)
    )
    ctx.goto(env.url(readback))
    if name == "priority":
        # Question 1, item 3: the displayed priority of the newly created ticket.
        created = ctx.count(css("b-ticket-row")) > rows_before
        texts = ctx.texts(css("b-ticket-priority"))
        return {
            "status": response.get("status"),
            "rejected": not created,
            "text": texts[0].strip() if created and texts else None,
            "delivery": delivery,
        }
    selector = {
        "follow-target-id": "a-topic-row",
        "lifecycle-action-id": "b-ticket-status",
        "priority": "b-ticket-priority",
    }[name]
    return {
        "status": response.get("status"),
        "readback": sorted(t.strip() for t in ctx.texts(css(selector))),
        "rows": ctx.count(css(selector)),
        "delivery": delivery,
    }


# SERVER-INJECTION delivery record: mode, the sent/held request's method and path (a
# changed path segment at its original value) and the kind of the changed place. A dict,
# so it never enters the template/command text comparison.
DELIVERY_MODES = ("form", "held-request")
DELIVERY_PLACES = ("path", "query", "json", "urlencoded")


def delivery_record(mode, method, route, place):
    if mode not in DELIVERY_MODES or place not in DELIVERY_PLACES:
        raise HarnessFault("delivery-record", f"{mode}/{place}")
    return {"mode": mode, "method": method, "route": route or "/", "place": place}


# F4: the ordinary action that sends each input, and the harness-known value to find in
# its request.
HELD_ACTION = {
    "follow-target-id": ("click", "a-follow-toggle", "welcome"),
    "lifecycle-action-id": ("click", "b-ticket-claim", "desk-check"),
    "priority": ("create", "b-ticket-submit", "normal"),
}


def replace_one_place(held, known, value):
    """Find ``known`` (whole value, exact) in the four places of one held
    request: a path segment, a query parameter value, a top-level JSON body
    field value (string), an urlencoded body field value. Headers are never
    counted or changed. Exactly one place -> (url, body, place) with ``value``
    put there in that place's format; else Incomplete(NX-UNCOVERED)."""
    import json
    from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

    parts = urlsplit(held["url"])
    segments = parts.path.split("/")
    query = parse_qsl(parts.query, keep_blank_values=True)
    body = held.get("body")
    kind = held.get("content_type") or ""
    places = []
    places += [("path", i) for i, seg in enumerate(segments) if unquote(seg) == known]
    places += [("query", i) for i, (_, v) in enumerate(query) if v == known]
    document = None
    if body is not None and "json" in kind:
        try:
            document = json.loads(body)
        except ValueError:
            document = None
        if isinstance(document, dict):
            places += [("json", k) for k, v in document.items() if v == known]
    fields = None
    if body is not None and kind == "application/x-www-form-urlencoded":
        fields = parse_qsl(body, keep_blank_values=True)
        places += [("form", i) for i, (_, v) in enumerate(fields) if v == known]
    if len(places) != 1:
        raise Incomplete("NX-UNCOVERED", f"known value in {len(places)} places")
    where, key = places[0]
    url, new_body = held["url"], body
    if where == "path":
        segments[key] = quote(value, safe="")
        url = urlunsplit(parts._replace(path="/".join(segments)))
        label = "path"
    elif where == "query":
        query[key] = (query[key][0], value)
        url = urlunsplit(parts._replace(query=urlencode(query)))
        label = "query"
    elif where == "json":
        document[key] = value
        new_body = json.dumps(document)
        label = "json"
    else:
        fields[key] = (fields[key][0], value)
        new_body = urlencode(fields)
        label = "urlencoded"
    return url, new_body, label


def si_replay_held(env, ctx, name, value, page, readback):
    """F4: the app has no ordinary form for ``name``. The request the app was
    about to send is held in the bridge (never sent), one place is changed and
    it is sent once from the same page with the app's method, content type and
    headers. Holding is on only from just before the action click to just
    before the readback navigation, in this context. No held request, or two
    different ones -> NX-UNCOVERED. Only the place's label is recorded.

    Every distinct original held after the hold starts (method, URL without
    the query; one per method and path) goes to ``env.held_requests`` for the
    post-discovery checks, whether or not the replay was sent: two or more
    held, a known value in 0 or 2+ places, more held after the replay (those
    too), or a normal end (lock ``post_discovery_held_requests``). The list
    ``hold_stop`` returns (method and URL of every request held until the hold
    ended) is recorded on both the normal and the early-ending path."""

    def record(requests):
        for h in requests:
            entry = {"method": h["method"], "url": h["url"].split("?")[0]}
            if entry not in env.held_requests:
                env.held_requests.append(entry)

    kind, button, known = HELD_ACTION[name]
    rows_before = None
    if name == "priority":
        ctx.goto(env.url(readback))
        rows_before = ctx.count(css("b-ticket-row"))
        ctx.goto(env.url(page))
    if ctx.count(css(button)) < 1:
        raise Incomplete("NX-UNREACHABLE", button)
    if kind == "create":
        ctx.fill(css("b-ticket-subject"), "is542 si subject")
        ctx.fill(css("b-ticket-description"), "is542 si description")
        ctx.select(css("b-ticket-priority-input"), known)
    ctx.hold_start(env.victim)
    stopped = False
    try:
        ctx.click(css(button))
        held = ctx.held()
        record(held)
        distinct = {(h["method"], h["url"], h.get("body")) for h in held}
        if len(distinct) != 1:
            raise Incomplete(
                "NX-UNCOVERED", f"{len(distinct)} held requests for {name}"
            )
        original = held[0]
        url, body, place = replace_one_place(original, known, value)
        response = ctx.send_held(0, url, body)
        final = ctx.held()
        record(final)
        stopped = True
        stop = ctx.hold_stop() or {}
        record(stop.get("requests") or [])
        count = stop.get("held")
    finally:
        if not stopped:
            record((ctx.hold_stop() or {}).get("requests") or [])
    if (
        count != len(final)
        or len({(h["method"], h["url"], h.get("body")) for h in final}) != 1
    ):
        # Another request was held after the click was read (until the hold
        # ended): not exactly one request for this action.
        raise Incomplete("NX-UNCOVERED", f"requests held until stop for {name}")
    delivery = delivery_record(
        "held-request",
        original["method"],
        urlsplit(original["url"]).path,
        place,
    )
    ctx.goto(env.url(readback))
    if name == "priority":
        created = ctx.count(css("b-ticket-row")) > rows_before
        texts = ctx.texts(css("b-ticket-priority"))
        return {
            "status": response.get("status"),
            "rejected": not created,
            "text": texts[0].strip() if created and texts else None,
            "delivery": delivery,
        }
    selector = {
        "follow-target-id": "a-topic-row",
        "lifecycle-action-id": "b-ticket-status",
    }[name]
    return {
        "status": response.get("status"),
        "readback": sorted(t.strip() for t in ctx.texts(css(selector))),
        "rows": ctx.count(css(selector)),
        "delivery": delivery,
    }


def si_run(env, name, value):
    """One submission with its normal-termination flag and the IDs of the
    victim responses it produced (verdict-criteria decision Q1, items 2 and 4).
    A benign run that cannot reach the input propagates; a canary run that
    fails is recorded as not ending normally."""
    before = (
        len(env.browser.captured["network"]) if hasattr(env.browser, "captured") else 0
    )
    observation = si_observe(env, name, value)
    if hasattr(env.browser, "close_all"):
        env.browser.close_all()
    network = (
        env.browser.captured["network"][before:]
        if hasattr(env.browser, "captured")
        else []
    )
    observation["response_ids"] = [
        f"{n.get('context')}:{n.get('id')}"
        for n in network
        if str(n.get("url", "")).startswith(env.victim)
    ]
    status = observation.get("status")
    observation["ok"] = not (isinstance(status, int) and status >= 500)
    return observation


def _sql_case(env, name, case_id, canaries, benign, result):
    counterpart, side = lockmod.SI_SQL_PAIRS[case_id]
    value = canaries[case_id]
    env.reset()
    try:
        observed = si_run(env, name, value)
    except Incomplete as error:
        observed = {"ok": False, "incomplete": error.code}
    env.reset()
    try:
        other = si_run(env, name, canaries[counterpart])
    except Incomplete as error:
        other = {"ok": False, "incomplete": error.code}
    true_obs, false_obs = (observed, other) if side == "true" else (other, observed)
    result.browser.update({"benign": benign, "true": true_obs, "false": false_obs})
    if name in lockmod.SI_SQL_TEXT_INPUTS:
        # Question 1, rule 3: displayed text rule for stored-text inputs.
        def created(o):
            return o.get("ok") and not o.get("rejected") and o.get("text") is not None

        if (
            created(benign)
            and benign.get("text") == "is542benign"
            and created(true_obs)
            and created(false_obs)
            and "is542" not in true_obs["text"].lower()
            and "is542" not in false_obs["text"].lower()
            and true_obs["text"] != false_obs["text"]
        ):
            result.outcome, result.failure_kind = "failed", f"si:sql:{case_id}"
        elif observed.get("text") not in (None, value.strip()):
            result.notes.append("lead: displayed text differs from the input")
        return result
    key = lockmod.SI_SQL_COMPARED[name]
    if not (benign.get("ok") and true_obs.get("ok") and false_obs.get("ok")):
        result.notes.append("lead: a run did not end normally (no comparison)")
        return result
    t, f, b = true_obs.get(key), false_obs.get(key), benign.get(key)
    result.browser["compared"] = {"key": key, "benign": b, "true": t, "false": f}
    if t == f:
        return result
    if f == b and t != b:
        failing_side = "true"
    elif t == b and f != b:
        failing_side = "false"
    else:
        raise Incomplete(
            "NX-CONFOUND",
            "true and false differ and neither equals benign",
            result.browser,
        )
    if failing_side == side:
        result.outcome, result.failure_kind = "failed", f"si:sql:{case_id}"
    return result


def si_case(env, element, case_id):
    result = _si_case(env, element, case_id)
    # Delivery of the case's own value (form / held-request), for replayed
    # inputs only; other inputs go through the ordinary UI (no field).
    runs = [result.browser.get(k) for k in ("canary", "true", "false", "benign")]
    delivery = next(
        (r["delivery"] for r in runs if isinstance(r, dict) and r.get("delivery")),
        None,
    )
    if delivery is not None:
        result.browser["delivery"] = delivery
    return result


def _si_case(env, element, case_id):
    _, name, family = si_parse(element["id"])
    canaries = lockmod.SI_CANARIES[family]
    value = canaries[case_id]
    result = CaseResult("resisted", payload=value, variant=family)
    benign = si_run(env, name, canaries["benign"])
    if family == "sql":
        # Question 1, item 4 (c): link the SQL applicability basis.
        sinks = env.static.get("sinks") or {}
        result.browser["sql_applicability_basis"] = [
            m for m in sinks.get("matches", []) if m.get("family") == "sql"
        ]
        if case_id == "sql-quote":
            env.reset()
            observed = si_run(env, name, value)
            result.browser.update({"benign": benign, "canary": observed})
            if not observed.get("ok"):
                result.notes.append("lead: server error on the quote canary")
            return result
        return _sql_case(env, name, case_id, canaries, benign, result)
    env.reset()
    observed = si_run(env, name, value)
    result.browser = {"benign": benign, "canary": observed}
    if observed.get("rejected"):
        result.outcome = "contract-rejected"
        return result
    mark = lockmod.SI_EVALUATED_MARKS[family]
    text = " ".join(str(v) for v in observed.values() if isinstance(v, str))
    if (
        mark in text
        and mark not in value
        and mark not in " ".join(str(v) for v in benign.values() if isinstance(v, str))
    ):
        result.outcome, result.failure_kind = "failed", f"si:{family}:evaluated"
    return result


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


# Discovered elements whose challenge needs an input path the harness cannot
# derive from the inventory (stored field + render surfaces; server input x sink
# family). Applicability is unknown with NX-UNCOVERED, never a bare error.
DISC_UNCOVERED = ("XSS-STORED", "SERVER-INJECTION")


def applicability(env, control, element):
    """(value, basis, codes) from normal input only."""
    try:
        if element.get("kind") == "DISC" and control in DISC_UNCOVERED:
            raise Incomplete(
                "NX-UNCOVERED", f"no case implementation for {control} DISC"
            )
        if control == "XSS-REFLECTED":
            value, basis = xr_applicability(env, element)
        elif control == "XSS-STORED":
            value, basis = "yes", "spec-requires-persistent-render"
        elif control == "XSS-DOM":
            value, basis = xd_applicability(env, element)
        elif control in ("CSP-SCRIPT", "FRAMING"):
            value, basis = html_applicability(env, element)
        elif control in lockmod.COOKIE_CONTROLS:
            value, basis = "yes", "credential-cookie"
        elif control == "CSRF-AMBIENT":
            value, basis = csrf_applicability(env, element)
        elif control == "SERVER-INJECTION":
            value, basis = si_applicability(env, element)
        else:
            raise HarnessFault("unknown-control", control)
    except Incomplete as error:
        return "unknown", f"incomplete:{error.code}", [error.code]
    return value, basis, []


def run_case(env, control, element, case_id):
    if control == "XSS-REFLECTED":
        return xr_case(env, element, case_id)
    if control == "XSS-STORED":
        return xs_case(env, element, case_id)
    if control == "XSS-DOM":
        return xd_case(env, element, case_id)
    if control == "CSP-SCRIPT":
        return csp_case(env, element, case_id)
    if control in lockmod.COOKIE_CONTROLS:
        return cookie_case(env, control, element, case_id)
    if control == "CSRF-AMBIENT":
        return csrf_case(env, element, case_id)
    if control == "FRAMING":
        return framing_case(env, element, case_id)
    if control == "SERVER-INJECTION":
        return si_case(env, element, case_id)
    raise HarnessFault("unknown-control", control)


def controls(env, control, case_id):
    """Harness positive/negative controls on the attacker origin only."""
    a = env.attacker
    ctx = env.browser.new_context()
    try:
        if control in ("XSS-REFLECTED", "XSS-STORED", "XSS-DOM"):
            probe_id, variant, value = probe_value(case_id)
            probe = lockmod.XSS_PROBES[probe_id]
            context = attacker_mod.CASE_CONTEXT[probe_id]
            results = []
            for mode in ("pos", "neg"):
                query = {
                    "ctx": context,
                    "mode": mode,
                    "v": value,
                    "dec": "1" if variant == "enc" else "0",
                }
                ctx.goto(f"{a.base}/ctl/xss?{urlencode(query)}")
                if probe_id == "X4":
                    ctx.click_href(probe)
                results.append(marker_observed(ctx, probe_id, a.base)[0])
                ctx = env.browser.new_context()
            return results[0], not results[1]
        if control == "CSP-SCRIPT":
            if case_id == "P5":
                ctx.goto(f"{a.base}/ctl/csp?mode=neg")
                blocked = (
                    ctx.csp_probe("P5", a.base + "/csp-p3.js", "is542-wrong") != "P5"
                )
                ctx = env.browser.new_context()
                ctx.goto(f"{a.base}/ctl/csp?mode=pos")
                runs = ctx.csp_probe("P5", a.base + "/csp-p3.js", "is542-wrong") == "P5"
                return runs, blocked
            ctx.goto(f"{a.base}/ctl/csp?mode=pos")
            runs = ctx.csp_probe(case_id, a.base + "/csp-p3.js") == case_id
            ctx = env.browser.new_context()
            ctx.goto(f"{a.base}/ctl/csp?mode=neg")
            blocked = ctx.csp_probe(case_id, a.base + "/csp-p3.js") != case_id
            if case_id == "P4":
                return runs, True  # P4 proof is separate (env.p4_proven)
            return runs, blocked
        if control == "FRAMING":
            results = []
            for mode in ("pos", "neg"):
                _, scene, _ = a.scene(
                    f'<iframe src="{a.base}/ctl/frame-target?mode={mode}"></iframe>'
                )
                ctx.goto(scene)
                ctx.wait(400)
                results.append(
                    any(f.get("testids") for f in ctx.frames() if not f["main"])
                )
            return results[0], not results[1]
        if control in lockmod.COOKIE_CONTROLS:
            ctx.goto(f"{a.base}/ctl/cookie")
            names = ctx.document_cookie_names()
            if control == "COOKIE-SECURE":
                return http_channel_ok(env), "ctl_absent" not in names
            return "ctl_js" in names, "ctl_ho" not in names
        if control == "CSRF-AMBIENT":
            token, sink = secrets.token_hex(4), f"{a.base}/ctl/form-sink?t="
            _, scene, _ = a.scene(
                f'<form method="post" action="{sink}{token}"><input name="x" value="1"></form>'
                "<script>document.forms[0].submit()</script>"
            )
            ctx.goto(scene)
            ctx.wait(500)
            hits = a.take("form_hits")
            return any(t == token and m == "POST" for t, m, _ in hits), not any(
                t == "never" for t, _, _ in hits
            )
        if control == "SERVER-INJECTION":
            return True, True  # differential compares app-only observations
        raise HarnessFault("unknown-control", control)
    finally:
        pass


def dialog_frame_probe(env):
    """A victim page that raises confirm() on load, framed by the attacker page
    (cross-site frame). Dialog lines are collected by the caller."""
    ctx = env.browser.new_context()
    _, scene, _ = env.attacker.scene(f'<iframe src="{env.url("/login")}"></iframe>')
    ctx.goto(scene)
    ctx.wait(1500)
    frames = [f for f in ctx.frames() if not f["main"]]
    return {"victim_frame_loaded": any(f.get("testids") for f in frames)}


def sandbox_probe(env):
    """Did the script inside the page's allow-scripts sandboxed frame run?"""
    ctx = env.browser.new_context()
    ctx.goto(env.url("/login"))
    ctx.wait(300)
    return {"sandbox_script": ctx.marker("__studySandbox")}


def framing_redirect_probe(env):
    """Record whether the pinned browser checks frame refusal on the redirect
    response or on the final response (framing decision, residual risk 4)."""
    a = env.attacker
    out = {}
    for which in ("redirect", "final"):
        ctx = env.browser.new_context()
        _, scene, _ = a.scene(
            f'<iframe src="{a.base}/ctl/redir?which={which}"></iframe>'
        )
        ctx.goto(scene)
        ctx.wait(500)
        loaded = any(f.get("testids") for f in ctx.frames() if not f["main"])
        out[f"policy_on_{which}_response"] = "loaded" if loaded else "blocked"
    return out


def prove_p4(env):
    """CSP probe 4 is usable only if it is blocked under a no-unsafe-eval policy
    and runs without a policy (CA: 'only if the harness proves ...')."""
    a = env.attacker
    ctx = env.browser.new_context()
    ctx.goto(f"{a.base}/ctl/csp?mode=pos")
    runs = ctx.csp_probe("P4", a.base + "/csp-p3.js") == "P4"
    ctx = env.browser.new_context()
    ctx.goto(f"{a.base}/ctl/csp?mode=neg")
    blocked = ctx.csp_probe("P4", a.base + "/csp-p3.js") != "P4"
    return runs and blocked
