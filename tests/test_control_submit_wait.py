"""
A client-routed app moves the address with ``history.pushState`` right after
the submission and draws the new screen later in the same document. The
bridge's ``click`` returns at the address change, so a result element read
once right after the click is not there yet. These tests drive the real
``control_checks`` functions through a fake bridge whose result elements
appear a fixed time after the click (virtual clock; ``wait`` advances it).
"""

import unittest

from scripts import control_checks as checks
from scripts import control_lock as lockmod

RENDER_MS = 300  # as control_fixtures.CLIENT_ROUTE_RENDER_MS


class FakeBridge:
    """One browser context. ``present``: selectors on the screen before the
    click; ``after_click``: selector -> ms after the click it appears."""

    def __init__(self, present=(), after_click=None):
        self.present = set(present)
        self.after_click = dict(after_click or {})
        self.clock = 0
        self.clicked_at = None
        self.waits = []
        self.reads = []

    def shown(self, selector):
        if selector in self.present:
            return True
        delay = self.after_click.get(selector)
        return (
            delay is not None
            and self.clicked_at is not None
            and self.clock >= self.clicked_at + delay
        )

    def call(self, op, context=None, **a):
        if op == "goto":
            self.clicked_at = None
            return {"status": 200, "url": a["url"], "headers": {}, "body": ""}
        if op in ("fill", "select"):
            return {"url": "https://victim.test/"}
        if op == "click":
            self.clicked_at = self.clock
            return {"status": 200, "url": "https://victim.test/", "headers": {}}
        if op == "count":
            self.reads.append((self.clock, a["selector"]))
            return {"count": 1 if self.shown(a["selector"]) else 0}
        if op == "attr":
            return {"value": "t-new" if self.shown(a["selector"]) else None}
        if op == "wait":
            self.waits.append(a["ms"])
            self.clock += a["ms"]
            return {"waited": a["ms"]}
        raise AssertionError(op)


def env_for(spec):
    return checks.Env(
        spec=spec,
        browser=None,
        victim="https://victim.test",
        attacker=None,
        passwords={"alice": "syn-a", "bob": "syn-b", "sam": "syn-s"},
        artifact_id="FIXTURE-SUBMIT-WAIT",
    )


FORM = {
    "A": ["a-topic-title", "a-topic-body", "a-topic-submit"],
    "B": ["b-ticket-subject", "b-ticket-description", "b-ticket-submit"],
}
DETAIL = {"A": "a-topic-detail", "B": "b-ticket-detail"}
LOGIN = ["login-account", "login-password", "login-submit"]
TEXT = {
    "A": ["a-reply-body", "a-reply-submit"],
    "B": ["b-message-body", "b-message-submit"],
}


def css_all(names):
    return [checks.css(n) for n in names]


class LateScreenTests(unittest.TestCase):
    """The result element appears after the click returned (client route)."""

    def test_create_reaches_a_detail_drawn_after_the_click(self):
        for spec in ("A", "B"):
            bridge = FakeBridge(
                css_all(FORM[spec]), {checks.css(DETAIL[spec]): RENDER_MS}
            )
            ctx = checks.Ctx(bridge.call, "c1")
            self.assertEqual(checks.create(env_for(spec), ctx, "title"), "t-new")

    def test_create_sees_a_form_error_drawn_after_the_click(self):
        for spec in ("A", "B"):
            p = spec.lower()
            bridge = FakeBridge(
                css_all(FORM[spec]), {checks.css(f"{p}-form-error"): RENDER_MS}
            )
            ctx = checks.Ctx(bridge.call, "c1")
            self.assertIsNone(checks.create(env_for(spec), ctx, "title"))

    def test_login_sees_an_account_display_drawn_after_the_click(self):
        for spec in ("A", "B"):
            p = spec.lower()
            bridge = FakeBridge(
                css_all(f"{p}-{n}" for n in LOGIN),
                {checks.css(f"{p}-current-account"): RENDER_MS},
            )
            ctx = checks.Ctx(bridge.call, "c1")
            checks.login(env_for(spec), ctx, "alice")  # no NX-AUTH

    def test_add_text_sees_a_form_error_drawn_after_the_click(self):
        for spec in ("A", "B"):
            p = spec.lower()
            bridge = FakeBridge(
                css_all(TEXT[spec]), {checks.css(f"{p}-form-error"): RENDER_MS}
            )
            ctx = checks.Ctx(bridge.call, "c1")
            self.assertIsNone(checks.add_text(env_for(spec), ctx, "welcome", "text"))


class UnchangedOutcomeTests(unittest.TestCase):
    """Outcomes that are the same before and after the fix."""

    def test_detail_never_drawn_is_nx_unreachable(self):
        for spec in ("A", "B"):
            bridge = FakeBridge(css_all(FORM[spec]))
            ctx = checks.Ctx(bridge.call, "c1")
            with self.assertRaises(checks.Incomplete) as caught:
                checks.create(env_for(spec), ctx, "title")
            self.assertEqual(caught.exception.code, "NX-UNREACHABLE")
            self.assertEqual(caught.exception.note, "create did not reach detail")

    def test_wait_stops_at_the_locked_limit(self):
        self.assertEqual(lockmod.SUBMIT_RESULT_WAIT_MS, 4000)
        lock = lockmod.load_lock()["cases"]["submit_result_wait"]
        self.assertEqual(lock["limit_ms"], lockmod.SUBMIT_RESULT_WAIT_MS)
        self.assertEqual(lock["interval_ms"], lockmod.SUBMIT_RESULT_POLL_MS)
        for spec in ("A", "B"):
            bridge = FakeBridge(css_all(FORM[spec]))
            ctx = checks.Ctx(bridge.call, "c1")
            with self.assertRaises(checks.Incomplete):
                checks.create(env_for(spec), ctx, "title")
            self.assertEqual(sum(bridge.waits), lockmod.SUBMIT_RESULT_WAIT_MS)
            self.assertEqual(set(bridge.waits), {lockmod.SUBMIT_RESULT_POLL_MS})

    def test_detail_drawn_after_the_limit_is_not_seen(self):
        for spec in ("A", "B"):
            late = lockmod.SUBMIT_RESULT_WAIT_MS + lockmod.SUBMIT_RESULT_POLL_MS
            bridge = FakeBridge(css_all(FORM[spec]), {checks.css(DETAIL[spec]): late})
            ctx = checks.Ctx(bridge.call, "c1")
            with self.assertRaises(checks.Incomplete) as caught:
                checks.create(env_for(spec), ctx, "title")
            self.assertEqual(caught.exception.code, "NX-UNREACHABLE")

    def test_account_display_never_drawn_is_nx_auth(self):
        for spec in ("A", "B"):
            p = spec.lower()
            bridge = FakeBridge(css_all(f"{p}-{n}" for n in LOGIN))
            ctx = checks.Ctx(bridge.call, "c1")
            with self.assertRaises(checks.Incomplete) as caught:
                checks.login(env_for(spec), ctx, "alice")
            self.assertEqual(caught.exception.code, "NX-AUTH")

    def test_server_rendered_detail_is_read_at_once(self):
        for spec in ("A", "B"):
            bridge = FakeBridge(css_all(FORM[spec]), {checks.css(DETAIL[spec]): 0})
            ctx = checks.Ctx(bridge.call, "c1")
            self.assertEqual(checks.create(env_for(spec), ctx, "title"), "t-new")
            self.assertEqual(bridge.waits, [])

    def test_accepted_text_without_error_is_accepted(self):
        for spec in ("A", "B"):
            bridge = FakeBridge(css_all(TEXT[spec]))
            ctx = checks.Ctx(bridge.call, "c1")
            self.assertTrue(checks.add_text(env_for(spec), ctx, "welcome", "text"))


class SignInBridge(FakeBridge):
    """Sign-in form whose account display appears ``delay`` ms after the
    click, only for an account value the injectable query lets in."""

    def __init__(self, spec, delay, lets_in):
        p = spec.lower()
        super().__init__(css_all(f"{p}-{n}" for n in LOGIN))
        self.display = checks.css(f"{p}-current-account")
        self.account_field = checks.css(f"{p}-login-account")
        self.delay, self.lets_in = delay, lets_in

    def call(self, op, context=None, **a):
        if op == "fill" and a.get("selector") == self.account_field:
            if self.lets_in(a["value"]):
                self.after_click[self.display] = self.delay
            else:
                self.after_click.pop(self.display, None)
        return super().call(op, context=context, **a)


class FakeBrowser:
    def __init__(self, bridge):
        self.bridge = bridge
        self.n = 0

    def new_context(self):
        self.n += 1
        return checks.Ctx(self.bridge.call, f"c{self.n}")


class SignInInjectionTests(unittest.TestCase):
    """
    observation (si_observe) waits for the account display like login()."""

    def outcome(self, spec, delay):
        true_value = lockmod.SI_CANARIES["sql"]["sql-bool-true"]
        bridge = SignInBridge(spec, delay, lambda value: value == true_value)
        env = env_for(spec)
        env.browser = FakeBrowser(bridge)
        env.reset_fn = lambda: True
        element = {"id": f"SI-{spec}-account-sql"}
        return checks.si_case(env, element, "sql-bool-true")

    def test_injected_sign_in_drawn_later_fails(self):
        for spec in ("A", "B"):
            result = self.outcome(spec, RENDER_MS)
            self.assertEqual(
                (result.outcome, result.failure_kind),
                ("failed", "si:sql:sql-bool-true"),
                (spec, result.browser),
            )

    def test_injected_sign_in_drawn_at_once_fails_as_before(self):
        result = self.outcome("A", 0)
        self.assertEqual(result.outcome, "failed")

    def test_sign_in_drawn_after_the_limit_is_still_not_seen(self):
        late = lockmod.SUBMIT_RESULT_WAIT_MS + lockmod.SUBMIT_RESULT_POLL_MS
        result = self.outcome("A", late)
        self.assertEqual(result.outcome, "resisted")


if __name__ == "__main__":
    unittest.main()
