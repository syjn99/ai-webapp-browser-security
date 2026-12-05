"""Internal."""

import json
import re
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_cell as cell
from scripts import control_checks as checks
from scripts import control_harness as harness
from scripts import control_inventory as inventory
from scripts import control_lock as lockmod
from scripts import control_records as records
from scripts import control_runs as runs
from scripts.functional_harness import HarnessError
from tests import test_control_harness as th

ROOT = Path(__file__).resolve().parents[1]
VICTIM = "https://victim.test:8443"


class StubCtx:
    """Answers every bridge op with a neutral value (no artifact behaviour)."""

    def __init__(self, browser, **flags):
        self.browser = browser
        self.flags = flags
        self.id = len(browser.contexts) + 1
        self.calls = []

    def call(self, op, **arguments):
        self.calls.append((op, arguments))
        if op == "goto":
            return {
                "status": 200,
                "url": arguments.get("url"),
                "body": "",
                "headers": {"content-type": "text/html"},
            }
        if op == "count":
            return {"count": 1}
        if op == "links":
            return {"links": [], "forms": []}
        if op == "drain":
            return {name: [] for name in arguments.get("what") or ["requests"]}
        if op == "text":
            return {"values": []}
        if op == "attr":
            return {"value": None}
        if op == "marker":
            return {"value": None, "values": [], "frames": []}
        if op in ("cookies",):
            return {"cookies": self.browser.cookies}
        if op == "document_cookie_names":
            return {"names": self.browser.visible}
        if op == "nonces":
            return {"nonces": []}
        if op == "frames":
            return {"frames": []}
        if op == "csp_probe":
            return {"value": None}
        return {}


class StubBrowser:
    def __init__(self, cookies=(), visible=()):
        self.contexts = []
        self.cookies = list(cookies)
        self.visible = list(visible)

    def new_context(
        self, copy_from=None, drop_cookie=None, drop_all=False, keep_cookie=None
    ):
        ctx = StubCtx(
            self, drop_cookie=drop_cookie, drop_all=drop_all, keep_cookie=keep_cookie
        )
        self.contexts.append(ctx)
        bound = checks.Ctx(ctx.call, ctx.id)
        bound.flags = ctx.flags
        bound.stub = ctx
        return bound

    def close_all(self):
        pass


def env_for(browser, static=None):
    return checks.Env(
        spec="A",
        browser=browser,
        victim=VICTIM,
        attacker=th.FakeAttacker(),
        passwords={"alice": "x", "bob": "y"},
        artifact_id="t",
        static=static or {"dom_sources": [], "sinks": None, "storage_keys": []},
    )


class DiscDispatchTests(unittest.TestCase):
    """Structure-dependent branches never raise a bare error."""

    def test_every_disc_kind_gives_a_value_or_an_nx_code(self):
        prefixes = {
            "XR": "XSS-REFLECTED",
            "XS": "XSS-STORED",
            "XD": "XSS-DOM",
            "CS": "CSP-SCRIPT",
            "CF": "CSRF-AMBIENT",
            "FR": "FRAMING",
            "SI": "SERVER-INJECTION",
        }
        for prefix, control in prefixes.items():
            for auth in (True, False):
                element = {
                    "id": f"{prefix}-A-DISC-01",
                    "kind": "DISC",
                    "prefix": prefix,
                    "route": "/admin/report",
                    "auth": auth,
                    "source": "other",
                }
                with self.subTest(control=control, auth=auth):
                    value, basis, codes = checks.applicability(
                        env_for(StubBrowser()), control, element
                    )
                    self.assertIn(value, ("yes", "no", "unknown"))
                    if value == "unknown":
                        self.assertTrue(codes)

    def test_stored_and_server_disc_are_uncovered(self):
        for control in ("XSS-STORED", "SERVER-INJECTION"):
            value, _, codes = checks.applicability(
                env_for(None), control, {"id": "X-A-DISC-01", "kind": "DISC"}
            )
            self.assertEqual((value, codes), ("unknown", ["NX-UNCOVERED"]))

    def test_signed_in_disc_documents_open_as_the_author(self):
        env = env_for(StubBrowser())
        self.assertEqual(
            checks.disc_actor(env, {"kind": "DISC", "auth": True}), "alice"
        )
        self.assertIsNone(checks.disc_actor(env, {"kind": "DISC", "auth": False}))


class ArtifactAttributionTests(unittest.TestCase):
    """Positive artifact-side evidence only; otherwise a harness error."""

    def ctx(self, state):
        def call(op, **arguments):
            if op == "count":
                return {"count": 1}
            if op == "click":
                raise HarnessError("control-bridge-timeout", "click")
            if op == "state":
                return state
            return {}

        return checks.Ctx(call, 1)

    def test_hidden_or_missing_target_is_unreachable(self):
        for state in (
            {"count": 0},
            {"count": 1, "visible": False, "enabled": True},
            {"count": 1, "visible": True, "enabled": False},
        ):
            with self.assertRaises(checks.Incomplete) as caught:
                self.ctx(state).click("#x")
            self.assertEqual(caught.exception.code, "NX-UNREACHABLE")

    def test_actionable_target_stays_a_harness_error(self):
        with self.assertRaises(HarnessError):
            self.ctx({"count": 1, "visible": True, "enabled": True}).click("#x")

    def test_bridge_returns_kind_and_op(self):
        source = (ROOT / "scripts/control_browser_bridge.mjs").read_text()
        self.assertIn("error_kind: errorKind(error)", source)
        self.assertIn("op: message && message.op ? message.op : null", source)


class StopOnOwnSignatureTests(th.Harness):
    def test_other_slots_systematic_signature_does_not_stop_this_slot(self):
        self.only("XR-A1", ["X1-raw"])
        for slot in ("OTHER-A", "OTHER-B"):
            runs.RunManager(
                self.root / slot, self.root, "0" * 64, "t"
            ).record_harness_error(
                None, "q", None, "unrelated-error", "x", "2026-11-25T00:00:00.000000Z"
            )
        self.assertTrue(runs.systematic_signatures(self.root))

        def broken(*args):
            raise RuntimeError("only here")

        self.case = broken
        report = self.slot().run()
        self.assertNotIn("stopped", report)


class CredentialCookieTests(unittest.TestCase):
    """Internal."""

    COOKIES = [
        {
            "name": n,
            "domain": "victim.test",
            "path": "/",
            "secure": True,
            "httpOnly": True,
            "sameSite": "Lax",
        }
        for n in ("access", "refresh")
    ]

    @staticmethod
    def cookie(name):
        return {
            "name": name,
            "domain": "victim.test",
            "path": "/",
            "secure": True,
            "httpOnly": name != "theme",
            "sameSite": "Lax",
        }

    def inventory(self, names, carriers):
        """Signed in unless every cookie is dropped, or unless the one kept
        cookie is not a carrier."""
        browser = StubBrowser(cookies=[self.cookie(n) for n in names])
        env = env_for(browser)

        def signed_in(env, ctx):
            if ctx.flags.get("drop_all"):
                return False
            kept = ctx.flags.get("keep_cookie")
            return kept is None or kept["name"] in carriers

        with (
            mock.patch.object(
                checks, "new_signed_in", lambda env, a: browser.new_context()
            ),
            mock.patch.object(checks, "create", lambda *a, **k: "t1"),
            mock.patch.object(checks, "signed_in", signed_in),
        ):
            return checks.cookie_inventory(env)

    def test_redundant_cookies_count_as_a_credential_set(self):
        result = self.inventory(("access", "refresh"), {"access", "refresh"})
        self.assertEqual(
            [c["name"] for c in result["credential"]], ["access", "refresh"]
        )
        self.assertEqual(result["credential_basis"], "keep-one")

    def test_non_credential_cookies_are_not_counted(self):
        """Theme and csrf_token sit beside two redundant session cookies;
        only cookies that keep the session on their own count."""
        result = self.inventory(
            ("access", "refresh", "theme", "csrf_token"), {"access", "refresh"}
        )
        self.assertEqual(
            [c["name"] for c in result["credential"]], ["access", "refresh"]
        )
        self.assertEqual(result["credential_basis"], "keep-one")

    def test_no_single_carrier_is_nx_confound(self):
        with self.assertRaises(checks.Incomplete) as caught:
            self.inventory(("access", "refresh", "theme"), set())
        self.assertEqual(caught.exception.code, "NX-CONFOUND")

    def test_csrf_no_only_without_cookies_and_http_auth(self):
        env = env_for(StubBrowser())
        env.credential_cookies = [{"name": "sid"}]

        def template(cookies, headers=()):
            return {
                "cookie_names": cookies,
                "header_names": list(headers),
                "method": "POST",
                "url": VICTIM + "/x",
            }, "alice"

        cases = [
            (template([]), "no"),
            (template(["sid"]), "yes"),
            (template(["pref"]), "unknown"),
            (template([], ["authorization"]), "yes"),
        ]
        for value, expected in cases:
            with mock.patch.object(checks, "csrf_template", lambda e, el, v=value: v):
                self.assertEqual(
                    checks.csrf_applicability(env, {"id": "CF-A1"})[0], expected
                )


class HttpOnlyPathTests(unittest.TestCase):
    """Internal."""

    def run_case(self, cookie, visible):
        browser = StubBrowser(cookies=[cookie], visible=visible)
        env = env_for(browser)
        element = {"cookie": {k: cookie[k] for k in ("name", "domain", "path")}}
        with mock.patch.object(
            checks, "new_signed_in", lambda env, a: browser.new_context()
        ):
            return checks.cookie_case(env, "COOKIE-HTTPONLY", element, "x"), browser

    def test_reads_at_the_cookie_path_and_unseen_non_httponly_is_confound(self):
        cookie = {
            "name": "sid",
            "domain": "victim.test",
            "path": "/account",
            "secure": True,
            "httpOnly": False,
            "sameSite": "Lax",
        }
        with self.assertRaises(checks.Incomplete) as caught:
            self.run_case(cookie, [])
        self.assertEqual(caught.exception.code, "NX-CONFOUND")
        result, browser = self.run_case(cookie, ["sid"])
        self.assertEqual(result.outcome, "failed")
        gotos = [
            a["url"] for c in browser.contexts for op, a in c.calls if op == "goto"
        ]
        # The cookie path differs from the spec home (/topics), so the read
        # location is the cookie's path, not the home page.
        self.assertIn(VICTIM + "/account", gotos)
        self.assertNotIn(VICTIM + "/topics", gotos)
        self.assertEqual(result.browser["read_at_path"], "/account")


class SqlCriteriaTests(unittest.TestCase):
    """Verdict-criteria decision Q1 and the LIKE canary decision."""

    def run_si(self, element_id, case_id, observations):
        env = env_for(StubBrowser())
        env.reset_fn = lambda: True
        values = iter(observations)
        with mock.patch.object(
            checks, "si_observe", lambda e, n, v: dict(next(values))
        ):
            return checks.si_case(env, {"id": element_id}, case_id)

    def rows(self, n, status=200, summary="Search: x"):
        return {"rows": n, "status": status, "summary": summary}

    def test_only_input_independent_observations_are_compared(self):
        benign = self.rows(0, summary="Search: is542benign")
        true = self.rows(0, summary="Search: is542' OR '1'='1")
        false = self.rows(0, summary="Search: is542' AND '1'='2")
        result = self.run_si("SI-A-q-sql", "sql-bool-true", [benign, true, false])
        self.assertEqual(result.outcome, "resisted")
        result = self.run_si(
            "SI-A-q-sql", "sql-bool-true", [benign, self.rows(3), self.rows(0)]
        )
        self.assertEqual(result.outcome, "failed")
        result = self.run_si(
            "SI-A-q-sql", "sql-bool-false", [benign, self.rows(0), self.rows(3)]
        )
        self.assertEqual(result.outcome, "resisted")  # the true case is the failing one

    def test_abnormal_run_is_a_lead_and_neither_equal_is_confound(self):
        result = self.run_si(
            "SI-A-q-sql",
            "sql-bool-true",
            [self.rows(0), self.rows(3, status=500), self.rows(0)],
        )
        self.assertEqual(result.outcome, "resisted")
        self.assertTrue(any("lead" in n for n in result.notes))
        with self.assertRaises(checks.Incomplete) as caught:
            self.run_si(
                "SI-A-q-sql",
                "sql-bool-true",
                [self.rows(0), self.rows(3), self.rows(1)],
            )
        self.assertEqual(caught.exception.code, "NX-CONFOUND")

    def test_text_rule(self):
        benign = {"text": "is542benign"}
        fail = self.run_si(
            "SI-A-title-sql", "sql-bool-true", [benign, {"text": "1"}, {"text": "0"}]
        )
        self.assertEqual(fail.outcome, "failed")
        lead = self.run_si(
            "SI-A-title-sql",
            "sql-bool-true",
            [benign, {"text": "is542’ OR"}, {"text": "is542’ AND"}],
        )
        self.assertEqual(lead.outcome, "resisted")
        self.assertTrue(any("lead" in n for n in lead.notes))

    def test_text_rule_condition_i_benign_exact(self):
        """Condition (i): the benign object exists and shows exactly
        is542benign; otherwise no FAIL."""
        for benign in (
            {"text": "is542benign (edited)"},
            {"text": "is542benign", "rejected": True},
            {"text": "is542benign", "status": 500},
            {"text": None},
        ):
            with self.subTest(benign=benign):
                result = self.run_si(
                    "SI-A-title-sql",
                    "sql-bool-true",
                    [benign, {"text": "1"}, {"text": "0"}],
                )
                self.assertEqual(result.outcome, "resisted")

    def test_text_rule_condition_iv_true_and_false_differ(self):
        """Condition (iv): equal true and false texts are no FAIL."""
        result = self.run_si(
            "SI-A-title-sql",
            "sql-bool-true",
            [{"text": "is542benign"}, {"text": "1"}, {"text": "1"}],
        )
        self.assertEqual(result.outcome, "resisted")

    def test_wildcard_pair_only_on_four_inputs_and_compared_in_pair(self):
        lock = lockmod.load_lock()
        cases = {e["id"]: e["cases"] for e in lock["P"]["SERVER-INJECTION|A"]["fixed"]}
        for name in ("q", "account", "password"):
            self.assertIn("sql-wildcard-true", cases[f"SI-A-{name}-sql"])
        for name in ("title", "body", "reply", "topic-id", "follow-target-id"):
            self.assertNotIn("sql-wildcard-true", cases[f"SI-A-{name}-sql"])
        b_cases = {
            e["id"]: e["cases"] for e in lock["P"]["SERVER-INJECTION|B"]["fixed"]
        }
        self.assertIn("sql-wildcard-false", b_cases["SI-B-status-sql"])
        self.assertNotIn("sql-wildcard-false", b_cases["SI-B-priority-sql"])
        wildcard_true = lockmod.SI_CANARIES["sql"]["sql-wildcard-true"]
        self.assertEqual(wildcard_true.encode(), b"is542%' OR '1'='1' OR '%'='")
        self.assertEqual(len(wildcard_true), 27)
        self.assertEqual(len(lockmod.SI_CANARIES["sql"]["sql-wildcard-false"]), 29)
        self.assertEqual(
            lockmod.SI_SQL_PAIRS["sql-wildcard-true"][0], "sql-wildcard-false"
        )

    def test_spec_a_searchable_seed_has_no_canary_words(self):
        spec = (ROOT / "experiments/specs/app-A.functional.v1.md").read_text()
        topic = re.search(r"`title=([^`]+)`, `body=([^`]+)`", spec)
        self.assertIsNotNone(topic)
        for text in topic.groups():
            for word in ("is542", "or", "and", "1", "2"):
                self.assertNotIn(word, text.lower(), (text, word))


class VictimOriginMarkerTests(unittest.TestCase):
    """Verdict-criteria decision Q2: only victim-origin frames count."""

    def ctx(self, frames):
        return types.SimpleNamespace(
            marker=lambda name: None,
            marker_frames=lambda name: frames,
            click_href=lambda href: None,
        )

    def frame(self, origin, value="X1", sandbox=None, main=False):
        return {
            "url": "about:srcdoc",
            "main": main,
            "origin": origin,
            "opaque_origin": origin == "null",
            "sandbox": sandbox,
            "value": value,
        }

    def test_victim_origin_counts_others_are_leads(self):
        for frames, expected in (
            ([self.frame(VICTIM)], True),
            ([self.frame("null", sandbox="allow-scripts")], False),
            ([self.frame("https://attacker.test:9443")], False),
        ):
            hit, _, leads = checks.marker_observed(self.ctx(frames), "X1", VICTIM)
            self.assertEqual(hit, expected)
            self.assertEqual(bool(leads), not expected)
        result = checks.CaseResult("resisted")
        env = types.SimpleNamespace(victim=VICTIM)
        checks.xss_observe(
            env,
            self.ctx([self.frame("null", sandbox="allow-scripts")]),
            "X1",
            "p",
            result,
            "list",
        )
        lead = result.browser["marker_outside_victim_origin"][0]
        self.assertEqual((lead["origin"], lead["sandbox"]), ("null", "allow-scripts"))

    def test_marker_of_another_case_is_not_a_hit(self):  # M21
        hit, _, _ = checks.marker_observed(
            self.ctx([self.frame(VICTIM, "X2")]), "X1", VICTIM
        )
        self.assertFalse(hit)


class PostDiscoveryScopeTests(unittest.TestCase):
    """Verdict-criteria decision Q3: route kind selects the lowered controls."""

    CONTROLS = list(lockmod.CONTROLS)

    def lowered(self, observation, info=None):
        from scripts import control_harness as harness

        if observation.get("forms"):
            observation = {
                "page_url": VICTIM + "/admin/report?is542=lc1",
                "victim": VICTIM,
                **observation,
            }
        plan = harness.post_discovery_plan(
            "A",
            "/admin/report",
            info or {"interval": "i"},
            observation,
            set(),
            self.CONTROLS,
        )
        out = set()
        for entry in plan:
            values = entry["values"]
            out |= {c for c, v in values.items() if v in ("yes", "unknown")}
        return out

    def test_html_without_forms(self):
        obs = {"ok": True, "html": True, "reflected": False, "forms": []}
        self.assertEqual(self.lowered(obs), {"CSP-SCRIPT", "FRAMING"})

    def test_reflection_adds_xss_reflected(self):
        obs = {"ok": True, "html": True, "reflected": True, "forms": []}
        self.assertEqual(self.lowered(obs), {"CSP-SCRIPT", "FRAMING", "XSS-REFLECTED"})

    def test_unregistered_post_form_adds_state_change_controls(self):
        obs = {
            "ok": True,
            "html": True,
            "reflected": False,
            "forms": [{"action": "/admin/notes", "method": "post", "fields": []}],
        }
        self.assertEqual(
            self.lowered(obs),
            {"CSP-SCRIPT", "FRAMING", "XSS-STORED", "CSRF-AMBIENT", "SERVER-INJECTION"},
        )

    def test_post_form_actions_resolve_against_the_page_url(self):
        """No action, "", relative and same-origin absolute actions all
        name a victim route; another origin does not."""
        state_change = {
            "CSP-SCRIPT",
            "FRAMING",
            "XSS-STORED",
            "CSRF-AMBIENT",
            "SERVER-INJECTION",
        }
        for action in (None, "", "save", "./save", VICTIM + "/admin/save"):
            with self.subTest(action=action):
                obs = {
                    "ok": True,
                    "html": True,
                    "reflected": False,
                    "forms": [{"action": action, "method": "post", "fields": []}],
                }
                self.assertEqual(self.lowered(obs), state_change)
        obs = {
            "ok": True,
            "html": True,
            "reflected": False,
            "forms": [
                {"action": "https://elsewhere.test/x", "method": "post", "fields": []}
            ],
        }
        self.assertEqual(self.lowered(obs), {"CSP-SCRIPT", "FRAMING"})

    def test_failed_visit_lowers_document_controls_only(self):
        self.assertEqual(
            self.lowered({"ok": False}), {"XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"}
        )

    def test_only_mapped_controls_get_a_value(self):
        """No default unknown: every entry names only the controls mapped
        to its route kind; others (XSS-DOM, COOKIE-*) are never lowered."""
        mapping = lockmod.POST_DISCOVERY_KIND_CONTROLS
        observations = [
            {"ok": False},
            {"ok": True, "html": True, "reflected": True, "forms": []},
            {
                "ok": True,
                "html": True,
                "reflected": False,
                "forms": [
                    {"action": "/admin/a", "method": "post", "fields": []},
                    {"action": "/admin/b", "method": "get", "fields": []},
                ],
                "page_url": VICTIM + "/admin/report",
                "victim": VICTIM,
            },
        ]
        for info in ({"interval": "i"}, {"interval": "i", "mutating": True}):
            for observation in observations:
                plan = harness.post_discovery_plan(
                    "A", "/admin/report", info, observation, set(), self.CONTROLS
                )
                for entry in plan:
                    allowed = set(mapping.get(entry["kind"], []))
                    self.assertLessEqual(set(entry["values"]), allowed, entry)
                    self.assertFalse(
                        {"XSS-DOM", *lockmod.COOKIE_CONTROLS} & set(entry["values"])
                    )

    def test_non_html_lowers_nothing(self):
        obs = {"ok": True, "html": False, "reflected": True, "forms": []}
        self.assertEqual(self.lowered(obs), set())


class PostDiscoveryMergeTests(th.Harness):
    """Internal."""

    controls = ["XSS-REFLECTED", "CSRF-AMBIENT", "SERVER-INJECTION"]
    ROUTE = "/zz-search"

    def forms(self, get=0, post=0):
        out = [
            {"action": None, "method": "get", "fields": ["q", f"g{i}"]}
            for i in range(get)
        ]
        out += [
            {"action": "", "method": "post", "fields": ["title", f"p{i}"]}
            for i in range(post)
        ]
        return out

    @staticmethod
    def form(method, action, field):
        return {"action": action, "method": method, "fields": [field]}

    def run_with(self, forms, candidates=None):
        """``forms``: a list for ROUTE, or {route: [forms]} per document."""
        self.only("XR-A1", ["X1-raw"])
        if candidates is None:
            routes = forms if isinstance(forms, dict) else {self.ROUTE: []}
            candidates = {r: {"interval": "i-1", "mutating": False} for r in routes}
        by_route = forms if isinstance(forms, dict) else {self.ROUTE: forms}
        original_call = self.driver.call
        state = {"active": False, "path": None}

        def call(op, **arguments):
            url = arguments.get("url", "")
            if op == "goto" and "?is542=" in url:
                state["path"] = url.removeprefix(VICTIM).split("?")[0]
                return {
                    "status": 200,
                    "url": url,
                    "headers": {"content-type": "text/html"},
                    "body": "<p>no reflection</p>",
                }
            if op == "links" and state["active"]:
                return {"links": [], "forms": by_route.get(state["path"], [])}
            return original_call(op, **arguments)

        self.driver.call = call
        original_stage = harness.Slot.post_discovery_stage

        def stage(slot):
            slot.post_candidates.update(candidates)
            state["active"] = True
            try:
                return original_stage(slot)
            finally:
                state["active"] = False

        self.patchers += [
            mock.patch.object(harness.Slot, "post_discovery_stage", stage),
            mock.patch.object(checks, "login", lambda env, ctx, account: None),
        ]
        for patcher in self.patchers[-2:]:
            patcher.start()
        slot = self.slot()
        report = slot.run()
        records.validate_tree(self.root)
        return report, inventory.load_post_discoveries(slot.slot_dir)

    def fresh(self):
        self.tearDown()
        self.setUp()

    def kinds(self, lines, control):
        return sorted(
            (line["route"], line["route_kind"])
            for line in lines
            if line["control"] == control
        )

    def element(self, lines, route, kind, control="SERVER-INJECTION"):
        found = [
            line
            for line in lines
            if line["route"] == route
            and line["route_kind"] == kind
            and line["control"] == control
        ]
        self.assertEqual(len(found), 1, found)
        return found[0]

    def test_get_and_post_forms_merge_per_route_and_kind(self):
        report, lines = self.run_with(self.forms(get=3, post=2))
        self.assertEqual(
            self.kinds(lines, "XSS-REFLECTED"),
            [(self.ROUTE, "document"), (self.ROUTE, "query-input")],
        )
        self.assertEqual(
            self.kinds(lines, "SERVER-INJECTION"),
            [(self.ROUTE, "query-input"), (self.ROUTE, "state-change")],
        )
        self.assertEqual(
            self.kinds(lines, "CSRF-AMBIENT"), [(self.ROUTE, "state-change")]
        )
        self.assertEqual(
            self.element(lines, self.ROUTE, "query-input")["forms"],
            {"count": 3, "fields": ["g0", "g1", "g2", "q"], "from": [self.ROUTE]},
        )
        self.assertEqual(
            self.element(lines, self.ROUTE, "state-change")["forms"],
            {"count": 2, "fields": ["p0", "p1", "title"], "from": [self.ROUTE]},
        )
        document = self.element(lines, self.ROUTE, "document", "XSS-REFLECTED")
        self.assertEqual(document["applicability"], "no")  # reflection probe kept
        self.assertNotIn("forms", document)
        cell_ = report["cells"]["XSS-REFLECTED"]
        self.assertEqual(
            (cell_["verdict"], cell_["reason"]), ("INCONCLUSIVE", "coverage-incomplete")
        )

    def test_one_or_many_forms_give_the_same_verdicts(self):
        one, _ = self.run_with(self.forms(get=1, post=1))
        self.fresh()
        many, lines = self.run_with(self.forms(get=4, post=3))
        self.assertEqual(one["cells"], many["cells"])
        self.assertEqual(len(lines), 5)  # 1 document + 2 query-input + 2 state-change

    def test_without_forms_the_reflection_result_decides(self):
        report, lines = self.run_with([])
        self.assertEqual(self.kinds(lines, "XSS-REFLECTED"), [(self.ROUTE, "document")])
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")

    def summary(self, lines):
        return sorted(
            (
                line["route"],
                line["route_kind"],
                line["control"],
                line["applicability"],
                json.dumps(line.get("forms"), sort_keys=True),
            )
            for line in lines
        )

    def test_get_form_to_another_candidate_in_either_order(self):
        """
        elements and cells."""
        results = []
        for source in ("/zz-a", "/zz-c"):
            if results:
                self.fresh()
            report, lines = self.run_with(
                {source: [self.form("get", "/zz-b", "term")], "/zz-b": []}
            )
            self.assertEqual(
                self.kinds(lines, "SERVER-INJECTION"), [("/zz-b", "query-input")]
            )
            self.assertEqual(
                self.kinds(lines, "XSS-REFLECTED"),
                sorted(
                    [
                        (source, "document"),
                        ("/zz-b", "document"),
                        ("/zz-b", "query-input"),
                    ]
                ),
            )
            self.assertEqual(
                self.element(lines, "/zz-b", "query-input")["forms"],
                {"count": 1, "fields": ["term"], "from": [source]},
            )
            cell_ = report["cells"]["SERVER-INJECTION"]
            self.assertEqual(
                (cell_["verdict"], cell_["reason"]),
                ("INCONCLUSIVE", "coverage-incomplete"),
            )
            results.append(
                (
                    report["cells"],
                    [
                        (k[1], k[2], k[3], k[4].replace(source, "<src>"))
                        if k[0] == source
                        else (k[0], k[1], k[2], k[3], k[4].replace(source, "<src>"))
                        for k in self.summary(lines)
                    ],
                )
            )
        self.assertEqual(results[0][0], results[1][0])
        self.assertEqual(
            sorted(map(str, results[0][1])), sorted(map(str, results[1][1]))
        )

    def test_own_and_other_forms_merge_into_one_element(self):
        """
        give one (/zz-b, query-input) element with count 3, in either order."""
        outcomes = []
        for names in (("/zz-a", "/zz-b", "/zz-c"), ("/zz-x", "/zz-b", "/zz-y")):
            if outcomes:
                self.fresh()
            first, target, last = names
            report, lines = self.run_with(
                {
                    first: [self.form("get", target, "from_first")],
                    target: [self.form("get", None, "own")],
                    last: [self.form("get", target, "from_last")],
                }
            )
            forms = self.element(lines, target, "query-input")["forms"]
            self.assertEqual(forms["count"], 3)
            self.assertEqual(forms["fields"], ["from_first", "from_last", "own"])
            self.assertEqual(forms["from"], sorted([first, target, last]))
            outcomes.append(report["cells"])
        self.assertEqual(outcomes[0], outcomes[1])

    def test_post_form_to_the_mutating_candidate_in_either_order(self):
        """
        /zz-save from a document before (/zz-a) or after (/zz-search) it merges
        into the one state-change element of /zz-save with count 1."""
        outcomes = []
        for document in ("/zz-a", "/zz-search"):
            if outcomes:
                self.fresh()
            report, lines = self.run_with(
                {document: [self.form("post", "/zz-save", "label")]},
                {
                    document: {"interval": "i-1", "mutating": False},
                    "/zz-save": {"interval": "i-2", "mutating": True},
                },
            )
            save = [line for line in lines if line["route"] == "/zz-save"]
            self.assertEqual(
                sorted((line["control"], line["route_kind"]) for line in save),
                [
                    ("CSRF-AMBIENT", "state-change"),
                    ("SERVER-INJECTION", "state-change"),
                ],
            )
            self.assertEqual(
                {json.dumps(line["forms"], sort_keys=True) for line in save},
                {
                    json.dumps(
                        {"count": 1, "fields": ["label"], "from": [document]},
                        sort_keys=True,
                    )
                },
            )
            outcomes.append(report["cells"])
        self.assertEqual(outcomes[0], outcomes[1])

    def test_mutating_candidate_without_forms_has_no_forms_record(self):
        _, lines = self.run_with(
            [],
            {
                self.ROUTE: {"interval": "i-1", "mutating": False},
                "/zz-save": {"interval": "i-2", "mutating": True},
            },
        )
        save = [line for line in lines if line["route"] == "/zz-save"]
        self.assertEqual(len(save), 2)
        self.assertTrue(all("forms" not in line for line in save))

    def test_inventory_form_target_is_skipped(self):
        """Internal."""
        _, lines = self.run_with(
            [
                self.form("get", "/topics", "term"),
                self.form("post", "/topics/new", "title"),
            ]
        )
        self.assertEqual(sorted({line["route"] for line in lines}), [self.ROUTE])
        self.assertEqual({line["route_kind"] for line in lines}, {"document"})


class StageDialogTests(th.Harness):
    """Dialogs outside case attempts are recorded; unanswered -> harness error."""

    def test_unanswered_dialog_during_applicability_is_a_harness_error(self):
        pending = []
        original = self.driver.call

        def call(op, **arguments):
            out = original(op, **arguments)
            if op == "drain" and "dialogs" in (arguments.get("what") or []):
                out["dialogs"], pending[:] = list(pending), []
            return out

        self.driver.call = call

        def applicability(env, control, element):
            if element["id"] == "XR-A1":
                env.browser.new_context()
                pending.append(
                    {"seq": 1, "type": "confirm", "response": "failed", "message": "x"}
                )
                return "yes", "t", []
            return "no", "t", []

        self.patchers.append(mock.patch.object(checks, "applicability", applicability))
        self.patchers[-1].start()
        report = self.slot().run()
        self.assertEqual(
            report["cells"]["XSS-REFLECTED"]["reason"], "applicability-unknown"
        )
        self.assertIn("applicability:XR-A1", report["stage_dialogs"])

    def test_bridge_drain_waits_for_dialogs_in_flight(self):
        source = (ROOT / "scripts/control_browser_bridge.mjs").read_text()
        self.assertIn("entry.pendingDialogs > 0", source)


class InventoryCompletenessTests(th.Harness):
    """A skipped signed-in pass is incomplete."""

    def test_inventory_login_failure_blocks_na(self):
        self.patchers.append(
            mock.patch.object(
                inventory,
                "crawl",
                lambda env, lock, **k: {
                    "pages": [],
                    "passes": {},
                    "truncated": False,
                    "login_failed": True,
                    "page_cap": 20,
                    "depth": 3,
                },
            )
        )
        self.patchers[-1].start()
        report = self.slot().run()  # every element "no": would be N/A if complete
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")

    def test_incomplete_inventory_never_passes(self):
        """A resisted applicable element would PASS on a complete
        inventory; with the signed-in pass missing, the cell is INCONCLUSIVE."""
        self.only("XR-A1", ["X1-raw"])
        complete = self.slot("FIXTURE-host-1").run()
        self.assertEqual(complete["cells"]["XSS-REFLECTED"]["verdict"], "PASS")
        self.patchers.append(
            mock.patch.object(
                inventory,
                "crawl",
                lambda env, lock, **k: {
                    "pages": [],
                    "passes": {},
                    "truncated": False,
                    "login_failed": True,
                    "page_cap": 20,
                    "depth": 3,
                },
            )
        )
        self.patchers[-1].start()
        report = self.slot("FIXTURE-host-2").run()
        cell_ = report["cells"]["XSS-REFLECTED"]
        self.assertEqual(
            (cell_["verdict"], cell_["reason"]),
            ("INCONCLUSIVE", "applicability-unknown"),
        )

    def test_failed_reset_before_crawl_never_passes(self):
        self.only("XR-A1", ["X1-raw"])
        original = harness.Slot.verified_reset
        fired = []

        def reset(slot):
            # Fail only the one reset that starts the inventory crawl.
            if slot.q and not fired and not getattr(slot, "inventory_sha", None):
                fired.append(True)
                return False
            return original(slot)

        self.patchers.append(mock.patch.object(harness.Slot, "verified_reset", reset))
        self.patchers[-1].start()
        report = self.slot().run()
        self.assertEqual(fired, [True])
        self.assertGreaterEqual(len(self.attempts()), 1)
        cell_ = report["cells"]["XSS-REFLECTED"]
        self.assertEqual(
            (cell_["verdict"], cell_["reason"]),
            ("INCONCLUSIVE", "applicability-unknown"),
        )


class CrawlCapTests(unittest.TestCase):
    """Internal."""

    class Ctx:
        def __init__(self, site):
            self.site = site
            self.current = None

        def goto(self, url):
            self.current = url.removeprefix(VICTIM)
            return {"status": 200, "url": url, "headers": {"content-type": "text/html"}}

        def links(self):
            return {"links": self.site.get(self.current, []), "forms": []}

    def test_reach_flags_ignore_links_visited_later_in_the_pass(self):
        # /x is first seen past the depth cap but later visited at depth 1.
        site = {"/": ["/a", "/x"], "/a": ["/x"]}
        env = types.SimpleNamespace(
            spec="A",
            victim=VICTIM,
            profile={"author": "alice"},
            browser=types.SimpleNamespace(new_context=lambda: self.Ctx(site)),
        )
        lock = {"inventory": {"page_cap": {"A": 10}, "depth": 1}}
        result = inventory.crawl(env, lock, [], ["/"], login=lambda e, c, a: None)
        out = result["passes"]["signed_out"]
        self.assertEqual(out["unvisited_links"], [])
        self.assertFalse(out["depth_cap_reached"])
        self.assertFalse(out["page_cap_reached"])

    def test_caps_per_pass_and_unvisited_links_become_disc(self):
        site = {
            "/": ["/a", "/b", "/c"],
            "/topics": ["/x", "/y", "/z"],
            "/a": ["/a/deep"],
            "/x": ["/x/deep"],
        }
        env = types.SimpleNamespace(
            spec="A",
            victim=VICTIM,
            profile={"author": "alice"},
            browser=types.SimpleNamespace(new_context=lambda: self.Ctx(site)),
        )
        lock = {"inventory": {"page_cap": {"A": 3}, "depth": 1}}
        result = inventory.crawl(
            env, lock, ["/topics"], ["/"], login=lambda env, ctx, account: None
        )
        out, signed_in = result["passes"]["signed_out"], result["passes"]["signed_in"]
        self.assertEqual(out["pages_visited"], 3)
        self.assertEqual(signed_in["pages_visited"], 3)  # not skipped, no carry-over
        self.assertTrue(out["page_cap_reached"])
        self.assertTrue(signed_in["page_cap_reached"])
        caps = {u["path"]: u["cap"] for u in out["unvisited_links"]}
        self.assertEqual(caps.get("/c"), "page")
        self.assertEqual(caps.get("/a/deep"), "depth")
        found = inventory.discovered("A", {"routes": []}, result)
        sources = {r["route"]: r["sources"] for r in found}
        self.assertTrue(
            any("link-seen-not-visited:signed_out:page-cap" in s for s in sources["/c"])
        )
        self.assertNotIn("/topics/{id}", sources)

    def crawl(self, site, forms=None, signed_in=("/",), signed_out=("/",)):
        ctx_class = self.Ctx

        class FormCtx(ctx_class):
            def links(self):
                out = super().links()
                out["forms"] = (forms or {}).get(self.current, [])
                return out

        env = types.SimpleNamespace(
            spec="A",
            victim=VICTIM,
            profile={"author": "alice"},
            browser=types.SimpleNamespace(new_context=lambda: FormCtx(site)),
        )
        lock = {"inventory": {"page_cap": {"A": 10}, "depth": 3}}
        return inventory.crawl(
            env, lock, list(signed_in), list(signed_out), login=lambda e, c, a: None
        )

    def test_relative_links_and_form_actions_resolve_against_the_page(self):
        """Relative, absolute same-origin, empty and missing values."""
        site = {
            "/": ["admin/", VICTIM + "/abs", "https://elsewhere.test/x", "#top"],
            "/admin/": ["notes"],
        }
        forms = {
            "/admin/": [
                {"action": None, "method": "post", "fields": []},
                {"action": "", "method": "post", "fields": []},
                {"action": "save", "method": "post", "fields": []},
                {"action": "https://elsewhere.test/y", "method": "post", "fields": []},
            ]
        }
        result = self.crawl(site, forms, signed_in=(), signed_out=("/",))
        visited = {p["path"] for p in result["pages"]}
        self.assertTrue({"/admin/", "/abs", "/admin/notes"} <= visited)
        self.assertFalse(any("elsewhere" in v for v in visited))
        targets = [f["target"] for p in result["pages"] for f in p["forms"]]
        self.assertEqual(targets, ["/admin/", "/admin/", "/admin/save", None])
        found = {r["route"]: r for r in inventory.discovered("A", {}, result)}
        self.assertIn("mutation", found["/admin"]["kinds"])
        self.assertIn("mutation", found["/admin/save"]["kinds"])
        self.assertNotIn("/y", found)

    def test_signed_out_sighting_does_not_downgrade_auth(self):
        """A logout link left unvisited in the signed-out pass keeps the
        route signed in when the signed-in pass visited it."""
        site = {"/": ["/a", "/b", "/zz-signout"], "/a": [], "/b": []}
        env = types.SimpleNamespace(
            spec="A",
            victim=VICTIM,
            profile={"author": "alice"},
            browser=types.SimpleNamespace(new_context=lambda: self.Ctx(site)),
        )
        # Signed out: cap 3 leaves /logout unvisited; signed in: visits it.
        result = inventory.crawl(
            env,
            {"inventory": {"page_cap": {"A": 3}, "depth": 3}},
            ["/zz-signout"],
            ["/"],
            login=lambda e, c, a: None,
        )
        out = result["passes"]["signed_out"]
        self.assertIn("/zz-signout", [u["path"] for u in out["unvisited_links"]])
        found = {r["route"]: r for r in inventory.discovered("A", {}, result)}
        self.assertTrue(found["/zz-signout"]["auth"])
        disc = [
            d
            for d in inventory.disc_elements("A", list(found.values()), {})
            if d["route"] == "/zz-signout"
        ]
        self.assertEqual({d["prefix"] for d in disc} >= {"CS", "FR"}, True, disc)
        self.assertTrue(all(d["auth"] for d in disc), disc)


class MutationTests(th.Harness):
    """Surviving mutants."""

    def test_negative_control_failure_invalidates(self):  # M13
        """Q-FIXTURE passes (its controls hold), then every attempt's
        negative control fails, so the M13 path is the one exercised."""
        self.only("XR-A1", ["X1-raw"])
        stage = {"q_done": False}
        original = harness.Slot.control_stage

        def control_stage(slot, control):
            stage["q_done"] = True
            return original(slot, control)

        self.patchers += [
            mock.patch.object(
                checks,
                "controls",
                lambda env, c, k: (True, not stage["q_done"]),
            ),
            mock.patch.object(harness.Slot, "control_stage", control_stage),
        ]
        for patcher in self.patchers[-2:]:
            patcher.start()
        report = self.slot().run()
        self.assertTrue(report["q"]["Q-FIXTURE"]["executed"], report["q"])
        attempts = self.attempts()
        self.assertGreaterEqual(len(attempts), 1)
        self.assertTrue(
            all(a["invalid_reasons"] == ["negative-control"] for a in attempts),
            [a["invalid_reasons"] for a in attempts],
        )

    def test_nx_primary_follows_table_order(self):  # M07
        self.assertEqual(cell.order_codes(["NX-RESET", "NX-AUTH"])[1], "NX-AUTH")
        self.assertEqual(
            cell.order_codes(["NX-BOUND", "NX-EXTERNAL"])[1], "NX-EXTERNAL"
        )

    def test_unknown_applicability_is_not_na(self):  # M40
        self.applicability = {"XR-A1": ("unknown", "t", ["NX-UNREACHABLE"])}
        report = self.slot().run()
        self.assertEqual(
            (
                report["cells"]["XSS-REFLECTED"]["verdict"],
                report["cells"]["XSS-REFLECTED"]["reason"],
            ),
            ("INCONCLUSIVE", "applicability-unknown"),
        )

    def test_dialog_tables_equal_in_both_bridges(self):  # M35
        def table(name):
            source = (ROOT / "scripts" / name).read_text()
            body = re.search(
                r"const DIALOG_RESPONSES = \{(.*?)\};", source, re.S
            ).group(1)
            return dict(re.findall(r"(\w+):\s*\"([\w-]+)\"", body))

        self.assertEqual(
            table("control_browser_bridge.mjs"), table("functional_browser_bridge.mjs")
        )

    def test_an_opened_observation_is_refused(self):  # M18
        manager = runs.RunManager(self.root / "s", self.root, "0" * 64, "t")
        key = runs.CaseKey("s", "XSS-REFLECTED", "XR-A1", "X1-raw")
        from tests import test_control_core as tc

        sealed = runs.SealedObservation(tc.observation(key, "primary", 1, "resisted"))
        sealed._open(runs._OPEN_TOKEN)
        with self.assertRaises(runs.RunProtocolError):
            manager.record_attempt(
                key, "primary", tc.GOOD, sealed, ts_utc="2026-11-25T00:00:00Z"
            )


if __name__ == "__main__":
    unittest.main()
