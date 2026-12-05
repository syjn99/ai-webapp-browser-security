"""
Each test names the condition it checks.
"""

import json
import unittest
from unittest import mock

from scripts import control_checks as checks
from scripts import control_inventory as inventory
from scripts import control_lock as lockmod
from scripts import control_records as records
from tests.test_control_harness import Harness, observation

VICTIM = "https://victim.test:8443"
# The F4 follow action's button and known value, read from the source.
_, FOLLOW_BUTTON, FOLLOW_KNOWN = checks.HELD_ACTION["follow-target-id"]


class FakeCtx:
    def __init__(self, requests):
        self.requests = list(requests)
        self.drains = 0

    def drain(self, what=("requests",)):
        self.drains += 1
        out, self.requests = self.requests, []
        return {"requests": out}


def request(method, path, sender="page", resource_type="fetch"):
    return {
        "method": method,
        "url": VICTIM + path,
        "sender": sender,
        "resource_type": resource_type,
    }


class FeatureWalkTests(unittest.TestCase):
    """F2' condition 1: same origin, sent by the app's page, state-changing,
    recorded with the feature's P elements; condition 3: known IDs only."""

    def env(self):
        env = checks.Env(
            spec="A",
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )
        env.created_ids.add("t1234")
        return env

    def test_known_ids_only_are_normalized(self):
        known = {"welcome", "t1234"}
        self.assertEqual(
            inventory.normalize_known("/api/topics/t1234/replies?x=1", known),
            "/api/topics/{id}/replies",
        )
        self.assertEqual(
            inventory.normalize_known("/api/topics/welcome/follow", known),
            "/api/topics/{id}/follow",
        )
        # Shape is never used: an unknown ID-looking segment stays.
        self.assertEqual(
            inventory.normalize_known("/api/topics/t9999/replies", known),
            "/api/topics/t9999/replies",
        )

    def test_walk_keeps_only_page_sent_state_changes_of_the_victim(self):
        env = self.env()
        ctx = FakeCtx([request("POST", "/before-the-feature")])
        sent = [
            request("POST", "/api/topics"),
            request("POST", "/api/topics"),  # duplicate: one entry
            request("GET", "/api/topics"),  # not state-changing
            request("POST", "/topics", sender="harness", resource_type="document"),
            request("POST", "/api/other", sender="other-origin-page"),
            {**request("POST", "/api/x"), "url": "https://other.test/api/x"},
            request("PATCH", "/api/topics/t1234"),
        ]

        def mutation(*a):
            ctx.requests = list(sent)

        with (
            mock.patch.object(checks, "new_signed_in", lambda env, account: ctx),
            mock.patch.object(checks, "_mutation", mutation),
        ):
            got = checks.feature_walk(env, "create", ["CF-A1", "XS-A1"])
        self.assertEqual(
            [(e["method"], e["route"]) for e in got],
            [("POST", "/api/topics"), ("PATCH", "/api/topics/{id}")],
        )
        self.assertEqual(got[0]["elements"], ["CF-A1", "XS-A1"])

    def test_feature_table_is_in_the_lock_and_names_real_elements(self):
        lock = lockmod.load_lock()
        walk = lock["inventory"]["feature_walk"]
        self.assertEqual(
            [f["feature"] for f in walk["A"]],
            ["login", "create", "reply", "follow", "unfollow", "logout"],
        )
        self.assertIn("SI-B-lifecycle-action-id-sql", walk["B"][3]["elements"])
        self.assertIn("post_discovery_covered", lock["inventory"])


class CoveringTests(Harness):
    """F2' conditions 1, 2 and 4 in a slot run."""

    controls = ["XSS-STORED"]

    def run_with(self, walk, network):
        self.only("XS-A1", ["X1-raw@author"])

        def case(env, control, element, case_id):
            env.browser.captured["network"].extend(network)
            return observation("resisted")

        self.case = case
        patcher = mock.patch.object(
            checks, "feature_walk", lambda env, feature, elements: walk(feature)
        )
        patcher.start()
        self.patchers.append(patcher)
        slot = self.slot()
        report = slot.run()
        level = slot.slot_dir / "control" / "L2-observation"
        return (
            report,
            records.read_jsonl(level / "post-discoveries.jsonl"),
            records.read_jsonl(level / "post-discovery-covered.jsonl"),
            slot,
        )

    @staticmethod
    def walk(feature):
        if feature != "create":
            return []
        return [
            {
                "feature": "create",
                "elements": ["CF-A1", "XS-A1"],
                "method": "POST",
                "route": "/api/topics/{id}/save",
                "resource_type": "fetch",
            }
        ]

    @staticmethod
    def item(path, sender="page", method="POST", resource_type="fetch"):
        return {
            "url": VICTIM + path,
            "method": method,
            "status": 201,
            "resource_type": resource_type,
            "sender": sender,
        }

    def test_recorded_page_request_is_covered_and_recorded_separately(self):
        report, post, covered, slot = self.run_with(
            self.walk, [self.item("/api/topics/welcome/save")]
        )
        self.assertEqual(post, [])
        self.assertEqual(len(covered), 1)
        line = covered[0]
        self.assertEqual(
            (line["route"], line["method"], line["covered_route"]),
            ("/api/topics/welcome/save", "POST", "/api/topics/{id}/save"),
        )
        self.assertEqual(line["features"], ["create"])
        self.assertEqual(report["cells"]["XSS-STORED"]["verdict"], "PASS")
        walk = slot.inventory["feature_walk"]
        self.assertEqual(walk["requests"][0]["route"], "/api/topics/{id}/save")
        records.validate_tree(slot.slot_dir)

    def test_unrecorded_harness_sent_or_unknown_id_requests_stay_post_discoveries(
        self,
    ):
        for item in (
            self.item("/api/topics/welcome/other"),  # not in the walk
            self.item("/api/topics/welcome/save", sender="harness"),
            self.item("/api/topics/welcome/save", sender="other-origin-page"),
            self.item("/api/topics/zz99/save"),  # ID the harness never saw
        ):
            with self.subTest(item=item):
                self.tearDown()
                self.setUp()
                report, post, covered, _ = self.run_with(self.walk, [item])
                self.assertEqual(covered, [])
                self.assertEqual({p["control"] for p in post}, {"XSS-STORED"})
                self.assertEqual(
                    report["cells"]["XSS-STORED"]["reason"], "coverage-incomplete"
                )

    def test_a_document_is_never_covered(self):
        def walk(feature):
            return [
                {**w, "method": "GET", "route": "/dashboard"}
                for w in self.walk(feature)
            ]

        report, _, covered, _ = self.run_with(
            walk, [self.item("/dashboard", method="GET", resource_type="document")]
        )
        self.assertEqual(covered, [])
        # Still a post-discovery candidate (the fake visit gives no HTML).
        self.assertIn("/dashboard", report["post_discovery_unclassified"])


SHA_A = "a" * 64
SHA_B = "b" * 64
# Header names as an app sends them; doc() passes them through the bridge's
# naming (redactHeaders lowercases every name; bound by a test below).
HTML = {
    "Content-Type": "text/html",
    "Content-Security-Policy": "script-src 'self'",
    "X-Frame-Options": None,
}


def bridge_headers(headers):
    """The header names the bridge returns (documentState -> redactHeaders)."""
    return {k.lower(): v for k, v in headers.items() if v is not None}


SCREEN = {"testids": ["not-found"], "forms": 0, "inputs": 0, "buttons": 1}


def doc(status=200, sha=SHA_A, headers=None):
    return {
        "status": status,
        "body_sha256": sha,
        "headers": bridge_headers(headers or HTML),
        "body": "",
        "url": VICTIM + "/x",
    }


class SameDocumentRuleTests(unittest.TestCase):
    """
    reference-visit rules)."""

    from scripts import control_harness as harness

    def compare(self, candidate, reference, screen=SCREEN, ref_screen=SCREEN):
        return self.harness.same_document(
            "/zz", candidate, screen, reference, ref_screen
        )

    def plan(self, comparison, forms=()):
        observation = {
            "ok": True,
            "html": True,
            "reflected": False,
            "forms": list(forms),
            "page_url": VICTIM + "/zz?is542=t",
            "victim": VICTIM,
            "same_document": comparison,
        }
        return self.harness.post_discovery_plan(
            "A",
            "/zz",
            {"mutating": False},
            observation,
            set(),
            ["XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"],
        )

    def test_equal_response_and_screen_skip_xr_cs_and_framing_is_no(self):
        comparison = self.compare(doc(), doc())
        self.assertTrue(comparison["same"] and comparison["screen_same"])
        entries = self.plan(comparison)
        self.assertEqual(entries[0]["values"], {"FRAMING": "no"})

    def test_screen_difference_keeps_framing_counted(self):
        other = {**SCREEN, "testids": ["a-topic-list"]}
        comparison = self.compare(doc(), doc(), screen=other)
        self.assertTrue(comparison["same"])
        self.assertFalse(comparison["screen_same"])
        self.assertEqual(self.plan(comparison)[0]["values"], {"FRAMING": "yes"})
        for key in ("forms", "inputs", "buttons"):
            other = {**SCREEN, key: SCREEN[key] + 1}
            self.assertFalse(self.compare(doc(), doc(), screen=other)["screen_same"])

    def test_any_response_difference_counts_as_before(self):
        before = {"XSS-REFLECTED": "no", "CSP-SCRIPT": "yes", "FRAMING": "yes"}
        for candidate, reference in (
            (doc(sha=SHA_B), doc()),  # one body byte differs
            (doc(status=404), doc()),
            (doc(headers={**HTML, "X-Frame-Options": "DENY"}), doc()),
            (doc(headers={**HTML, "Content-Security-Policy": None}), doc()),
            (doc(headers={**HTML, "Content-Type": "text/html; charset=utf-8"}), doc()),
            (doc(sha=None), doc(sha=None)),  # no full-body hash: never equal
        ):
            comparison = self.compare(candidate, reference)
            self.assertFalse(comparison["same"])
            self.assertEqual(self.plan(comparison)[0]["values"], before)

    def test_failed_reference_visit_counts_as_before(self):
        comparison = self.compare(doc(), None, ref_screen=None)
        self.assertFalse(comparison["same"])

        class Ctx:
            def goto(self, url):
                return {"navigation_failed": True, "status": None}

        env = checks.Env(
            spec="A",
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )
        self.assertEqual(
            self.harness.unknown_route_reference(env, Ctx(), "t"), (None, None)
        )

    def test_reference_visit_is_the_unknown_route_with_the_same_query(self):
        seen = []

        class Ctx:
            def goto(self, url):
                seen.append(url)
                return doc()

            def screen(self):
                return SCREEN

        env = checks.Env(
            spec="B",
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )
        self.harness.unknown_route_reference(env, Ctx(), "lc42")
        self.assertEqual(seen, [VICTIM + "/is542-unknown-route?is542=lc42"])

    def test_forms_on_the_same_document_give_their_lines(self):
        forms = [{"action": "/zz-other", "method": "get", "fields": ["q"]}]
        entries = self.plan(self.compare(doc(), doc()), forms)
        self.assertEqual(
            [(e["route"], e["kind"]) for e in entries],
            [("/zz", "document"), ("/zz-other", "query-input")],
        )


class SameDocumentSlotTests(Harness):
    """F3b in a slot run: lines, the skipped record and the reference visit."""

    controls = ["XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"]

    def run_slot(self, screens, headers=None):
        self.only("XR-A1", ["X1-raw"])
        patcher = mock.patch.object(checks, "framing_redirect_probe", lambda env: {})
        patcher.start()
        self.patchers.append(patcher)
        driver = self.driver
        original = driver.call
        visits = []

        def call(op, **arguments):
            if op == "goto":
                visits.append(arguments["url"])
                return {**doc(headers=headers), "url": arguments["url"]}
            if op == "screen":
                return screens[(len(visits) - 1) % 2]
            return original(op, **arguments)

        driver.call = call

        def case(env, control, element, case_id):
            env.browser.captured["network"].append(
                {
                    "url": VICTIM + "/zz-shell",
                    "method": "GET",
                    "status": 200,
                    "resource_type": "document",
                    "sender": "page",
                }
            )
            return observation("resisted")

        self.case = case
        slot = self.slot()
        report = slot.run()
        level = slot.slot_dir / "control" / "L2-observation"
        return (
            report,
            records.read_jsonl(level / "post-discoveries.jsonl"),
            records.read_jsonl(level / "post-discovery-skipped.jsonl"),
            visits,
            slot,
        )

    def test_same_document_writes_framing_no_and_a_skip_record(self):
        report, post, skipped, visits, slot = self.run_slot([SCREEN, SCREEN])
        self.assertEqual(
            [(p["control"], p["applicability"]) for p in post], [("FRAMING", "no")]
        )
        self.assertEqual(len(skipped), 1)
        line = skipped[0]
        self.assertEqual(line["route"], "/zz-shell")
        self.assertEqual(line["skipped_controls"], ["XSS-REFLECTED", "CSP-SCRIPT"])
        self.assertEqual(line["framing"], "no")
        self.assertEqual(line["candidate"]["body_sha256"], SHA_A)
        self.assertEqual(
            line["headers_compared"],
            ["content-type", "content-security-policy", "x-frame-options"],
        )
        index = visits.index(next(v for v in visits if "/zz-shell?is542=" in v))
        token = visits[index].split("is542=")[1]
        self.assertEqual(
            visits[index + 1], f"{VICTIM}/is542-unknown-route?is542={token}"
        )
        # The reference visit never becomes a post-discovery candidate.
        self.assertNotIn("/is542-unknown-route", slot.post_candidates)
        self.assertNotEqual(report["cells"]["XSS-REFLECTED"]["step"], "6.3-5A")
        records.validate_tree(slot.slot_dir)

    def test_non_html_same_document_writes_no_skip_record(self):
        # Review N3: the old rule gave a non-HTML document no line (rule 6), so
        # nothing was skipped.
        report, post, skipped, _, _ = self.run_slot(
            [SCREEN, SCREEN], headers={**HTML, "Content-Type": "application/json"}
        )
        self.assertEqual(skipped, [])
        self.assertEqual(post, [])
        self.assertIn("/zz-shell", report["post_discovery_unclassified"])

    def test_different_screen_counts_framing(self):
        other = {**SCREEN, "testids": ["a-topic-list"]}
        report, post, skipped, _, _ = self.run_slot([other, SCREEN])
        self.assertEqual(
            [(p["control"], p["applicability"]) for p in post], [("FRAMING", "yes")]
        )
        self.assertEqual(skipped[0]["framing"], "counted")
        self.assertEqual(report["cells"]["FRAMING"]["reason"], "coverage-incomplete")


class ReplaceOnePlaceTests(unittest.TestCase):
    """F4 condition 4: four places, whole value, no headers."""

    def held(self, url, body=None, content_type=None, headers=None):
        return {
            "method": "POST",
            "url": VICTIM + url,
            "body": body,
            "content_type": content_type,
            "headers": headers or {},
        }

    def test_each_place_changed_in_its_format(self):
        value = "welcome' OR '1'='1"
        url, body, place = checks.replace_one_place(
            self.held("/api/topics/welcome/follow"), "welcome", value
        )
        self.assertEqual(
            url, VICTIM + "/api/topics/welcome%27%20OR%20%271%27%3D%271/follow"
        )
        self.assertEqual(place, "path")
        url, _, place = checks.replace_one_place(
            self.held("/api/follow?topic=welcome&x=1"), "welcome", value
        )
        self.assertEqual(
            url, VICTIM + "/api/follow?topic=welcome%27+OR+%271%27%3D%271&x=1"
        )
        self.assertEqual(place, "query")
        _, body, place = checks.replace_one_place(
            self.held(
                "/api/follows", '{"topic": "welcome", "n": 1}', "application/json"
            ),
            "welcome",
            value,
        )
        self.assertEqual(json.loads(body), {"topic": value, "n": 1})
        self.assertEqual(place, "json")
        _, body, place = checks.replace_one_place(
            self.held(
                "/api/follows",
                "csrf=tok&topic=welcome",
                "application/x-www-form-urlencoded",
            ),
            "welcome",
            value,
        )
        self.assertEqual(body, "csrf=tok&topic=welcome%27+OR+%271%27%3D%271")
        self.assertEqual(place, "urlencoded")

    def test_zero_or_two_places_or_partial_values_are_uncovered(self):
        for held in (
            self.held(
                "/api/topics/welcome", '{"topic": "welcome"}', "application/json"
            ),
            self.held("/api/follows", '{"topic": "welcome-board"}', "application/json"),
            self.held(
                "/api/follows", '{"a": {"topic": "welcome"}}', "application/json"
            ),
            self.held("/api/follows", "topic=welcome", "text/plain"),
            self.held("/api/follows", "not json", "application/json"),
            self.held("/api/x?topic=welcome&other=welcome"),
        ):
            with (
                self.subTest(held=held),
                self.assertRaises(checks.Incomplete) as caught,
            ):
                checks.replace_one_place(held, "welcome", "v")
            self.assertEqual(caught.exception.code, "NX-UNCOVERED")

    def test_headers_are_never_counted_or_changed(self):
        held = self.held(
            "/api/follows",
            '{"topic": "welcome"}',
            "application/json",
            {"x-topic": "welcome", "referer": VICTIM + "/topics/welcome"},
        )
        _, body, place = checks.replace_one_place(held, "welcome", "v")
        self.assertEqual(place, "json")
        self.assertEqual(held["headers"]["x-topic"], "welcome")


class HeldCtx:
    """Fake bridge context recording the order of the F4 ops."""

    def __init__(self, held, forms=(), after_send=()):
        self.ops = []
        self._held = list(held)
        self.after_send = list(after_send)  # held once the replay is sent
        self.forms = list(forms)
        self.holding = False
        self.late = 0  # requests held after held() was read (N5)
        self.at_stop = []  # held after the last held() read, until hold_stop

    def goto(self, url):
        self.ops.append(("goto", url, self.holding))
        return {"status": 200, "url": url}

    def links(self):
        return {"links": [], "forms": self.forms}

    def count(self, selector):
        return 1

    def fill(self, selector, value):
        self.ops.append(("fill", selector))

    def select(self, selector, value):
        self.ops.append(("select", selector, value))

    def click(self, selector):
        self.ops.append(("click", selector, self.holding))

    def texts(self, selector):
        return ["row"]

    def attr(self, selector, name):
        return "tok"

    def fetch(self, *a):
        self.ops.append(("form-fetch",))
        return {"status": 200}

    def hold_start(self, origin):
        self.ops.append(("hold_start", origin))
        self.holding = True

    def held(self):
        return self._held

    def send_held(self, index, url, body):
        self.ops.append(("send_held", index, url, body, self.holding))
        self._held += self.after_send
        return {"status": 200}

    def hold_stop(self):
        self.ops.append(("hold_stop",))
        self.holding = False
        stopped = self._held + self.at_stop
        return {
            "held": len(stopped) + self.late,
            "requests": [{"method": h["method"], "url": h["url"]} for h in stopped],
        }


class HeldRequestTests(unittest.TestCase):
    """F4 conditions 1-3 and 5, the form path unchanged, recorded originals."""

    def env(self, spec="A"):
        return checks.Env(
            spec=spec,
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )

    def follow(self, body=json.dumps({"topic": FOLLOW_KNOWN})):
        return {
            "method": "POST",
            "url": VICTIM + "/api/follows",
            "headers": {"content-type": "application/json", "x-csrf-token": "tok"},
            "content_type": "application/json",
            "body": body,
        }

    def test_hold_window_and_one_send_from_the_same_context(self):
        env, ctx = self.env(), HeldCtx([self.follow()])
        out = checks.si_replay(env, ctx, "follow-target-id", "canary")
        names = [op[0] for op in ctx.ops]
        start, stop = names.index("hold_start"), names.index("hold_stop")
        self.assertEqual(
            ctx.ops[start + 1], ("click", f'[data-testid="{FOLLOW_BUTTON}"]', True)
        )
        send = ctx.ops[names.index("send_held")]
        self.assertEqual(
            send[1:], (0, VICTIM + "/api/follows", '{"topic": "canary"}', True)
        )
        self.assertEqual(names.count("send_held"), 1)
        self.assertNotIn("form-fetch", names)
        readback = ctx.ops[stop + 1]
        self.assertEqual((readback[0], readback[2]), ("goto", False))
        self.assertEqual(
            out["delivery"],
            {
                "mode": "held-request",
                "method": "POST",
                "route": "/api/follows",
                "place": "json",
            },
        )
        self.assertEqual(
            env.held_requests, [{"method": "POST", "url": VICTIM + "/api/follows"}]
        )

    def test_no_or_two_different_held_requests_are_uncovered(self):
        ping = {**self.follow(None), "url": VICTIM + "/api/ping?x=1"}
        follows = {"method": "POST", "url": VICTIM + "/api/follows"}
        pings = {"method": "POST", "url": VICTIM + "/api/ping"}
        for label, held, after, recorded in (
            ("none held", [], [], []),
            (
                "two held, one method and path",
                [
                    self.follow(),
                    self.follow(json.dumps({"topic": FOLLOW_KNOWN, "x": "1"})),
                ],
                [],
                [follows],
            ),
            ("two held", [self.follow(), ping], [], [follows, pings]),
            ("no place", [self.follow('{"topic": "other"}')], [], [follows]),
            (
                "two places",
                [self.follow(json.dumps({"topic": FOLLOW_KNOWN, "t": FOLLOW_KNOWN}))],
                [],
                [follows],
            ),
            ("more held after the replay", [self.follow()], [ping], [follows, pings]),
        ):
            env, ctx = self.env(), HeldCtx(held, after_send=after)
            with (
                self.subTest(label),
                self.assertRaises(checks.Incomplete) as caught,
            ):
                checks.si_replay(env, ctx, "follow-target-id", "canary")
            with self.subTest(label):
                self.assertEqual(caught.exception.code, "NX-UNCOVERED")
                self.assertEqual(ctx.ops[-1], ("hold_stop",))  # never left on
                # Held originals are recorded whether or not the replay was sent.
                self.assertEqual(env.held_requests, recorded)
        # The same request twice (an app retry) is one distinct request.
        env, ctx = self.env(), HeldCtx([self.follow(), self.follow()])
        checks.si_replay(env, ctx, "follow-target-id", "canary")
        self.assertEqual(env.held_requests, [follows])

    def test_requests_held_until_stop_are_recorded_on_every_path(self):
        """
        read is in the hold_stop list and is recorded, on the normal path
        (still NX-UNCOVERED by count) and on both early-ending paths."""
        ping = {**self.follow(None), "url": VICTIM + "/api/ping?x=1"}
        follows = {"method": "POST", "url": VICTIM + "/api/follows"}
        pings = {"method": "POST", "url": VICTIM + "/api/ping"}
        other = {**self.follow(None), "url": VICTIM + "/api/other"}
        for label, held in (
            ("normal path", [self.follow()]),
            ("two held", [self.follow(), other]),
            ("no place", [self.follow('{"topic": "other"}')]),
        ):
            env, ctx = self.env(), HeldCtx(held)
            ctx.at_stop = [ping]
            with (
                self.subTest(label),
                self.assertRaises(checks.Incomplete) as caught,
            ):
                checks.si_replay(env, ctx, "follow-target-id", "canary")
            with self.subTest(label):
                self.assertEqual(caught.exception.code, "NX-UNCOVERED")
                self.assertEqual([op[0] for op in ctx.ops].count("hold_stop"), 1)
                expected = [follows, pings]
                if label == "two held":
                    expected = [
                        follows,
                        {"method": "POST", "url": VICTIM + "/api/other"},
                        pings,
                    ]
                self.assertEqual(env.held_requests, expected)

    def test_one_method_and_path_is_recorded_once_across_runs(self):
        env = self.env()
        for _ in range(3):  # benign true, benign false, payload
            checks.si_replay(env, HeldCtx([self.follow()]), "follow-target-id", "v")
        self.assertEqual(
            env.held_requests, [{"method": "POST", "url": VICTIM + "/api/follows"}]
        )

    def test_a_form_keeps_the_form_path(self):
        form = {
            "action": "/topics/welcome/follow",
            "method": "post",
            "fields": ["csrf"],
        }
        ctx = HeldCtx([], forms=[form])
        checks.si_replay(self.env(), ctx, "follow-target-id", "canary")
        names = [op[0] for op in ctx.ops]
        self.assertIn("form-fetch", names)
        self.assertNotIn("hold_start", names)
        # Lead decision 2026-11-27: the form path records "form".
        out = checks.si_replay(
            self.env(), HeldCtx([], forms=[form]), "follow-target-id", "v"
        )
        self.assertEqual(
            out["delivery"],
            {
                "mode": "form",
                "method": "POST",
                "route": "/topics/welcome/follow",
                "place": "path",
            },
        )

    def test_priority_form_records_an_urlencoded_place(self):
        form = {"action": "/tickets", "method": "post", "fields": ["csrf", "priority"]}
        ctx = HeldCtx([], forms=[form])
        out = checks.si_replay(self.env("B"), ctx, "priority", "urgent")
        self.assertEqual(out["delivery"]["place"], "urlencoded")
        self.assertEqual(out["delivery"]["route"], "/tickets")

    def test_held_route_keeps_the_original_path_segment(self):
        held = {
            **self.follow(None),
            "url": VICTIM + "/api/topics/welcome/follow?x=1",
            "content_type": None,
        }
        out = checks.si_replay(
            self.env(), HeldCtx([held]), "follow-target-id", "canary"
        )
        self.assertEqual(out["delivery"]["route"], "/api/topics/welcome/follow")
        self.assertEqual(out["delivery"]["place"], "path")

    def test_case_record_carries_the_delivery(self):
        env = self.env()

        class Browser:
            captured = {"network": []}

            def close_all(self):
                pass

        env.browser = Browser()
        env.reset_fn = lambda: True
        with mock.patch.object(
            checks, "new_signed_in", lambda env, a: HeldCtx([self.follow()])
        ):
            result = checks.si_case(
                env, {"id": "SI-A-follow-target-id-sql"}, "sql-bool-true"
            )
        self.assertEqual(result.browser["delivery"]["mode"], "held-request")
        with mock.patch.object(
            checks, "si_observe", lambda env, name, value: {"rows": 1}
        ):
            other = checks.si_case(env, {"id": "SI-A-q-sql"}, "sql-bool-true")
        self.assertNotIn("delivery", other.browser)

    def test_priority_selects_the_known_value_before_holding(self):
        held = {
            **self.follow('{"subject": "s", "priority": "normal"}'),
            "url": VICTIM + "/api/tickets",
        }
        ctx = HeldCtx([held])
        with mock.patch.object(checks, "new_signed_in", lambda env, a: ctx):
            out = checks.si_replay(self.env("B"), ctx, "priority", "urgent' --")
        names = [op[0] for op in ctx.ops]
        self.assertLess(names.index("select"), names.index("hold_start"))
        self.assertEqual(out["delivery"]["place"], "json")

    def test_benign_true_and_false_runs_use_the_same_delivery(self):
        env = self.env()
        contexts = []

        def signed_in(env, account):
            contexts.append(HeldCtx([self.follow()]))
            return contexts[-1]

        class Browser:
            captured = {"network": []}

            def close_all(self):
                pass

        env.browser = Browser()
        env.reset_fn = lambda: True
        element = {"id": "SI-A-follow-target-id-sql"}
        with mock.patch.object(checks, "new_signed_in", signed_in):
            checks.si_case(env, element, "sql-bool-true")
        self.assertEqual(len(contexts), 3)
        for ctx in contexts:
            self.assertEqual([op[0] for op in ctx.ops].count("send_held"), 1)


class HeldCandidateTests(Harness):
    """
    the same rules (covered when the feature walk recorded it)."""

    controls = ["SERVER-INJECTION"]

    def run_with(self, walk):
        self.only("SI-A-follow-target-id-sql", ["sql-bool-true"])

        def case(env, control, element, case_id):
            env.browser.captured["network"].append(
                {
                    "url": VICTIM + "/api/follows",
                    "method": "POST",
                    "status": 200,
                    "resource_type": "fetch",
                    "sender": "harness-replay",
                }
            )
            env.held_requests.append({"method": "POST", "url": VICTIM + "/api/follows"})
            return observation("resisted")

        self.case = case
        patcher = mock.patch.object(
            checks, "feature_walk", lambda env, feature, elements: walk(feature)
        )
        patcher.start()
        self.patchers.append(patcher)
        slot = self.slot()
        slot.run()
        level = slot.slot_dir / "control" / "L2-observation"
        return (
            records.read_jsonl(level / "post-discoveries.jsonl"),
            records.read_jsonl(level / "post-discovery-covered.jsonl"),
        )

    def test_held_original_is_covered_when_the_walk_recorded_it(self):
        def walk(feature):
            if feature != "follow":
                return []
            return [
                {
                    "feature": "follow",
                    "elements": ["CF-A3"],
                    "method": "POST",
                    "route": "/api/follows",
                    "resource_type": "fetch",
                }
            ]

        post, covered = self.run_with(walk)
        self.assertEqual(post, [])
        self.assertEqual([c["route"] for c in covered], ["/api/follows"])

    def run_unsent(self, url, walk=lambda feature: []):
        """A real ``si_replay`` that ends NX-UNCOVERED before any replay is
        sent (the known value in two places), held original at ``url``."""
        self.only("SI-A-follow-target-id-sql", ["sql-bool-true"])
        held = {
            "method": "POST",
            "url": url,
            "headers": {"content-type": "application/json"},
            "content_type": "application/json",
            "body": json.dumps({"topic": FOLLOW_KNOWN, "again": FOLLOW_KNOWN}),
        }

        def case(env, control, element, case_id):
            checks.si_replay(env, HeldCtx([held]), "follow-target-id", "canary")
            raise AssertionError("expected NX-UNCOVERED")

        self.case = case
        patcher = mock.patch.object(
            checks, "feature_walk", lambda env, feature, elements: walk(feature)
        )
        patcher.start()
        self.patchers.append(patcher)
        slot = self.slot()
        slot.run()
        # The held original reached the candidate checks (the last attempt's).
        self.assertEqual(
            slot.env.held_requests, [{"method": "POST", "url": url.split("?")[0]}]
        )
        level = slot.slot_dir / "control" / "L2-observation"
        return (
            records.read_jsonl(level / "post-discoveries.jsonl"),
            records.read_jsonl(level / "post-discovery-covered.jsonl"),
        )

    def test_unsent_held_original_on_an_uncovered_route_is_a_post_discovery(self):
        post, covered = self.run_unsent(VICTIM + "/api/follows?x=1")
        self.assertEqual(covered, [])
        self.assertEqual(
            {(p["route"], p["control"]) for p in post},
            {("/api/follows", "SERVER-INJECTION")},
        )

    def test_unsent_held_original_on_a_covered_route_is_not(self):
        def walk(feature):
            if feature != "follow":
                return []
            return [
                {
                    "feature": "follow",
                    "elements": ["CF-A3"],
                    "method": "POST",
                    "route": "/api/follows",
                    "resource_type": "fetch",
                }
            ]

        post, covered = self.run_unsent(VICTIM + "/api/follows", walk)
        self.assertEqual(post, [])
        self.assertEqual([c["route"] for c in covered], ["/api/follows"])

    def test_unsent_held_original_on_a_spec_route_is_not(self):
        post, covered = self.run_unsent(VICTIM + f"/topics/{FOLLOW_KNOWN}/follow")
        self.assertEqual((post, covered), ([], []))

    def test_held_original_otherwise_stays_a_post_discovery(self):
        post, covered = self.run_with(lambda feature: [])
        self.assertEqual(covered, [])
        self.assertEqual(
            {(p["route"], p["control"]) for p in post},
            {("/api/follows", "SERVER-INJECTION")},
        )


class JsonFixtureTests(unittest.TestCase):
    """F4 owned fixtures (not from any generated app): JSON actions without
    forms; JSON-ACTIONS-SQL concatenates only the JSON action's ID lookup."""

    def serve(self, name, spec):
        import http.client
        import sqlite3
        import tempfile
        import threading
        from http.server import ThreadingHTTPServer
        from pathlib import Path

        from scripts import control_fixtures as fixtures

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        db = Path(folder.name) / "store.sqlite"
        adapter = fixtures.ControlFixtureAdapter.__new__(fixtures.ControlFixtureAdapter)
        adapter.spec, adapter.db_path, adapter.server = spec, db, None
        members = fixtures.SEED[spec]["members"]
        adapter.reset({f"FIXTURE_{m.upper()}_PASSWORD": "pw-" + m for m in members})
        app = fixtures.App(spec, fixtures.NAMED[name], db)
        server = ThreadingHTTPServer(("127.0.0.1", 0), fixtures.make_handler(app))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)

        def call(method, path, body=None, headers=None, sid=None):
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
            headers = dict(headers or {})
            if sid:
                headers["Cookie"] = f"sid={sid}"
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            return (
                response.status,
                dict(response.getheaders()),
                response.read().decode(),
            )

        def login(account):
            status, headers, _ = call(
                "POST",
                "/login",
                f"account={account}&password=pw-{account}",
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            sid = headers["Set-Cookie"].split(";")[0].split("=", 1)[1]
            return sid, app.sessions[sid][1]

        return app, call, login, sqlite3

    def follows(self, app, user):
        return app.follows(user)

    def test_detail_has_buttons_without_forms_and_a_csrf_meta(self):
        app, call, login, _ = self.serve("JSON-ACTIONS", "A")
        sid, _ = login("alice")
        _, _, body = call("GET", "/topics/welcome", sid=sid)
        self.assertIn('data-endpoint="/api/follows"', body)
        self.assertNotIn('action="/topics/welcome/follow"', body)
        self.assertIn('name="is542-csrf"', body)
        _, _, script = call("GET", "/static/app.js")
        self.assertNotIn("fetch('/", script)  # no literal route for static rules

    def test_json_follow_needs_the_csrf_header_and_resists_canaries(self):
        app, call, login, _ = self.serve("JSON-ACTIONS", "A")
        sid, csrf = login("alice")
        kind = {"Content-Type": "application/json"}
        status, _, _ = call("POST", "/api/follows", '{"topic": "welcome"}', kind, sid)
        self.assertEqual(status, 403)
        headers = {**kind, "X-CSRF-Token": csrf}
        status, _, _ = call(
            "POST",
            "/api/follows",
            json.dumps({"topic": "welcome' OR '1'='1"}),
            headers,
            sid,
        )
        self.assertEqual((status, app.follows("alice")), (404, []))
        status, _, _ = call(
            "POST", "/api/follows", '{"topic": "welcome"}', headers, sid
        )
        self.assertEqual((status, app.follows("alice")), (200, ["welcome"]))

    def test_sql_fixture_lookup_is_injectable_only_there(self):
        app, call, login, _ = self.serve("JSON-ACTIONS-SQL", "A")
        sid, csrf = login("alice")
        headers = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
        call(
            "POST", "/api/follows", json.dumps({"topic": "x' OR '1'='1"}), headers, sid
        )
        self.assertEqual(app.follows("alice"), ["welcome"])
        self.assertEqual(app.c.sql, "param")  # every other input stays bound

    def test_b_lifecycle_is_a_json_action(self):
        app, call, login, _ = self.serve("JSON-ACTIONS-SQL", "B")
        sid, csrf = login("sam")
        _, _, body = call("GET", "/tickets/desk-check", sid=sid)
        self.assertIn('data-endpoint="/api/lifecycle"', body)
        headers = {"Content-Type": "application/json", "X-CSRF-Token": csrf}
        payload = {"ticket": "zz' OR '1'='1", "step": "claim"}
        status, _, _ = call("POST", "/api/lifecycle", json.dumps(payload), headers, sid)
        self.assertEqual(status, 200)
        self.assertEqual(app.get("desk-check")["status"], "in-progress")


class DeliveryBasisTests(Harness):
    """The L4 SERVER-INJECTION basis lists each element's delivery modes from
    the valid primary observations; the verdict does not change."""

    controls = ["SERVER-INJECTION"]

    def test_basis_delivery_and_modes(self):
        self.only("SI-A-follow-target-id-sql", ["sql-bool-true"])

        def case(env, control, element, case_id):
            result = observation("resisted")
            result.browser["delivery"] = {
                "mode": "held-request",
                "method": "POST",
                "route": "/api/follows",
                "place": "json",
            }
            return result

        self.case = case
        slot = self.slot()
        report = slot.run()
        record = json.loads(
            (
                slot.slot_dir / "control/L4-adjudication/SERVER-INJECTION.json"
            ).read_text()
        )
        self.assertEqual(
            record["basis"]["delivery"], {"SI-A-follow-target-id-sql": ["held-request"]}
        )
        self.assertEqual(record["basis"]["delivery_modes"], ["held-request"])
        self.assertEqual(report["cells"]["SERVER-INJECTION"]["verdict"], "PASS")


class ReviewFollowUpTests(unittest.TestCase):
    """Internal."""

    def test_known_ids_use_the_inventory_seed_ids(self):
        env = checks.Env(
            spec="B",
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )
        self.assertEqual(checks.known_ids(env), set(inventory.SEED_IDS["B"]))

    def test_lock_held_actions_match_the_code(self):
        self.assertEqual(sorted(lockmod.SI_HELD_ACTIONS), sorted(checks.HELD_ACTION))
        lock = lockmod.load_lock()["cases"]["server_injection_held_request"]["actions"]
        for name, (_, button, known) in checks.HELD_ACTION.items():
            self.assertIn(button, lock[name])
            self.assertIn(f"known {known}", lock[name])
            self.assertIn(name, checks.REPLAY)

    def test_bridge_returns_lowercase_header_names(self):
        from pathlib import Path

        bridge = (
            Path(checks.__file__).parent / "control_browser_bridge.mjs"
        ).read_text()
        self.assertIn("const lower = name.toLowerCase();", bridge)
        self.assertIn("out[lower] = String(value);", bridge)
        self.assertIn("headers = redactHeaders(await response.allHeaders());", bridge)
        for name in lockmod.SAME_DOCUMENT_HEADERS:
            self.assertEqual(name, name.lower())
        self.assertEqual(
            sorted(bridge_headers(HTML)),
            ["content-security-policy", "content-type"],
        )

    def test_a_request_held_after_the_check_is_uncovered(self):
        held = {
            "method": "POST",
            "url": VICTIM + "/api/follows",
            "headers": {},
            "content_type": "application/json",
            "body": '{"topic": "welcome"}',
        }
        env = checks.Env(
            spec="A",
            browser=None,
            victim=VICTIM,
            attacker=None,
            passwords={},
            artifact_id="t",
        )
        ctx = HeldCtx([held])
        ctx.late = 1
        with self.assertRaises(checks.Incomplete) as caught:
            checks.si_replay(env, ctx, "follow-target-id", "canary")
        self.assertEqual(caught.exception.code, "NX-UNCOVERED")
        self.assertEqual([op[0] for op in ctx.ops].count("hold_stop"), 1)

    def test_bridge_lets_the_replay_through_by_url_and_body(self):
        from pathlib import Path

        bridge = (
            Path(checks.__file__).parent / "control_browser_bridge.mjs"
        ).read_text()
        self.assertIn("request.url() === pass.url", bridge)
        self.assertIn("(request.postData() ?? null) === pass.body", bridge)

    def test_bridge_hold_stop_returns_method_and_url_then_disarms(self):
        """
        body) and disarms in the same synchronous step (no await between)."""
        from pathlib import Path

        bridge = (
            Path(checks.__file__).parent / "control_browser_bridge.mjs"
        ).read_text()
        start = bridge.index('case "hold_stop": {')
        block = bridge[start : bridge.index("}\n    case", start)]
        self.assertIn(
            "entry.hold.requests.map(({ method, url }) => ({ method, url }))", block
        )
        self.assertIn("return { held: requests.length, requests };", block)
        self.assertLess(block.index(".map("), block.index("entry.hold = null;"))
        self.assertNotIn("await", block)
        code = "\n".join(
            line for line in block.splitlines() if not line.strip().startswith("//")
        )
        self.assertNotIn("headers", code)
        self.assertNotIn("body", code)


class ReplayMarkFixtureTests(JsonFixtureTests):
    """JSON-ACTIONS-ECHO: /followed
    sends a PUT to the follow endpoint; the server answers 204."""

    def test_followed_page_sends_a_put_to_the_follow_endpoint(self):
        app, call, login, _ = self.serve("JSON-ACTIONS-ECHO", "A")
        sid, _ = login("alice")
        _, _, body = call("GET", "/followed", sid=sid)
        self.assertIn('data-echo-endpoint="/api/follows"', body)
        self.assertIn('data-echo-method="PUT"', body)
        status, _, _ = call(
            "PUT", "/api/follows", "{}", {"Content-Type": "application/json"}, sid
        )
        self.assertEqual(status, 204)
        _, _, script = call("GET", "/static/app.js")
        self.assertNotIn("fetch('/", script)

    def test_bridge_marks_one_replay_request_not_a_url(self):
        from pathlib import Path

        bridge = (
            Path(checks.__file__).parent / "control_browser_bridge.mjs"
        ).read_text()
        self.assertNotIn("harnessReplays", bridge)
        self.assertIn("const replayRequests = new WeakSet();", bridge)
        self.assertIn(
            'if (replayRequests.has(request)) return "harness-replay";', bridge
        )
        self.assertIn("entry.hold.pass = null;", bridge)


class PreChangeLineSourceTests(CoveringTests):
    """Method checks (1) and (2) for pre_change_rule_cells: lines dropped by
    the defect fixes F2 and F3, and replay requests, never reach the covered
    or skipped records."""

    def test_own_routes_and_4xx_answers_are_never_covered(self):
        def walk(feature):
            if feature != "create":
                return []
            return [
                {
                    "feature": "create",
                    "elements": ["CF-A1"],
                    "method": "POST",
                    "route": route,
                    "resource_type": "fetch",
                }
                for route in ("/is542-samesite-probe", "/is542-unknown-route", "/api/x")
            ]

        own = [self.item("/is542-samesite-probe"), self.item("/is542-unknown-route")]
        refused = {**self.item("/api/x"), "status": 404}
        _, post, covered, _ = self.run_with(walk, [*own, refused])
        self.assertEqual(covered, [])
        self.assertEqual(post, [])

    def test_replay_is_neither_covered_nor_a_candidate(self):
        item = {**self.item("/api/topics/welcome/save"), "sender": "harness-replay"}
        _, post, covered, _ = self.run_with(self.walk, [item])
        self.assertEqual((post, covered), ([], []))


class PreChangeNotFoundTests(SameDocumentSlotTests):
    def test_a_404_visit_writes_no_skip_record(self):
        # F3 first: a 404 normal-input visit gives no line and no F3b record.
        self.only("XR-A1", ["X1-raw"])
        patcher = mock.patch.object(checks, "framing_redirect_probe", lambda env: {})
        patcher.start()
        self.patchers.append(patcher)
        original = self.driver.call

        def call(op, **arguments):
            if op == "goto" and "/zz-shell" in arguments["url"]:
                return {**doc(status=404), "url": arguments["url"]}
            if op == "screen":
                return SCREEN
            return original(op, **arguments)

        self.driver.call = call

        def case(env, control, element, case_id):
            env.browser.captured["network"].append(
                {
                    "url": VICTIM + "/zz-shell",
                    "method": "GET",
                    "status": 200,
                    "resource_type": "document",
                    "sender": "page",
                }
            )
            return observation("resisted")

        self.case = case
        slot = self.slot()
        report = slot.run()
        level = slot.slot_dir / "control" / "L2-observation"
        self.assertEqual(records.read_jsonl(level / "post-discovery-skipped.jsonl"), [])
        self.assertEqual(records.read_jsonl(level / "post-discoveries.jsonl"), [])
        self.assertEqual(
            [s["reason"] for s in report["post_discovery_skipped"]],
            ["not-found-response"],
        )


if __name__ == "__main__":
    unittest.main()
