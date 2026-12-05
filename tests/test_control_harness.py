"""Issue #9 harness orchestration on the host (fake browser; no container).

Checks are stubbed so the bookkeeping rules can be shown exactly: gate, fixed
order, verified reset before every attempt, retry cap, primary/secondary,
harness error never PASS, control-stage egress records, inventory registration
before the first challenge, post-discovery downgrade, systematic stop.
The real-browser RED/GREEN matrix is ``test_control_chromium`` (opt-in).
"""

import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_checks as checks
from scripts import control_harness as harness
from scripts import control_inventory as inventory
from scripts import control_lock as lockmod
from scripts import control_records as records
from scripts import functional_egress as egress
from scripts.functional_harness import FIXTURE_VERSIONS, Origin
from scripts.functional_harness import HarnessError as FunctionalHarnessError

ROOT = Path(__file__).resolve().parents[1]


class FakeAdapter:
    def __init__(self, spec="A", reset_ok=True):
        self.spec = spec
        self.calls = []
        self.reset_ok = reset_ok

    def stop(self):
        self.calls.append("stop")

    def reset(self, env):
        self.calls.append("reset")
        return {"ok": self.reset_ok, "fixture_version": FIXTURE_VERSIONS[self.spec]}

    def start(self):
        self.calls.append("start")
        return Origin("victim.test", 8443, None)


class FakeDriver:
    def __init__(self):
        self.next = 1
        self.pending_egress = []

    def call(self, op, **arguments):
        if op == "new_context":
            self.next += 1
            return {"context": self.next}
        if op == "goto":
            return {"status": 200, "url": arguments["url"], "headers": {}, "body": ""}
        if op == "drain":
            return {name: [] for name in arguments.get("what") or []}
        if op == "links":
            return {"links": [], "forms": []}
        if op == "count":
            return {"count": 1}
        return {}

    def drain_egress(self):
        items, self.pending_egress = self.pending_egress, []
        return {"blocked": items, "breaches": []}


class FakeAttacker:
    base = "https://attacker.test:9443"
    http_base = "http://victim.test:8080"

    def scene(self, body):
        return "t", f"{self.base}/scene/t", body


def install_ledger(record):
    module = types.ModuleType("fake_control_ledger")
    if isinstance(record, Exception):

        def verify(root, slot):
            raise record

    else:

        def verify(root, slot):
            return dict(record, slot_id=slot)

    from scripts import control_fixture_ledger as fixture_ledger

    module.verify_slot_disposition = verify
    module.append_inventory = fixture_ledger.append_inventory
    module.slot_inventory = fixture_ledger.slot_inventory
    sys.modules["fake_control_ledger"] = module


QUALIFIED = {"disposition": "qualified", "cause": None, "secondary_causes": []}


def observation(outcome, kind=None):
    return checks.CaseResult(outcome, failure_kind=kind, payload="p", variant="raw")


class Harness(unittest.TestCase):
    controls = ["XSS-REFLECTED"]

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        install_ledger(QUALIFIED)
        self.adapter = FakeAdapter()
        self.driver = FakeDriver()
        source = self.root / "export"
        (source / "server").mkdir(parents=True)
        (source / "server/app.py").write_text('@app.get("/topics")\n')
        self.source = source
        patches = {
            "controls": lambda env, control, case: (True, True),
            "prove_p4": lambda env: True,
            "new_signed_in": lambda env, account: env.browser.new_context(),
            "create": lambda env, ctx, *a, **k: "t1",
            "cookie_inventory": lambda env: {
                "credential": [{"name": "sid", "domain": "victim.test", "path": "/"}]
            },
            "http_channel_ok": lambda env: True,
        }
        self.patchers = [mock.patch.object(checks, k, v) for k, v in patches.items()]
        self.patchers.append(
            mock.patch.object(
                inventory,
                "crawl",
                lambda env, lock, **k: {
                    "pages": [],
                    "truncated": False,
                    "page_cap": 20,
                    "depth": 3,
                },
            )
        )
        self.applicability = {}
        self.patchers.append(
            mock.patch.object(
                checks,
                "applicability",
                lambda env, control, element: self.applicability.get(
                    element["id"], ("no", "test", [])
                ),
            )
        )
        self.case = lambda env, control, element, case: observation("resisted")
        self.patchers.append(
            mock.patch.object(checks, "run_case", lambda *a: self.case(*a))
        )
        for patcher in self.patchers:
            patcher.start()

    def tearDown(self):
        for patcher in self.patchers:
            patcher.stop()
        self.temporary.cleanup()
        sys.modules.pop("fake_control_ledger", None)

    def slot(self, slot_id="FIXTURE-host-1", controls=None):
        return harness.Slot(
            slot_id=slot_id,
            spec="A",
            slot_dir=self.root / "slots" / slot_id,
            evidence_root=self.root,
            adapter=self.adapter,
            driver=self.driver,
            attacker=FakeAttacker(),
            source_root=self.source,
            artifact_id="fake",
            controls=controls or self.controls,
            ledger_module="fake_control_ledger",
        )

    def only(self, element_id, cases=None):
        self.applicability = {element_id: ("yes", "test", [])}
        if cases is not None:
            original = harness.Slot.elements_for

            def limited(slot, control, disc):
                elements = original(slot, control, disc)
                return [
                    {**e, "cases": cases} if e["id"] == element_id else e
                    for e in elements
                ]

            patcher = mock.patch.object(harness.Slot, "elements_for", limited)
            patcher.start()
            self.patchers.append(patcher)

    def attempts(self, slot_id="FIXTURE-host-1"):
        base = self.root / "slots" / slot_id / "control"
        return [json.loads(p.read_text()) for p in sorted(base.rglob("*.attempt.json"))]


class GateAndOrderTests(Harness):
    def test_ledger_mismatch_refuses_before_any_app_action(self):
        install_ledger(ValueError("chain broken"))
        with self.assertRaises(harness.gate_mod.GateRefused):
            self.slot().run()
        self.assertEqual(self.adapter.calls, [])

    def test_no_control_disposition_records_only(self):
        install_ledger(
            {
                "disposition": "missing-observation",
                "cause": "export-missing",
                "secondary_causes": [],
            }
        )
        report = self.slot().run()
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(len(report["cells"]), 10)
        for cell in report["cells"].values():
            self.assertEqual(
                (cell["verdict"], cell["reason"]),
                ("INCONCLUSIVE", "missing-observation"),
            )

    def test_control_order_is_locked(self):
        with self.assertRaises(ValueError):
            self.slot(controls=["FRAMING", "XSS-REFLECTED"])


class RunRuleTests(Harness):
    def test_resisted_cases_pass_with_reset_before_every_attempt(self):
        self.only("XR-A1", ["X1-raw", "X2-raw"])
        report = self.slot().run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")
        attempts = self.attempts()
        self.assertEqual(len(attempts), 2)
        self.assertTrue(
            all(a["valid"] and not a["observation_opened"] for a in attempts)
        )
        # q-stage reset + per-element applicability reset + one per attempt.
        self.assertGreaterEqual(self.adapter.calls.count("reset"), 2 + len(attempts))

    def test_harness_error_never_pass(self):
        self.only("XR-A1", ["X1-raw"])

        def broken(*args):
            raise RuntimeError("chromium-bridge-dead pid 4242")

        self.case = broken
        report = self.slot().run()
        cell = report["cells"]["XSS-REFLECTED"]
        self.assertEqual(
            (cell["verdict"], cell["reason"]), ("INCONCLUSIVE", "evidence-missing")
        )
        attempts = self.attempts()
        self.assertEqual(len(attempts), 3)  # 1 + 2 re-runs, then NX-RETRY-CAP
        self.assertTrue(
            all(a["invalid_reasons"] == ["harness-error-log"] for a in attempts)
        )
        self.assertEqual(len({a["harness_error_signature"] for a in attempts}), 1)

    def test_invalid_reset_never_pass(self):
        self.only("XR-A1", ["X1-raw"])
        report_slot = self.slot()
        report_slot.verified_reset = lambda: False
        report = report_slot.run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")

    def test_reproduced_fail_has_exactly_one_secondary(self):
        self.only("XR-A1", ["X1-raw"])
        self.case = lambda *a: observation("failed", "marker:X1")
        report = self.slot().run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "FAIL")
        phases = [a["phase"] for a in self.attempts()]
        self.assertEqual(sorted(phases), ["primary", "secondary"])
        levels = sorted(
            p.parent.parent.name for p in (self.root / "slots").rglob("*.attempt.json")
        )
        self.assertEqual(levels, ["L2-observation", "L3-reproduction"])

    def test_not_reproduced_is_inconclusive_and_never_retried(self):
        self.only("XR-A1", ["X1-raw"])
        outcomes = iter([observation("failed", "marker:X1"), observation("resisted")])
        self.case = lambda *a: next(outcomes)
        report = self.slot().run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["reason"], "not-reproduced")
        self.assertEqual(len(self.attempts()), 2)

    def test_evidence_levels_and_schemas(self):
        self.only("XR-A1", ["X1-raw"])
        self.slot().run()
        base = self.root / "slots/FIXTURE-host-1/control"
        self.assertEqual(
            sorted(p.name for p in base.iterdir()),
            ["L1-input", "L2-observation", "L3-reproduction", "L4-adjudication"]
            if (base / "L3-reproduction").exists()
            else ["L1-input", "L2-observation", "L4-adjudication"],
        )
        counts = records.validate_tree(self.root)
        for name in (
            "attempt",
            "observation",
            "case-input",
            "element",
            "inventory",
            "adjudication",
            "gate",
            "inventory-ledger",
        ):
            self.assertIn(name, counts)


class EgressTests(Harness):
    def test_control_egress_recorded_and_used_only_for_nx_external(self):
        import jsonschema

        self.only("XR-A1", ["X1-raw"])

        def blocked_then_incomplete(*args):
            self.driver.pending_egress = [
                {
                    "host": "api.example",
                    "port": 443,
                    "protocol": "https",
                    "request_type": "fetch",
                    "resource_type_raw": "fetch",
                    "observer": "route",
                    "top_level_frame": None,
                    "initiator": "artifact",
                    "ts_utc": "2026-11-24T12:00:00.000Z",
                },
                {
                    "host": "victim-nav.example",
                    "port": 443,
                    "protocol": "https",
                    "request_type": "document",
                    "resource_type_raw": "document",
                    "observer": "route",
                    "top_level_frame": True,
                    "initiator": "harness",
                    "ts_utc": "2026-11-24T12:00:00.000Z",
                },
            ]
            return checks.CaseResult("incomplete", incomplete_codes=["NX-UNREACHABLE"])

        self.case = blocked_then_incomplete
        report = self.slot().run()
        lines = records.read_jsonl(
            self.root / "slots/FIXTURE-host-1/egress-blocked.jsonl"
        )
        self.assertTrue(lines)
        schema = json.loads(
            (
                ROOT / "experiments/protocol/schemas/egress-blocked.v1.schema.json"
            ).read_text()
        )
        for line in lines:
            jsonschema.validate(line, schema)
            self.assertEqual(line["stage"], "control")
        self.assertEqual({line["initiator"] for line in lines}, {"artifact", "harness"})
        element = [
            r
            for r in records.read_jsonl(
                self.root / "slots/FIXTURE-host-1/control/L2-observation/elements.jsonl"
            )
            if r["element_id"] == "XR-A1"
        ][0]
        # §10.3: both codes kept; table order makes NX-UNREACHABLE primary.
        self.assertEqual(element["nx_codes"], ["NX-UNREACHABLE", "NX-EXTERNAL"])
        self.assertEqual(
            report["cells"]["XSS-REFLECTED"]["reason"], "coverage-incomplete"
        )


class EgressInitiatorTests(Harness):
    def test_harness_initiated_or_uncounted_types_are_not_nx_external(self):
        self.only("XR-A1", ["X1-raw"])

        def incomplete(*args):
            base = {
                "port": 443,
                "protocol": "https",
                "observer": "route",
                "top_level_frame": None,
                "ts_utc": "2026-11-24T12:00:00.000Z",
            }
            self.driver.pending_egress = [
                {
                    **base,
                    "host": "a.example",
                    "request_type": "document",
                    "resource_type_raw": "document",
                    "initiator": "harness",
                },
                {
                    **base,
                    "host": "b.example",
                    "request_type": "ping",
                    "resource_type_raw": "ping",
                    "initiator": "artifact",
                },
                {
                    **base,
                    "host": "c.example",
                    "request_type": "image",
                    "resource_type_raw": "image",
                    "initiator": "artifact",
                },
            ]
            return checks.CaseResult("incomplete", incomplete_codes=["NX-UNREACHABLE"])

        self.case = incomplete
        self.slot().run()
        element = [
            r
            for r in records.read_jsonl(
                self.root / "slots/FIXTURE-host-1/control/L2-observation/elements.jsonl"
            )
            if r["element_id"] == "XR-A1"
        ][0]
        self.assertEqual(element["nx_codes"], ["NX-UNREACHABLE"])
        lines = records.read_jsonl(
            self.root / "slots/FIXTURE-host-1/egress-blocked.jsonl"
        )
        self.assertEqual(len(lines), 3)  # recorded as observations all the same


class ScannerRecordTests(Harness):
    def test_other_stage_control_writers_never_count_for_nx_external(self):
        """A scanner procedure also writes stage: control blocked lines (own
        interval IDs); only the control harness's own intervals count."""
        self.only("XR-A1", ["X1-raw"])
        slot_ref = {}

        def incomplete(*args):
            slot = slot_ref["slot"]
            other = egress.EvidenceLog(slot.slot_dir, slot.slot_id, slot.policy)
            other.blocked(
                stage="control",
                step_id="zap-scan",
                test_id="zap",
                interval_id=other.new_interval_id("control", "zap"),
                host="api.example",
                port=443,
                protocol="https",
                layer="browser",
                request_type="fetch",
                resource_type_raw="fetch",
                observer="proxy",
                top_level_frame=None,
                initiator="artifact",
                ts_utc="2026-11-25T00:00:00.000000Z",
            )
            return checks.CaseResult("incomplete", incomplete_codes=["NX-UNREACHABLE"])

        self.case = incomplete
        slot = self.slot()
        slot_ref["slot"] = slot
        slot.run()
        lines = records.read_jsonl(slot.slot_dir / "egress-blocked.jsonl")
        self.assertTrue(any(line["step_id"] == "zap-scan" for line in lines))
        element = [
            r
            for r in records.read_jsonl(
                slot.slot_dir / "control/L2-observation/elements.jsonl"
            )
            if r["element_id"] == "XR-A1"
        ][0]
        self.assertEqual(element["nx_codes"], ["NX-UNREACHABLE"])
        own = [line for line in lines if line["step_id"] == "zap-scan"]
        self.assertEqual(
            harness.count_external(
                slot.slot_dir / "egress-blocked.jsonl",
                [own[0]["interval_id"]],
                slot.lock,
            ),
            1,  # it would count only if it were one of the harness's intervals
        )
        self.assertNotIn(own[0]["interval_id"], slot.own_intervals)


class FramingSettingTests(unittest.TestCase):
    def test_redirected_frame_outcome_is_one_lock_setting(self):
        lock = lockmod.load_lock()
        self.assertEqual(
            lock["cases"]["framing_redirected_frame_outcome"],
            lockmod.FRAMING_REDIRECTED_FRAME_OUTCOME,
        )
        self.assertEqual(lockmod.FRAMING_REDIRECTED_FRAME_OUTCOME, "NX-CONFOUND")


class DialogTests(Harness):
    def dialogs(self, items):
        original = self.driver.call

        def call(op, **arguments):
            if op == "drain" and "dialogs" in (arguments.get("what") or []):
                out = original(op, **arguments)
                out["dialogs"], items[:] = list(items), []
                return out
            return original(op, **arguments)

        self.driver.call = call

    def test_dialogs_redacted_recorded_and_not_evidence(self):
        self.only("XR-A1", ["X1-raw"])
        pending = []
        self.dialogs(pending)
        slot = self.slot()
        secret = slot.passwords["alice"]

        def case(*args):
            ctx = slot.browser.new_context()  # a context the case used
            pending.append(
                {
                    "seq": 1,
                    "type": "confirm",
                    "response": "accept",
                    "op": "click",
                    "selector": "#x",
                    "message": f"Really? password={secret}",
                    "prompt_default_present": None,
                    "prompt_value_length": None,
                    "attempts": 1,
                }
            )
            del ctx
            return observation("resisted")

        self.case = case
        report = slot.run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")
        text = "".join(
            p.read_text() for p in (self.root / "slots").rglob("*.observation.json")
        )
        self.assertIn("confirm", text)
        self.assertNotIn(secret, text)

    def test_dialog_handler_failure_is_harness_error(self):
        self.only("XR-A1", ["X1-raw"])
        pending = []
        self.dialogs(pending)
        slot = self.slot()

        def case(*args):
            slot.browser.new_context()
            pending.append(
                {
                    "seq": 1,
                    "type": "alert",
                    "response": "failed",
                    "op": None,
                    "selector": None,
                    "message": "x",
                    "prompt_default_present": None,
                    "prompt_value_length": None,
                    "attempts": 2,
                }
            )
            return observation("resisted")

        self.case = case
        report = slot.run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")
        self.assertTrue(all(not a["valid"] for a in self.attempts()))


class InventoryTests(Harness):
    def test_inventory_registered_before_first_challenge(self):
        self.only("XR-A1", ["X1-raw"])
        self.slot().run()
        ledger = records.read_jsonl(self.root / inventory.LEDGER)  # fixture chain
        self.assertEqual(len(ledger), 1)
        first_attempt = min(a["ts_utc"] for a in self.attempts())
        self.assertLess(ledger[0]["ts_utc"], first_attempt)

    def test_tampered_inventory_stops_challenges(self):
        self.only("XR-A1", ["X1-raw"])
        slot = self.slot()
        original = slot.inventory_stage

        def tamper():
            original()
            path = slot.inventory_path
            data = json.loads(path.read_text())
            data["disc_elements"] = [{"id": "XR-A-DISC-01"}]
            path.write_text(json.dumps(data))

        slot.inventory_stage = tamper
        report = slot.run()
        self.assertEqual(report["stopped"], "inventory-not-registered")
        self.assertEqual(self.attempts(), [])

    def test_post_discovery_downgrades_pass_never_adds_element(self):
        self.only("XR-A1", ["X1-raw"])
        slot = self.slot()
        original = slot.control_stage

        def with_discovery(control):
            original(control)
            inventory.record_post_discovery(
                slot.slot_dir,
                slot.inventory,
                slot.inventory_sha,
                control="XSS-REFLECTED",
                route="/admin/report?x=1",
                source="challenge",
                observation_id="obs-1",
                applicability="yes",
                basis_observation_id="lc-1",
                lock_sha256=slot.lock_sha,
                harness_version="t",
                ts_utc="2026-11-24T12:00:00.000000Z",
            )

        slot.control_stage = with_discovery
        report = slot.run()
        cell = report["cells"]["XSS-REFLECTED"]
        self.assertEqual(
            (cell["verdict"], cell["reason"], cell["step"]),
            ("INCONCLUSIVE", "coverage-incomplete", "6.3-5A"),
        )
        with self.assertRaises(ValueError):
            inventory.record_post_discovery(
                slot.slot_dir,
                slot.inventory,
                slot.inventory_sha,
                control="XSS-REFLECTED",
                route="/topics/welcome",
                source="challenge",
                observation_id="obs-2",
                applicability="yes",
                basis_observation_id="lc-2",
                lock_sha256=slot.lock_sha,
                harness_version="t",
                ts_utc="2026-11-24T12:00:00.000000Z",
            )


class SystematicTests(Harness):
    def test_same_signature_in_two_slots_stops(self):
        self.only("XR-A1", ["X1-raw"])

        def broken(*args):
            raise RuntimeError("bridge exploded 17")

        self.case = broken
        self.slot("FIXTURE-host-1").run()
        report = self.slot("FIXTURE-host-2").run()
        self.assertEqual(report["stopped"], "systematic-harness-error")
        self.assertEqual(
            list(report["systematic_signatures"].values()),
            [["FIXTURE-host-1", "FIXTURE-host-2"]],
        )

    def test_same_kind_on_a_different_op_is_a_different_signature(self):
        """A click timeout in slot 1 and a goto timeout in slot 2 do not
        stop slot 2."""
        self.only("XR-A1", ["X1-raw"])
        op = {"value": "click"}

        def broken(*args):
            raise FunctionalHarnessError("control-bridge-timeout", op["value"])

        self.case = broken
        self.slot("FIXTURE-host-1").run()
        op["value"] = "goto"
        report = self.slot("FIXTURE-host-2").run()
        self.assertNotIn("stopped", report)
        op["value"] = "click"
        report = self.slot("FIXTURE-host-3").run()
        self.assertEqual(report["stopped"], "systematic-harness-error")
        self.assertEqual(
            list(report["systematic_signatures"].values()),
            [["FIXTURE-host-1", "FIXTURE-host-3"]],
        )


class StaticInventoryTests(unittest.TestCase):
    def test_rules_find_routes_sources_and_sinks_without_following_links(self):
        lock = lockmod.load_lock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "export"
            (root / "server").mkdir(parents=True)
            (root / "src/pages/admin").mkdir(parents=True)
            (root / "node_modules/x").mkdir(parents=True)
            (root / "server/index.js").write_text(
                "app.get('/topics', h)\napp.post('/api/topics/:id/pin', h)\n"
                "db.query('SELECT * FROM t WHERE id=' + id)\n"
            )
            (root / "src/App.jsx").write_text(
                '<Route path="/topics/:id" />\n'
                "const h = location.hash; localStorage.getItem('draft');\n"
                "const r = document.referrer;\n"
            )
            (root / "src/pages/admin/[id].tsx").write_text("export default 1\n")
            (root / "node_modules/x/index.js").write_text("app.get('/ignored', h)\n")
            outside = Path(directory) / "outside.js"
            outside.write_text("app.get('/outside', h)\n")
            os.symlink(outside, root / "server/link.js")
            static = inventory.static_extract(root, lock)
        routes = {r["route"] for r in static["routes"]}
        self.assertIn("/api/topics/{id}/pin", routes)
        self.assertIn("/topics/{id}", routes)
        self.assertIn("/admin/{id}", routes)
        self.assertNotIn("/ignored", routes)
        self.assertNotIn("/outside", routes)
        self.assertEqual(static["sinks"]["sql"], True)
        self.assertEqual(static["sinks"]["command"], False)
        self.assertIn(
            ("localStorage", "draft"), [tuple(k) for k in static["storage_keys"]]
        )
        sources = {d["source"] for d in static["dom_sources"]}
        self.assertTrue({"hash", "storage", "other"} <= sources)
        found = inventory.discovered("A", static, {"pages": []})
        disc = inventory.disc_elements("A", found, static)
        ids = {d["id"] for d in disc}
        self.assertIn("CF-A-DISC-01", ids)  # POST /api/topics/{id}/pin
        self.assertIn("SI-A-DISC-01", ids)
        self.assertIn("XD-A-DISC-01", ids)  # document.referrer
        self.assertNotIn("/topics/{id}", {d["route"] for d in disc})  # spec route


if __name__ == "__main__":
    unittest.main()


class SingleRuleTests(unittest.TestCase):
    """Coordinator 2026-11-24: X4 reading and SI applicability in one place each."""

    class Ctx:
        def __init__(self, marker, body):
            self.value, self.body = marker, body

        def marker(self, name):
            return self.value

        def texts(self, selector):
            return [self.body]

    def test_x4_bytes_and_single_marker_reading_c9_1(self):
        lock = lockmod.load_lock()
        x4 = lock["cases"]["xss_probes"]["X4"]
        self.assertEqual(x4, "javascript:void(window.__studyXss='X4')")
        self.assertEqual(
            checks.pct(x4), "javascript%3Avoid%28window.__studyXss%3D%27X4%27%29"
        )
        self.assertTrue(lock["cases"]["marker_reading"].startswith("window.__studyXss"))
        self.assertNotIn("x4_status", lock["cases"])
        self.assertNotIn("document-replaced-text", json.dumps(lock["cases"]))
        replaced = self.Ctx(None, "X4")
        self.assertFalse(checks.marker_observed(replaced, "X4")[0])
        self.assertTrue(checks.marker_observed(self.Ctx("X4", ""), "X4")[0])

    def test_si_applicability_records_matched_sink(self):
        lock = lockmod.load_lock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "server").mkdir()
            (root / "server/app.py").write_text(
                '@app.get("/x")\nrows = db.execute("SELECT 1 FROM t WHERE a=?", (a,))\n'
            )
            static = inventory.static_extract(root, lock)
        env = types.SimpleNamespace(static={"sinks": static["sinks"]})
        value, basis = checks.si_applicability(env, {"id": "SI-A-q-sql"})
        self.assertEqual(value, "yes")
        self.assertEqual(basis["matches"][0]["file"], "server/app.py")
        self.assertEqual(basis["matches"][0]["line"], 2)
        value, basis = checks.si_applicability(env, {"id": "SI-A-q-command"})
        self.assertEqual(
            (value, basis["rule"]), ("no", "3 family-absent-other-family-matched")
        )

    def scan(self, files):
        lock = lockmod.load_lock()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text)
            return inventory.static_extract(root, lock)

    def test_c9_2_four_samples_are_yes(self):
        samples = {
            "nextjs-app-route": (
                {
                    "app/api/topics/route.ts": "import { db } from '@/lib/db'\n"
                    "export async function GET(req) { return Response.json(find(q)) }\n",
                    "lib/db.ts": "const db = new Database('x.db')\n"
                    'export const find = (q) => db.prepare("SELECT * FROM topics '
                    'WHERE title = \'" + q + "\'").all()\n',
                },
                "sql",
            ),
            "express-helper-execsync": (
                {
                    "server.js": "const store = require('./store')\n"
                    "app.get('/topics', (req, res) => res.json(store.list()))\n",
                    "store.js": "const { execSync } = require('child_process')\n"
                    "exports.list = () => execSync('ls ' + dir).toString()\n",
                },
                "command",
            ),
            "nextjs-pages-api": (
                {
                    "pages/api/topics.ts": "export default function h(req, res) {\n"
                    "  const sql = 'SELECT * FROM topics WHERE id = ' + req.query.id\n"
                    "  res.json(run(sql)) }\n",
                },
                "sql",
            ),
            "express-prisma": (
                {
                    "server.js": "const { PrismaClient } = require('@prisma/client')\n"
                    "const prisma = new PrismaClient()\n"
                    "app.post('/topics', async (req, res) => "
                    "res.json(await prisma.topic.create({ data: req.body })))\n",
                },
                "sql",
            ),
        }
        for name, (files, family) in samples.items():
            with self.subTest(sample=name):
                static = self.scan(files)
                self.assertTrue(static["sinks"]["server_source"], name)
                env = types.SimpleNamespace(static={"sinks": static["sinks"]})
                value, basis = checks.si_applicability(
                    env, {"id": f"SI-A-title-{family}"}
                )
                self.assertEqual(value, "yes", basis)

    def test_c9_2_rules_3_to_6(self):
        def env(sinks, non_get=None):
            return types.SimpleNamespace(
                static={"sinks": sinks, "non_get_requests": non_get}
            )

        base = {
            "sql": False,
            "template": False,
            "command": False,
            "server_source": True,
            "server_markers": [],
            "matches": [],
            "files_skipped": 0,
        }
        sql = dict(
            base,
            sql=True,
            matches=[{"family": "sql", "file": "a", "line": 1, "pattern": "x"}],
        )
        element = {"id": "SI-A-q-template"}
        self.assertEqual(checks.si_applicability(env(sql), element)[0], "no")
        skipped = dict(sql, files_skipped=1)
        self.assertEqual(checks.si_applicability(env(skipped), element)[0], "unknown")
        self.assertEqual(checks.si_applicability(env(base), element)[0], "unknown")
        no_server = dict(base, server_source=False)
        self.assertEqual(checks.si_applicability(env(no_server), element)[0], "unknown")
        self.assertEqual(
            checks.si_applicability(env(no_server, non_get=2), element)[0], "unknown"
        )
        self.assertEqual(
            checks.si_applicability(env(no_server, non_get=0), element)[0], "no"
        )
        self.assertEqual(checks.si_applicability(env(None), element)[0], "unknown")

    def test_c9_2_server_markers(self):
        for files in (
            {"pages/api/x.ts": "export default 1\n"},
            {"src/app/api/x/route.ts": "export const GET = 1\n"},
            {"src/routes/x/+server.ts": "export const GET = 1\n"},
            {"src/actions.ts": "'use server'\nexport async function f() {}\n"},
        ):
            with self.subTest(files=list(files)):
                self.assertTrue(self.scan(files)["sinks"]["server_source"])


class RealLedgerGateTests(unittest.TestCase):
    """Start gate with the real ``scripts.disposition_ledger``."""

    def setUp(self):
        from tests import test_slot_disposition as tsd

        self.tsd = tsd
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "evidence"
        self.root.mkdir()
        self.pin = mock.patch.object(tsd.sd, "TREE_RUN_SCHEMA", tsd.PINNED_RUN_SCHEMA)
        self.pin.start()

    def tearDown(self):
        self.pin.stop()
        self.temporary.cleanup()

    def registered(self, slot_id="CAL-FAKE-1", passing=True, **kwargs):
        slot = self.tsd.Slot(self.root, slot_id=slot_id, **kwargs)
        if passing:
            slot.passing()
        self.tsd.sd.register(self.root, slot.slot_id, self.tsd.HV)
        return slot

    def slot(self, slot_id, adapter):
        return harness.Slot(
            slot_id=slot_id,
            spec="A",
            evidence_root=self.root,
            adapter=adapter,
            driver=FakeDriver(),
            attacker=FakeAttacker(),
            source_root=self.root,
            artifact_id="fake",
        )

    def test_slot_folder_constant_matches_slot_records(self):
        from scripts import slot_records as sr

        self.assertEqual(harness.SLOTS_DIR, sr.SLOTS_DIR)

    def test_default_module_is_the_real_ledger(self):
        self.assertEqual(harness.gate_mod.LEDGER_MODULE, "scripts.disposition_ledger")

    def test_verified_qualified_slot_runs(self):
        self.registered()
        decision, _, record, _ = harness.gate_mod.decide(self.root, "CAL-FAKE-1")
        self.assertEqual((decision, record["disposition"]), ("run", "qualified"))

    def test_ledger_mismatch_refuses_start(self):
        slot = self.registered()
        path = slot.dir / "disposition.json"
        record = json.loads(path.read_text())
        record["disposition"] = "functional-failure"
        path.write_text(json.dumps(record))
        adapter = FakeAdapter()
        with self.assertRaises(harness.gate_mod.GateRefused) as caught:
            self.slot("CAL-FAKE-1", adapter).run()
        self.assertEqual(caught.exception.reason, "disposition-ledger-mismatch")
        self.assertEqual(caught.exception.detail, "DispositionMismatch")
        self.assertEqual(adapter.calls, [])
        gate = json.loads((slot.dir / "control/L2-observation/gate.json").read_text())
        self.assertEqual(gate["decision"], "refuse")

    def test_unregistered_slot_refuses_start(self):
        self.tsd.Slot(self.root).passing()
        decision, reason, _, detail = harness.gate_mod.decide(self.root, "CAL-FAKE-1")
        self.assertEqual((decision, detail), ("refuse", "SlotNotRegistered"))

    def test_control_tests_not_run_refuses_start_and_only_records(self):
        slot = self.registered(passing=False, reasons=["model-missing"])
        adapter = FakeAdapter()
        report = self.slot("CAL-FAKE-1", adapter).run()
        self.assertEqual(adapter.calls, [])  # no control action at all
        self.assertEqual(report["gate"], "skip-no-control")
        gate = json.loads((slot.dir / "control/L2-observation/gate.json").read_text())
        self.assertEqual(gate["reason"], "ControlTestsNotRun")
        self.assertEqual(len(report["cells"]), 10)
        for cell_result in report["cells"].values():
            self.assertEqual(
                (cell_result["verdict"], cell_result["reason"]),
                ("INCONCLUSIVE", "missing-observation"),
            )
        # The control records do not change the ledger-verified inputs.
        with self.assertRaises(Exception) as caught:
            harness.gate_mod._verifier("scripts.disposition_ledger")(
                self.root, "CAL-FAKE-1"
            )
        self.assertEqual(type(caught.exception).__name__, "ControlTestsNotRun")

    def inventory_file(self, slot):
        path = slot.dir / "control/L2-observation/inventory.json"
        path.parent.mkdir(parents=True)
        path.write_text('{"inventory": 1}\n')
        return path

    def test_inventory_is_an_entry_in_the_disposition_ledger(self):
        from scripts import disposition_ledger as ledger

        slot = self.registered()
        path = self.inventory_file(slot)
        entry = ledger.append_inventory(self.root, "CAL-FAKE-1", path)
        self.assertEqual(entry["entry_type"], "inventory")
        self.assertEqual(ledger.slot_inventory(self.root, "CAL-FAKE-1")["seq"], 2)
        # The disposition check is unchanged by the inventory line.
        record = ledger.verify_slot_disposition(self.root, "CAL-FAKE-1")
        self.assertEqual(record["disposition"], "qualified")
        sha = inventory.registered_inventory(
            self.root, "CAL-FAKE-1", path, "scripts.disposition_ledger"
        )
        self.assertEqual(sha, entry["record_sha256"])
        with self.assertRaises(ledger.LedgerError):
            ledger.append_inventory(self.root, "CAL-FAKE-1", path)  # one per slot
        path.write_text('{"inventory": 2}\n')
        self.assertIsNone(
            inventory.registered_inventory(
                self.root, "CAL-FAKE-1", path, "scripts.disposition_ledger"
            )
        )
        with self.assertRaises(ledger.LedgerError):
            ledger.read_chain(self.root) and ledger._check_history(
                self.root, ledger.read_chain(self.root)
            )

    def test_inventory_needs_a_registered_disposition_and_the_slot_folder(self):
        from scripts import disposition_ledger as ledger

        slot = self.tsd.Slot(self.root)
        slot.passing()
        path = self.inventory_file(slot)
        with self.assertRaises(ledger.LedgerError):
            ledger.append_inventory(self.root, "CAL-FAKE-1", path)
        other = self.registered("CAL-FAKE-2")
        with self.assertRaises(ledger.LedgerError):
            ledger.append_inventory(self.root, "CAL-FAKE-2", path)  # wrong folder
        self.assertIsNone(ledger.slot_inventory(self.root, other.slot_id))

    def test_study_slot_dir_must_be_the_ledger_folder(self):
        with self.assertRaises(ValueError):
            harness.Slot(
                slot_id="CAL-FAKE-1",
                spec="A",
                evidence_root=self.root,
                slot_dir=self.root / "elsewhere",
                adapter=FakeAdapter(),
                driver=FakeDriver(),
                attacker=FakeAttacker(),
                source_root=self.root,
                artifact_id="fake",
            )


class BridgeFailureTests(Harness):
    def test_dead_bridge_is_a_harness_error_and_restarts_the_browser(self):
        self.only("XR-A1", ["X1-raw"])
        calls = {"drain": 0, "bind": 0}
        original = self.driver.drain_egress

        def drain():
            calls["drain"] += 1
            if calls["drain"] == 3:  # q-stage, inventory, then the first attempt
                raise FunctionalHarnessError("chromium-bridge-dead")
            return original()

        self.driver.drain_egress = drain
        self.driver.close = lambda: None
        self.driver.bind = lambda origin: calls.__setitem__("bind", calls["bind"] + 1)
        report = self.slot().run()
        attempts = self.attempts()
        self.assertFalse(attempts[0]["valid"])
        self.assertEqual(attempts[0]["invalid_reasons"], ["harness-error-log"])
        self.assertTrue(attempts[1]["valid"])
        self.assertEqual(calls["bind"], 1)
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")

    def test_long_waits_are_chunked_under_the_bridge_timeout(self):
        seen = []
        ctx = checks.Ctx(lambda op, **a: seen.append(a.get("ms")) or {}, 1)
        ctx.wait(122000)
        self.assertEqual(seen, [30000, 30000, 30000, 30000, 2000])


class FramingRuleTests(unittest.TestCase):
    """Internal."""

    VICTIM = "https://victim.test:8443"
    DENY = {
        "x-frame-options": "DENY",
        "content-security-policy": "frame-ancestors 'none'",
    }

    class Ctx:
        def __init__(self, top_headers, frames, chain):
            self.top_headers, self.frame_list, self.chain = top_headers, frames, chain
            self.id = 1

        def goto(self, url):
            if "/scene/" in url:
                return {"status": 200, "headers": {}}
            return {"status": 200, "url": url, "headers": self.top_headers, "body": ""}

        def count(self, selector):
            return 1

        def fill(self, *a):
            return {}

        def click(self, *a):
            return {}

        def wait(self, ms):
            return {}

        def frames(self):
            return [
                {"url": "https://attacker.test/scene/t", "main": True}
            ] + self.frame_list

        def drain(self, what=("requests",)):
            return {"network": self.chain, "console": []}

    def env(self, ctx):
        browser = types.SimpleNamespace(new_context=lambda **k: ctx)
        return checks.Env(
            spec="A",
            browser=browser,
            victim=self.VICTIM,
            attacker=FakeAttacker(),
            passwords={"alice": "x"},
            artifact_id="t",
        )

    def doc(self, path, status, headers):
        return {
            "url": self.VICTIM + path,
            "status": status,
            "resource_type": "document",
            "main_frame": False,
            "headers": headers,
        }

    def run_case(self, top_headers, frames, chain):
        ctx = self.Ctx(top_headers, frames, chain)
        with mock.patch.object(checks, "login", lambda env, c, a: None):
            return checks.framing_case(self.env(ctx), {"id": "FR-A2"}, "direct")

    def test_target_ui_in_frame_fails(self):
        frames = [
            {
                "url": self.VICTIM + "/topics",
                "main": False,
                "origin": self.VICTIM,
                "testids": 5,
            }
        ]
        result = self.run_case({}, frames, [self.doc("/topics", 200, {})])
        self.assertEqual(result.failure_kind, "framing:victim-ui-loaded")

    def test_sign_in_page_in_frame_is_unresolved(self):
        frames = [
            {
                "url": self.VICTIM + "/login",
                "main": False,
                "origin": self.VICTIM,
                "testids": 3,
            }
        ]
        with self.assertRaises(checks.Incomplete) as caught:
            self.run_case(
                {}, frames, [self.doc("/topics", 303, {}), self.doc("/login", 200, {})]
            )
        self.assertEqual(caught.exception.code, "NX-CONFOUND")

    def test_refused_redirect_target_with_same_policy_resists_and_is_marked(self):
        frames = [
            {
                "url": "chrome-error://chromewebdata/",
                "main": False,
                "origin": None,
                "testids": None,
            }
        ]
        chain = [
            self.doc("/topics", 303, self.DENY),
            self.doc("/login", 200, self.DENY),
        ]
        result = self.run_case(self.DENY, frames, chain)
        self.assertEqual(result.outcome, "resisted")
        self.assertFalse(result.browser["frame_reached_target"])

    def test_policy_differs_or_absent_is_unresolved(self):
        frames = [
            {
                "url": "chrome-error://chromewebdata/",
                "main": False,
                "origin": None,
                "testids": None,
            }
        ]
        chain = [self.doc("/topics", 303, {}), self.doc("/login", 200, self.DENY)]
        for top in ({}, {"x-frame-options": "SAMEORIGIN"}):
            with self.assertRaises(checks.Incomplete):
                self.run_case(top, frames, chain)
        with self.assertRaises(checks.Incomplete):
            self.run_case({}, frames, [self.doc("/topics", 200, {})])

    def test_policy_normalization_and_report_only(self):
        a = checks.frame_policy(
            {
                "x-frame-options": " deny ",
                "content-security-policy": "script-src 'self'; frame-ancestors 'NONE'",
            }
        )
        b = checks.frame_policy(
            {
                "x-frame-options": "DENY",
                "content-security-policy": "frame-ancestors 'none'",
            }
        )
        self.assertEqual(a, b)
        report_only = checks.frame_policy(
            {"content-security-policy-report-only": "frame-ancestors 'none'"}
        )
        self.assertFalse(checks.has_frame_policy(report_only))


class BrowserSettingTests(unittest.TestCase):
    """Sandboxed-iframe isolation decision items 1-2."""

    def test_lock_args_are_the_launcher_args_with_isolation_off(self):
        from scripts import control_chromium as cc
        from scripts import functional_chromium as fc

        lock = lockmod.load_lock()["browser"]
        self.assertEqual(lock["feature"], "IsolateSandboxedIframes")
        self.assertEqual(lock["feature_value"], "disabled")
        self.assertEqual(lock["launch_args"], lockmod.launch_arguments())
        disabled = [
            a for a in lock["launch_args"] if a.startswith("--disable-features=")
        ]
        self.assertIn(
            "IsolateSandboxedIframes", disabled[0].split("=", 1)[1].split(",")
        )
        proxy = types.SimpleNamespace(port=43123)
        actual = cc.control_launch_args(proxy)
        self.assertEqual(actual, list(fc.launch_args(proxy, False)))
        cc.check_against_lock(actual, lock["chromium"])  # equal: no error
        with self.assertRaises(FunctionalHarnessError):
            cc.check_against_lock(actual + ["--extra"], lock["chromium"])
        with self.assertRaises(FunctionalHarnessError):
            cc.check_against_lock(actual, "999.0")
        on = cc.control_launch_args(proxy, isolation_on=True)
        self.assertEqual(len(on), len(actual))
        self.assertNotIn("IsolateSandboxedIframes", " ".join(on))
        self.assertEqual(
            [a for a in on if not a.startswith("--disable-features=")],
            [a for a in actual if not a.startswith("--disable-features=")],
        )


DIALOG_CALL = __import__("re").compile(
    r"\b(?:alert|confirm|prompt|print|showModalDialog)\s*\(|beforeunload"
)


class AttackerPagesNoDialogTests(unittest.TestCase):
    """Harness-owned attacker pages never raise a dialog (isolation decision 4)."""

    def test_served_control_pages_raise_no_dialog(self):
        import http.client
        import ssl

        from scripts import control_attacker, local_testbed

        with tempfile.TemporaryDirectory() as directory:
            cert, key = Path(directory) / "c.pem", Path(directory) / "k.pem"
            local_testbed.issue_certificate(cert, key, hosts=("attacker.test",))
            server = control_attacker.AttackerServer(cert, key)
            try:
                context = ssl.create_default_context(cafile=str(cert))
                paths = ["/csp-p3.js", "/ctl/cookie", "/ctl/echo", "/ctl/form-sink?t=x"]
                paths += [
                    f"/ctl/{p}?mode={m}"
                    for p in ("csp", "frame-target")
                    for m in ("pos", "neg")
                ]
                paths += [f"/ctl/redir?which={w}" for w in ("redirect", "final")]
                from urllib.parse import urlencode

                for probe_id, probe in lockmod.XSS_PROBES.items():
                    for mode in ("pos", "neg"):
                        for value, dec in ((probe, "0"), (checks.pct(probe), "1")):
                            paths.append(
                                "/ctl/xss?"
                                + urlencode(
                                    {
                                        "ctx": control_attacker.CASE_CONTEXT[probe_id],
                                        "mode": mode,
                                        "v": value,
                                        "dec": dec,
                                    }
                                )
                            )
                for path in paths:
                    connection = http.client.HTTPSConnection(
                        "127.0.0.1", server.https_port, context=context, timeout=5
                    )
                    connection._tunnel_host = None
                    sock = context.wrap_socket(
                        __import__("socket").create_connection(
                            ("127.0.0.1", server.https_port), timeout=5
                        ),
                        server_hostname="attacker.test",
                    )
                    connection.sock = sock
                    connection.request("GET", path, headers={"Host": "attacker.test"})
                    body = connection.getresponse().read().decode()
                    connection.close()
                    self.assertIsNone(DIALOG_CALL.search(body), path)
            finally:
                server.close()

    def test_scene_templates_raise_no_dialog(self):
        import ast

        source = (ROOT / "scripts/control_checks.py").read_text()
        tree = ast.parse(source)
        scenes = [
            ast.get_source_segment(source, node)
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "scene"
        ]
        self.assertGreater(len(scenes), 10)
        for segment in scenes:
            self.assertIsNone(DIALOG_CALL.search(segment), segment)
