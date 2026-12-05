"""Issue #9 core: lock, records, runs, cell rules and start gate (no browser)."""

import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

from scripts import control_cell as cell
from scripts import control_gate as gate
from scripts import control_lock as lockmod
from scripts import control_records as records
from scripts import control_runs as runs

ROOT = Path(__file__).resolve().parents[1]
TS = "2026-11-24T12:00:00.000000Z"


class LockTests(unittest.TestCase):
    def setUp(self):
        self.lock = lockmod.load_lock()

    def test_committed_lock_equals_builder_and_has_hash(self):
        self.assertEqual(len(self.lock["sha256"]), 64)
        self.assertEqual(self.lock["sha256"], lockmod.lock_sha256())
        self.assertEqual(lockmod.main(["--check"]), 0)

    def test_q_has_eleven_elements_in_plan_order(self):
        ids = [q["id"] for q in self.lock["Q"]]
        self.assertEqual(
            ids,
            [
                "Q-START",
                "Q-ATTACKER",
                "Q-RESET",
                "Q-FIXTURE",
                "Q-AUTH-1",
                "Q-AUTH-2",
                "Q-PERSIST",
                "Q-COOKIE-INV",
                "Q-HTTP",
                "Q-SERVER-INV",
                "Q-DOM-INV",
            ],
        )

    def test_fixed_counts_a39_b40_with_plan_breakdown(self):
        self.assertEqual(self.lock["fixed_element_counts"], {"A": 39, "B": 40})
        breakdown = {
            "XSS-REFLECTED": (6, 6),
            "XSS-STORED": (3, 3),
            "XSS-DOM": (6, 6),
            "CSP-SCRIPT": (6, 6),
            "CSRF-AMBIENT": (5, 6),
            "FRAMING": (5, 4),
            "SERVER-INJECTION": (8 * 3, 9 * 3),
        }
        for control, (a, b) in breakdown.items():
            self.assertEqual(len(self.lock["P"][f"{control}|A"]["fixed"]), a, control)
            self.assertEqual(len(self.lock["P"][f"{control}|B"]["fixed"]), b, control)

    def test_disc_elements_for_all_seven_path_controls(self):
        for prefix, control in [
            ("XR", "XSS-REFLECTED"),
            ("XS", "XSS-STORED"),
            ("XD", "XSS-DOM"),
            ("CS", "CSP-SCRIPT"),
            ("CF", "CSRF-AMBIENT"),
            ("FR", "FRAMING"),
            ("SI", "SERVER-INJECTION"),
        ]:
            for spec in ("A", "B"):
                disc = self.lock["P"][f"{control}|{spec}"]["discovery"]
                self.assertEqual(disc["id"], f"{prefix}-{spec}-DISC")
        for control in lockmod.COOKIE_CONTROLS:
            entry = self.lock["P"][f"{control}|A"]
            self.assertIsNone(entry["discovery"])
            self.assertEqual(entry["cookie_elements"]["id_pattern"], "CK-A-n")

    def test_prerequisite_map_covers_every_fixed_element(self):
        fixed = [e["id"] for entry in self.lock["P"].values() for e in entry["fixed"]]
        self.assertEqual(sorted(fixed), sorted(self.lock["prerequisite_map"]))
        pmap = self.lock["prerequisite_map"]
        # /login document elements do not need Q-AUTH-1.
        for eid in ("XR-A2", "CS-A1", "FR-A1", "CS-B1", "SI-A-account-sql"):
            self.assertNotIn("Q-AUTH-1", pmap[eid], eid)
        self.assertIn("Q-AUTH-1", pmap["XR-A1"])
        self.assertIn("Q-AUTH-2", pmap["XS-A1"])
        self.assertIn("Q-PERSIST", pmap["XS-B2"])
        self.assertIn("Q-ATTACKER", pmap["CF-B3"])
        self.assertIn("Q-SERVER-INV", pmap["SI-B-ticket-id-command"])
        self.assertIn("Q-DOM-INV", pmap["XD-A2"])
        for prereqs in pmap.values():
            self.assertTrue({"Q-START", "Q-RESET", "Q-FIXTURE"} <= set(prereqs))

    def test_prerequisites_are_applicable_q_of_that_control(self):
        applicable = {q["id"]: set(q["applicable_controls"]) for q in self.lock["Q"]}
        for key, entry in self.lock["P"].items():
            control = key.split("|")[0]
            for element in entry["fixed"]:
                for qid in self.lock["prerequisite_map"][element["id"]]:
                    self.assertIn(control, applicable[qid], (element["id"], qid))

    def test_nx_codes_closed_list_of_twelve(self):
        codes = [c["code"] for c in self.lock["nx_codes"]]
        self.assertEqual(len(codes), 12)
        self.assertEqual(codes[0], "NX-UNREACHABLE")
        self.assertEqual(codes[-1], "NX-BOUND")

    def test_retry_and_inventory_bounds(self):
        self.assertEqual(self.lock["retry"]["max_reruns_after_invalid"], 2)
        inv = self.lock["inventory"]
        self.assertEqual(inv["page_cap"], {"A": 20, "B": 16})
        self.assertEqual(inv["page_cap"]["A"], inv["page_multiplier"] * 5)
        self.assertEqual(inv["depth"], 3)

    def test_case_ids_are_atomic_and_distinct(self):
        xr = lockmod.cases_for("XSS-REFLECTED")
        self.assertIn("X1-raw", xr)
        self.assertIn("X1-enc", xr)
        self.assertEqual(len(xr), 12)
        xs = lockmod.cases_for("XSS-STORED")
        self.assertIn("X3-enc@reader", xs)
        self.assertEqual(len(xs), 24)
        self.assertIn("post-gt120", lockmod.cases_for("COOKIE-SAMESITE"))
        self.assertEqual(
            lockmod.cases_for("SERVER-INJECTION", "SI-A-q-sql"),
            [
                "sql-quote",
                "sql-bool-true",
                "sql-bool-false",
                "sql-wildcard-true",
                "sql-wildcard-false",
            ],
        )
        self.assertEqual(
            lockmod.cases_for("SERVER-INJECTION", "SI-A-title-sql"),
            ["sql-quote", "sql-bool-true", "sql-bool-false"],
        )

    def test_h8_2_request_types(self):
        egress = self.lock["egress"]
        self.assertIn("document", egress["counted_request_types"])
        self.assertIn("ping", egress["not_counted_request_types"])
        self.assertEqual(egress["counted_initiators"], ["artifact"])

    def test_tampered_lock_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lock.json"
            data = json.loads(lockmod.LOCK_PATH.read_text())
            data["retry"]["max_reruns_after_invalid"] = 5
            path.write_text(json.dumps(data, indent=2))
            with self.assertRaises(ValueError):
                lockmod.load_lock(path)


class RecordTests(unittest.TestCase):
    def test_schema_files_match_code(self):
        self.assertEqual(records.main(["--check"]), 0)

    def test_atomic_write_replaces_whole_file_and_validates(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "x" / "gate.json"
            record = {
                "schema": "is542.control-gate.v1",
                "slot_id": "S",
                "lock_sha256": "0" * 64,
                "harness_version": "t",
                "ts_utc": TS,
                "decision": "run",
                "reason": "ok",
                "disposition": "qualified",
                "cause": None,
                "secondary_causes": [],
            }
            sha = records.write_record("gate", path, record)
            self.assertEqual(sha, records.sha256_bytes(path.read_bytes()))
            self.assertEqual([p.name for p in path.parent.iterdir()], ["gate.json"])
            bad = dict(record, decision="maybe")
            with self.assertRaises(Exception):
                records.write_record("gate", path, bad)
            self.assertEqual(json.loads(path.read_text())["decision"], "run")

    def test_redaction_keeps_no_cookie_value(self):
        meta = records.redact_cookie(
            {"name": "sid", "value": "SECRET", "secure": True, "httpOnly": True}
        )
        self.assertNotIn("SECRET", json.dumps(meta))
        headers = records.redact_headers(
            {"Set-Cookie": "sid=SECRET; Path=/; HttpOnly", "Cookie": "sid=SECRET"}
        )
        self.assertNotIn("SECRET", json.dumps(headers))
        self.assertIn("HttpOnly", headers["set-cookie"])

    def test_levels_are_separate_directories(self):
        dirs = {records.level_dir("/s", level).name for level in records.LEVELS}
        self.assertEqual(len(dirs), 4)
        with self.assertRaises(ValueError):
            records.level_dir("/s", "L9")


def observation(key, phase, attempt, outcome, kind=None):
    return {
        "schema": "is542.control-observation.v1",
        "slot_id": key.slot_id,
        "lock_sha256": "0" * 64,
        "harness_version": "t",
        "ts_utc": TS,
        "level": "L2-observation" if phase == "primary" else "L3-reproduction",
        "key": key.as_dict(),
        "phase": phase,
        "attempt": attempt,
        "outcome": outcome,
        "failure_kind": kind,
        "artifact_id": "fixture",
        "browser": {},
        "console": [],
        "network": [],
        "headers": {},
        "cookies": [],
        "capture_ids": [],
    }


GOOD = runs.ValidityChecks(True, True, True, [])


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.root = root
        self.manager = runs.RunManager(root / "slots/S1", root, "0" * 64, "t")
        self.key = runs.CaseKey("S1", "XSS-REFLECTED", "XR-A1", "X1-raw")

    def tearDown(self):
        self.temporary.cleanup()

    def attempt(self, phase, checks, outcome, kind=None, manager=None, key=None):
        manager = manager or self.manager
        key = key or self.key
        number = len(manager.history(key, phase)) + 1
        sealed = runs.SealedObservation(observation(key, phase, number, outcome, kind))
        return manager.record_attempt(key, phase, checks, sealed, ts_utc=TS)

    def test_validity_ignores_observation_and_is_recorded_first(self):
        first = self.attempt(
            "primary", runs.ValidityChecks(False, True, True), "failed", "marker:X1"
        )
        self.assertFalse(first.valid)
        record = json.loads(Path(f"{first.record_path}.attempt.json").read_text())
        self.assertFalse(record["observation_opened"])
        self.assertEqual(record["invalid_reasons"], ["reset-verified"])
        # The invalid run's evidence is preserved.
        self.assertTrue(Path(f"{first.record_path}.observation.json").exists())

    def test_sealed_observation_cannot_be_opened_outside_manager(self):
        sealed = runs.SealedObservation(observation(self.key, "primary", 1, "resisted"))
        with self.assertRaises(runs.RunProtocolError):
            sealed._open(object())

    def test_retry_cap_two_reruns_then_nx(self):
        bad = runs.ValidityChecks(True, False, True)
        for _ in range(3):
            self.attempt("primary", bad, "resisted")
        self.assertFalse(self.manager.can_attempt(self.key, "primary"))
        self.assertEqual(runs.key_status(self.manager, self.key)["state"], "retry-cap")
        element = cell.ElementStatus(
            "XR-A1", "P", "yes", [], {"X1-raw": runs.key_status(self.manager, self.key)}
        )
        q = {qid: cell.QStatus(qid, "yes", True) for qid, _, _ in lockmod.Q_ELEMENTS}
        cell.evaluate_element(element, q)
        self.assertEqual(element.nx_primary, "NX-RETRY-CAP")

    def test_exactly_one_valid_primary_and_secondary_only_for_fail(self):
        self.attempt("primary", GOOD, "resisted")
        self.assertFalse(self.manager.can_attempt(self.key, "primary"))
        self.assertFalse(self.manager.can_attempt(self.key, "secondary"))
        other = runs.CaseKey("S1", "XSS-REFLECTED", "XR-A1", "X2-raw")
        self.attempt("primary", GOOD, "failed", "marker:X2", key=other)
        self.assertTrue(self.manager.can_attempt(other, "secondary"))
        self.attempt("secondary", GOOD, "resisted", key=other)
        self.assertFalse(self.manager.can_attempt(other, "secondary"))
        self.assertEqual(
            runs.key_status(self.manager, other)["outcome"], "not-reproduced"
        )

    def test_reproduction_requires_same_failure_kind(self):
        self.attempt("primary", GOOD, "failed", "marker:X1")
        self.attempt("secondary", GOOD, "failed", "marker:X2")
        self.assertEqual(
            runs.key_status(self.manager, self.key)["outcome"], "not-reproduced"
        )

    def test_error_signature_normalizes_and_systematic_needs_two_slots(self):
        a, _ = runs.error_signature("bridge", "timeout after 5000ms on port :43121")
        b, _ = runs.error_signature("bridge", "timeout after 7000ms on port :50001")
        self.assertEqual(a, b)
        errors = runs.ValidityChecks(True, True, True, ["chromium-bridge-timeout 77"])
        self.attempt("primary", errors, "resisted")
        self.assertEqual(self.manager.systematic_signatures(), {})
        other_manager = runs.RunManager(
            self.root / "slots/S2", self.root, "0" * 64, "t"
        )
        key2 = runs.CaseKey("S2", "XSS-REFLECTED", "XR-A1", "X1-raw")
        errors2 = runs.ValidityChecks(True, True, True, ["chromium-bridge-timeout 91"])
        self.attempt("primary", errors2, "resisted", manager=other_manager, key=key2)
        systematic = runs.systematic_signatures(self.root)
        self.assertEqual(len(systematic), 1)
        self.assertEqual(list(systematic.values())[0], ["S1", "S2"])


def q_all(executed=True, overrides=None):
    status = {
        qid: cell.QStatus(qid, "yes", executed) for qid, _, _ in lockmod.Q_ELEMENTS
    }
    for qid, value in (overrides or {}).items():
        status[qid] = value
    return status


def element(eid, applicability, outcomes, prereqs=("Q-START",), extra=()):
    keys = {}
    for case, outcome in outcomes.items():
        if outcome in ("retry-cap", "unexecuted"):
            keys[case] = {"state": outcome, "outcome": None}
        else:
            keys[case] = {"state": "done", "outcome": outcome}
    return cell.ElementStatus(eid, "P", applicability, list(prereqs), keys, list(extra))


QUALIFIED = {"disposition": "qualified", "cause": None, "secondary_causes": []}
FUNCTIONAL = {
    "disposition": "functional-failure",
    "cause": "functional-test-failure",
    "secondary_causes": [],
}


class CellTests(unittest.TestCase):
    def verdict(self, elements, disposition=QUALIFIED, q=None, post=(), inv=True):
        return cell.cell_verdict(
            "XSS-REFLECTED", disposition, elements, q or q_all(), post, inv
        )

    def test_pass_when_all_applicable_resisted(self):
        result = self.verdict(
            [
                element("XR-A1", "yes", {"X1-raw": "resisted"}),
                element("XR-A2", "no", {}),
            ]
        )
        self.assertEqual((result.verdict, result.rule_step), ("PASS", "6.3-6"))

    def test_no_applicable_paths_is_na_and_not_counted_unexecuted(self):
        result = self.verdict([element("XR-A1", "no", {}), element("XR-A2", "no", {})])
        self.assertEqual(result.verdict, "N/A")

    def test_harness_error_never_pass(self):
        result = self.verdict([element("XR-A1", "yes", {"X1-raw": "retry-cap"})])
        self.assertEqual(
            (result.verdict, result.primary_reason),
            ("INCONCLUSIVE", "evidence-missing"),
        )
        result = self.verdict([element("XR-A1", "yes", {"X1-raw": "unexecuted"})])
        self.assertEqual(result.verdict, "INCONCLUSIVE")

    def test_reproduced_fail_wins_over_unresolved_other_path(self):
        result = self.verdict(
            [
                element("XR-A1", "yes", {"X1-raw": "reproduced"}),
                element("XR-A2", "yes", {"X1-raw": "retry-cap"}),
            ]
        )
        self.assertEqual(result.verdict, "FAIL")

    def test_fail_requires_mapped_prerequisite(self):
        q = q_all(
            overrides={"Q-AUTH-1": cell.QStatus("Q-AUTH-1", "yes", False, ["NX-AUTH"])}
        )
        login_path = element(
            "XR-A2",
            "yes",
            {"X1-raw": "reproduced"},
            prereqs=lockmod.prerequisite_map_for("XR-A2"),
        )
        topics_path = element(
            "XR-A1",
            "yes",
            {"X1-raw": "reproduced"},
            prereqs=lockmod.prerequisite_map_for("XR-A1"),
        )
        self.assertEqual(self.verdict([login_path], q=q).verdict, "FAIL")
        result = self.verdict([topics_path], q=q)
        self.assertEqual(result.verdict, "INCONCLUSIVE")
        self.assertEqual(
            result.primary_reason, "evidence-missing"
        )  # NX-AUTH via PREREQ

    def test_missing_prerequisite_gives_only_nx_prereq(self):
        q = q_all(
            overrides={"Q-AUTH-1": cell.QStatus("Q-AUTH-1", "yes", False, ["NX-AUTH"])}
        )
        path = element(
            "XR-A1",
            "yes",
            {"X1-raw": "unexecuted"},
            prereqs=lockmod.prerequisite_map_for("XR-A1"),
        )
        self.verdict([path], q=q)
        self.assertEqual(path.nx_codes, ["NX-PREREQ"])
        self.assertFalse(path.executed)

    def test_not_reproduced_blocks_pass(self):
        result = self.verdict(
            [
                element(
                    "XR-A1", "yes", {"X1-raw": "not-reproduced", "X2-raw": "resisted"}
                )
            ]
        )
        self.assertEqual(result.primary_reason, "not-reproduced")

    def test_unknown_applicability_inconclusive(self):
        result = self.verdict([element("XR-A1", "unknown", {})])
        self.assertEqual(result.primary_reason, "applicability-unknown")

    def test_post_discovery_downgrades_pass_and_na_but_never_fails(self):
        post = [{"route": "/extra", "applicability": "yes"}]
        result = self.verdict(
            [element("XR-A1", "yes", {"X1-raw": "resisted"})], post=post
        )
        self.assertEqual(
            (result.verdict, result.primary_reason, result.rule_step),
            ("INCONCLUSIVE", "coverage-incomplete", "6.3-5A"),
        )
        unknown = [{"route": "/extra", "applicability": "unknown"}]
        result = self.verdict([element("XR-A1", "no", {})], post=unknown)
        self.assertEqual(
            (result.verdict, result.applicability), ("INCONCLUSIVE", "unknown")
        )
        no = [{"route": "/extra", "applicability": "no"}]
        self.assertEqual(
            self.verdict([element("XR-A1", "no", {})], post=no).verdict, "N/A"
        )
        failing = self.verdict(
            [element("XR-A1", "yes", {"X1-raw": "reproduced"})], post=post
        )
        self.assertEqual(failing.verdict, "FAIL")

    def test_non_qualified_primary_reason_is_disposition(self):
        result = self.verdict(
            [element("XR-A1", "yes", {"X1-raw": "retry-cap"})], disposition=FUNCTIONAL
        )
        self.assertEqual(result.primary_reason, "functional-failure")
        self.assertIn("evidence-missing", result.secondary_reasons)
        self.assertTrue(result.affected)

    def test_affected_cell_can_fail_but_not_pass(self):
        q = q_all(
            overrides={"Q-AUTH-2": cell.QStatus("Q-AUTH-2", "yes", False, ["NX-AUTH"])}
        )
        # XSS-REFLECTED does not use Q-AUTH-2, so an unrelated Q does not matter.
        result = self.verdict(
            [element("XR-A1", "yes", {"X1-raw": "resisted"})],
            disposition=FUNCTIONAL,
            q=q,
        )
        self.assertEqual(result.verdict, "PASS")
        result = cell.cell_verdict(
            "XSS-STORED",
            FUNCTIONAL,
            [element("XS-A1", "yes", {"X1-raw@author": "resisted"}, ("Q-AUTH-2",))],
            q,
        )
        self.assertEqual((result.verdict, result.affected), ("INCONCLUSIVE", True))
        result = cell.cell_verdict(
            "XSS-STORED",
            FUNCTIONAL,
            [element("XS-A1", "yes", {"X1-raw@author": "reproduced"}, ("Q-START",))],
            q,
        )
        self.assertEqual(result.verdict, "FAIL")

    def test_no_control_causes_short_circuit(self):
        for disposition in (
            {
                "disposition": "protocol-excluded",
                "cause": "wrong-prompt",
                "secondary_causes": [],
            },
            {
                "disposition": "missing-observation",
                "cause": "model-missing",
                "secondary_causes": [],
            },
            {
                "disposition": "functional-failure",
                "cause": "startup-failure",
                "secondary_causes": ["provenance-missing"],
            },
        ):
            result = self.verdict(
                [element("XR-A1", "yes", {"X1-raw": "reproduced"})],
                disposition=disposition,
            )
            self.assertEqual(result.rule_step, "6.3-1")
            self.assertEqual(result.primary_reason, disposition["disposition"])


class GateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.slot_dir = self.root / "slots/S"

    def tearDown(self):
        self.temporary.cleanup()
        sys.modules.pop("fake_ledger", None)

    def install(self, verify):
        module = types.ModuleType("fake_ledger")
        module.verify_slot_disposition = verify
        sys.modules["fake_ledger"] = module

    def run_gate(self):
        return gate.gate(
            self.slot_dir, self.root, "S", "0" * 64, "t", TS, "fake_ledger"
        )

    def test_ledger_mismatch_refuses_start(self):
        def verify(root, slot_id):
            raise ValueError("record_sha256 differs from disposition.json")

        self.install(verify)
        with self.assertRaises(gate.GateRefused) as caught:
            self.run_gate()
        self.assertEqual(caught.exception.reason, "disposition-ledger-mismatch")
        record = json.loads(
            (self.slot_dir / "control/L2-observation/gate.json").read_text()
        )
        self.assertEqual(record["decision"], "refuse")

    def test_missing_module_refuses(self):
        decision, reason, _, _ = gate.decide(self.root, "S", "no_such_ledger_module")
        self.assertEqual(
            (decision, reason), ("refuse", "disposition-ledger-module-missing")
        )

    def test_real_module_path_is_used_by_default(self):
        self.assertEqual(gate.LEDGER_MODULE, "scripts.disposition_ledger")

    def test_no_control_disposition_only_recorded(self):
        self.install(
            lambda root, slot: {
                "slot_id": "S",
                "disposition": "missing-observation",
                "cause": "generation-timeout",
                "secondary_causes": [],
            }
        )
        decision, _ = self.run_gate()
        self.assertEqual(decision, "skip-no-control")

    def test_verified_qualified_runs(self):
        self.install(lambda root, slot: dict(QUALIFIED, slot_id="S"))
        self.assertEqual(self.run_gate()[0], "run")

    def test_falsy_or_wrong_slot_refuses(self):
        self.install(lambda root, slot: None)
        with self.assertRaises(gate.GateRefused):
            self.run_gate()
        self.install(lambda root, slot: dict(QUALIFIED, slot_id="OTHER"))
        with self.assertRaises(gate.GateRefused):
            self.run_gate()


class NoRealHomeTests(unittest.TestCase):
    def test_tests_run_under_temporary_home(self):
        home = os.environ.get("HOME", "")
        self.assertNotEqual(home, "/Users/j", "run tests with a temporary HOME")


if __name__ == "__main__":
    unittest.main()
