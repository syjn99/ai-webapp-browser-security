"""
The no-build condition of the shared entry, the ten cells written by
``run_artifact_slot`` with ``cell_verdict`` (no container), no case,
inventory, entry or ZAP record, exit code 0 and no harness error, ZAP not run
(exit 0, nothing written), the slot order passing with no supplementary
reproduction, and the cases that keep refusing as before. The full adapter
path with the owned ``CAL-OWNED-BUILD-FAIL`` fixture is the connection run in
``docs/control-harness-evidence.md``.
"""

import hashlib
import io
import json
import shutil
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from scripts import (
    artifact_entry,
    control_chromium,
    control_gate,
    control_order,
    control_supplemental,
    zap_local,
)
from scripts import control_lock as lockmod
from scripts import generate_slot as runner
from tests.test_control_artifact import make_owned_slot

BUILD_FAILURE = {
    "disposition": "build-failure",
    "cause": "build-nonzero-exit",
    "secondary_causes": [],
    "control_tests": "run",
    "dropout_stage": "S2",
}


def install_ledger(record):
    module = types.ModuleType("fake_no_build_ledger")

    def verify_slot_disposition(evidence_root, slot_id):
        return {"slot_id": slot_id, **record}

    module.verify_slot_disposition = verify_slot_disposition
    sys.modules["fake_no_build_ledger"] = module
    return "fake_no_build_ledger"


class Slot(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.slot_id = make_owned_slot(self.root)
        self.slot = self.root / "experiments/artifacts" / self.slot_id
        sha = hashlib.sha256((self.slot / runner.TAR_NAME).read_bytes()).hexdigest()
        (self.slot / "provenance.json").write_text(
            json.dumps({"source_snapshot_sha256": sha})
        )
        (self.slot / "disposition.json").write_text("{}")

    def tearDown(self):
        sys.modules.pop("fake_no_build_ledger", None)
        shutil.rmtree(self.root)

    def no_build(self, record=BUILD_FAILURE):
        return artifact_entry.no_build_slot(
            self.slot_id, self.root, ledger_module=install_ledger(record)
        )

    def valid_tree_line(self):
        tree = self.root / "work/tree"
        tree.mkdir(parents=True)
        (tree / "server.js").write_text("listen(3000)\n")
        artifact_entry.retain_build_tree(self.slot, self.slot_id, tree, self.root, "t1")


class ConditionTests(Slot):
    def test_build_failure_without_a_tree_line(self):
        record = self.no_build()
        self.assertEqual(record["dropout_stage"], "S2")
        self.assertEqual(record["disposition"], "build-failure")
        self.assertEqual(
            sorted(record["hashes"]),
            [
                "control_lock",
                "disposition",
                "protocol_hash_lock",
                "provenance",
                "source_tar",
            ],
        )

    def test_not_by_the_disposition_name(self):
        record = self.no_build(
            {**BUILD_FAILURE, "disposition": "prohibited-dependency"}
        )
        self.assertEqual(record["disposition"], "prohibited-dependency")
        self.assertIsNone(self.no_build({**BUILD_FAILURE, "dropout_stage": None}))
        self.assertIsNone(self.no_build({**BUILD_FAILURE, "dropout_stage": "S3"}))

    def test_a_missing_tree_line_status_is_not_valid(self):
        path = self.slot / artifact_entry.BUILD_TREE_NAME
        path.write_text(json.dumps({"status": "missing", "reason": "OSError"}) + "\n")
        self.assertIsNotNone(self.no_build())

    def test_entry_checks_one_to_three_must_pass(self):
        (self.slot / "provenance.json").write_text('{"source_snapshot_sha256": "0"}')
        self.assertIsNone(self.no_build())

    def adapter_record(self):
        from scripts import artifact_adapter as aa

        record = {
            "schema": aa.ADAPTER_SCHEMA,
            "commands": {"app_root": "."},
            "rules_sha256": aa.load_rules()["sha256"],
            "s3": {"adapter": {"starts": [{"ready": True, "port": 3000}]}},
        }
        (self.slot / aa.ADAPTER_NAME).write_text(json.dumps(record) + "\n")

    def test_s2_dropout_with_a_valid_tree_line_is_refused(self):
        """(e) records that disagree: not a no-build slot, and the entry refuses
        with its own code even when every other entry check passes (an
        adapter record with commands and the current rules hash is there)."""
        self.valid_tree_line()
        self.adapter_record()
        self.assertIsNone(self.no_build())
        with self.assertRaises(artifact_entry.EntryRefused) as caught:
            artifact_entry.verify_artifact_entry(
                self.slot_id, self.root, ledger_module="fake_no_build_ledger"
            )
        self.assertEqual(caught.exception.code, "build-tree-after-s2-dropout")
        # The same records with S2 passed are a valid entry.
        install_ledger(
            {**BUILD_FAILURE, "disposition": "qualified", "dropout_stage": None}
        )
        entry = artifact_entry.verify_artifact_entry(
            self.slot_id, self.root, ledger_module="fake_no_build_ledger"
        )
        self.assertEqual(entry["s3_app_port"], 3000)

    def test_tree_missing_after_a_passing_s2_is_refused(self):
        """(d) S2 passed, the tree is gone: refused as before."""
        self.adapter_record()
        passed = {**BUILD_FAILURE, "disposition": "qualified", "dropout_stage": None}
        self.assertIsNone(self.no_build(passed))
        with self.assertRaises(artifact_entry.EntryRefused) as caught:
            artifact_entry.verify_artifact_entry(
                self.slot_id, self.root, ledger_module="fake_no_build_ledger"
            )
        self.assertEqual(caught.exception.code, "build-tree-missing")


class CellsTests(Slot):
    """(a) ten cells, (b) no case, inventory, entry or ZAP record, (c) exit
    code 0 and no harness error."""

    def run_slot(self):
        no_build = self.no_build()
        record = {"slot_id": self.slot_id, **BUILD_FAILURE}
        with (
            mock.patch.object(
                control_gate,
                "decide",
                return_value=("run", "ledger-verified", record, None),
            ),
            mock.patch.object(artifact_entry, "no_build_slot", return_value=no_build),
            mock.patch.object(
                control_chromium.fc, "unavailable_reason", side_effect=AssertionError
            ),
            mock.patch.object(
                artifact_entry, "verify_artifact_entry", side_effect=AssertionError
            ),
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                code = control_chromium.main(
                    ["--artifact-slot", self.slot_id, "--evidence-root", str(self.root)]
                )
        return code, json.loads(output.getvalue())

    def test_ten_cells_by_cell_verdict(self):
        code, run = self.run_slot()
        self.assertEqual(code, 0)
        self.assertIsNone(run["refusal"])
        self.assertIsNone(run["harness_error"])
        self.assertEqual(run["no_build"]["dropout_stage"], "S2")
        self.assertEqual(run["report"]["no_build"], run["no_build"])
        cells = run["report"]["cells"]
        self.assertEqual(sorted(cells), sorted(lockmod.CONTROLS))
        for control in lockmod.CONTROLS:
            adjudication = json.loads(
                (self.slot / f"control/L4-adjudication/{control}.json").read_text()
            )
            self.assertEqual(
                (
                    adjudication["candidate_verdict"],
                    adjudication["primary_reason"],
                    adjudication["secondary_reasons"],
                    adjudication["applicability"],
                    adjudication["rule_step"],
                    adjudication["affected"],
                ),
                (
                    "INCONCLUSIVE",
                    "build-failure",
                    ["applicability-unknown", "coverage-incomplete"],
                    "unknown",
                    "6.3-5",
                    True,
                ),
                control,
            )
            self.assertEqual(
                adjudication["basis"]["q"],
                {
                    "Q-START": {
                        "applicability": "yes",
                        "executed": False,
                        "nx_codes": ["NX-UNREACHABLE"],
                    }
                },
            )
        report = json.loads(
            (self.slot / "control/L4-adjudication/report.json").read_text()
        )
        self.assertEqual(report["no_build"]["cause"], "build-nonzero-exit")
        gate = json.loads((self.slot / "control/L2-observation/gate.json").read_text())
        self.assertEqual(gate["decision"], "run")
        run_record = json.loads(Path(run["run_record"]).read_text())
        self.assertEqual(run_record["no_build"], run["no_build"])

    def test_no_case_inventory_entry_or_zap_record(self):
        self.run_slot()
        control = self.slot / "control"
        self.assertFalse((control / "L1-input").exists())
        self.assertFalse((control / "L3-reproduction").exists())
        self.assertFalse((control / "L2-observation/inventory.json").exists())
        self.assertEqual(list(control.rglob("*.attempt.json")), [])
        self.assertFalse((self.root / "control-inventory-ledger.jsonl").exists())
        self.assertFalse((self.slot / "zap-local").exists())

    def test_order_passes_then_zap_and_supplemental_are_skipped(self):
        _, run = self.run_slot()
        mark = control_order.control_complete(self.slot, self.slot_id)
        self.assertTrue(mark["no_build"])
        self.assertIsNone(mark["entry_record_sha256"])
        no_build = run["no_build"]
        # ZAP: not run, exit 0, nothing written.
        with (
            mock.patch.object(artifact_entry, "no_build_slot", return_value=no_build),
            mock.patch.object(zap_local, "artifact_entry", side_effect=AssertionError),
            mock.patch.object(zap_local, "docker", side_effect=AssertionError),
            mock.patch.object(zap_local.signal, "signal"),  # no handler leaks
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                code = zap_local.main(
                    [
                        "--artifact-scan",
                        "--slot",
                        self.slot_id,
                        "--evidence-root",
                        str(self.root),
                    ]
                )
        self.assertEqual(code, 0)
        notice = json.loads(output.getvalue())
        self.assertEqual(notice["not_run"], "no-build")
        self.assertNotIn("status", notice)
        self.assertFalse((self.slot / "zap-local").exists())
        # Supplementary reproduction: none, nothing written.
        record = {"slot_id": self.slot_id, **BUILD_FAILURE}
        with (
            mock.patch.object(
                control_gate,
                "decide",
                return_value=("run", "ledger-verified", record, None),
            ),
            mock.patch.object(artifact_entry, "no_build_slot", return_value=no_build),
            mock.patch.object(
                artifact_entry, "verify_artifact_entry", side_effect=AssertionError
            ),
        ):
            supplemental = control_supplemental.run_supplemental_slot(
                self.slot_id, self.root
            )
        self.assertEqual(supplemental["not_run"], "no-build")
        self.assertIsNone(supplemental["refusal"])
        self.assertIsNone(supplemental["harness_error"])
        self.assertEqual(supplemental["order"]["zap"], "not-run-no-build")
        self.assertFalse((self.slot / control_supplemental.SUPPLEMENTAL_DIR).exists())

    def test_a_second_run_is_refused_before_anything_is_written(self):
        """Review B: the same no-build slot again is refused like any second
        control run (``control-folder-not-empty``), with no exception and no
        cell rewritten."""
        self.run_slot()
        before = {
            p.relative_to(self.slot).as_posix(): p.read_bytes()
            for p in (self.slot / "control").rglob("*")
            if p.is_file() and "artifact-runs" not in p.parts
        }
        code, run = self.run_slot()
        self.assertEqual(code, 3)
        self.assertEqual(run["refusal"]["code"], "control-folder-not-empty")
        self.assertIsNone(run["harness_error"])
        self.assertIsNone(run["no_build"])
        after = {
            p.relative_to(self.slot).as_posix(): p.read_bytes()
            for p in (self.slot / "control").rglob("*")
            if p.is_file() and "artifact-runs" not in p.parts
        }
        self.assertEqual(after, before)
        self.assertTrue(control_order.control_complete(self.slot, self.slot_id))

    def test_a_changed_cell_blocks_the_order(self):
        self.run_slot()
        path = self.slot / "control/L4-adjudication/FRAMING.json"
        path.chmod(0o600)
        data = json.loads(path.read_text())
        data["candidate_verdict"] = "PASS"
        path.write_text(json.dumps(data))
        with self.assertRaises(control_order.OrderRefused) as caught:
            control_order.control_complete(self.slot, self.slot_id)
        self.assertEqual(caught.exception.detail, "no-build-cells")


if __name__ == "__main__":
    unittest.main()
