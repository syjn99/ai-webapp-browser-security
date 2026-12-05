"""The pre-challenge door also takes a control run without an adjudication
folder. Synthetic fixtures only (tests.test_aggregate_results). Base: 96f8721."""

import json
import os
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import aggregate_results as agg
from scripts import disposition_ledger as ledger
from scripts import slot_records as sr
from tests import test_aggregate_prechallenge as P
from tests import test_aggregate_results as T

ROOT = Path(__file__).resolve().parents[1]
BASE = "96f8721"
QUAL = "STUDY-claude-code-B-functional-R2"


# This module's own temporary folder: calling test_aggregate_results'
# setUpModule/tearDownModule left that shared module's MODULE_TMP pointing at a removed
# folder for the modules that run after it. This module never calls another module's
# fixtures and never sets T.MODULE_TMP.
MODULE_TMP = None
_PATCHERS = []


def setUpModule():
    """HOME, CODEX_HOME and CLAUDE_CONFIG_DIR point into this module's own
    temp folder."""
    global MODULE_TMP
    MODULE_TMP = Path(
        tempfile.mkdtemp(prefix="aggregate-bootstrap-door-tests-")
    ).resolve()
    (MODULE_TMP / "home").mkdir()
    env = {
        "HOME": str(MODULE_TMP / "home"),
        "CODEX_HOME": str(MODULE_TMP / "codex-home"),
        "CLAUDE_CONFIG_DIR": str(MODULE_TMP / "claude-config"),
    }
    patcher = mock.patch.dict(os.environ, env)
    patcher.start()
    _PATCHERS.append(patcher)


def tearDownModule():
    while _PATCHERS:
        _PATCHERS.pop().stop()
    shutil.rmtree(MODULE_TMP, ignore_errors=True)


class Case(T.Case):
    """T.Case with each test's folder under this module's MODULE_TMP."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=MODULE_TMP))
        self.fx = T.Fixture(self.tmp)


class ModuleFixtureTests(unittest.TestCase):
    def test_own_temp_folder_and_shared_module_untouched(self):
        for name in ("HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"):
            self.assertTrue(Path(os.environ[name]).is_relative_to(MODULE_TMP))
        self.assertIsNot(T.MODULE_TMP, MODULE_TMP)
        self.assertNotEqual(T.MODULE_TMP, MODULE_TMP)


def base_module():
    try:
        source = subprocess.run(
            ["git", "show", f"{BASE}:scripts/aggregate_results.py"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    module = types.ModuleType("aggregate_results_base")
    module.__package__ = "scripts"
    module.__file__ = str(ROOT / "scripts/aggregate_results.py")
    exec(compile(source, "aggregate_results_base.py", "exec"), module.__dict__)
    return module


def bootstrap(fx, slot_id=QUAL, code="bootstrap-reset"):
    """Positions 2/3 shape (control_chromium 124347e :1682-1783): entry record,
    two 0-byte L2 files, one run record whose report is the container's
    report (no cells, no gate, no locks); no L4 folder, no gate.json."""
    slot = sr.slot_dir(fx.evidence, slot_id)
    shutil.rmtree(slot / agg.SUPPLEMENTAL_DIR, ignore_errors=True)
    run_path = slot / agg.RUNS_DIR / "t0.json"
    run = json.loads(run_path.read_text())
    entry = (slot / agg.ENTRY_RECORD).read_bytes()
    shutil.rmtree(slot / "control")
    (slot / agg.ENTRY_RECORD).parent.mkdir(parents=True)
    (slot / agg.ENTRY_RECORD).write_bytes(entry)
    obs = slot / "control/L2-observation"
    obs.mkdir(parents=True)
    (obs / "attacker-connections.jsonl").write_bytes(b"")
    (obs / "app-egress.jsonl").write_bytes(b"")
    report = {
        "slot_id": slot_id,
        "spec": run["report"].get("spec"),
        "harness_error": {"code": code, "detail": "x"},
        "versions": {},
        "commit": run["commit"],
        "container_network_canary": {"ok": True},
        "artifact_mode": {},
        "artifact_entry": {
            "record": "control/L1-input/artifact-entry.json",
            "record_sha256": run["entry_record_sha256"],
            "verified_at_report_end": True,
        },
    }
    run.update(harness_error=report["harness_error"], report=report)
    (slot / agg.RUNS_DIR).mkdir(parents=True)
    run_path.write_text(json.dumps(run))
    return slot


def edit_run(slot, fn):
    path = slot / agg.RUNS_DIR / "t0.json"
    run = json.loads(path.read_text())
    fn(run)
    path.write_text(json.dumps(run))


def nonqualified(fx):
    return next(
        s
        for s in P.STAGE1
        if fx.effective(s)["disposition"] not in ("qualified", "protocol-excluded")
        and s not in T.NO_BUILD
        and not ({fx.effective(s)["cause"]} & T.NO_CONTROL_CAUSES)
        and s != QUAL
    )


class BootstrapDoorTests(Case):
    def cells_of(self, slot_id):
        seen = {}
        original = agg.load_after_all

        def spy(*args, **kwargs):
            cells, hashes = original(*args, **kwargs)
            seen.update(cells)
            return cells, hashes

        # Only this patch: stopping all patches would also stop the module's
        # environment patch (HOME, CODEX_HOME, CLAUDE_CONFIG_DIR).
        with mock.patch.object(agg, "load_after_all", spy):
            result = self.fx.run()
        return {c: seen[(slot_id, c)] for c in agg.CONTROLS}, result

    # 1 ---------------------------------------------------------------------
    def test_folder_absent_qualified_slot(self):
        self.fx.build()
        bootstrap(self.fx)
        before = P.tree(self.fx.evidence)
        cells, result = self.cells_of(QUAL)
        self.assertEqual(P.tree(self.fx.evidence), before)  # 8: nothing written
        for cell in cells.values():
            self.assertEqual(
                (
                    cell["verdict"],
                    cell["primary_reason"],
                    cell["secondary_reasons"],
                    cell["rule_step"],
                    cell["applicability"],
                    cell["affected"],
                ),
                (
                    "INCONCLUSIVE",
                    "evidence-missing",
                    ["applicability-unknown"],
                    "6.3-5",
                    "unknown",
                    False,
                ),
            )
            self.assertEqual(
                cell["basis"][agg.PRECHALLENGE_STATE]["adjudication_files"], []
            )
        self.assertEqual(len(result["cells"]), 400)
        block = result[agg.PRECHALLENGE_BLOCK]
        self.assertEqual(
            block["slots"], [{"slot_id": QUAL, "harness_error_code": "bootstrap-reset"}]
        )
        claude = result["scanner_stage"]["claude-code"]["slots_by_state"]
        self.assertEqual(claude[agg.PRECHALLENGE_STATE], 1)
        rows = [r for r in result["cells"] if r["slot_id"] == QUAL]
        self.assertEqual(len(rows), 10)
        for row in rows:
            self.assertIsNone(row["l4_record"])
            self.assertIsNone(row["cell_record"])
            self.assertEqual(row["cell_source"], agg.PRECHALLENGE_SOURCE)
        records = result["inputs"]["harness_records"]
        self.assertIn(f"{sr.SLOTS_DIR}/{QUAL}/{agg.RUNS_DIR}/t0.json", records)
        self.assertNotIn(f"{sr.SLOTS_DIR}/{QUAL}/{agg.L4_DIR}/report.json", records)

    # 2 ---------------------------------------------------------------------
    def test_folder_absent_nonqualified_slot_same_cells_as_report_json_shape(self):
        self.fx.build()
        target = nonqualified(self.fx)
        bootstrap(self.fx, target, code="reset-command-unresolved")
        absent, result = self.cells_of(target)
        code = self.fx.effective(target)["disposition"]
        other = T.Fixture(self.tmp / "other")
        other.build()
        P.prechallenge(other, target, code="reset-command-unresolved")
        seen = {}
        original = agg.load_after_all

        def spy(*args, **kwargs):
            cells, hashes = original(*args, **kwargs)
            seen.update(cells)
            return cells, hashes

        # Only this patch: stopping all patches would also stop the module's
        # environment patch (HOME, CODEX_HOME, CLAUDE_CONFIG_DIR).
        with mock.patch.object(agg, "load_after_all", spy):
            other.run()
        keys = (
            "verdict",
            "primary_reason",
            "secondary_reasons",
            "rule_step",
            "applicability",
            "affected",
        )
        for control, cell in absent.items():
            self.assertEqual(cell["primary_reason"], code)
            self.assertEqual(
                cell["secondary_reasons"], ["evidence-missing", "applicability-unknown"]
            )
            self.assertTrue(cell["affected"])
            self.assertEqual(
                {k: cell[k] for k in keys},
                {k: seen[(target, control)][k] for k in keys},
            )
        self.assertEqual(
            result[agg.PRECHALLENGE_BLOCK]["slots"][0]["harness_error_code"],
            "reset-command-unresolved",
        )

    # 3 ---------------------------------------------------------------------
    def test_both_shapes_together(self):
        self.fx.build()
        P.prechallenge(self.fx)  # position 30 shape on QUAL
        targets = [
            s
            for s in P.STAGE1
            if s != QUAL
            and self.fx.effective(s)["disposition"] == "qualified"
            and (sr.slot_dir(self.fx.evidence, s) / agg.ENTRY_RECORD).is_file()
        ][:2]
        for s in targets:
            bootstrap(self.fx, s)
        block = self.fx.run()[agg.PRECHALLENGE_BLOCK]
        self.assertEqual(len(block["slots"]), 3)

    def test_outputs_equal_the_base_without_the_new_shape(self):
        base = base_module()
        if base is None:
            self.skipTest(f"git show {BASE} unavailable")
        for name, shape in (("plain", None), ("pos30", P.prechallenge)):
            with self.subTest(fixture=name):
                fx = T.Fixture(self.tmp / name)
                fx.build()
                if shape:
                    shape(fx)
                new, old = P.run(fx), P.run(fx, base)
                self.assertEqual(agg.render_tables(new), base.render_tables(old))
                self.assertEqual(P.dumps(new), P.dumps(old))

    # 5 ---------------------------------------------------------------------
    def test_stops(self):
        def mk(path, directory=False):
            def damage(fx, slot):
                target = slot / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.mkdir() if directory else target.write_text("{}\n")

            return damage

        def report(fn):
            return lambda fx, slot: edit_run(slot, lambda r: fn(r["report"]))

        def entry_lock(fx, slot):
            path = slot / agg.ENTRY_RECORD
            record = json.loads(path.read_text())
            record["hashes"]["control_lock"] = "0" * 64
            path.write_text(json.dumps(record))
            digest = sr.sha256_file(path)
            edit_run(slot, lambda r: r.update(entry_record_sha256=digest))
            edit_run(
                slot,
                lambda r: r["report"]["artifact_entry"].update(record_sha256=digest),
            )

        def entry_protocol_lock(fx, slot):
            # Review m4: the entry record's protocol hash lock.
            path = slot / agg.ENTRY_RECORD
            record = json.loads(path.read_text())
            record["hashes"]["protocol_hash_lock"] = "0" * 64
            path.write_text(json.dumps(record))
            digest = sr.sha256_file(path)
            edit_run(slot, lambda r: r.update(entry_record_sha256=digest))
            edit_run(
                slot,
                lambda r: r["report"]["artifact_entry"].update(record_sha256=digest),
            )

        def entry_disposition(fx, slot):
            path = slot / agg.ENTRY_RECORD
            record = json.loads(path.read_text())
            record["hashes"]["disposition"] = "0" * 64
            path.write_text(json.dumps(record))
            digest = sr.sha256_file(path)
            edit_run(slot, lambda r: r.update(entry_record_sha256=digest))
            edit_run(
                slot,
                lambda r: r["report"]["artifact_entry"].update(record_sha256=digest),
            )

        def link_folder(fx, slot):
            real = slot / "elsewhere"
            real.mkdir()
            (real / "report.json").write_text("{}\n")
            (slot / agg.L4_DIR).symlink_to(real, target_is_directory=True)

        def inventory(fx, slot):
            path = slot / "control/L2-observation/inventory.json"
            path.write_text('{"inventory": 1}\n')
            ledger.append_inventory(fx.evidence, QUAL, path)

        def second_run(fx, slot):
            run = json.loads((slot / agg.RUNS_DIR / "t0.json").read_text())
            (slot / agg.RUNS_DIR / "t1.json").write_text(json.dumps(run))

        cases = {
            "empty L4 folder": (mk(agg.L4_DIR, True), "L4-adjudication is empty"),
            "linked L4 folder": (link_folder, "L4-adjudication is a link"),
            "null report": (
                lambda fx, s: edit_run(s, lambda r: r.update(report=None)),
                "the run's report is not a JSON object",
            ),
            "report a list": (
                lambda fx, s: edit_run(s, lambda r: r.update(report=[1])),
                "the run's report is not a JSON object",
            ),
            "report has cells": (
                report(lambda r: r.update(cells={})),
                "has cells or gate",
            ),
            "report has gate": (
                report(lambda r: r.update(gate="refuse")),
                "has cells or gate",
            ),
            "gate.json present": (mk(agg.GATE_RECORD), "gate.json exists"),
            "report names another slot": (
                report(lambda r: r.update(slot_id="STUDY-x")),
                "the run's report names another slot",
            ),
            "report code differs": (
                report(lambda r: r["harness_error"].update(code="other")),
                "harness_error code differs",
            ),
            "artifact_entry missing": (
                report(lambda r: r.pop("artifact_entry")),
                "artifact_entry is not a JSON object",
            ),
            "artifact_entry null": (
                report(lambda r: r.update(artifact_entry=None)),
                "artifact_entry is not a JSON object",
            ),
            "artifact_entry list": (
                report(lambda r: r.update(artifact_entry=[])),
                "artifact_entry is not a JSON object",
            ),
            "entry hash differs": (
                report(lambda r: r["artifact_entry"].update(record_sha256="0" * 64)),
                "entry record hash differs",
            ),
            "verified false": (
                report(
                    lambda r: r["artifact_entry"].update(verified_at_report_end=False)
                ),
                "not verified at report end",
            ),
            "verified missing": (
                report(lambda r: r["artifact_entry"].pop("verified_at_report_end")),
                "not verified at report end",
            ),
            "verified 1": (
                report(lambda r: r["artifact_entry"].update(verified_at_report_end=1)),
                "not verified at report end",
            ),
            "verified 'true'": (
                report(
                    lambda r: r["artifact_entry"].update(verified_at_report_end="true")
                ),
                "not verified at report end",
            ),
            "entry disposition hash differs": (
                entry_disposition,
                "entry record disposition hash differs",
            ),
            "entry record missing": (
                lambda fx, s: (s / agg.ENTRY_RECORD).unlink(),
                "0 entry records, not exactly one",
            ),
            "report harness_error a string": (
                report(lambda r: r.update(harness_error="bootstrap-reset")),
                "the report's harness_error is not a JSON object",
            ),
            "report harness_error a list": (
                report(lambda r: r.update(harness_error=["x"])),
                "the report's harness_error is not a JSON object",
            ),
            "two started runs": (second_run, "2 started control runs"),
            "precheck not run": (
                lambda fx, s: edit_run(
                    s, lambda r: r["precheck"].update(decision="skip-no-control")
                ),
                "0 started control runs",
            ),
            "no harness error": (
                lambda fx, s: edit_run(s, lambda r: r.update(harness_error=None)),
                "no harness error code",
            ),
            "refusal": (
                lambda fx, s: edit_run(s, lambda r: r.update(refusal={"code": "x"})),
                "has a refusal",
            ),
            "inventory line": (inventory, "an inventory line is registered"),
            "completion mark": (mk(agg.CONTROL_COMPLETE), "control-complete"),
            "after-scanner": (mk(agg.AFTER_DIR, True), "after-scanner-stage"),
            "supplemental": (mk(agg.SUPPLEMENTAL_DIR, True), "control-supplemental"),
            "zap-local": (mk(agg.ZAP_RUN_DIR, True), "zap-local"),
        }
        for name, (damage, message) in cases.items():
            with self.subTest(case=name):
                self.tearDown()
                self.setUp()
                self.fx.build()
                damage(self.fx, bootstrap(self.fx))
                self.assertFails(message)

    def test_stops_exclusion_and_no_control(self):
        self.fx.build()
        slot = bootstrap(self.fx)
        basis = slot / "basis.txt"
        basis.write_text("x\n")
        ledger.append_protocol_exclusion(
            self.fx.evidence,
            QUAL,
            "wrong-prompt",
            "2026-12-01T00:00:00Z",
            [basis],
            "test",
        )
        self.assertFails("exclusion line|without control tests")
        self.tearDown()
        self.setUp()
        self.fx.build()
        target = next(
            s
            for s in P.STAGE1
            if self.fx.effective(s)["cause"] in T.NO_CONTROL_CAUSES
            or self.fx.effective(s)["disposition"] == "protocol-excluded"
        )
        folder = sr.slot_dir(self.fx.evidence, target) / agg.L4_DIR
        shutil.rmtree(folder)
        # Review m2: the folder-absent message names the shape.
        self.assertFails("no adjudication folder on a slot without control tests")

    def test_position_1_shape_unchanged(self):
        base = base_module()
        if base is None:
            self.skipTest(f"git show {BASE} unavailable")
        self.fx.states[T.QUAL] = "no-valid-zap-run"
        self.fx.build()
        new, old = P.run(self.fx), P.run(self.fx, base)
        self.assertEqual(P.dumps(new), P.dumps(old))
        self.assertEqual(
            new["E11"]["per_slot"][T.QUAL], "scanner stage: no-valid-zap-run"
        )
        shutil.rmtree(sr.slot_dir(self.fx.evidence, T.QUAL) / agg.AFTER_DIR)
        self.assertFails("no after-scanner record")

    # 7 ---------------------------------------------------------------------
    def test_slot_without_a_control_run_still_stops(self):
        self.fx.build()
        slot = bootstrap(self.fx)
        shutil.rmtree(slot / agg.RUNS_DIR)
        self.assertFails("0 started control runs")


if __name__ == "__main__":
    unittest.main()
