"""
notes/pos30-no-path-design.md section 8): a slot whose one container control
run ended in a harness error before the first case counts ten INCONCLUSIVE
cells made by the aggregation from its records. Synthetic fixtures only
(tests.test_aggregate_results). The same file runs in the 40-slot checkout
(main) and in the stage-1 report checkout (49eb432); the stage-1 mode tests
run only where the stage-1 mode exists."""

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
from tests import test_aggregate_results as T

ROOT = Path(__file__).resolve().parents[1]
# The commit this checkout's change starts from: main, or the freeze merge
# commit of the stage-1 report checkout (it has no compare_stage_reports.py).
STAGE1_MODE = False
BASE_COMMIT = "49eb432" if STAGE1_MODE else "c69db8d"
POS30 = "STUDY-claude-code-B-functional-R2"
REASONS = ("evidence-missing", "applicability-unknown")
STAGE1 = [
    s for s in T.SLOTS if T._PLATFORM[s] in ("lovable", "codex-cli", "claude-code")
]
STAGE2 = [s for s in T.SLOTS if s not in STAGE1]


# This module's own temporary folder. It never calls another module's fixtures and never
# sets T.MODULE_TMP.
MODULE_TMP = None
_PATCHERS = []


def setUpModule():
    """HOME, CODEX_HOME and CLAUDE_CONFIG_DIR point into this module's own
    temp folder (as test_aggregate_results does for itself)."""
    global MODULE_TMP
    MODULE_TMP = Path(
        tempfile.mkdtemp(prefix="aggregate-prechallenge-tests-")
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


def prechallenge(fx, slot_id=POS30, code="KeyError"):
    """The position 30 shape: entry record, gate record, one run record with a
    harness error, report.json only in L4; no cells, no after-scanner stage,
    no supplementary output, no completion mark."""
    slot = sr.slot_dir(fx.evidence, slot_id)
    shutil.rmtree(slot / agg.SUPPLEMENTAL_DIR, ignore_errors=True)
    control = slot / "control"
    keep = {agg.ENTRY_RECORD, agg.GATE_RECORD, agg.RUNS_DIR + "/t0.json"}
    for path in sorted(control.rglob("*"), reverse=True):
        if path.is_file() and path.relative_to(slot).as_posix() not in keep:
            path.unlink()
    for path in sorted(control.rglob("*"), reverse=True):
        if path.is_dir() and not any(path.iterdir()):
            path.rmdir()
    run_path = slot / agg.RUNS_DIR / "t0.json"
    record = json.loads(run_path.read_text())
    report = {k: v for k, v in record["report"].items() if k != "cells"}
    report["harness_error"] = {"code": code, "detail": ""}
    record.update(harness_error={"code": code, "detail": ""}, report=report)
    run_path.write_text(json.dumps(record))
    l4 = slot / agg.L4_DIR
    l4.mkdir(parents=True, exist_ok=True)
    (l4 / "report.json").write_text(json.dumps(report))
    return slot


def base_module():
    """aggregate_results.py as at BASE_COMMIT, or None."""
    try:
        source = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:scripts/aggregate_results.py"],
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


def tree(root):
    return {
        p.relative_to(root).as_posix(): sr.sha256_file(p)
        for p in sorted(Path(root).rglob("*"))
        if p.is_file()
    }


def run(fx, module=agg, **kwargs):
    return module.aggregate(fx.evidence, **kwargs)


def dumps(result):
    return json.dumps(result, sort_keys=True, ensure_ascii=False)


class PrechallengeTests(Case):
    def cells_of(self, slot_id=POS30):
        seen = {}
        original = agg.load_after_all

        def spy(*args, **kwargs):
            cells, hashes = original(*args, **kwargs)
            seen.update(cells)
            return cells, hashes

        with mock.patch.object(agg, "load_after_all", spy):
            result = self.fx.run()
        return {c: seen[(slot_id, c)] for c in agg.CONTROLS}, result

    def test_ten_cells_and_disclosure(self):
        self.fx.build()
        prechallenge(self.fx)
        d = self.fx.effective(POS30)
        before = tree(self.fx.evidence)
        cells, result = self.cells_of()
        self.assertEqual(tree(self.fx.evidence), before)  # nothing written
        reasons = list(REASONS)
        for control, cell in cells.items():
            self.assertEqual(cell["verdict"], "INCONCLUSIVE", control)
            self.assertEqual(cell["rule_step"], "6.3-5")
            self.assertEqual(cell["applicability"], "unknown")
            self.assertEqual(cell["source"], agg.PRECHALLENGE_SOURCE)
            if d["disposition"] == "qualified":
                self.assertEqual(
                    [cell["primary_reason"], *cell["secondary_reasons"]], reasons
                )
                self.assertFalse(cell["affected"])
            else:
                self.assertEqual(cell["primary_reason"], d["disposition"])
                self.assertEqual(cell["secondary_reasons"], reasons)
            self.assertEqual(
                cell["basis"][agg.PRECHALLENGE_STATE]["harness_error_code"],
                "KeyError",
            )
        claude = result["scanner_stage"]["claude-code"]["slots_by_state"]
        self.assertEqual(claude[agg.PRECHALLENGE_STATE], 1)
        self.assertEqual(sum(claude.values()), 8)
        block = result[agg.PRECHALLENGE_BLOCK]
        self.assertEqual(block["slots_by_condition"], {"claude-code": 1})
        self.assertEqual(block["reason_basis"], "analysis-plan")
        self.assertEqual(
            block["slots"], [{"slot_id": POS30, "harness_error_code": "KeyError"}]
        )
        self.assertEqual(sorted(block), ["reason_basis", "slots", "slots_by_condition"])
        # Review m3: the run records and report.json are in the input hashes.
        records = result["inputs"]["harness_records"]
        slot_rel = f"{sr.SLOTS_DIR}/{POS30}"
        self.assertIn(f"{slot_rel}/{agg.RUNS_DIR}/t0.json", records)
        self.assertIn(f"{slot_rel}/{agg.L4_DIR}/report.json", records)
        rows = [r for r in result["cells"] if r["slot_id"] == POS30]
        self.assertEqual(len(rows), 10)
        for row in rows:
            self.assertTrue(row["l4_record"].endswith("/L4-adjudication/report.json"))
            self.assertIsNone(row["cell_record"])
            self.assertEqual(row["cell_source"], agg.PRECHALLENGE_SOURCE)
        self.assertEqual(result["E11"]["per_slot"][POS30], agg.PRECHALLENGE_E11_LABEL)
        tables = agg.render_tables(result)
        self.assertIn(agg.PRECHALLENGE_STATE, tables)

    def test_non_qualified_slot_keeps_its_disposition_code_first(self):
        self.fx.build()
        target = None
        for s in STAGE1:
            runf = sr.slot_dir(self.fx.evidence, s) / agg.RUNS_DIR / "t0.json"
            d = self.fx.effective(s)
            if (
                s != POS30
                and d["disposition"] not in ("qualified", "protocol-excluded")
                and runf.is_file()
                and json.loads(runf.read_text()).get("entry_record_sha256")
            ):
                target = s
                break
        if target is None:
            self.skipTest("no non-qualified container-run slot in the fixture")
        prechallenge(self.fx, target)
        cells, _ = self.cells_of(target)
        code = self.fx.effective(target)["disposition"]
        for cell in cells.values():
            self.assertEqual(cell["primary_reason"], code)
            self.assertEqual(
                cell["secondary_reasons"],
                list(REASONS),
            )
            self.assertTrue(cell["affected"])

    def test_two_slots(self):
        self.fx.build()
        other = next(
            s
            for s in STAGE1
            if s != POS30
            and self.fx.effective(s)["disposition"] == "qualified"
            and T._PLATFORM[s] != "claude-code"
        )
        prechallenge(self.fx)
        prechallenge(self.fx, other, code="ValueError")
        block = self.fx.run()[agg.PRECHALLENGE_BLOCK]
        self.assertEqual(sum(block["slots_by_condition"].values()), 2)
        self.assertEqual(len(block["slots"]), 2)

    def test_without_such_a_slot_the_output_equals_the_base(self):
        base = base_module()
        if base is None:
            self.skipTest(f"git show {BASE_COMMIT} unavailable")
        self.fx.build()
        new, old = run(self.fx), run(self.fx, base)
        self.assertEqual(agg.render_tables(new), base.render_tables(old))
        self.assertEqual(dumps(new), dumps(old))
        self.assertNotIn(agg.PRECHALLENGE_BLOCK, new)

    def test_each_check_refuses(self):
        def edit_run(**changes):
            def damage(slot):
                path = slot / agg.RUNS_DIR / "t0.json"
                record = json.loads(path.read_text())
                record.update(changes)
                path.write_text(json.dumps(record))

            return damage

        def two_runs(slot):
            record = json.loads((slot / agg.RUNS_DIR / "t0.json").read_text())
            (slot / agg.RUNS_DIR / "t1.json").write_text(json.dumps(record))

        def make(rel, directory=False):
            def damage(slot):
                target = slot / rel
                if directory:
                    target.mkdir(parents=True)
                else:
                    target.write_text("{}\n")

            return damage

        def report_differs(slot):
            path = slot / agg.L4_DIR / "report.json"
            report = json.loads(path.read_text())
            report["extra"] = 1
            path.write_text(json.dumps(report))

        def commit(slot):
            path = slot / agg.RUNS_DIR / "t0.json"
            record = json.loads(path.read_text())
            record["commit"]["sha"] = "0" * 40
            path.write_text(json.dumps(record))

        def inventory(slot):
            path = slot / "control/L2-observation/inventory.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"inventory": 1}\n')
            ledger.append_inventory(self.fx.evidence, POS30, path)

        def no_entry(slot):
            (slot / agg.ENTRY_RECORD).unlink()

        def edit_report(value):
            def damage(slot):
                (slot / agg.L4_DIR / "report.json").write_text(json.dumps(value(slot)))

            return damage

        def other_slot(slot):
            # Review B1: report.json and the run's report name another slot.
            path = slot / agg.RUNS_DIR / "t0.json"
            record = json.loads(path.read_text())
            record["report"]["slot_id"] = STAGE1[0]
            path.write_text(json.dumps(record))
            (slot / agg.L4_DIR / "report.json").write_text(json.dumps(record["report"]))

        cases = {
            "2 started control runs, not one": two_runs,
            "0 started control runs, not one": edit_run(entry_record_sha256=None),
            "has no harness error code": edit_run(harness_error=None),
            "has a refusal": edit_run(refusal={"code": "x"}),
            "an inventory line is registered": inventory,
            f"has {agg.CONTROL_COMPLETE}": make(agg.CONTROL_COMPLETE),
            f"has {agg.AFTER_DIR}": make(agg.AFTER_DIR, True),
            f"has {agg.SUPPLEMENTAL_DIR}": make(agg.SUPPLEMENTAL_DIR, True),
            f"has {agg.ZAP_RUN_DIR}": make(agg.ZAP_RUN_DIR, True),
            "report.json differs from the run's report": report_differs,
            "entry record": no_entry,
            "report.json names another slot": other_slot,
            "report.json is not a JSON object": edit_report(lambda slot: [1]),
            "0 started control runs, not one (precheck)": edit_run(
                precheck={"decision": "skip-no-control"}
            ),
        }
        for message, damage in cases.items():
            with self.subTest(case=message):
                self.tearDown()
                self.setUp()
                self.fx.build()
                damage(prechallenge(self.fx))
                self.assertFails(message.split(" (")[0])

    def test_reasons_not_decided_stops(self):
        self.fx.build()
        prechallenge(self.fx)
        with mock.patch.object(agg, "PRECHALLENGE_REASONS", None):
            self.assertFails("cell reasons not decided")

    def test_reasons_follow_reason_pick(self):
        """
        reasons gives the made cells' primary and secondary reasons."""
        from scripts import control_cell as cc

        self.assertEqual(agg.PRECHALLENGE_REASONS, REASONS)
        criteria = {"harness_error_code": "KeyError"}
        for code in ("qualified", "functional-failure"):
            d = {"effective": {"disposition": code}}
            cell = agg._prechallenge_cell(POS30, "XSS-DOM", d, criteria)
            primary, secondary = cc._reason_pick(
                list(REASONS), code == "qualified", code
            )
            self.assertEqual(
                (cell["primary_reason"], cell["secondary_reasons"]),
                (primary, secondary),
                code,
            )

    def test_cell_verdict_differs_only_in_reasons(self):
        """
        not finished) gives primary applicability-unknown; the made cell
        differs from it only in the primary and secondary reasons."""
        from scripts import control_cell as cc

        for code in ("qualified", "functional-failure"):
            d = {"effective": {"disposition": code}}
            cell = agg._prechallenge_cell(POS30, "XSS-DOM", d, {})
            r = cc.cell_verdict(
                "XSS-DOM",
                {"disposition": code, "cause": None, "secondary_causes": []},
                elements=[],
                q_status={},
                inventory_complete=False,
            )
            if code == "qualified":
                self.assertEqual(r.primary_reason, "applicability-unknown")
            self.assertEqual(
                (r.verdict, r.rule_step, r.applicability, r.affected),
                (
                    cell["verdict"],
                    cell["rule_step"],
                    cell["applicability"],
                    cell["affected"],
                ),
                code,
            )
            self.assertNotEqual(
                (r.primary_reason, r.secondary_reasons),
                (cell["primary_reason"], cell["secondary_reasons"]),
            )

    def test_cells_pass_check_cell(self):
        """Internal."""
        for code, cause in (("qualified", None), ("functional-failure", "x")):
            d = {"effective": {"disposition": code}}
            cell = agg._prechallenge_cell(POS30, "XSS-DOM", d, {})
            agg.check_cell(
                "pos30",
                cell,
                {"disposition": code, "cause": cause, "secondary_causes": []},
            )

    def test_denominators(self):
        """Design 4: the slot stays in every denominator; its cells count as
        INCONCLUSIVE; pairs with it become non-comparable."""
        plain = T.Fixture(self.tmp / "plain")
        plain.build()
        before = plain.run()
        self.fx.build()
        prechallenge(self.fx)
        after = self.fx.run()
        for control in agg.CONTROLS:
            old = before["E22"]["controls"][control]
            new = after["E22"]["controls"][control]
            self.assertEqual(sum(new.values()), sum(old.values()), control)
            self.assertEqual(new["INCONCLUSIVE"], old["INCONCLUSIVE"] + 1, control)
            for table in ("E7", "E8"):
                o = before[table][control]["condition:claude-code"]["summary"]
                n = after[table][control]["condition:claude-code"]["summary"]
                self.assertEqual(
                    n["non_comparable"], o["non_comparable"] + 1, (table, control)
                )
        self.assertEqual(len(after["cells"]), 400)

    def test_slot_without_control_tests_refuses(self):
        self.fx.build()
        target = next(
            s
            for s in STAGE1
            if self.fx.effective(s)["cause"] in T.NO_CONTROL_CAUSES
            or self.fx.effective(s)["disposition"] == "protocol-excluded"
        )
        prechallenge(self.fx, target)
        self.assertFails("report.json only on a slot without control tests")

    def test_exclusion_line_refuses(self):
        self.fx.build()
        slot = prechallenge(self.fx)
        basis = slot / "basis.txt"
        basis.write_text("x\n")
        ledger.append_protocol_exclusion(
            self.fx.evidence,
            POS30,
            "wrong-prompt",
            "2026-12-01T00:00:00Z",
            [basis],
            "test",
        )
        self.assertFails("exclusion line|without control tests")

    def test_outside_the_door_refuses_as_before(self):
        cases = {
            "empty": "L4-adjudication is empty",
            "extra": "L4-adjudication holds",
            "no folder": "has cells or gate",
        }
        for case, message in cases.items():
            with self.subTest(case=case):
                self.tearDown()
                self.setUp()
                self.fx.build()
                l4 = prechallenge(self.fx) / agg.L4_DIR
                if case == "empty":
                    (l4 / "report.json").unlink()
                elif case == "no folder":
                    shutil.rmtree(l4)
                else:
                    (l4 / "XSS-DOM.json").write_text("{}\n")
                self.assertFails(message)


if __name__ == "__main__":
    unittest.main()
