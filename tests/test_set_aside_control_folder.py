"""
Confirmation only: no harness or aggregation code changes.

Each stage's existing test classes run again here with that folder in every
slot folder they build (a copy of the slot's ``control/`` when it has one,
plus an old host run record and an old harness-error line):

- control run (``control_harness`` container side, ``control_chromium`` host
  mounts and record hashes);
- ZAP order gate (``control_order``, ``zap_local`` artifact mode gate);
- supplementary reproduction (``control_supplemental`` host and container);
- cells after the scanner stage (``control_after_scanner``);
- aggregation (``aggregate_results``).

Fakes and synthetic records only, as in the classes reused; no container.
"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_chromium
from scripts import slot_records as sr
from tests import test_aggregate_results as t_agg
from tests import test_control_after_scanner as t_after
from tests import test_control_harness as t_harness
from tests import test_control_run_invalidation as t_cri
from tests import test_control_supplemental as t_supp

SET_ASIDE = "control.set-aside.invalidated-1"
MADE = []  # every set-aside folder made (checked by InjectionTests)


def make_set_aside(slot_dir):
    """The old control folder of an invalidated run, beside the new one."""
    slot_dir = Path(slot_dir)
    target = slot_dir / SET_ASIDE
    if target.exists():
        return target
    control = slot_dir / "control"
    if control.is_dir():
        shutil.copytree(control, target)
    MADE.append(target)
    runs = target / "artifact-runs"
    runs.mkdir(parents=True, exist_ok=True)
    (runs / "old.json").write_text(
        json.dumps(
            {
                "slot_id": slot_dir.name,
                "token": "old",
                "refusal": None,
                "harness_error": {"code": "container-timeout", "detail": "21600"},
                "report": None,
            }
        )
    )
    errors = target / "L2-observation" / "harness-errors.jsonl"
    errors.parent.mkdir(parents=True, exist_ok=True)
    with open(errors, "a") as handle:
        handle.write(json.dumps({"slot_id": slot_dir.name, "old": True}) + "\n")
    return target


class SetAsideInSlots:
    """Mixin: every slot folder the reused class builds gets the folder."""

    def setUp(self):
        # SignatureFileTests reads IS542_PLAYWRIGHT_CORE, which another test
        # module sets with setdefault (an order dependency of that class alone).
        core = tempfile.TemporaryDirectory()
        self.addCleanup(core.cleanup)
        patcher = mock.patch.dict(
            "os.environ", {"IS542_PLAYWRIGHT_CORE": core.name}, clear=False
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        for module in (t_supp, t_after):
            original = module.make_slot

            def make_slot(root, *args, _original=original, **kwargs):
                made = _original(root, *args, **kwargs)
                make_set_aside(made[0])
                return made

            patcher = mock.patch.object(module, "make_slot", make_slot)
            patcher.start()
            self.addCleanup(patcher.stop)
        original_controls = t_agg.Fixture.write_controls

        def write_controls(fixture, slot_id):
            original_controls(fixture, slot_id)
            folder = sr.slot_dir(fixture.evidence, slot_id)
            if (folder / "control").is_dir():
                t_cri.register_set_aside(
                    fixture.evidence, slot_id, make_set_aside(folder)
                )

        patcher = mock.patch.object(t_agg.Fixture, "write_controls", write_controls)
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()

    def slot(self, slot_id="FIXTURE-host-1", controls=None):
        """Harness-based classes: the folder exists before the run starts."""
        made = super().slot(slot_id, controls)
        make_set_aside(Path(made.slot_dir))
        return made


def _with_set_aside(base):
    return type(f"SetAside{base.__name__}", (SetAsideInSlots, base), {})


# Control run (container side).
SetAsideRunRuleTests = _with_set_aside(t_harness.RunRuleTests)
SetAsideInventoryTests = _with_set_aside(t_harness.InventoryTests)
SetAsideSystematicTests = _with_set_aside(t_harness.SystematicTests)
SetAsideGateAndOrderTests = _with_set_aside(t_harness.GateAndOrderTests)
# ZAP order gate.
SetAsideCompletionMarkTests = _with_set_aside(t_supp.CompletionMarkTests)
SetAsideZapOrderTests = _with_set_aside(t_supp.ZapOrderTests)
SetAsideSupplementalOrderTests = _with_set_aside(t_supp.SupplementalOrderTests)
# Supplementary reproduction.
SetAsideHostRefusalTests = _with_set_aside(t_supp.HostRefusalTests)
SetAsideSupplementalSlotTests = _with_set_aside(t_supp.SupplementalSlotTests)
SetAsideSignatureFileTests = _with_set_aside(t_supp.SignatureFileTests)
SetAsideRerunTests = _with_set_aside(t_supp.RerunTests)
SetAsideCrossFileRerunTests = _with_set_aside(t_supp.CrossFileRerunTests)
# Cells after the scanner stage.
SetAsideStateTests = _with_set_aside(t_after.StateTests)
SetAsideRerunChoiceTests = _with_set_aside(t_after.RerunChoiceTests)
SetAsideNotFinishedFixTests = _with_set_aside(t_after.NotFinishedFixTests)
SetAsideFinishedLinesKeptTests = _with_set_aside(t_after.FinishedLinesKeptTests)
SetAsideScannerRouteTests = _with_set_aside(t_after.ScannerRouteTests)
# Aggregation.
SetAsideHappyPathTests = _with_set_aside(t_agg.HappyPathTests)
SetAsideAfterScannerStateTests = _with_set_aside(t_agg.AfterScannerStateTests)
SetAsideSupplementalRerunTests = _with_set_aside(t_agg.SupplementalRerunTests)
SetAsideFinishedAttemptPairTests = _with_set_aside(t_agg.FinishedAttemptPairTests)


class InjectionTests(unittest.TestCase):
    """One test per stage, run here: it passes and a set-aside folder was
    really in its slot folder (the reuse above is not a no-op)."""

    STAGES = {
        "control run": (SetAsideRunRuleTests, None),
        "ZAP order gate": (
            SetAsideZapOrderTests,
            "test_finished_control_run_passes_the_gate",
        ),
        "supplementary reproduction": (SetAsideSupplementalSlotTests, None),
        "cells after the scanner stage": (SetAsideStateTests, None),
        "aggregation": (
            SetAsideHappyPathTests,
            "test_every_disposition_and_verdict_is_counted",
        ),
    }

    def test_each_stage_runs_with_the_folder(self):
        loader = unittest.TestLoader()
        for stage, (cls, name) in self.STAGES.items():
            with self.subTest(stage=stage):
                suite = (
                    unittest.TestSuite([cls(name)])
                    if name
                    else loader.loadTestsFromTestCase(cls)
                )
                before = len(MADE)
                result = unittest.TestResult()
                suite.run(result)
                self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
                self.assertGreater(len(MADE), before)


class HostSideTests(unittest.TestCase):
    """Control run host side: the folder is mounted read-only and hashed as a
    slot record, so the container cannot change it."""

    def test_mounted_read_only_and_hashed(self):
        with tempfile.TemporaryDirectory() as root:
            slot = Path(root) / "CAL-X"
            (slot / "control").mkdir(parents=True)
            (slot / "run.json").write_text("x")
            make_set_aside(slot)
            mounts = control_chromium.slot_mounts(slot, "CAL-X")
            modes = {Path(m[0]).name: m[2] for m in mounts[1:]}
            self.assertEqual(modes[SET_ASIDE], "ro")
            hashes = control_chromium.slot_record_hashes(slot)
            self.assertIn(f"{SET_ASIDE}/artifact-runs/old.json", hashes)

    def test_new_control_folder_is_free(self):
        with tempfile.TemporaryDirectory() as root:
            slot = Path(root) / "CAL-X"
            (slot / "control" / "artifact-runs").mkdir(parents=True)
            make_set_aside(slot)
            self.assertIsNone(control_chromium.control_folder_taken(slot))


if __name__ == "__main__":
    unittest.main()
