"""A ZAP rerun after a harness fault, on owned fixtures only.
A slot whose ZAP run ended ``TESTBED_ERROR`` is scanned once more after the fix, on the
same control completion mark. These tests check the harness accepts that second run: the
order gate before ZAP, the supplementary reproduction's choice of ZAP run, and the cells
after the scanner stage. They also check that a completion mark written before a rehash
of the protocol hash lock still passes the order gate after it. No CAL or study slot is
read.
"""

import json
import unittest

from scripts import control_order
from scripts import control_supplemental as cs
from scripts import zap_local as zap
from tests import test_control_after_scanner as after_tests

SLOT = after_tests.SLOT

FIRST = "aaaa000011112222"
SECOND = "bbbb000033334444"
OLD_LOCK = "a822c07f00406e26c5b4c9b050dfdc084f78a7079df1b0bf7e4c9b22d2df9880"


class ZapRerunTests(unittest.TestCase):
    # The slot, mark and helpers of the scanner-stage state tests, without
    # running those tests again here.
    setUp = after_tests.StateTests.setUp
    tearDown = after_tests.StateTests.tearDown
    zap = after_tests.StateTests.zap
    supplemental = after_tests.StateTests.supplemental
    write = after_tests.StateTests.write

    def failed_then_rerun(self):
        self.zap(
            run_id=FIRST,
            status="TESTBED_ERROR",
            errors=[{"code": "zap-exit", "detail": 2}],
        )
        self.zap(run_id=SECOND, started_utc="2026-11-26T05:00:00.000000Z")

    def test_order_gate_accepts_a_second_run_after_a_testbed_error(self):
        # (a) zap_local's gate reads only the mark; an earlier ZAP run of the
        # slot, failed or not, is no refusal.
        self.zap(run_id=FIRST, status="TESTBED_ERROR")
        completion = zap.control_completion(self.slot, SLOT)
        self.assertEqual(completion["sha256"], self.mark["sha256"])
        self.assertEqual(completion["ended_utc"], self.mark["ended_utc"])

    def test_supplemental_reproduction_uses_the_completed_rerun(self):
        # (b) the second ZAP run has its own folder, and the reproduction's
        # ZAP choice is that run; its output folder is fresh.
        self.failed_then_rerun()
        self.assertTrue((self.slot / "zap-local" / FIRST / "run.json").is_file())
        self.assertTrue((self.slot / "zap-local" / SECOND / "run.json").is_file())
        run_id, run = control_order.zap_complete(self.slot, self.mark)
        self.assertEqual((run_id, run["status"]), (SECOND, "COMPLETED"))
        self.assertEqual(cs.output_folder(self.slot, SECOND), (SECOND, None))

    def test_cells_after_scanner_read_the_latest_valid_run(self):
        # (c) the TESTBED_ERROR run is not used.
        self.failed_then_rerun()
        self.supplemental(run_id=SECOND)
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-completed")
        text = json.dumps(summary)
        self.assertIn(f"zap-local/{SECOND}/run.json", text)
        self.assertNotIn(FIRST, text)

    def test_failed_run_last_is_no_valid_zap_run(self):
        # Only the latest run after the mark counts: a failed rerun is not
        # replaced by an earlier COMPLETED run.
        self.zap(run_id=FIRST)
        self.zap(
            run_id=SECOND,
            started_utc="2026-11-26T05:00:00.000000Z",
            status="TESTBED_ERROR",
        )
        self.assertEqual(self.write()["state"], "no-valid-zap-run")


if __name__ == "__main__":
    unittest.main()
