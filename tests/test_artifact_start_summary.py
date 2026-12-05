"""Per-condition counts of starts that used the widened stop and readiness rules
."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts import artifact_start_summary as summary


def start(exited=None, code=None, inside=True, ready=True, **extra):
    record = {"ready": ready, "socket_in_start_session": inside if ready else None}
    record["start_exited_before_stop"] = exited if ready else None
    record["start_exit_code_at_stop"] = code if ready else None
    record.update(extra)
    return record


def write_slot(root, slot_id, platform, starts, verdict="ELIGIBLE", s3=True):
    slot = Path(root) / slot_id
    slot.mkdir()
    if platform is not None:
        (slot / "run.json").write_text(json.dumps({"platform": platform}))
    record = {"slot_id": slot_id, "s3": None}
    if s3:
        record["s3"] = {
            "verdict": verdict,
            "counts": {"PASS": 8, "FAIL": 0, "HARNESS_ERROR": 0},
            "scenarios": [],
            "adapter": {"starts": starts},
        }
    (slot / summary.ADAPTER_NAME).write_text(
        json.dumps({"slot_id": slot_id, "s3": None}) + "\n" + json.dumps(record) + "\n"
    )
    return slot


class StartSummaryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="start-summary-"))

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_two_counts_union_and_exclusions(self):
        # detached: both; nohup shape: first only; decoy: second only;
        # foreground: neither; server that died with exit 1: first, not 0.
        write_slot(self.root, "S-DET", "lovable", [start(True, 0, inside=False)] * 2)
        write_slot(self.root, "S-FG", "lovable", [start(False)])
        write_slot(self.root, "S-NOHUP", "codex-cli", [start(True, 0)])
        write_slot(self.root, "S-DECOY", "codex-cli", [start(False, inside=False)])
        write_slot(
            self.root,
            "S-DIED",
            "claude-code",
            [start(True, 1), start(ready=False)],
            verdict="INELIGIBLE",
        )
        write_slot(self.root, "S-OLD", "bolt", [{"ready": True, "exit_code": None}])
        write_slot(self.root, "S-NULL", "v0", [], s3=False)
        write_slot(self.root, "S-NOSTART", "v0", [])
        write_slot(self.root, "S-NOREADY", "v0", [start(ready=False)])
        write_slot(self.root, "S-NORUN", None, [start(False)])
        (self.root / "S-EMPTY").mkdir()
        (self.root / "S-EMPTY" / "run.json").write_text("{}")

        out = summary.summarize([self.root])
        c = out["conditions"]
        self.assertEqual(list(c)[:5], list(summary.CONDITIONS))
        self.assertEqual(out["note"], summary.NOTE)

        def ids(block):
            return [r["slot_id"] for r in block["results"]]

        lovable = c["lovable"]
        self.assertEqual(lovable["slots_with_ready_start"], 2)
        self.assertEqual(ids(lovable["start_exited_before_stop"]), ["S-DET"])
        self.assertEqual(ids(lovable["socket_outside_start_session"]), ["S-DET"])
        self.assertEqual(lovable["either"]["slots"], 1)
        codex = c["codex-cli"]
        self.assertEqual(ids(codex["start_exited_before_stop"]), ["S-NOHUP"])
        self.assertEqual(codex["start_exited_before_stop"]["exit_code_0"], 1)
        self.assertEqual(ids(codex["socket_outside_start_session"]), ["S-DECOY"])
        self.assertEqual(ids(codex["either"]), ["S-DECOY", "S-NOHUP"])
        claude = c["claude-code"]["start_exited_before_stop"]
        self.assertEqual((claude["exit_code_0"], claude["exit_code_not_0"]), (0, 1))
        self.assertEqual(claude["results"][0]["verdict"], "INELIGIBLE")
        self.assertEqual(c["bolt"]["not_recorded"], ["S-OLD"])
        self.assertEqual(c["bolt"]["either"]["slots"], 0)  # never counted as 0-hit
        excluded = {k: v["ids"] for k, v in out["excluded"].items()}
        self.assertEqual(
            excluded,
            {
                "no-run-record": ["S-NORUN"],
                "no-adapter-record": ["S-EMPTY"],
                "s3-null": ["S-NULL"],
                "no-start-records": ["S-NOSTART"],
                "no-ready-start": ["S-NOREADY"],
            },
        )
        row = c["lovable"]["rows"][0]
        self.assertIn("starts_exit_zero_before_ready", row)


if __name__ == "__main__":
    unittest.main()
