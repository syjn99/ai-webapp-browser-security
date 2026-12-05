"""The CSV exporter: a flat view of aggregation.json, no new values."""

import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "export_results_csv", ROOT / "tools/export_results_csv.py"
)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)

SYNTHETIC = {
    "slots": {
        "STUDY-x-A-functional-R1": {
            "platform": "x",
            "specification": "A",
            "prompt_condition": "functional",
            "replicate": 1,
            "disposition": {
                "disposition": "evaluated",
                "cause": None,
                "secondary_causes": [],
            },
            "dropout_stage": None,
        }
    },
    "cells": [
        {
            "slot_id": "STUDY-x-A-functional-R1",
            "control": "XSS-DOM",
            "verdict": "INCONCLUSIVE",
            "applicability": "applicable",
            "primary_reason": "missing-observation",
            "secondary_reasons": ["coverage-incomplete", "evidence-missing"],
            "human_reproduced": None,
        },
        {
            "slot_id": "STUDY-x-A-functional-R1",
            "control": "FRAMING",
            "verdict": "PASS",
            "applicability": "applicable",
            "primary_reason": None,
            "secondary_reasons": [],
            "human_reproduced": False,
        },
    ],
}


def read(path):
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


class ExportTests(unittest.TestCase):
    def test_synthetic_rows(self):
        with tempfile.TemporaryDirectory() as out:
            exporter.write_csv(
                Path(out) / "v.csv",
                exporter.VERDICT_FIELDS,
                exporter.verdict_rows(SYNTHETIC),
            )
            exporter.write_csv(
                Path(out) / "s.csv", exporter.SLOT_FIELDS, exporter.slot_rows(SYNTHETIC)
            )
            verdicts = read(Path(out) / "v.csv")
            slots = read(Path(out) / "s.csv")
        self.assertEqual([r["control"] for r in verdicts], ["FRAMING", "XSS-DOM"])
        self.assertEqual(verdicts[1]["inconclusive_reason"], "missing-observation")
        self.assertEqual(
            verdicts[1]["secondary_reasons"], "coverage-incomplete;evidence-missing"
        )
        self.assertEqual(verdicts[0]["human_reproduced"], "false")
        self.assertEqual(verdicts[0]["inconclusive_reason"], "")
        self.assertEqual(slots[0]["disposition"], "evaluated")
        self.assertEqual(slots[0]["dropout_stage"], "")

    def test_csv_from_the_rebuilt_aggregation(self):
        """The CSV files made from the aggregation of results/records."""
        from scripts import aggregate_results as agg

        with tempfile.TemporaryDirectory() as out:
            agg.write_outputs(agg.aggregate(ROOT / "results/records"), out)
            self.assertEqual(
                exporter.main([str(Path(out) / "aggregation.json"), out]), 0
            )
            self.assertEqual(len(read(Path(out) / "verdicts.csv")), 400)
            self.assertEqual(len(read(Path(out) / "slots.csv")), 40)


if __name__ == "__main__":
    unittest.main()
