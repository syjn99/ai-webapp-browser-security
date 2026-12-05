"""tools/excluded_platform_view.py on synthetic aggregations (temporary HOME).

The synthetic pair blocks are made by the aggregator's own
``scripts.aggregate_results.pair_tables``, so the filtered view can be checked
against the aggregator run on the kept slots alone. One test also reads the
real formal aggregation read only, when it is present on this machine."""

import copy
import hashlib
import itertools
import json
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import aggregate_results as agg_mod
from tools import excluded_platform_view as tool

PLATFORMS = agg_mod.PLATFORMS
CONTROLS = agg_mod.CONTROLS
VERDICTS = agg_mod.VERDICTS
DISPOSITIONS = (
    "build-failure",
    "functional-failure",
    "missing-observation",
    "prohibited-dependency",
    "protocol-excluded",
    "qualified",
)
ROOT = Path(__file__).resolve().parents[1]


def _slots(seed):
    rng = random.Random(seed)
    slots = {}
    for p, s, c, r in itertools.product(
        PLATFORMS, agg_mod.SPECS, agg_mod.PROMPTS, agg_mod.REPLICATES
    ):
        disp = rng.choice(["qualified", "qualified", "functional-failure"])
        if p == "bolt":
            disp = rng.choice(["functional-failure", "missing-observation"])
        slots[f"SYNTH-{p}-{s}-{c}-R{r}"] = {
            "platform": p,
            "specification": s,
            "prompt_condition": c,
            "replicate": r,
            "disposition": disp,
        }
    return slots


def _flow(ids, slots):
    sxd = {
        st: dict.fromkeys(
            [d for d in DISPOSITIONS if d != "protocol-excluded"]
            + ["protocol-excluded:not-run", "protocol-excluded:run-then-confirmed"],
            0,
        )
        for st in ("S1", "S2", "S3", "S4", "pass")
    }
    for i in ids:
        d = slots[i]["disposition"]
        sxd["pass" if d == "qualified" else "S3"][d] += 1
    return {"denominator": len(ids), "stage_x_disposition": sxd}


def build(slots, verdicts):
    """A synthetic aggregation in the shape the aggregator writes."""
    cells = {(s, c): {"verdict": verdicts[(s, c)]} for s in slots for c in CONTROLS}
    meta = {
        k: {
            f: v[f]
            for f in ("platform", "specification", "prompt_condition", "replicate")
        }
        for k, v in slots.items()
    }
    e1, e5 = {}, {}
    for c in CONTROLS:
        counts = dict.fromkeys(VERDICTS, 0)
        table = {d: dict.fromkeys(VERDICTS, 0) for d in DISPOSITIONS}
        for s in slots:
            counts[verdicts[(s, c)]] += 1
            table[slots[s]["disposition"]][verdicts[(s, c)]] += 1
        e1[c] = {"total": len(slots), "verdicts": counts}
        e5[c] = table
    group = lambda f, v: [s for s in slots if slots[s][f] == v]  # noqa: E731
    return {
        "schema": tool.SCHEMA,
        "slots": {
            k: {
                **meta[k],
                "disposition": {"disposition": v["disposition"], "cause": None},
                "registered_disposition": {"disposition": v["disposition"]},
                "dropout_stage": "S3",
            }
            for k, v in slots.items()
        },
        "cells": [
            {
                "slot_id": s,
                "control": c,
                "verdict": verdicts[(s, c)],
                "disposition": slots[s]["disposition"],
            }
            for s in slots
            for c in CONTROLS
        ],
        "E1_E3": e1,
        "E5": e5,
        "E6": {
            "flow": {
                "total": _flow(list(slots), slots),
                "condition": {p: _flow(group("platform", p), slots) for p in PLATFORMS},
                "prompt_condition": {
                    p: _flow(group("prompt_condition", p), slots)
                    for p in agg_mod.PROMPTS
                },
            }
        },
        "E7": agg_mod.pair_tables(cells, meta, "prompt", symmetric=False),
        "E8": agg_mod.pair_tables(cells, meta, "replicate", symmetric=True),
    }


def random_verdicts(slots, seed):
    rng = random.Random(seed)
    return {(s, c): rng.choice(VERDICTS) for s in slots for c in CONTROLS}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.home = root / "home"
        self.home.mkdir()
        patch = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patch.start()
        self.addCleanup(patch.stop)
        self.inp = root / "in" / "aggregate"
        self.inp.mkdir(parents=True)
        self.out = root / "out"
        self.slots = _slots(7)
        self.verdicts = random_verdicts(self.slots, 11)
        self.agg = build(self.slots, self.verdicts)

    def write(self, agg=None):
        path = self.inp / "aggregation.json"
        path.write_text(json.dumps(agg if agg is not None else self.agg))
        return path

    def refused(self, agg, pattern, excluded=("bolt",), **kw):
        path = self.write(agg)
        with self.assertRaisesRegex(tool.Refusal, pattern):
            tool.run(path, excluded, kw.pop("out", self.out), **kw)


class ViewTests(Base):
    def test_no_exclusion_reproduces_fixture_totals(self):
        doc, paths = tool.run(self.write(), [], self.out)
        v = doc["view"]
        self.assertEqual(v["slot_count"], 40)
        for c in CONTROLS:
            self.assertEqual(
                v["controls"][c]["verdicts"], self.agg["E1_E3"][c]["verdicts"]
            )
            for name in ("E7", "E8"):
                got = dict(v["pairs"][name]["controls"][c])
                got.pop("disagreement_directions")
                self.assertEqual(got, self.agg[name][c]["total"])
        self.assertTrue(doc["self_check"]["passed"])
        self.assertTrue(all(p.exists() for p in paths))

    def test_bolt_view_equals_aggregator_on_kept_slots(self):
        doc, _ = tool.run(self.write(), ["bolt"], self.out)
        kept = {k: v for k, v in self.slots.items() if v["platform"] != "bolt"}
        want = build(kept, self.verdicts)
        v = doc["view"]
        self.assertEqual(v["slot_count"], 32)
        self.assertEqual(len(doc["excluded_slots"]), 8)
        self.assertEqual(v["slots_kept"], sorted(kept))
        for c in CONTROLS:
            self.assertEqual(v["controls"][c]["verdicts"], want["E1_E3"][c]["verdicts"])
            for name in ("E7", "E8"):
                got = dict(v["pairs"][name]["controls"][c])
                dirs = got.pop("disagreement_directions")
                self.assertEqual(got, want[name][c]["total"])
                self.assertEqual(sum(dirs.values()), got["summary"]["disagree"])
        counts = {d: 0 for d in DISPOSITIONS}
        ff = {p: 0 for p in agg_mod.PROMPTS}
        for s in kept.values():
            counts[s["disposition"]] += 1
            ff[s["prompt_condition"]] += s["disposition"] == "functional-failure"
        self.assertEqual(v["dispositions"], counts)
        self.assertEqual(
            {
                p: v["dispositions_by_prompt_condition"][p]["functional-failure"]
                for p in ff
            },
            ff,
        )

    def test_direction_is_first_to_second(self):
        verdicts = {k: "PASS" for k in self.verdicts}
        for s, m in self.slots.items():
            if m["prompt_condition"] == "functional":
                verdicts[(s, "CSP-SCRIPT")] = "FAIL"
            if m["replicate"] == 2:
                verdicts[(s, "FRAMING")] = "FAIL"
        for s, m in self.slots.items():  # break symmetry for other controls
            if m["specification"] == "A" and m["replicate"] == 1:
                verdicts[(s, "XSS-DOM")] = "INCONCLUSIVE"
        doc, _ = tool.run(self.write(build(self.slots, verdicts)), ["bolt"], self.out)
        p = doc["view"]["pairs"]
        self.assertEqual(p["E7"]["orientation"]["row"], "functional")
        self.assertEqual(
            p["E7"]["controls"]["CSP-SCRIPT"]["disagreement_directions"],
            {"FAIL->PASS": 16},
        )
        self.assertEqual(p["E8"]["orientation"]["row"], 1)
        self.assertEqual(
            p["E8"]["controls"]["FRAMING"]["disagreement_directions"],
            {"PASS->FAIL": 16},
        )

    def test_outputs_record_input_hash(self):
        path = self.write()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        doc, paths = tool.run(path, ["bolt"], self.out)
        self.assertEqual(doc["input"]["sha256"], digest)
        self.assertEqual(json.loads(paths[0].read_text())["input"]["sha256"], digest)
        self.assertIn(digest, paths[1].read_text())

    def test_cli_exit_codes(self):
        path = self.write()
        self.assertEqual(
            tool.main(
                [
                    "--aggregation",
                    str(path),
                    "--exclude-platform",
                    "bolt",
                    "--out-dir",
                    str(self.out),
                ]
            ),
            0,
        )
        self.assertEqual(
            tool.main(
                [
                    "--aggregation",
                    str(path),
                    "--exclude-platform",
                    "bolt",
                    "--out-dir",
                    str(self.out),
                ]
            ),
            2,
        )


class RefusalTests(Base):
    def test_unknown_platform(self):
        self.refused(self.agg, "no slot record has platform", excluded=("Bolt",))

    def test_missing_slot_platform(self):
        a = copy.deepcopy(self.agg)
        del next(iter(a["slots"].values()))["platform"]
        self.refused(a, "'platform' is missing")

    def test_missing_pair_scope(self):
        a = copy.deepcopy(self.agg)
        del a["E7"]["FRAMING"]["condition:bolt"]
        self.refused(a, "condition:bolt' is missing")

    def test_cell_disposition_differs(self):
        a = copy.deepcopy(self.agg)
        a["cells"][0]["disposition"] = "protocol-excluded"
        self.refused(a, "disposition differs")

    def test_missing_cell(self):
        a = copy.deepcopy(self.agg)
        a["cells"].pop()
        self.refused(a, "cells: 399 cells")

    def test_self_check_e1(self):
        a = copy.deepcopy(self.agg)
        a["E1_E3"]["CSP-SCRIPT"]["verdicts"]["PASS"] += 1
        self.refused(a, "self-check failed")

    def test_self_check_e8_total(self):
        a = copy.deepcopy(self.agg)
        a["E8"]["FRAMING"]["total"]["symmetric"]["PASS|PASS"] += 1
        self.refused(a, "self-check failed")

    def test_self_check_e6_prompt(self):
        a = copy.deepcopy(self.agg)
        a["E6"]["flow"]["prompt_condition"]["functional"]["stage_x_disposition"][
            "pass"
        ]["qualified"] += 1
        self.refused(a, "self-check failed")

    def test_kept_flow_mismatch(self):
        a = copy.deepcopy(self.agg)
        a["E6"]["flow"]["condition"]["v0"]["stage_x_disposition"]["S1"][
            "build-failure"
        ] += 1
        self.refused(a, "E6 flow of kept platforms")

    def test_pair_block_does_not_match_platform_cells(self):
        verdicts = {k: "PASS" for k in self.verdicts}
        a = build(self.slots, verdicts)
        b = a["E7"]["CSP-SCRIPT"]["condition:v0"]
        b["transition"]["PASS"]["PASS"] -= 1
        b["transition"]["INCONCLUSIVE"]["INCONCLUSIVE"] += 1
        b["summary"]["agree"] -= 1
        b["summary"]["non_comparable"] += 1
        b["summary"]["non_comparable_both_inconclusive"] += 1
        self.refused(a, "E7")

    def test_ambiguous_direction(self):
        verdicts = {k: "INCONCLUSIVE" for k in self.verdicts}
        self.refused(build(self.slots, verdicts), "ambiguous")

    def test_out_dir_inside_input(self):
        self.refused(self.agg, "inside the input folder", out=self.inp / "view")

    def test_existing_output(self):
        path = self.write()
        tool.run(path, ["bolt"], self.out)
        with self.assertRaisesRegex(tool.Refusal, "already exists"):
            tool.run(path, ["bolt"], self.out)

    def test_hash_prefix(self):
        self.refused(self.agg, "does not start with", expect_prefix="00000000")

    def test_wrong_schema(self):
        a = copy.deepcopy(self.agg)
        a["schema"] = "other"
        self.refused(a, "schema")


class RealAggregationTests(Base):
    def test_real_self_check_and_bolt_view(self):
        """The view of the aggregation of results/records."""
        agg_mod.write_outputs(
            agg_mod.aggregate(ROOT / "results/records"), self.out / "agg"
        )
        real_path = self.out / "agg" / "aggregation.json"
        full, _ = tool.run(real_path, [], self.out / "all")
        real = json.loads(real_path.read_text())
        self.assertEqual(full["view"]["slot_count"], 40)
        for c, e in real["E1_E3"].items():
            self.assertEqual(full["view"]["controls"][c]["verdicts"], e["verdicts"])
            for name in ("E7", "E8"):
                got = dict(full["view"]["pairs"][name]["controls"][c])
                got.pop("disagreement_directions")
                self.assertEqual(got, real[name][c]["total"])
        bolt, _ = tool.run(real_path, ["bolt"], self.out / "bolt")
        self.assertEqual(bolt["view"]["slot_count"], 32)


if __name__ == "__main__":
    unittest.main()
