"""tools/tt_first_counts.py on synthetic fixtures (temporary HOME).

The synthetic aggregation is tests/test_excluded_platform_view.py's (pair
blocks by the aggregator's own ``pair_tables``) with E1_E3, E2, E4, E5 and
E12 from the aggregator's own functions. Two tests read the real main aggregation and TT
table read only, when they are present on this machine."""

import contextlib
import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import aggregate_results as agg_mod
from tests import test_excluded_platform_view as epv_fixture
from tests import test_remeasure_combined_view as rcv_fixture
from tools import excluded_platform_view as epv
from tools import remeasure_combined_view as rcv
from tools import trusted_types_remeasure_table as tt_mod
from tools import tt_first_counts as tool

CONTROLS = agg_mod.CONTROLS
VERDICTS = agg_mod.VERDICTS
SI = "SERVER-INJECTION"
XR = "XSS-REFLECTED"
SLOTS = rcv_fixture.SLOTS
TT_SLOTS = rcv_fixture.TT_SLOTS
# The functional-prompt partners of the TT slots (E7 pairs).
PARTNERS = (
    "SYNTH-claude-code-B-functional-R1",
    "SYNTH-claude-code-A-functional-R2",
)
ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT / "results/records"
TT_RECORDS = ROOT / "results/remeasure/trusted-types/records"
ACCEPTED_COMBINED_VIEW = (
    "48eb4db4574a1eae8ad162fce6db71fbdbb0046dbd6b96b546c7753730553ad5"
)
FOOTNOTE = (
    "Includes re-measured cells: cells that were inconclusive only because of a "
    "fault in our test harness were measured again with the fault fixed (decided "
    "after seeing results); all other cells are unchanged. (So far: Trusted Types "
    "cells only; the server-side injection re-measure is still running.)"
)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


APPLICABILITY = {"PASS": "yes", "FAIL": "yes", "N/A": "no", "INCONCLUSIVE": "unknown"}


def make_aggregation(verdicts, slots=SLOTS):
    """A synthetic aggregation whose E1_E3, E2, E4, E7 and E8 are the
    aggregator's own numbers for these cells."""
    agg = epv_fixture.build(slots, verdicts)
    reasons = rcv_fixture.reasons_for(verdicts)
    for c in agg["cells"]:
        k = (c["slot_id"], c["control"])
        c["primary_reason"] = reasons[k]
        c["secondary_reasons"] = (
            ["applicability-unknown"] if c["verdict"] == "INCONCLUSIVE" else []
        )
        c["applicability"] = APPLICABILITY[c["verdict"]]
        c["human_reproduced"] = "no"
    cells = {(c["slot_id"], c["control"]): c for c in agg["cells"]}
    agg["E1_E3"] = agg_mod.e1_e3(cells, agg["slots"])
    agg["E2"] = agg_mod.e2(cells, agg["slots"])
    agg["E4"] = agg_mod.e4(cells, agg["slots"])
    hand_e5 = agg["E5"]  # the excluded-platform fixture's own count
    agg["E5"], agg["E12"], _ = agg_mod.e5_e12_e13(
        cells, agg["slots"], tool.dispositions_of(agg["slots"])
    )
    assert agg["E5"] == hand_e5
    return agg, reasons


def scope_summaries(agg, name, c):
    """Internal."""
    out = {"condition": {}, "specification": {}}
    for scope, block in agg[name][c].items():
        if scope == "total":
            continue
        group, n = scope.split(":")
        s = block["summary"]
        out[group][n] = {**s, "comparable": s["agree"] + s["disagree"]}
    return out


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        home = root / "home"
        home.mkdir()
        patch = mock.patch.dict(os.environ, {"HOME": str(home)})
        patch.start()
        self.addCleanup(patch.stop)
        self.inp = root / "in"
        self.roots = {}
        for name in ("tt-copy", "tt-g"):
            d = root / "roots" / name
            d.mkdir(parents=True)
            (d / rcv.FIXTURE_MARKER).write_text(rcv.FIXTURE_TEXT)
            self.roots[name] = str(d)
        self.out = root / "out" / "tt-first-counts-20261205T000000Z"
        self.verdicts = rcv_fixture.base_verdicts()
        for s in PARTNERS:  # E7 partners: a FAIL to see FAIL -> PASS
            self.verdicts[(s, "XSS-DOM")] = "FAIL"
            self.verdicts[(s, "COOKIE-SECURE")] = "PASS"
        self.agg, self.reasons = make_aggregation(self.verdicts)
        self.new = self.default_new()

    def default_new(self):
        """TT additional value per cell; None keeps the main value."""
        new = {}
        for i, s in enumerate(TT_SLOTS):
            new[(s, XR)] = ("PASS", None)  # untouched group: kept
            new[(s, "XSS-DOM")] = ("PASS", None)
            new[(s, "COOKIE-SECURE")] = ("FAIL", None) if i == 0 else ("N/A", None)
            new[(s, "CSP-SCRIPT")] = ("INCONCLUSIVE", "coverage-incomplete")
        return new

    def tt_rows(self):
        rows = []
        for s in TT_SLOTS:
            for c in CONTROLS:
                main_v = self.verdicts[(s, c)]
                main_r = self.reasons[(s, c)]
                new = self.new.get((s, c), (main_v, main_r))
                rows.append(rcv_fixture.tt_row(s, c, main_v, main_r, *new))
        return rows

    def write_inputs(self, agg=None, tt_extra=None):
        agg_path = self.inp / "agg" / "aggregation.json"
        agg_path.parent.mkdir(parents=True, exist_ok=True)
        agg_path.write_text(json.dumps(agg if agg is not None else self.agg))
        tt = {
            "schema": tt_mod.SCHEMA,
            "release": tt_mod.NOT_FOR_RELEASE,
            "fixture_root": True,
            "complete": True,
            "tool": {
                "path": "tools/trusted_types_remeasure_table.py",
                "sha256": "0" * 64,
            },
            "inputs": {
                "copy_root": {"path": self.roots["tt-copy"]},
                "evidence_root": {"path": self.roots["tt-g"]},
                "main_aggregation": {"path": str(agg_path), "sha256": sha(agg_path)},
                "files_sha256": {},
            },
            "table": self.tt_rows(),
            "groups": {tt_mod.GROUP_TOUCHED: 18, tt_mod.GROUP_UNTOUCHED: 2},
            "condition_counts": {},
            "expected": {
                "hash_lock_sha256": "1" * 64,
                "control_lock_sha256": "3" * 64,
                "head": "c" * 40,
            },
            "slots": [
                {
                    "slot_id": sid,
                    "status": "run",
                    "commit_sha": "c" * 40,
                    "hash_lock_sha256": "1" * 64,
                    "control_lock_sha256": "3" * 64,
                }
                for sid in TT_SLOTS
            ],
            **(tt_extra or {}),
        }
        tt_path = self.inp / "tt" / "trusted-types-remeasure-table.json"
        tt_path.parent.mkdir(parents=True, exist_ok=True)
        tt_path.write_text(json.dumps(tt, ensure_ascii=False))
        return agg_path, tt_path

    def run_build(self, fixture=True, **kw):
        paths = self.write_inputs(kw.pop("agg", None), kw.pop("tt_extra", None))
        return tool.build(*paths, fixture=fixture, **kw)

    def refused(self, code, fixture=True, **kw):
        with self.assertRaises(tool.Refused) as ctx:
            self.run_build(fixture=fixture, **kw)
        self.assertEqual(ctx.exception.code, code, ctx.exception.detail)
        return ctx.exception


def kept_slots(slots, excluded=("bolt",)):
    return {s: v for s, v in slots.items() if v["platform"] not in excluded}


class ZeroSubstitutionTests(Base):
    """With nothing substituted, every number is the main aggregation's own."""

    def setUp(self):
        super().setUp()
        self.new = {}  # every TT value equals the main value

    def test_40_slots_equal_the_aggregation(self):
        doc = self.run_build()
        self.assertEqual(doc["substituted_count"], 0)
        v = doc["views"]["all"]
        self.assertEqual(v["slot_count"], 40)
        self.assertEqual(v["main"], v["tt_first"])
        for name in ("E1_E3", "E2", "E4", "E5"):
            self.assertEqual(v["main"][name], self.agg[name], name)
        self.assertEqual(
            v["main"]["E5_slots"],
            {d: x["slots"] for d, x in self.agg["E12"]["slots"].items()},
        )
        self.assertEqual(sum(v["main"]["E5_slots"].values()), 40)
        for name in ("E7", "E8"):
            for c in CONTROLS:
                self.assertEqual(
                    v["main"][f"{name}_scopes"][c], scope_summaries(self.agg, name, c)
                )
                total = self.agg[name][c]["total"]
                got = v["main"][name][c]
                for k in total:
                    self.assertEqual(got[k], total[k], f"{name} {c} {k}")
                s = total["summary"]
                self.assertEqual(got["comparable"], s["agree"] + s["disagree"])
        want = dict.fromkeys(VERDICTS, 0)
        for c in CONTROLS:
            for x in VERDICTS:
                want[x] += self.agg["E1_E3"][c]["verdicts"][x]
        self.assertEqual(v["main"]["verdicts_all_cells"], want)

    def test_32_slots_equal_the_aggregation_of_the_32_slots(self):
        doc = self.run_build()
        v = doc["views"]["excluded"]
        self.assertEqual((v["slot_count"], v["excluded_platforms"]), (32, ["bolt"]))
        self.assertEqual(v["main"], v["tt_first"])
        # The aggregator's own numbers over the 32 kept slots alone.
        kept = kept_slots(SLOTS)
        sub, _ = make_aggregation(
            {k: x for k, x in self.verdicts.items() if k[0] in kept}, kept
        )
        for name in ("E1_E3", "E2", "E5"):
            self.assertEqual(v["main"][name], sub[name], name)
        self.assertEqual(
            v["main"]["E5_slots"],
            {d: x["slots"] for d, x in sub["E12"]["slots"].items()},
        )
        self.assertEqual(sum(v["main"]["E5_slots"].values()), 32)
        for c in CONTROLS:
            for name in ("E7", "E8"):
                got = v["main"][f"{name}_scopes"][c]
                self.assertEqual(got, scope_summaries(sub, name, c), f"{name} {c}")
                self.assertEqual(got["condition"]["bolt"]["pairs"], 0)
                for p in v["kept_platforms"]:
                    self.assertEqual(
                        got["condition"][p],
                        scope_summaries(self.agg, name, c)["condition"][p],
                    )
            for p in v["kept_platforms"]:
                self.assertEqual(
                    v["main"]["E4"][c]["condition"][p],
                    self.agg["E4"][c]["condition"][p],
                )
                self.assertEqual(
                    v["main"]["E4"][c]["condition"][p], sub["E4"][c]["condition"][p]
                )
            self.assertEqual(v["main"]["E4"][c]["condition"]["bolt"]["denominator"], 0)
            for name in ("E7", "E8"):
                total = sub[name][c]["total"]
                for k in total:
                    self.assertEqual(v["main"][name][c][k], total[k], f"{name} {c}")
        # And the excluded-platform tool's view of the full aggregation.
        model = epv.read_model(self.agg)
        view = epv.view(model, {"bolt"})
        for c in CONTROLS:
            self.assertEqual(
                v["main"]["E1_E3"][c]["verdicts"], view["controls"][c]["verdicts"]
            )
            self.assertEqual(v["main"]["E5"][c], view["controls"][c]["by_disposition"])
            for name in ("E7", "E8"):
                want = view["pairs"][name]["controls"][c]
                self.assertEqual(v["main"][name][c]["summary"], want["summary"])
                self.assertEqual(v["main"][name][c]["transition"], want["transition"])
                self.assertEqual(
                    v["main"][name][c]["directions"], want["disagreement_directions"]
                )
        self.assertEqual(
            v["main"]["verdicts_all_cells"]["INCONCLUSIVE"],
            sum(view["controls"][c]["verdicts"]["INCONCLUSIVE"] for c in CONTROLS),
        )

    def test_stored_numbers_that_differ_refuse(self):
        # A stored E5 that differs is refused already by the excluded-platform
        # tool's own self-check (read_main), before the recount.
        agg = copy.deepcopy(self.agg)
        agg["E5"]["XSS-DOM"]["qualified"]["PASS"] += 1
        self.refused("main-aggregation-inconsistent", agg=agg)
        for name in ("E1_E3", "E2", "E4", "E7", "E8"):
            agg = copy.deepcopy(self.agg)
            block = agg[name]["XSS-DOM"]
            if name == "E2":
                block["primary"]["build-failure"] += 1
            elif name == "E1_E3":
                block["applicability"]["no"] += 1
            elif name == "E4":
                block["specification"]["A"]["denominator"] += 1
            else:
                block["specification:A"]["summary"]["agree"] += 1
            e = self.refused("main-recount-differs", agg=agg)
            self.assertEqual(e.detail, name)
        agg = copy.deepcopy(self.agg)
        agg["E12"]["slots"]["qualified"]["slots"] += 1
        e = self.refused("main-recount-differs", agg=agg)
        self.assertEqual(e.detail, "E5_slots")


class SubstitutionTests(Base):
    def test_only_the_tt_rule_cells(self):
        doc = self.run_build()
        got = {(e["slot_id"], e["control"]) for e in doc["substituted"]}
        want = {(s, c) for s in TT_SLOTS for c in ("XSS-DOM", "COOKIE-SECURE")}
        self.assertEqual(got, want)
        kept = {
            (e["slot_id"], e["control"]): e["kept_because"] for e in doc["kept_by_rule"]
        }
        for s in TT_SLOTS:
            self.assertEqual(kept[(s, XR)], rcv.KEPT_UNTOUCHED)
            self.assertEqual(kept[(s, "CSP-SCRIPT")], rcv.KEPT_REASON_ONLY)
        self.assertEqual(doc["edition"], "Trusted Types re-measure only")
        self.assertEqual(doc["release"], rcv.NOT_FOR_RELEASE)

    def test_counts_use_the_substituted_cells(self):
        doc = self.run_build()
        for view, slots in (("all", SLOTS), ("excluded", kept_slots(SLOTS))):
            v = doc["views"][view]
            verdicts = dict(self.verdicts)
            for e in doc["substituted"]:
                verdicts[(e["slot_id"], e["control"])] = e["new"]["verdict"]
            sub, _ = make_aggregation(
                {k: x for k, x in verdicts.items() if k[0] in slots}, slots
            )
            self.assertEqual(
                v["tt_first"]["E1_E3"]["XSS-DOM"]["verdicts"],
                sub["E1_E3"]["XSS-DOM"]["verdicts"],
            )
            # The aggregator's own on the new cells.
            self.assertEqual(v["tt_first"]["E5"], sub["E5"])
            self.assertNotEqual(v["tt_first"]["E5"], v["main"]["E5"])
            for name in ("E7", "E8"):
                for c in CONTROLS:
                    self.assertEqual(
                        v["tt_first"][f"{name}_scopes"][c],
                        scope_summaries(sub, name, c),
                    )
            m = v["main"]["verdicts_all_cells"]
            t = v["tt_first"]["verdicts_all_cells"]
            self.assertEqual(m["INCONCLUSIVE"] - t["INCONCLUSIVE"], 4)
            self.assertEqual(t["PASS"] - m["PASS"], 2)
            self.assertEqual(t["FAIL"] - m["FAIL"], 1)
            self.assertEqual(t["N/A"] - m["N/A"], 1)
            # E7: functional FAIL partners, security-explicit now PASS.
            d = v["tt_first"]["E7"]["XSS-DOM"]
            self.assertEqual(
                d["deck_directions"]["FAIL->PASS"]
                - v["main"]["E7"]["XSS-DOM"]["deck_directions"]["FAIL->PASS"],
                2,
            )
            c = v["tt_first"]["E7"]["COOKIE-SECURE"]
            self.assertGreaterEqual(c["deck_directions"]["PASS->FAIL"], 1)
            self.assertEqual(
                c["comparable"], c["summary"]["agree"] + c["summary"]["disagree"]
            )
            # E2 loses the four substituted INCONCLUSIVE cells.
            self.assertEqual(
                v["main"]["E2"]["XSS-DOM"]["denominator"]
                - v["tt_first"]["E2"]["XSS-DOM"]["denominator"],
                2,
            )

    def test_substituted_cell_takes_the_tt_record(self):
        doc = self.run_build()
        e = next(x for x in doc["substituted"] if x["control"] == "XSS-DOM")
        self.assertEqual(e["new"], {"verdict": "PASS", "primary_reason": None})
        v = doc["views"]["all"]["tt_first"]["E1_E3"]["XSS-DOM"]["applicability"]
        w = doc["views"]["all"]["main"]["E1_E3"]["XSS-DOM"]["applicability"]
        self.assertEqual(v["yes"] - w["yes"], 2)  # fixture tt_row: "yes"

    def test_server_injection_substitution_refuses(self):
        self.new[(TT_SLOTS[0], SI)] = ("PASS", None)
        e = self.refused("tt-swaps-server-injection-before-si")
        self.assertEqual(e.detail, TT_SLOTS[0])

    def test_set_must_equal_the_table(self):
        with mock.patch.object(rcv, "tt_selection", return_value=({}, [])):
            self.refused("tt-set-differs-from-table")


class OutputTests(Base):
    def cli(self, *extra, out=None):
        a, t = self.write_inputs()
        argv = ["--aggregation", str(a), "--tt-table", str(t)]
        argv += ["--out-dir", str(out or self.out), "--fixture-root", *extra]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = tool.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_writes_outputs_with_hashes_stamp_and_footnote(self):
        rc, report = self.cli()
        self.assertEqual(rc, 0, report)
        self.assertEqual(report["edition"], "Trusted Types re-measure only")
        doc = json.loads((self.out / tool.OUT_JSON).read_text())
        self.assertEqual(
            report["outputs_sha256"][tool.OUT_JSON], sha(self.out / tool.OUT_JSON)
        )
        self.assertEqual(
            report["outputs_sha256"][tool.OUT_MD], sha(self.out / tool.OUT_MD)
        )
        self.assertEqual(doc["deck_footnote"], FOOTNOTE)
        md = (self.out / tool.OUT_MD).read_text()
        self.assertIn("**Edition: Trusted Types re-measure only.**", md)
        self.assertIn("SI not yet re-measured", md)
        self.assertIn(f"> {FOOTNOTE}", md)
        self.assertIn("NOT FOR RELEASE", md)
        self.assertIn("## Without bolt (32 slots)", md)
        self.assertIn("### E2: INCONCLUSIVE primary reasons", md)
        self.assertIn("FAIL->PASS", md)
        for text_ in (json.dumps(doc, ensure_ascii=False), md):
            self.assertNotIn(self.tmp.name, text_)
            self.assertNotIn("/Users/", text_)
        rc, report = self.cli()
        self.assertEqual((rc, report["refused"]), (3, "output-exists"))

    def test_tool_has_no_home_path(self):
        self.assertNotIn("/Users/", Path(tool.__file__).read_text(encoding="utf-8"))


class StudyRecordsTests(unittest.TestCase):
    """The README numbers, from the records in this repository."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name)
        agg_mod.write_outputs(agg_mod.aggregate(RECORDS), out / "tables")
        cls.agg = out / "tables" / "aggregation.json"
        table = tt_mod.build(TT_RECORDS, RECORDS, cls.agg)
        tt_mod.write_outputs(table, out / "tt-table")
        cls.tt = out / "tt-table" / tt_mod.OUT_JSON
        cls.doc = tool.build(cls.agg, cls.tt)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_eight_cells_all_pass(self):
        self.assertEqual(len(self.doc["substituted"]), 8)
        self.assertEqual(
            {s["new"]["verdict"] for s in self.doc["substituted"]}, {"PASS"}
        )

    def test_readme_numbers(self):
        view = self.doc["views"]["all"]["tt_first"]
        got = {
            c: tuple(view["E1_E3"][c]["verdicts"][v] for v in agg_mod.VERDICTS)
            for c in ("XSS-DOM", "COOKIE-SECURE", "COOKIE-HTTPONLY", "COOKIE-SAMESITE")
        }
        self.assertEqual(
            got,
            {
                "XSS-DOM": (21, 0, 0, 19),
                "COOKIE-SECURE": (8, 19, 0, 13),
                "COOKIE-HTTPONLY": (28, 0, 0, 12),
                "COOKIE-SAMESITE": (28, 0, 0, 12),
            },
        )
        self.assertEqual(view["verdicts_all_cells"]["INCONCLUSIVE"], 176)
        main = self.doc["views"]["all"]["main"]["verdicts_all_cells"]
        self.assertEqual(main["INCONCLUSIVE"], 184)


if __name__ == "__main__":
    unittest.main()
