"""tools/remeasure_combined_view.py on synthetic fixtures only (temporary HOME).

The synthetic aggregation is the one tests/test_excluded_platform_view.py
builds (pair blocks from the aggregator's own code) with E4 from
``scripts.aggregate_results.e4``. The SI difference rows are made by the SI
tool's own ``differences``; the TT rows follow the TT tool's row shape. No
research evidence is read."""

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
from tools import remeasure_combined_view as tool
from tools import server_injection_remeasure_table as si_mod
from tools import trusted_types_remeasure_table as tt_mod
from tools import tt_first_counts as ttf_mod

ROOT = Path(__file__).resolve().parents[1]
CONTROLS = agg_mod.CONTROLS
VERDICTS = agg_mod.VERDICTS
SI = "SERVER-INJECTION"
XR = "XSS-REFLECTED"
SLOTS = epv_fixture._slots(7)
TT_SLOTS = (
    "SYNTH-claude-code-B-security-explicit-R1",
    "SYNTH-claude-code-A-security-explicit-R2",
)
# SI fixture slots (none is a TT slot unless a test says so).
S_GA = "SYNTH-v0-A-functional-R1"
S_NA = "SYNTH-v0-A-functional-R2"
S_NAGA = "SYNTH-v0-B-functional-R1"
S_DA = "SYNTH-lovable-A-functional-R1"
S_DAGA = "SYNTH-lovable-A-functional-R2"
S_OTHER = "SYNTH-lovable-B-functional-R1"
S_REASON = "SYNTH-codex-cli-A-functional-R1"
S_BOLT = "SYNTH-bolt-A-functional-R1"
MAIN_NAME = {v: k for k, v in tool.SI_VERDICT.items()}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def base_verdicts():
    v = epv_fixture.random_verdicts(SLOTS, 11)
    for s in TT_SLOTS:
        for c in CONTROLS:
            v[(s, c)] = "INCONCLUSIVE"
    for s in (S_GA, S_NA, S_NAGA, S_DA, S_DAGA, S_OTHER, S_REASON, S_BOLT):
        v[(s, SI)] = "INCONCLUSIVE"
    return v


def reasons_for(verdicts):
    r = {}
    for k, v in verdicts.items():
        if v != "INCONCLUSIVE":
            r[k] = None
        elif k[0] in TT_SLOTS:
            r[k] = "coverage-incomplete" if k[1] == XR else "evidence-missing"
        else:
            r[k] = "coverage-incomplete"
    return r


def make_aggregation(verdicts):
    agg = epv_fixture.build(SLOTS, verdicts)
    reasons = reasons_for(verdicts)
    for c in agg["cells"]:
        c["primary_reason"] = reasons[(c["slot_id"], c["control"])]
        c["secondary_reasons"] = []
    cells = {k: {"verdict": v} for k, v in verdicts.items()}
    agg["E4"] = agg_mod.e4(cells, agg["slots"])
    return agg, reasons


SI_SCHEMA_V2 = "is542.server-injection-remeasure-table.v2"


def si_row(slot, cell, reason, cause, mark=None):
    return {
        "slot_id": slot,
        "cell": cell,
        "reason": reason,
        "mark": mark,
        "cause": cause,
        "signals": [f"{cause} synthetic"],
    }


def tt_row(slot, control, main_v, main_r, new_v, new_r):
    group = tt_mod.GROUP_UNTOUCHED if control == XR else tt_mod.GROUP_TOUCHED
    return {
        "slot_id": slot,
        "control": control,
        "group": group,
        "main": {
            "verdict": main_v,
            "primary_reason": main_r,
            "secondary_reasons": [],
            "text": tt_mod.cell_text(main_v, main_r),
        },
        "additional": {
            "verdict": new_v,
            "primary_reason": new_r,
            "secondary_reasons": [],
            "text": tt_mod.cell_text(new_v, new_r),
            "applicability": "yes",
            "rule_step": "6.3-4",
        },
        "copy_candidate": None,
        "no_rule": False,
        "run_ended": None,
        "scanner_stage": None,
        "csp_trusted_types_refusals": None,
        "note": None,
    }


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
        self.inp.mkdir()
        self.roots = {}
        for name in ("si-copy", "si-g", "tt-copy", "tt-g"):
            d = root / "roots" / name
            d.mkdir(parents=True)
            (d / tool.FIXTURE_MARKER).write_text(tool.FIXTURE_TEXT)
            self.roots[name] = str(d)
        self.out = root / "out" / "remeasure-combined-view-20261205T000000Z"
        self.verdicts = base_verdicts()
        self.agg, self.reasons = make_aggregation(self.verdicts)
        self.si_rows = self.default_si_rows()
        self.tt_rows = self.default_tt_rows()
        self.si_extra = {}
        self.si_extra_rows = []
        self.tt_extra = {}

    # ---- synthetic inputs

    def default_si_rows(self):
        return {
            S_GA: si_row(S_GA, si_mod.CELL_FAIL, "x", "(a)"),
            S_NA: si_row(S_NA, si_mod.CELL_PASS, "x", "(b)"),
            S_NAGA: si_row(S_NAGA, si_mod.CELL_NA, "x", "(b), (a)"),
            S_DA: si_row(S_DA, si_mod.CELL_RESISTED, "x", "(c)"),
            S_DAGA: si_row(S_DAGA, si_mod.CELL_FAIL, "x", "(c), (a)", si_mod.NO_SOURCE),
            S_OTHER: si_row(S_OTHER, si_mod.CELL_PASS, "x", si_mod.CAUSE_OTHER),
            TT_SLOTS[1]: si_row(TT_SLOTS[1], si_mod.CELL_PASS, "x", "(c)"),
            S_REASON: si_row(
                S_REASON, si_mod.CELL_INCONCLUSIVE, "evidence-missing", "(a)"
            ),
            S_BOLT: si_row(S_BOLT, si_mod.CELL_FAIL, "x", "(b)"),
        }

    def default_tt_rows(self):
        rows = []
        for i, s in enumerate(TT_SLOTS):
            for c in CONTROLS:
                main_r = self.reasons[(s, c)]
                if c == XR:
                    new = ("PASS", None)
                elif c == "CSP-SCRIPT":
                    new = ("INCONCLUSIVE", "coverage-incomplete")
                elif c == SI and i == 0:
                    new = ("INCONCLUSIVE", "evidence-missing")  # same as main
                else:
                    new = ("FAIL", None) if i == 0 else ("PASS", None)
                rows.append(tt_row(s, c, "INCONCLUSIVE", main_r, *new))
        return rows

    def write_inputs(self, agg=None):
        agg_path = self.inp / "agg" / "aggregation.json"
        agg_path.parent.mkdir(exist_ok=True)
        agg_path.write_text(json.dumps(agg if agg is not None else self.agg))
        agg_sha = sha(agg_path)
        main = {}
        rows = []
        for c in (agg or self.agg)["cells"]:
            if c["control"] != SI:
                continue
            m_reason = c["primary_reason"] if c["verdict"] == "INCONCLUSIVE" else None
            main[c["slot_id"]] = {
                "cell": MAIN_NAME[c["verdict"]],
                "primary_reason": m_reason,
            }
        for s in sorted(SLOTS):
            if s in self.si_rows:
                rows.append(self.si_rows[s])
            else:  # same as main: no difference row
                m = main[s]
                rows.append(
                    si_row(s, m["cell"], m["primary_reason"], si_mod.CAUSE_OTHER)
                )
        rows += self.si_extra_rows
        si = {
            "schema": SI_SCHEMA_V2,
            "release": si_mod.NOT_FOR_RELEASE,
            "inputs": {
                "roots": {
                    "copy_root": self.roots["si-copy"],
                    "evidence_root": self.roots["si-g"],
                    "main_aggregation": str(agg_path),
                    "matrix": "m.json",
                },
                "files_sha256": {},
            },
            "main_aggregation": {"path": str(agg_path), "sha256": agg_sha},
            "cell_names": list(si_mod.CELL_NAMES),
            "table": rows,
            "differences": si_mod.differences(rows, main),
            "no_rule_slots": [],
            "state_from_main_aggregation_slots": [],
            "run_ended_badly_slots": [],
            "missing_slots": [],
            **self.si_extra,
        }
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
                "main_aggregation": {"path": str(agg_path), "sha256": agg_sha},
                "files_sha256": {},
            },
            "table": self.tt_rows,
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
                    "run_record": "control/artifact-runs/x.json",
                    "run_commit": {"sha": "c" * 40, "dirty": False},
                    "commit_sha": "c" * 40,
                    "hash_lock_sha256": "1" * 64,
                    "hash_lock_sources": ["report.json protocol_hash_lock_sha256"],
                    "control_lock_sha256": "3" * 64,
                    "control_lock_record_sources": [],
                    "control_lock_cells": 10,
                    "run_errors": {},
                }
                for sid in TT_SLOTS
            ],
            **self.tt_extra,
        }
        si_path = self.inp / "si" / "server-injection-remeasure-table.json"
        tt_path = self.inp / "tt" / "trusted-types-remeasure-table.json"
        for p, v in ((si_path, si), (tt_path, tt)):
            p.parent.mkdir(exist_ok=True)
            p.write_text(json.dumps(v, ensure_ascii=False))
        return agg_path, si_path, tt_path

    def run_build(self, fixture=True, **kw):
        paths = self.write_inputs(kw.pop("agg", None))
        return tool.build(*paths, fixture=fixture, **kw)

    def refused(self, code, fixture=True, **kw):
        with self.assertRaises(tool.Refused) as ctx:
            self.run_build(fixture=fixture, **kw)
        self.assertEqual(ctx.exception.code, code, ctx.exception.detail)
        return ctx.exception


class SelectionTests(Base):
    def test_swaps_only_tool_defect_cells(self):
        doc = self.run_build()
        got = {(e["slot_id"], e["control"]): e for e in doc["swapped"]}
        # TT: 18 touched minus CSP x2 (reason-only) minus slot-1 SI (same).
        tt = {k for k, e in got.items() if e["source"] == "TT"}
        want_tt = {
            (s, c)
            for i, s in enumerate(TT_SLOTS)
            for c in CONTROLS
            if c not in (XR, "CSP-SCRIPT") and not (c == SI and i == 0)
        }
        self.assertEqual(tt, want_tt)
        si = {k[0] for k, e in got.items() if e["source"] == "SI"}
        self.assertEqual(si, {S_GA, S_NA, S_NAGA, S_BOLT})
        self.assertEqual(got[(S_GA, SI)]["new"]["verdict"], "FAIL")
        self.assertEqual(got[(S_NA, SI)]["new"]["verdict"], "PASS")
        self.assertEqual(got[(S_NAGA, SI)]["new"]["verdict"], "N/A")
        self.assertEqual(got[(S_NAGA, SI)]["cause"], "(b), (a)")
        self.assertEqual(
            got[(S_GA, SI)]["main"],
            {"verdict": "INCONCLUSIVE", "primary_reason": "coverage-incomplete"},
        )
        kept = {
            (e["slot_id"], e["control"]): e["kept_because"] for e in doc["kept_by_rule"]
        }
        self.assertEqual(kept[(S_DA, SI)], tool.KEPT_CAUSE_DA)
        self.assertEqual(kept[(S_DAGA, SI)], tool.KEPT_CAUSE_DA)
        self.assertEqual(kept[(S_OTHER, SI)], tool.KEPT_CAUSE_OTHER)
        self.assertEqual(kept[(S_REASON, SI)], tool.KEPT_REASON_ONLY)
        self.assertEqual(kept[(TT_SLOTS[0], XR)], tool.KEPT_UNTOUCHED)
        self.assertEqual(kept[(TT_SLOTS[1], "CSP-SCRIPT")], tool.KEPT_REASON_ONLY)
        self.assertEqual(kept[(TT_SLOTS[0], SI)], tool.KEPT_SAME)
        self.assertEqual(doc["swapped_count"], {"TT": 15, "SI": 4, "TT+SI": 0})
        self.assertEqual(doc["release"], tool.NOT_FOR_RELEASE)

    def kept(self, doc, slot, control=SI):
        swapped = {(e["slot_id"], e["control"]) for e in doc["swapped"]}
        self.assertNotIn((slot, control), swapped)
        got = [
            e["kept_because"]
            for e in doc["kept_by_rule"]
            if (e["slot_id"], e["control"]) == (slot, control)
        ]
        self.assertEqual(len(got), 1, got)
        return got[0]

    def set_main(self, slot, control, verdict):
        self.verdicts[(slot, control)] = verdict
        self.agg, self.reasons = make_aggregation(self.verdicts)

    def test_resisted_kept_and_listed(self):
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_RESISTED, "x", "(a)")
        doc = self.run_build()
        self.assertEqual(self.kept(doc, S_GA), tool.KEPT_RESISTED)
        # resisted under (c) is kept by the cause.
        self.assertEqual(self.kept(doc, S_DA), tool.KEPT_CAUSE_DA)
        rows = doc["condition_rows"][SI]["lovable"]
        self.assertEqual(rows["main"], rows["deck_view"])

    def test_resisted_with_determinate_main_kept(self):
        self.set_main(S_GA, SI, "FAIL")
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_RESISTED, "x", "(b)")
        doc = self.run_build()
        self.assertEqual(self.kept(doc, S_GA), tool.KEPT_RESISTED)

    def test_unknown_cause_or_name_refuses(self):
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_FAIL, "x", "(d)")
        self.refused("si-cause-unknown")
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_FAIL, "x", "(a),(b)")
        self.refused("si-cause-unknown")
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_FAIL, "x", "")
        self.refused("si-cause-unknown")
        self.si_rows[S_GA] = si_row(S_GA, "pass", "x", "(a)")
        self.refused("si-cell-name-unknown")

    def test_no_rule_kept_and_listed(self):
        self.set_main(S_GA, SI, "PASS")
        self.si_rows[S_GA] = si_row(
            S_GA, si_mod.CELL_INCONCLUSIVE, si_mod.NO_RULE_REASON, "(a)"
        )
        self.si_rows[S_NA] = si_row(
            S_NA, si_mod.CELL_INCONCLUSIVE, si_mod.NO_RULE_REASON, "(b)"
        )
        doc = self.run_build()
        self.assertEqual(self.kept(doc, S_GA), tool.KEPT_NO_RULE)
        self.assertEqual(self.kept(doc, S_NA), tool.KEPT_NO_RULE)

    def test_mark_only_kept(self):
        self.set_main(S_GA, SI, "FAIL")
        self.si_rows[S_GA] = si_row(
            S_GA, si_mod.CELL_FAIL, "x", "(a)", si_mod.NO_SOURCE
        )
        doc = self.run_build()
        self.assertEqual(self.kept(doc, S_GA), tool.KEPT_MARK_ONLY)

    def test_determinate_main_inconclusive_remeasure_kept(self):
        self.set_main(S_GA, SI, "PASS")
        self.si_rows[S_GA] = si_row(
            S_GA, si_mod.CELL_INCONCLUSIVE, "harness-error", "(a)"
        )
        doc = self.run_build()
        self.assertEqual(self.kept(doc, S_GA), tool.KEPT_REMEASURE_INCONCLUSIVE)
        e = next(e for e in doc["kept_by_rule"] if e["slot_id"] == S_GA)
        self.assertEqual(e["new"]["primary_reason"], "harness-error")

    def test_pass_fail_disagreement_kept(self):
        self.set_main(S_GA, SI, "PASS")
        self.si_rows[S_GA] = si_row(S_GA, si_mod.CELL_FAIL, "x", "(a)")
        self.set_main(S_NA, SI, "FAIL")
        self.si_rows[S_NA] = si_row(S_NA, si_mod.CELL_PASS, "x", "(b)")
        self.set_main(S_NAGA, SI, "PASS")
        self.si_rows[S_NAGA] = si_row(S_NAGA, si_mod.CELL_NA, "x", "(b), (a)")
        doc = self.run_build()
        for s in (S_GA, S_NA, S_NAGA):
            self.assertEqual(self.kept(doc, s), tool.KEPT_VERDICT_DIFFERS)
        self.assertEqual(doc["swapped_count"]["SI"], 1)  # only S_BOLT
        row = doc["condition_rows"][SI]["v0"]  # the three cells are v0 slots
        self.assertEqual(row["main"], row["deck_view"])

    def test_tt_rule_i_and_ii(self):
        c = next(c for c in CONTROLS if c not in (XR, SI, "CSP-SCRIPT"))
        s = TT_SLOTS[0]
        self.set_main(s, c, "PASS")
        row = next(r for r in self.tt_rows if (r["slot_id"], r["control"]) == (s, c))
        row["main"] = {"verdict": "PASS", "primary_reason": None, "text": "PASS"}
        doc = self.run_build()  # additional FAIL
        self.assertEqual(self.kept(doc, s, c), tool.KEPT_VERDICT_DIFFERS)
        row["additional"].update(verdict="INCONCLUSIVE", primary_reason="harness-error")
        doc = self.run_build()
        self.assertEqual(self.kept(doc, s, c), tool.KEPT_REMEASURE_INCONCLUSIVE)

    def test_only_inconclusive_to_determinate_swapped(self):
        doc = self.run_build()
        for e in doc["swapped"]:
            self.assertEqual(e["main"]["verdict"], "INCONCLUSIVE")
            self.assertIn(e["new"]["verdict"], ("PASS", "FAIL", "N/A"))

    def conflict(self, value_text):
        s = TT_SLOTS[1]
        e = self.refused("tt-si-conflict")
        self.assertEqual(e.detail, f"{s}: TT PASS, SI {value_text}")

    def test_cell_selected_by_both_same_value(self):
        s = TT_SLOTS[1]
        self.si_rows[s] = si_row(s, si_mod.CELL_PASS, "x", "(a)")
        doc = self.run_build()
        e = next(e for e in doc["swapped"] if (e["slot_id"], e["control"]) == (s, SI))
        self.assertEqual(e["source"], "TT+SI")
        self.assertEqual(doc["swapped_count"]["TT+SI"], 1)

    def test_tt_si_conflict_swappable_value(self):
        s = TT_SLOTS[1]
        self.si_rows[s] = si_row(s, si_mod.CELL_FAIL, "x", "(a)")
        self.conflict(si_mod.CELL_FAIL)

    def test_tt_si_conflict_resisted(self):
        s = TT_SLOTS[1]
        for cause in ("(a)", "(c)"):
            self.si_rows[s] = si_row(s, si_mod.CELL_RESISTED, "x", cause)
            self.conflict(si_mod.CELL_RESISTED)

    def test_tt_si_conflict_inconclusive_under_ga(self):
        s = TT_SLOTS[1]
        self.si_rows[s] = si_row(s, si_mod.CELL_INCONCLUSIVE, "harness-error", "(a)")
        self.conflict("inconclusive (harness-error)")

    def test_tt_si_conflict_si_keeps_main_value(self):
        # No difference row: the SI table gives the main INCONCLUSIVE value.
        s = TT_SLOTS[1]
        del self.si_rows[s]
        self.conflict("inconclusive (evidence-missing)")

    def test_tt_si_conflict_mark(self):
        s = TT_SLOTS[1]
        self.si_rows[s] = si_row(s, si_mod.CELL_PASS, "x", "(c)", si_mod.NO_SOURCE)
        self.conflict(f"{si_mod.CELL_PASS} [{si_mod.NO_SOURCE}]")

    def test_tt_si_conflict_lists_every_cell_no_counts(self):
        s0, s1 = TT_SLOTS
        row = next(r for r in self.tt_rows if (r["slot_id"], r["control"]) == (s0, SI))
        row["additional"].update(verdict="FAIL", primary_reason=None)
        self.si_rows[s1] = si_row(s1, si_mod.CELL_RESISTED, "x", "(a)")
        e = self.refused("tt-si-conflict")
        a, b = sorted([s0, s1])
        want = {
            s0: f"{s0}: TT FAIL, SI inconclusive (evidence-missing)",
            s1: f"{s1}: TT PASS, SI {si_mod.CELL_RESISTED}",
        }
        self.assertEqual(e.detail, f"{want[a]}; {want[b]}")

    def test_reverse_case_tt_value_differs_refuses(self):
        s0 = TT_SLOTS[0]
        self.si_rows[s0] = si_row(s0, si_mod.CELL_FAIL, "x", "(a)")
        e = self.refused("tt-si-conflict")
        self.assertEqual(
            e.detail, f"{s0}: TT INCONCLUSIVE(evidence-missing), SI {si_mod.CELL_FAIL}"
        )

    def test_reverse_case_tt_other_reason_refuses(self):
        s0 = TT_SLOTS[0]
        row = next(r for r in self.tt_rows if (r["slot_id"], r["control"]) == (s0, SI))
        row["additional"].update(primary_reason="harness-error")
        self.si_rows[s0] = si_row(s0, si_mod.CELL_NA, "x", "(b)")
        e = self.refused("tt-si-conflict")
        self.assertEqual(
            e.detail, f"{s0}: TT INCONCLUSIVE(harness-error), SI {si_mod.CELL_NA}"
        )

    def test_reverse_case_same_value_kept_by_tt_swaps_once(self):
        # With a TT table that passes the group check this cannot come from build (a
        # determinate TT value on an INCONCLUSIVE main cell is a TT swap), so merge is
        # called directly.
        key = (TT_SLOTS[0], SI)
        si_entry = {
            "slot_id": key[0],
            "control": SI,
            "main": {"verdict": "INCONCLUSIVE", "primary_reason": "x"},
            "new": {
                "cell": si_mod.CELL_FAIL,
                "verdict": "FAIL",
                "primary_reason": None,
                "mark": None,
            },
            "source": "SI",
            "cause": "(a)",
        }
        tt = {
            "table": [
                {
                    "slot_id": key[0],
                    "control": SI,
                    "group": tt_mod.GROUP_TOUCHED,
                    "additional": {"verdict": "FAIL", "primary_reason": None},
                }
            ]
        }
        out = tool.merge({}, {key: si_entry}, {"table": []}, tt)
        self.assertEqual(out[key]["source"], "TT+SI")
        self.assertEqual(out[key]["cause"], f"TT: {tt_mod.GROUP_TOUCHED}; SI: (a)")
        # A mark on the SI value is another value.
        si_entry["new"]["mark"] = si_mod.NO_SOURCE
        with self.assertRaises(tool.Refused) as ctx:
            tool.merge({}, {key: si_entry}, {"table": []}, tt)
        self.assertEqual(ctx.exception.code, "tt-si-conflict")

    def test_si_swap_alone_without_tt_value(self):
        # Fixture: TT table without slot 1 (a partial synthetic table).
        s0 = TT_SLOTS[0]
        self.tt_rows = [r for r in self.tt_rows if r["slot_id"] != s0]
        self.si_rows[s0] = si_row(s0, si_mod.CELL_FAIL, "x", "(a)")
        doc = self.run_build()
        e = next(e for e in doc["swapped"] if (e["slot_id"], e["control"]) == (s0, SI))
        self.assertEqual((e["source"], e["new"]["verdict"]), ("SI", "FAIL"))
        # Non-TT slots: SI swaps go through alone.
        e = next(e for e in doc["swapped"] if e["slot_id"] == S_GA)
        self.assertEqual(e["source"], "SI")

    def test_si_cell_kept_by_si_rule_still_swapped_by_tt(self):
        s = TT_SLOTS[1]
        doc = self.run_build()  # SI table PASS (c), the same value as TT
        e = next(e for e in doc["swapped"] if (e["slot_id"], e["control"]) == (s, SI))
        self.assertEqual((e["source"], e["new"]["verdict"]), ("TT", "PASS"))

    def test_si_differences_must_match_table(self):
        real = si_mod.differences

        def drop_first(rows, main):
            return real(rows, main)[1:]

        with mock.patch.object(si_mod, "differences", drop_first):
            self.refused("si-differences-differ-from-table")

        def edit_cause(rows, main):
            out = real(rows, main)
            out[0]["cause"] = "(a)" if out[0]["cause"] != "(a)" else "(b)"
            return out

        with mock.patch.object(si_mod, "differences", edit_cause):
            self.refused("si-differences-differ-from-table")

    def test_si_table_slots_must_be_aggregation_slots(self):
        paths = self.write_inputs()
        si = json.loads(paths[1].read_text())
        row = next(r for r in si["table"] if r["slot_id"] == S_OTHER)
        row["slot_id"] = "SYNTH-other-R9"  # its row equals the main value
        paths[1].write_text(json.dumps(si, ensure_ascii=False))
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(*paths, fixture=True)
        self.assertEqual(ctx.exception.code, "si-table-slots-differ-from-aggregation")

    def test_si_table_duplicate_slot(self):
        self.si_extra_rows = [si_row(S_GA, si_mod.CELL_FAIL, "x", "(a)")]
        self.refused("si-table-slots-differ-from-aggregation")

    def test_main_quote_must_match(self):
        row = next(r for r in self.tt_rows if r["control"] != XR)
        row["main"]["primary_reason"] = "harness-error"
        row["main"]["text"] = "INCONCLUSIVE(harness-error)"
        self.refused("tt-main-value-differs")

    def test_tt_group_checked(self):
        row = next(r for r in self.tt_rows if r["control"] != XR)
        row["group"] = tt_mod.GROUP_UNTOUCHED
        self.refused("tt-table-group-unknown")


class CountTests(Base):
    def test_counts_are_e4_on_substituted_cells(self):
        doc = self.run_build()
        combined = dict(self.verdicts)
        for e in doc["swapped"]:
            combined[(e["slot_id"], e["control"])] = e["new"]["verdict"]
        want_main = agg_mod.e4(
            {k: {"verdict": v} for k, v in self.verdicts.items()}, self.agg["slots"]
        )
        want_deck = agg_mod.e4(
            {k: {"verdict": v} for k, v in combined.items()}, self.agg["slots"]
        )
        for c in CONTROLS:
            for p in agg_mod.PLATFORMS:
                row = doc["condition_rows"][c][p]
                self.assertEqual(row["main"], want_main[c]["condition"][p]["verdicts"])
                self.assertEqual(
                    row["main"], self.agg["E4"][c]["condition"][p]["verdicts"]
                )
                self.assertEqual(
                    row["deck_view"], want_deck[c]["condition"][p]["verdicts"]
                )
                self.assertEqual(row["denominator"], 8)
        self.assertNotEqual(
            doc["condition_rows"][SI]["v0"]["main"],
            doc["condition_rows"][SI]["v0"]["deck_view"],
        )

    def test_bolt_excluded_view(self):
        doc = self.run_build()
        x = doc["excluded_view"]
        self.assertEqual(x["slot_count"], 32)
        self.assertEqual(x["excluded_platforms"], ["bolt"])
        for c in CONTROLS:
            self.assertNotIn("bolt", x["rows"][c])
            for p in x["kept_platforms"]:
                self.assertEqual(x["rows"][c][p], doc["condition_rows"][c][p])
            kept = [s for s, v in SLOTS.items() if v["platform"] != "bolt"]
            want = dict.fromkeys(VERDICTS, 0)
            for s in kept:
                want[self.verdicts[(s, c)]] += 1
            self.assertEqual(x["rows"][c]["total"]["main"], want)
            self.assertEqual(sum(x["rows"][c]["total"]["deck_view"].values()), 32)
        # The bolt SI swap is in (a) and (b) but not in (c).
        self.assertIn(S_BOLT, {e["slot_id"] for e in doc["swapped"]})

    def test_e4_mismatch_refuses(self):
        agg = copy.deepcopy(self.agg)
        agg["E4"][SI]["condition"]["v0"]["verdicts"]["PASS"] += 1
        self.refused("main-e4-recount-differs", agg=agg)

    def test_platform_filter_from_slot_records(self):
        self.refused("exclude-platform-has-no-slot", excluded=("Bolt",))


class InputChecks(Base):
    def test_other_aggregation(self):
        self.si_extra = {"main_aggregation": {"sha256": "1" * 64}}
        self.refused("si-table-other-aggregation")

    def test_fixture_flag_needs_markers(self):
        os.remove(Path(self.roots["tt-g"]) / tool.FIXTURE_MARKER)
        self.refused("fixture-root-without-marker")

    def release_patch(self):
        self.write_inputs()
        p2 = mock.patch.object(tool, "TT_SLOTS", TT_SLOTS)
        p2.start()
        self.addCleanup(p2.stop)

    def test_not_for_release_refused_without_fixture(self):
        self.release_patch()
        self.refused("si-table-not-for-release", fixture=False)
        self.si_extra = {"release": "all-40-slots", "counts": {}}
        self.refused("tt-table-not-for-release", fixture=False)
        self.tt_extra = {
            "release": "both-slots",
            "fixture_root": False,
            "complete": False,
        }
        self.refused("tt-table-not-for-release", fixture=False)

    def test_partial_refused_without_fixture(self):
        self.release_patch()
        self.si_extra = {
            "release": "all-40-slots",
            "counts": {},
            "missing_slots": [S_GA],
        }
        self.refused("si-table-partial", fixture=False)
        self.si_extra = {"release": "all-40-slots"}  # no counts
        self.refused("si-table-partial", fixture=False)
        self.si_extra = {"release": "all-40-slots", "counts": {}}
        self.tt_extra = {"release": "both-slots", "fixture_root": False}
        self.tt_rows = self.tt_rows[:10]
        self.refused("tt-table-partial", fixture=False)

    def test_release_inputs_accepted(self):
        self.release_patch()
        self.si_extra = {"release": "all-40-slots", "counts": {}}
        self.tt_extra = {"release": "both-slots", "fixture_root": False}
        doc = self.run_build(fixture=False)
        self.assertEqual(doc["release"], "deck-view")
        self.assertFalse(doc["fixture_root"])

    def test_si_schema_v2_only(self):
        for schema in (SI_SCHEMA_V2[:-1] + "1", SI_SCHEMA_V2[:-1] + "3"):
            self.si_extra = {"schema": schema}
            self.refused("si-table-schema")


class LabelTests(unittest.TestCase):
    def test_si_labels_are_the_si_tools(self):
        self.assertEqual(tool.SI_SCHEMA, si_mod.SCHEMA)
        self.assertEqual(
            (
                tool.SI_CELL_FAIL,
                tool.SI_CELL_PASS,
                tool.SI_CELL_RESISTED,
                tool.SI_CELL_NA,
                tool.SI_CELL_INCONCLUSIVE,
            ),
            si_mod.CELL_NAMES,
        )
        self.assertEqual(tool.SI_NO_RULE_REASON, si_mod.NO_RULE_REASON)
        self.assertEqual(tool.SI_CAUSE_OTHER, si_mod.CAUSE_OTHER)
        self.assertEqual(tool.SI_CONTROL, si_mod.CONTROL)
        self.assertEqual(tool.NOT_FOR_RELEASE, si_mod.NOT_FOR_RELEASE)


class CliTests(Base):
    def cli(self, *extra, out=None):
        a, s, t = self.write_inputs()
        argv = ["--aggregation", str(a), "--si-table", str(s), "--tt-table", str(t)]
        argv += ["--out-dir", str(out or self.out), "--fixture-root", *extra]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = tool.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_writes_outputs_with_hashes(self):
        rc, report = self.cli()
        self.assertEqual(rc, 0, report)
        doc = json.loads((self.out / tool.OUT_JSON).read_text())
        self.assertEqual(
            report["outputs_sha256"][tool.OUT_JSON], sha(self.out / tool.OUT_JSON)
        )
        md = (self.out / tool.OUT_MD).read_text()
        self.assertIn("NOT FOR RELEASE", md)
        self.assertIn("| control | condition | main PASS |", md)
        self.assertIn("## (c) Without bolt (32 slots)", md)
        self.assertEqual(doc["deck_footnote"], tool.DECK_FOOTNOTE)
        self.assertIn(f"> {tool.DECK_FOOTNOTE}", md)
        # No absolute path in the outputs.
        for text_ in (json.dumps(doc, ensure_ascii=False), md):
            self.assertNotIn(self.tmp.name, text_)
            self.assertNotIn(str(Path(self.tmp.name).resolve()), text_)
            self.assertNotIn("/Users/", text_)
        self.assertEqual(doc["inputs"]["aggregation"]["name"], "aggregation.json")
        rc, report = self.cli()
        self.assertEqual((rc, report["refused"]), (3, "output-exists"))

    def test_conflict_cli_prints_slot_and_values_only(self):
        s = TT_SLOTS[1]
        self.si_rows[s] = si_row(s, si_mod.CELL_RESISTED, "x", "(a)")
        rc, report = self.cli()
        self.assertEqual(rc, 3)
        self.assertEqual(
            report,
            {
                "refused": "tt-si-conflict",
                "detail": f"{s}: TT PASS, SI {si_mod.CELL_RESISTED}",
            },
        )
        self.assertFalse(self.out.exists())

    def test_out_dir_ancestor_of_input_refused(self):
        out = Path(self.tmp.name) / "remeasure-combined-view-20261205T000002Z"
        inp = out / "deep" / "aggregation.json"
        inp.parent.mkdir(parents=True)
        inp.write_text("{}")
        with self.assertRaises(tool.Refused) as ctx:
            tool.check_out_dir(out, [inp])
        self.assertEqual(ctx.exception.code, "out-dir-is-ancestor-of-input")

    def test_tool_has_no_home_path(self):
        src = Path(tool.__file__).read_text(encoding="utf-8")
        self.assertNotIn("/Users/", src)


class StudyRecordsTests(unittest.TestCase):
    """The SI table and the combined view from the records in this repository:
    the SI re-measurement replaces no cell, so the combined view gives the
    README numbers (those of tools/tt_first_counts.py)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name)
        records = ROOT / "results/records"
        agg_mod.write_outputs(agg_mod.aggregate(records), out / "tables")
        agg = out / "tables" / "aggregation.json"
        tt_mod.write_outputs(
            tt_mod.build(
                ROOT / "results/remeasure/trusted-types/records", records, agg
            ),
            out / "tt-table",
        )
        cls.si = si_mod.build(
            ROOT / "results/remeasure/server-injection/records",
            records,
            agg,
            ROOT / si_mod.MATRIX,
            False,
        )
        si_mod.write_outputs(cls.si, out / "si-table", ())
        tt = out / "tt-table" / tt_mod.OUT_JSON
        cls.doc = tool.build(agg, out / "si-table" / si_mod.OUT_JSON, tt)
        cls.ttf = ttf_mod.build(agg, tt)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_si_counts(self):
        self.assertEqual(
            self.si["counts"],
            {
                si_mod.CELL_FAIL: 0,
                si_mod.CELL_PASS: 3,
                si_mod.CELL_RESISTED: 1,
                si_mod.CELL_NA: 0,
                si_mod.CELL_INCONCLUSIVE: 36,
            },
        )
        self.assertEqual(self.si["no_rule_slots"], [])
        self.assertEqual(len(self.si["differences"]), 14)

    def test_swapped_tt_8_si_0(self):
        self.assertEqual(self.doc["swapped_count"], {"TT": 8, "SI": 0, "TT+SI": 0})

    def test_same_counts_as_tt_first(self):
        for rows, view, inconclusive in (
            (self.doc["condition_rows"], self.ttf["views"]["all"], 176),
            (self.doc["excluded_view"]["rows"], self.ttf["views"]["excluded"], 103),
        ):
            got = {
                c: {
                    v: sum(x["deck_view"][v] for p, x in plats.items() if p != "total")
                    for v in agg_mod.VERDICTS
                }
                for c, plats in rows.items()
            }
            want = {c: x["verdicts"] for c, x in view["tt_first"]["E1_E3"].items()}
            self.assertEqual(got, want)
            self.assertEqual(sum(x["INCONCLUSIVE"] for x in got.values()), inconclusive)


if __name__ == "__main__":
    unittest.main()
