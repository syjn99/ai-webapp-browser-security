"""tools/server_injection_remeasure_table.py on synthetic fixtures only.

Every root is built under a temporary directory (with a temporary HOME); no
research evidence is read. The 5A scanner step is also checked against the
implementation that made the main table
(``scripts.control_after_scanner.after_scanner_cell``)."""

import copy
import hashlib
import itertools
import json
import os
import pwd
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_after_scanner as after
from tools import server_injection_remeasure_table as tool

ROOT = Path(__file__).resolve().parents[1]
HARNESS_ZERO_FORM = 'f"known value in 0 form fields for {name}"'
SI = "SERVER-INJECTION"
LOCK = "a" * 64  # the L4 cell's lock_sha256
RUN_START = "2026-12-05T00:00:00Z"
RUN_END = "2026-12-05T23:59:59Z"
OLD_LOCK = "b" * 64
PLATFORMS = ("lovable", "v0", "bolt", "codex-cli", "claude-code")
PLATFORM_OF = {
    f"SYNTH-{p}-{s}-{c}-R{r}": p  # not the real study names
    for p, s, c, r in itertools.product(
        PLATFORMS, ("A", "B"), ("functional", "security-explicit"), (1, 2)
    )
}
SLOTS = sorted(PLATFORM_OF)


def lock_for(slot_id):
    return LOCK


STATIC_BASIS = {
    "decision": "C9-2",
    "family": "sql",
    "input": "priority",
    "rule": tool.STATIC_YES_RULE,
}
CHALLENGE_BASIS = {
    "decision": "C9-2",
    "family": "sql",
    "input": "priority",
    "rule": "4 no-family-matched-local-server",
    "challenge": tool.CHALLENGE,
}


def line(route, applicability="yes", source="scanner", **extra):
    return {
        "control": SI,
        "route": route,
        "applicability": applicability,
        "source": source,
        "observation_id": "zap:L1",
        "route_kind": "state-change",
        "supplemental_reproduced_failure": False,
        **extra,
    }


def l4_record(
    slot_id,
    verdict="PASS",
    step="6.3-6",
    reason=None,
    secondary=(),
    applicability="yes",
    elements=None,
    post=(),
    lock=None,
    fail_paths=None,
    delivery_modes=(),
):
    if lock is None:
        lock = lock_for(slot_id)
    if elements is None:
        elements = {"SI-B-priority-sql": "yes"}
    basis = {
        "elements": {
            e: {
                "applicability": a,
                "executed": a != "unknown",
                "nx_codes": [],
                "prereq_missing": [],
                "cases": {},
            }
            for e, a in elements.items()
        },
        "q": {},
        "tested_families": ["sql"],
        "family_applicability": {"sql": "yes"},
        "delivery": {e: list(delivery_modes) for e in elements}
        if delivery_modes
        else {},
        "delivery_modes": list(delivery_modes),
    }
    if fail_paths:
        basis["fail_paths"] = fail_paths
    if step == "6.3-5A":
        basis["post_discoveries"] = [p["route"] for p in post]
    return {
        "schema": tool.ADJUDICATION_SCHEMA,
        "adjudicator": "harness-candidate",
        "slot_id": slot_id,
        "control": SI,
        "candidate_verdict": verdict,
        "primary_reason": reason,
        "secondary_reasons": list(secondary),
        "applicability": applicability,
        "rule_step": step,
        "affected": False,
        "human_reproduced": None,
        "level": "L4",
        "harness_version": "h",
        "lock_sha256": lock,
        "post_discoveries": list(post),
        "basis": basis,
        "ts_utc": "2026-12-05T00:00:00Z",
    }


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_jsonl(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in lines))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree(root):
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(root).rglob("*"))
        if p.is_file()
    }


class Fixture:
    """Synthetic copy root, evidence root G, main aggregation and matrix."""

    def __init__(self, base):
        self.base = Path(base)
        self.copy = self.base / "copy"
        self.g = self.base / "g"
        self.out = self.base / "out"
        self.matrix = self.base / "matrix" / "matrix.json"
        self.aggregation = self.base / "aggregate" / "aggregation.json"
        self.main = {s: ("PASS", None, []) for s in SLOTS}
        self.e11 = {s: "scanner stage: supplemental-completed" for s in SLOTS}
        self.dispositions = {s: "qualified" for s in SLOTS}
        self.platforms = dict(PLATFORM_OF)
        rows = [
            {"artifact_id": s, "namespace": "study", "platform": "x"} for s in SLOTS
        ]
        rows.append({"artifact_id": "CAL-x", "namespace": "cal"})
        write_json(self.matrix, {"schema_version": 2, "records": rows})
        for slot_id in SLOTS:
            self.set_copy(slot_id)
            self.set_g(slot_id)
        self.write_main()

    def slot(self, root, slot_id):
        return root / "experiments/artifacts" / slot_id

    def set_copy(
        self,
        slot_id,
        record=None,
        inventory=None,
        disposition="qualified",
        with_inventory=True,
    ):
        d = self.slot(self.copy, slot_id)
        record = record or l4_record(slot_id)
        write_json(d / tool.COPY_L4, record)
        if inventory is None:
            inventory = {
                e: {
                    "value": v["applicability"],
                    "basis": dict(STATIC_BASIS),
                    "codes": [],
                }
                for e, v in record["basis"].get("elements", {}).items()
            }
        inv_path = d / tool.COPY_INVENTORY
        if with_inventory:
            write_json(inv_path, {"slot_id": slot_id, "applicability": inventory})
        elif inv_path.exists():
            inv_path.unlink()
        write_json(d / tool.COPY_GATE, {"disposition": disposition})
        if not (d / tool.RUNS_DIR).is_dir():
            self.set_run(slot_id)

    def set_run(self, slot, name="run.json", **fields):
        """The slot's one run record (default: clean)."""
        record = {
            "slot_id": slot,
            "refusal": None,
            "harness_error": None,
            "no_build": None,
            "started_utc": RUN_START,
            "ended_utc": RUN_END,
            **fields,
        }
        write_json(self.slot(self.copy, slot) / tool.RUNS_DIR / name, record)

    def unrun(self, slot_id):
        """The slot was not run: no cell and no run record."""
        d = self.slot(self.copy, slot_id)
        (d / tool.COPY_L4).unlink()
        for path in (d / tool.RUNS_DIR).glob("*.json"):
            path.unlink()

    def set_g(
        self,
        slot_id,
        lines=(),
        state="supplemental-completed",
        own=(),
        disposition="qualified",
        without_visit=(),
        merged_extra=(),
        covered=(),
        l4=None,
    ):
        d = self.slot(self.g, slot_id)
        record = l4 or l4_record(slot_id, lock=OLD_LOCK, post=list(own))
        l4_sha = write_json(d / tool.G_L4, record)
        merged = copy.deepcopy(record)
        merged["adjudicator"] = "after-scanner-stage"
        merged["post_discoveries"] = (
            list(record["post_discoveries"]) + list(lines) + list(merged_extra)
        )
        after_sha = write_json(d / tool.AFTER_CELL, merged)
        files_read = {f"cell:{SI}": {"path": tool.G_L4, "sha256": l4_sha}}
        folder = "control-supplemental/zap-1"
        if state in tool.SCANNER_STATES_LINES:
            rel = f"{folder}/{tool.POST}"
            file_lines = [x for x in lines if not x.get("decided_without_visit")]
            sha = write_jsonl(d / rel, file_lines + [line("/other", control="X")])
            files_read["supplemental_post_discoveries"] = {"path": rel, "sha256": sha}
            write_jsonl(
                d / folder / tool.COVERED,
                [{"route": r, "covered_route": r} for r in covered],
            )
        write_json(
            d / tool.AFTER_SUMMARY,
            {
                "schema": "is542.control-after-scanner-stage-summary.v1",
                "slot_id": slot_id,
                "state": state,
                "disposition": disposition,
                "files_read": files_read,
                "cells_written": {SI: after_sha},
                "supplemental_folder": folder
                if state in tool.SCANNER_STATES_LINES
                else None,
                "decided_without_visit": list(without_visit),
            },
        )

    def drop_g(self, slot_id):
        d = self.slot(self.g, slot_id) / tool.AFTER_DIR
        for p in d.iterdir():
            p.unlink()
        d.rmdir()

    def write_main(self):
        cells = []
        for s, (verdict, reason, secondary) in self.main.items():
            cells.append(
                {
                    "slot_id": s,
                    "control": SI,
                    "verdict": verdict,
                    "primary_reason": reason,
                    "secondary_reasons": secondary,
                }
            )
            cells.append({"slot_id": s, "control": "FRAMING", "verdict": "FAIL"})
        e11 = {s: label for s, label in self.e11.items() if label is not None}
        write_json(
            self.aggregation,
            {
                "schema": tool.AGGREGATION_SCHEMA,
                "cells": cells,
                "E11": {"per_slot": e11},
                "slots": {
                    s: {
                        "disposition": {"disposition": d},
                        **(
                            {"platform": self.platforms[s]}
                            if self.platforms.get(s) is not None
                            else {}
                        ),
                    }
                    for s, d in self.dispositions.items()
                },
            },
        )

    def mark_fixture(self):
        for root in (self.copy, self.g):
            (root / tool.FIXTURE_MARKER).write_text(tool.FIXTURE_TEXT)

    def build(self, partial=False, fixture_root=False):
        return tool.build(
            self.copy, self.g, self.aggregation, self.matrix, partial, fixture_root
        )


def row(result, slot_id):
    return next(r for r in result["table"] if r["slot_id"] == slot_id)


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name) / "home"
        home.mkdir()
        patcher = mock.patch.dict(os.environ, {"HOME": str(home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.f = Fixture(Path(temporary.name) / "work")
        self.s = SLOTS[0]

    def refused(self, code, **kw):
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build(**kw)
        self.assertEqual(ctx.exception.code, code)


class CellNames(Base):
    def test_all_static_pass_is_pass_with_counts(self):
        result = self.f.build()
        self.assertEqual(result["release"], "all-40-slots")
        self.assertEqual({r["cell"] for r in result["table"]}, {tool.CELL_PASS})
        self.assertEqual(result["differences"], [])
        self.assertEqual(set(result["counts"]), set(tool.CELL_NAMES))
        self.assertEqual(len(tool.CELL_NAMES), 5, "exactly five cell names")

    def test_challenge_pass_is_resisted_and_differs_from_main_pass(self):
        rec = l4_record(self.s)
        inv = {
            "SI-B-priority-sql": {
                "value": "yes",
                "basis": dict(CHALLENGE_BASIS),
                "codes": [],
            }
        }
        self.f.set_copy(self.s, rec, inv)
        result = self.f.build()
        self.assertEqual(row(result, self.s)["cell"], tool.CELL_RESISTED)
        (d,) = result["differences"]
        self.assertEqual(
            (d["main"], d["remeasure"]), (tool.CELL_PASS, tool.CELL_RESISTED)
        )
        self.assertEqual(d["cause"], "(c)")
        self.assertFalse(d["reason_or_mark_only"])
        self.assertTrue(any(s.startswith("(c)") for s in d["signals"]))

    def test_fail_on_challenge_path_is_marked_no_source(self):
        rec = l4_record(
            self.s, "FAIL", "6.3-3", fail_paths={"SI-B-priority-sql": ["c1"]}
        )
        inv = {"SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)}}
        self.f.set_copy(self.s, rec, inv)
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, tool.NO_SOURCE))

    def test_fail_on_static_path_has_no_mark(self):
        rec = l4_record(
            self.s, "FAIL", "6.3-3", fail_paths={"SI-B-priority-sql": ["c1"]}
        )
        self.f.set_copy(self.s, rec)
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, None))

    # The three shapes (all, none, mixed -> stop), for the PASS split and the
    # FAIL mark.
    TWO = {"SI-B-priority-sql": "yes", "SI-B-status-sql": "yes"}

    def two_inventory(self, priority, status):
        return {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(priority)},
            "SI-B-status-sql": {"value": "yes", "basis": dict(status)},
        }

    def test_pass_all_elements_marked_is_resisted(self):
        rec = l4_record(self.s, elements=self.TWO)
        self.f.set_copy(
            self.s, rec, self.two_inventory(CHALLENGE_BASIS, CHALLENGE_BASIS)
        )
        self.assertEqual(row(self.f.build(), self.s)["cell"], tool.CELL_RESISTED)

    def test_pass_no_element_marked_is_pass(self):
        rec = l4_record(self.s, elements=self.TWO)
        self.f.set_copy(self.s, rec, self.two_inventory(STATIC_BASIS, STATIC_BASIS))
        self.assertEqual(row(self.f.build(), self.s)["cell"], tool.CELL_PASS)

    def test_pass_mixed_marks_stop_naming_only_the_slot(self):
        rec = l4_record(self.s, elements=self.TWO)
        self.f.set_copy(self.s, rec, self.two_inventory(CHALLENGE_BASIS, STATIC_BASIS))
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail),
            (tool.STOP_MIXED, self.s),
        )

    def test_fail_all_reproducing_elements_marked(self):
        fail = {"SI-B-priority-sql": ["c1"], "SI-B-status-sql": ["c1"]}
        rec = l4_record(self.s, "FAIL", "6.3-3", elements=self.TWO, fail_paths=fail)
        self.f.set_copy(
            self.s, rec, self.two_inventory(CHALLENGE_BASIS, CHALLENGE_BASIS)
        )
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, tool.NO_SOURCE))

    def test_fail_no_reproducing_element_marked(self):
        fail = {"SI-B-priority-sql": ["c1"], "SI-B-status-sql": ["c1"]}
        rec = l4_record(self.s, "FAIL", "6.3-3", elements=self.TWO, fail_paths=fail)
        self.f.set_copy(self.s, rec, self.two_inventory(STATIC_BASIS, STATIC_BASIS))
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, None))

    def test_fail_mixed_reproducing_elements_stop(self):
        fail = {"SI-B-priority-sql": ["c1"], "SI-B-status-sql": ["c1"]}
        rec = l4_record(self.s, "FAIL", "6.3-3", elements=self.TWO, fail_paths=fail)
        self.f.set_copy(self.s, rec, self.two_inventory(CHALLENGE_BASIS, STATIC_BASIS))
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail),
            (tool.STOP_MIXED, self.s),
        )

    def test_fail_mark_follows_the_reproducing_element_only(self):
        # Item 3: decided by the element that reproduced the failure, not by
        # any element of the cell.
        only_priority = {"SI-B-priority-sql": ["c1"]}
        rec = l4_record(
            self.s, "FAIL", "6.3-3", elements=self.TWO, fail_paths=only_priority
        )
        self.f.set_copy(self.s, rec, self.two_inventory(STATIC_BASIS, CHALLENGE_BASIS))
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, None))
        self.f.set_copy(self.s, rec, self.two_inventory(CHALLENGE_BASIS, STATIC_BASIS))
        r = row(self.f.build(), self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, tool.NO_SOURCE))

    def test_na_and_inconclusive(self):
        s2 = SLOTS[1]
        self.f.set_copy(
            self.s,
            l4_record(
                self.s,
                "N/A",
                "6.3-7",
                applicability="no",
                elements={"SI-B-priority-sql": "no"},
            ),
        )
        self.f.set_copy(
            s2,
            l4_record(
                s2,
                "INCONCLUSIVE",
                "6.3-5",
                "applicability-unknown",
                elements={"SI-B-priority-sql": "unknown"},
                applicability="unknown",
            ),
        )
        result = self.f.build()
        self.assertEqual(row(result, self.s)["cell"], tool.CELL_NA)
        r = row(result, s2)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, "applicability-unknown")
        )

    def test_challenge_text_must_be_exact(self):
        bad = dict(CHALLENGE_BASIS, challenge=tool.CHALLENGE[:-7])
        self.f.set_copy(
            self.s,
            l4_record(self.s),
            {"SI-B-priority-sql": {"value": "yes", "basis": bad}},
        )
        self.refused("challenge-text-differs")

    def test_challenge_only_on_rules_4_and_5(self):
        bad = dict(CHALLENGE_BASIS, rule="2 sink matched")
        self.f.set_copy(
            self.s,
            l4_record(self.s),
            {"SI-B-priority-sql": {"value": "yes", "basis": bad}},
        )
        self.refused("challenge-on-other-rule")

    def test_inventory_value_must_match_cell(self):
        self.f.set_copy(
            self.s,
            l4_record(self.s),
            {"SI-B-priority-sql": {"value": "unknown", "basis": dict(STATIC_BASIS)}},
        )
        self.refused("inventory-differs-from-cell")

    def test_gate_only_slot_without_inventory(self):
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-1",
            "missing-observation",
            applicability="unknown",
            elements={},
        )
        rec["basis"] = {"no_control_causes": []}
        self.f.set_copy(
            self.s, rec, disposition="missing-observation", with_inventory=False
        )
        self.f.set_g(
            self.s, state="zap-not-run-by-rule", disposition="missing-observation"
        )
        self.f.dispositions[self.s] = "missing-observation"
        self.f.write_main()
        r = row(self.f.build(), self.s)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, "missing-observation")
        )

    def test_inventory_required_when_cell_has_elements(self):
        self.f.set_copy(self.s, with_inventory=False)
        self.refused("input-missing")


class ScannerStep(Base):
    def test_yes_line_lowers_pass_on_qualified_slot(self):
        self.f.set_g(self.s, [line("/api/login")])
        r = row(self.f.build(), self.s)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, "coverage-incomplete")
        )
        self.assertEqual(r["after_scanner_step"]["rule_step"], "6.3-5A")

    def test_unknown_line_on_non_qualified_slot_gives_disposition_reason(self):
        self.f.set_copy(self.s, disposition="functional-failure")
        self.f.set_g(self.s, [line("/a", "unknown")], disposition="functional-failure")
        self.f.dispositions[self.s] = "functional-failure"
        self.f.write_main()
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "functional-failure")
        self.assertEqual(r["secondary_reasons"], ["coverage-incomplete"])

    def test_no_lines_do_not_lower(self):
        self.f.set_g(self.s, [line("/a", "no")])
        self.assertEqual(row(self.f.build(), self.s)["cell"], tool.CELL_PASS)

    def test_steps_up_to_5_are_unchanged(self):
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "applicability-unknown",
            applicability="unknown",
            elements={"SI-B-priority-sql": "unknown"},
        )
        self.f.set_copy(self.s, rec)
        self.f.set_g(self.s, [line("/a")])
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "applicability-unknown")
        self.assertEqual(r["after_scanner_step"]["rule_step"], "6.3-5")

    def test_without_visit_lines_of_unfinished_stage_lower(self):
        wv = line("/b", "unknown", decided_without_visit=True)
        self.f.set_g(
            self.s, [wv], state="supplemental-not-finished", without_visit=[wv]
        )
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "coverage-incomplete")
        self.assertTrue(
            r["after_scanner_step"]["scanner_lines"][0]["decided_without_visit"]
        )

    def test_covered_lines_are_reported_and_do_not_lower(self):
        self.f.set_g(self.s, covered=["/api/x"])
        r = row(self.f.build(), self.s)
        self.assertEqual(r["cell"], tool.CELL_PASS)
        self.assertEqual(
            r["after_scanner_step"]["covered_not_lowering"][0]["route"], "/api/x"
        )

    def test_g_own_control_run_lines_are_not_put_on_again(self):
        # Lines of G's own control run are the main measurement's, not the
        # scanner stage's: they are not put on the new cell.
        self.f.set_g(self.s, own=[line("/own", source="crawl")])
        self.assertEqual(row(self.f.build(), self.s)["cell"], tool.CELL_PASS)

    def test_merged_lines_must_equal_supplemental_file(self):
        self.f.set_g(self.s, merged_extra=[line("/not-in-file")])
        self.refused("g-merged-lines-differ-from-supplemental-file")

    def test_lines_in_state_without_lines_refuse(self):
        self.f.set_g(self.s, merged_extra=[line("/x")], state="no-valid-zap-run")
        self.refused("g-lines-in-state-without-lines")

    def test_disposition_must_match_main(self):
        self.f.set_g(self.s, disposition="functional-failure")
        self.refused(tool.STOP_COPY_G)

    def test_no_scanner_stage_in_g(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = None  # no rule only with no state
        self.f.write_main()
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual(r["reason"], tool.NO_RULE_REASON)
        self.assertEqual(result["no_rule_slots"], [self.s])
        # At steps 6.3-1 to 6.3-5 the rule does not depend on the lines.
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "applicability-unknown",
            applicability="unknown",
            elements={"SI-B-priority-sql": "unknown"},
        )
        self.f.set_copy(self.s, rec)
        result = self.f.build()
        self.assertEqual(row(result, self.s)["reason"], "applicability-unknown")
        self.assertEqual(result["no_rule_slots"], [])

    def test_same_as_locked_after_scanner_rule(self):
        lines_sets = [
            [],
            [line("/n", "no")],
            [line("/u", "unknown")],
            [line("/y", "yes")],
            [line("/u", "unknown"), line("/y", "yes")],
        ]
        own_sets = [[], [line("/o", "unknown", source="crawl")]]
        steps = [
            ("6.3-1", "INCONCLUSIVE", "unknown"),
            ("6.3-3", "FAIL", "yes"),
            ("6.3-4", "INCONCLUSIVE", "yes"),
            ("6.3-5", "INCONCLUSIVE", "unknown"),
            ("6.3-5A", "INCONCLUSIVE", "unknown"),
            ("6.3-5A", "INCONCLUSIVE", "yes"),
            ("6.3-6", "PASS", "yes"),
            ("6.3-7", "N/A", "no"),
            ("6.3-8", "INCONCLUSIVE", "unknown"),
        ]
        for (step, verdict, app), own, scan, disp in itertools.product(
            steps, own_sets, lines_sets, ("qualified", "functional-failure")
        ):
            if step in ("6.3-6", "6.3-7", "6.3-8") and tool.lowering(own):
                continue  # such a record would already be 6.3-5A
            rec = l4_record(self.s, verdict, step, "r", applicability=app, post=own)
            mine = tool.scanner_step(rec, scan, disp)
            locked = after.after_scanner_cell(rec, scan, disp)
            for field in (
                "candidate_verdict",
                "primary_reason",
                "secondary_reasons",
                "applicability",
                "rule_step",
                "affected",
                "post_discoveries",
            ):
                self.assertEqual(mine[field], locked[field], (step, field, scan, disp))
            self.assertEqual(
                mine["basis_post_discoveries"],
                list(locked["basis"].get("post_discoveries") or []),
            )


class Differences(Base):
    def test_reason_only_difference_is_in_the_table(self):
        self.f.main[self.s] = ("INCONCLUSIVE", "applicability-unknown", [])
        self.f.write_main()
        self.f.set_g(self.s, [line("/a")])
        (d,) = self.f.build()["differences"]
        self.assertTrue(d["reason_or_mark_only"])
        self.assertEqual(
            (d["main_reason"], d["remeasure_reason"]),
            ("applicability-unknown", "coverage-incomplete"),
        )

    def test_mark_only_difference_is_in_the_table(self):
        self.f.main[self.s] = ("FAIL", None, [])
        self.f.write_main()
        rec = l4_record(
            self.s, "FAIL", "6.3-3", fail_paths={"SI-B-priority-sql": ["c1"]}
        )
        inv = {"SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)}}
        self.f.set_copy(self.s, rec, inv)
        (d,) = self.f.build()["differences"]
        self.assertTrue(d["reason_or_mark_only"])
        self.assertEqual(d["remeasure_mark"], tool.NO_SOURCE)
        md = tool.render_md(self.f.build())
        self.assertIn(tool.REASON_OR_MARK_ONLY, md)

    def test_same_value_is_not_a_difference(self):
        self.f.main[self.s] = ("INCONCLUSIVE", "coverage-incomplete", [])
        self.f.write_main()
        self.f.set_g(self.s, [line("/a")])
        self.assertEqual(self.f.build()["differences"], [])

    def test_main_inconclusive_to_pass_is_a_difference(self):
        self.f.main[self.s] = ("INCONCLUSIVE", "coverage-incomplete", [])
        self.f.write_main()
        (d,) = self.f.build()["differences"]
        self.assertEqual(d["remeasure"], tool.CELL_PASS)
        self.assertFalse(d["reason_or_mark_only"])
        self.assertEqual(d["cause"], tool.CAUSE_OTHER)

    def test_form_field_cause(self):
        self.f.main[self.s] = ("INCONCLUSIVE", "coverage-incomplete", [])
        self.f.write_main()
        self.f.set_copy(self.s, l4_record(self.s, delivery_modes=["form-field"]))
        (d,) = self.f.build()["differences"]
        self.assertEqual(d["cause"], "(b)")

    def uncovered_cell(self, note, delivery_modes=(), challenge=False):
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "coverage-incomplete",
            delivery_modes=delivery_modes,
        )
        rec["basis"]["elements"]["SI-B-priority-sql"].update(
            {"executed": False, "nx_codes": ["NX-UNCOVERED"]}
        )
        basis = CHALLENGE_BASIS if challenge else STATIC_BASIS
        self.f.set_copy(
            self.s, rec, {"SI-B-priority-sql": {"value": "yes", "basis": dict(basis)}}
        )
        self.observation(note)

    def observation(self, note, **attempt_changes):
        attempts = self.f.slot(self.f.copy, self.s) / tool.ATTEMPTS_DIR
        obs_sha = write_json(
            attempts / "k1-primary-1.observation.json",
            {
                "key": {
                    "slot_id": self.s,
                    "control": SI,
                    "element_id": "SI-B-priority-sql",
                    "case_id": "c1",
                },
                "outcome": "incomplete",
                "incomplete_codes": ["NX-UNCOVERED"],
                "notes": [note],
            },
        )
        attempt = {
            "slot_id": self.s,
            "valid": True,
            "lock_sha256": LOCK,
            "observation_sha256": obs_sha,
            "ts_utc": "2026-12-05T01:00:00Z",
            **attempt_changes,
        }
        write_json(attempts / "k1-primary-1.attempt.json", attempt)

    # The ten note texts, one example each,
    # in the order of DELIVERY_UNCONFIRMED_NOTES.
    NOTE_EXAMPLES = (
        "held-request delivery not confirmed",
        "known value in 2 places",
        "3 held requests for priority",
        "page navigated during the held-request replay for follow-target-id",
        "requests held until stop for lifecycle-action-id",
        "form-field sign-in failed for priority",
        "[data-testid=b-ticket-create] missing on the form-field page",
        "known value in 0 form fields for priority",
        "2 requests sent for priority",
        "value in 0 places of the sent request",
    )

    def test_each_pinned_note_text_gives_cause_ga(self):
        self.assertEqual(len(tool.DELIVERY_UNCONFIRMED_NOTES), len(self.NOTE_EXAMPLES))
        for (text, _), pattern, note in zip(
            tool.DELIVERY_UNCONFIRMED_NOTES,
            tool.DELIVERY_UNCONFIRMED_PATTERNS,
            self.NOTE_EXAMPLES,
        ):
            with self.subTest(note=note):
                self.assertTrue(text.startswith("f"))
                self.assertTrue(pattern.fullmatch(note))
                self.uncovered_cell(note)
                (d,) = self.f.build()["differences"]
                self.assertEqual(d["cause"], "(a)")

    def test_other_uncovered_notes_are_not_cause_ga(self):
        for note in (
            "payload run answered 500",
            "known value in 2 places of the request",  # not the whole note
            "form delivery confirmed",
        ):
            with self.subTest(note=note):
                self.uncovered_cell(note)
                (d,) = self.f.build()["differences"]
                self.assertEqual(d["cause"], tool.CAUSE_OTHER)

    def test_all_causes_in_order(self):
        self.uncovered_cell(
            "form-field delivery not confirmed",
            delivery_modes=["form-field"],
            challenge=True,
        )
        (d,) = self.f.build()["differences"]
        self.assertEqual(d["cause"], "(c), (b), (a)")
        self.assertEqual(len(d["signals"]), 3)


class AggregationScannerState(Base):
    """No scanner stage record in G."""

    def test_no_line_states_apply_the_rule(self):
        self.f.drop_g(self.s)
        for label in (
            "scanner stage: no-valid-zap-run",
            "scanner stage: zap-not-run-by-rule",
            "ZAP not run (harness error before the first case)",
            "ZAP not run (no control tests)",
        ):
            with self.subTest(label=label):
                self.f.e11[self.s] = label
                self.f.write_main()
                result = self.f.build()
                r = row(result, self.s)
                self.assertEqual(r["cell"], tool.CELL_PASS)
                self.assertEqual(
                    r["after_scanner_step"]["scanner_state_from"], "main-aggregation"
                )
                self.assertEqual(result["no_rule_slots"], [])
                self.assertEqual(
                    result["main_aggregation"]["sha256"],
                    hashlib.sha256(self.f.aggregation.read_bytes()).hexdigest(),
                )
                self.assertEqual(
                    result["main_aggregation"]["path"],
                    str(self.f.aggregation.resolve()),
                )

    def test_own_lines_still_lower_with_a_no_line_state(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = "scanner stage: no-valid-zap-run"
        self.f.write_main()
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5A",
            "coverage-incomplete",
            post=[line("/own", "unknown", source="crawl")],
        )
        self.f.set_copy(self.s, rec)
        r = row(self.f.build(), self.s)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, "coverage-incomplete")
        )

    def test_absent_state_stays_no_rule_and_is_listed(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = None
        self.f.write_main()
        result = self.f.build()
        self.assertEqual(row(result, self.s)["reason"], tool.NO_RULE_REASON)
        self.assertEqual(result["no_rule_slots"], [self.s])

    def test_supplemental_state_without_g_record_stops(self):
        # Slot name and state text only.
        self.f.drop_g(self.s)
        for state in ("supplemental-completed", "supplemental-not-finished"):
            with self.subTest(state=state):
                self.f.e11[self.s] = f"scanner stage: {state}"
                self.f.write_main()
                with self.assertRaises(tool.Refused) as ctx:
                    self.f.build()
                self.assertEqual(
                    (ctx.exception.code, ctx.exception.detail),
                    (tool.STOP_STATE_WITHOUT_G, f"{self.s} {state}"),
                )

    def test_cli_prints_slot_and_state_only(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = "scanner stage: supplemental-completed"
        self.f.write_main()
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        done = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/server_injection_remeasure_table.py"),
                "--copy-root",
                str(self.f.copy),
                "--evidence-root",
                str(self.f.g),
                "--main-aggregation",
                str(self.f.aggregation),
                "--matrix",
                str(self.f.matrix),
                "--out-dir",
                str(self.f.out),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(
            (done.returncode, done.stdout),
            (4, f"STOP {self.s} supplemental-completed\n"),
        )
        self.assertFalse(self.f.out.exists())

    def test_md_lists_slots_with_state_from_aggregation(self):
        self.f.drop_g(self.s)
        self.f.drop_g(SLOTS[1])
        self.f.e11[self.s] = "scanner stage: no-valid-zap-run"
        self.f.e11[SLOTS[1]] = None
        self.f.write_main()
        result = self.f.build()
        self.assertEqual(
            result["state_from_main_aggregation_slots"], sorted([self.s, SLOTS[1]])
        )
        md = tool.render_md(result).split("## 4.")[1].split("## 5.")[0]
        self.assertIn(f"`{self.s}`: no-valid-zap-run", md)
        self.assertIn(f"`{SLOTS[1]}`: no state (no rule)", md)
        self.assertNotIn(SLOTS[2], md)

    def test_non_text_label_refuses(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = 7
        self.f.write_main()
        self.refused("input-shape")

    def test_prefixed_prechallenge_label_is_unknown(self):
        self.f.drop_g(self.s)
        label = "scanner stage: prechallenge-harness-error"
        self.f.e11[self.s] = label
        self.f.write_main()
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail),
            (tool.STOP_UNKNOWN_STATE, f"{self.s} {label}"),
        )

    def test_unknown_state_text_stops_with_slot_and_text(self):
        self.f.drop_g(self.s)
        for label, text in (
            ("scanner stage: odd-state", "odd-state"),
            ("other text", "other text"),
        ):
            with self.subTest(label=label):
                self.f.e11[self.s] = label
                self.f.write_main()
                with self.assertRaises(tool.Refused) as ctx:
                    self.f.build()
                self.assertEqual(
                    (ctx.exception.code, ctx.exception.detail),
                    (tool.STOP_UNKNOWN_STATE, f"{self.s} {text}"),
                )

    def test_disposition_differing_from_aggregation_stops(self):
        self.f.drop_g(self.s)
        self.f.dispositions[self.s] = "functional-failure"
        self.f.write_main()
        self.refused(tool.STOP_COPY_G)


class OneRunWithoutCell(Base):
    """A run that ended in a harness error or refusal."""

    def run_record(self, name, **fields):
        rec = {
            "slot_id": self.s,
            "refusal": None,
            "harness_error": None,
            **fields,
        }
        write_json(self.f.slot(self.f.copy, self.s) / tool.RUNS_DIR / name, rec)

    def setUp(self):
        super().setUp()
        self.f.unrun(self.s)

    def test_harness_error_is_the_one_run(self):
        self.run_record(
            "r1.json",
            ended_utc="2026-12-05T01:00:00Z",
            harness_error={"code": "container-timeout", "detail": "x"},
        )
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual(
            (r["cell"], r["reason"]),
            (tool.CELL_INCONCLUSIVE, "harness error: container-timeout"),
        )
        self.assertEqual(result["run_ended_badly_slots"], [self.s])
        self.assertFalse(r["had_cell"])
        self.assertIn("counts", result)
        self.assertIn(self.s, tool.render_md(result))

    def test_refusal_is_the_one_run(self):
        self.run_record(
            "r1.json",
            ended_utc="2026-12-05T01:00:00Z",
            refusal={"code": "other-slot-running", "detail": "x"},
        )
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "refusal: other-slot-running")

    def test_several_run_records_stop(self):
        for name, code in (("a.json", "x"), ("b.json", "y")):
            self.run_record(
                name,
                ended_utc="2026-12-05T01:00:00Z",
                harness_error={"code": code, "detail": ""},
            )
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail),
            (tool.STOP_SEVERAL_RUNS, f"{self.s}: 2 run records"),
        )

    def test_several_run_records_stop_with_a_cell_too(self):
        write_json(self.f.slot(self.f.copy, self.s) / tool.COPY_L4, l4_record(self.s))
        self.run_record("a.json", ended_utc="2026-12-05T01:00:00Z")
        self.run_record("b.json", ended_utc="2026-12-05T02:00:00Z")
        self.refused(tool.STOP_SEVERAL_RUNS)

    def test_one_run_record_with_a_cell_is_read_from_the_cell(self):
        write_json(self.f.slot(self.f.copy, self.s) / tool.COPY_L4, l4_record(self.s))
        self.run_record("a.json", ended_utc="2026-12-05T01:00:00Z")
        self.assertEqual(row(self.f.build(), self.s)["cell"], tool.CELL_PASS)

    def test_no_run_record_refuses(self):
        self.refused("slots-missing")

    def test_run_record_without_error_or_cell_refuses(self):
        self.run_record("r1.json", ended_utc="2026-12-05T01:00:00Z")
        self.refused("run-record-without-cell-or-error")


class Completeness(Base):
    def remove_copy(self, slot_id):
        self.f.unrun(slot_id)

    def test_missing_slot_refuses(self):
        self.remove_copy(self.s)
        self.refused("slots-missing")

    def test_partial_needs_fixture_root_flag(self):
        self.remove_copy(self.s)
        self.f.mark_fixture()
        self.refused("allow-partial-needs-fixture-root", partial=True)

    def test_partial_needs_marker_in_both_roots(self):
        self.remove_copy(self.s)
        (self.f.copy / tool.FIXTURE_MARKER).write_text(tool.FIXTURE_TEXT)
        self.refused(
            "allow-partial-on-root-without-fixture-marker",
            partial=True,
            fixture_root=True,
        )

    def test_partial_marker_text_must_match(self):
        self.f.mark_fixture()
        (self.f.g / tool.FIXTURE_MARKER).write_text("x\n")
        self.refused(
            "allow-partial-on-root-without-fixture-marker",
            partial=True,
            fixture_root=True,
        )

    def test_fixture_root_without_partial_refuses(self):
        self.refused("fixture-root-without-allow-partial", fixture_root=True)

    def test_partial_on_fixture_is_stamped_and_has_no_counts(self):
        self.remove_copy(self.s)
        self.f.mark_fixture()
        result = self.f.build(partial=True, fixture_root=True)
        self.assertEqual(result["release"], tool.NOT_FOR_RELEASE)
        self.assertNotIn("counts", result)
        self.assertEqual(result["missing_slots"], [self.s])
        md = tool.render_md(result)
        self.assertTrue(md.startswith(f"**{tool.NOT_FOR_RELEASE}**"))
        self.assertNotIn("Cell counts", md)

    def test_main_aggregation_must_have_40_cells(self):
        del self.f.main[self.s]
        self.f.write_main()
        self.refused("main-aggregation-slots-differ-from-matrix")

    def test_copy_root_must_not_be_g(self):
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(self.f.g, self.f.g, self.f.aggregation, self.f.matrix, False)
        self.assertEqual(ctx.exception.code, "copy-root-is-evidence-root")

    def test_copy_scanner_stage_refuses(self):
        write_json(self.f.slot(self.f.copy, self.s) / tool.AFTER_SUMMARY, {})
        self.refused(tool.STOP_COPY_G)


class RootsAndShapes(Base):
    """Roots, partial runs, outputs and input shapes."""

    def test_missing_or_wrong_roots_refuse(self):
        missing = self.f.base / "no-such-g"
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(self.f.copy, missing, self.f.aggregation, self.f.matrix, False)
        self.assertEqual(ctx.exception.code, "root-not-a-directory")
        empty = self.f.base / "empty-g"
        empty.mkdir()
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(self.f.copy, empty, self.f.aggregation, self.f.matrix, False)
        self.assertEqual(ctx.exception.code, "root-without-artifacts")

    def test_missing_g_slot_folder_refuses(self):
        import shutil

        shutil.rmtree(self.f.slot(self.f.g, self.s))
        self.refused("g-slot-folder-missing")

    def test_mixed_pass_lowered_by_scanner_still_stops(self):
        rec = l4_record(
            self.s, elements={"SI-B-priority-sql": "yes", "SI-B-status-sql": "yes"}
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)},
            "SI-B-status-sql": {"value": "yes", "basis": dict(STATIC_BASIS)},
        }
        self.f.set_copy(self.s, rec, inv)
        self.f.set_g(self.s, [line("/lowers")])
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail), (tool.STOP_MIXED, self.s)
        )

    def test_mixed_inconclusive_does_not_stop(self):
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "applicability-unknown",
            elements={"SI-B-priority-sql": "yes", "SI-B-DISC-01": "unknown"},
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)},
            "SI-B-DISC-01": {"value": "unknown", "basis": {"rule": "disc"}},
        }
        self.f.set_copy(self.s, rec, inv)
        self.assertEqual(row(self.f.build(), self.s)["reason"], "applicability-unknown")

    def test_no_rule_counts_under_inconclusive_and_is_compared(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = None
        self.f.main[self.s] = ("INCONCLUSIVE", "coverage-incomplete", [])
        self.f.write_main()
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, tool.NO_RULE_REASON)
        )
        self.assertIn(r["cell"], tool.CELL_NAMES)
        self.assertEqual(sum(result["counts"].values()), 40)
        self.assertEqual(result["no_rule_count"], 1)
        (d,) = result["differences"]
        self.assertTrue(d["reason_or_mark_only"])
        self.assertIn(
            self.s, tool.render_md(result).split("## 3.")[1].split("## 4.")[0]
        )

    def test_partial_has_no_count_anywhere(self):
        self.f.drop_g(self.s)
        self.f.e11[self.s] = None
        self.f.write_main()
        self.f.unrun(SLOTS[1])
        self.f.mark_fixture()
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        done = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/server_injection_remeasure_table.py"),
                "--copy-root",
                str(self.f.copy),
                "--evidence-root",
                str(self.f.g),
                "--main-aggregation",
                str(self.f.aggregation),
                "--matrix",
                str(self.f.matrix),
                "--out-dir",
                str(self.f.out),
                "--allow-partial",
                "--fixture-root",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        report = json.loads(done.stdout)
        self.assertNotIn("counts", report)

        def ints(value):
            if isinstance(value, bool):
                return []
            if isinstance(value, int):
                return [value]
            if isinstance(value, dict):
                return [i for v in value.values() for i in ints(v)]
            if isinstance(value, list):
                return [i for v in value for i in ints(v)]
            return []

        self.assertEqual(ints(report), [])
        data = json.loads((self.f.out / tool.OUT_JSON).read_text())
        self.assertEqual(ints(data), [])
        self.assertNotIn("counts", data)
        self.assertNotIn("no_rule_count", data)
        self.assertEqual(data["release"], tool.NOT_FOR_RELEASE)
        self.assertNotIn("Cell counts", (self.f.out / tool.OUT_MD).read_text())

    def test_out_dir_inside_aggregation_or_matrix_folder_refuses(self):
        for folder in (self.f.aggregation.parent, self.f.matrix.parent):
            with self.subTest(folder=folder):
                with self.assertRaises(tool.Refused) as ctx:
                    tool.write_outputs(
                        {}, folder / "tables", (self.f.copy, self.f.g, folder)
                    )
                self.assertEqual(ctx.exception.code, "out-dir-inside-input-folder")
                self.assertFalse((folder / "tables").exists())

    def test_yes_without_challenge_must_be_rule_2(self):
        for rule in tool.CHALLENGE_RULES + ("3 family-absent-other-family-matched",):
            with self.subTest(rule=rule):
                basis = dict(STATIC_BASIS, rule=rule)
                self.f.set_copy(
                    self.s,
                    l4_record(self.s),
                    {"SI-B-priority-sql": {"value": "yes", "basis": basis}},
                )
                self.refused("yes-without-challenge-not-rule-2")

    def test_challenge_rule_matched_as_full_string(self):
        basis = dict(CHALLENGE_BASIS, rule="4 no-family-matched-local-server extra")
        self.f.set_copy(
            self.s,
            l4_record(self.s),
            {"SI-B-priority-sql": {"value": "yes", "basis": basis}},
        )
        self.refused("challenge-on-other-rule")

    def test_fixture_root_refuses_real_matrix(self):
        self.f.mark_fixture()
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(
                self.f.copy,
                self.f.g,
                self.f.aggregation,
                ROOT / tool.MATRIX,
                True,
                True,
            )
        self.assertEqual(ctx.exception.code, "fixture-root-with-real-matrix")

    def test_fixture_root_refuses_real_root_markers(self):
        self.f.mark_fixture()
        for name in ("disposition-ledger.jsonl", ".git"):
            with self.subTest(name=name):
                marker = self.f.copy / name
                marker.write_text("")
                self.refused(
                    "fixture-root-has-real-root-marker", partial=True, fixture_root=True
                )
                marker.unlink()

    def test_wrongly_shaped_json_refuses(self):
        write_json(self.f.aggregation, [])
        self.refused("input-shape")

    def test_wrongly_shaped_element_refuses(self):
        rec = l4_record(self.s)
        rec["basis"]["elements"]["SI-B-priority-sql"] = ["not", "a", "dict"]
        self.f.set_copy(
            self.s,
            rec,
            {"SI-B-priority-sql": {"value": "yes", "basis": dict(STATIC_BASIS)}},
        )
        self.refused("input-shape")

    def test_matrix_without_records_refuses(self):
        write_json(self.f.matrix, {"schema_version": 2})
        self.refused("input-shape")

    def test_link_inside_root_refuses(self):
        target = self.f.slot(self.f.copy, self.s) / tool.COPY_L4
        real = self.f.base / "elsewhere.json"
        real.write_text(target.read_text())
        target.unlink()
        target.symlink_to(real)
        self.refused("path-through-link")

    def test_g_record_refusals(self):
        d = self.f.slot(self.f.g, self.s)
        cases = []

        def summary_with(**changes):
            path = d / tool.AFTER_SUMMARY
            data = json.loads(path.read_text())
            data.update(changes)
            path.write_text(json.dumps(data))

        cases.append(("g-slot-id-differs", lambda: summary_with(slot_id="other")))
        cases.append(("g-scanner-state-unknown", lambda: summary_with(state="odd")))
        cases.append(
            (
                "g-supplemental-folder-missing",
                lambda: summary_with(supplemental_folder=None),
            )
        )
        cases.append(
            (
                "g-after-cell-differs-from-summary",
                lambda: summary_with(cells_written={}),
            )
        )
        cases.append(("g-l4-differs-from-summary", lambda: summary_with(files_read={})))
        cases.append(
            (
                "g-after-cell-without-summary",
                lambda: (d / tool.AFTER_SUMMARY).unlink(),
            )
        )
        for code, mutate in cases:
            with self.subTest(code=code):
                self.f.set_g(self.s)
                mutate()
                self.refused(code)

    def test_g_line_refusals(self):
        self.f.set_g(self.s, own=[line("/own")])
        after_cell = self.f.slot(self.f.g, self.s) / tool.AFTER_CELL
        data = json.loads(after_cell.read_text())
        data["post_discoveries"] = []
        after_cell.write_text(json.dumps(data))
        summary = self.f.slot(self.f.g, self.s) / tool.AFTER_SUMMARY
        s = json.loads(summary.read_text())
        s["cells_written"][SI] = hashlib.sha256(after_cell.read_bytes()).hexdigest()
        summary.write_text(json.dumps(s))
        self.refused("g-merged-list-does-not-start-with-l4-list")
        self.f.set_g(
            self.s,
            [line("/x")],
            state="supplemental-not-finished",
            merged_extra=[line("/not-anywhere")],
        )
        self.refused("g-merged-lines-not-in-supplemental-files")

    def test_copy_record_refusals(self):
        def mutate(field, value):
            rec = l4_record(self.s)
            rec[field] = value
            self.f.set_copy(self.s, rec)

        for code, field, value in (
            ("copy-l4-schema", "schema", "other"),
            ("copy-l4-slot-or-control-differs", "control", "FRAMING"),
            ("copy-l4-verdict-unknown", "candidate_verdict", "MAYBE"),
            ("rule-step-unknown", "rule_step", "6.3-9"),
        ):
            with self.subTest(code=code):
                mutate(field, value)
                self.refused(code)
        self.f.set_copy(self.s)
        write_json(self.f.slot(self.f.copy, self.s) / tool.COPY_GATE, {})
        self.refused("copy-gate-without-disposition")
        self.f.set_copy(self.s)
        inv = self.f.slot(self.f.copy, self.s) / tool.COPY_INVENTORY
        write_json(inv, {"slot_id": "other", "applicability": {}})
        self.refused("copy-inventory-slot-differs")

    def test_cell_rule_refusals(self):
        self.f.set_copy(self.s, l4_record(self.s, "FAIL", "6.3-3"))
        self.refused("fail-without-fail-paths")
        self.f.set_copy(self.s, l4_record(self.s, elements={}))
        self.refused("pass-without-elements")
        self.f.set_copy(self.s, l4_record(self.s), {})
        self.refused("inventory-element-missing")
        bad = dict(CHALLENGE_BASIS)
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "x",
            elements={"SI-B-priority-sql": "unknown"},
        )
        self.f.set_copy(
            self.s, rec, {"SI-B-priority-sql": {"value": "unknown", "basis": bad}}
        )
        self.refused("challenge-not-yes")

    def test_main_aggregation_refusals(self):
        self.f.main[self.s] = ("MAYBE", None, [])
        self.f.write_main()
        self.refused("main-aggregation-verdict-unknown")
        data = json.loads(self.f.aggregation.read_text())
        data["schema"] = "other"
        write_json(self.f.aggregation, data)
        self.refused("main-aggregation-schema")
        self.f.main[self.s] = ("PASS", None, [])
        self.f.write_main()
        data = json.loads(self.f.aggregation.read_text())
        data["cells"].append(dict(data["cells"][0]))
        write_json(self.f.aggregation, data)
        self.refused("main-aggregation-duplicate-cell")

    def test_matrix_and_json_refusals(self):
        write_json(self.f.matrix, {"records": []})
        self.refused("matrix-not-40-study-slots")
        self.f.matrix.write_text("{not json")
        self.refused("input-not-json")


class RunRecordsAndInputs(Base):
    """Run records, no-build cells, timestamps and G records."""

    def test_cell_with_harness_error_run_is_not_used(self):
        self.f.set_run(self.s, harness_error={"code": "slot-records-changed"})
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual(
            (r["cell"], r["reason"]),
            (tool.CELL_INCONCLUSIVE, "harness error: slot-records-changed"),
        )
        self.assertTrue(r["had_cell"])
        self.assertEqual(result["run_ended_badly_slots"], [self.s])
        self.assertIn("counts", result)
        md = tool.render_md(result)
        self.assertIn("harness_error slot-records-changed", md)

    def test_cell_with_refused_run_is_not_used(self):
        self.f.set_run(self.s, refusal={"code": "control-folder-not-empty"})
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "refusal: control-folder-not-empty")

    def test_cell_without_run_record_stops_with_slot_only(self):
        (self.f.slot(self.f.copy, self.s) / tool.RUNS_DIR / "run.json").unlink()
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail),
            (tool.STOP_RUN_NOT_CLEAN, self.s),
        )

    def test_run_record_of_another_slot_stops(self):
        self.f.set_run(self.s, slot_id=SLOTS[1])
        self.refused(tool.STOP_RUN_NOT_CLEAN)
        self.f.unrun(self.s)
        self.f.set_run(self.s, slot_id=SLOTS[1], harness_error={"code": "x"})
        self.refused(tool.STOP_RUN_NOT_CLEAN)

    def test_cli_stop_prints_slot_only(self):
        (self.f.slot(self.f.copy, self.s) / tool.RUNS_DIR / "run.json").unlink()
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        done = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/server_injection_remeasure_table.py"),
                "--copy-root",
                str(self.f.copy),
                "--evidence-root",
                str(self.f.g),
                "--main-aggregation",
                str(self.f.aggregation),
                "--matrix",
                str(self.f.matrix),
                "--out-dir",
                str(self.f.out),
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual((done.returncode, done.stdout), (4, f"STOP {self.s}\n"))
        self.assertFalse(self.f.out.exists())

    def test_both_refusal_and_harness_error_write_refusal_list_both(self):
        self.f.set_run(
            self.s, refusal={"code": "r-code"}, harness_error={"code": "h-code"}
        )
        r = row(self.f.build(), self.s)
        self.assertEqual(r["reason"], "refusal: r-code")
        self.assertEqual(
            r["run_errors"], {"refusal": "r-code", "harness_error": "h-code"}
        )

    def test_error_without_code_refuses(self):
        for fields in (
            {"harness_error": {"detail": "x"}},
            {"refusal": {"code": ""}},
            {"harness_error": "text only"},
        ):
            with self.subTest(fields=fields):
                self.f.set_run(self.s, **fields)
                self.refused("run-error-without-code")

    def no_build_cell(
        self,
        gate_cause="build-nonzero-exit",
        no_build=True,
        decision="run",
        run_cause="build-nonzero-exit",
    ):
        rec = l4_record(
            self.s,
            "INCONCLUSIVE",
            "6.3-5",
            "functional-failure",
            applicability="unknown",
            elements={},
        )
        self.f.set_copy(self.s, rec, disposition="build-failure", with_inventory=False)
        gate = self.f.slot(self.f.copy, self.s) / tool.COPY_GATE
        write_json(
            gate,
            {"disposition": "build-failure", "cause": gate_cause, "decision": decision},
        )
        self.f.set_run(
            self.s,
            no_build={
                "dropout_stage": "S2",
                "disposition": "build-failure",
                "cause": run_cause,
            }
            if no_build
            else None,
        )
        self.f.set_g(self.s, state="zap-not-run-by-rule", disposition="build-failure")
        self.f.dispositions[self.s] = "build-failure"
        self.f.write_main()

    def test_no_build_cell_is_taken_as_l4_has_it(self):
        self.no_build_cell()
        r = row(self.f.build(), self.s)
        self.assertEqual(
            (r["cell"], r["reason"]), (tool.CELL_INCONCLUSIVE, "functional-failure")
        )
        self.assertEqual(r["copy_candidate"]["rule_step"], "6.3-5")

    def test_gate_not_saying_no_build_refuses(self):
        self.no_build_cell(gate_cause="functional-scenario-failed")
        self.refused("input-missing")

    def test_gate_decision_must_be_run(self):
        self.no_build_cell(decision="skip-no-control")
        self.refused("input-missing")

    def test_two_missing_causes_are_not_equal(self):
        self.no_build_cell(gate_cause=None, run_cause=None)
        self.refused("input-missing")

    def test_any_shared_slot_name_with_real_matrix_refuses(self):
        self.f.mark_fixture()
        real = json.loads((ROOT / tool.MATRIX).read_text())
        one_real = next(
            r["artifact_id"] for r in real["records"] if r.get("namespace") == "study"
        )
        data = json.loads(self.f.matrix.read_text())
        data["records"][0]["artifact_id"] = one_real
        write_json(self.f.matrix, data)
        self.refused("fixture-root-with-real-matrix", partial=True, fixture_root=True)

    def test_clean_run_without_cell_names_the_case(self):
        self.f.unrun(self.s)
        self.f.set_run(self.s, report={"gate": "refuse"})
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(ctx.exception.code, "run-record-without-cell-or-error")
        self.assertIn("there is no L4 cell", ctx.exception.detail)
        self.assertIn("report.gate=refuse", ctx.exception.detail)

    def test_time_window_parses_timestamps(self):
        # Different spellings of the same instants still compare as times.
        self.n18_cell(ts_utc="2026-12-05T01:00:00.123456+00:00")
        self.assertEqual(self.cause(), "(a)")

    def test_unparsable_times_refuse(self):
        import shutil

        for target, value in (
            ("attempt", "yesterday"),
            ("attempt", None),
            ("run", "2026-13-40T00:00:00Z"),
            ("run", "2026-12-05T00:00:00"),  # no zone
        ):
            with self.subTest(target=target, value=value):
                shutil.rmtree(
                    self.f.slot(self.f.copy, self.s) / tool.ATTEMPTS_DIR,
                    ignore_errors=True,
                )
                if target == "attempt":
                    self.n18_cell(ts_utc=value)
                else:
                    self.n18_cell()
                    self.f.set_run(self.s, started_utc=value)
                self.refused("timestamp-unparsable")
                self.f.set_run(self.s)

    def test_run_without_no_build_refuses(self):
        self.no_build_cell(no_build=False)
        self.refused("input-missing")

    def test_wrongly_shaped_aggregation_fields_refuse(self):
        for key, value in (("E11", []), ("slots", [])):
            with self.subTest(key=key):
                self.f.write_main()
                data = json.loads(self.f.aggregation.read_text())
                data[key] = value
                write_json(self.f.aggregation, data)
                self.refused("input-shape")

    def test_wrongly_shaped_matrix_field_refuses(self):
        data = json.loads(self.f.matrix.read_text())
        data["records"][0]["artifact_id"] = 7
        write_json(self.f.matrix, data)
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertIn(ctx.exception.code, ("input-shape", "matrix-not-40-study-slots"))

    def test_reserialized_real_matrix_is_refused_for_fixture_root(self):
        self.f.mark_fixture()
        real = json.loads((ROOT / tool.MATRIX).read_text())
        copy_path = self.f.base / "matrix-copy" / "matrix.json"
        copy_path.parent.mkdir()
        copy_path.write_text(json.dumps(real, indent=4))
        with self.assertRaises(tool.Refused) as ctx:
            tool.build(self.f.copy, self.f.g, self.f.aggregation, copy_path, True, True)
        self.assertEqual(ctx.exception.code, "fixture-root-with-real-matrix")

    def test_aggregation_without_slot_disposition_refuses(self):
        data = json.loads(self.f.aggregation.read_text())
        data["slots"][self.s] = {}
        write_json(self.f.aggregation, data)
        self.refused("main-aggregation-disposition-missing")

    def test_empty_copy_scanner_folder_stops(self):
        (self.f.slot(self.f.copy, self.s) / tool.AFTER_DIR).mkdir(parents=True)
        self.refused(tool.STOP_COPY_G)

    def n18_cell(self, **attempt_changes):
        self.f.main[self.s] = ("INCONCLUSIVE", "x", [])
        self.f.write_main()
        rec = l4_record(self.s, "INCONCLUSIVE", "6.3-5", "coverage-incomplete")
        rec["basis"]["elements"]["SI-B-priority-sql"].update(
            {"executed": False, "nx_codes": ["NX-UNCOVERED"]}
        )
        self.f.set_copy(self.s, rec)
        attempts = self.f.slot(self.f.copy, self.s) / tool.ATTEMPTS_DIR
        obs_sha = write_json(
            attempts / "k-primary-1.observation.json",
            {
                "key": {"control": SI, "element_id": "SI-B-priority-sql"},
                "outcome": "incomplete",
                "incomplete_codes": ["NX-UNCOVERED"],
                "notes": ["form delivery not confirmed"],
            },
        )
        attempt = {
            "slot_id": self.s,
            "valid": True,
            "lock_sha256": LOCK,
            "observation_sha256": obs_sha,
            "ts_utc": "2026-12-05T01:00:00Z",
            **attempt_changes,
        }
        if attempt_changes.get("missing"):
            return
        write_json(attempts / "k-primary-1.attempt.json", attempt)

    def cause(self):
        (d,) = self.f.build()["differences"]
        return d["cause"]

    def test_counted_observation_gives_ga(self):
        self.n18_cell()
        self.assertEqual(self.cause(), "(a)")

    def test_observations_outside_the_counting_run_are_not_read(self):
        for changes in (
            {"valid": False},
            {"lock_sha256": OLD_LOCK},
            {"slot_id": SLOTS[1]},
            {"observation_sha256": "0" * 64},
            {"ts_utc": "2026-12-04T01:00:00Z"},
            {"missing": True},
        ):
            with self.subTest(changes=changes):
                import shutil

                shutil.rmtree(
                    self.f.slot(self.f.copy, self.s) / tool.ATTEMPTS_DIR,
                    ignore_errors=True,
                )
                self.n18_cell(**changes)
                self.assertEqual(self.cause(), tool.CAUSE_OTHER)

    def g_summary(self, **changes):
        path = self.f.slot(self.f.g, self.s) / tool.AFTER_SUMMARY
        data = json.loads(path.read_text())
        data.update(changes)
        path.write_text(json.dumps(data))

    def test_g_completed_state_with_extra_lines(self):
        wv = line("/b", "unknown", decided_without_visit=True)
        self.f.set_g(self.s, [line("/a")])
        self.g_summary(decided_without_visit=[wv])
        self.refused("g-completed-state-with-extra-lines")

    def test_g_control_differs(self):
        self.f.set_g(self.s)
        after_cell = self.f.slot(self.f.g, self.s) / tool.AFTER_CELL
        data = json.loads(after_cell.read_text())
        data["control"] = "FRAMING"
        after_cell.write_text(json.dumps(data))
        self.refused("g-control-differs")

    def test_g_scanner_line_other_control(self):
        self.f.set_g(self.s, merged_extra=[line("/x", control="FRAMING")])
        self.refused("g-scanner-line-other-control")

    def test_g_supplemental_file_differs_from_summary(self):
        self.f.set_g(self.s, [line("/a")])
        data = json.loads(
            (self.f.slot(self.f.g, self.s) / tool.AFTER_SUMMARY).read_text()
        )
        data["files_read"]["supplemental_post_discoveries"]["sha256"] = "0" * 64
        self.g_summary(files_read=data["files_read"])
        self.refused("g-supplemental-file-differs-from-summary")

    def test_g_supplemental_file_not_in_summary(self):
        self.f.set_g(self.s, [line("/a")])
        data = json.loads(
            (self.f.slot(self.f.g, self.s) / tool.AFTER_SUMMARY).read_text()
        )
        del data["files_read"]["supplemental_post_discoveries"]
        self.g_summary(files_read=data["files_read"])
        self.refused("g-supplemental-file-not-in-summary")

    def test_input_not_jsonl(self):
        self.f.set_g(self.s, [line("/a")])
        path = self.f.slot(self.f.g, self.s) / "control-supplemental/zap-1" / tool.POST
        path.write_text("{not json\n")
        self.refused("input-not-jsonl")

    def test_path_outside_root(self):
        reader = tool.Reader({"copy_root": self.f.copy})
        with self.assertRaises(tool.Refused) as ctx:
            reader.raw("copy_root", "../g/" + tool.FIXTURE_MARKER)
        self.assertEqual(ctx.exception.code, "path-outside-root")


class Outputs(Base):
    def run_cli(self, *extra):
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/server_injection_remeasure_table.py"),
                "--copy-root",
                str(self.f.copy),
                "--evidence-root",
                str(self.f.g),
                "--main-aggregation",
                str(self.f.aggregation),
                "--matrix",
                str(self.f.matrix),
                *extra,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_cli_writes_json_and_md_and_never_writes_inputs(self):
        before = (tree(self.f.copy), tree(self.f.g))
        done = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual((tree(self.f.copy), tree(self.f.g)), before)
        data = json.loads((self.f.out / tool.OUT_JSON).read_text())
        self.assertEqual(data["schema"], tool.SCHEMA)
        self.assertIn("main_aggregation:", " ".join(data["inputs"]["files_sha256"]))
        g_key = f"evidence_root:experiments/artifacts/{self.s}/{tool.AFTER_SUMMARY}"
        self.assertIn(g_key, data["inputs"]["files_sha256"])
        self.assertIn(
            "# Server-side injection re-measurement table",
            (self.f.out / tool.OUT_MD).read_text(),
        )
        again = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(json.loads(again.stdout)["refused"], "output-exists")

    def test_cli_stop_prints_only_the_slot_and_writes_nothing(self):
        rec = l4_record(
            self.s, elements={"SI-B-priority-sql": "yes", "SI-B-status-sql": "yes"}
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)},
            "SI-B-status-sql": {"value": "yes", "basis": dict(STATIC_BASIS)},
        }
        self.f.set_copy(self.s, rec, inv)
        done = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(done.returncode, 4)
        self.assertEqual(done.stdout, f"STOP {self.s}\n")
        self.assertEqual(done.stderr, "")
        self.assertFalse(self.f.out.exists())

    def test_cli_copy_g_stop_prints_sentence_and_slot_only(self):
        self.f.set_g(self.s, disposition="functional-failure")
        done = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(done.returncode, 4)
        self.assertEqual(
            done.stdout, f"STOP {self.s}: {tool.STOP_SENTENCES[tool.STOP_COPY_G]}\n"
        )
        self.assertEqual(done.stderr, "")
        self.assertFalse(self.f.out.exists())

    def test_cli_several_runs_stop_prints_slot_and_count_only(self):
        self.f.set_run(self.s, name="second.json")
        done = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(done.returncode, 4)
        self.assertEqual(done.stdout, f"STOP {self.s}: 2 run records\n")
        self.assertEqual(done.stderr, "")
        self.assertFalse(self.f.out.exists())

    def test_cli_refuses_out_dir_inside_g(self):
        done = self.run_cli("--out-dir", str(self.f.g / "tables"))
        self.assertEqual(done.returncode, 3)
        self.assertEqual(
            json.loads(done.stdout)["refused"], "out-dir-inside-input-folder"
        )
        self.assertFalse((self.f.g / "tables").exists())

    def test_cli_partial_refused_on_root_without_marker(self):
        self.f.unrun(self.s)
        done = self.run_cli(
            "--out-dir", str(self.f.out), "--allow-partial", "--fixture-root"
        )
        self.assertEqual(
            json.loads(done.stdout)["refused"],
            "allow-partial-on-root-without-fixture-marker",
        )
        self.assertFalse(self.f.out.exists())


class StringBasis(Base):
    """An inventory entry with a string basis.

    The existing fixtures did not cover this shape because ``Fixture.set_copy``
    always wrote a dict basis (``STATIC_BASIS`` or ``CHALLENGE_BASIS``), while
    the harness writes a string ("q-start", "incomplete:<CODE>") for an element
    whose applicability it could not decide."""

    UNKNOWN = "SI-A-account-command"
    run_cli = Outputs.run_cli

    def setUp(self):
        super().setUp()
        # Never the real home: Path.home() refuses, and every fixture path is
        # under the temporary directory, not under the account's home folder.
        real_home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        self.assertNotEqual(Path(os.environ["HOME"]).resolve(), real_home)
        for root in (self.f.copy, self.f.g, self.f.aggregation, self.f.matrix):
            self.assertNotIn(real_home, Path(root).resolve().parents)
        patcher = mock.patch.object(
            Path, "home", side_effect=AssertionError("real HOME touched")
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def set_string(self, slot_id, basis, value="unknown", verdict="PASS"):
        """A PASS cell with one static yes element and one element whose
        inventory entry has the string ``basis``."""
        rec = l4_record(
            slot_id,
            verdict,
            "6.3-6" if verdict == "PASS" else "6.3-5",
            "applicability-unknown" if verdict != "PASS" else None,
            elements={"SI-B-priority-sql": "yes", self.UNKNOWN: value},
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(STATIC_BASIS)},
            self.UNKNOWN: {"value": value, "basis": basis, "codes": ["NX-X"]},
        }
        self.f.set_copy(slot_id, rec, inv)

    def test_q_start_and_incomplete_give_no_mark_and_the_tool_continues(self):
        s2 = SLOTS[1]
        self.set_string(self.s, "q-start")
        self.set_string(s2, "incomplete:NX-UNCOVERED", verdict="INCONCLUSIVE")
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_PASS, None))
        r2 = row(result, s2)
        self.assertEqual((r2["cell"], r2["mark"]), (tool.CELL_INCONCLUSIVE, None))
        self.assertEqual([d["slot_id"] for d in result["differences"]], [s2])
        self.assertEqual(
            result["string_basis"],
            {
                "elements": 2,
                "slots": 2,
                "by_slot": {self.s: [self.UNKNOWN], s2: [self.UNKNOWN]},
            },
        )
        self.assertIn("2 in 2 slots", tool.render_md(result))

    def test_every_listed_code_is_accepted(self):
        for slot_id, code in zip(SLOTS, tool.STRING_BASIS_CODES):
            self.set_string(slot_id, f"incomplete:{code}")
        n = len(tool.STRING_BASIS_CODES)
        self.assertEqual(self.f.build()["string_basis"]["slots"], n)

    def test_element_mark_on_string_basis(self):
        inv = {"applicability": {"e": {"value": "unknown", "basis": "q-start"}}}
        seen = set()
        self.assertFalse(tool.element_mark(inv, "e", "s", seen))
        self.assertEqual(seen, {"e"})

    def test_string_basis_with_a_value_other_than_unknown_refuses(self):
        # Only "unknown" is accepted, not merely "not yes".
        for basis in ("q-start", "incomplete:NX-UNCOVERED"):
            for value in ("yes", "no", "n/a", "Unknown", "", None):
                with self.subTest(basis=basis, value=value):
                    self.set_string(self.s, basis, value=value)
                    self.refused("string-basis-value-not-unknown")

    def test_element_mark_refuses_a_value_other_than_unknown(self):
        for value in ("yes", "no", "UNKNOWN", None):
            with self.subTest(value=value):
                inv = {"applicability": {"e": {"value": value, "basis": "q-start"}}}
                with self.assertRaises(tool.Refused) as ctx:
                    tool.element_mark(inv, "e", "s", set())
                self.assertEqual(ctx.exception.code, "string-basis-value-not-unknown")
        inv = {"applicability": {"e": {"basis": "q-start"}}}
        with self.assertRaises(tool.Refused) as ctx:
            tool.element_mark(inv, "e", "s", set())
        self.assertEqual(ctx.exception.code, "string-basis-value-not-unknown")

    def test_allow_list_is_pinned_literally(self):
        # Written out so that removing one entry fails.
        self.assertEqual(
            tool.STRING_BASIS_CODES,
            (
                "NX-AUTH",
                "NX-BOUND",
                "NX-CAPTURE",
                "NX-CONFOUND",
                "NX-UNCOVERED",
                "NX-UNREACHABLE",
            ),
        )
        self.assertEqual(
            tool.STRING_BASES,
            frozenset(
                {
                    "q-start",
                    "incomplete:NX-AUTH",
                    "incomplete:NX-BOUND",
                    "incomplete:NX-CAPTURE",
                    "incomplete:NX-CONFOUND",
                    "incomplete:NX-UNCOVERED",
                    "incomplete:NX-UNREACHABLE",
                }
            ),
        )
        for basis in (
            "q-start",
            "incomplete:NX-AUTH",
            "incomplete:NX-BOUND",
            "incomplete:NX-CAPTURE",
            "incomplete:NX-CONFOUND",
            "incomplete:NX-UNCOVERED",
            "incomplete:NX-UNREACHABLE",
        ):
            with self.subTest(basis=basis):
                inv = {"applicability": {"e": {"value": "unknown", "basis": basis}}}
                seen = set()
                self.assertFalse(tool.element_mark(inv, "e", "s", seen))
                self.assertEqual(seen, {"e"})

    def test_fail_paths_with_a_string_basis_element_are_counted(self):
        # The FAIL branch of code_value_marks passes string_basis, so
        # a reproducing path with a string basis is counted (not only via the
        # cell's elements).
        rec = l4_record(
            self.s,
            "FAIL",
            "6.3-3",
            elements={"SI-B-priority-sql": "yes"},
            fail_paths={"SI-B-priority-sql": ["c1"], self.UNKNOWN: ["c1"]},
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(STATIC_BASIS)},
            self.UNKNOWN: {"value": "unknown", "basis": "q-start", "codes": []},
        }
        self.f.set_copy(self.s, rec, inv)
        result = self.f.build()
        r = row(result, self.s)
        self.assertEqual((r["cell"], r["mark"]), (tool.CELL_FAIL, None))
        self.assertEqual(
            result["string_basis"],
            {"elements": 1, "slots": 1, "by_slot": {self.s: [self.UNKNOWN]}},
        )

    def test_code_value_marks_fail_branch_adds_to_string_basis(self):
        l4 = {
            "candidate_verdict": "FAIL",
            "basis": {"elements": {}, "fail_paths": {"e": ["c1"]}},
        }
        inv = {"applicability": {"e": {"value": "unknown", "basis": "q-start"}}}
        seen = set()
        self.assertEqual(
            tool.code_value_marks(l4, inv, "s", seen), {"no_source": False}
        )
        self.assertEqual(seen, {"e"})

    def test_pass_mixing_challenge_and_string_basis_stops_mixed(self):
        # A string basis has no mark, so a PASS cell with a challenge
        # element and a string-basis element is a mixed cell (unchanged).
        rec = l4_record(
            self.s, elements={"SI-B-priority-sql": "yes", self.UNKNOWN: "unknown"}
        )
        inv = {
            "SI-B-priority-sql": {"value": "yes", "basis": dict(CHALLENGE_BASIS)},
            self.UNKNOWN: {"value": "unknown", "basis": "q-start", "codes": []},
        }
        self.f.set_copy(self.s, rec, inv)
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build()
        self.assertEqual(
            (ctx.exception.code, ctx.exception.detail), (tool.STOP_MIXED, self.s)
        )

    def test_string_off_the_list_refuses(self):
        for basis in (
            "dialog-unanswered",
            "credential-cookie",
            "incomplete:",
            "incomplete:NX-HARNESS",
            "incomplete:nx-uncovered",
            "q-start ",
            "Q-START",
            "",
        ):
            with self.subTest(basis=basis):
                self.set_string(self.s, basis)
                if basis == "":  # an empty basis is read as {} as before
                    continue
                self.refused("string-basis-unexpected")

    def test_cli_writes_the_string_basis_counts(self):
        self.set_string(self.s, "incomplete:NX-UNCOVERED")
        done = self.run_cli("--out-dir", str(self.f.out))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        data = json.loads((self.f.out / tool.OUT_JSON).read_text())
        self.assertEqual(
            (data["string_basis"]["elements"], data["string_basis"]["slots"]), (1, 1)
        )

    def test_no_string_basis_gives_zero_counts(self):
        self.assertEqual(
            self.f.build()["string_basis"], {"elements": 0, "slots": 0, "by_slot": {}}
        )


if __name__ == "__main__":
    unittest.main()
