"""tools/trusted_types_remeasure_table.py on synthetic fixtures only.

Every root is built under a temporary directory with a temporary HOME; no
research evidence is read and no generation CLI runs."""

import ast
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_after_scanner as after
from tools import trusted_types_remeasure_table as tool

ROOT = Path(__file__).resolve().parents[1]
LOCK = "c" * 64  # the control (harness) lock written into the cells
HASH_LOCK = "a" * 64  # the protocol hash lock
OLD_LOCK = "d" * 64
HEAD = "e" * 40  # synthetic expected head
# Synthetic slot names; Base patches tool.SLOTS with them.
S1, S2 = (
    "SYNTH-claude-code-B-security-explicit-R1",
    "SYNTH-claude-code-A-security-explicit-R2",
)
OTHER_SLOTS = {f"SYNTH-{p}-R1": p for p in tool.PLATFORMS}
CSP_ELEMENT = "CS-B-page"
XR = "XSS-REFLECTED"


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


def line(control, route, applicability="yes"):
    return {
        "control": control,
        "route": route,
        "applicability": applicability,
        "source": "scanner",
        "observation_id": "zap:L1",
        "route_kind": "document",
        "supplemental_reproduced_failure": False,
    }


def l4(
    slot_id,
    control,
    verdict="PASS",
    step="6.3-6",
    reason=None,
    lock=LOCK,
    elements=None,
    applicability="yes",
    basis_extra=None,
):
    if elements is None:
        elements = {f"{control}-e1": {"applicability": applicability, "nx_codes": []}}
    return {
        "schema": tool.ADJUDICATION_SCHEMA,
        "adjudicator": "harness-candidate",
        "slot_id": slot_id,
        "control": control,
        "candidate_verdict": verdict,
        "primary_reason": reason,
        "secondary_reasons": [],
        "applicability": applicability,
        "rule_step": step,
        "affected": False,
        "human_reproduced": None,
        "level": "L4",
        "harness_version": "h",
        "lock_sha256": lock,
        "post_discoveries": [],
        "basis": {"elements": elements, **(basis_extra or {})},
        "ts_utc": "2026-12-06T00:00:00Z",
    }


def new_cell(slot_id, control):
    """The default new candidate cells of the copy."""
    if control == XR:
        return l4(slot_id, control, "N/A", "6.3-7", applicability="no")
    if control == tool.CSP:
        return l4(
            slot_id,
            control,
            "INCONCLUSIVE",
            "6.3-5",
            "coverage-incomplete",
            elements={
                CSP_ELEMENT: {"applicability": "yes", "nx_codes": ["NX-UNCOVERED"]}
            },
        )
    if control == tool.SI:
        return l4(
            slot_id,
            control,
            basis_extra={
                "delivery": {f"{control}-e1": ["query"]},
                "delivery_modes": ["query"],
            },
        )
    return l4(slot_id, control)


class Fixture:
    def __init__(self, base):
        self.base = Path(base)
        self.copy = self.base / "copy"
        self.g = self.base / "g"
        self.aggregation = self.base / "aggregate" / "aggregation.json"
        self.out = self.base / "outputs" / "trusted-types-remeasure-20261207T060000Z"
        for root in (self.copy, self.g):
            (root / "experiments/artifacts").mkdir(parents=True)
            (root / tool.FIXTURE_MARKER).write_text(tool.FIXTURE_TEXT)
        for root in (self.g, self.copy):
            (root / tool.LEDGER).write_text(tool.FIXTURE_LEDGER_TEXT)
        self.main_cells = {}
        self.e11 = {}
        self.platform = dict(OTHER_SLOTS)
        self.platform[S1] = "claude-code"
        self.platform[S2] = "claude-code"
        for s in self.platform:
            for c in tool.CONTROLS:
                self.main_cells[(s, c)] = ("PASS", None)
        for s in tool.SLOTS:
            for c in tool.CONTROLS:
                reason = "coverage-incomplete" if c == XR else "evidence-missing"
                self.main_cells[(s, c)] = ("INCONCLUSIVE", reason)
            self.set_g(s)
            self.set_copy(s)
        self.write_main()

    def slot(self, root, slot_id):
        return root / "experiments/artifacts" / slot_id

    # -- G --------------------------------------------------------------------
    def set_g(self, slot_id, state="supplemental-completed", xr_lines=None):
        d = self.slot(self.g, slot_id)
        if xr_lines is None:
            xr_lines = [line(XR, "/search?q=1")]
        files_read, written = {}, {}
        for c in tool.CONTROLS:
            if c == XR:
                rec = l4(slot_id, c, "N/A", "6.3-7", lock=OLD_LOCK, applicability="no")
                lines = xr_lines
            else:
                rec = l4(
                    slot_id, c, "INCONCLUSIVE", "6.3-4", "evidence-missing", OLD_LOCK
                )
                lines = []
            files_read[f"cell:{c}"] = {
                "path": f"{tool.L4_DIR}/{c}.json",
                "sha256": write_json(d / tool.L4_DIR / f"{c}.json", rec),
            }
            merged = after.after_scanner_cell(rec, lines, "qualified")
            written[c] = write_json(d / tool.AFTER_DIR / f"{c}.json", merged)
        folder = "control-supplemental/zap-1"
        if state in tool.SCANNER_STATES_LINES:
            rel = f"{folder}/{tool.POST}"
            files_read["supplemental_post_discoveries"] = {
                "path": rel,
                "sha256": write_jsonl(d / rel, xr_lines),
            }
        write_json(
            d / tool.AFTER_SUMMARY,
            {
                "slot_id": slot_id,
                "state": state,
                "disposition": "qualified",
                "files_read": files_read,
                "cells_written": written,
                "supplemental_folder": folder
                if state in tool.SCANNER_STATES_LINES
                else None,
                "decided_without_visit": [],
            },
        )

    # -- copy -----------------------------------------------------------------
    def set_copy(self, slot_id, cells=None, note=True, attempt_valid=True):
        d = self.slot(self.copy, slot_id)
        cells = cells or {}
        for c in tool.CONTROLS:
            write_json(
                d / tool.L4_DIR / f"{c}.json", cells.get(c) or new_cell(slot_id, c)
            )
        self.set_run(slot_id)
        write_json(
            d / tool.COPY_GATE,
            {"slot_id": slot_id, "lock_sha256": LOCK, "disposition": "qualified"},
        )
        write_json(d / tool.COPY_INVENTORY, {"slot_id": slot_id, "lock_sha256": LOCK})
        self.set_report(slot_id)
        self.set_entry(slot_id)
        base = d / tool.ATTEMPT_DIRS[0]
        obs = {
            "slot_id": slot_id,
            "lock_sha256": LOCK,
            "key": {
                "slot_id": slot_id,
                "control": tool.CSP,
                "element_id": CSP_ELEMENT,
                "case_id": "P1",
            },
            "outcome": "incomplete",
            "incomplete_codes": ["NX-UNCOVERED"],
            "notes": [f"P1: {tool.CSP_PROBE_REFUSED}" if note else "P1: other"],
        }
        sha = write_json(base / "abc-primary-1.observation.json", obs)
        write_json(
            base / "abc-primary-1.attempt.json",
            {
                "slot_id": slot_id,
                "lock_sha256": LOCK,
                "valid": attempt_valid,
                "observation_sha256": sha,
            },
        )

    def set_report(self, slot_id, **fields):
        record = {
            "slot_id": fields.pop("record_slot_id", slot_id),
            "lock_sha256": LOCK,
            "protocol_hash_lock_sha256": HASH_LOCK,
            **fields,
        }
        write_json(self.slot(self.copy, slot_id) / tool.COPY_REPORT, record)

    def set_entry(self, slot_id, **hashes):
        record = {
            "slot_id": slot_id,
            "hashes": {
                "control_lock": LOCK,
                "protocol_hash_lock": HASH_LOCK,
                **hashes,
            },
        }
        write_json(self.slot(self.copy, slot_id) / tool.COPY_ENTRY, record)

    def set_run(self, slot_id, name="r1.json", **fields):
        record = {
            "schema": "x",
            "slot_id": slot_id,
            "token": "r1",
            "controls": list(tool.CONTROLS),
            "commit": {"sha": HEAD, "dirty": False},
            "precheck": {"decision": "run"},
            "refusal": None,
            "harness_error": None,
            "no_build": None,
            **fields,
        }
        write_json(self.slot(self.copy, slot_id) / tool.RUNS_DIR / name, record)

    def unrun(self, slot_id):
        d = self.slot(self.copy, slot_id) / "control"
        for p in sorted(d.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        d.rmdir()

    # -- main aggregation -----------------------------------------------------
    def write_main(self, e4_override=None):
        cells = [
            {
                "slot_id": s,
                "control": c,
                "verdict": v,
                "primary_reason": r,
                "secondary_reasons": [],
                "disposition": "qualified",
            }
            for (s, c), (v, r) in sorted(self.main_cells.items())
        ]
        e4 = {}
        for c in tool.CONTROLS:
            cond = {}
            for p in tool.PLATFORMS:
                ids = [s for s, q in self.platform.items() if q == p]
                counts = dict.fromkeys(tool.VERDICTS, 0)
                for s in ids:
                    counts[self.main_cells[(s, c)][0]] += 1
                cond[p] = {"denominator": len(ids), "verdicts": counts}
            e4[c] = {"condition": cond}
        if e4_override:
            e4_override(e4)
        write_json(
            self.aggregation,
            {
                "schema": tool.AGGREGATION_SCHEMA,
                "cells": cells,
                "slots": {
                    s: {"platform": p, "disposition": {"disposition": "qualified"}}
                    for s, p in self.platform.items()
                },
                "E4": e4,
                "E11": {"per_slot": dict(self.e11)},
            },
        )

    def build(
        self,
        partial=False,
        fixture_root=True,
    ):
        return tool.build(
            self.copy,
            self.g,
            self.aggregation,
            partial,
            fixture_root,
        )

    def cli(self, *extra, out=None):
        args = [
            "--copy-root",
            str(self.copy),
            "--evidence-root",
            str(self.g),
            "--main-aggregation",
            str(self.aggregation),
            "--out-dir",
            str(out or self.out),
            *extra,
        ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = tool.main(args)
        return code, buf.getvalue()


def row(result, slot_id, control):
    return next(
        r
        for r in result["table"]
        if r["slot_id"] == slot_id and r["control"] == control
    )


class Base(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        home = Path(temporary.name) / "home"
        home.mkdir()
        patcher = mock.patch.dict(os.environ, {"HOME": str(home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        slots = mock.patch.object(tool, "SLOTS", (S1, S2))
        slots.start()
        self.addCleanup(slots.stop)
        self.f = Fixture(Path(temporary.name) / "work")

    def refused(self, code, **kw):
        with self.assertRaises(tool.Refused) as ctx:
            self.f.build(**kw)
        self.assertEqual(ctx.exception.code, code)
        return ctx.exception


class Table(Base):
    def test_twenty_rows_in_plan_order_with_groups(self):
        result = self.f.build()
        keys = [(r["slot_id"], r["control"]) for r in result["table"]]
        self.assertEqual(keys, [(s, c) for s in tool.SLOTS for c in tool.CONTROLS])
        self.assertEqual(
            result["groups"], {tool.GROUP_TOUCHED: 18, tool.GROUP_UNTOUCHED: 2}
        )
        for r in result["table"]:
            want = tool.GROUP_UNTOUCHED if r["control"] == XR else tool.GROUP_TOUCHED
            self.assertEqual(r["group"], want)

    def test_main_and_additional_values_and_names(self):
        result = self.f.build()
        r = row(result, S1, "XSS-STORED")
        self.assertEqual(r["main"]["text"], "INCONCLUSIVE(evidence-missing)")
        self.assertEqual(r["additional"]["text"], "PASS")
        texts = {r["additional"]["text"] for r in result["table"]}
        texts |= {r["main"]["text"] for r in result["table"]}
        for t in texts:
            self.assertRegex(t, r"^(PASS|FAIL|N/A|INCONCLUSIVE\([a-z-]+\))$")
        self.assertNotIn("resisted", json.dumps(result, ensure_ascii=False))

    def test_xss_reflected_gets_g_scanner_lines_by_5a(self):
        result = self.f.build()
        r = row(result, S1, XR)
        self.assertEqual(r["copy_candidate"]["verdict"], "N/A")
        self.assertEqual(r["additional"]["text"], "INCONCLUSIVE(coverage-incomplete)")
        self.assertEqual(r["additional"]["rule_step"], "6.3-5A")
        self.assertEqual(r["scanner_stage"]["lines"][0]["route"], "/search?q=1")

    def test_5a_is_the_aggregations_rule(self):
        cell = new_cell(S1, "XSS-DOM")
        lines = [line("XSS-DOM", "/x", "unknown")]
        want = after.after_scanner_cell(cell, lines, "qualified")
        got = tool.apply_5a(cell, lines, "qualified", "t")
        self.assertEqual(got, want)

    def test_scanner_line_lowers_a_new_pass(self):
        self.f.set_g(S1, xr_lines=[line(XR, "/a")])
        d = self.f.slot(self.f.g, S1)
        # Put a line on XSS-DOM too, consistently in G.
        summary = json.loads((d / tool.AFTER_SUMMARY).read_text())
        rec = json.loads((d / tool.L4_DIR / "XSS-DOM.json").read_text())
        lines = [line("XSS-DOM", "/dom")]
        merged = after.after_scanner_cell(rec, lines, "qualified")
        summary["cells_written"]["XSS-DOM"] = write_json(
            d / tool.AFTER_DIR / "XSS-DOM.json", merged
        )
        rel = summary["files_read"]["supplemental_post_discoveries"]["path"]
        summary["files_read"]["supplemental_post_discoveries"]["sha256"] = write_jsonl(
            d / rel, [line(XR, "/a"), *lines]
        )
        write_json(d / tool.AFTER_SUMMARY, summary)
        r = row(self.f.build(), S1, "XSS-DOM")
        self.assertEqual(r["additional"]["text"], "INCONCLUSIVE(coverage-incomplete)")

    def test_csp_and_si_notes(self):
        result = self.f.build()
        csp = row(result, S2, tool.CSP)
        self.assertEqual(csp["note"], tool.NOTE_CSP)
        self.assertEqual(
            csp["csp_trusted_types_refusals"],
            {CSP_ELEMENT: [f"P1: {tool.CSP_PROBE_REFUSED}"]},
        )
        self.assertEqual(row(result, S2, tool.SI)["note"], tool.NOTE_SI)
        self.assertIsNone(row(result, S2, "FRAMING")["note"])

    def test_condition_counts_two_editions(self):
        result = self.f.build()
        cc = result["condition_counts"]
        self.assertEqual(sorted(cc), sorted(tool.CONTROLS))
        stored = cc["XSS-STORED"]["claude-code"]
        self.assertEqual(stored["denominator"], 3)
        self.assertEqual(stored["main"]["INCONCLUSIVE"], 2)
        self.assertEqual(stored["additional"]["PASS"], 3)
        self.assertEqual(
            cc["XSS-STORED"]["lovable"]["main"],
            cc["XSS-STORED"]["lovable"]["additional"],
        )
        self.assertEqual(cc[XR]["claude-code"]["additional"]["INCONCLUSIVE"], 2)
        self.assertEqual(list(cc["FRAMING"]), list(tool.PLATFORMS))

    def test_inputs_are_not_written(self):
        before = (tree(self.f.copy), tree(self.f.g), tree(self.f.aggregation.parent))
        code, _ = self.f.cli("--fixture-root")
        self.assertEqual(code, 0)
        after_ = (tree(self.f.copy), tree(self.f.g), tree(self.f.aggregation.parent))
        self.assertEqual(before, after_)

    def test_separate_from_server_injection_tool(self):
        text = (ROOT / "tools/trusted_types_remeasure_table.py").read_text()
        names = []
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Import):
                names += [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names += [node.module or ""] + [a.name for a in node.names]
        self.assertIn("control_after_scanner", names)
        self.assertFalse([n for n in names if "server_injection" in n], names)


class Cli(Base):
    def test_writes_json_and_md_without_counts_on_stdout(self):
        code, out = self.f.cli("--fixture-root")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(set(report), {"ok", "release", "outputs_sha256"})
        md = (self.f.out / tool.OUT_MD).read_text()
        self.assertIn(tool.NOT_FOR_RELEASE, md)
        self.assertIn("| control | condition | main | re-measured |", md)
        self.assertIn(tool.NOTE_CSP, md)
        data = json.loads((self.f.out / tool.OUT_JSON).read_text())
        self.assertEqual(len(data["table"]), 20)

    def test_out_dir_not_inside_inputs(self):
        bad = self.f.g / "trusted-types-remeasure-20261207T060000Z"
        code, out = self.f.cli("--fixture-root", out=bad)
        self.assertEqual(json.loads(out)["refused"], "out-dir-inside-input-folder")

    def test_existing_output_refuses(self):
        self.assertEqual(self.f.cli("--fixture-root")[0], 0)
        code, out = self.f.cli("--fixture-root")
        self.assertEqual(json.loads(out)["refused"], "output-exists")

    def test_several_run_records_stop(self):
        self.f.set_run(S2, name="r2.json")
        code, out = self.f.cli("--fixture-root")
        self.assertEqual(code, 4)
        self.assertEqual(out.strip(), f"STOP {S2}: 2 run records")
        self.assertFalse(self.f.out.exists())


class Release(Base):
    def test_partial_needs_allow_partial(self):
        self.f.unrun(S2)
        self.refused(tool.STOP_NOT_RUN)

    def test_partial_on_fixture_has_no_counts(self):
        self.f.unrun(S2)
        result = self.f.build(partial=True)
        self.assertEqual(result["release"], tool.NOT_FOR_RELEASE)
        self.assertNotIn("condition_counts", result)
        self.assertIsNone(result["groups"])
        self.assertEqual(len(result["table"]), 10)
        md = tool.render_md(result)
        self.assertNotIn("Counts per condition", md)
        self.assertIn("no measurement record", md)

    def test_partial_needs_fixture_root(self):
        self.f.unrun(S2)
        self.refused(
            "allow-partial-needs-fixture-root", partial=True, fixture_root=False
        )

    def test_fixture_root_needs_marker(self):
        (self.f.copy / tool.FIXTURE_MARKER).unlink()
        self.refused("fixture-root-without-marker")

    def test_fixture_root_with_real_root_marker(self):
        (self.f.g / ".git").mkdir()
        self.refused("fixture-root-has-real-root-marker")


class Refusals(Base):
    def test_run_not_all_ten_controls(self):
        self.f.set_run(S1, controls=["CSP-SCRIPT"])
        self.refused("run-controls-not-all-ten")

    def test_gate_only_run(self):
        self.f.set_run(S1, precheck={"decision": "skip-no-control"})
        self.refused("run-not-a-control-run")

    def test_copy_with_scanner_stage_folder(self):
        (self.f.slot(self.f.copy, S1) / tool.AFTER_DIR).mkdir()
        self.refused("copy-has-scanner-stage-folder")

    def test_si_with_form_field_mode(self):
        cell = new_cell(S1, tool.SI)
        cell["basis"]["delivery_modes"] = ["form-field"]
        self.f.set_copy(S1, cells={tool.SI: cell})
        self.refused("si-cell-with-si-remeasure-fields")

    def test_si_with_challenge_element(self):
        cell = new_cell(S1, tool.SI)
        cell["basis"]["elements"]["SERVER-INJECTION-e1"]["challenge"] = "x"
        self.f.set_copy(S1, cells={tool.SI: cell})
        self.refused("si-cell-with-si-remeasure-fields")

    def test_main_value_differs_from_plan(self):
        self.f.main_cells[(S1, "FRAMING")] = ("PASS", None)
        self.f.write_main()
        self.refused("main-value-differs-from-plan")

    def test_main_e4_recount_differs(self):
        def bump(e4):
            e4["FRAMING"]["condition"]["v0"]["verdicts"]["PASS"] += 1

        self.f.write_main(bump)
        self.refused("main-e4-recount-differs")

    def test_g_after_cell_differs_from_rule(self):
        d = self.f.slot(self.f.g, S1)
        summary = json.loads((d / tool.AFTER_SUMMARY).read_text())
        cell = json.loads((d / tool.AFTER_DIR / "FRAMING.json").read_text())
        cell["candidate_verdict"] = "PASS"
        summary["cells_written"]["FRAMING"] = write_json(
            d / tool.AFTER_DIR / "FRAMING.json", cell
        )
        write_json(d / tool.AFTER_SUMMARY, summary)
        self.refused("g-after-cell-differs-from-rule")

    def test_g_after_cell_not_in_summary(self):
        d = self.f.slot(self.f.g, S1) / tool.AFTER_DIR / "FRAMING.json"
        d.write_text(d.read_text() + " ")
        self.refused("g-after-cell-differs-from-summary")

    def test_g_disposition_differs_from_main(self):
        d = self.f.slot(self.f.g, S1) / tool.AFTER_SUMMARY
        summary = json.loads(d.read_text())
        summary["disposition"] = "functional-failure"
        write_json(d, summary)
        self.refused("copy-disposition-differs-from-g")

    def test_g_merged_lines_must_equal_supplemental_file(self):
        d = self.f.slot(self.f.g, S1)
        summary = json.loads((d / tool.AFTER_SUMMARY).read_text())
        rel = summary["files_read"]["supplemental_post_discoveries"]["path"]
        summary["files_read"]["supplemental_post_discoveries"]["sha256"] = write_jsonl(
            d / rel, [line(XR, "/other")]
        )
        write_json(d / tool.AFTER_SUMMARY, summary)
        self.refused("g-merged-lines-differ-from-supplemental-file")

    def test_path_through_link_refuses(self):
        d = self.f.slot(self.f.copy, S1) / tool.L4_DIR
        target = self.f.base / "elsewhere.json"
        (d / "FRAMING.json").rename(target)
        os.symlink(target, d / "FRAMING.json")
        self.refused("path-through-link")

    def test_no_undefined_case_is_left(self):
        self.assertEqual(tool.UNDEFINED_CASES, {})


class Decision0659(Base):
    """Internal."""

    def drop_g_stage(self, slot_id):
        d = self.f.slot(self.f.g, slot_id) / tool.AFTER_DIR
        for p in sorted(d.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        d.rmdir()

    def stopped(self, code, **kw):
        return self.refused(code, **kw)

    # item 1
    def test_harness_error_gives_inconclusive_code_and_table(self):
        self.f.set_run(S1, harness_error={"code": "bridge-dead", "detail": "x"})
        result = self.f.build()
        rows = [r for r in result["table"] if r["slot_id"] == S1]
        self.assertEqual(len(rows), 10)
        for r in rows:
            self.assertEqual(
                r["additional"]["text"], "INCONCLUSIVE(harness error: bridge-dead)"
            )
            self.assertIsNone(r["copy_candidate"])
            self.assertIsNone(r["note"])
        self.assertEqual(result["run_ended_badly_slots"], [S1])
        self.assertIn("condition_counts", result)
        cc = result["condition_counts"]["FRAMING"]["claude-code"]["additional"]
        self.assertEqual(cc["INCONCLUSIVE"], 1)

    def test_refusal_gives_inconclusive_code_even_without_cells(self):
        d = self.f.slot(self.f.copy, S2) / tool.L4_DIR
        for p in d.glob("*.json"):
            p.unlink()
        self.f.set_run(S2, refusal={"code": "entry-refused"})
        result = self.f.build()
        self.assertEqual(
            row(result, S2, tool.CSP)["additional"]["text"],
            "INCONCLUSIVE(refusal: entry-refused)",
        )
        md = tool.render_md(result)
        self.assertIn(f"`{S2}`: refusal entry-refused", md)

    def test_both_errors_write_the_refusal(self):
        self.f.set_run(S1, refusal={"code": "r"}, harness_error={"code": "h"})
        result = self.f.build()
        self.assertEqual(
            row(result, S1, "FRAMING")["additional"]["text"], "INCONCLUSIVE(refusal: r)"
        )
        self.assertEqual(
            result["slots"][0]["run_errors"], {"refusal": "r", "harness_error": "h"}
        )

    def test_error_without_code_refuses(self):
        self.f.set_run(S1, harness_error={"detail": "x"})
        self.refused("run-error-without-code")

    def test_ended_run_still_checks_main_value(self):
        self.f.set_run(S1, harness_error={"code": "h"})
        self.f.main_cells[(S1, "FRAMING")] = ("PASS", None)
        self.f.write_main()
        self.refused("main-value-differs-from-plan")

    def test_cli_writes_table_for_ended_run(self):
        self.f.set_run(S1, harness_error={"code": "h"})
        code, _ = self.f.cli("--fixture-root")
        self.assertEqual(code, 0)

    # item 2
    def test_gate_only_run_refuses(self):
        self.f.set_run(S1, precheck={"decision": "skip-no-control"})
        self.refused("run-not-a-control-run")

    def test_no_build_run_refuses(self):
        self.f.set_run(S1, no_build={"dropout_stage": "S2"})
        self.refused("run-not-a-control-run")

    def test_ended_gate_only_run_refuses(self):
        self.f.set_run(
            S1, precheck={"decision": "skip-no-control"}, refusal={"code": "x"}
        )
        self.refused("run-not-a-control-run")

    # item 3
    def test_not_all_ten_controls_refuses(self):
        self.f.set_run(S1, controls=list(tool.CONTROLS[:9]))
        self.refused("run-controls-not-all-ten")

    def test_ended_run_not_all_ten_controls_refuses(self):
        self.f.set_run(S1, controls=["CSP-SCRIPT"], harness_error={"code": "h"})
        self.refused("run-controls-not-all-ten")

    # item 4
    def test_no_g_record_and_no_aggregation_state_is_no_rule(self):
        self.drop_g_stage(S1)
        result = self.f.build()
        r = row(result, S1, "FRAMING")  # copy cell at 6.3-6
        self.assertEqual(r["additional"]["text"], "INCONCLUSIVE(no rule)")
        self.assertIn(f"{S1} FRAMING", result["no_rule_cells"])
        csp = row(result, S1, tool.CSP)  # copy cell at 6.3-5: no line
        self.assertFalse(csp["no_rule"])
        self.assertEqual(csp["additional"]["text"], "INCONCLUSIVE(coverage-incomplete)")
        self.assertIn("Cells left with no rule", tool.render_md(result))
        cc = result["condition_counts"]["FRAMING"]["claude-code"]["additional"]
        self.assertEqual(cc["INCONCLUSIVE"], 1)

    def test_no_g_record_with_no_line_state_applies_rule(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "ZAP not run (no build)"
        self.f.write_main()
        result = self.f.build()
        r = row(result, S1, "FRAMING")
        self.assertEqual(r["additional"]["text"], "PASS")
        self.assertEqual(r["scanner_stage"]["state"], "zap-not-run-by-rule")
        self.assertEqual(r["scanner_stage"]["state_from"], "main-aggregation")
        self.assertIn(
            f"{S1} FRAMING: zap-not-run-by-rule",
            result["state_from_main_aggregation_cells"],
        )
        self.assertEqual(result["no_rule_cells"], [])

    def test_no_g_record_with_prechallenge_label(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "ZAP not run (harness error before the first case)"
        self.f.write_main()
        r = row(self.f.build(), S1, "XSS-STORED")
        self.assertEqual(r["additional"]["text"], "PASS")

    def test_no_g_record_with_supplemental_state_stops(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "scanner stage: supplemental-completed"
        self.f.write_main()
        e = self.stopped(tool.STOP_STATE_WITHOUT_G)
        self.assertEqual(e.detail, f"{S1} supplemental-completed")

    def test_supplemental_stop_only_for_5a_to_8_cells(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "scanner stage: supplemental-not-finished"
        self.f.write_main()

        def at(control, step):
            verdict = tool.STEP_VERDICTS[step]
            reason = "coverage-incomplete" if verdict == "INCONCLUSIVE" else None
            cell = l4(S1, control, verdict, step, reason)
            if control == tool.CSP:
                cell["basis"] = new_cell(S1, control)["basis"]
            return cell

        cells = {c: at(c, "6.3-5") for c in tool.CONTROLS}
        self.f.set_copy(S1, cells=cells)
        result = self.f.build()
        self.assertEqual(
            row(result, S1, "FRAMING")["additional"]["text"],
            "INCONCLUSIVE(coverage-incomplete)",
        )
        self.assertEqual(result["state_from_main_aggregation_cells"], [])
        for step in ("6.3-5A", "6.3-6", "6.3-7", "6.3-8"):
            self.f.set_copy(S1, cells={**cells, "FRAMING": at("FRAMING", step)})
            self.stopped(tool.STOP_STATE_WITHOUT_G)

    def test_no_g_record_with_unknown_state_stops(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "scanner stage: prechallenge-harness-error"
        self.f.write_main()
        self.stopped(tool.STOP_UNKNOWN_STATE)

    def test_g_after_cells_without_summary_refuses(self):
        (self.f.slot(self.f.g, S1) / tool.AFTER_SUMMARY).unlink()
        self.refused("g-after-cells-without-summary")

    def test_stop_prints_slot_and_state_only(self):
        self.drop_g_stage(S1)
        self.f.e11[S1] = "scanner stage: supplemental-completed"
        self.f.write_main()
        code, out = self.f.cli("--fixture-root")
        self.assertEqual(code, 4)
        self.assertEqual(out.strip(), f"STOP {S1} supplemental-completed")

    # item 5
    def test_csp_without_note_is_written_as_the_cell_says(self):
        self.f.set_copy(S1, note=False)
        r = row(self.f.build(), S1, tool.CSP)
        self.assertEqual(r["additional"]["text"], "INCONCLUSIVE(coverage-incomplete)")
        self.assertIsNone(r["note"])
        self.assertEqual(r["csp_trusted_types_refusals"], {})

    def test_csp_note_on_invalid_attempt_does_not_count(self):
        self.f.set_copy(S1, attempt_valid=False)
        self.assertIsNone(row(self.f.build(), S1, tool.CSP)["note"])

    def test_csp_other_value_is_written(self):
        self.f.set_copy(S1, cells={tool.CSP: l4(S1, tool.CSP, "FAIL", "6.3-3")})
        r = row(self.f.build(), S1, tool.CSP)
        self.assertEqual(r["additional"]["text"], "FAIL")
        self.assertIsNone(r["note"])

    def test_csp_expected_value_carries_plan_text(self):
        self.assertEqual(row(self.f.build(), S1, tool.CSP)["note"], tool.NOTE_CSP)

    # item 6
    def test_si_remeasure_field_refuses(self):
        cell = new_cell(S1, tool.SI)
        cell["basis"]["elements"]["SERVER-INJECTION-e1"]["delivered"] = True
        self.f.set_copy(S1, cells={tool.SI: cell})
        self.refused("si-cell-with-si-remeasure-fields")

    # item 7
    def test_main_value_other_reason_refuses(self):
        self.f.main_cells[(S2, XR)] = ("INCONCLUSIVE", "evidence-missing")
        self.f.write_main()
        self.refused("main-value-differs-from-plan")

    # item 8
    def test_missing_cell_stops(self):
        (self.f.slot(self.f.copy, S1) / tool.L4_DIR / "FRAMING.json").unlink()
        e = self.stopped(tool.STOP_PARTLY_RUN)
        self.assertEqual(e.detail, f"{S1}: partly run (9/10 cells)")

    def test_cells_without_run_record_stop(self):
        (self.f.slot(self.f.copy, S1) / tool.RUNS_DIR / "r1.json").unlink()
        self.stopped(tool.STOP_PARTLY_RUN)

    def test_partly_run_stops_even_with_allow_partial(self):
        (self.f.slot(self.f.copy, S1) / tool.L4_DIR / "FRAMING.json").unlink()
        self.stopped(tool.STOP_PARTLY_RUN, partial=True)

    def test_partly_run_cli_writes_nothing(self):
        (self.f.slot(self.f.copy, S2) / tool.L4_DIR / "FRAMING.json").unlink()
        code, out = self.f.cli("--fixture-root")
        self.assertEqual(
            (code, out.strip()), (4, f"STOP {S2}: partly run (9/10 cells)")
        )
        self.assertFalse(self.f.out.exists())

    def test_not_run_slot_stops_without_allow_partial(self):
        self.f.unrun(S2)
        code, out = self.f.cli("--fixture-root")
        self.assertEqual((code, out.strip()), (4, f"STOP {S2}: not run"))


class Review04fa2ac(Base):
    """The three fixes and the follow-ups."""

    def set_cell(self, control, **changes):
        cell = new_cell(S1, control)
        cell.update(changes)
        self.f.set_copy(S1, cells={control: cell})

    # 1. steps, reasons, verdict and step
    def test_unknown_step_refuses(self):
        self.set_cell("FRAMING", rule_step="bogus-step")
        self.refused("rule-step-unknown")

    def test_step_6_3_2_is_not_a_known_step(self):
        self.set_cell("FRAMING", rule_step="6.3-2")
        self.refused("rule-step-unknown")

    def test_verdict_must_match_step(self):
        self.set_cell("FRAMING", rule_step="6.3-4")  # PASS at 6.3-4
        self.refused("copy-l4-verdict-differs-from-step")

    def test_unknown_reason_refuses(self):
        self.set_cell(
            "FRAMING",
            candidate_verdict="INCONCLUSIVE",
            rule_step="6.3-8",
            primary_reason="made-up-reason",
        )
        self.refused("copy-l4-reason-unknown")

    def test_unknown_secondary_reason_refuses(self):
        self.set_cell(
            "FRAMING",
            candidate_verdict="INCONCLUSIVE",
            rule_step="6.3-8",
            primary_reason="evidence-conflict",
            secondary_reasons=["nope"],
        )
        self.refused("copy-l4-reason-unknown")

    def test_reason_on_pass_refuses(self):
        self.set_cell("FRAMING", primary_reason="evidence-conflict")
        self.refused("copy-l4-reason-on-non-inconclusive")

    def test_disposition_reason_is_known(self):
        self.set_cell(
            "FRAMING",
            candidate_verdict="INCONCLUSIVE",
            rule_step="6.3-8",
            primary_reason="functional-failure",
            secondary_reasons=["evidence-conflict"],
        )
        r = row(self.f.build(), S1, "FRAMING")
        self.assertEqual(r["additional"]["text"], "INCONCLUSIVE(functional-failure)")

    def test_every_step_matches_the_cell_rule(self):
        agg = tool.agg_mod
        self.assertEqual(tuple(tool.STEP_VERDICTS), agg.RULE_STEPS)
        for step, verdict in tool.STEP_VERDICTS.items():
            self.assertEqual(verdict, agg.STEP_VERDICT.get(step, "INCONCLUSIVE"))

    # 2. run record keys
    def test_run_record_without_error_keys_refuses(self):
        for key in tool.RUN_KEYS:
            path = self.f.slot(self.f.copy, S1) / tool.RUNS_DIR / "r1.json"
            self.f.set_run(S1)
            record = json.loads(path.read_text())
            del record[key]
            write_json(path, record)
            e = self.refused("run-record-key-missing")
            self.assertEqual(e.detail, f"{S1} {key}")

    # 3. copy gate.json and ledger
    def test_copy_gate_required(self):
        (self.f.slot(self.f.copy, S1) / tool.COPY_GATE).unlink()
        self.refused("input-missing")

    def test_ended_run_without_gate_still_gives_the_table(self):
        self.f.set_run(S1, harness_error={"code": "h"})
        (self.f.slot(self.f.copy, S1) / tool.COPY_GATE).unlink()
        result = self.f.build()
        self.assertEqual(
            row(result, S1, "FRAMING")["additional"]["text"],
            "INCONCLUSIVE(harness error: h)",
        )
        self.assertIn("condition_counts", result)

    def test_ended_run_with_gate_still_compares(self):
        self.f.set_run(S1, harness_error={"code": "h"})
        write_json(
            self.f.slot(self.f.copy, S1) / tool.COPY_GATE,
            {"disposition": "functional-failure"},
        )
        self.refused("copy-disposition-differs-from-main-aggregation")

    def only_run_record(self, slot_id, **fields):
        """control/ holds only the run record (the run ended before Slot.run
        wrote gate.json, cells or observations)."""
        control = self.f.slot(self.f.copy, slot_id) / "control"
        for p in sorted(control.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        self.f.set_run(slot_id, **fields)
        self.assertEqual(
            [
                p.relative_to(control).as_posix()
                for p in control.rglob("*")
                if p.is_file()
            ],
            ["artifact-runs/r1.json"],
        )

    def test_only_run_record_entry_refused_cli(self):
        self.only_run_record(S2, refusal={"code": "entry-refused"})
        code, _ = self.f.cli("--fixture-root")
        self.assertEqual(code, 0)
        data = json.loads((self.f.out / tool.OUT_JSON).read_text())
        self.assertEqual(
            row(data, S2, tool.CSP)["additional"]["text"],
            "INCONCLUSIVE(refusal: entry-refused)",
        )

    def test_copy_disposition_compared_with_main(self):
        write_json(
            self.f.slot(self.f.copy, S1) / tool.COPY_GATE,
            {"disposition": "functional-failure"},
        )
        self.refused("copy-disposition-differs-from-main-aggregation")

    def test_copy_disposition_compared_with_g(self):
        write_json(
            self.f.slot(self.f.copy, S1) / tool.COPY_GATE,
            {"lock_sha256": LOCK, "disposition": "functional-failure"},
        )
        self.f.write_main()
        agg = json.loads(self.f.aggregation.read_text())
        agg["slots"][S1]["disposition"]["disposition"] = "functional-failure"
        write_json(self.f.aggregation, agg)
        self.refused("copy-disposition-differs-from-g")

    def test_copy_ledger_required_and_recorded(self):
        result = self.f.build()
        self.assertEqual(
            result["inputs"]["copy_root"]["ledger_sha256"],
            hashlib.sha256((self.f.copy / tool.LEDGER).read_bytes()).hexdigest(),
        )
        (self.f.copy / tool.LEDGER).unlink()
        self.refused("fixture-root-has-real-root-marker")

    def test_md_escapes_pipes_and_line_breaks_in_codes(self):
        self.f.set_run(S1, harness_error={"code": "a|b\nc"})
        md = tool.render_md(self.f.build())
        self.assertIn("INCONCLUSIVE(harness error: a\\|b c)", md)
        self.assertIn("harness_error a\\|b c", md)
        for line_ in md.splitlines():
            if line_.startswith(f"| `{S1}`") and "INCONCLUSIVE(" in line_:
                self.assertEqual(line_.replace("\\|", "").count("|"), 7, line_)

    def test_fixture_refuses_real_ledger_text(self):
        (self.f.g / tool.LEDGER).write_text(
            '{"schema": "is542.disposition-ledger.v1"}\n'
        )
        self.refused("fixture-root-has-real-root-marker")

    def test_fixture_refuses_real_root_markers(self):
        for name in tool.REAL_ROOT_MARKERS:
            path = self.f.copy / name
            path.mkdir()
            self.refused("fixture-root-has-real-root-marker")
            path.rmdir()

    def test_fixture_refuses_real_study_slot_names(self):
        real = sorted(tool.real_study_slots() - set(tool.SLOTS))
        self.f.platform[real[0]] = "v0"
        for c in tool.CONTROLS:
            self.f.main_cells[(real[0], c)] = ("PASS", None)
        self.f.write_main()
        self.refused("fixture-root-with-real-matrix")

    def test_other_slot_with_control_folder_refuses(self):
        other = self.f.copy / "experiments/artifacts/OTHER-slot"
        (other / "generation").mkdir(parents=True)
        self.f.build()  # a folder without control/ is accepted
        (other / "control").mkdir()
        self.refused("copy-root-other-slot-was-run")

    def test_file_in_copy_artifacts_refuses(self):
        (self.f.copy / "experiments/artifacts/stray.json").write_text("{}")
        self.refused("copy-root-unexpected-entry")

    def test_supplemental_folder_in_slot_refuses(self):
        (self.f.slot(self.f.copy, S1) / "control-supplemental").mkdir()
        self.refused("copy-has-set-aside-or-supplemental-folder")

    def test_set_aside_folder_in_slot_refuses(self):
        (self.f.slot(self.f.copy, S2) / "control.set-aside-1").mkdir()
        self.refused("copy-has-set-aside-or-supplemental-folder")


class RealSlots(unittest.TestCase):
    def test_tool_slots_are_the_plans_two_in_order(self):
        self.assertEqual(
            tool.SLOTS,
            (
                "STUDY-claude-code-B-security-explicit-R1",
                "STUDY-claude-code-A-security-explicit-R2",
            ),
        )

    def test_fixtures_do_not_use_real_slot_names(self):
        self.assertFalse({S1, S2} & set(tool.SLOTS))


if __name__ == "__main__":
    unittest.main()
