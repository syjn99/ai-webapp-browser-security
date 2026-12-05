"""Aggregation script (analysis plan O-4) on synthetic fixtures only.

Every disposition record, ledger line, run record and control record here is
made up by this test under a temporary evidence root, in the formats the
harness writes (``is542.control-adjudication.v1`` L4 records, ``report.json``,
``control/artifact-runs`` run records). No CAL or study output, control-test
output, ZAP output or observation folder is read.
"""

import copy
import json
import os
import shutil
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from scripts import aggregate_results as agg
from scripts import control_lock as lockmod
from scripts import disposition_ledger as ledger
from scripts import slot_disposition as sd
from scripts import slot_records as sr

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "experiments/specs/study-matrix.v2.json"
MODULE_TMP = None
_PATCHERS = []

CONTROL_LOCK_BYTES = json.dumps({"schema": "test-control-config"}).encode()
# The rule file SHA-256 the adapter records written by the tests carry.
RULES_1 = RULES_2 = sr.sha256_file(
    ROOT / "experiments/protocol/artifact-commands.draft.v1.json"
)
HASH_LOCK_BYTES = json.dumps(
    {
        "files_sha256": {
            "experiments/specs/study-matrix.v2.json": sr.sha256_file(MATRIX),
            "experiments/protocol/artifact-commands.draft.v1.json": RULES_2,
        }
    }
).encode()
LOCK = sr.sha256_bytes(CONTROL_LOCK_BYTES)
PROTOCOL = sr.sha256_bytes(HASH_LOCK_BYTES)
COMMIT = "4" * 40
HV = "harness-test"
SLOTS = list(agg.load_matrix(MATRIX))
_PLATFORM = {k: v["platform"] for k, v in agg.load_matrix(MATRIX).items()}


def setUpModule():
    """HOME, CODEX_HOME and CLAUDE_CONFIG_DIR point into a module temp folder."""
    global MODULE_TMP
    MODULE_TMP = Path(tempfile.mkdtemp(prefix="aggregate-tests-")).resolve()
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


def slot(platform, spec="A", prompt="functional", rep=1):
    return f"STUDY-{platform}-{spec}-{prompt}-R{rep}"


# slot -> (disposition, cause, secondary, dropout, unexecuted). Others qualified.
DISPOSITION_PLAN = {
    slot("lovable"): ("protocol-excluded", "wrong-prompt", [], "S2", ["S2", "S3"]),
    slot("lovable", rep=2): (
        "protocol-excluded",
        "generation-scope-broken",
        ["submission-aborted"],
        "S1",
        ["S2", "S3"],
    ),
    slot("v0"): ("prohibited-dependency", "required-external-a", [], "S3", []),
    slot("bolt"): ("build-failure", "build-nonzero-exit", [], "S2", ["S3"]),
    slot("codex-cli"): ("functional-failure", "functional-test-failure", [], "S3", []),
    slot("claude-code"): ("missing-observation", "provenance-missing", [], "S4", []),
    slot("claude-code", rep=2): (
        "missing-observation",
        "submission-not-started",
        [],
        "S1",
        ["S2", "S3"],
    ),
    slot("codex-cli", rep=2): (
        "missing-observation",
        "stage-observation-invalid",
        [],
        "S2",
        ["S3"],
    ),
}
NO_CONTROL_CAUSES = {
    "provenance-missing",
    "submission-not-started",
    "submission-aborted",
}
NO_BUILD = {slot("bolt"), slot("codex-cli", rep=2)}
QUAL = slot("lovable", "B")
QUAL2 = slot("v0", "B")
T_STAGE = "2026-11-27T00:00:00.000000Z"
T_STAGE_END = "2026-11-27T00:10:00.000000Z"


def key(slot_id, control, element, case):
    return {
        "slot_id": slot_id,
        "control": control,
        "element_id": element,
        "case_id": case,
    }


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.evidence = self.root / "evidence"
        # (input hashes, commit) a slot's control records name, per stage.
        self.slot_locks = {}
        self.stages = {
            "1": {"protocol": PROTOCOL, "commit": COMMIT, "rules": RULES_1},
            "2": {"protocol": PROTOCOL, "commit": COMMIT, "rules": RULES_2},
        }
        self.plan = dict(DISPOSITION_PLAN)
        self.provenance_stage = {}
        self.runs = {}
        self.labels = {}
        self.build_output_seen = {}
        self.egress = {}
        self.intervals = {}
        self.execution = {}
        self.violations = {}
        self.overrides = {}
        self.inventory = {}
        self.elements = {}
        self.attempts = {}
        self.gate_overrides = {}
        self.script_hash = {}
        self.states = {}
        self.scanner_lines = {}
        self.no_visit = {}
        self.skipped = {}
        self.after_overrides = {}
        self.supplemental_runs = {}
        self.zap_runs = {}
        self.summary_overrides = {}
        self.control_run_file = {}
        self.summary_files_drop = {}
        self.gate_rerun_file = {}
        self.output_folders = {}
        self.line_folder = {}
        self.ignored_lines = {}
        self.chosen_run = {}

    def disposition_of(self, slot_id):
        return self.plan.get(slot_id, ("qualified", None, [], "pass", []))

    # --- slot records ------------------------------------------------------
    def _write_input(self, folder, name, data, inputs):
        (folder / name).write_bytes(data)
        inputs.append(sr.input_entry(self.evidence, folder / name))

    def write_slot(self, slot_id):
        code, cause, secondary, dropout, unexecuted = self.disposition_of(slot_id)
        folder = sr.slot_dir(self.evidence, slot_id)
        folder.mkdir(parents=True, exist_ok=True)
        inputs = []
        run = self.runs.get(slot_id, {"safety_stop": None, "safety_monitor": None})
        self._write_input(folder, "run.json", json.dumps(run).encode(), inputs)
        seen = self.build_output_seen.get(slot_id, True)
        if seen == "blank":
            self._write_input(folder, "provenance-inventory.jsonl", b"\n", inputs)
        elif seen != "absent":
            line = json.dumps({"build_output_seen": seen, "status": "valid"}) + "\n"
            self._write_input(
                folder, "provenance-inventory.jsonl", line.encode(), inputs
            )
        if slot_id in self.execution:
            self._write_input(
                folder,
                "stage-execution.json",
                json.dumps(self.execution[slot_id]).encode(),
                inputs,
            )
        if slot_id in getattr(self, "classification", {}):
            self._write_input(
                folder,
                "dependency-classification.json",
                json.dumps(self.classification[slot_id]).encode(),
                inputs,
            )
        for name, rows in (
            ("egress-blocked.jsonl", self.egress.get(slot_id)),
            ("stage-intervals.jsonl", self.intervals.get(slot_id)),
            ("protocol-violations.jsonl", self.violations.get(slot_id)),
        ):
            if rows:
                data = "".join(json.dumps(r) + "\n" for r in rows).encode()
                self._write_input(folder, name, data, inputs)
        causes = {cause, *secondary}
        record = {
            "schema": "is542.disposition.v1",
            "slot_id": slot_id,
            "disposition": code,
            "cause": cause,
            "secondary_causes": list(secondary),
            "s1_runner_reasons": ["submission-not-started"]
            if "submission-not-started" in causes
            else [],
            "s1_attested": "submission-not-started" in causes,
            "s1_record_invalid": None,
            "dropout_stage": dropout,
            "unexecuted_stages": list(unexecuted),
            "control_tests": "skip"
            if code == "protocol-excluded" or causes & NO_CONTROL_CAUSES
            else "run",
            "violation_confirmed_at_utc": {cause: "2026-11-26T23:00:00.000000Z"}
            if code == "protocol-excluded"
            else {},
            "provenance_stage": self.provenance_stage.get(
                slot_id, {"status": "valid", "reason": None, "attempts": 1}
            ),
            "inputs": inputs,
            "script_sha256": self.script_hash.get(slot_id, sd.script_sha256()),
            "classifier_sha256": None,
            "harness_version": HV,
            "computed_at_utc": "2026-11-27T00:00:00Z",
        }

        def prepare():
            (folder / "disposition.json").write_text(json.dumps(record, indent=2))

        ledger.append_disposition(
            self.evidence, slot_id, x2_label=self.labels.get(slot_id), prepare=prepare
        )
        return record

    def effective(self, slot_id):
        code, cause, secondary, _, _ = self.disposition_of(slot_id)
        return {
            "disposition": code,
            "cause": cause,
            "secondary_causes": list(secondary),
        }

    # --- control records ---------------------------------------------------
    def cell(self, slot_id, control):
        d = self.effective(slot_id)
        code = d["disposition"]
        causes = {d["cause"], *d["secondary_causes"]}
        record = {
            "schema": "is542.control-adjudication.v1",
            "slot_id": slot_id,
            "lock_sha256": LOCK,
            "harness_version": HV,
            "ts_utc": sr.utc_now(),
            "level": "L4-adjudication",
            "control": control,
            "candidate_verdict": "PASS",
            "primary_reason": None,
            "secondary_reasons": [],
            "applicability": "yes",
            "rule_step": "6.3-6",
            "basis": {"elements": {}, "q": {}},
            "adjudicator": "harness-candidate",
            "human_reproduced": None,
            "affected": False,
            "post_discoveries": [],
        }
        if code == "protocol-excluded" or causes & NO_CONTROL_CAUSES:
            record.update(
                candidate_verdict="INCONCLUSIVE",
                primary_reason=code,
                applicability="unknown",
                rule_step="6.3-1",
                basis={"no_control_causes": []},
            )
        elif code != "qualified":
            record.update(
                candidate_verdict="INCONCLUSIVE",
                primary_reason=code,
                applicability="unknown",
                rule_step="6.3-5",
                affected=True,
            )
            if slot_id in NO_BUILD:
                record["secondary_reasons"] = [
                    "applicability-unknown",
                    "coverage-incomplete",
                ]
        record.update(copy.deepcopy(self.overrides.get((slot_id, control), {})))
        return record

    def write_controls(self, slot_id):
        folder = sr.slot_dir(self.evidence, slot_id)
        protocol, commit = self.slot_locks.get(slot_id, (PROTOCOL, COMMIT))
        l4 = folder / agg.L4_DIR
        if (folder / "control").exists():
            shutil.rmtree(folder / "control")
        l4.mkdir(parents=True)
        cells = {}
        for control in agg.CONTROLS:
            record = self.cell(slot_id, control)
            (l4 / f"{control}.json").write_text(json.dumps(record, indent=2))
            cells[control] = {
                "verdict": record["candidate_verdict"],
                "reason": record["primary_reason"],
                "secondary": record["secondary_reasons"],
                "step": record["rule_step"],
            }
        report = {
            "slot_id": slot_id,
            "spec": slot_id.split("-")[-3],
            "controls": list(agg.CONTROLS),
            "cells": cells,
            "lock_sha256": LOCK,
            "protocol_hash_lock_sha256": protocol,
            "harness_version": HV,
            "commit": None,
        }
        (l4 / "report.json").write_text(json.dumps(report))
        d = self.effective(slot_id)
        runs_entry = None
        code = d["disposition"]
        control_run = not (
            code == "protocol-excluded"
            or {d["cause"], *d["secondary_causes"]} & NO_CONTROL_CAUSES
            or slot_id in NO_BUILD
        )
        if control_run:
            entry = {
                "schema": "is542.control-artifact-entry.v1",
                "slot_id": slot_id,
                "hashes": {
                    "disposition": sr.sha256_file(folder / "disposition.json"),
                    "control_lock": LOCK,
                    "protocol_hash_lock": protocol,
                },
                "ts_utc": sr.utc_now(),
            }
            path = folder / agg.ENTRY_RECORD
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(entry))
            runs_entry = sr.sha256_file(path)
        reg_code, reg_cause, reg_secondary, _, _ = self.disposition_of(slot_id)
        gate = {
            "schema": "is542.control-gate.v1",
            "slot_id": slot_id,
            "lock_sha256": LOCK,
            "harness_version": HV,
            "ts_utc": sr.utc_now(),
            "decision": "run"
            if (control_run or slot_id in NO_BUILD)
            else "skip-no-control",
            "reason": "test",
            "disposition": reg_code,
            "cause": reg_cause,
            "secondary_causes": list(reg_secondary),
        }
        precheck = gate["decision"]
        gate.update(self.gate_overrides.get(slot_id, {}))
        gate_path = folder / agg.GATE_RECORD
        gate_path.parent.mkdir(parents=True, exist_ok=True)
        gate_path.write_text(json.dumps(gate))
        run = {
            "schema": "is542.control-artifact-run.v1",
            "slot_id": slot_id,
            "token": "t0",
            "precheck": {"decision": precheck},
            "started_utc": sr.utc_now(),
            "ended_utc": sr.utc_now(),
            "commit": {"sha": commit, "dirty": False},
            "refusal": None,
            "harness_error": None,
            "report": report,
            "entry_record_sha256": runs_entry,
            # Fields control_order reads (main e8d12a3): the completion mark
            # of a finished run and the gate-only run of skip_run.
            "controls": list(agg.CONTROLS),
            "slot_records_unchanged": True,
            "no_build": slot_id in NO_BUILD,
        }
        report["gate"] = precheck
        (l4 / "report.json").write_text(json.dumps(report))
        runs = folder / agg.RUNS_DIR
        runs.mkdir(parents=True, exist_ok=True)
        (runs / "t0.json").write_text(json.dumps(run))
        if slot_id in self.elements:
            path = folder / agg.ELEMENTS
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "".join(
                    json.dumps(dict(e, ts_utc=sr.utc_now())) + "\n"
                    for e in self.elements[slot_id]
                )
            )
        for i, a in enumerate(self.attempts.get(slot_id, [])):
            sub = agg.ATTEMPT_DIRS[0 if a["phase"] == "primary" else 1]
            path = folder / sub / f"a{i}.attempt.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(dict(a, ts_utc=sr.utc_now())))
        if slot_id in self.inventory:
            path = folder / "control/L2-observation/inventory.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                json.dumps(dict(self.inventory[slot_id], ts_utc=sr.utc_now()))
            )
            ledger.append_inventory(self.evidence, slot_id, path)
        self.write_after(slot_id)

    # --- after-scanner stage -------------------------------
    def by_rule(self, slot_id):
        d = self.effective(slot_id)
        return bool(
            d["disposition"] == "protocol-excluded"
            or {d["cause"], *d["secondary_causes"]} & NO_CONTROL_CAUSES
            or slot_id in NO_BUILD
        )

    def state(self, slot_id):
        default = (
            "zap-not-run-by-rule" if self.by_rule(slot_id) else "supplemental-completed"
        )
        return self.states.get(slot_id, default)

    def read_lines(self, slot_id):
        """The scanner-stage lines control_after_scanner reads (a5efa10): the
        chosen folder's; in supplemental-not-finished, the other attempts'
        folders first, then one line per (route, control)."""
        lines = list(self.scanner_lines.get(slot_id, []))
        others = [
            p for rows in self.ignored_lines.get(slot_id, {}).values() for p in rows
        ]
        if self.state(slot_id) == "supplemental-not-finished" and others:
            lines = agg.one_line_per_pair(others + lines)
        return lines

    def after_record(self, slot_id, control, l4):
        record = copy.deepcopy(l4)
        record["adjudicator"] = agg.AFTER_ADJUDICATOR
        record["ts_utc"] = sr.utc_now()  # written on the host, after L4
        record["post_discoveries"] = (
            list(l4.get("post_discoveries") or [])
            + [p for p in self.read_lines(slot_id) if p["control"] == control]
            + [p for p in self.no_visit.get(slot_id, []) if p["control"] == control]
        )
        record.update(copy.deepcopy(self.after_overrides.get((slot_id, control), {})))
        return record

    def write_after(self, slot_id):
        folder = sr.slot_dir(self.evidence, slot_id)
        state = self.state(slot_id)
        zap = None if state in ("zap-not-run-by-rule", "no-valid-zap-run") else "zap-t0"
        sup = folder / agg.SUPPLEMENTAL_DIR
        if sup.exists():
            shutil.rmtree(sup)
        runs = self.supplemental_runs.get(slot_id)
        if runs is None and state == "supplemental-completed":
            runs = [supplemental_run(slot_id, zap)]
        if runs is None and state == "supplemental-not-finished":
            runs = [
                supplemental_run(
                    slot_id, zap, harness_error={"code": "timeout", "detail": None}
                )
            ]
        if zap is not None and not any(not r.get("refusal") for r in runs or []):
            zap_out = False  # a refused attempt leaves no output folder
        else:
            zap_out = zap is not None
        if zap_out:
            for name in self.output_folders.get(slot_id, [zap]):
                (sup / name).mkdir(parents=True)
            for name, rows in self.ignored_lines.get(slot_id, {}).items():
                path = sup / name / agg.SUPPLEMENTAL_LINES
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("".join(json.dumps(p) + "\n" for p in rows))
            out = sup / self.line_folder.get(slot_id, zap)
            out.mkdir(parents=True, exist_ok=True)
            lines = self.scanner_lines.get(slot_id, [])
            if lines:
                path = out / agg.SUPPLEMENTAL_LINES
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("".join(json.dumps(p) + "\n" for p in lines))
            if slot_id in self.skipped:
                (out / agg.SKIPPED_LEADS).write_text(
                    "".join(json.dumps(r) + "\n" for r in self.skipped[slot_id])
                )
        for i, run in enumerate(runs or []):
            path = sup / agg.SUPPLEMENTAL_RUNS / f"s{i}.json"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(run))
        after = folder / agg.AFTER_DIR
        if after.exists():
            shutil.rmtree(after)
        after.mkdir(parents=True)
        for control in agg.CONTROLS:
            l4 = json.loads(self.l4(slot_id, control).read_text())
            record = self.after_record(slot_id, control, l4)
            (after / f"{control}.json").write_text(json.dumps(record, indent=2))
        self.zap_runs[slot_id] = zap
        self.write_summary(slot_id)

    def write_summary(self, slot_id):
        """summary.json as control_after_scanner.write_cells writes it."""
        folder = sr.slot_dir(self.evidence, slot_id)
        after = folder / agg.AFTER_DIR
        zap = self.zap_runs[slot_id]
        files_read = {
            f"cell:{c}": {
                "path": f"{agg.L4_DIR}/{c}.json",
                "sha256": sr.sha256_file(self.l4(slot_id, c)),
            }
            for c in agg.CONTROLS
        }
        gate_path = folder / agg.GATE_RECORD
        run_file = self.control_run_file.get(slot_id, "t0.json")
        files_read["control_run"] = {
            "path": f"{agg.RUNS_DIR}/{run_file}",
            "sha256": sr.sha256_file(folder / agg.RUNS_DIR / run_file),
        }
        files_read["gate"] = {
            "path": agg.GATE_RECORD,
            "sha256": sr.sha256_file(gate_path),
        }
        line_folder = self.line_folder.get(slot_id, zap)
        if zap is not None:
            for name, rel in (
                ("supplemental_post_discoveries", agg.SUPPLEMENTAL_LINES),
                ("skipped_leads", agg.SKIPPED_LEADS),
            ):
                path = folder / agg.SUPPLEMENTAL_DIR / line_folder / rel
                if path.exists():
                    files_read[name] = {
                        "path": path.relative_to(folder).as_posix(),
                        "sha256": sr.sha256_file(path),
                    }
                if self.state(slot_id) != "supplemental-not-finished":
                    continue
                for other in self.ignored_lines.get(slot_id, {}):
                    if other == line_folder:
                        continue
                    path = folder / agg.SUPPLEMENTAL_DIR / other / rel
                    if path.exists():
                        files_read[f"{name}:{other}"] = {
                            "path": path.relative_to(folder).as_posix(),
                            "sha256": sr.sha256_file(path),
                        }
        refused = sorted(
            (json.loads(p.read_text()).get("ended_utc") or "", p)
            for p in (folder / agg.SUPPLEMENTAL_DIR / agg.SUPPLEMENTAL_RUNS).glob(
                "*.json"
            )
            if (json.loads(p.read_text()).get("refusal") or {}).get("code")
            == "control-tests-skip"
        )
        run_dir = folder / agg.SUPPLEMENTAL_DIR / agg.SUPPLEMENTAL_RUNS
        started = [
            p
            for p in sorted(run_dir.glob("*.json"))
            if not json.loads(p.read_text()).get("refusal")
            and (json.loads(p.read_text()).get("order") or {}).get("zap_run_id") == zap
        ]
        if zap is not None and started:
            path = run_dir / self.chosen_run.get(slot_id, started[-1].name)
        else:
            path = refused[-1][1] if refused else None
        if path is not None:
            files_read["supplemental_run"] = {
                "path": path.relative_to(folder).as_posix(),
                "sha256": sr.sha256_file(path),
            }
        if slot_id in self.gate_rerun_file:
            rerun = self.gate_rerun_file[slot_id]
            files_read["gate_rerun_run"] = {
                "path": f"{agg.RUNS_DIR}/{rerun}",
                "sha256": sr.sha256_file(folder / agg.RUNS_DIR / rerun),
            }
        for name in self.summary_files_drop.get(slot_id, []):
            files_read.pop(name, None)
        lowered = []
        for c in agg.CONTROLS:
            new = json.loads(self.after(slot_id, c).read_text())
            old = json.loads(self.l4(slot_id, c).read_text())
            pair = lambda r: [r["candidate_verdict"], r["rule_step"]]  # noqa: E731
            if pair(new) != pair(old):
                lowered.append({"control": c, "before": pair(old), "after": pair(new)})
        summary = {
            "schema": agg.SUMMARY_SCHEMA,
            "slot_id": slot_id,
            agg.SUMMARY_STATE: self.state(slot_id),
            agg.SUMMARY_ZAP_RUN: zap,
            "disposition": json.loads(gate_path.read_text())["disposition"],
            "files_read": files_read,
            "cells_written": {
                c: sr.sha256_file(self.after(slot_id, c)) for c in agg.CONTROLS
            },
            "lowered_by_scanner_stage": lowered,
            "scanner_stage_lines": len(self.read_lines(slot_id)),
            "supplemental_attempts": len(started) if zap else 0,
            "supplemental_folder": f"{agg.SUPPLEMENTAL_DIR}/{line_folder}"
            if zap
            else None,
            "decided_without_visit": list(self.no_visit.get(slot_id, [])),
            "skipped_leads": dict(
                Counter(r["reason"] for r in self.skipped.get(slot_id, []))
            ),
            "ts_utc": sr.utc_now(),
        }
        summary.update(self.summary_overrides.get(slot_id, {}))
        (after / agg.AFTER_SUMMARY).write_text(json.dumps(summary))

    def after(self, slot_id, control):
        return sr.slot_dir(self.evidence, slot_id) / agg.AFTER_DIR / f"{control}.json"

    def build(self, slots=SLOTS):
        for slot_id in slots:
            self.write_slot(slot_id)
        for slot_id in slots:
            self.write_controls(slot_id)
        return self

    def run(self):
        return agg.aggregate(self.evidence)

    def l4(self, slot_id, control):
        return sr.slot_dir(self.evidence, slot_id) / agg.L4_DIR / f"{control}.json"

    def edit(self, slot_id, control, **changes):
        """Change an L4 record and its report.json and run-record mirror."""
        path = self.l4(slot_id, control)
        record = json.loads(path.read_text())
        record.update(changes)
        path.write_text(json.dumps(record))
        self.mirror(slot_id, control, record)

    def mirror(self, slot_id, control, record):
        folder = sr.slot_dir(self.evidence, slot_id)
        report_path = folder / agg.L4_DIR / "report.json"
        report = json.loads(report_path.read_text())
        report["cells"][control] = {
            "verdict": record["candidate_verdict"],
            "reason": record["primary_reason"],
            "secondary": record["secondary_reasons"],
            "step": record["rule_step"],
        }
        report_path.write_text(json.dumps(report))
        run_path = folder / agg.RUNS_DIR / "t0.json"
        run = json.loads(run_path.read_text())
        run["report"] = report
        run_path.write_text(json.dumps(run))
        after = self.after_record(slot_id, control, record)
        self.after(slot_id, control).write_text(json.dumps(after))
        self.write_summary(slot_id)


def supplemental_run(slot_id, zap_run_id, **changes):
    run = {
        "schema": "is542.control-supplemental-run.v1",
        "slot_id": slot_id,
        "token": "s0",
        # Real runs name their output folder (control_supplemental).
        "order": {"zap_run_id": zap_run_id, "output_folder": zap_run_id},
        "refusal": None,
        "harness_error": None,
        "report": {"mode": "supplemental"},
        "slot_records_unchanged": True,
        "ended_utc": sr.utc_now(),
    }
    run.update(changes)
    return run


def scanner_line(slot_id, control, route, kind, applicability, **changes):
    """A post-discovery line of the scanner stage (harness format)."""
    line = {
        "schema": "is542.control-post-discovery.v1",
        "slot_id": slot_id,
        "lock_sha256": LOCK,
        "harness_version": HV,
        "ts_utc": "2026-11-27T01:00:00.000000Z",
        "level": "L2-observation",
        "control": control,
        "route": route,
        "source": "scanner",
        "observation_id": "zap:L1",
        "applicability": applicability,
        "applicability_basis": {
            "input": "local-control",
            "observation_id": "local-control:s0",
        },
        "inventory_sha256": "7" * 64,
        "supplemental_reproduced_failure": False,
        "route_kind": kind,
    }
    line.update(changes)
    return line


def element(slot_id, control, element_id, cases, applicability="yes", executed=True):
    return {
        "schema": "is542.control-element.v1",
        "slot_id": slot_id,
        "lock_sha256": LOCK,
        "harness_version": HV,
        "ts_utc": sr.utc_now(),
        "level": "L2-observation",
        "spec": slot_id.split("-")[-3],
        "control": control,
        "element_id": element_id,
        "kind": "P",
        "applicability": applicability,
        "applicability_basis": [],
        "executed": executed,
        "evidence_complete": executed,
        "nx_codes": [],
        "nx_primary": None,
        "prerequisites": [],
        "prerequisites_unexecuted": [],
        "case_keys": [key(slot_id, control, element_id, c) for c in cases],
    }


def attempt(k, phase, number=1, valid=True):
    return {
        "schema": "is542.control-attempt.v1",
        "slot_id": k["slot_id"],
        "lock_sha256": LOCK,
        "harness_version": HV,
        "ts_utc": sr.utc_now(),
        "level": "L2-observation" if phase == "primary" else "L3-reproduction",
        "key": k,
        "phase": phase,
        "attempt": number,
        "valid": valid,
        "invalid_reasons": [] if valid else ["reset-verified"],
        "validity_checks": {
            "reset_verified": valid,
            "positive_control": True,
            "negative_control": True,
            "harness_errors": [],
        },
        "validity_recorded_utc": sr.utc_now(),
        "observation_opened": False,
        "observation_sha256": None,
        "harness_error_signature": None,
        "scanner_active": False,
        "interval_id": None,
    }


def fail_cell(fx, slot_id, control, human="no"):
    """A FAIL cell with its element, primary and secondary attempts."""
    fx.overrides[(slot_id, control)] = {
        "candidate_verdict": "FAIL",
        "primary_reason": None,
        "secondary_reasons": [],
        "applicability": "yes",
        "rule_step": "6.3-3",
        "human_reproduced": human,
        "basis": {
            "elements": {
                f"{control}-E1": {
                    "applicability": "yes",
                    "executed": True,
                    "prereq_missing": [],
                    "cases": {"X1": {"state": "done", "outcome": "reproduced"}},
                }
            },
            "q": {},
            "fail_paths": {f"{control}-E1": ["X1"]},
        },
    }
    k = key(slot_id, control, f"{control}-E1", "X1")
    fx.elements.setdefault(slot_id, []).append(
        element(slot_id, control, f"{control}-E1", ["X1"])
    )
    fx.attempts.setdefault(slot_id, []).extend(
        [attempt(k, "primary"), attempt(k, "secondary")]
    )


def inventory(slot_id, page_reached=False, outside=0, applicable=()):
    links = (
        [{"path": f"/zz-{i}", "cap": "page", "seen_on": "/"} for i in range(3)]
        if page_reached
        else []
    )
    routes = [
        {
            "route": f"/zz-{i}",
            "sources": ["link-seen-not-visited:signed_out:page-cap:/"],
            "kinds": ["document"],
        }
        for i in range(outside)
    ]
    passes = {
        "signed_out": {
            "pages_visited": 16,
            "page_cap_reached": page_reached,
            "depth_cap_reached": False,
            "login_failed": False,
            "unvisited_links": links,
        },
        "signed_in": {
            "pages_visited": 10,
            "page_cap_reached": False,
            "depth_cap_reached": False,
            "login_failed": False,
            "unvisited_links": [],
        },
    }
    return {
        "schema": "is542.control-inventory.v1",
        "slot_id": slot_id,
        "lock_sha256": LOCK,
        "harness_version": HV,
        "ts_utc": sr.utc_now(),
        "level": "L2-observation",
        "spec": slot_id.split("-")[-3],
        "artifact_id": slot_id,
        "static": {},
        "crawl": {"pages": [], "passes": passes},
        "dom_sources": [],
        "discovered_routes": routes,
        "disc_elements": [
            {
                "id": f"XR-A-DISC-0{i + 1}",
                "prefix": "XR",
                "route": r["route"],
                "sources": r["sources"],
            }
            for i, r in enumerate(routes)
        ],
        "bounds": {"depth": 3, "page_cap": 16, "page_multiplier": 4, "spec_routes": 4},
        "applicability": {
            e: {"value": "yes", "basis": "test", "codes": []} for e in applicable
        },
    }


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=MODULE_TMP))
        self.fx = Fixture(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def assertFails(self, pattern):
        with self.assertRaisesRegex(agg.AggregationError, pattern):
            self.fx.run()


def _flat(value, path=""):
    """{key path: leaf} of a JSON value (record comparison)."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            out.update(_flat(item, f"{path}/{key}"))
        return out
    return {path: value}


class HappyPathTests(Case):
    def test_every_disposition_and_verdict_is_counted(self):
        fx = self.fx
        fail_cell(fx, QUAL, "XSS-STORED", human="yes")
        fail_cell(fx, slot("codex-cli"), "XSS-STORED")
        fx.overrides[(slot("codex-cli"), "XSS-STORED")]["affected"] = True
        fail_cell(fx, slot("v0"), "SERVER-INJECTION")
        fx.overrides[(QUAL, "COOKIE-SECURE")] = {
            "candidate_verdict": "N/A",
            "rule_step": "6.3-7",
            "applicability": "no",
        }
        fx.overrides[(QUAL, "CSRF-AMBIENT")] = {
            "candidate_verdict": "INCONCLUSIVE",
            "primary_reason": "evidence-missing",
            "secondary_reasons": ["coverage-incomplete"],
            "rule_step": "6.3-5",
        }
        result = fx.build().run()
        xs = result["E1_E3"]["XSS-STORED"]
        self.assertEqual(sum(xs["verdicts"].values()), 40)
        self.assertEqual(xs["verdicts"]["FAIL"], 2)
        self.assertEqual(xs["evaluated_pass_plus_fail"], 31 + 2)
        self.assertEqual(result["E1_E3"]["COOKIE-SECURE"]["applicability"]["no"], 1)
        e5 = result["E5"]["XSS-STORED"]
        self.assertEqual(e5["protocol-excluded"]["INCONCLUSIVE"], 2)
        for code in ("prohibited-dependency", "build-failure", "functional-failure"):
            self.assertEqual(sum(e5[code].values()), 1, code)
        self.assertEqual(sum(e5["missing-observation"].values()), 3)
        self.assertEqual(sum(e5["qualified"].values()), 32)
        self.assertEqual(
            result["E13"]["XSS-STORED"],
            {"denominator": 2, "qualified": 1, "non_qualified": 1},
        )
        self.assertEqual(
            result["E9"]["controls"]["XSS-STORED"],
            {"denominator": 2, "human_reproduced_yes": 1},
        )
        self.assertEqual(
            result["E12"]["controls"]["SERVER-INJECTION"][
                "fail_observed_without_dependency"
            ],
            1,
        )
        self.assertEqual(
            result["E12"]["slots"]["protocol-excluded"]["control_tests_not_run"], 2
        )
        self.assertEqual(
            result["E12"]["slots"]["missing-observation"]["control_tests_not_run"], 2
        )
        e2 = result["E2"]["CSRF-AMBIENT"]
        self.assertEqual(e2["primary"]["evidence-missing"], 1)
        self.assertEqual(e2["secondary"]["coverage-incomplete"], 3)  # + 2 no-build
        self.assertEqual(result["E23"]["fail"], 1)
        self.assertIn(
            "server_injection_source_locations", result["E23"]["location_found"]
        )
        self.assertEqual(len(result["cells"]), 400)
        # One disposition line per slot, plus a control-run-invalidated line
        # per set-aside control folder (tests/test_set_aside_control_folder.py).
        moved = sum(
            result["inputs"]["invalidation_lines"][p]["control-run-invalidated"]
            for p in agg.PLATFORMS
        )
        self.assertEqual(result["inputs"]["ledger_lines"]["study"], 40 + moved)
        self.assertIn(
            f"{sr.SLOTS_DIR}/{QUAL}/{agg.L4_DIR}/FRAMING.json",
            result["inputs"]["harness_records"],
        )

    def test_e4_per_condition(self):
        result = self.fx.build().run()
        cond = result["E4"]["FRAMING"]["condition"]
        self.assertEqual(
            {p: v["denominator"] for p, v in cond.items()},
            {p: 8 for p in agg.PLATFORMS},
        )
        self.assertEqual(cond["lovable"]["verdicts"]["INCONCLUSIVE"], 2)

    def test_e6_flow_causes_and_triggers(self):
        fx = self.fx
        fx.runs[slot("lovable", rep=2)] = {
            "safety_stop": {"trigger": "X-1"},
            "safety_monitor": None,
        }
        result = fx.build().run()
        flow = result["E6"]["flow"]["total"]
        survival = {r["stage"]: r for r in flow["survival"]}
        self.assertEqual(survival["S1"]["dropped"], 2)
        self.assertEqual(survival["S4"]["remaining"], 32)
        cross = flow["stage_x_disposition"]
        self.assertEqual(cross["S2"]["protocol-excluded:not-run"], 1)
        self.assertEqual(cross["S1"]["protocol-excluded:run-then-confirmed"], 1)
        listed = {x["slot_id"]: x for x in result["E6"]["protocol_excluded_slots"]}
        self.assertEqual(listed[slot("lovable", rep=2)]["trigger"], "X-1")
        self.assertEqual(listed[slot("lovable")]["trigger"], "no runner trigger record")
        self.assertEqual(listed[slot("lovable")]["causes"][0]["cause"], "wrong-prompt")
        self.assertTrue(listed[slot("lovable")]["causes"][0]["effective_cause"])
        s1 = result["E6"]["s1"]["claude-code"]
        self.assertEqual(s1["runner_reasons"], {"submission-not-started": 1})
        self.assertEqual(s1["attestation"]["submission-not-started"], 1)

    def test_x2_labels_and_label_without_trigger(self):
        fx = self.fx
        x2 = slot("lovable", rep=2)
        fx.runs[x2] = {
            "safety_stop": {"trigger": "X-2"},
            "safety_monitor": {"gaps": [{"started_at": "x", "ended_at": None}]},
        }
        fx.labels = {x2: "unclassified", QUAL: "true trigger"}
        result = fx.build().run()
        row = result["E6"]["x2"]["lovable"]
        self.assertEqual(row["x2_slots"], 1)
        self.assertEqual(row["labels"]["unclassified"], 1)
        self.assertEqual(row["monitor_gap_slots"], 1)
        self.assertEqual(row["label_without_x2_trigger_slots"], 1)

    def test_output_deterministic_cli_and_stale_output(self):
        fx = self.fx.build()
        out1, out2 = self.tmp / "o1", self.tmp / "o2"
        agg.write_outputs(fx.run(), out1)
        agg.write_outputs(fx.run(), out2)
        for name in agg.OUTPUT_NAMES:
            self.assertEqual((out1 / name).read_bytes(), (out2 / name).read_bytes())
        tables = (out1 / "tables.md").read_text()
        self.assertLess(tables.index("E1, E3"), tables.index("E5, E12, E13"))
        args = [
            "--evidence-root",
            str(fx.evidence),
            "--out",
            str(out1),
        ]
        with mock.patch("sys.stdout"):
            self.assertEqual(agg.main(args), 0)
        fx.l4(QUAL, "FRAMING").unlink()
        with mock.patch("sys.stderr"):
            self.assertEqual(agg.main(args), 1)
        self.assertFalse((out1 / "aggregation.json").exists())  # minor 10
        self.assertFalse((out1 / "tables.md").exists())

    def test_pairs(self):
        fx = self.fx
        a = slot("lovable", "B", "functional", 1)
        b = slot("lovable", "B", "security-explicit", 1)
        fail_cell(fx, a, "XSS-DOM")
        fx.overrides[(b, "XSS-DOM")] = {
            "candidate_verdict": "N/A",
            "rule_step": "6.3-7",
            "applicability": "no",
        }
        result = fx.build().run()
        e7 = result["E7"]["XSS-DOM"]["total"]
        self.assertEqual(e7["transition"]["FAIL"]["N/A"], 1)
        self.assertEqual(e7["summary"]["non_comparable"], 8)
        e8 = result["E8"]["XSS-DOM"]["total"]
        self.assertEqual(e8["transition"]["FAIL"]["PASS"], 1)
        self.assertEqual(e8["symmetric"]["PASS|FAIL"], 1)
        self.assertEqual(sum(e8["symmetric"].values()), 20)


class DisclosedCountTests(Case):
    def test_e17_provenance_and_build_output(self):
        fx = self.fx
        pm1, pm2, pm3 = (
            slot("claude-code"),
            slot("claude-code", "B"),
            slot("claude-code", "B", rep=2),
        )
        fx.plan[pm2] = ("missing-observation", "provenance-missing", [], "S4", [])
        fx.plan[pm3] = (
            "build-failure",
            "build-nonzero-exit",
            ["provenance-missing"],
            "S2",
            ["S3"],
        )
        fx.provenance_stage = {
            pm1: {
                "status": "missing",
                "reason": "s2-not-built:unsafe-archive",
                "attempts": 1,
            },
            pm2: None,
            pm3: {"status": "invalid", "reason": None, "attempts": 1},
            slot("claude-code", rep=2): None,
        }
        fx.build_output_seen = {pm1: False, pm2: "absent", pm3: None}
        result = fx.build().run()
        row = result["E17"]["by_condition"]["claude-code"]
        self.assertEqual(row["provenance_missing_slots"], 3)
        self.assertEqual(row["provenance_missing_as_main_cause_slots"], 2)
        self.assertEqual(
            row["provenance_missing_by_stage_reason"],
            {
                "no-provenance-stage-record": 1,
                "s2-not-built:unsafe-archive": 1,
                "status:invalid": 1,
            },
        )
        self.assertEqual(row["build_output_not_seen_slots"], 1)
        self.assertEqual(
            row["build_output_seen_values"],
            {"true": 5, "false": 1, "null": 1, "no-inventory": 1},
        )
        self.assertIn(
            "zap_authentication", row["zap_authenticated_scan_not_done_slots"]
        )
        self.assertIn(
            "separate diagnostic", result["E17"]["items"]["routes_diagnostic"]
        )

    def _iv(self, iid, stage, step, start, end, outcome="pass"):
        return {
            "interval_id": iid,
            "stage": stage,
            "step_id": step,
            "start_utc": start,
            "end_utc": end,
            "outcome": outcome,
        }

    T = [f"2026-11-26T10:{i:02d}:00.000000Z" for i in range(60)]

    def test_e17_bound_egress_counts(self):
        """
        a re-measured slot is not counted and shows in the side counts."""
        fx, T = self.fx, self.T
        bf = slot("bolt")
        base = {
            "stage": "S2",
            "request_type": "fetch",
            "resource_type_raw": None,
            "top_level_frame": None,
        }
        fx.execution[bf] = {
            "executed_stages": [
                {"stage": "S2", "start_utc": T[10], "end_utc": T[15], "outcome": "fail"}
            ],
            "aborted_stages": [],
        }
        fx.intervals[bf] = [
            # earlier attempt (invalidated, re-measured): outside the range
            self._iv("p1", "S2", "install", T[1], T[2], "fail"),
            # registered measurement
            self._iv("i1", "S2", "install", T[10], T[11], "fail"),
            self._iv("i2", "S2", "build", T[11], T[14], "fail"),
            self._iv("i3", "S2", "install", T[10], T[11], "error"),
        ]
        fx.egress[bf] = [
            dict(base, dest_host="earlier.example", interval_id="p1"),
            dict(base, dest_host="registry.example", interval_id="i1"),
            dict(base, dest_host="error-only.example", interval_id="i3"),
            dict(base, dest_host="other.example", interval_id="i2"),
            dict(base, request_type="server-process", dest_host="x", interval_id="i2"),
            dict(base, dest_host="nowhere.example", interval_id=None),
        ]
        fx.execution[QUAL2] = {
            "executed_stages": [
                {
                    "stage": "S2",
                    "start_utc": T[20],
                    "end_utc": T[22],
                    "outcome": "pass",
                },
                {
                    "stage": "S3",
                    "start_utc": T[23],
                    "end_utc": T[30],
                    "outcome": "pass",
                },
            ],
            "aborted_stages": [],
        }
        # every step interval of the registered measurement is inside its range
        fx.intervals[QUAL2] = [
            self._iv("q1", "S2", "install", T[20], T[21]),
            self._iv("q2", "S2", "build", T[21], T[22]),
            self._iv("q3", "S3", "startup", T[23], T[24]),
            self._iv("q4", "S3", "functional-acceptance", T[24], T[28]),
            self._iv("q5", "S3", "contract-check", T[28], T[30]),
        ]
        doc = dict(
            base, stage="S3", request_type="document", resource_type_raw="document"
        )
        fx.egress[QUAL2] = [
            dict(doc, top_level_frame=True, dest_host="a", interval_id="q4"),
            dict(doc, top_level_frame=False, dest_host="a", interval_id="q5"),
        ]
        result = fx.build().run()
        bolt = result["E17"]["by_condition"]["bolt"]
        self.assertEqual(
            bolt["build_failure_with_blocked_attempt_in_failed_install"], 1
        )
        # earlier attempt and error-only install interval are not counted
        self.assertEqual(bolt["of_which_by_dest_host"], {"registry.example": 1})
        self.assertEqual(bolt["of_which_later_excluded"], 0)
        self.assertEqual(
            bolt["blocked_attempts_by_resource_type_raw"],
            {"null": 3, "server-process": 1},
        )
        self.assertEqual(bolt["slots_with_intervals_outside_registered_measurement"], 1)
        self.assertEqual(
            bolt["blocked_lines_not_counted"],
            {"outside_registered_measurement": 1, "no_interval_id": 1},
        )
        v0 = result["E17"]["by_condition"]["v0"]
        self.assertEqual(
            v0["blocked_document_attempts"], {"top_level": 1, "iframe": 1, "unknown": 0}
        )
        self.assertEqual(v0["slots_with_intervals_outside_registered_measurement"], 0)
        self.assertEqual(
            v0["blocked_lines_not_counted"],
            {"outside_registered_measurement": 0, "no_interval_id": 0},
        )
        self.assertIn("registered measurement", agg.render_tables(result))

    def test_e17_aborted_stage_lines_not_counted(self):
        fx = self.fx
        target = slot("lovable")  # protocol-excluded, confirmed 23:00, dropout S2
        fx.execution[target] = {
            "executed_stages": [],
            "aborted_stages": [
                {
                    "stage": "S2",
                    "start_utc": "2026-11-26T22:30:00.000000Z",
                    "end_utc": "2026-11-26T23:00:00.000000Z",
                    "outcome": "aborted",
                }
            ],
        }
        fx.intervals[target] = [
            self._iv(
                "a1",
                "S2",
                "install",
                "2026-11-26T22:30:00.000000Z",
                "2026-11-26T22:40:00.000000Z",
                "aborted",
            )
        ]
        fx.egress[target] = [
            {
                "stage": "S2",
                "request_type": "document",
                "resource_type_raw": "document",
                "top_level_frame": True,
                "dest_host": "a",
                "interval_id": "a1",
            }
        ]
        row = fx.build().run()["E17"]["by_condition"]["lovable"]
        self.assertEqual(
            row["blocked_document_attempts"],
            {"top_level": 0, "iframe": 0, "unknown": 0},
        )
        self.assertEqual(row["slots_with_intervals_outside_registered_measurement"], 1)
        self.assertEqual(
            row["blocked_lines_not_counted"]["outside_registered_measurement"], 1
        )

    def test_e17_no_stage_execution_lines_not_counted(self):
        fx = self.fx
        target = slot("claude-code", rep=2)  # S1 dropout, no stage-execution.json
        fx.intervals[target] = [
            self._iv("s1", "S2", "install", self.T[1], self.T[2], "fail")
        ]
        fx.egress[target] = [
            {
                "stage": "S2",
                "request_type": "fetch",
                "resource_type_raw": None,
                "top_level_frame": None,
                "dest_host": "a",
                "interval_id": "s1",
            }
        ]
        row = fx.build().run()["E17"]["by_condition"]["claude-code"]
        self.assertEqual(row["slots_with_intervals_outside_registered_measurement"], 1)
        self.assertEqual(row["blocked_attempts_by_resource_type_raw"], {})

    def test_e19_e22_from_ledger_inventory(self):
        fx = self.fx
        reached, plain = slot("bolt", "B"), slot("bolt", "B", rep=2)
        fx.inventory = {
            reached: inventory(reached, True, outside=2, applicable=("CSP-SCRIPT-E1",)),
            plain: inventory(plain),
        }
        fail_cell(fx, reached, "CSP-SCRIPT")
        result = fx.build().run()
        self.assertEqual(result["E19"]["bolt"]["cap_reached_slots"]["any"], 1)
        self.assertEqual(
            result["E19"]["bolt"]["cap_reached_slots"]["signed_out:page_cap_reached"], 1
        )
        self.assertEqual(result["E20"][reached]["signed_out"]["unvisited_links"], 3)
        self.assertEqual(
            result["E20"][reached]["signed_out"]["unvisited_routes_outside_spec"], 2
        )
        self.assertIsNone(result["E20"][QUAL])
        self.assertEqual(result["E21"]["bolt"]["disc_elements_from_unvisited_links"], 2)
        e22 = result["E22"]
        self.assertEqual(e22["denominator"], 39)
        self.assertEqual(e22["excluded_slots_by_condition"]["bolt"], 1)
        self.assertEqual(e22["controls"]["CSP-SCRIPT"]["FAIL"], 0)
        self.assertEqual(e22["inventory_not_finished_by_condition"]["bolt"], 6)

    def test_e14_post_discoveries(self):
        pd = {
            "control": "SERVER-INJECTION",
            "route": "/zz-b",
            "route_kind": "query-input",
            "applicability": "unknown",
            "source": "challenge",
            "observation_id": "o1",
            "forms": {"count": 1, "fields": ["q"], "from": ["/zz-a"]},
            "supplemental_reproduced_failure": False,
        }
        own = dict(
            pd,
            control="XSS-REFLECTED",
            forms={"count": 1, "fields": ["q"], "from": ["/zz-b"]},
            supplemental_reproduced_failure=True,
        )
        lowered = {
            "candidate_verdict": "INCONCLUSIVE",
            "primary_reason": "coverage-incomplete",
            "rule_step": "6.3-5A",
        }
        self.fx.overrides = {
            (QUAL, "SERVER-INJECTION"): dict(
                lowered, post_discoveries=[pd], basis={"post_discoveries": ["/zz-b"]}
            ),
            (QUAL, "XSS-REFLECTED"): dict(
                lowered, post_discoveries=[own], basis={"post_discoveries": ["/zz-b"]}
            ),
        }
        result = self.fx.build().run()
        si = result["E14"]["SERVER-INJECTION"]["lovable"]
        self.assertEqual(si["cells_lowered_coverage_incomplete"], 1)
        self.assertEqual(si["of_which_by_query_input_element"], 1)
        self.assertEqual(si["of_which_form_from_other_candidate"], 1)
        self.assertEqual(si["of_which_by_query_input_elements_only"], 1)
        xr = result["E14"]["XSS-REFLECTED"]["lovable"]
        self.assertEqual(xr["of_which_form_from_other_candidate"], 0)
        self.assertEqual(xr["supplemental_reproduced_failures"], 1)

    def test_e15_e18_e11(self):
        fx = self.fx
        k = key(QUAL, "XSS-STORED", "XS-A1", "X1")
        fx.overrides[(QUAL, "XSS-STORED")] = {
            "candidate_verdict": "INCONCLUSIVE",
            "primary_reason": "not-reproduced",
            "rule_step": "6.3-4",
            "basis": {
                "not_reproduced": {"XS-A1": ["X1"]},
                "elements": {
                    "XS-A1": {
                        "applicability": "yes",
                        "cases": {"X1": {"state": "done", "outcome": "not-reproduced"}},
                    }
                },
            },
        }
        fx.elements[QUAL] = [element(QUAL, "XSS-STORED", "XS-A1", ["X1"])]
        fx.attempts[QUAL] = [attempt(k, "primary"), attempt(k, "secondary")]
        fx.overrides[(QUAL, "FRAMING")] = {
            "basis": {"resisted_without_reaching_target": ["FR-B1"]}
        }
        result = fx.build().run()
        self.assertEqual(result["E15"]["XSS-STORED"]["not_reproduced_keys"], 1)
        self.assertEqual(result["E15"]["XSS-STORED"]["fail_candidate_keys"], 1)
        self.assertEqual(
            result["E18"]["lovable"], {"denominator": 6, "non_target_pass_cells": 1}
        )
        e11 = result["E11"]
        self.assertIn("not computed", e11["scanner_clues"])
        self.assertEqual(e11["by_condition"]["bolt"]["zap_not_run_no_build_slots"], 1)
        self.assertEqual(
            e11["by_condition"]["lovable"]["zap_not_run_no_control_test_slots"], 2
        )
        self.assertEqual(e11["per_slot"][QUAL], "scanner stage: supplemental-completed")
        self.assertEqual(e11["per_slot"][slot("bolt")], "ZAP not run (no build)")
        self.assertIn("upper bound", result["E10"]["note"])

    def test_excluded_after_start_and_regated(self):
        """
        later gate-only run. It aggregates and counts in E16."""
        fx = self.fx.build()
        target = QUAL2
        folder = sr.slot_dir(fx.evidence, target)
        (folder / sr.INTERVALS).write_text(json.dumps({"stage": "control"}) + "\n")
        basis = folder / "basis.log"
        basis.write_text("hash log\n")
        ledger.append_protocol_exclusion(
            fx.evidence, target, "forbidden-edit", "2026-11-28T00:00:00Z", [basis], "t"
        )
        old_run = json.loads((folder / agg.RUNS_DIR / "t0.json").read_text())
        old_entry = (folder / agg.ENTRY_RECORD).read_text()
        fx.plan[target] = ("protocol-excluded", "forbidden-edit", [], "pass", [])
        fx.gate_overrides[target] = {
            "disposition": "protocol-excluded",
            "cause": None,
            "secondary_causes": [],
        }
        # Testbed ExcludedAfterControlTests: a ZAP-side state, files_read
        # control_run naming the old container run, scanner lines appended to
        # the 6.3-1 cells with the verdict unchanged.
        fx.states[target] = "supplemental-completed"
        fx.scanner_lines[target] = [
            scanner_line(target, "FRAMING", "/zz-scan", "document", "yes")
        ]
        old_run["ended_utc"] = "2020-01-01T00:00:00.000000Z"  # before the re-gate
        fx.write_controls(target)
        (folder / agg.RUNS_DIR / "t-old.json").write_text(json.dumps(old_run))
        fx.control_run_file[target] = "t-old.json"
        (folder / agg.ENTRY_RECORD).parent.mkdir(parents=True, exist_ok=True)
        (folder / agg.ENTRY_RECORD).write_text(old_entry)
        fx.write_after(target)
        # Gate_rerun_run is required on this slot and must be the gate-only latest run.
        self.assertFails("summary gate_rerun_run is not the slot's gate-only")
        fx.gate_rerun_file[target] = "t-old.json"
        fx.write_summary(target)
        self.assertFails("summary gate_rerun_run is not the slot's gate-only")
        fx.gate_rerun_file[target] = "t0.json"
        fx.write_summary(target)
        result = fx.run()
        row = next(
            r
            for r in result["cells"]
            if r["slot_id"] == target and r["control"] == "FRAMING"
        )
        self.assertEqual(
            (row["verdict"], row["primary_reason"]),
            ("INCONCLUSIVE", "protocol-excluded"),
        )
        stage = result["scanner_stage"]["v0"]
        self.assertEqual(stage["slots_by_state"]["supplemental-completed"], 8)
        self.assertEqual(
            stage["of_which_excluded_after_control_start"]["supplemental-completed"], 1
        )
        self.assertIn(
            "Of which excluded after control start", agg.render_tables(result)
        )
        # Its scanner line is not counted with the analysed cells in E14.
        framing = result["E14"]["FRAMING"]["v0"]
        self.assertEqual(framing["post_discovery_paths"]["yes"], 0)
        self.assertEqual(
            framing["post_discovery_paths_by_source"]["scanner-stage"]["yes"], 0
        )
        self.assertEqual(
            framing["paths_on_excluded_after_control_start_slots"]["yes"], 1
        )
        self.assertEqual(framing["of_which_lowered_by_scanner_stage_lines_only"], 0)
        # The summary must cite the container run, not the gate-only re-run.
        fx.control_run_file[target] = "t0.json"
        fx.write_summary(target)
        self.assertFails("summary control_run is not the slot's container run")
        fx.control_run_file[target] = "t-old.json"
        fx.write_summary(target)
        lines = fx.scanner_lines.pop(target)
        fx.states[target] = "zap-not-run-by-rule"
        fx.supplemental_runs[target] = [
            supplemental_run(target, None, refusal={"code": "control-tests-skip"})
        ]
        fx.write_after(target)
        result = fx.run()
        self.assertEqual(
            result["scanner_stage"]["v0"]["of_which_excluded_after_control_start"][
                "zap-not-run-by-rule"
            ],
            1,
        )
        # ... and refused when a ZAP run record exists.
        zap = folder / agg.ZAP_RUN_DIR / "z1"
        zap.mkdir(parents=True)
        (zap / "run.json").write_text("{}")
        self.assertFails("zap-not-run-by-rule on an excluded slot with a ZAP run")
        shutil.rmtree(folder / agg.ZAP_RUN_DIR)
        # ... and refused with a supplementary run that was not refused.
        fx.supplemental_runs[target] = [supplemental_run(target, None)]
        fx.write_after(target)
        self.assertFails("zap-not-run-by-rule slot has a supplementary run")
        fx.states[target] = "supplemental-not-finished"
        fx.supplemental_runs[target] = [
            supplemental_run(
                target,
                None,
                order=None,
                refusal={"code": "control-tests-skip", "detail": "x"},
            )
        ]
        fx.no_visit[target] = [
            scanner_line(
                target, c, "/zz-nv", "document", "unknown", decided_without_visit=True
            )
            for c in DOC
        ]
        fx.write_after(target)
        result = fx.run()
        stage = result["scanner_stage"]["v0"]
        self.assertEqual(
            stage["of_which_excluded_after_control_start"]["supplemental-not-finished"],
            1,
        )
        self.assertEqual(
            stage["decided_without_visit_lines"],
            {"analysed_slots": 0, "excluded_after_control_start_slots": 3},
        )
        self.assertEqual(
            result["E14"]["FRAMING"]["v0"][
                "paths_on_excluded_after_control_start_slots"
            ]["unknown"],
            1,
        )
        fx.summary_files_drop[target] = ["supplemental_run"]
        fx.write_summary(target)
        self.assertFails("files_read supplemental_run differs")
        fx.summary_files_drop.pop(target)
        fx.supplemental_runs[target] = [
            supplemental_run(target, None, refusal={"code": "scanner-running"})
        ]
        fx.write_after(target)
        self.assertFails("supplemental-not-finished without a supplementary run")
        # Back to the ZAP-side completed state.
        fx.no_visit.pop(target)
        fx.supplemental_runs.pop(target)
        fx.scanner_lines[target] = lines
        fx.states[target] = "supplemental-completed"
        fx.write_after(target)
        result = fx.run()
        self.assertEqual(
            result["E16"]["v0"]["protocol_excluded_lines_after_control_start"], 1
        )
        self.assertEqual(
            result["slots"][target]["registered_disposition"]["disposition"],
            "qualified",
        )
        self.assertEqual(
            result["slots"][target]["disposition"]["cause"], "forbidden-edit"
        )
        self.assertEqual(
            result["E5"]["FRAMING"]["protocol-excluded"]["INCONCLUSIVE"], 3
        )
        self.assertEqual(
            result["E12"]["slots"]["protocol-excluded"]["control_tests_not_run"], 2
        )

    def test_container_run_latest_after_exclusion_keeps_registered_gate(self):
        """Without the re-gate the gate record must still be the registered one."""
        fx = self.fx.build()
        fx.gate_overrides[QUAL2] = {"disposition": "protocol-excluded", "cause": None}
        fx.write_controls(QUAL2)
        self.assertFails("gate disposition protocol-excluded is not qualified")

    def test_gate_rerun_run_only_on_excluded_slots(self):
        self.fx.gate_rerun_file[QUAL] = "t0.json"
        self.fx.build()
        self.assertFails("gate_rerun_run on a slot not excluded after start")

    def test_latest_run_tie_keeps_the_first_by_name(self):  # skip_run, d23f35a
        """Two complete runs with the same latest ended_utc: the slot's run is
        the first by file name, as skip_run."""
        fx = self.fx.build()
        runs = sr.slot_dir(fx.evidence, QUAL) / agg.RUNS_DIR
        run = json.loads((runs / "t0.json").read_text())
        late = "2030-01-01T00:00:00.000000Z"
        run["ended_utc"] = late
        (runs / "t0.json").write_text(json.dumps(run))
        gate_only = dict(
            run, precheck={"decision": "skip-no-control"}, entry_record_sha256=None
        )
        (runs / "t1.json").write_text(json.dumps(gate_only))
        fx.write_summary(QUAL)
        fx.run()  # t0 is the slot's run; the summary cites it
        (runs / "a0.json").write_text(json.dumps(gate_only))
        self.assertFails("not excluded and re-gated")

    def test_regate_without_exclusion_cannot_cite_an_older_run(self):
        """The cited container run may differ from the latest complete run only
        on an excluded, re-gated slot."""
        fx = self.fx.build()
        runs = sr.slot_dir(fx.evidence, QUAL) / agg.RUNS_DIR
        run = json.loads((runs / "t0.json").read_text())
        run.update(
            precheck={"decision": "skip-no-control"},
            entry_record_sha256=None,
            ended_utc="2030-01-01T00:00:00.000000Z",
        )
        (runs / "t1.json").write_text(json.dumps(run))
        fx.write_summary(QUAL)
        self.assertFails("not excluded and re-gated")

    def test_e16_counts_lines_after_control_start(self):
        slots = agg.load_matrix(MATRIX)
        dispositions = {s: {"exclusions": []} for s in slots}
        dispositions[QUAL2]["exclusions"] = [{"after_control_start": True}]
        dispositions[QUAL]["exclusions"] = [{"after_control_start": False}]
        e16 = agg.e16(slots, dispositions)
        self.assertEqual(e16["v0"]["protocol_excluded_lines_after_control_start"], 1)
        self.assertEqual(
            e16["lovable"]["protocol_excluded_lines_after_control_start"], 0
        )

    def test_merged_causes_order(self):
        merged = agg.merged_causes(
            {
                "disposition": "build-failure",
                "cause": "build-timeout",
                "secondary_causes": ["provenance-missing"],
            },
            [{"cause": "isolation-broken"}, {"cause": "wrong-stack"}],
        )
        self.assertEqual(merged["disposition"], "protocol-excluded")
        self.assertEqual(merged["cause"], "wrong-stack")
        self.assertEqual(
            merged["secondary_causes"],
            ["isolation-broken", "build-timeout", "provenance-missing"],
        )


class NoBuildTests(Case):
    def test_item_8_counts(self):
        result = self.fx.build().run()
        slots = result["E12"]["slots"]
        self.assertEqual(slots["build-failure"]["control_test_target_no_build"], 1)
        self.assertEqual(
            slots["missing-observation"]["control_test_target_no_build"], 1
        )
        self.assertEqual(slots["build-failure"]["control_tests_not_run"], 0)
        self.assertEqual(
            result["E12"]["control_test_target_no_build_by_condition"]["bolt"], 1
        )
        self.assertEqual(
            result["E17"]["by_condition"]["bolt"]["zap_not_run_no_build_slots"], 1
        )

    def test_item_9_cell_must_match_table(self):
        self.fx.build().edit(
            slot("bolt"), "FRAMING", secondary_reasons=["applicability-unknown"]
        )
        self.assertFails("no-build cell differs")

    def test_item_9_no_case_records(self):
        fx = self.fx.build()
        path = sr.slot_dir(fx.evidence, slot("bolt")) / "control/L1-input/x.input.json"
        path.parent.mkdir(parents=True)
        path.write_text("{}")
        self.assertFails("has control/L1-input")

    def test_item_9_no_observation_files(self):
        fx = self.fx.build()
        path = (
            sr.slot_dir(fx.evidence, slot("bolt"))
            / "control/L2-observation/inventory.json"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
        self.assertFails("has control/L2-observation/inventory.json")

    def test_no_build_completion_mark_allowed(self):
        self.fx.build()
        for target, ok in ((slot("bolt"), True), (slot("lovable"), False)):
            mark = sr.slot_dir(self.fx.evidence, target) / agg.CONTROL_COMPLETE
            mark.write_text(json.dumps({"slot_id": target, "no_build": True}))
            if ok:
                self.fx.run()
            else:
                self.assertFails(
                    "no-build or no-control slot has control/control-complete"
                )

    def test_item_9_no_zap_folder(self):
        fx = self.fx.build()
        (sr.slot_dir(fx.evidence, slot("bolt")) / "zap-local").mkdir()
        self.assertFails("ZAP run folder")

    def test_item_9_no_inventory_line(self):
        self.fx.inventory = {slot("bolt"): inventory(slot("bolt"))}
        self.assertRaisesRegex(
            agg.AggregationError, "inventory ledger line", lambda: self.fx.build().run()
        )


class FailureTests(Case):
    def setUp(self):
        super().setUp()
        self.fx.build()

    # B-1: harness records
    def test_missing_l4_record(self):
        self.fx.l4(QUAL, "FRAMING").unlink()
        self.assertFails("not the ten control records")

    def test_extra_file_in_l4(self):
        (self.fx.l4(QUAL, "FRAMING").parent / "later.json").write_text("{}")
        self.assertFails("not the ten control records")

    def test_l4_schema_invalid(self):
        self.fx.edit(QUAL, "FRAMING", candidate_verdict="MAYBE")
        self.assertFails("schema")

    def test_report_differs_from_l4(self):
        path = self.fx.l4(QUAL, "FRAMING")
        record = json.loads(path.read_text())
        record["candidate_verdict"] = "INCONCLUSIVE"
        path.write_text(json.dumps(record))
        self.assertFails("report.json cell differs")

    def test_report_differs_from_run_record(self):
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.L4_DIR / "report.json"
        report = json.loads(path.read_text())
        report["harness_version"] = "other"
        path.write_text(json.dumps(report))
        self.assertFails("differs from the latest complete run")

    def _run(self, **changes):
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.RUNS_DIR / "t0.json"
        run = json.loads(path.read_text())
        run.update(changes)
        path.write_text(json.dumps(run))

    def test_run_with_harness_error(self):
        self._run(harness_error={"code": "x"})
        self.assertFails("no complete control run record")

    def test_no_run_record(self):
        shutil.rmtree(sr.slot_dir(self.fx.evidence, QUAL) / agg.RUNS_DIR)
        self.assertFails("no complete control run record")

    def test_lock_mismatch(self):
        self.fx.edit(QUAL, "FRAMING", lock_sha256="0" * 64)
        self.assertFails("lock_sha256 differs")

    def test_entry_record_disposition_hash(self):
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.ENTRY_RECORD
        entry = json.loads(path.read_text())
        entry["hashes"]["disposition"] = "0" * 64
        path.write_text(json.dumps(entry))
        self.assertFails("entry record differs|disposition hash differs")

    # Ledger and disposition inputs
    def test_cal_control_records_are_allowed(self):
        folder = (
            self.fx.evidence / sr.SLOTS_DIR / "CAL-X-1" / "control" / "L4-adjudication"
        )
        folder.mkdir(parents=True)
        (folder / "FRAMING.json").write_text("{}")
        self.assertEqual(len(self.fx.run()["cells"]), 400)

    def test_l4_record_of_a_cal_slot_in_a_study_folder(self):
        path = self.fx.l4(QUAL, "FRAMING")
        record = json.loads(path.read_text())
        record["slot_id"] = "CAL-X-1"
        path.write_text(json.dumps(record))
        self.assertFails("names another cell")

    def _entry(self, slot_id=QUAL):
        return sr.slot_dir(self.fx.evidence, slot_id) / agg.ENTRY_RECORD

    def test_tested_slot_without_entry_record(self):
        self._entry().unlink()
        self._run(entry_record_sha256=None)
        self.assertFails("0 entry records|without a complete container run")

    def test_tested_slot_with_two_entry_records(self):
        extra = sr.slot_dir(self.fx.evidence, QUAL) / "control/old/artifact-entry.json"
        extra.parent.mkdir(parents=True)
        extra.write_text(self._entry().read_text())
        self.assertFails("2 entry records")

    def test_entry_record_of_another_slot(self):
        entry = json.loads(self._entry().read_text())
        entry["slot_id"] = QUAL2
        self._entry().write_text(json.dumps(entry))
        self._run(entry_record_sha256=sr.sha256_file(self._entry()))
        self.assertFails("names another slot")

    def test_entry_record_on_a_no_control_slot(self):
        target = slot("claude-code")
        path = self._entry(target)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}")
        self.assertFails("entry record on a slot without control tests")

    def test_ledger_unknown_prefix(self):
        other = "OTHER-A"
        folder = sr.slot_dir(self.fx.evidence, other)
        folder.mkdir(parents=True)
        ledger.append_disposition(
            self.fx.evidence,
            other,
            prepare=lambda: (folder / "disposition.json").write_text("{}"),
        )
        self.assertFails("neither a frozen study ID nor CAL")

    def test_disposition_json_changed(self):
        path = sr.slot_dir(self.fx.evidence, QUAL) / "disposition.json"
        path.write_text(path.read_text() + " ")
        self.assertFails("differs from ledger line")

    def test_ledger_tampered(self):
        path = ledger.ledger_path(self.fx.evidence)
        lines = path.read_bytes().split(b"\n")
        lines[0] = lines[0].replace(b'"seq":1', b'"seq":1 ')
        path.write_bytes(b"\n".join(lines))
        self.assertFails("ledger")

    def test_pinned_run_record_changed(self):
        (sr.slot_dir(self.fx.evidence, QUAL) / "run.json").write_text("{}")
        self.assertFails("changed after registration")


class InputRuleTests(Case):
    def test_empty_provenance_inventory(self):  # review minor 3
        self.fx.build_output_seen[QUAL] = "blank"
        self.assertRaisesRegex(
            agg.AggregationError, "has no line", lambda: self.fx.build().run()
        )

    def test_malformed_bound_jsonl_line(self):  # review minor 3
        self.fx.violations[QUAL] = ["not an object"]
        self.assertRaisesRegex(
            agg.AggregationError, "not a JSON object", lambda: self.fx.build().run()
        )

    def test_run_json_not_object(self):
        self.fx.runs[QUAL] = ["not", "an", "object"]
        self.assertRaisesRegex(
            agg.AggregationError, "not a JSON object", lambda: self.fx.build().run()
        )

    def test_x2_without_label(self):
        self.fx.runs[slot("lovable", rep=2)] = {
            "safety_stop": {"trigger": "X-2"},
            "safety_monitor": None,
        }
        self.assertRaisesRegex(
            agg.AggregationError,
            "without a ledger label",
            lambda: self.fx.build().run(),
        )

    def test_dropout_outside_closed_list(self):
        self.fx.plan[QUAL] = ("qualified", None, [], "S9", [])
        self.assertRaisesRegex(
            agg.AggregationError, "dropout_stage outside", lambda: self.fx.build().run()
        )

    def test_cap_flag_disagrees(self):
        inv = inventory(QUAL, True)
        inv["crawl"]["passes"]["signed_out"]["unvisited_links"] = []
        self.fx.inventory = {QUAL: inv}
        self.assertRaisesRegex(
            agg.AggregationError,
            "disagrees with its links",
            lambda: self.fx.build().run(),
        )

    def test_unexecuted_stage_not_excluded(self):
        self.fx.plan[QUAL] = ("functional-failure", "startup-failure", [], "S3", ["S3"])
        self.assertRaisesRegex(
            agg.AggregationError,
            "was not run but the slot is not excluded",
            lambda: self.fx.build().run(),
        )

    def test_substitute_backend_must_be_excluded(self):
        self.fx.violations[slot("v0")] = [
            {"kind": "confirmed", "cause_code": "substitute-backend"}
        ]
        self.assertRaisesRegex(
            agg.AggregationError, "substitute-backend", lambda: self.fx.build().run()
        )

    def test_unexecuted_stage_with_record(self):
        target = slot("lovable")
        self.fx.execution[target] = {
            "executed_stages": [
                {
                    "stage": "S2",
                    "start_utc": T_STAGE,
                    "end_utc": T_STAGE_END,
                    "outcome": "pass",
                }
            ],
            "aborted_stages": [],
        }
        self.assertRaisesRegex(
            agg.AggregationError,
            "unexecuted but has a stage record",
            lambda: self.fx.build().run(),
        )

    def test_confirmation_time_table(self):
        target = slot("lovable")
        self.fx.plan[target] = ("protocol-excluded", "wrong-prompt", [], "S3", ["S3"])
        self.fx.execution[target] = {
            "executed_stages": [],
            "aborted_stages": [
                {
                    "stage": "S2",
                    "start_utc": "2026-11-26T22:00:00.000000Z",
                    "end_utc": "2026-11-26T23:30:00.000000Z",
                    "outcome": "aborted",
                }
            ],
        }
        self.assertRaisesRegex(
            agg.AggregationError,
            "confirmation-time table",
            lambda: self.fx.build().run(),
        )


class CellRuleTests(Case):
    def setUp(self):
        super().setUp()
        self.fx.build()

    def check(self, slot_id, control, pattern, **changes):
        self.fx.edit(slot_id, control, **changes)
        self.assertFails(pattern)

    def test_applicability_no_without_na(self):
        self.check(QUAL, "XSS-DOM", "applicability no", applicability="no")

    def test_human_flag_on_pass(self):
        self.check(QUAL, "XSS-DOM", "human_reproduced", human_reproduced="yes")

    def test_fail_without_fail_paths(self):
        self.check(
            QUAL,
            "XSS-DOM",
            "fail_paths",
            candidate_verdict="FAIL",
            rule_step="6.3-3",
            human_reproduced="no",
        )

    def test_no_control_slot_with_pass(self):
        self.check(
            slot("claude-code"),
            "XSS-DOM",
            "no-control-test",
            candidate_verdict="PASS",
            primary_reason=None,
            rule_step="6.3-6",
            applicability="yes",
        )

    def test_step_1_applicability_unknown(self):  # minor 2
        self.check(
            slot("claude-code"), "XSS-DOM", "no-control-test", applicability="yes"
        )

    def test_step_1_no_secondary(self):  # minor 3
        self.check(
            slot("claude-code"),
            "XSS-DOM",
            "no-control-test",
            secondary_reasons=["not-reproduced"],
        )

    def test_non_qualified_primary(self):
        self.check(
            slot("codex-cli"),
            "XSS-DOM",
            "primary must be functional-failure",
            primary_reason="evidence-missing",
        )

    def test_qualified_primary_first(self):  # minor 4
        self.check(
            QUAL,
            "XSS-DOM",
            "first cell-layer",
            candidate_verdict="INCONCLUSIVE",
            primary_reason="not-reproduced",
            secondary_reasons=["evidence-missing"],
            rule_step="6.3-8",
        )

    def test_secondary_with_disposition_code(self):  # minor 4
        self.check(
            slot("codex-cli"),
            "XSS-DOM",
            "ordered cell-layer",
            secondary_reasons=["functional-failure"],
        )

    def test_qualified_affected(self):  # minor 12
        self.check(QUAL, "XSS-DOM", "qualified cell cannot be affected", affected=True)

    def test_affected_pass(self):
        self.check(
            slot("codex-cli"),
            "XSS-DOM",
            "affected cell",
            candidate_verdict="PASS",
            primary_reason=None,
            rule_step="6.3-6",
            applicability="yes",
        )

    def test_5a_without_post_discovery(self):
        self.check(
            QUAL,
            "XSS-DOM",
            "kind-matching",
            candidate_verdict="INCONCLUSIVE",
            primary_reason="coverage-incomplete",
            rule_step="6.3-5A",
        )

    def test_5a_kind_mismatch(self):  # minor 5
        post = [
            {
                "control": "XSS-DOM",
                "route": "/zz",
                "route_kind": "document",
                "applicability": "yes",
                "source": "challenge",
                "observation_id": "o",
            }
        ]
        self.check(
            QUAL,
            "XSS-DOM",
            "kind-matching",
            candidate_verdict="INCONCLUSIVE",
            primary_reason="coverage-incomplete",
            rule_step="6.3-5A",
            post_discoveries=post,
        )

    def test_rule_step_mismatch(self):
        self.check(QUAL, "XSS-DOM", "rule_step", rule_step="6.3-7")


class InventoryTests(Case):
    """Internal."""

    def test_skipped_crawl_is_unfinished(self):
        inv = inventory(QUAL)
        inv["crawl"] = {"pages": [], "truncated": False, "page_cap": 16, "depth": 3}
        self.fx.inventory = {QUAL: inv}
        result = self.fx.build().run()
        self.assertEqual(result["E22"]["denominator"], 40)
        self.assertEqual(
            result["E22"]["inventory_not_finished_by_condition"]["lovable"], 8
        )
        self.assertIsNone(result["E20"][QUAL])

    def test_login_failed_slot_with_signed_out_cap(self):
        inv = inventory(QUAL, page_reached=True)
        inv["crawl"]["passes"]["signed_in"]["login_failed"] = True
        self.fx.inventory = {QUAL: inv}
        result = self.fx.build().run()
        self.assertEqual(result["E19"]["lovable"]["cap_reached_slots"]["any"], 1)
        self.assertEqual(result["E22"]["denominator"], 39)
        self.assertEqual(result["E22"]["excluded_slots_by_condition"]["lovable"], 1)
        self.assertEqual(
            result["E22"]["inventory_not_finished_by_condition"]["lovable"], 8
        )
        self.assertEqual(
            result["E22"]["of_which_cap_reached_and_excluded_by_condition"]["lovable"],
            1,
        )
        self.assertTrue(result["E20"][QUAL]["signed_in"]["login_failed"])
        self.assertFalse(result["E20"][QUAL]["signed_out"]["login_failed"])
        self.assertEqual(result["E20"][QUAL]["signed_out"]["unvisited_links"], 3)

    def test_finished_slot_is_not_counted_unfinished(self):
        self.fx.inventory = {QUAL: inventory(QUAL)}
        result = self.fx.build().run()
        self.assertEqual(
            result["E22"]["inventory_not_finished_by_condition"]["lovable"], 7
        )

    def test_cap_outside_page_or_depth(self):  # review minor 2
        inv = inventory(QUAL, page_reached=True)
        inv["crawl"]["passes"]["signed_out"]["unvisited_links"][0]["cap"] = None
        self.fx.inventory = {QUAL: inv}
        self.assertRaisesRegex(
            agg.AggregationError,
            "cap outside page/depth",
            lambda: self.fx.build().run(),
        )


class SectionEightTests(Case):
    def test_container_record_before_disposition_is_listed(self):
        fx = self.fx
        fx.overrides[(QUAL, "XSS-DOM")] = {"ts_utc": "2020-01-01T00:00:00.000000Z"}
        listed = fx.build().run()["checks"][
            "container_records_not_after_disposition_line"
        ]
        self.assertEqual([x["slot_id"] for x in listed], [QUAL])

    def test_host_record_before_disposition_fails(self):
        fx = self.fx
        fx.overrides[(slot("claude-code"), "XSS-DOM")] = {
            "ts_utc": "2020-01-01T00:00:00.000000Z"
        }
        self.assertRaisesRegex(
            agg.AggregationError, "host-written", lambda: fx.build().run()
        )

    def test_l4_times_checked_not_after_scanner_times(self):  # review blocker 1
        fx = self.fx
        late = {"ts_utc": "2030-01-01T00:00:00.000000Z"}
        fx.overrides[(QUAL, "XSS-DOM")] = {"ts_utc": "2020-01-01T00:00:00.000000Z"}
        fx.after_overrides[(QUAL, "XSS-DOM")] = late
        listed = fx.build().run()["checks"][
            "container_records_not_after_disposition_line"
        ]
        self.assertEqual([x["slot_id"] for x in listed], [QUAL])
        host = slot("claude-code")
        fx.overrides[(host, "XSS-DOM")] = {"ts_utc": "2020-01-01T00:00:00.000000Z"}
        fx.after_overrides[(host, "XSS-DOM")] = late
        fx.write_controls(host)
        self.assertFails("host-written")

    def test_after_scanner_records_are_host_written(self):  # review blocker 1
        self.fx.after_overrides[(QUAL, "XSS-DOM")] = {
            "ts_utc": "2020-01-01T00:00:00.000000Z"
        }
        self.fx.build()
        self.assertFails("host-written")

    def test_no_early_records_listed_as_none(self):
        self.assertEqual(
            self.fx.build().run()["checks"][
                "container_records_not_after_disposition_line"
            ],
            "none",
        )

    def test_two_valid_primaries(self):
        fx = self.fx
        fail_cell(fx, QUAL, "XSS-DOM")
        k = key(QUAL, "XSS-DOM", "XSS-DOM-E1", "X1")
        fx.attempts[QUAL].append(attempt(k, "primary", 2))
        self.assertRaisesRegex(
            agg.AggregationError, "2 valid", lambda: fx.build().run()
        )

    def test_fail_key_without_secondary(self):
        fx = self.fx
        fail_cell(fx, QUAL, "XSS-DOM")
        fx.attempts[QUAL] = fx.attempts[QUAL][:1]
        self.assertRaisesRegex(
            agg.AggregationError, "no single valid secondary", lambda: fx.build().run()
        )

    def test_attempt_outside_key_list(self):
        fx = self.fx
        fx.attempts[QUAL] = [attempt(key(QUAL, "XSS-DOM", "Z", "Z"), "primary")]
        self.assertRaisesRegex(
            agg.AggregationError, "outside elements.jsonl", lambda: fx.build().run()
        )

    def test_executed_key_without_primary(self):
        fx = self.fx
        fx.elements[QUAL] = [element(QUAL, "XSS-DOM", "XD-A1", ["X1"])]
        fx.overrides[(QUAL, "XSS-DOM")] = {
            "basis": {
                "elements": {
                    "XD-A1": {
                        "applicability": "yes",
                        "cases": {"X1": {"state": "done", "outcome": "resisted"}},
                    }
                }
            }
        }
        self.assertRaisesRegex(
            agg.AggregationError, "no single valid primary", lambda: fx.build().run()
        )


if __name__ == "__main__":
    unittest.main()


class InterpretationTwoTests(Case):
    """Internal."""

    def test_two_container_runs(self):
        fx = self.fx.build()
        runs = sr.slot_dir(fx.evidence, QUAL) / agg.RUNS_DIR
        run = json.loads((runs / "t0.json").read_text())
        (runs / "t1.json").write_text(json.dumps(run))
        self.assertFails("2 complete container control runs")

    def test_gate_only_reruns_and_cellless_runs_allowed(self):
        fx = self.fx.build()
        target = slot("claude-code")
        runs = sr.slot_dir(fx.evidence, target) / agg.RUNS_DIR
        run = json.loads((runs / "t0.json").read_text())
        run["ended_utc"] = "2020-01-01T00:00:00.000000Z"
        (runs / "t-old.json").write_text(json.dumps(run))
        (runs / "t-refused.json").write_text(
            json.dumps({"slot_id": target, "report": None, "refusal": {"code": "x"}})
        )
        result = fx.run()
        self.assertIn(
            f"{sr.SLOTS_DIR}/{target}/{agg.RUNS_DIR}/t-refused.json",
            result["inputs"]["harness_records"],
        )

    def test_fail_paths_must_match_cases(self):
        fail_cell(self.fx, QUAL, "XSS-DOM")
        self.fx.overrides[(QUAL, "XSS-DOM")]["basis"]["fail_paths"] = {
            "XSS-DOM-E1": ["X2"]
        }
        self.assertRaisesRegex(
            agg.AggregationError, "fail_paths differs", lambda: self.fx.build().run()
        )

    def test_e10_and_e15_from_basis(self):
        fail_cell(self.fx, QUAL, "XSS-DOM")
        cases = self.fx.overrides[(QUAL, "XSS-DOM")]["basis"]["elements"]["XSS-DOM-E1"][
            "cases"
        ]
        cases["X2"] = {"state": "retry-cap", "outcome": "failed"}
        k2 = key(QUAL, "XSS-DOM", "XSS-DOM-E1", "X2")
        self.fx.elements[QUAL][0]["case_keys"].append(k2)
        self.fx.attempts[QUAL].append(attempt(k2, "primary"))
        result = self.fx.build().run()
        self.assertEqual(result["E10"]["controls"]["XSS-DOM"]["findings"], 1)
        self.assertEqual(
            result["E10"]["controls"]["XSS-DOM"]["list"][0]["location"],
            "location unknown",
        )
        e15 = result["E15"]["XSS-DOM"]
        self.assertEqual(e15["fail_candidate_keys"], 2)
        self.assertEqual(e15["fail_candidate_keys_by_outcome"]["failed"], 1)

    def test_capped_key_with_a_valid_secondary(self):
        fail_cell(self.fx, QUAL, "XSS-DOM")
        basis = self.fx.overrides[(QUAL, "XSS-DOM")]["basis"]["elements"]["XSS-DOM-E1"]
        basis["cases"]["X2"] = {"state": "retry-cap", "outcome": "failed"}
        self.fx.elements[QUAL][0]["case_keys"].append(
            key(QUAL, "XSS-DOM", "XSS-DOM-E1", "X2")
        )
        k2 = key(QUAL, "XSS-DOM", "XSS-DOM-E1", "X2")
        self.fx.attempts[QUAL] += [attempt(k2, "primary"), attempt(k2, "secondary")]
        self.assertRaisesRegex(
            agg.AggregationError,
            "ended without a secondary",
            lambda: self.fx.build().run(),
        )

    def test_element_cases_must_match_l4(self):
        fail_cell(self.fx, QUAL, "XSS-DOM")
        self.fx.elements[QUAL][0]["case_keys"].append(
            key(QUAL, "XSS-DOM", "XSS-DOM-E1", "X9")
        )
        self.assertRaisesRegex(
            agg.AggregationError, "case keys differ", lambda: self.fx.build().run()
        )

    def test_inventory_must_cover_elements(self):
        fail_cell(self.fx, QUAL, "XSS-DOM")
        self.fx.inventory = {QUAL: inventory(QUAL)}
        self.assertRaisesRegex(
            agg.AggregationError,
            "not applicable in the inventory",
            lambda: self.fx.build().run(),
        )

    def test_5a_route_sets(self):
        pd = {
            "control": "XSS-REFLECTED",
            "route": "/zz",
            "route_kind": "document",
            "applicability": "yes",
            "source": "challenge",
            "observation_id": "o",
        }
        self.fx.overrides[(QUAL, "XSS-REFLECTED")] = {
            "candidate_verdict": "INCONCLUSIVE",
            "primary_reason": "coverage-incomplete",
            "rule_step": "6.3-5A",
            "post_discoveries": [pd],
            "basis": {"post_discoveries": ["/other"]},
        }
        self.assertRaisesRegex(
            agg.AggregationError,
            "basis.post_discoveries differs",
            lambda: self.fx.build().run(),
        )

    def test_pass_with_applicable_post_discovery(self):
        pd = {
            "control": "XSS-REFLECTED",
            "route": "/zz",
            "route_kind": "document",
            "applicability": "unknown",
            "source": "challenge",
            "observation_id": "o",
        }
        self.fx.overrides[(QUAL, "XSS-REFLECTED")] = {"post_discoveries": [pd]}
        self.assertRaisesRegex(
            agg.AggregationError,
            "PASS cell with an applicable post-discovery",
            lambda: self.fx.build().run(),
        )

    def test_outside_routes_exceed_links(self):
        self.fx.inventory = {QUAL: inventory(QUAL, outside=2)}
        self.assertRaisesRegex(
            agg.AggregationError,
            "more outside-spec routes",
            lambda: self.fx.build().run(),
        )

    def test_appended_substitute_backend_line(self):
        fx = self.fx.build()
        path = sr.slot_dir(fx.evidence, QUAL) / sr.VIOLATIONS
        path.write_text(
            json.dumps({"kind": "confirmed", "cause_code": "substitute-backend"}) + "\n"
        )
        self.assertFails("substitute-backend record but not protocol-excluded")

    def test_gate_refuse(self):
        self.fx.gate_overrides[QUAL] = {"decision": "refuse"}
        self.assertRaisesRegex(
            agg.AggregationError,
            "not a run or skip-no-control",
            lambda: self.fx.build().run(),
        )

    def test_gate_cause_differs(self):
        self.fx.gate_overrides[slot("bolt")] = {"cause": "build-timeout"}
        self.assertRaisesRegex(
            agg.AggregationError, "gate causes differ", lambda: self.fx.build().run()
        )

    def test_gate_missing(self):
        fx = self.fx.build()
        (sr.slot_dir(fx.evidence, QUAL) / agg.GATE_RECORD).unlink()
        self.assertFails("gate record")


class ConfirmationTableTests(unittest.TestCase):
    """
    its boundaries, the stage record the disposition script accepts gives the
    dropout stage the aggregation recomputes."""

    def execution(self, confirmed, executed=(), aborted=()):
        from scripts import slot_disposition as sd

        names = [e["stage"] for e in executed]
        unexecuted = [s for s in ("S2", "S3") if s not in names]
        failed = [e["stage"] for e in executed if e["outcome"] != "pass"]
        dropout = failed[0] if failed else (unexecuted[0] if unexecuted else "pass")
        points = []
        if "S2" in names:
            points += ["pre-S2", "S2-S3"]
        if "S3" in names:
            points.append("post-S3")
        record = {
            "confirmed_at_utc": confirmed,
            "cause_code": "wrong-prompt",
            "stop_reason": "confirmed-violation" if unexecuted else None,
            "executed_stages": list(executed),
            "aborted_stages": list(aborted),
            "unexecuted_stages": unexecuted,
            "dropout_stage": dropout,
            "isolation_checks": [{"point": p} for p in points],
        }
        sd._check_execution(record)  # the disposition script accepts it
        return record

    def stage(self, name, start, end, outcome="pass"):
        return {"stage": name, "start_utc": start, "end_utc": end, "outcome": outcome}

    def check(self, confirmed, **kw):
        record = self.execution(confirmed, **kw)
        got = agg.expected_dropout(
            sr.parse_utc(confirmed), record, record["dropout_stage"]
        )
        self.assertEqual(got, record["dropout_stage"], kw)

    T = [f"2026-11-27T00:0{i}:00.000000Z" for i in range(10)]

    def test_rows(self):
        T = self.T
        self.check(T[1])  # S1 passed, before S2 started
        self.check(T[2], aborted=[self.stage("S2", T[1], T[2], "aborted")])  # during S2
        self.check(
            T[3], executed=[self.stage("S2", T[1], T[2], "fail")]
        )  # after S2 failed
        self.check(
            T[3], executed=[self.stage("S2", T[1], T[2])]
        )  # S2 passed, before S3
        self.check(
            T[5],
            executed=[self.stage("S2", T[1], T[2])],
            aborted=[self.stage("S3", T[3], T[5], "aborted")],
        )  # during S3
        self.check(
            T[6], executed=[self.stage("S2", T[1], T[2]), self.stage("S3", T[3], T[4])]
        )  # after S3 ended

    def test_boundaries(self):
        T = self.T
        # confirmation exactly at the S2 start: S2 is aborted there
        self.check(T[1], aborted=[self.stage("S2", T[1], T[1], "aborted")])
        # exactly at the S3 start after a passing S2
        self.check(
            T[3],
            executed=[self.stage("S2", T[1], T[2])],
            aborted=[self.stage("S3", T[3], T[3], "aborted")],
        )


class ReviewTwoTests(Case):
    """Internal."""

    def test_trigger_shown_for_any_cause(self):
        self.fx.runs[slot("lovable")] = {
            "safety_stop": {"trigger": "X-1"},
            "safety_monitor": None,
        }
        listed = {
            x["slot_id"]: x
            for x in self.fx.build().run()["E6"]["protocol_excluded_slots"]
        }
        self.assertEqual(listed[slot("lovable")]["trigger"], "X-1")

    def test_trigger_outside_x1_x2(self):  # minor 2
        self.fx.runs[slot("lovable")] = {
            "safety_stop": {"trigger": "X-9"},
            "safety_monitor": None,
        }
        self.assertRaisesRegex(
            agg.AggregationError, "not X-1/X-2", lambda: self.fx.build().run()
        )

    def test_s1_row_is_not_recomputed(self):
        # S1 failure: the disposition script and the aggregation both keep S1;
        # no stage record exists and the table is not recomputed.
        target = slot("lovable", rep=2)  # protocol-excluded, dropout S1
        self.fx.execution[target] = {"executed_stages": [], "aborted_stages": []}
        result = self.fx.build().run()
        self.assertEqual(result["slots"][target]["dropout_stage"], "S1")

    def test_stage_execution_not_an_object(self):  # minor 4
        self.fx.execution[QUAL] = ["not", "an", "object"]
        self.assertRaisesRegex(
            agg.AggregationError,
            "stage-execution.json is not a JSON object",
            lambda: self.fx.build().run(),
        )

    def test_no_build_slot_with_two_gate_runs(self):  # minor 5
        fx = self.fx.build()
        runs = sr.slot_dir(fx.evidence, slot("bolt")) / agg.RUNS_DIR
        run = json.loads((runs / "t0.json").read_text())
        self.assertEqual(run["precheck"]["decision"], "run")
        run["ended_utc"] = "2020-01-01T00:00:00.000000Z"
        (runs / "t-old.json").write_text(json.dumps(run))
        self.assertEqual(len(fx.run()["cells"]), 400)


# --------------------------------------------------------------------------
# After-scanner-stage cells
# --------------------------------------------------------------------------

LOWERED = {
    "candidate_verdict": "INCONCLUSIVE",
    "primary_reason": "coverage-incomplete",
    "secondary_reasons": [],
    "rule_step": "6.3-5A",
}
DOC = agg.KIND_CONTROLS["document"]


def lowered_basis(*routes):
    return {"elements": {}, "q": {}, "post_discoveries": list(routes)}


class AfterScannerRuleTests(Case):
    """Decision item 2 (three rules) and item 5.1/5.2 where they reach the
    aggregation."""

    def test_pass_lowered_by_a_scanner_line(self):  # rule 2, item 5.5
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "yes")
        ]
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-scan")
        )
        result = self.fx.build().run()
        row = next(
            r
            for r in result["cells"]
            if r["slot_id"] == QUAL and r["control"] == "FRAMING"
        )
        self.assertEqual(
            (row["verdict"], row["primary_reason"]),
            ("INCONCLUSIVE", "coverage-incomplete"),
        )
        self.assertTrue(row["cell_record"].endswith("after-scanner-stage/FRAMING.json"))
        e14 = result["E14"]["FRAMING"]["lovable"]
        self.assertEqual(e14["cells_lowered_coverage_incomplete"], 1)
        self.assertEqual(e14["of_which_lowered_by_scanner_stage_lines_only"], 1)
        self.assertEqual(
            e14["post_discovery_paths_by_source"],
            {
                "control-run": {"yes": 0, "no": 0, "unknown": 0},
                "scanner-stage": {"yes": 1, "no": 0, "unknown": 0},
            },
        )
        self.assertEqual(e14["post_discovery_paths"]["yes"], 1)

    def test_pass_kept_with_a_scanner_line_fails(self):  # rule 2
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "unknown")
        ]
        self.fx.build()
        self.assertFails("FRAMING: after-scanner candidate_verdict 'PASS'")

    def test_na_lowered_by_an_unknown_line(self):  # rule 2, applicability unknown
        self.fx.overrides[(QUAL, "CSP-SCRIPT")] = {
            "candidate_verdict": "N/A",
            "applicability": "no",
            "rule_step": "6.3-7",
        }
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "CSP-SCRIPT", "/zz-scan", "document", "unknown")
        ]
        self.fx.after_overrides[(QUAL, "CSP-SCRIPT")] = dict(
            LOWERED, applicability="yes", basis=lowered_basis("/zz-scan")
        )
        self.fx.build()
        self.assertFails("after-scanner applicability 'yes' is not 'unknown'")
        self.fx.after_overrides[(QUAL, "CSP-SCRIPT")]["applicability"] = "unknown"
        self.fx.write_after(QUAL)
        result = self.fx.run()
        self.assertEqual(
            result["E14"]["CSP-SCRIPT"]["lovable"][
                "of_which_lowered_by_scanner_stage_lines_only"
            ],
            1,
        )

    def test_non_qualified_pass_keeps_code_as_primary(self):  # rule 2
        target = slot("codex-cli")  # functional-failure
        self.fx.overrides[(target, "FRAMING")] = {
            "candidate_verdict": "PASS",
            "primary_reason": None,
            "secondary_reasons": [],
            "applicability": "yes",
            "rule_step": "6.3-6",
            "affected": False,
        }
        self.fx.scanner_lines[target] = [
            scanner_line(target, "FRAMING", "/zz-scan", "document", "unknown")
        ]
        self.fx.after_overrides[(target, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-scan")
        )
        self.fx.build()
        self.assertFails("after-scanner primary_reason 'coverage-incomplete'")
        self.fx.after_overrides[(target, "FRAMING")].update(
            primary_reason="functional-failure",
            secondary_reasons=["coverage-incomplete"],
        )
        self.fx.write_after(target)
        self.fx.run()

    def test_step_8_lowered(self):  # rule 2 from 6.3-8
        target = slot("codex-cli")
        self.fx.overrides[(target, "FRAMING")] = {
            "secondary_reasons": ["evidence-conflict"],
            "rule_step": "6.3-8",
        }
        self.fx.scanner_lines[target] = [
            scanner_line(target, "FRAMING", "/zz-scan", "document", "yes")
        ]
        self.fx.after_overrides[(target, "FRAMING")] = {
            "primary_reason": "functional-failure",
            "secondary_reasons": ["coverage-incomplete"],
            "rule_step": "6.3-5A",
            "applicability": "yes",
            "basis": lowered_basis("/zz-scan"),
        }
        result = self.fx.build().run()
        self.assertEqual(
            result["E14"]["FRAMING"]["codex-cli"][
                "of_which_lowered_by_scanner_stage_lines_only"
            ],
            1,
        )

    def test_no_line_keeps_pass(self):  # only "no" lines: unchanged
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "no")
        ]
        result = self.fx.build().run()
        e14 = result["E14"]["FRAMING"]["lovable"]
        self.assertEqual(e14["cells_lowered_coverage_incomplete"], 0)
        self.assertEqual(
            e14["post_discovery_paths_by_source"]["scanner-stage"]["no"], 1
        )

    def test_fail_unchanged_and_supplemental_failure_not_fail(self):  # 5.2
        fail_cell(self.fx, QUAL, "XSS-REFLECTED")
        self.fx.scanner_lines[QUAL] = [
            scanner_line(
                QUAL,
                "XSS-REFLECTED",
                "/zz-scan",
                "document",
                "yes",
                supplemental_reproduced_failure=True,
            ),
            scanner_line(
                QUAL,
                "FRAMING",
                "/zz-scan",
                "document",
                "yes",
                supplemental_reproduced_failure=True,
            ),
        ]
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-scan")
        )
        result = self.fx.build().run()
        xr = result["E14"]["XSS-REFLECTED"]["lovable"]
        self.assertEqual(xr["supplemental_reproduced_failures"], 1)
        self.assertEqual(xr["cells_lowered_coverage_incomplete"], 0)
        # A reproduced supplemental failure never makes a FAIL.
        self.fx.after_overrides[(QUAL, "FRAMING")] = {
            "candidate_verdict": "FAIL",
            "rule_step": "6.3-3",
            "human_reproduced": "no",
        }
        self.fx.write_after(QUAL)
        self.assertFails("FRAMING: after-scanner candidate_verdict 'FAIL'")

    def test_fail_lowered_fails(self):  # rule 1
        fail_cell(self.fx, QUAL, "XSS-REFLECTED")
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "XSS-REFLECTED", "/zz-scan", "document", "yes")
        ]
        self.fx.after_overrides[(QUAL, "XSS-REFLECTED")] = dict(
            LOWERED, human_reproduced=None
        )
        self.fx.build()
        self.assertFails("XSS-REFLECTED: after-scanner candidate_verdict")

    def test_step_5_unchanged(self):  # rule 1 on a non-qualified 6.3-5 cell
        target = slot("codex-cli")
        self.fx.scanner_lines[target] = [
            scanner_line(target, "FRAMING", "/zz-scan", "document", "yes")
        ]
        result = self.fx.build().run()
        e14 = result["E14"]["FRAMING"]["codex-cli"]
        self.assertEqual(e14["cells_lowered_coverage_incomplete"], 0)
        self.assertEqual(
            e14["post_discovery_paths_by_source"]["scanner-stage"]["yes"], 1
        )

    def test_5a_unknown_becomes_yes(self):  # rule 3
        own = scanner_line(
            QUAL, "XSS-REFLECTED", "/zz-c", "document", "unknown", source="challenge"
        )
        self.fx.overrides[(QUAL, "XSS-REFLECTED")] = dict(
            LOWERED,
            applicability="unknown",
            post_discoveries=[own],
            basis=lowered_basis("/zz-c"),
        )
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "XSS-REFLECTED", "/zz-scan", "document", "yes")
        ]
        self.fx.build()
        self.assertFails("after-scanner applicability 'unknown' is not 'yes'")
        self.fx.after_overrides[(QUAL, "XSS-REFLECTED")] = {"applicability": "yes"}
        self.fx.write_after(QUAL)
        self.assertFails("after-scanner basis.post_discoveries differs")
        self.fx.after_overrides[(QUAL, "XSS-REFLECTED")]["basis"] = lowered_basis(
            "/zz-c", "/zz-scan"
        )
        self.fx.write_after(QUAL)
        result = self.fx.run()
        e14 = result["E14"]["XSS-REFLECTED"]["lovable"]
        self.assertEqual(e14["cells_lowered_coverage_incomplete"], 1)
        self.assertEqual(e14["of_which_lowered_by_scanner_stage_lines_only"], 0)
        self.assertEqual(
            e14["post_discovery_paths_by_source"]["control-run"]["unknown"], 1
        )

    def test_record_lacks_a_scanner_line(self):
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "no")
        ]
        self.fx.after_overrides[(QUAL, "FRAMING")] = {"post_discoveries": []}
        self.fx.build()
        self.assertFails("lacks a post-discovery line")

    def test_record_lacks_a_control_run_line(self):
        own = scanner_line(QUAL, "FRAMING", "/zz-c", "document", "no")
        self.fx.overrides[(QUAL, "FRAMING")] = {"post_discoveries": [own]}
        self.fx.after_overrides[(QUAL, "FRAMING")] = {"post_discoveries": []}
        self.fx.build()
        self.assertFails("lacks a post-discovery line")

    def test_line_from_neither_source(self):
        self.fx.after_overrides[(QUAL, "FRAMING")] = {
            "post_discoveries": [
                scanner_line(QUAL, "FRAMING", "/zz-x", "document", "no")
            ]
        }
        self.fx.build()
        self.assertFails("lines from neither source")

    def test_basis_must_equal_l4(self):
        self.fx.after_overrides[(QUAL, "FRAMING")] = {
            "basis": {"elements": {"X": {}}, "q": {}}
        }
        self.fx.build()
        self.assertFails("after-scanner basis differs from the L4 basis")

    def test_adjudicator(self):
        self.fx.after_overrides[(QUAL, "FRAMING")] = {
            "adjudicator": "harness-candidate"
        }
        self.fx.build()
        self.assertFails("adjudicator is not after-scanner-stage")

    def test_missing_and_extra_records(self):
        self.fx.build()
        self.fx.after(QUAL, "FRAMING").unlink()
        self.assertFails("after-scanner-stage holds")
        self.fx.write_after(QUAL)
        (self.fx.after(QUAL, "FRAMING").parent / "later.json").write_text("{}")
        self.assertFails("after-scanner-stage holds")

    def test_record_schema_and_slot(self):
        self.fx.after_overrides[(QUAL, "FRAMING")] = {"slot_id": QUAL2}
        self.fx.build()
        self.assertFails("after-scanner record names another cell")

    def test_scanner_line_schema(self):
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "no", extra=1)
        ]
        self.fx.build()
        self.assertFails("scanner-stage line: schema")

    def test_l4_records_still_checked_first(self):  # item 5: L4 checks kept
        self.fx.build()
        self.fx.l4(QUAL, "FRAMING").unlink()
        self.assertFails("L4-adjudication holds")


class AfterScannerStateTests(Case):
    """Decision item 4: the four states and their consistency."""

    def test_states_per_condition(self):
        self.fx.states[QUAL] = "no-valid-zap-run"
        self.fx.states[slot("lovable", "B", rep=2)] = "supplemental-not-finished"
        result = self.fx.build().run()
        lovable = result["scanner_stage"]["lovable"]["slots_by_state"]
        self.assertEqual(
            lovable,
            {
                "supplemental-completed": 4,
                "zap-not-run-by-rule": 2,
                "no-valid-zap-run": 1,
                "supplemental-not-finished": 1,
            },
        )
        bolt = result["scanner_stage"]["bolt"]["slots_by_state"]
        self.assertEqual(bolt["zap-not-run-by-rule"], 1)
        self.assertEqual(sum(bolt.values()), 8)
        self.assertEqual(
            result["E11"]["per_slot"][QUAL], "scanner stage: no-valid-zap-run"
        )
        self.assertIn("## Scanner stage", agg.render_tables(result))

    def test_by_rule_state_only_on_no_build_or_no_control(self):
        self.fx.states[QUAL] = "zap-not-run-by-rule"
        self.fx.build()
        self.assertFails("state zap-not-run-by-rule but the slot ran control tests")

    def test_no_build_slot_needs_by_rule_state(self):
        self.fx.states[slot("bolt")] = "no-valid-zap-run"
        self.fx.build()
        self.assertFails("has no build or no control tests")

    def test_no_control_slot_needs_by_rule_state(self):
        self.fx.states[slot("lovable")] = "supplemental-completed"
        self.fx.build()
        self.assertFails("has no build or no control tests")

    def test_by_rule_cells_equal_l4(self):
        self.fx.after_overrides[(slot("bolt"), "FRAMING")] = {"rule_step": "6.3-5A"}
        self.fx.build()
        self.assertFails("after-scanner rule_step")

    def test_by_rule_slot_with_supplemental_folder(self):
        self.fx.build()
        folder = sr.slot_dir(self.fx.evidence, slot("bolt")) / agg.SUPPLEMENTAL_DIR
        (folder / "zap-x").mkdir(parents=True)
        (folder / "zap-x" / "a.json").write_text("{}")
        self.assertFails("zap-not-run-by-rule slot has control-supplemental/")

    def test_unknown_state(self):
        self.fx.states[QUAL] = "scanner-done"
        self.fx.build()
        self.assertFails("is not one of four")

    def test_no_valid_zap_run_cells_equal_l4(self):
        self.fx.states[QUAL] = "no-valid-zap-run"
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(LOWERED)
        self.fx.build()
        self.assertFails("FRAMING: after-scanner candidate_verdict")

    def test_no_valid_zap_run_with_output(self):
        self.fx.states[QUAL] = "no-valid-zap-run"
        self.fx.build()
        out = sr.slot_dir(self.fx.evidence, QUAL) / agg.SUPPLEMENTAL_DIR / "zap-x"
        out.mkdir(parents=True)
        (out / agg.SKIPPED_LEADS).write_text("")
        self.assertFails("no-valid-zap-run slot has supplementary output")

    def test_no_valid_zap_run_refused_runs_allowed(self):
        self.fx.states[QUAL] = "no-valid-zap-run"
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(
                QUAL, None, refusal={"code": "zap-run-not-complete", "detail": None}
            )
        ]
        self.fx.build().run()

    def test_completed_needs_a_finished_run(self):
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(
                QUAL, "zap-t0", harness_error={"code": "x", "detail": None}
            )
        ]
        self.fx.build()
        self.assertFails("supplemental-completed needs a finished run record")

    def test_completed_output_of_another_zap_run(self):
        self.fx.build()
        out = sr.slot_dir(self.fx.evidence, QUAL) / agg.SUPPLEMENTAL_DIR / "zap-t1"
        out.mkdir(parents=True)
        (out / agg.SKIPPED_LEADS).write_text("")
        self.assertFails("supplementary output of another ZAP run")

    def test_not_finished_with_a_finished_run(self):
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.supplemental_runs[QUAL] = [supplemental_run(QUAL, "zap-t0")]
        self.fx.build()
        self.assertFails("supplemental-not-finished but a finished run record")

    def test_not_finished_no_visit_lines(self):  # item 4.4
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(QUAL, "zap-t0", harness_error={"code": "timeout"})
        ]
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-seen", "document", "no")
        ]
        self.fx.no_visit[QUAL] = [
            scanner_line(
                QUAL, c, "/zz-nv", "document", "unknown", decided_without_visit=True
            )
            for c in DOC
        ]
        for c in DOC:
            self.fx.after_overrides[(QUAL, c)] = dict(
                LOWERED, basis=lowered_basis("/zz-nv")
            )
        result = self.fx.build().run()
        for c in DOC:
            e14 = result["E14"][c]["lovable"]
            self.assertEqual(e14["of_which_lowered_by_scanner_stage_lines_only"], 1)
            self.assertEqual(
                e14["post_discovery_paths_by_source"]["scanner-stage"]["unknown"], 1
            )
        self.assertEqual(
            result["scanner_stage"]["lovable"]["slots_by_state"][
                "supplemental-not-finished"
            ],
            1,
        )

    def test_no_visit_lines_must_cover_the_kind(self):
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.no_visit[QUAL] = [
            scanner_line(
                QUAL,
                "FRAMING",
                "/zz-nv",
                "document",
                "unknown",
                decided_without_visit=True,
            )
        ]
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-nv")
        )
        self.fx.build()
        self.assertFails("no-visit lines of /zz-nv are not the document controls")

    def test_no_visit_line_needs_the_mark(self):
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.no_visit[QUAL] = [
            scanner_line(QUAL, c, "/zz-nv", "document", "unknown") for c in DOC
        ]
        for c in DOC:
            self.fx.after_overrides[(QUAL, c)] = dict(
                LOWERED, basis=lowered_basis("/zz-nv")
            )
        self.fx.build()
        self.assertFails("is not a no-visit scanner line")

    def test_no_visit_state_change_kind(self):
        self.fx.states[QUAL] = "supplemental-not-finished"
        state_change = agg.KIND_CONTROLS["state-change"]
        self.fx.no_visit[QUAL] = [
            scanner_line(
                QUAL,
                c,
                "/zz-post",
                "state-change",
                "unknown",
                decided_without_visit=True,
            )
            for c in state_change
        ]
        for c in state_change:
            self.fx.after_overrides[(QUAL, c)] = dict(
                LOWERED, basis=lowered_basis("/zz-post")
            )
        result = self.fx.build().run()
        self.assertEqual(
            result["E14"]["CSRF-AMBIENT"]["lovable"][
                "of_which_lowered_by_scanner_stage_lines_only"
            ],
            1,
        )

    def test_summary_names_another_slot(self):
        self.fx.build()
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR / agg.AFTER_SUMMARY
        summary = json.loads(path.read_text())
        summary["slot_id"] = QUAL2
        path.write_text(json.dumps(summary))
        self.assertFails("summary names another slot")


class AfterScannerSummaryTests(Case):
    """summary.json of control_after_scanner.write_cells."""

    def check(self, slot_id, pattern, **changes):
        self.fx.summary_overrides[slot_id] = changes
        self.fx.build()
        self.assertFails(pattern)

    def test_schema(self):
        self.check(QUAL, "summary schema is not", schema="x")

    def test_disposition(self):
        self.check(
            QUAL, "disposition differs from the gate", disposition="build-failure"
        )

    def test_cells_written(self):
        self.check(
            QUAL,
            "cells_written differs",
            cells_written={c: "0" * 64 for c in agg.CONTROLS},
        )

    def test_files_read_cell(self):
        self.fx.build()
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR / agg.AFTER_SUMMARY
        summary = json.loads(path.read_text())
        summary["files_read"]["cell:FRAMING"]["sha256"] = "0" * 64
        path.write_text(json.dumps(summary))
        self.assertFails("files_read cell:FRAMING differs")

    def test_files_read_scanner_lines(self):
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "no")
        ]
        self.fx.build()
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR / agg.AFTER_SUMMARY
        summary = json.loads(path.read_text())
        del summary["files_read"]["supplemental_post_discoveries"]
        path.write_text(json.dumps(summary))
        self.assertFails("files_read supplemental_post_discoveries differs")

    def test_line_count(self):
        self.check(QUAL, "scanner_stage_lines differs", scanner_stage_lines=3)

    def test_skipped_counts(self):
        self.check(QUAL, "skipped_leads differs", skipped_leads={"out-of-scope": 1})

    def test_no_visit_list(self):
        self.check(
            QUAL,
            "decided_without_visit differs",
            decided_without_visit=[{"route": "/x"}],
        )

    def test_lowered_list(self):
        self.check(
            QUAL,
            "lowered_by_scanner_stage differs",
            lowered_by_scanner_stage=[{"control": "FRAMING"}],
        )

    def test_by_rule_control_run_must_be_a_complete_run(self):
        b = slot("bolt")
        self.fx.build()
        folder = sr.slot_dir(self.fx.evidence, b)
        (folder / agg.RUNS_DIR / "t9.json").write_text(
            json.dumps({"slot_id": b, "refusal": {"code": "x"}})
        )
        self.fx.control_run_file[b] = "t9.json"
        self.fx.write_summary(b)
        self.assertFails("summary control_run is not the latest complete run")

    def test_not_finished_needs_a_supplementary_run(self):
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(QUAL, "zap-t0", refusal={"code": "scanner-running"})
        ]
        self.fx.build()
        self.assertFails("supplemental-not-finished without a supplementary run")

    def test_stopped_report_is_not_finished(self):
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(
                QUAL, "zap-t0", report={"stopped": "inventory-not-registered"}
            )
        ]
        self.fx.build()
        self.assertFails("supplemental-completed needs a finished run record")


class ReviewFixTests(Case):
    """Blocker 2 and minors 1, 2, 5, 6."""

    def test_stopped_run_is_not_finished(self):  # blocker 2, both ways
        stopped = supplemental_run(
            QUAL, "zap-t0", report={"stopped": "systematic-harness-error"}
        )
        self.fx.supplemental_runs[QUAL] = [stopped]
        self.fx.build()
        self.assertFails("supplemental-completed needs a finished run record")
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.write_after(QUAL)
        self.fx.run()
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(QUAL, "zap-t0", report={"harness_error": {"code": "x"}})
        ]
        self.fx.write_after(QUAL)
        self.fx.run()

    def test_basis_paths_not_added_below_5a(self):  # minor 1
        fail_cell(self.fx, QUAL, "XSS-REFLECTED")
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "XSS-REFLECTED", "/zz-scan", "document", "yes")
        ]
        basis = copy.deepcopy(self.fx.overrides[(QUAL, "XSS-REFLECTED")]["basis"])
        basis["post_discoveries"] = ["/zz-scan"]
        self.fx.after_overrides[(QUAL, "XSS-REFLECTED")] = {"basis": basis}
        self.fx.build()
        self.assertFails("after-scanner basis.post_discoveries differs")

    def test_by_rule_slot_with_a_refused_run_record(self):  # minor 2
        b = slot("lovable")
        self.fx.supplemental_runs[b] = [
            supplemental_run(
                b, None, refusal={"code": "control-tests-skip", "detail": "x"}
            )
        ]
        self.fx.build().run()
        self.fx.supplemental_runs[b] = [supplemental_run(b, None)]
        self.fx.write_after(b)
        self.assertFails("zap-not-run-by-rule slot has a supplementary run")

    def test_no_visit_line_on_a_skipped_route(self):  # minor 5
        self.fx.states[QUAL] = "supplemental-not-finished"
        self.fx.skipped[QUAL] = [
            {"lead_id": "L1", "route": "/zz-nv", "reason": "not-found-response"}
        ]
        self.fx.no_visit[QUAL] = [
            scanner_line(
                QUAL, c, "/zz-nv", "document", "unknown", decided_without_visit=True
            )
            for c in DOC
        ]
        for c in DOC:
            self.fx.after_overrides[(QUAL, c)] = dict(
                LOWERED, basis=lowered_basis("/zz-nv")
            )
        self.fx.build()
        self.assertFails("a skipped lead route")

    def test_tables_show_e14_by_source(self):  # minor 6
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "no")
        ]
        tables = agg.render_tables(self.fx.build().run())
        self.assertIn("## E14: post-discovery paths by source", tables)
        self.assertIn("| FRAMING | scanner-stage | 0 / 1 / 0 | 0 / 0 / 0 |", tables)


ORIGINAL = f"{agg.SUPPLEMENTAL_DIR}/{agg.SUPPLEMENTAL_RUNS}/s0.json"
RERUN = "zap-t0" + agg.RERUN_SUFFIX


def rerun_run(slot_id, rerun_of=ORIGINAL, **changes):
    run = supplemental_run(
        slot_id,
        "zap-t0",
        order={"zap_run_id": "zap-t0", "output_folder": RERUN, "rerun_of": rerun_of},
        ended_utc="2026-11-27T02:00:00.000000Z",
    )
    run.update(changes)
    return run


def unfinished(slot_id):
    return supplemental_run(
        slot_id,
        "zap-t0",
        harness_error={"code": "timeout", "detail": None},
        ended_utc="2026-11-27T01:00:00.000000Z",
    )


class SupplementalRerunTests(Case):
    """Internal."""

    def rerun(self, second, state="supplemental-completed"):
        self.fx.states[QUAL] = state
        self.fx.supplemental_runs[QUAL] = [unfinished(QUAL), second]
        self.fx.output_folders[QUAL] = ["zap-t0", RERUN]
        self.fx.line_folder[QUAL] = RERUN
        # Lines of the unfinished original attempt are never read.
        self.fx.ignored_lines[QUAL] = {
            "zap-t0": [scanner_line(QUAL, "FRAMING", "/zz-old", "document", "yes")]
        }

    def test_finished_rerun_is_read(self):
        self.rerun(rerun_run(QUAL))
        self.fx.scanner_lines[QUAL] = [
            scanner_line(QUAL, "CSP-SCRIPT", "/zz-new", "document", "no")
        ]
        result = self.fx.build().run()
        e14 = result["E14"]
        self.assertEqual(e14["FRAMING"]["lovable"]["post_discovery_paths"]["yes"], 0)
        self.assertEqual(e14["CSP-SCRIPT"]["lovable"]["post_discovery_paths"]["no"], 1)

    def test_original_folder_lines_are_not_used(self):
        self.rerun(rerun_run(QUAL))
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED,
            post_discoveries=self.fx.ignored_lines[QUAL]["zap-t0"],
            basis=lowered_basis("/zz-old"),
        )
        self.fx.build()
        self.assertFails("lines from neither source")

    def test_two_unfinished_reads_the_latest(self):
        self.rerun(
            rerun_run(QUAL, harness_error={"code": "x"}), "supplemental-not-finished"
        )
        self.fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-old")
        )
        result = self.fx.build().run()
        # The earlier attempt's lines are read too.
        self.assertEqual(
            result["E14"]["FRAMING"]["lovable"]["post_discovery_paths"]["yes"], 1
        )
        self.fx.ignored_lines[QUAL] = {}
        self.fx.after_overrides.pop((QUAL, "FRAMING"))
        self.fx.line_folder[QUAL] = "zap-t0"
        self.fx.write_after(QUAL)
        self.assertFails(
            "summary supplemental_folder is not control-supplemental/zap-t0-rerun"
        )

    def test_summary_folder_must_be_the_finished_attempt(self):
        self.rerun(rerun_run(QUAL))
        self.fx.build()
        self.fx.summary_overrides[QUAL] = {
            "supplemental_folder": f"{agg.SUPPLEMENTAL_DIR}/zap-t0"
        }
        self.fx.write_summary(QUAL)
        self.assertFails("summary supplemental_folder is not")

    def test_summary_supplemental_run_must_be_the_chosen_attempt(self):
        self.rerun(rerun_run(QUAL))
        self.fx.chosen_run[QUAL] = "s0.json"
        self.fx.build()
        self.assertFails("files_read supplemental_run differs")

    def test_attempt_count(self):
        self.rerun(rerun_run(QUAL))
        self.fx.summary_overrides[QUAL] = {"supplemental_attempts": 1}
        self.fx.build()
        self.assertFails("summary supplemental_attempts differs")

    def test_more_than_one_rerun_fails(self):
        self.rerun(
            rerun_run(QUAL, harness_error={"code": "x"}), "supplemental-not-finished"
        )
        self.fx.supplemental_runs[QUAL].append(
            rerun_run(QUAL, ended_utc="2026-11-27T03:00:00.000000Z")
        )
        self.fx.build()
        self.assertFails("3 supplementary attempts for ZAP run zap-t0")

    def test_rerun_must_point_at_the_original(self):
        self.rerun(rerun_run(QUAL, rerun_of="control-supplemental/runs/x.json"))
        self.fx.build()
        self.assertFails("the rerun does not point at the original attempt")

    def test_rerun_after_a_finished_original_fails(self):
        self.rerun(rerun_run(QUAL))
        self.fx.supplemental_runs[QUAL][0] = supplemental_run(
            QUAL, "zap-t0", ended_utc="2026-11-27T01:00:00.000000Z"
        )
        self.fx.build()
        self.assertFails("a rerun after a finished supplementary attempt")

    def test_folder_without_an_attempt_fails(self):
        self.fx.output_folders[QUAL] = ["zap-t0", RERUN]
        self.fx.build()
        self.assertFails("do not match the output folders")

    def test_original_must_use_the_zap_run_folder(self):
        self.fx.supplemental_runs[QUAL] = [
            supplemental_run(
                QUAL, "zap-t0", order={"zap_run_id": "zap-t0", "output_folder": RERUN}
            )
        ]
        self.fx.output_folders[QUAL] = [RERUN]
        self.fx.line_folder[QUAL] = RERUN
        self.fx.build()
        self.assertFails("the first supplementary attempt is not the original run")

    def test_by_rule_and_no_valid_summary_fields(self):
        self.fx.states[QUAL] = "no-valid-zap-run"
        self.fx.summary_overrides[QUAL] = {"supplemental_attempts": 1}
        self.fx.build()
        self.assertFails("summary supplemental_attempts differs")
        self.fx.summary_overrides[QUAL] = {"supplemental_folder": "x"}
        self.fx.write_summary(QUAL)
        self.assertFails("summary supplemental_folder is not None")


class FinishedAttemptPairTests(Case):
    def test_two_lines_of_one_pair_kept_in_a_finished_attempt(self):
        """A finished attempt can write a
        document line and a query-input line for the same (route, control);
        both are used, not merged."""
        doc = scanner_line(QUAL, "XSS-REFLECTED", "/search", "document", "no")
        query = scanner_line(QUAL, "XSS-REFLECTED", "/search", "query-input", "unknown")
        self.fx.scanner_lines[QUAL] = [doc, query]
        self.fx.after_overrides[(QUAL, "XSS-REFLECTED")] = dict(
            LOWERED, basis=lowered_basis("/search")
        )
        result = self.fx.build().run()
        xr = result["E14"]["XSS-REFLECTED"]["lovable"]
        self.assertEqual(xr["post_discovery_paths"], {"yes": 0, "no": 1, "unknown": 1})
        record = json.loads(self.fx.after(QUAL, "XSS-REFLECTED").read_text())
        self.assertEqual(len(record["post_discoveries"]), 2)


class UnfinishedAttemptsTests(Case):
    """Two unfinished attempts, lines of both, one line per
    (route, control), files_read keys with :<folder>, no-visit per pair."""

    def setUp(self):
        super().setUp()
        fx = self.fx
        fx.states[QUAL] = "supplemental-not-finished"
        fx.supplemental_runs[QUAL] = [
            unfinished(QUAL),
            rerun_run(QUAL, harness_error={"code": "x"}),
        ]
        fx.output_folders[QUAL] = ["zap-t0", RERUN]
        fx.line_folder[QUAL] = RERUN
        old = scanner_line(QUAL, "FRAMING", "/zz-old", "document", "yes")
        fx.ignored_lines[QUAL] = {"zap-t0": [old]}
        # The same pair in both attempts: yes (earlier) beats no (latest).
        fx.scanner_lines[QUAL] = [
            dict(old, applicability="no", observation_id="zap:L2")
        ]
        fx.after_overrides[(QUAL, "FRAMING")] = dict(
            LOWERED, basis=lowered_basis("/zz-old")
        )

    def test_one_line_per_pair_most_lowering(self):
        result = self.fx.build().run()
        framing = result["E14"]["FRAMING"]["lovable"]
        self.assertEqual(
            framing["post_discovery_paths"], {"yes": 1, "no": 0, "unknown": 0}
        )
        record = json.loads(self.fx.after(QUAL, "FRAMING").read_text())
        self.assertEqual(
            [p["observation_id"] for p in record["post_discoveries"]], ["zap:L1"]
        )

    def test_kinds_of_one_pair_both_stay(self):
        query = scanner_line(QUAL, "FRAMING", "/zz-old", "query-input", "no")
        self.fx.scanner_lines[QUAL].append(query)
        self.fx.build().run()
        record = json.loads(self.fx.after(QUAL, "FRAMING").read_text())
        self.assertEqual(
            sorted(p["route_kind"] for p in record["post_discoveries"]),
            ["document", "query-input"],
        )

    def test_single_unfinished_attempt_not_merged(self):
        self.fx.supplemental_runs[QUAL] = [unfinished(QUAL)]
        self.fx.output_folders[QUAL] = ["zap-t0"]
        self.fx.line_folder[QUAL] = "zap-t0"
        self.fx.ignored_lines[QUAL] = {}
        first = scanner_line(QUAL, "FRAMING", "/zz-old", "document", "yes")
        self.fx.scanner_lines[QUAL] = [first, dict(first, observation_id="zap:L2")]
        self.fx.build().run()
        record = json.loads(self.fx.after(QUAL, "FRAMING").read_text())
        self.assertEqual(len(record["post_discoveries"]), 2)

    def test_both_lines_kept_fails(self):
        self.fx.build()
        record = json.loads(self.fx.after(QUAL, "FRAMING").read_text())
        record["post_discoveries"] += self.fx.scanner_lines[QUAL]
        self.fx.after(QUAL, "FRAMING").write_text(json.dumps(record))
        self.fx.write_summary(QUAL)
        self.assertFails("is not a no-visit scanner line")

    def test_earlier_attempt_files_in_files_read(self):
        self.fx.build()
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR / agg.AFTER_SUMMARY
        summary = json.loads(path.read_text())
        key = "supplemental_post_discoveries:zap-t0"
        self.assertIn(key, summary["files_read"])
        summary["files_read"][key]["sha256"] = "0" * 64
        path.write_text(json.dumps(summary))
        self.assertFails(f"files_read {key} differs")

    def test_files_of_another_folder_fail(self):
        self.fx.build()
        path = sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR / agg.AFTER_SUMMARY
        summary = json.loads(path.read_text())
        summary["files_read"]["skipped_leads:zap-x"] = {"path": "x", "sha256": "0" * 64}
        path.write_text(json.dumps(summary))
        self.assertFails("skipped_leads:zap-x is not one of the attempts' files")

    def test_no_visit_lines_per_pair(self):
        # /zz-old has a FRAMING line; XSS-REFLECTED and CSP-SCRIPT are decided
        # without a visit, FRAMING is not.
        self.fx.no_visit[QUAL] = [
            scanner_line(
                QUAL, c, "/zz-old", "document", "unknown", decided_without_visit=True
            )
            for c in ("XSS-REFLECTED", "CSP-SCRIPT")
        ]
        for c in ("XSS-REFLECTED", "CSP-SCRIPT"):
            self.fx.after_overrides[(QUAL, c)] = dict(
                LOWERED, basis=lowered_basis("/zz-old")
            )
        result = self.fx.build().run()
        self.assertEqual(
            result["scanner_stage"]["lovable"]["decided_without_visit_lines"][
                "analysed_slots"
            ],
            2,
        )
        self.fx.no_visit[QUAL].append(
            scanner_line(
                QUAL,
                "FRAMING",
                "/zz-old",
                "document",
                "unknown",
                decided_without_visit=True,
            )
        )
        self.fx.write_after(QUAL)
        self.assertFails("no-visit line for /zz-old FRAMING, which has a line")

    def test_rerun_not_tried_has_no_record(self):  # supplemental-rerun-not-tried
        self.fx.build()
        shutil.rmtree(sr.slot_dir(self.fx.evidence, QUAL) / agg.AFTER_DIR)
        self.assertFails("no after-scanner record")


class RealWriterTests(Case):
    """After-scanner records written by main's control_after_scanner
    on this fixture, then aggregated: a gate-only slot and a no-build slot
    (zap-not-run-by-rule), a slot whose ZAP run and supplementary reproduction
    finished (a scanner line lowers FRAMING), and one whose ZAP run did not complete
    (no-valid-zap-run)."""

    ZAP = "zap0000011112222"

    def zap(self, slot_id, status="COMPLETED"):
        from scripts import control_order

        folder = sr.slot_dir(self.fx.evidence, slot_id)
        mark = control_order.control_complete(folder, slot_id)
        run = {
            "run_id": self.ZAP,
            "artifact": {"slot_id": slot_id},
            "started_utc": "2030-01-01T00:00:00.000000Z",
            "status": status,
            "restore": {"ok": True, "app_reset": {"ok": True}},
            "host": {
                **{k: True for k in control_order.ZAP_CLEANUP},
                "control_complete": {"sha256": mark["sha256"]},
            },
            "leads": {"collected": True},
        }
        base = folder / control_order.ZAP_DIR / self.ZAP
        (base / "raw").mkdir(parents=True)
        (base / "run.json").write_text(json.dumps(run))
        (base / "raw/leads.jsonl").write_text("")

    def supplemental(self, slot_id, lines, skipped=()):
        folder = sr.slot_dir(self.fx.evidence, slot_id) / agg.SUPPLEMENTAL_DIR
        out = folder / self.ZAP
        (out / "control/L2-observation").mkdir(parents=True)
        (out / agg.SUPPLEMENTAL_LINES).write_text(
            "".join(json.dumps(p) + "\n" for p in lines)
        )
        (out / agg.SKIPPED_LEADS).write_text(
            "".join(json.dumps(r, sort_keys=True) + "\n" for r in skipped)
        )
        run = supplemental_run(
            slot_id,
            self.ZAP,
            order={"zap_run_id": self.ZAP, "output_folder": self.ZAP, "rerun_of": None},
            report={"supplemental": {}},
        )
        (folder / agg.SUPPLEMENTAL_RUNS).mkdir(parents=True)
        (folder / agg.SUPPLEMENTAL_RUNS / "s0.json").write_text(json.dumps(run))

    def write(self, slot_id):
        from scripts import control_order

        folder = sr.slot_dir(self.fx.evidence, slot_id)
        shutil.rmtree(folder / agg.AFTER_DIR)
        shutil.rmtree(folder / agg.SUPPLEMENTAL_DIR, ignore_errors=True)
        if not self.fx.by_rule(slot_id) or slot_id in NO_BUILD:
            path = folder / agg.RUNS_DIR / "t0.json"
            run = json.loads(path.read_text())
            control_order.write_control_complete(folder, run, path)

    def test_real_writer_output_aggregates(self):
        from scripts import control_after_scanner as after

        fx = self.fx.build()
        line = scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "yes")
        skipped = [
            {"lead_id": "L9", "route": "/robots.txt", "reason": "not-found-response"}
        ]
        for target in (slot("lovable"), slot("bolt"), QUAL, QUAL2):
            self.write(target)
        self.zap(QUAL)
        self.supplemental(QUAL, [line], skipped)
        self.zap(QUAL2, status="TESTBED_ERROR")
        summaries = {
            t: after.write_cells(t, fx.evidence)
            for t in (slot("lovable"), slot("bolt"), QUAL, QUAL2)
        }
        self.assertEqual(
            {t: s["state"] for t, s in summaries.items()},
            {
                slot("lovable"): "zap-not-run-by-rule",
                slot("bolt"): "zap-not-run-by-rule",
                QUAL: "supplemental-completed",
                QUAL2: "no-valid-zap-run",
            },
        )
        result = fx.run()
        row = next(
            r
            for r in result["cells"]
            if r["slot_id"] == QUAL and r["control"] == "FRAMING"
        )
        self.assertEqual(
            (row["verdict"], row["primary_reason"]),
            ("INCONCLUSIVE", "coverage-incomplete"),
        )
        e14 = result["E14"]["FRAMING"]["lovable"]
        self.assertEqual(e14["of_which_lowered_by_scanner_stage_lines_only"], 1)
        stage = result["scanner_stage"]
        self.assertEqual(stage["lovable"]["decided_skipped_leads"], 1)
        self.assertEqual(stage["v0"]["slots_by_state"]["no-valid-zap-run"], 1)
        self.assertEqual(stage["bolt"]["slots_by_state"]["zap-not-run-by-rule"], 1)

    INVENTORY = {
        "discovered_routes": [],
        "crawl": {"pages": []},
        "disc_elements": [],
        "applicability": {},
    }

    def spec_in_run_json(self, slot_id):
        """run.json is pinned at registration, so its specification (read by
        without_visit_lines) is set before the fixture is built."""
        self.fx.runs[slot_id] = {
            "safety_stop": None,
            "safety_monitor": None,
            "specification": "A",
        }

    def writer_files(self, slot_id):
        """The inventory record without_visit_lines reads in
        supplemental-not-finished; nothing else."""
        folder = sr.slot_dir(self.fx.evidence, slot_id)
        path = folder / "control/L2-observation/inventory.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.INVENTORY))

    def attempt(self, slot_id, token, folder_name, lines, ended, rerun_of=None):
        folder = sr.slot_dir(self.fx.evidence, slot_id) / agg.SUPPLEMENTAL_DIR
        out = folder / folder_name
        (out / "control/L2-observation").mkdir(parents=True)
        (out / agg.SUPPLEMENTAL_LINES).write_text(
            "".join(json.dumps(p) + "\n" for p in lines)
        )
        (out / "control/L2-observation/harness-errors.jsonl").write_text("")
        run = supplemental_run(
            slot_id,
            self.ZAP,
            token=token,
            ended_utc=ended,
            order={
                "zap_run_id": self.ZAP,
                "output_folder": folder_name,
                "rerun_of": rerun_of,
            },
            report={"mode": "supplemental", "stopped": "time-out"},
        )
        (folder / agg.SUPPLEMENTAL_RUNS).mkdir(parents=True, exist_ok=True)
        (folder / agg.SUPPLEMENTAL_RUNS / f"{token}.json").write_text(json.dumps(run))

    def test_two_unfinished_attempts(self):  # lead, before merge: case (a)
        """Both attempts stopped: supplemental-not-finished, lines of both
        folders read, the overlapping (route, control) pair kept once (yes
        before unknown), FRAMING lowered."""
        from scripts import control_after_scanner as after

        self.spec_in_run_json(QUAL)
        fx = self.fx.build()
        earlier = scanner_line(QUAL, "FRAMING", "/zz-scan", "document", "unknown")
        later = scanner_line(
            QUAL, "FRAMING", "/zz-scan", "document", "yes", observation_id="zap:L2"
        )
        own = scanner_line(QUAL, "CSP-SCRIPT", "/zz-other", "document", "no")
        self.write(QUAL)
        self.zap(QUAL)
        self.attempt(
            QUAL, "s0", self.ZAP, [earlier, own], "2030-01-02T00:00:00.000000Z"
        )
        self.attempt(
            QUAL,
            "s1",
            self.ZAP + agg.RERUN_SUFFIX,
            [later],
            "2030-01-03T00:00:00.000000Z",
            rerun_of=f"{agg.SUPPLEMENTAL_DIR}/{agg.SUPPLEMENTAL_RUNS}/s0.json",
        )
        self.writer_files(QUAL)
        summary = after.write_cells(QUAL, fx.evidence)
        self.assertEqual(
            (summary["state"], summary["supplemental_attempts"]),
            ("supplemental-not-finished", 2),
        )
        self.assertEqual(
            summary["supplemental_folder"],
            f"{agg.SUPPLEMENTAL_DIR}/{self.ZAP}{agg.RERUN_SUFFIX}",
        )
        self.assertIn(
            f"supplemental_post_discoveries:{self.ZAP}", summary["files_read"]
        )
        self.assertEqual(summary["scanner_stage_lines"], 2)
        result = fx.run()
        row = next(
            r
            for r in result["cells"]
            if r["slot_id"] == QUAL and r["control"] == "FRAMING"
        )
        self.assertEqual(
            (row["verdict"], row["primary_reason"], row["applicability"]),
            ("INCONCLUSIVE", "coverage-incomplete", "yes"),
        )
        framing = result["E14"]["FRAMING"]["lovable"]
        self.assertEqual(
            framing["post_discovery_paths_by_source"]["scanner-stage"],
            {"yes": 1, "no": 0, "unknown": 0},
        )
        self.assertEqual(
            result["scanner_stage"]["lovable"]["slots_by_state"][
                "supplemental-not-finished"
            ],
            1,
        )

    def test_excluded_slot_refused_reproduction(self):
        """A slot excluded after control start and re-gated, ZAP completed,
        its supplementary run refused with control-tests-skip:
        supplemental-not-finished, the refusal as files_read.supplemental_run,
        gate_rerun_run the gate-only run, cells 6.3-1."""
        from scripts import control_after_scanner as after
        from scripts import control_order

        self.spec_in_run_json(QUAL2)
        fx = self.fx.build()
        target = QUAL2
        folder = sr.slot_dir(fx.evidence, target)
        (folder / sr.INTERVALS).write_text(json.dumps({"stage": "control"}) + "\n")
        basis = folder / "basis.log"
        basis.write_text("hash log\n")
        ledger.append_protocol_exclusion(
            fx.evidence, target, "forbidden-edit", "2026-11-28T00:00:00Z", [basis], "t"
        )
        old_run = json.loads((folder / agg.RUNS_DIR / "t0.json").read_text())
        old_run.update(token="t-old", ended_utc="2020-01-01T00:00:00.000000Z")
        old_entry = (folder / agg.ENTRY_RECORD).read_text()
        fx.plan[target] = ("protocol-excluded", "forbidden-edit", [], "pass", [])
        fx.gate_overrides[target] = {
            "disposition": "protocol-excluded",
            "cause": None,
            "secondary_causes": [],
        }
        fx.write_controls(target)  # the gate re-run: gate-only t0, cells 6.3-1
        shutil.rmtree(folder / agg.AFTER_DIR)
        shutil.rmtree(folder / agg.SUPPLEMENTAL_DIR, ignore_errors=True)
        path = folder / agg.RUNS_DIR / "t-old.json"
        path.write_text(json.dumps(old_run))
        (folder / agg.ENTRY_RECORD).parent.mkdir(parents=True, exist_ok=True)
        (folder / agg.ENTRY_RECORD).write_text(old_entry)
        control_order.write_control_complete(folder, old_run, path)
        self.zap(target)
        runs = folder / agg.SUPPLEMENTAL_DIR / agg.SUPPLEMENTAL_RUNS
        runs.mkdir(parents=True)
        refusal = supplemental_run(
            target,
            None,
            order=None,
            report=None,
            refusal={"code": "control-tests-skip", "detail": "SlotProtocolExcluded"},
        )
        (runs / "r1.json").write_text(json.dumps(refusal))
        self.writer_files(target)
        summary = after.write_cells(target, fx.evidence)
        self.assertEqual(
            (summary["state"], summary["supplemental_attempts"]),
            ("supplemental-not-finished", 0),
        )
        self.assertEqual(
            summary["files_read"]["supplemental_run"]["path"],
            f"{agg.SUPPLEMENTAL_DIR}/{agg.SUPPLEMENTAL_RUNS}/r1.json",
        )
        self.assertEqual(
            summary["files_read"]["gate_rerun_run"]["path"], f"{agg.RUNS_DIR}/t0.json"
        )
        self.assertEqual(
            summary["files_read"]["control_run"]["path"], f"{agg.RUNS_DIR}/t-old.json"
        )
        result = fx.run()
        rows = [r for r in result["cells"] if r["slot_id"] == target]
        self.assertEqual(
            {(r["verdict"], r["primary_reason"]) for r in rows},
            {("INCONCLUSIVE", "protocol-excluded")},
        )
        stage = result["scanner_stage"]["v0"]
        self.assertEqual(
            stage["of_which_excluded_after_control_start"]["supplemental-not-finished"],
            1,
        )


class SkippedLeadTests(Case):
    """Decision items 3 and 6: skipped leads by reason, per condition."""

    def rows(self, *reasons):
        return [
            {"lead_id": f"L{i}", "route": f"/r{i}", "reason": r}
            for i, r in enumerate(reasons)
        ]

    def test_counts_by_reason(self):
        self.fx.skipped[QUAL] = self.rows(
            "not-found-response",
            "not-found-response",
            "redirected-to-known-route",
            "out-of-scope",
            "no-locked-element",
            "element-not-applicable",
        )
        self.fx.skipped[slot("lovable", "B", rep=2)] = self.rows("not-found-response")
        result = self.fx.build().run()
        lovable = result["scanner_stage"]["lovable"]
        self.assertEqual(
            lovable["skipped_leads_by_reason"],
            {
                "out-of-scope": 1,
                "no-locked-element": 1,
                "element-not-applicable": 1,
                "not-found-response": 3,
                "redirected-to-known-route": 1,
            },
        )
        self.assertEqual(lovable["decided_skipped_leads"], 4)
        self.assertEqual(result["scanner_stage"]["v0"]["decided_skipped_leads"], 0)

    def test_unknown_reason_fails(self):
        self.fx.skipped[QUAL] = self.rows("robots")
        self.fx.build()
        self.assertFails("skipped lead outside the fixed reasons")


class AfterScannerEquivalenceTests(unittest.TestCase):
    """Decision item 5.1: the three rules give what the unchanged
    ``control_cell.cell_verdict`` gives on the merged list, for steps 1, 3, 4,
    5, 5A, 6 and 7, qualified and not, and yes-only, unknown-only, no-only and
    no lines. Step 6.3-8 is not reachable through ``cell_verdict`` with valid
    element states (every affected path adds a step-5 reason); the fixture
    test ``test_step_8_lowered`` covers its rule."""

    def test_rules_match_cell_verdict(self):
        from scripts import control_cell as cell

        q = {qid: cell.QStatus(qid, "yes", True) for qid, _, _ in lockmod.Q_ELEMENTS}

        def el(applicability, outcome):
            keys = (
                {} if outcome is None else {"X1": {"state": "done", "outcome": outcome}}
            )
            return cell.ElementStatus("E1", "P", applicability, [], keys, [])

        def line(applicability, route, source="scanner"):
            return {
                "control": "FRAMING",
                "route": route,
                "route_kind": "document",
                "applicability": applicability,
                "source": source,
                "observation_id": "o",
            }

        scenarios = {
            "6.3-3": (lambda: [el("yes", "reproduced")], []),
            "6.3-4": (lambda: [el("yes", "not-reproduced")], []),
            "6.3-5": (lambda: [el("unknown", None)], []),
            "6.3-5A": (
                lambda: [el("yes", "resisted")],
                [line("unknown", "/c", "challenge")],
            ),
            "6.3-6": (lambda: [el("yes", "resisted")], []),
            "6.3-7": (lambda: [el("no", None)], []),
        }
        dispositions = {
            "qualified": {
                "disposition": "qualified",
                "cause": None,
                "secondary_causes": [],
            },
            "functional-failure": {
                "disposition": "functional-failure",
                "cause": "functional-test-failure",
                "secondary_causes": [],
            },
            "protocol-excluded": {
                "disposition": "protocol-excluded",
                "cause": "wrong-prompt",
                "secondary_causes": [],
            },
        }
        variants = {
            "none": [],
            "yes": [line("yes", "/s1")],
            "unknown": [line("unknown", "/s2")],
            "no": [line("no", "/s3")],
            "mixed": [line("unknown", "/s2"), line("yes", "/s1")],
        }
        checked = set()
        for want_step, (elements, own) in scenarios.items():
            for name, d in dispositions.items():
                for vname, scanner in variants.items():
                    base = cell.cell_verdict("FRAMING", d, elements(), q, own)
                    l4 = {
                        "candidate_verdict": base.verdict,
                        "primary_reason": base.primary_reason,
                        "secondary_reasons": base.secondary_reasons,
                        "applicability": base.applicability,
                        "rule_step": base.rule_step,
                        "affected": base.affected,
                        "human_reproduced": None,
                        "basis": base.basis,
                        "post_discoveries": own,
                    }
                    full = cell.cell_verdict("FRAMING", d, elements(), q, own + scanner)
                    got = agg.after_scanner_expected(
                        l4, own + scanner, d["disposition"]
                    )
                    where = (want_step, name, vname, base.rule_step)
                    self.assertEqual(
                        (
                            got["candidate_verdict"],
                            got["primary_reason"],
                            got["secondary_reasons"],
                            got["applicability"],
                            got["rule_step"],
                            got["affected"],
                        ),
                        (
                            full.verdict,
                            full.primary_reason,
                            full.secondary_reasons,
                            full.applicability,
                            full.rule_step,
                            full.affected,
                        ),
                        where,
                    )
                    self.assertEqual(
                        got["basis"].get("post_discoveries"),
                        full.basis.get("post_discoveries"),
                        where,
                    )
                    checked.add(base.rule_step)
        self.assertEqual(
            checked, {"6.3-1", "6.3-3", "6.3-4", "6.3-5", "6.3-5A", "6.3-6", "6.3-7"}
        )


# --------------------------------------------------------------------------
# Stage-1 report (analysis plan section 8.1)
# --------------------------------------------------------------------------
