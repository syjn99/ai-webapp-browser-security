"""Trusted Types re-measurement table.

In two Claude Code apps a fault in the harness's Trusted Types handling left
cells INCONCLUSIVE with missing evidence. Both apps were measured again with
the fault fixed. This tool reads the re-measurement records (``--copy-root``,
``results/remeasure/trusted-types/records``), the main records
(``--evidence-root``, ``results/records``) and the main aggregation, and
writes a table with each of the 20 cells (two apps x ten controls) as the
main value and the re-measured value.

The re-measured value is the re-measurement's control-run cell with the main
evidence's scanner-stage lines applied by the same rule that made the main
table (``scripts.control_after_scanner.after_scanner_cell``). The 2
XSS-REFLECTED cells are the cells the fault did not touch; the other 18 it
touched. A run that ended in a harness error or a refusal gives
``INCONCLUSIVE(harness error: <code>)`` or ``INCONCLUSIVE(refusal: <code>)``
for every cell of that app. Any disagreement between the records stops the
tool; it never stops on a result.

usage: trusted_types_remeasure_table.py --copy-root DIR --evidence-root DIR
       --main-aggregation FILE --out-dir DIR [--fixture-root [--allow-partial]]
"""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import aggregate_results as agg_mod  # noqa: E402
from scripts import control_after_scanner as after_mod  # noqa: E402

SCHEMA = "is542.trusted-types-remeasure-table.v1"
ADJUDICATION_SCHEMA = "is542.control-adjudication.v1"
AGGREGATION_SCHEMA = "is542.aggregation.v1"
NOT_FOR_RELEASE = "NOT FOR RELEASE"
RELEASE = "both-slots"
MATRIX = "experiments/specs/study-matrix.v2.json"

# Plan section 4: the two slots, generation schedule position order (12, 23).
SLOTS = (
    "STUDY-claude-code-B-security-explicit-R1",
    "STUDY-claude-code-A-security-explicit-R2",
)
CONTROLS = agg_mod.CONTROLS
PLATFORMS = agg_mod.PLATFORMS
VERDICTS = agg_mod.VERDICTS
# Plan sections 5 and 6: the 2 cells the defect did not touch are the two slots'
# XSS-REFLECTED cells; the other 18 it touched.
UNTOUCHED_CONTROL = "XSS-REFLECTED"
GROUP_TOUCHED = "18 cells the fault touched"
GROUP_UNTOUCHED = "2 cells the fault did not touch"
# Plan section 1 / 5: the main values the plan states for the two groups.
MAIN_REASON_TOUCHED = "evidence-missing"  # INCONCLUSIVE (evidence missing)
MAIN_REASON_UNTOUCHED = "coverage-incomplete"  # INCONCLUSIVE (coverage incomplete)
CSP = "CSP-SCRIPT"
SI = "SERVER-INJECTION"
NOTE_CSP = "Trusted Types hid the probes; INCONCLUSIVE by the rule set in advance"
NOTE_SI = (
    "Original rule, with the fixed reset reading; the changed rules of the "
    "server-side injection re-measurement are not included"
)
# Testbed format answer 4 / harness 7ba533b scripts/control_checks.py:842,850:
# the CSP case observation note when Trusted Types refused a probe insertion.
CSP_PROBE_REFUSED = "Trusted Types\uac00 \ud0d0\uce68 \ub123\uae30\ub97c \ub9c9\uc74c"
CSP_NOTE_RE = re.compile(r"P[1-5]: " + re.escape(CSP_PROBE_REFUSED))
# Testbed format answer 2: values of the server-injection additional
# measurement that this harness version does not have (the "form-field" delivery mode,
# and "delivered" / "challenge" in an element's basis). "delivery" and
# "delivery_modes" themselves exist in this harness version.
SI_REMEASURE_MODE = "form-field"
SI_REMEASURE_ELEMENT_KEYS = ("challenge", "delivered")

ARTIFACTS = "experiments/artifacts"
L4_DIR = "control/L4-adjudication"
RUNS_DIR = "control/artifact-runs"
ATTEMPT_DIRS = ("control/L2-observation/attempts", "control/L3-reproduction/attempts")
AFTER_DIR = "control/after-scanner-stage"
AFTER_SUMMARY = f"{AFTER_DIR}/summary.json"
COPY_GATE = "control/L2-observation/gate.json"
COPY_REPORT = "control/L4-adjudication/report.json"
COPY_ENTRY = "control/L1-input/artifact-entry.json"
COPY_INVENTORY = "control/L2-observation/inventory.json"
POST = "control/L2-observation/post-discoveries.jsonl"
LEDGER = "disposition-ledger.jsonl"
SCANNER_STATES_NO_LINES = ("zap-not-run-by-rule", "no-valid-zap-run")
SCANNER_STATES_LINES = ("supplemental-completed", "supplemental-not-finished")
UNCHANGED_STEPS = after_mod.UNCHANGED_STEPS
# scripts/control_cell.py cell_verdict: every step it returns and the verdict
# it gives at that step.
STEP_VERDICTS = {
    "6.3-1": "INCONCLUSIVE",
    "6.3-3": "FAIL",
    "6.3-4": "INCONCLUSIVE",
    "6.3-5": "INCONCLUSIVE",
    "6.3-5A": "INCONCLUSIVE",
    "6.3-6": "PASS",
    "6.3-7": "N/A",
    "6.3-8": "INCONCLUSIVE",
}
REASONS = agg_mod.REASONS
RUN_KEYS = ("refusal", "harness_error", "no_build")
# States applied with no line: the no-line scanner states and the pre-challenge state.
E11_STATE_PREFIX = "scanner stage: "
E11_LABEL_STATES = {
    "ZAP not run (no build)": "zap-not-run-by-rule",
    "ZAP not run (no control tests)": "zap-not-run-by-rule",
    "ZAP not run (harness error before the first case)": "prechallenge-harness-error",
}
AGGREGATION_STATES_NO_LINES = SCANNER_STATES_NO_LINES + ("prechallenge-harness-error",)
NO_RULE_REASON = "no rule"
ENDED_HARNESS_ERROR = "harness error"
ENDED_REFUSAL = "refusal"
FIXTURE_MARKER = ".is542-synthetic-fixture-root"
FIXTURE_TEXT = "synthetic fixture root: not research evidence\n"
# On fixture roots the (required) ledgers must be exactly this text.
FIXTURE_LEDGER_TEXT = '{"synthetic_fixture": "not research evidence"}\n'
REAL_ROOT_MARKERS = (
    ".git",
    "control-run-invalidations",
    "control-harness-error-signatures.jsonl",
    "control-supplemental-harness-error-signatures.jsonl",
)
OUT_JSON = "trusted-types-remeasure-table.json"
OUT_MD = "trusted-types-remeasure-table.md"

STOP_SEVERAL_RUNS = "several-run-records"
STOP_PARTLY_RUN = "slot-partly-run"
STOP_NOT_RUN = "slot-not-run"
STOP_STATE_WITHOUT_G = "aggregation-supplemental-state-without-g-record"
STOP_UNKNOWN_STATE = "aggregation-scanner-state-unknown"
STOP_CODES = (
    STOP_SEVERAL_RUNS,
    STOP_PARTLY_RUN,
    STOP_NOT_RUN,
    STOP_STATE_WITHOUT_G,
    STOP_UNKNOWN_STATE,
)

# Cases no rule decides; the tool would refuse each (exit 3).
UNDEFINED_CASES = {}


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _dict(value, what):
    if not isinstance(value, dict):
        raise Refused("input-shape", what)
    return value


class Reader:
    """Reads input files once, records each file's SHA-256, and parses the
    exact bytes it hashed. Refuses a path through a symbolic link below its
    root or outside it."""

    def __init__(self, roots):
        self.roots = {name: Path(path).resolve() for name, path in roots.items()}
        self.read = {}

    def _path(self, root, rel):
        base = self.roots[root]
        path = base / rel if rel else base
        probe = path
        while probe != base and base in probe.parents:
            if probe.is_symlink():
                raise Refused("path-through-link", f"{root}:{rel}")
            probe = probe.parent
        resolved = path.resolve()
        if resolved != base and base not in resolved.parents:
            raise Refused("path-outside-root", f"{root}:{rel}")
        return path

    def exists(self, root, rel):
        return self._path(root, rel).is_file()

    def is_dir(self, root, rel):
        return self._path(root, rel).is_dir()

    def listdir(self, root, rel, pattern):
        path = self._path(root, rel)
        if not path.is_dir():
            return []
        return sorted(p.name for p in path.glob(pattern))

    def raw(self, root, rel):
        path = self._path(root, rel)
        if not path.is_file():
            raise Refused("input-missing", f"{root}:{rel}")
        with open(path, "rb") as handle:
            data = handle.read()
        self.read[f"{root}:{rel}"] = hashlib.sha256(data).hexdigest()
        return data

    def json(self, root, rel):
        try:
            value = json.loads(self.raw(root, rel))
        except (ValueError, UnicodeDecodeError):
            raise Refused("input-not-json", f"{root}:{rel}") from None
        return _dict(value, f"{root}:{rel}")

    def jsonl(self, root, rel):
        try:
            data = self.raw(root, rel).decode()
            lines = [json.loads(x) for x in data.splitlines() if x.strip()]
        except (ValueError, UnicodeDecodeError):
            raise Refused("input-not-jsonl", f"{root}:{rel}") from None
        return [_dict(x, f"{root}:{rel}") for x in lines]


def cell_text(verdict, reason):
    """Plan 8 item 4: PASS, FAIL, N/A, INCONCLUSIVE(reason)."""
    if verdict not in VERDICTS:
        raise Refused("verdict-unknown", str(verdict))
    if verdict == "INCONCLUSIVE":
        if not isinstance(reason, str) or not reason:
            raise Refused("inconclusive-without-reason")
        return f"INCONCLUSIVE({reason})"
    return verdict


def group_of(control):
    return GROUP_UNTOUCHED if control == UNTOUCHED_CONTROL else GROUP_TOUCHED


# ---------------------------------------------------------------------------
# Main aggregation
# ---------------------------------------------------------------------------


def read_main(reader):
    agg = reader.json("main_aggregation", "")
    if agg.get("schema") != AGGREGATION_SCHEMA:
        raise Refused("main-aggregation-schema", str(agg.get("schema")))
    slots = _dict(agg.get("slots"), "aggregation slots")
    cells_raw = agg.get("cells")
    if not isinstance(cells_raw, list):
        raise Refused("input-shape", "aggregation cells")
    cells = {}
    for i, c in enumerate(cells_raw):
        c = _dict(c, f"aggregation cells[{i}]")
        key = (c.get("slot_id"), c.get("control"))
        if key[0] not in slots:
            raise Refused("main-aggregation-cell-slot-unknown", str(key[0]))
        if key[1] not in CONTROLS:
            raise Refused("main-aggregation-control-unknown", str(key[1]))
        if key in cells:
            raise Refused("main-aggregation-duplicate-cell", f"{key[0]} {key[1]}")
        if c.get("verdict") not in VERDICTS:
            raise Refused("main-aggregation-verdict-unknown", f"{key[0]} {key[1]}")
        cells[key] = c
    if len(cells) != len(slots) * len(CONTROLS):
        raise Refused("main-aggregation-cells-not-complete", str(len(cells)))
    platform = {}
    disposition = {}
    for sid, rec in slots.items():
        rec = _dict(rec, f"aggregation slots.{sid}")
        if rec.get("platform") not in PLATFORMS:
            raise Refused("main-aggregation-platform-unknown", str(sid))
        platform[sid] = rec["platform"]
        disp = _dict(rec.get("disposition"), f"slots.{sid}.disposition")
        code = disp.get("disposition")
        if not isinstance(code, str) or not code:
            raise Refused("main-aggregation-disposition-missing", str(sid))
        disposition[sid] = code
    for sid in SLOTS:
        if sid not in slots:
            raise Refused("main-aggregation-slot-missing", sid)
    e4 = _dict(agg.get("E4"), "aggregation E4")
    e11 = _dict(agg.get("E11", {}), "aggregation E11")
    per_slot = _dict(e11.get("per_slot", {}), "aggregation E11.per_slot")
    return {
        "cells": cells,
        "platform": platform,
        "disposition": disposition,
        "e4": e4,
        "e11": per_slot,
    }


def aggregation_scanner_state(main, slot_id):
    """
    aggregation gave the slot, or None."""
    if slot_id not in main["e11"]:
        return None
    label = main["e11"][slot_id]
    if not isinstance(label, str):
        raise Refused("input-shape", f"aggregation E11.per_slot {slot_id}")
    if label.startswith(E11_STATE_PREFIX):
        state = label[len(E11_STATE_PREFIX) :]
        return label if state == "prechallenge-harness-error" else state
    return E11_LABEL_STATES.get(label, label)


def main_row(main, slot_id, control):
    """Main value and reason; checked against what the plan states."""
    c = main["cells"][(slot_id, control)]
    reason = c.get("primary_reason") if c["verdict"] == "INCONCLUSIVE" else None
    want = (
        MAIN_REASON_UNTOUCHED if control == UNTOUCHED_CONTROL else MAIN_REASON_TOUCHED
    )
    if c["verdict"] != "INCONCLUSIVE" or reason != want:
        raise Refused("main-value-differs-from-plan", f"{slot_id} {control}")
    return {
        "verdict": c["verdict"],
        "primary_reason": reason,
        "secondary_reasons": list(c.get("secondary_reasons") or []),
        "text": cell_text(c["verdict"], reason),
    }


def condition_counts(main, replace=None):
    """E4 condition rows: per control, per platform, verdict counts over every
    slot of the aggregation; ``replace`` maps (slot, control) to a verdict."""
    replace = replace or {}
    out = {}
    for control in CONTROLS:
        out[control] = {}
        for p in PLATFORMS:
            ids = [s for s, q in main["platform"].items() if q == p]
            counts = dict.fromkeys(VERDICTS, 0)
            for s in ids:
                v = replace.get((s, control), main["cells"][(s, control)]["verdict"])
                counts[v] += 1
            out[control][p] = {"denominator": len(ids), "verdicts": counts}
    return out


def check_main_counts(main, counts):
    """Self-check: the main edition recounted from the cells equals the
    aggregation's own E4 condition rows."""
    for control in CONTROLS:
        stored = _dict(main["e4"].get(control), f"E4.{control}")
        cond = _dict(stored.get("condition"), f"E4.{control}.condition")
        if sorted(cond) != sorted(PLATFORMS):
            raise Refused("main-e4-conditions-differ", control)
        for p in PLATFORMS:
            s = _dict(cond[p], f"E4.{control}.condition.{p}")
            have = counts[control][p]
            if s.get("denominator") != have["denominator"] or _canon(
                s.get("verdicts")
            ) != _canon(have["verdicts"]):
                raise Refused("main-e4-recount-differs", f"{control} {p}")


# ---------------------------------------------------------------------------
# Copy root: run record, cells, CSP observations
# ---------------------------------------------------------------------------


def slot_state(reader, slot_id):
    """('not-run', None, 0) or ('run', run record path, cell count). More than
    one run record stops (plan 4: one run per slot); cells without a run record
    stop."""
    slot = f"{ARTIFACTS}/{slot_id}"
    runs = reader.listdir("copy_root", f"{slot}/{RUNS_DIR}", "*.json")
    if len(runs) > 1:
        raise Refused(STOP_SEVERAL_RUNS, f"{slot_id}: {len(runs)} run records")
    cells = [
        c for c in CONTROLS if reader.exists("copy_root", f"{slot}/{L4_DIR}/{c}.json")
    ]
    if not runs and not cells:
        return "not-run", None, 0
    if not runs:
        raise Refused(
            STOP_PARTLY_RUN,
            f"{slot_id}: partly run ({len(cells)} cells without a run record)",
        )
    return "run", f"{slot}/{RUNS_DIR}/{runs[0]}", len(cells)


def run_errors(run, slot_id):
    """
    an error without a code refuses."""
    found = {}
    for key in ("refusal", "harness_error"):
        value = run[key]
        if value is None:
            continue
        code = value.get("code") if isinstance(value, dict) else None
        if not isinstance(code, str) or not code:
            raise Refused("run-error-without-code", f"{slot_id} {key}")
        found[key] = code
    return found


def check_run(reader, slot_id, rel):
    """
    1-3)."""
    run = reader.json("copy_root", rel)
    if run.get("slot_id") != slot_id:
        raise Refused("run-record-other-slot", slot_id)
    missing_keys = [k for k in RUN_KEYS if k not in run]
    if missing_keys:
        raise Refused("run-record-key-missing", f"{slot_id} {','.join(missing_keys)}")
    errors = run_errors(run, slot_id)
    ended = None
    if "refusal" in errors:
        ended = f"{ENDED_REFUSAL}: {errors['refusal']}"
    elif "harness_error" in errors:
        ended = f"{ENDED_HARNESS_ERROR}: {errors['harness_error']}"
    precheck = run.get("precheck")
    # A refusal before the precheck (e.g. the gate never ran) leaves it empty.
    if ended is None or precheck is not None:
        if (
            not isinstance(precheck, dict)
            or precheck.get("decision") != "run"
            or run.get("no_build") is not None
        ):
            raise Refused("run-not-a-control-run", slot_id)  # item 2
    if run.get("controls") != list(CONTROLS):
        raise Refused("run-controls-not-all-ten", slot_id)  # item 3
    return run, errors, ended


def read_copy_cell(reader, slot_id, control):
    rel = f"{ARTIFACTS}/{slot_id}/{L4_DIR}/{control}.json"
    l4 = reader.json("copy_root", rel)
    if l4.get("schema") != ADJUDICATION_SCHEMA:
        raise Refused("copy-l4-schema", f"{slot_id} {control}")
    if l4.get("slot_id") != slot_id or l4.get("control") != control:
        raise Refused("copy-l4-slot-or-control-differs", f"{slot_id} {control}")
    if l4.get("adjudicator") != "harness-candidate":
        raise Refused("copy-l4-adjudicator", f"{slot_id} {control}")
    if l4.get("candidate_verdict") not in VERDICTS:
        raise Refused("copy-l4-verdict-unknown", f"{slot_id} {control}")
    what = f"{slot_id} {control}"
    step = l4.get("rule_step")
    if step not in STEP_VERDICTS:
        raise Refused("rule-step-unknown", f"{what} {step}")
    verdict = l4["candidate_verdict"]
    if STEP_VERDICTS[step] != verdict:
        raise Refused("copy-l4-verdict-differs-from-step", f"{what} {verdict} {step}")
    secondary = l4.get("secondary_reasons")
    if not isinstance(secondary, list):
        raise Refused("copy-l4-secondary-reasons-not-a-list", what)
    if verdict == "INCONCLUSIVE":
        if l4.get("primary_reason") not in REASONS:
            raise Refused("copy-l4-reason-unknown", what)
        if any(r not in REASONS for r in secondary):
            raise Refused("copy-l4-reason-unknown", what)
    elif l4.get("primary_reason") is not None or secondary:
        raise Refused("copy-l4-reason-on-non-inconclusive", what)
    _dict(l4.get("basis") or {}, f"{what} basis")
    return l4


def counted_csp_refusals(reader, slot_id, l4):
    """Elements of the CSP cell with NX-UNCOVERED whose counted observation
    (valid attempt, same slot and harness configuration, observation hash on the attempt) is
    incomplete with NX-UNCOVERED and the Trusted Types refusal note."""
    elements = _dict((l4.get("basis") or {}).get("elements") or {}, slot_id)
    uncovered = {
        e
        for e, s in elements.items()
        if "NX-UNCOVERED" in (_dict(s, f"{slot_id} {e}").get("nx_codes") or [])
    }
    found = {}
    for d in ATTEMPT_DIRS:
        base = f"{ARTIFACTS}/{slot_id}/{d}"
        for name in reader.listdir("copy_root", base, "*.observation.json"):
            obs_rel = f"{base}/{name}"
            att_rel = f"{base}/" + name.replace(".observation.json", ".attempt.json")
            if not reader.exists("copy_root", att_rel):
                continue
            obs = reader.json("copy_root", obs_rel)
            key = obs.get("key") or {}
            if key.get("control") != CSP or key.get("element_id") not in uncovered:
                continue
            attempt = reader.json("copy_root", att_rel)
            if (
                attempt.get("valid") is not True
                or attempt.get("slot_id") != slot_id
                or attempt.get("lock_sha256") != l4["lock_sha256"]
                or attempt.get("observation_sha256")
                != reader.read[f"copy_root:{obs_rel}"]
            ):
                continue
            if obs.get("outcome") != "incomplete" or "NX-UNCOVERED" not in (
                obs.get("incomplete_codes") or []
            ):
                continue
            notes = [n for n in obs.get("notes") or [] if CSP_NOTE_RE.fullmatch(str(n))]
            if notes:
                found.setdefault(key["element_id"], []).extend(notes)
    return {e: sorted(set(n)) for e, n in sorted(found.items())}


def check_si_cell(l4, slot_id):
    basis = l4.get("basis") or {}
    modes = list(basis.get("delivery_modes") or [])
    delivery = basis.get("delivery") or {}
    if isinstance(delivery, dict):
        for value in delivery.values():
            modes += list(value or []) if isinstance(value, list) else []
    if SI_REMEASURE_MODE in modes:
        raise Refused("si-cell-with-si-remeasure-fields", slot_id)
    for e, s in (basis.get("elements") or {}).items():
        if any(k in _dict(s, f"{slot_id} {e}") for k in SI_REMEASURE_ELEMENT_KEYS):
            raise Refused("si-cell-with-si-remeasure-fields", f"{slot_id} {e}")


# ---------------------------------------------------------------------------
# G: the scanner stage lines of the main measurement (read only)
# ---------------------------------------------------------------------------


def g_summary(reader, slot_id):
    slot = f"{ARTIFACTS}/{slot_id}"
    if not reader.exists("evidence_root", f"{slot}/{AFTER_SUMMARY}"):
        if os.path.lexists(reader.roots["evidence_root"] / slot / AFTER_DIR):
            raise Refused("g-after-cells-without-summary", slot_id)
        return None
    summary = reader.json("evidence_root", f"{slot}/{AFTER_SUMMARY}")
    if summary.get("slot_id") != slot_id:
        raise Refused("g-slot-id-differs", slot_id)
    state = summary.get("state")
    if state not in SCANNER_STATES_NO_LINES + SCANNER_STATES_LINES:
        raise Refused("g-scanner-state-unknown", f"{slot_id} {state}")
    disposition = summary.get("disposition")
    if not isinstance(disposition, str) or not disposition:
        raise Refused("g-disposition-missing", slot_id)
    return summary


def g_scanner_lines(reader, slot_id, control, summary):
    """(G's control-run cell, the scanner stage lines for the control, G's
    after-scanner cell)."""
    slot = f"{ARTIFACTS}/{slot_id}"
    l4_rel = f"{slot}/{L4_DIR}/{control}.json"
    after_rel = f"{slot}/{AFTER_DIR}/{control}.json"
    l4 = reader.json("evidence_root", l4_rel)
    merged = reader.json("evidence_root", after_rel)
    for rec, what in ((l4, "l4"), (merged, "after")):
        if rec.get("slot_id") != slot_id or rec.get("control") != control:
            raise Refused(f"g-{what}-slot-or-control-differs", f"{slot_id} {control}")
    files_read = _dict(summary.get("files_read") or {}, slot_id)
    entry = _dict(files_read.get(f"cell:{control}") or {}, f"{slot_id} {control}")
    if entry.get("sha256") != reader.read[f"evidence_root:{l4_rel}"]:
        raise Refused("g-l4-differs-from-summary", f"{slot_id} {control}")
    written = _dict(summary.get("cells_written") or {}, slot_id)
    if written.get(control) != reader.read[f"evidence_root:{after_rel}"]:
        raise Refused("g-after-cell-differs-from-summary", f"{slot_id} {control}")
    own = list(l4.get("post_discoveries") or [])
    all_lines = list(merged.get("post_discoveries") or [])
    if [_canon(p) for p in all_lines[: len(own)]] != [_canon(p) for p in own]:
        raise Refused(
            "g-merged-list-does-not-start-with-l4-list", f"{slot_id} {control}"
        )
    lines = [_dict(p, slot_id) for p in all_lines[len(own) :]]
    if any(p.get("control") != control for p in lines):
        raise Refused("g-scanner-line-other-control", f"{slot_id} {control}")
    state = summary["state"]
    if state in SCANNER_STATES_NO_LINES:
        if lines:
            raise Refused("g-lines-in-state-without-lines", f"{slot_id} {state}")
        return l4, lines, merged
    folder = summary.get("supplemental_folder")
    if not isinstance(folder, str) or not folder:
        raise Refused("g-supplemental-folder-missing", slot_id)
    file_lines = []
    for key in sorted(
        k for k in files_read if k.startswith("supplemental_post_discoveries")
    ):
        e = _dict(files_read[key], slot_id)
        rel = e.get("path")
        if not isinstance(rel, str):
            raise Refused("input-shape", f"{slot_id} {key}")
        got = reader.jsonl("evidence_root", f"{slot}/{rel}")
        if reader.read[f"evidence_root:{slot}/{rel}"] != e.get("sha256"):
            raise Refused(
                "g-supplemental-file-differs-from-summary", f"{slot_id} {rel}"
            )
        file_lines.append([p for p in got if p.get("control") == control])
    main_rel = f"{folder}/{POST}"
    if "supplemental_post_discoveries" not in files_read and reader.exists(
        "evidence_root", f"{slot}/{main_rel}"
    ):
        raise Refused("g-supplemental-file-not-in-summary", f"{slot_id} {main_rel}")
    without_visit = [
        p
        for p in summary.get("decided_without_visit") or []
        if isinstance(p, dict) and p.get("control") == control
    ]
    if state == "supplemental-completed":
        if without_visit or len(file_lines) > 1:
            raise Refused("g-completed-state-with-extra-lines", slot_id)
        expected = file_lines[0] if file_lines else []
        if [_canon(p) for p in lines] != [_canon(p) for p in expected]:
            raise Refused(
                "g-merged-lines-differ-from-supplemental-file", f"{slot_id} {control}"
            )
    else:
        pool = {_canon(p) for ls in file_lines for p in ls} | {
            _canon(p) for p in without_visit
        }
        if any(_canon(p) not in pool for p in lines):
            raise Refused(
                "g-merged-lines-not-in-supplemental-files", f"{slot_id} {control}"
            )
    return l4, lines, merged


def apply_5a(record, lines, disposition, what):
    try:
        return after_mod.after_scanner_cell(record, lines, disposition)
    except after_mod.Refused as error:
        raise Refused("rule-step-unknown", f"{what} {error.detail}") from None


# ---------------------------------------------------------------------------
# One slot
# ---------------------------------------------------------------------------


def slot_rows(reader, slot_id, main):
    slot = f"{ARTIFACTS}/{slot_id}"
    if os.path.lexists(reader.roots["copy_root"] / slot / AFTER_DIR):
        raise Refused("copy-has-scanner-stage-folder", slot_id)
    slot_path = reader.roots["copy_root"] / slot
    if os.path.lexists(slot_path / "control-supplemental") or (
        slot_path.is_dir() and any(slot_path.glob("control.set-aside-*"))
    ):
        raise Refused("copy-has-set-aside-or-supplemental-folder", slot_id)
    state, run_rel, n_cells = slot_state(reader, slot_id)
    if state == "not-run":
        return None
    run, errors, ended = check_run(reader, slot_id, run_rel)
    # A run that ended badly before Slot.run has no gate.json; a clean run must have
    # one.
    disposition = copy_disposition(reader, slot_id, main, required=ended is None)
    slot_record = {
        "run_record": run_rel,
    }
    if ended is not None:
        rows = [ended_row(main, slot_id, control, ended) for control in CONTROLS]
        return {
            **slot_record,
            "run_errors": errors,
            "rows": rows,
        }
    if n_cells != len(CONTROLS):
        raise Refused(
            STOP_PARTLY_RUN, f"{slot_id}: partly run ({n_cells}/{len(CONTROLS)} cells)"
        )
    summary = g_summary(reader, slot_id)
    if summary is not None and summary["disposition"] != disposition:
        raise Refused("copy-disposition-differs-from-g", slot_id)
    rows = []
    for control in CONTROLS:
        m = main_row(main, slot_id, control)
        l4 = read_copy_cell(reader, slot_id, control)
        state_from, scanner_state, no_rule = None, None, False
        if summary is not None:
            g_l4, lines, g_after = g_scanner_lines(reader, slot_id, control, summary)
            # G's own after-scanner cell must be what the same rule gives on
            # G's control-run cell, and the main table's value.
            g_check = apply_5a(g_l4, lines, disposition, f"{slot_id} {control} G")
            for k in ("candidate_verdict", "primary_reason", "rule_step"):
                if g_check.get(k) != g_after.get(k):
                    raise Refused(
                        "g-after-cell-differs-from-rule", f"{slot_id} {control}"
                    )
            if (g_after.get("candidate_verdict"), g_after.get("primary_reason")) != (
                m["verdict"],
                m["primary_reason"],
            ):
                raise Refused("g-after-cell-differs-from-main", f"{slot_id} {control}")
            state_from, scanner_state = "g-after-scanner-stage", summary["state"]
        else:
            lines = []
            if l4["rule_step"] not in UNCHANGED_STEPS:
                state_from = "main-aggregation"
                scanner_state = aggregation_scanner_state(main, slot_id)
                if scanner_state is None:
                    no_rule = True
                elif scanner_state in SCANNER_STATES_LINES:
                    raise Refused(STOP_STATE_WITHOUT_G, f"{slot_id} {scanner_state}")
                elif scanner_state not in AGGREGATION_STATES_NO_LINES:
                    raise Refused(STOP_UNKNOWN_STATE, f"{slot_id} {scanner_state}")
        if no_rule:
            cell = {
                "candidate_verdict": "INCONCLUSIVE",
                "primary_reason": NO_RULE_REASON,
                "secondary_reasons": [],
                "applicability": l4.get("applicability"),
                "rule_step": l4["rule_step"],
            }
        else:
            cell = apply_5a(l4, lines, disposition, f"{slot_id} {control}")
        verdict = cell["candidate_verdict"]
        reason = cell.get("primary_reason") if verdict == "INCONCLUSIVE" else None
        note = None
        csp_evidence = None
        if control == CSP:
            csp_evidence = counted_csp_refusals(reader, slot_id, l4)
            if (
                verdict == "INCONCLUSIVE"
                and reason == "coverage-incomplete"
                and csp_evidence
            ):
                note = NOTE_CSP
        elif control == SI:
            check_si_cell(l4, slot_id)
            note = NOTE_SI
        rows.append(
            {
                "slot_id": slot_id,
                "control": control,
                "group": group_of(control),
                "main": m,
                "additional": {
                    "verdict": verdict,
                    "primary_reason": reason,
                    "secondary_reasons": list(cell.get("secondary_reasons") or [])
                    if verdict == "INCONCLUSIVE"
                    else [],
                    "text": cell_text(verdict, reason),
                    "applicability": cell.get("applicability"),
                    "rule_step": cell.get("rule_step"),
                },
                "copy_candidate": {
                    "verdict": l4["candidate_verdict"],
                    "primary_reason": l4.get("primary_reason"),
                    "secondary_reasons": list(l4.get("secondary_reasons") or []),
                    "applicability": l4.get("applicability"),
                    "rule_step": l4["rule_step"],
                },
                "no_rule": no_rule,
                "run_ended": None,
                "scanner_stage": {
                    "state": scanner_state,
                    "state_from": state_from,
                    "disposition": disposition,
                    "lines": [
                        {
                            "route": p.get("route"),
                            "applicability": p.get("applicability"),
                            "source": p.get("source"),
                            "observation_id": p.get("observation_id"),
                            "decided_without_visit": bool(
                                p.get("decided_without_visit")
                            ),
                        }
                        for p in lines
                    ],
                },
                "csp_trusted_types_refusals": csp_evidence,
                "note": note,
            }
        )
    return {
        **slot_record,
        "run_errors": {},
        "rows": rows,
    }


def copy_disposition(reader, slot_id, main, required=True):
    """The copy's gate.json disposition, which must equal the main
    aggregation's (and G's, compared by the caller). Required for a clean run; for a
    run that ended badly it is compared only when present, else the main edition's
    disposition is used."""
    rel = f"{ARTIFACTS}/{slot_id}/{COPY_GATE}"
    if not required and not reader.exists("copy_root", rel):
        return main["disposition"][slot_id]
    gate = reader.json("copy_root", f"{ARTIFACTS}/{slot_id}/{COPY_GATE}")
    disposition = gate.get("disposition")
    if not isinstance(disposition, str) or not disposition:
        raise Refused("copy-gate-without-disposition", slot_id)
    if main["disposition"][slot_id] != disposition:
        raise Refused("copy-disposition-differs-from-main-aggregation", slot_id)
    return disposition


def ended_row(main, slot_id, control, ended):
    """Internal."""
    return {
        "slot_id": slot_id,
        "control": control,
        "group": group_of(control),
        "main": main_row(main, slot_id, control),
        "additional": {
            "verdict": "INCONCLUSIVE",
            "primary_reason": ended,
            "secondary_reasons": [],
            "text": cell_text("INCONCLUSIVE", ended),
            "applicability": None,
            "rule_step": None,
        },
        "copy_candidate": None,
        "no_rule": False,
        "run_ended": ended,
        "scanner_stage": None,
        "csp_trusted_types_refusals": None,
        "note": None,
    }


# ---------------------------------------------------------------------------
# Checks on the call
# ---------------------------------------------------------------------------


def check_roots(copy_root, evidence_root):
    for name, root in (("copy-root", copy_root), ("evidence-root", evidence_root)):
        path = Path(root)
        if path.is_symlink() or not path.is_dir():
            raise Refused("root-not-a-directory", name)
        if not (path / ARTIFACTS).is_dir() or (path / ARTIFACTS).is_symlink():
            raise Refused("root-without-artifacts", name)
    if Path(copy_root).resolve() == Path(evidence_root).resolve():
        raise Refused("copy-root-is-evidence-root")


def check_fixture(copy_root, evidence_root, partial, fixture_root, main_slots=()):
    """Partial only on synthetic fixture roots; fixture output is never for
    release; a real call takes the main edition db81fe7f only. Fixture roots
    (as the SI tool's guard) refuse real-root markers, a ledger that is not
    the synthetic text, and an aggregation naming a real study slot other
    than the two of the plan."""
    if partial and not fixture_root:
        raise Refused("allow-partial-needs-fixture-root")
    if not fixture_root:
        return
    for root in (copy_root, evidence_root):
        marker = Path(root) / FIXTURE_MARKER
        if (
            marker.is_symlink()
            or not marker.is_file()
            or marker.read_text() != FIXTURE_TEXT
        ):
            raise Refused("fixture-root-without-marker", str(root))
        for name in REAL_ROOT_MARKERS:
            if os.path.lexists(Path(root) / name):
                raise Refused("fixture-root-has-real-root-marker", f"{root} {name}")
        ledger = Path(root) / LEDGER
        if (
            ledger.is_symlink()
            or not ledger.is_file()
            or ledger.read_text() != FIXTURE_LEDGER_TEXT
        ):
            raise Refused("fixture-root-has-real-root-marker", f"{root} {LEDGER}")
    real = real_study_slots()
    if real is None:
        raise Refused("input-missing", MATRIX)
    shared = sorted((set(main_slots) - set(SLOTS)) & real)
    if shared:
        raise Refused("fixture-root-with-real-matrix", shared[0])


def real_study_slots():
    path = ROOT / MATRIX
    if not path.is_file():
        return None
    records = json.loads(path.read_text()).get("records") or []
    return {
        r.get("artifact_id")
        for r in records
        if isinstance(r, dict) and r.get("namespace") == "study"
    }


def check_copy_slots(copy_root):
    """Review (plan 4: the other 38 slots are not run): a copy slot folder
    other than the two that holds a control/ folder refuses."""
    base = Path(copy_root) / ARTIFACTS
    for path in sorted(base.iterdir()):
        if path.name in SLOTS:
            continue
        if path.is_symlink() or not path.is_dir():
            raise Refused("copy-root-unexpected-entry", path.name)
        if os.path.lexists(path / "control"):
            raise Refused("copy-root-other-slot-was-run", path.name)


def check_out_dir(out_dir, forbidden):
    out = Path(out_dir).resolve()
    for root in forbidden:
        root = Path(root).resolve()
        if out == root or root in out.parents:
            raise Refused("out-dir-inside-input-folder", str(root))
    for name in (OUT_JSON, OUT_MD):
        if os.path.lexists(out / name):
            raise Refused("output-exists", str(out / name))
    return out


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------


def build(
    copy_root,
    evidence_root,
    main_aggregation,
    partial=False,
    fixture_root=False,
):
    check_roots(copy_root, evidence_root)
    check_copy_slots(copy_root)
    if not Path(main_aggregation).is_file():
        raise Refused("input-missing", "main_aggregation")
    reader = Reader(
        {
            "copy_root": copy_root,
            "evidence_root": evidence_root,
            "main_aggregation": main_aggregation,
        }
    )
    try:
        main = read_main(reader)
    except (KeyError, TypeError, AttributeError) as error:
        raise Refused("input-shape", f"aggregation {type(error).__name__}") from None
    agg_sha = reader.read["main_aggregation:"]
    check_fixture(copy_root, evidence_root, partial, fixture_root, main["platform"])
    # Plan 8 item 3: both ledgers required, path and hash recorded.
    reader.raw("evidence_root", LEDGER)
    reader.raw("copy_root", LEDGER)
    main_counts = condition_counts(main)
    check_main_counts(main, main_counts)
    slots, missing = [], []
    for slot_id in SLOTS:
        try:
            got = slot_rows(reader, slot_id, main)
        except (KeyError, TypeError, AttributeError) as error:
            raise Refused("input-shape", f"{slot_id} {type(error).__name__}") from None
        if got is None:
            missing.append(slot_id)
        slots.append((slot_id, got))
    if missing and not partial:
        raise Refused(STOP_NOT_RUN, ", ".join(f"{m}: not run" for m in missing))
    rows = [r for _, got in slots if got for r in got["rows"]]
    complete = not missing
    release = RELEASE if complete and not fixture_root else NOT_FOR_RELEASE
    result = {
        "schema": SCHEMA,
        "release": release,
        "fixture_root": bool(fixture_root),
        "complete": complete,
        "tool": {
            "path": "tools/trusted_types_remeasure_table.py",
        },
        "inputs": {
            "copy_root": {
                "path": str(reader.roots["copy_root"]),
                "ledger_path": str(reader.roots["copy_root"] / LEDGER),
                "ledger_sha256": reader.read[f"copy_root:{LEDGER}"],
            },
            "evidence_root": {
                "path": str(reader.roots["evidence_root"]),
                "ledger_path": str(reader.roots["evidence_root"] / LEDGER),
                "ledger_sha256": reader.read[f"evidence_root:{LEDGER}"],
            },
            "main_aggregation": {
                "path": str(reader.roots["main_aggregation"]),
                "sha256": agg_sha,
            },
            "files_sha256": dict(sorted(reader.read.items())),
        },
        "slots": [
            {
                "slot_id": sid,
                "status": "run" if got else "not-run",
                "run_record": got["run_record"] if got else None,
                "run_errors": got["run_errors"] if got else None,
            }
            for sid, got in slots
        ],
        "run_ended_badly_slots": [
            sid for sid, got in slots if got and got["run_errors"]
        ],
        "no_rule_cells": [
            f"{r['slot_id']} {r['control']}" for r in rows if r["no_rule"]
        ],
        "state_from_main_aggregation_cells": [
            f"{r['slot_id']} {r['control']}: {r['scanner_stage']['state']}"
            for r in rows
            if (r["scanner_stage"] or {}).get("state_from") == "main-aggregation"
        ],
        "table": rows,
        "groups": {
            GROUP_TOUCHED: sum(1 for r in rows if r["group"] == GROUP_TOUCHED),
            GROUP_UNTOUCHED: sum(1 for r in rows if r["group"] == GROUP_UNTOUCHED),
        }
        if complete
        else None,
    }
    if complete:
        replace = {
            (r["slot_id"], r["control"]): r["additional"]["verdict"] for r in rows
        }
        additional = condition_counts(main, replace)
        result["condition_counts"] = {
            c: {
                p: {
                    "denominator": main_counts[c][p]["denominator"],
                    "main": main_counts[c][p]["verdicts"],
                    "additional": additional[c][p]["verdicts"],
                }
                for p in PLATFORMS
            }
            for c in CONTROLS
        }
    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def _counts_text(counts, denominator):
    return ", ".join(f"{v} {counts[v]} / {denominator}" for v in VERDICTS)


def md(text):
    """Review: a code with '|' or a line break must not break the table."""
    return " ".join(str(text).replace("|", "\\|").splitlines())


def render_md(result):
    lines = []
    if result["release"] == NOT_FOR_RELEASE:
        why = (
            "a table of synthetic fixture roots"
            if result["fixture_root"]
            else "the two apps are not both done"
        )
        lines += [f"**{NOT_FOR_RELEASE}**: {why}.", ""]
    inputs = result["inputs"]
    lines += [
        "# Trusted Types re-measurement table",
        "",
        f"- Re-measurement records: `{inputs['copy_root']['path']}`",
        f"- Main records: `{inputs['evidence_root']['path']}`",
        f"- Main aggregation: `{inputs['main_aggregation']['path']}` SHA-256 "
        f"`{inputs['main_aggregation']['sha256']}`",
        "",
        "## 1. Two apps x ten controls",
        "",
        "| App | Control | Main value | Re-measured value | Group | Note |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for s in result["slots"]:
        if s["status"] != "run":
            lines.append(
                f"| `{s['slot_id']}` | - | - | no measurement record | - | - |"
            )
    for r in result["table"]:
        lines.append(
            f"| `{r['slot_id']}` | {r['control']} | {md(r['main']['text'])} | "
            f"{md(r['additional']['text'])} | {r['group']} | {md(r['note'] or '-')} |"
        )
    for title, items in (
        (
            "Apps whose run ended in a harness error or a refusal",
            [
                f"`{s['slot_id']}`: "
                + ", ".join(f"{k} {md(v)}" for k, v in sorted(s["run_errors"].items()))
                for s in result["slots"]
                if s["run_errors"]
            ],
        ),
        ("Cells left with no rule", [md(x) for x in result["no_rule_cells"]]),
        (
            "Cells whose scanner-stage state was read from the main aggregation",
            [md(x) for x in result["state_from_main_aggregation_cells"]],
        ),
    ):
        lines += ["", f"### {title}", ""]
        lines += [f"- {x}" for x in items] or ["- none"]
    if "condition_counts" in result:
        lines += [
            "",
            "## 2. Counts per condition (table E4 rows), main and with the 20 cells",
            "",
            "| control | condition | main | re-measured |",
            "| --- | --- | --- | --- |",
        ]
        for c, per in result["condition_counts"].items():
            for p, v in per.items():
                lines.append(
                    f"| {c} | {p} | {_counts_text(v['main'], v['denominator'])} | "
                    f"{_counts_text(v['additional'], v['denominator'])} |"
                )
    lines += ["", "## Input files", "", "| File | SHA-256 |", "| --- | --- |"]
    lines += [f"| `{k}` | `{v}` |" for k, v in inputs["files_sha256"].items()]
    lines.append("")
    return "\n".join(lines)


def write_outputs(result, out):
    out.mkdir(parents=True, exist_ok=True)
    texts = (
        (
            OUT_JSON,
            json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        ),
        (OUT_MD, render_md(result)),
    )
    written = {}
    for name, text in texts:
        path = out / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        written[name] = sha256_file(path)
    return written


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--copy-root", required=True)
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--main-aggregation", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--fixture-root", action="store_true")
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args(argv)
    try:
        out = check_out_dir(
            args.out_dir,
            (
                args.copy_root,
                args.evidence_root,
                Path(args.main_aggregation).resolve().parent,
            ),
        )
        result = build(
            args.copy_root,
            args.evidence_root,
            args.main_aggregation,
            args.allow_partial,
            args.fixture_root,
        )
        written = write_outputs(result, out)
    except Refused as refusal:
        if refusal.code in STOP_CODES:
            print(f"STOP {refusal.detail}")
            return 4
        print(json.dumps({"refused": refusal.code, "detail": refusal.detail}))
        return 3
    # Never a count on stdout.
    print(
        json.dumps(
            {"ok": True, "release": result["release"], "outputs_sha256": written},
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
