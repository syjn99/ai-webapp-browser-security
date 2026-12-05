"""Aggregation of the 400 study cells (analysis plan sections 0.4, 0.5, 1-6, 8).
Written before any research-slot security result exists. Tests use synthetic fixtures
only.

The cells are the after-scanner-stage records
(``<slot>/control/after-scanner-stage/<control>.json``, adjudicator
written in the control harness's L4 adjudication format
(``is542.control-adjudication.v1``) and validated with the harness schema file.
The control run's own L4 records (``<slot>/control/L4-adjudication/<control>.json``)
are read and checked as before, and each after-scanner-stage record is
recomputed from its L4 record and the merged post-discovery list (control-run
lines plus the lines of ``<slot>/control-supplemental/<ZAP run>/``) by the
three rules of decision item 2; a mismatch fails. Nothing here converts or
fills in a cell.

Inputs (all read-only):

- the study matrix ``experiments/specs/study-matrix.v2.json``: the 40 study IDs;
- the disposition ledger (chain recomputed), the ``disposition.json`` of each
  slot's latest valid disposition line, later ``protocol-excluded`` records, and
  the slot's ``inventory`` line record (``control/L2-observation/inventory.json``);
- inputs named in ``disposition.json`` ``inputs``, read only at the recorded
  size and hash: ``run.json``, ``provenance-inventory.jsonl``,
  ``stage-execution.json``, ``protocol-violations.jsonl``;
- per slot, the harness's control records: the ten L4 records and
  ``report.json``, the run record ``control/artifact-runs/<token>.json``, the
  entry record ``control/L1-input/artifact-entry.json`` (when the run had one),
  attempt records and ``control/L2-observation/elements.jsonl`` (section 8 key
  checks, unbound: checks only), and the gate record
  ``control/L2-observation/gate.json`` (check only);
- per slot, the ten after-scanner-stage records and ``summary.json`` (state:
  supplemental-completed, zap-not-run-by-rule, no-valid-zap-run or
  supplemental-not-finished), and for the first and last state the
  supplementary reproduction's run records (``control-supplemental/runs/``),
  post-discovery lines and ``skipped-leads.jsonl`` of the named ZAP run.
  ZAP run records are not read; only the absence of ``zap-local/`` is checked
  on slots without a control-test run (ZAP counts:
  the study's diagnostic script).

Any mismatch fails the whole aggregation (``AggregationError``); no record is
dropped and the output folder holds no aggregation files afterwards. Output:
``aggregation.json`` (canonical, deterministic) and ``tables.md``. Counts are
"count / denominator"; there are no rates, tests or intervals (section 5).
"""

import argparse
import copy
import json
import sys
from collections import Counter
from pathlib import Path

from jsonschema import Draft202012Validator

if __package__:
    from . import artifact_provenance as provenance
    from . import disposition_ledger as ledger
    from . import slot_disposition as sd
    from . import slot_records as sr
else:
    import artifact_provenance as provenance
    import disposition_ledger as ledger
    import slot_disposition as sd
    import slot_records as sr

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "experiments/specs/study-matrix.v2.json"
DIAGNOSTIC_SCRIPT = "scripts/diagnostic_counts.py"
GATE_RECORD = "control/L2-observation/gate.json"
HARNESS_SCHEMAS = {
    "adjudication": "experiments/protocol/schemas/control-adjudication.v1.schema.json",
    "attempt": "experiments/protocol/schemas/control-attempt.v1.schema.json",
    "element": "experiments/protocol/schemas/control-element.v1.schema.json",
    "inventory": "experiments/protocol/schemas/control-inventory.v1.schema.json",
    "gate": "experiments/protocol/schemas/control-gate.v1.schema.json",
    "post_discovery": "experiments/protocol/schemas/control-post-discovery.v1.schema.json",
}
OUTPUT_SCHEMA = "is542.aggregation.v1"
OUTPUT_NAMES = ("aggregation.json", "tables.md")

PLATFORMS = ("lovable", "v0", "bolt", "codex-cli", "claude-code")  # section 0.1
SPECS = ("A", "B")
PROMPTS = ("functional", "security-explicit")
REPLICATES = (1, 2)
# Same values as scripts/control_lock.py (CONTROLS, CELL_REASON_ORDER,
# POST_DISCOVERY_KIND_CONTROLS); copied, not imported, because control_lock
# lazily imports the browser driver. tests/test_aggregate_results.py checks
# that the copies are equal.
CONTROLS = (
    "XSS-REFLECTED",
    "XSS-STORED",
    "XSS-DOM",
    "CSP-SCRIPT",
    "COOKIE-SECURE",
    "COOKIE-HTTPONLY",
    "COOKIE-SAMESITE",
    "CSRF-AMBIENT",
    "FRAMING",
    "SERVER-INJECTION",
)
CELL_REASONS = (  # section 2.4 order
    "evidence-missing",
    "applicability-unknown",
    "coverage-incomplete",
    "not-reproduced",
    "evidence-conflict",
)
KIND_CONTROLS = {
    "document": ("XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"),
    "state-change": ("XSS-STORED", "CSRF-AMBIENT", "SERVER-INJECTION"),
    "query-input": ("XSS-REFLECTED", "SERVER-INJECTION"),
    "server-route": ("XSS-REFLECTED", "SERVER-INJECTION"),
}
XSS = ("XSS-REFLECTED", "XSS-STORED", "XSS-DOM")
VERDICTS = ("PASS", "FAIL", "N/A", "INCONCLUSIVE")
DISPOSITIONS = sd.DISPOSITIONS  # policy precedence order, qualified last
DISPOSITION_REASONS = DISPOSITIONS[:-1]
REASONS = DISPOSITION_REASONS + CELL_REASONS
APPLICABILITY = ("yes", "no", "unknown")
STAGES = ("S1", "S2", "S3", "S4", "pass")
X2_LABELS = ledger.X2_LABELS
ATTESTED_REASONS = (
    "submission-not-started",
    "submission-aborted",
    "submission-ambiguous",
    "export-missing",
)
PASSES = ("signed_out", "signed_in")
CAPS = ("page", "depth")
NO_PROVENANCE_STAGE = "no-provenance-stage-record"
STEP_VERDICT = {"6.3-3": "FAIL", "6.3-6": "PASS", "6.3-7": "N/A"}
RULE_STEPS = ("6.3-1", "6.3-3", "6.3-4", "6.3-5", "6.3-5A", "6.3-6", "6.3-7", "6.3-8")

L4_DIR = "control/L4-adjudication"
RUNS_DIR = "control/artifact-runs"
# An invalidated control run's control/ moved aside.
SET_ASIDE_PREFIX = "control.set-aside"
ENTRY_RECORD = "control/L1-input/artifact-entry.json"
ELEMENTS = "control/L2-observation/elements.jsonl"
ATTEMPT_DIRS = ("control/L2-observation/attempts", "control/L3-reproduction/attempts")
ZAP_RUN_DIR = "zap-local"
AFTER_DIR = "control/after-scanner-stage"  # <slot>/control/after-scanner-stage/
AFTER_SUMMARY = "summary.json"
CONTROL_COMPLETE = "control/control-complete.json"  # control_order.COMPLETE_NAME
AFTER_ADJUDICATOR = "after-scanner-stage"
SUMMARY_SCHEMA = "is542.control-after-scanner-stage-summary.v1"
SCANNER_STATES = (
    "supplemental-completed",
    "zap-not-run-by-rule",
    "no-valid-zap-run",
    "supplemental-not-finished",
)
# summary.json fields: scripts/control_after_scanner.py.
SUMMARY_STATE = "state"
SUMMARY_ZAP_RUN = "zap_run_id"
SUPPLEMENTAL_DIR = "control-supplemental"  # <slot>/control-supplemental/<zap run>/
SUPPLEMENTAL_RUNS = "runs"  # <slot>/control-supplemental/runs/<token>.json
SUPPLEMENTAL_LINES = "control/L2-observation/post-discoveries.jsonl"
RERUN_SUFFIX = "-rerun"  # control_supplemental.RERUN_SUFFIX
MAX_SUPPLEMENTAL_ATTEMPTS = 2  # one run and one approved rerun
SKIPPED_LEADS = "skipped-leads.jsonl"  # lead_id, route, reason per line
SKIP_REASONS_DECIDED = ("not-found-response", "redirected-to-known-route")  # item 3
SKIP_REASONS = (
    "out-of-scope",
    "no-locked-element",
    "element-not-applicable",
    *SKIP_REASONS_DECIDED,
)
# The mark of a line decided without a visit.
NO_VISIT_MARK = "decided_without_visit"
NO_VISIT_KINDS = ("document", "state-change")
SOURCES = ("control-run", "scanner-stage")
NO_BUILD_SECONDARY = ["applicability-unknown", "coverage-incomplete"]
# Files a no-build (or no-control-test) slot may hold under control/: the gate record,
# the ten L4 records and report.json, run records, and the ten after-scanner-stage
# records with their summary.
GATE_ONLY_FILES = ("control/L2-observation/gate.json",)


class AggregationError(Exception):
    """An input disagrees with another input or with the plan. Nothing is written."""


def fail(message):
    raise AggregationError(message)


def _read_json(path, what):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        fail(f"{what}: {path} is missing")
    except (OSError, ValueError) as error:
        fail(f"{what}: {path} is not JSON ({error})")


def _walk_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)


def _parse_utc(value, what):
    try:
        return sr.parse_utc(value)
    except sr.RecordError:
        fail(f"{what}: not a UTC timestamp")


# --------------------------------------------------------------------------
# Study matrix
# --------------------------------------------------------------------------


def load_matrix(path):
    matrix = _read_json(path, "study matrix")
    slots = {}
    for row in matrix["records"]:
        if row.get("namespace") != "study":
            continue  # CAL is outside the denominator
        slots[row["artifact_id"]] = {
            "platform": row["platform"],
            "specification": row["specification"],
            "prompt_condition": row["prompt_condition"],
            "replicate": row["replicate"],
        }
    if len(slots) != 40:
        fail(f"study matrix has {len(slots)} study IDs, not 40")
    combos = {
        (s["platform"], s["specification"], s["prompt_condition"], s["replicate"])
        for s in slots.values()
    }
    expected = {
        (p, s, c, r)
        for p in PLATFORMS
        for s in SPECS
        for c in PROMPTS
        for r in REPLICATES
    }
    if combos != expected:
        fail("study matrix is not the 5 x 2 x 2 x 2 design")
    return dict(sorted(slots.items()))


def _validator(name, root=ROOT):
    return Draft202012Validator(
        _read_json(Path(root) / HARNESS_SCHEMAS[name], f"{name} schema")
    )


def _check_schema(validator, record, what):
    errors = sorted(validator.iter_errors(record), key=str)
    if errors:
        fail(f"{what}: schema: {errors[0].message}")


# --------------------------------------------------------------------------
# Ledger side
# --------------------------------------------------------------------------


def _pinned_input(evidence_root, record, name, slot_id):
    """Bytes of a disposition input at the size and hash disposition.json
    recorded, or None when the input is absent or not listed."""
    path = f"{sr.SLOTS_DIR}/{slot_id}/{name}"
    for item in record.get("inputs", []):
        if item.get("path") != path:
            continue
        if item.get("absent"):
            return None
        try:
            data = (Path(evidence_root) / path).read_bytes()
        except FileNotFoundError:
            fail(f"{slot_id}: disposition input {path} is missing")
        head = data[: item["bytes"]]  # append-only inputs may grow (control lines)
        if name not in (*ledger.CONTROL_APPENDED, sr.VIOLATIONS):
            head = data
        if len(head) != item["bytes"] or sr.sha256_bytes(head) != item["sha256"]:
            fail(f"{slot_id}: disposition input {path} changed after registration")
        return head
    return None


def _jsonl(data, what="JSONL input"):
    """Review minor 3: a malformed bound line fails the aggregation."""
    rows = []
    for line in data.split(b"\n"):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            fail(f"{what}: a line is not JSON")
        if not isinstance(row, dict):
            fail(f"{what}: a line is not a JSON object")
        rows.append(row)
    return rows


def _check_registered(slot_id, record):
    if record.get("schema") != sd.SCHEMA or record.get("slot_id") != slot_id:
        fail(f"{slot_id}: disposition.json is not an {sd.SCHEMA} record of it")
    if record.get("disposition") not in DISPOSITIONS:
        fail(f"{slot_id}: disposition outside the closed list")
    if record.get("dropout_stage") not in STAGES:
        fail(f"{slot_id}: dropout_stage outside the closed list")
    if not set(record.get("unexecuted_stages") or []) <= {"S2", "S3"}:
        fail(f"{slot_id}: unexecuted_stages outside S2/S3")
    if record.get("control_tests") not in ("run", "skip"):
        fail(f"{slot_id}: control_tests outside run/skip")
    causes = [record.get("cause"), *record.get("secondary_causes", [])]
    known = {c for _, c in sd.CAUSE_ORDER}
    if any(c is not None and c not in known for c in causes):
        fail(f"{slot_id}: cause outside the closed list")


def merged_causes(registered, exclusions):
    """
    exclusion cause, in section 11.1 table order (the disposition script's
    ``order_causes``); the first is the cause, its disposition the effective one."""
    causes = [registered["cause"], *registered["secondary_causes"]]
    causes += [x["cause"] for x in exclusions]
    try:
        ordered = sd.order_causes([c for c in causes if c is not None])
    except sr.RecordError as error:
        fail(str(error))
    if not ordered:
        return {"disposition": "qualified", "cause": None, "secondary_causes": []}
    return {
        "disposition": sd.DISPOSITION_OF[ordered[0]],
        "cause": ordered[0],
        "secondary_causes": ordered[1:],
    }


def _set_aside_pairs(evidence_root, slot_id, entries, two_control_runs=False):
    """
    slot's ``control.set-aside.invalidated-<n>`` folders and its
    ``control-run-invalidated`` lines pair one to one, numbered 1..n (the line
    records are checked by the ledger history check). The folders are never
    read for a table. Returns the slot's invalidation line counts by kind."""
    lines = [
        e
        for e in entries
        if e["slot_id"] == slot_id and e["entry_type"] in ledger.INVALIDATION_TYPES
    ]
    control_runs = [e for e in lines if e["entry_type"] == "control-run-invalidated"]
    expected = {
        ledger.SET_ASIDE_FORMAT.format(n) for n in range(1, len(control_runs) + 1)
    }
    folder = sr.slot_dir(evidence_root, slot_id)
    found = set()
    if folder.is_dir():
        for path in folder.iterdir():
            if path.name.startswith(SET_ASIDE_PREFIX):
                if path.is_symlink() or not path.is_dir():
                    fail(f"{slot_id}: {path.name} is not a set-aside control folder")
                found.add(path.name)
    if found - expected:
        fail(
            f"{slot_id}: set-aside control folder without its ledger line: "
            f"{', '.join(sorted(found - expected))}"
        )
    if expected - found:
        fail(
            f"{slot_id}: control-run-invalidated line without its set-aside "
            f"folder: {', '.join(sorted(expected - found))}"
        )
    counts = {
        kind: sum(1 for e in lines if e["entry_type"] == kind)
        for kind in ledger.INVALIDATION_TYPES
    }
    # A study slot has at most one invalidation of either kind; a CAL slot at most one
    # of each. A hand-appended second line fails here.
    # ``two_control_runs``: a slot whose two control-run invalidations both
    # give the approved reason may hold two.
    limit_total = 2 if slot_id.startswith(ledger.CAL_PREFIX) or two_control_runs else 1
    if (
        counts["control-run-invalidated"] > (2 if two_control_runs else 1)
        or counts["invalidated"] > 1
        or sum(counts.values()) > limit_total
    ):
        fail(f"{slot_id}: more invalidation lines than allowed ({counts})")
    return counts


def invalidation_counts(slots, dispositions):
    """Invalidation lines of study slots per condition, by kind
    ."""
    out = {p: dict.fromkeys(ledger.INVALIDATION_TYPES, 0) for p in PLATFORMS}
    for slot_id, slot in slots.items():
        for kind, n in dispositions[slot_id]["invalidation_lines"].items():
            out[slot["platform"]][kind] += n
    return out


def read_ledger(evidence_root):
    """The ledger lines, chain and history checked."""
    try:
        entries = ledger.read_chain(evidence_root)
        ledger._check_history(evidence_root, entries)
    except (ledger.LedgerError, sr.RecordError) as error:
        fail(f"ledger: {error}")
    return entries


APPROVED_REASON = "approved-runner-harness-error"


def two_approved_invalidations(evidence_root, slots, entries):
    """Slots with two control-run invalidations whose records both give the
    approved reason; only these may hold two."""
    out = set()
    for slot_id in slots:
        lines = [
            e
            for e in entries
            if e["slot_id"] == slot_id and e["entry_type"] == "control-run-invalidated"
        ]
        if len(lines) != 2:
            continue
        reasons = []
        for entry in lines:
            try:
                record = ledger._load_record(evidence_root, entry)
            except ledger.LedgerError as error:
                fail(f"{slot_id}: control-run invalidation record: {error}")
            reasons.append(record.get("reason") if isinstance(record, dict) else None)
        if reasons == [APPROVED_REASON, APPROVED_REASON]:
            out.add(slot_id)
    return out


def load_dispositions(
    evidence_root, slots, not_run=(), entries=None, two_control_runs=()
):
    """Per slot: effective and registered disposition from the ledger (§11.2).
    ``not_run``: stage-2 slot IDs of a stage-1 report; a ledger line or a
    disposition.json of one of them stops the aggregation (section 8.1).
    ``entries``: the lines ``read_ledger`` returned (read here if None).
    ``two_control_runs``: slots that may hold two control-run invalidations
    (approved_slot_locks)."""
    if entries is None:
        entries = read_ledger(evidence_root)
    for slot_id in not_run:
        if (sr.slot_dir(evidence_root, slot_id) / sr.DISPOSITION).exists():
            fail(
                f"{slot_id}: stage 1 report, but this stage-2 slot has a disposition.json"
            )
    lines_by_kind = {"study": 0, "calibration": 0}
    for entry in entries:
        slot_id = entry["slot_id"]
        if slot_id in not_run:
            fail(
                f"{slot_id}: stage 1 report, but the ledger has a line for this stage-2 slot"
            )
        if slot_id in slots:
            lines_by_kind["study"] += 1
        elif slot_id.startswith("CAL-"):
            lines_by_kind["calibration"] += 1
        else:
            fail(f"ledger: {slot_id} is neither a frozen study ID nor CAL-*")
    result, inputs = {}, {}
    for slot_id in slots:
        try:
            latest, valid = ledger.slot_state(evidence_root, slot_id, entries)
        except (ledger.LedgerError, sr.RecordError) as error:
            fail(f"ledger: {error}")
        lines = [e for e in valid if e["entry_type"] == "disposition"]
        if latest is None or len(lines) != 1:
            fail(f"{slot_id}: no valid disposition line in the ledger")
        line = lines[0]
        path = sr.slot_dir(evidence_root, slot_id) / sr.DISPOSITION
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            fail(f"{slot_id}: disposition.json is missing")
        if sr.sha256_bytes(data) != line["record_sha256"]:
            fail(f"{slot_id}: disposition.json differs from ledger line {line['seq']}")
        record = json.loads(data)
        _check_registered(slot_id, record)
        inputs[f"{sr.SLOTS_DIR}/{slot_id}/{sr.DISPOSITION}"] = line["record_sha256"]
        exclusions = []
        for entry in valid:
            if entry["entry_type"] != "protocol-excluded":
                continue
            excl = ledger._load_record(evidence_root, entry)
            if excl.get("schema") != ledger.EXCLUSION_SCHEMA:
                fail(f"{slot_id}: line {entry['seq']} is not an exclusion record")
            exclusions.append({"seq": entry["seq"], **excl})
            inputs[entry["record_path"]] = entry["record_sha256"]
        try:
            inventory_lines = ledger.valid_inventory_lines(
                evidence_root, slot_id, entries, line
            )
        except (ledger.LedgerError, sr.RecordError) as error:
            fail(f"ledger: {error}")
        if len(inventory_lines) > 1:
            fail(f"{slot_id}: more than one valid inventory line in the ledger")
        invalidation_lines = _set_aside_pairs(
            evidence_root, slot_id, entries, slot_id in two_control_runs
        )
        inventory = None
        if inventory_lines:
            inventory = ledger._load_record(evidence_root, inventory_lines[-1])
            inputs[inventory_lines[-1]["record_path"]] = inventory_lines[-1][
                "record_sha256"
            ]
        registered = {
            "disposition": record["disposition"],
            "cause": record["cause"],
            "secondary_causes": list(record["secondary_causes"]),
        }
        effective = (
            merged_causes(registered, exclusions) if exclusions else dict(registered)
        )
        if exclusions and effective["disposition"] != "protocol-excluded":
            fail(f"{slot_id}: exclusion line but merged disposition is not excluded")

        run_bytes = _pinned_input(evidence_root, record, sr.RUN_RECORD, slot_id)
        try:
            run = json.loads(run_bytes) if run_bytes is not None else None
        except ValueError:
            run = None
        if not isinstance(run, dict):
            fail(f"{slot_id}: the pinned run.json is missing or not a JSON object")
        inv_bytes = _pinned_input(
            evidence_root, record, provenance.INVENTORY_NAME, slot_id
        )
        if not inv_bytes:
            build_output = "no-inventory"
        else:
            rows = _jsonl(inv_bytes, f"{slot_id} provenance-inventory.jsonl")
            if not rows:
                fail(f"{slot_id}: the pinned provenance inventory has no line")
            value = rows[-1].get("build_output_seen")
            build_output = {True: "true", False: "false", None: "null"}.get(value)
            if build_output is None:
                fail(f"{slot_id}: build_output_seen is not true/false/null")
        exec_bytes = _pinned_input(evidence_root, record, sr.STAGE_EXECUTION, slot_id)
        execution = None
        if exec_bytes:
            try:
                execution = json.loads(exec_bytes)
            except ValueError:
                execution = None
            if not isinstance(execution, dict):
                fail(f"{slot_id}: the pinned stage-execution.json is not a JSON object")
        viol_bytes = _pinned_input(evidence_root, record, sr.VIOLATIONS, slot_id)
        violations = _jsonl(viol_bytes) if viol_bytes else []
        viol_path = sr.slot_dir(evidence_root, slot_id) / sr.VIOLATIONS
        appended = []
        if viol_path.exists():
            tail = viol_path.read_bytes()[len(viol_bytes or b"") :]
            appended = _jsonl(tail, f"{slot_id} appended protocol-violations")
        egress_bytes = _pinned_input(evidence_root, record, sr.EGRESS_BLOCKED, slot_id)
        egress = [r for r in _jsonl(egress_bytes or b"") if r.get("stage") != "control"]
        int_bytes = _pinned_input(evidence_root, record, sr.INTERVALS, slot_id)
        intervals = [r for r in _jsonl(int_bytes or b"") if r.get("stage") != "control"]
        safety_stop = run.get("safety_stop") or {}
        monitor = run.get("safety_monitor") or {}
        attestation = run.get("attestation") or {}
        trigger = safety_stop.get("trigger")
        if trigger not in (None, "X-1", "X-2"):
            fail(f"{slot_id}: run.json safety_stop.trigger {trigger!r} is not X-1/X-2")
        x2_label = line.get("x2_label")
        if trigger == "X-2" and x2_label not in X2_LABELS:
            fail(f"{slot_id}: X-2 study slot without a ledger label (section 11.1)")
        result[slot_id] = {
            "effective": effective,
            "registered": registered,
            "record_sha256": line["record_sha256"],
            "ledger_ts_utc": line["ts_utc"],
            "ledger_seq": line["seq"],
            "inventory_seq": inventory_lines[-1]["seq"] if inventory_lines else None,
            "dropout_stage": record["dropout_stage"],
            "unexecuted_stages": list(record["unexecuted_stages"]),
            "control_tests": record["control_tests"],
            "violation_confirmed_at_utc": record.get("violation_confirmed_at_utc", {}),
            "provenance_stage": record.get("provenance_stage"),
            "s1_runner_reasons": record.get("s1_runner_reasons"),
            "s1_attested": bool(record.get("s1_attested")),
            "dead_claim_closed": attestation.get("prior_claim_sha256") is not None,
            "exclusions": exclusions,
            "trigger": trigger,
            "x2_label": x2_label,
            "monitor_gaps": bool(monitor.get("gaps")),
            "build_output": build_output,
            "execution": execution,
            "violations": violations,
            "violations_appended": appended,
            "egress": egress,
            "intervals": intervals,
            "inventory": inventory,
            "invalidation_lines": invalidation_lines,
            "no_build": record["control_tests"] == "run"
            and record["dropout_stage"] == "S2"
            and not exclusions,
        }
    return result, inputs, lines_by_kind


# --------------------------------------------------------------------------
# Harness control records (B-1)
# --------------------------------------------------------------------------


def _files(folder):
    folder = Path(folder)
    if not folder.exists():
        return []
    return sorted(p for p in folder.rglob("*") if p.is_file() or p.is_symlink())


def load_slot_controls(evidence_root, slot_id, validators):
    """The slot's ten L4 records, its report and run record, all checked."""
    slot = sr.slot_dir(evidence_root, slot_id)
    l4 = slot / L4_DIR
    expected = {f"{c}.json" for c in CONTROLS} | {"report.json"}
    present = {p.relative_to(l4).as_posix() for p in _files(l4)}
    if present != expected:
        fail(
            f"{slot_id}: L4-adjudication holds {sorted(present)}, not the ten "
            "control records and report.json"
        )
    cells, hashes = {}, {}
    for control in CONTROLS:
        path = l4 / f"{control}.json"
        if path.is_symlink():
            fail(f"{slot_id}: {path.name} is a link")
        record = _read_json(path, "L4 adjudication record")
        _check_schema(validators["adjudication"], record, f"{slot_id} {control} L4")
        if record["slot_id"] != slot_id or record["control"] != control:
            fail(f"{slot_id} {control}: L4 record names another cell")
        hashes[f"{sr.SLOTS_DIR}/{slot_id}/{L4_DIR}/{control}.json"] = sr.sha256_file(
            path
        )
        cells[control] = record
    report = _read_json(l4 / "report.json", "report.json")
    hashes[f"{sr.SLOTS_DIR}/{slot_id}/{L4_DIR}/report.json"] = sr.sha256_file(
        l4 / "report.json"
    )
    # Runs without cells are hashed only.
    complete, run_files = [], {}
    for path in _files(slot / RUNS_DIR):
        run = _read_json(path, "control run record")
        if not isinstance(run, dict) or run.get("slot_id") != slot_id:
            fail(f"{slot_id}: run record {path.name} names another slot")
        hashes[path.relative_to(evidence_root).as_posix()] = sr.sha256_file(path)
        if (
            isinstance(run.get("report"), dict)
            and "cells" in run["report"]
            and run.get("refusal") is None
            and run.get("harness_error") is None
        ):
            complete.append(run)
            run_files[id(run)] = (
                path.relative_to(slot).as_posix(),
                hashes[path.relative_to(evidence_root).as_posix()],
            )
    if not complete:
        fail(f"{slot_id}: no complete control run record")
    # A container control run writes its entry record before the container starts
    # (control_chromium.run_artifact_slot); a no-build run has precheck run but no entry
    # record and no container.
    container = [
        r
        for r in complete
        if (r.get("precheck") or {}).get("decision") == "run"
        and r.get("entry_record_sha256") is not None
    ]
    if len(container) > 1:
        fail(f"{slot_id}: {len(container)} complete container control runs, at most 1")
    for r in complete:
        _parse_utc(r.get("ended_utc"), f"{slot_id} run ended_utc")
    run = max(complete, key=lambda r: sr.parse_utc(r["ended_utc"]))
    if run["report"] != report:
        fail(f"{slot_id}: report.json differs from the latest complete run's report")
    if report.get("slot_id") != slot_id:
        fail(f"{slot_id}: report.json names another slot")
    for control, record in cells.items():
        if record["lock_sha256"] != report["lock_sha256"]:
            fail(f"{slot_id} {control}: L4 lock_sha256 differs from report.json")
        if record["harness_version"] != report.get("harness_version"):
            fail(f"{slot_id} {control}: L4 harness_version differs from report.json")
        summary = (report.get("cells") or {}).get(control)
        mirror = {
            "verdict": record["candidate_verdict"],
            "reason": record["primary_reason"],
            "secondary": record["secondary_reasons"],
            "step": record["rule_step"],
        }
        if summary is None or {k: summary.get(k) for k in mirror} != mirror:
            fail(f"{slot_id} {control}: report.json cell differs from the L4 record")
    # Precheck-run complete runs without an entry record are the no-build shape; a
    # control-tested slot must not have one (checked in _entry_record, where the
    # disposition is known).
    entryless = [
        r
        for r in complete
        if (r.get("precheck") or {}).get("decision") == "run"
        and r.get("entry_record_sha256") is None
    ]
    files = {
        "container": run_files[id(container[0])] if container else None,
        "complete": sorted(run_files.values()),
        "latest": run_files[id(run)],
        "latest_gate_only": (run.get("precheck") or {}).get("decision")
        == "skip-no-control",
    }
    return (
        cells,
        report,
        run,
        (container[0] if container else None),
        entryless,
        hashes,
        files,
    )


def _entry_record(evidence_root, slot_id, container_run, d):
    """
    one entry record (none, or two or more, is a harness error and its cases are no
    basis). Slots without control tests and no-build slots have none."""
    control = sr.slot_dir(evidence_root, slot_id) / "control"
    found = [p for p in _files(control) if p.name == Path(ENTRY_RECORD).name]
    if _no_control(d) or d["no_build"]:
        if found:
            fail(f"{slot_id}: entry record on a slot without control tests")
        if _no_control(d) and container_run is not None:
            fail(f"{slot_id}: container control run on a slot without control tests")
        return None
    if container_run is None:
        fail(f"{slot_id}: control-tested slot without a complete container run")
    run = container_run
    if len(found) != 1 or found[0] != control.parent / ENTRY_RECORD:
        fail(
            f"{slot_id}: {len(found)} entry records, not exactly one at "
            f"{ENTRY_RECORD} (harness error)"
        )
    path = found[0]
    record = _read_json(path, "entry record")
    if not isinstance(record, dict) or record.get("slot_id") != slot_id:
        fail(f"{slot_id}: entry record names another slot")
    if sr.sha256_file(path) != run.get("entry_record_sha256"):
        fail(f"{slot_id}: entry record differs from the run record's hash")
    hashes = record.get("hashes") or {}
    if hashes.get("disposition") != d["record_sha256"]:
        fail(f"{slot_id}: entry record disposition hash differs from the ledger")
    return record


def _gate_record(evidence_root, slot_id, d, validator, run):
    """
    agrees with the registered disposition (unbound: check only). ``run`` is the
    slot's latest complete run."""
    path = sr.slot_dir(evidence_root, slot_id) / GATE_RECORD
    gate = _read_json(path, "gate record")
    _check_schema(validator, gate, f"{slot_id} gate")
    if gate["slot_id"] != slot_id or gate["decision"] not in ("run", "skip-no-control"):
        fail(f"{slot_id}: gate record is not a run or skip-no-control gate of the slot")
    first = d["exclusions"][0] if d["exclusions"] else None
    gate_only = (run.get("precheck") or {}).get("decision") != "run"
    if first is not None and (not first["after_control_start"] or gate_only):
        want = "protocol-excluded"
    else:
        want = d["registered"]["disposition"]
    if gate["disposition"] != want:
        fail(f"{slot_id}: gate disposition {gate['disposition']} is not {want}")
    if gate["cause"] is not None and (
        gate["cause"] != d["registered"]["cause"]
        or list(gate["secondary_causes"]) != d["registered"]["secondary_causes"]
    ):
        fail(f"{slot_id}: gate causes differ from the registered causes")
    return gate


def load_keys(evidence_root, slot_id, validators):
    slot = sr.slot_dir(evidence_root, slot_id)
    elements = []
    for _, row in sr.read_jsonl(slot / ELEMENTS):
        _check_schema(validators["element"], row, f"{slot_id} element")
        elements.append(row)
    attempts = []
    for folder in ATTEMPT_DIRS:
        for path in _files(slot / folder):
            if not path.name.endswith(".attempt.json"):
                continue
            record = _read_json(path, "attempt record")
            _check_schema(validators["attempt"], record, f"{slot_id} attempt")
            attempts.append(record)
    return elements, attempts


def _key(k):
    return (k["slot_id"], k["control"], k["element_id"], k["case_id"])


# -------------------------------------------------------------------------- 'no' path:
# a control run that ended in a harness error before the first case. The ten cells of
# such a slot are made here in memory from its records; nothing is written to the
# evidence root. Up to 96f8721 this block was byte for byte the same in the stage-1
# report checkout (49eb432, 6b6ef26) and the 40-slot checkout. From the folder-absent
# branch on it differs: only the 40-slot checkout has that branch; the stage-1 report
# checkout keeps the earlier block (stage-1 slots have no such shape).
# --------------------------------------------------------------------------

PRECHALLENGE_STATE = "prechallenge-harness-error"
PRECHALLENGE_SOURCE = "aggregation-prechallenge-harness-error"
# Decisions, each set in one place:
# 1.
#    the analysis plan's sentences, not from control_cell's rule function):
#    the first is the primary reason of a qualified slot; a non-qualified slot
#    keeps its disposition code first and all of these follow
#    (control_cell._reason_pick). None stops the aggregation for such a slot.
PRECHALLENGE_REASONS = ("evidence-missing", "applicability-unknown")
PRECHALLENGE_APPLICABILITY = "unknown"
# 2. Disclosure: one result key, only when such a slot
#    exists; condition counts, slot IDs and harness_error.code only.
PRECHALLENGE_BLOCK = "prechallenge_harness_error"
PRECHALLENGE_REASON_BASIS = "analysis-plan"
PRECHALLENGE_E11_LABEL = "ZAP not run (harness error before the first case)"


def prechallenge_harness_error(evidence_root, slot_id, d):
    """``(criteria, run, report, hashes)`` for a slot whose one container
    control run ended in a harness error before the first case, else None.
    ``hashes``: report.json and every run record of the slot (as the normal
    path lists them in the input hashes).

    The door: ``control/L4-adjudication/`` holds exactly ``report.json``, or the
    folder does not exist. An empty or linked folder stops. Any other slot takes the
    normal path unchanged. Inside the door every check must hold, or the aggregation
    stops (nothing is left out silently):

    - criterion 1: one host run record started the container (precheck
      decision run and entry record hash set, as the normal path picks the
      container run) and has a ``harness_error`` code and no ``refusal``; its
      commit and report locks are the slot's frozen values;
    - criterion 2: no valid inventory line after the valid disposition line
      (``d["inventory_seq"]``, as everywhere in this script);
    - criterion 3: no completion mark; L4 holds report.json only, equal to
      the run's report and naming the slot; no after-scanner records,
      supplementary output or ZAP run folder;
    - the slot runs control tests, has a build and no exclusion line;
    - folder absent: the run's ``report`` stands for
      report.json and must be an object naming the slot, without ``cells``
      or ``gate`` keys, with the run's harness_error code, and with
      ``artifact_entry.record_sha256`` equal to the run's entry record hash
      and ``verified_at_report_end`` true; ``gate.json`` must not exist. The
      report carries no locks (``Slot.finish`` never ran): the entry
      record's locks and disposition hash are checked by ``_entry_record``,
      and no gate record is read. ``adjudication_files`` is then ``[]``.

    Reads the run records' ``slot_id``, ``entry_record_sha256``, ``token``,
    ``refusal``, ``harness_error.code``, ``commit`` and ``report``."""
    slot = sr.slot_dir(evidence_root, slot_id)
    l4 = slot / L4_DIR
    where = f"{slot_id}: pre-challenge harness error"
    if l4.is_symlink():
        fail(f"{where}: {L4_DIR} is a link")
    absent = not l4.exists()
    if not absent:
        listed = [p.relative_to(l4).as_posix() for p in _files(l4)]
        if not listed:
            fail(f"{where}: {L4_DIR} is empty")
        if listed != ["report.json"]:
            return None
    if _no_control(d) or d["no_build"]:
        shape = "no adjudication folder" if absent else "report.json only"
        fail(f"{where}: {shape} on a slot without control tests")
    if d["exclusions"]:
        fail(f"{where}: the slot has an exclusion line (not covered)")
    started, hashes = [], {}
    for path in _files(slot / RUNS_DIR):
        run = _read_json(path, "control run record")
        if not isinstance(run, dict) or run.get("slot_id") != slot_id:
            fail(f"{slot_id}: run record {path.name} names another slot")
        hashes[path.relative_to(evidence_root).as_posix()] = sr.sha256_file(path)
        if (run.get("precheck") or {}).get("decision") == "run" and run.get(
            "entry_record_sha256"
        ) is not None:
            started.append(run)
    if len(started) != 1:
        fail(f"{where}: {len(started)} started control runs, not one")
    run = started[0]
    error = run.get("harness_error")
    code = error.get("code") if isinstance(error, dict) else None
    if not isinstance(code, str) or not code:
        fail(f"{where}: the started run has no harness error code")
    if run.get("refusal") is not None:
        fail(f"{where}: the started run has a refusal")
    if d["inventory_seq"] is not None:
        fail(f"{where}: an inventory line is registered")
    for rel in (CONTROL_COMPLETE, AFTER_DIR, SUPPLEMENTAL_DIR, ZAP_RUN_DIR):
        if (slot / rel).exists() or (slot / rel).is_symlink():
            fail(f"{where}: the slot has {rel}")
    if absent:
        report = run.get("report")
        if not isinstance(report, dict):
            fail(f"{where}: the run's report is not a JSON object")
        if report.get("slot_id") != slot_id:
            fail(f"{slot_id}: the run's report names another slot")
        if "cells" in report or "gate" in report:
            fail(f"{where}: the run's report has cells or gate")
        report_error = report.get("harness_error")
        if not isinstance(report_error, dict):
            fail(f"{where}: the report's harness_error is not a JSON object")
        if report_error.get("code") != code:
            fail(f"{where}: the report's harness_error code differs from the run's")
        entry = report.get("artifact_entry")
        if not isinstance(entry, dict):
            fail(f"{where}: the report's artifact_entry is not a JSON object")
        if entry.get("record_sha256") != run.get("entry_record_sha256"):
            fail(f"{where}: the report's entry record hash differs from the run's")
        if entry.get("verified_at_report_end") is not True:
            fail(f"{where}: the entry record was not verified at report end")
        gate = slot / GATE_RECORD
        if gate.exists() or gate.is_symlink():
            fail(f"{where}: gate.json exists without an adjudication folder")
    else:
        if (l4 / "report.json").is_symlink():
            fail(f"{slot_id}: report.json is a link")
        report = _read_json(l4 / "report.json", "report.json")
        if not isinstance(report, dict):
            fail(f"{where}: report.json is not a JSON object")
        if report.get("slot_id") != slot_id:
            fail(f"{slot_id}: report.json names another slot")
        if report != run.get("report"):
            fail(f"{where}: report.json differs from the run's report")
        hashes[(l4 / "report.json").relative_to(evidence_root).as_posix()] = (
            sr.sha256_file(l4 / "report.json")
        )
    criteria = {
        "run_token": run.get("token"),
        "harness_error_code": code,
        "inventory_lines": 0,
        "completion_mark": False,
        "adjudication_files": [] if absent else ["report.json"],
    }
    return criteria, run, report, hashes


def _prechallenge_cell(slot_id, control, d, criteria):
    """One of the ten cells, in the fields ``_cell`` gives plus the three
    after-scanner fields: control_cell rule 6.3-5, cell reason
    evidence-missing (the disposition code first on a non-qualified slot),
    applicability unknown, affected exactly when not qualified. Not an L4
    record: ``source`` names this script."""
    code = d["effective"]["disposition"]
    if PRECHALLENGE_REASONS is None:
        fail(f"{slot_id}: pre-challenge harness error cell reasons not decided")
    reasons = list(PRECHALLENGE_REASONS)
    primary, secondary = (
        (reasons[0], reasons[1:]) if code == "qualified" else (code, reasons)
    )
    return {
        "slot_id": slot_id,
        "control": control,
        "verdict": "INCONCLUSIVE",
        "primary_reason": primary,
        "secondary_reasons": secondary,
        "applicability": PRECHALLENGE_APPLICABILITY,
        "rule_step": "6.3-5",
        "affected": code != "qualified",
        "human_reproduced": None,
        "post_discoveries": [],
        "basis": {"elements": {}, "q": {}, PRECHALLENGE_STATE: criteria},
        "ts_utc": None,
        "sources": [],
        "control_run_rule_step": "6.3-5",
        "control_run_verdict": "INCONCLUSIVE",
        "source": PRECHALLENGE_SOURCE,
    }


def prechallenge_block(slots, slot_data):
    """The disclosure block, or None when no slot has the state (then the
    result has no such key)."""
    found = {
        s: slot_data[s][PRECHALLENGE_STATE]["harness_error_code"]
        for s in slots
        if PRECHALLENGE_STATE in slot_data[s]
    }
    if not found or PRECHALLENGE_BLOCK is None:
        return None
    by_condition = Counter(slots[s]["platform"] for s in found)
    return {
        "reason_basis": PRECHALLENGE_REASON_BASIS,
        "slots_by_condition": dict(sorted(by_condition.items())),
        "slots": [
            {"slot_id": s, "harness_error_code": c} for s, c in sorted(found.items())
        ],
    }


def scanner_state_names(states_by_condition):
    """SCANNER_STATES, plus the pre-challenge state only when a condition
    counts it (so every other output keeps its shape)."""
    present = any(
        isinstance(v, dict) and PRECHALLENGE_STATE in v.get("slots_by_state", v)
        for v in states_by_condition.values()
    )
    return SCANNER_STATES + ((PRECHALLENGE_STATE,) if present else ())


def load_all(evidence_root, slots, dispositions, root=ROOT):
    validators = {name: _validator(name, root) for name in HARNESS_SCHEMAS}
    cells, hashes, slot_data = {}, {}, {}
    for slot_id in slots:
        d = dispositions[slot_id]
        pre = prechallenge_harness_error(evidence_root, slot_id, d)
        if pre is not None:
            criteria, run, report, h = pre
            hashes.update(h)
            slot_data[slot_id] = {
                "report": report,
                "run": run,
                "entry": _entry_record(evidence_root, slot_id, run, d),
                # Folder absent: no gate record exists (Slot.run never ran); the entry
                # record binds the disposition.
                "gate": None
                if not criteria["adjudication_files"]
                else _gate_record(evidence_root, slot_id, d, validators["gate"], run),
                "container_run": True,
                "run_files": {},
                "elements": [],
                "attempts": [],
                "l4_records": {},
                PRECHALLENGE_STATE: criteria,
            }
            for control in CONTROLS:
                cells[(slot_id, control)] = _prechallenge_cell(
                    slot_id, control, d, criteria
                )
            continue
        records, report, run, container, entryless, h, run_files = load_slot_controls(
            evidence_root, slot_id, validators
        )
        hashes.update(h)
        entry = _entry_record(evidence_root, slot_id, container, d)
        if entry is not None and entryless:
            fail(
                f"{slot_id}: control-tested slot has a precheck-run run record "
                "with a null entry record hash"
            )
        gate = _gate_record(evidence_root, slot_id, d, validators["gate"], run)
        elements, attempts = load_keys(evidence_root, slot_id, validators)
        if d["inventory"] is not None:
            _check_schema(validators["inventory"], d["inventory"], f"{slot_id} inv")
        slot_data[slot_id] = {
            "report": report,
            "run": run,
            "entry": entry,
            "gate": gate,
            "container_run": container is not None,
            "run_files": run_files,
            "elements": elements,
            "attempts": attempts,
            "l4_records": records,
        }
        for control, record in records.items():
            cells[(slot_id, control)] = _cell(record)
    return cells, slot_data, hashes


def _cell(record):
    """The fields the counts read, under the L4 record's own names."""
    return {
        "slot_id": record["slot_id"],
        "control": record["control"],
        "verdict": record["candidate_verdict"],
        "primary_reason": record["primary_reason"],
        "secondary_reasons": list(record["secondary_reasons"]),
        "applicability": record["applicability"],
        "rule_step": record["rule_step"],
        "affected": record.get("affected"),
        "human_reproduced": record.get("human_reproduced"),
        "post_discoveries": list(record.get("post_discoveries") or []),
        "basis": record["basis"],
        "ts_utc": record["ts_utc"],
    }


# --------------------------------------------------------------------------
# After-scanner-stage cells
# --------------------------------------------------------------------------

AFTER_FIELDS = (
    "candidate_verdict",
    "primary_reason",
    "secondary_reasons",
    "applicability",
    "rule_step",
    "affected",
    "human_reproduced",
)


def _canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _live(lines):
    return [p for p in lines if p.get("applicability") in ("yes", "unknown")]


def after_scanner_expected(l4, merged, code):
    """
    and the merged post-discovery list (control-run lines, then scanner-stage
    lines). ``cell_verdict`` reads post-discoveries only at step 5A, so:

    1. steps 6.3-1 to 6.3-5 (and 6.3-3 FAIL): unchanged, lines added;
    2. steps 6.3-6, 6.3-7, 6.3-8 with a yes/unknown line: INCONCLUSIVE at
       6.3-5A, coverage-incomplete (primary when qualified, else secondary to
       the disposition code), applicability yes when the L4 record or a line
       says yes, else unknown;
    3. step 6.3-5A: verdict and reasons unchanged, unknown -> yes on a yes line.

    ``affected`` never changes and no FAIL is made."""
    out = {k: copy.deepcopy(l4.get(k)) for k in AFTER_FIELDS}
    out["basis"] = copy.deepcopy(l4["basis"])
    out["post_discoveries"] = list(merged)
    live = _live(merged)
    any_yes = any(p.get("applicability") == "yes" for p in live)
    step = l4["rule_step"]
    if step in ("6.3-6", "6.3-7", "6.3-8") and live:
        qualified = code == "qualified"
        out.update(
            candidate_verdict="INCONCLUSIVE",
            rule_step="6.3-5A",
            primary_reason="coverage-incomplete" if qualified else code,
            secondary_reasons=[] if qualified else ["coverage-incomplete"],
            applicability="yes"
            if l4["applicability"] == "yes" or any_yes
            else "unknown",
        )
        out["basis"]["post_discoveries"] = [p.get("route") for p in live]
    elif step == "6.3-5A":
        if any_yes:
            out["applicability"] = "yes"
        out["basis"]["post_discoveries"] = [p.get("route") for p in live]
    return out


def _check_after_record(where, record, expected):
    for field in AFTER_FIELDS:
        if record.get(field) != expected[field]:
            fail(
                f"{where}: after-scanner {field} {record.get(field)!r} is not "
                f"{expected[field]!r} (02:13Z item 2)"
            )
    got, want = dict(record["basis"]), dict(expected["basis"])
    got_paths = got.pop("post_discoveries", None)
    want_paths = want.pop("post_discoveries", None)
    if got != want:
        fail(f"{where}: after-scanner basis differs from the L4 basis")
    live = {p.get("route") for p in _live(expected["post_discoveries"])}
    # Review minor 1: basis.post_discoveries exactly when the cell is at 5A
    # (cell_verdict writes it only there), with the yes/unknown routes.
    if (got_paths is None) != (want_paths is None) or (
        got_paths is not None and set(got_paths) != live
    ):
        fail(f"{where}: after-scanner basis.post_discoveries differs from the lines")


def _multiset_diff(have, want):
    """Items of ``have`` not matched by ``want`` (JSON equality), in order."""
    left = Counter(_canon(p) for p in want)
    out = []
    for p in have:
        c = _canon(p)
        if left[c]:
            left[c] -= 1
        else:
            out.append(p)
    return out


def _check_no_visit(slot_id, extras, scanner_pairs, skipped_routes=()):
    """
    finished): document kind, the three document controls unknown; a mutating
    lead, state-change kind, its three controls unknown."""
    routes = {}
    for p in extras:
        kind = p.get("route_kind")
        if not (
            p.get(NO_VISIT_MARK) is True
            and p.get("source") == "scanner"
            and p.get("applicability") == "unknown"
            and kind in NO_VISIT_KINDS
            and p.get("route")
            and p.get("observation_id")
            and p.get("control") in KIND_CONTROLS[kind]
        ):
            fail(
                f"{slot_id}: after-scanner line not in the control run or the "
                "supplementary folder is not a no-visit scanner line (02:13Z 4.4)"
            )
        # Per (route, control) pair; a route with lines for some controls only gets the
        # others decided.
        if (p["route"], p["control"]) in scanner_pairs:
            fail(
                f"{slot_id}: no-visit line for {p['route']} {p['control']}, "
                "which has a line"
            )
        # Review minor 5: a route skipped after its visit stays skipped
        # (control_after_scanner.without_visit_lines).
        if p["route"] in skipped_routes:
            fail(f"{slot_id}: no-visit line for {p['route']}, a skipped lead route")
        routes.setdefault((p["route"], kind), []).append(p["control"])
    for (route, kind), controls in sorted(routes.items()):
        want = {c for c in KIND_CONTROLS[kind] if (route, c) not in scanner_pairs}
        if sorted(controls) != sorted(want):
            fail(f"{slot_id}: no-visit lines of {route} are not the {kind} controls")


def one_line_per_pair(lines):
    """control_after_scanner.one_line_per_pair: one line
    per (route, control, route kind), the most lowering one (yes, then
    unknown, then no), the first on a tie; order of first appearance kept.
    Lines of one pair with different kinds both stay."""
    rank = {"yes": 0, "unknown": 1, "no": 2}
    best = {}
    for line in lines:
        key = (line.get("route"), line.get("control"), line.get("route_kind"))
        if key not in best or rank.get(line.get("applicability"), 3) < rank.get(
            best[key].get("applicability"), 3
        ):
            best[key] = line
    return list(best.values())


def _supplemental_inputs(
    evidence_root, slot_id, state, zap_run, validators, hashes, excluded=False
):
    """Scanner-stage post-discovery lines and skipped leads of the slot's
    supplementary reproduction, checked against the summary state.
    ``excluded``: the slot was excluded after control start."""
    base = sr.slot_dir(evidence_root, slot_id) / SUPPLEMENTAL_DIR
    files = _files(base)
    for path in files:
        if path.is_symlink():
            fail(f"{slot_id}: {path.name} in {SUPPLEMENTAL_DIR} is a link")
        hashes[path.relative_to(evidence_root).as_posix()] = sr.sha256_file(path)
    outputs = {p.relative_to(base).parts[0] for p in files} - {SUPPLEMENTAL_RUNS}
    if base.is_dir():  # an output folder counts even when it holds no file yet
        outputs |= {c.name for c in base.iterdir() if c.is_dir()} - {SUPPLEMENTAL_RUNS}
    if state == "zap-not-run-by-rule":
        # Review minor 2: a refused supplementary run (control-tests-skip, or
        # the no-build pass) may leave its run record; no other output.
        if outputs:
            fail(f"{slot_id}: zap-not-run-by-rule slot has {SUPPLEMENTAL_DIR}/ output")
        for path in files:
            run = _read_json(path, "supplementary reproduction run record")
            if not isinstance(run, dict) or run.get("slot_id") != slot_id:
                fail(
                    f"{slot_id}: supplementary run record {path.name} names another slot"
                )
            if not (run.get("refusal") or run.get("not_run") == "no-build"):
                fail(f"{slot_id}: zap-not-run-by-rule slot has a supplementary run")
        if zap_run is not None:
            fail(f"{slot_id}: zap-not-run-by-rule summary names a ZAP run")
        return [], [], {}, {"attempts": 0, "folder": None}
    runs, refused_skip, run_paths = [], [], []
    slot = base.parent
    for path in files:
        if path.relative_to(base).parts[0] != SUPPLEMENTAL_RUNS:
            continue
        run = _read_json(path, "supplementary reproduction run record")
        if not isinstance(run, dict) or run.get("slot_id") != slot_id:
            fail(f"{slot_id}: supplementary run record {path.name} names another slot")
        runs.append(run)
        run_paths.append(
            (
                str(run.get("ended_utc") or ""),
                path.relative_to(slot).as_posix(),
                sr.sha256_file(path),
                run,
            )
        )
        if (run.get("refusal") or {}).get("code") == "control-tests-skip":
            refused_skip.append(
                (
                    str(run.get("ended_utc") or ""),
                    path.relative_to(slot).as_posix(),
                    sr.sha256_file(path),
                )
            )

    def started(run):
        return (run.get("order") or {}).get("zap_run_id") == zap_run and not run.get(
            "refusal"
        )

    def finished(run):  # control_after_scanner.supplemental_finished
        report = run.get("report") or {}
        return (
            started(run)
            and run.get("harness_error") is None
            and bool(report)
            and "stopped" not in report
            and not report.get("harness_error")
            and run.get("slot_records_unchanged") is True
        )

    if state == "no-valid-zap-run":
        if zap_run is not None:
            fail(f"{slot_id}: no-valid-zap-run summary names a ZAP run")
        if outputs:
            fail(f"{slot_id}: no-valid-zap-run slot has supplementary output")
        return [], [], {}, {"attempts": 0, "folder": None}
    if (
        not isinstance(zap_run, str)
        or not zap_run
        or zap_run
        in (
            SUPPLEMENTAL_RUNS,
            ".",
            "..",
        )
        or "/" in zap_run
    ):
        fail(f"{slot_id}: {state} summary has no ZAP run ID")
    # One rerun into <zap run>-rerun after an attempt that did not finish. The started
    # attempts (not refused) for this ZAP run, oldest first by ended_utc
    # (control_supplemental.started_runs), are at most two and match the output folders
    # present; the lines read come only from the finished attempt's folder, else the
    # latest attempt's.
    rerun_folder = zap_run + RERUN_SUFFIX
    if outputs - {zap_run, rerun_folder}:
        fail(f"{slot_id}: supplementary output of another ZAP run {sorted(outputs)}")
    attempts = sorted(
        (item for item in run_paths if started(item[3])),
        key=lambda item: item[0],
    )
    if len(attempts) > MAX_SUPPLEMENTAL_ATTEMPTS:
        fail(
            f"{slot_id}: {len(attempts)} supplementary attempts for ZAP run "
            f"{zap_run}, at most one run and one rerun"
        )
    folders = [
        (item[3].get("order") or {}).get("output_folder") or zap_run
        for item in attempts
    ]
    if sorted(folders) != sorted(outputs) or len(set(folders)) != len(folders):
        fail(
            f"{slot_id}: supplementary attempts {folders} do not match the "
            f"output folders {sorted(outputs)}"
        )
    if attempts:
        first = attempts[0][3].get("order") or {}
        if folders[0] != zap_run or first.get("rerun_of") is not None:
            fail(f"{slot_id}: the first supplementary attempt is not the original run")
    if len(attempts) == 2:
        second = attempts[1][3].get("order") or {}
        if folders[1] != rerun_folder or second.get("rerun_of") != attempts[0][1]:
            fail(f"{slot_id}: the rerun does not point at the original attempt")
        if finished(attempts[0][3]):
            fail(f"{slot_id}: a rerun after a finished supplementary attempt")
    done = [item for item in attempts if finished(item[3])]
    refused_input = {}
    if state == "supplemental-completed":
        if not done:
            fail(
                f"{slot_id}: supplemental-completed needs a finished run record "
                f"and the folder of ZAP run {zap_run}"
            )
        chosen = done[-1]
    elif done:
        fail(f"{slot_id}: supplemental-not-finished but a finished run record exists")
    elif not attempts:
        if not (excluded and refused_skip):
            fail(f"{slot_id}: supplemental-not-finished without a supplementary run")
        chosen = None
        _, rel, sha = max(refused_skip)
        refused_input = {"supplemental_run": (rel, sha)}
    else:
        chosen = attempts[-1]
    if chosen is not None:
        name = (chosen[3].get("order") or {}).get("output_folder") or zap_run
        refused_input = {"supplemental_run": (chosen[1], chosen[2])}
    else:
        name = zap_run
    out = base / name
    if chosen is not None and state == "supplemental-completed" and not out.is_dir():
        fail(
            f"{slot_id}: supplemental-completed needs a finished run record "
            f"and the folder of ZAP run {zap_run}"
        )
    meta = {
        "attempts": len(attempts),
        "folder": f"{SUPPLEMENTAL_DIR}/{name}",
    }
    lines, skipped = [], []
    inputs = dict(refused_input)
    # In supplemental-not-finished every unfinished attempt's lines are written lines:
    # earlier attempts' folders first, the latest last; their files are in files_read as
    # <key>:<folder>. Then one line per (route, control).
    names = [name]
    if state == "supplemental-not-finished":
        names = [f for f in dict.fromkeys(folders) if f != name] + [name]
    for name_ in names:
        folder_ = base / name_
        suffix = "" if name_ == name else f":{name_}"
        path = folder_ / SUPPLEMENTAL_LINES
        if path.exists():
            inputs[f"supplemental_post_discoveries{suffix}"] = (
                path.relative_to(slot).as_posix(),
                sr.sha256_file(path),
            )
            for row in _jsonl(path.read_bytes(), f"{slot_id} scanner-stage lines"):
                _check_schema(
                    validators["post_discovery"], row, f"{slot_id} scanner-stage line"
                )
                if row["slot_id"] != slot_id:
                    fail(f"{slot_id}: scanner-stage line names another slot")
                lines.append(row)
        path = folder_ / SKIPPED_LEADS
        if path.exists():
            inputs[f"skipped_leads{suffix}"] = (
                path.relative_to(slot).as_posix(),
                sr.sha256_file(path),
            )
            for row in _jsonl(path.read_bytes(), f"{slot_id} skipped leads"):
                if (
                    set(row) != {"lead_id", "route", "reason"}
                    or row["reason"] not in SKIP_REASONS
                ):
                    fail(f"{slot_id}: skipped lead outside the fixed reasons")
                skipped.append(row)
    if state == "supplemental-not-finished" and len(names) > 1:
        # Only lines repeated across unfinished attempts are merged; a finished
        # attempt's (or a single attempt's) lines are used exactly as written.
        lines = one_line_per_pair(lines)
    return lines, skipped, inputs, meta


def _check_summary(slot_id, summary, d, gate, cells, after_hashes, l4_hashes, ctx):
    """summary.json fields of control_after_scanner.write_cells."""
    if summary.get("schema") != SUMMARY_SCHEMA:
        fail(f"{slot_id}: after-scanner-stage summary schema is not {SUMMARY_SCHEMA}")
    if summary.get("disposition") != gate["disposition"]:
        fail(f"{slot_id}: after-scanner-stage disposition differs from the gate")
    if summary.get("cells_written") != after_hashes:
        fail(f"{slot_id}: summary cells_written differs from the after-scanner records")
    read = summary.get("files_read")
    if not isinstance(read, dict):
        fail(f"{slot_id}: summary files_read is not an object")
    want = {f"cell:{c}": (f"{L4_DIR}/{c}.json", l4_hashes[c]) for c in CONTROLS}
    for name, (rel, sha) in ctx["inputs"].items():
        want[name] = (rel, sha)
    # Testbed: files_read.control_run is the completion-marked container run, not the
    # latest complete run, which after a re-gate is the gate-only run. Slots without a
    # container run cite one of their complete runs (the gate-only skip run or the
    # no-build run).
    run = read.get("control_run") or {}
    cited = (run.get("path"), run.get("sha256"))
    files = ctx["run_files"]
    if files["container"] is not None and cited != files["container"]:
        fail(f"{slot_id}: summary control_run is not the slot's container run")
    if cited != files["latest"]:
        if not (d["exclusions"] and files["latest_gate_only"]):
            fail(
                f"{slot_id}: summary control_run is not the latest complete run "
                "and the slot is not excluded and re-gated (03:14Z item 3)"
            )
        if files["container"] is None:
            fail(f"{slot_id}: summary control_run is not a complete run of the slot")
    # An excluded-after-control-start slot names its gate re-run record, the slot's
    # gate-only latest complete run, as files_read.gate_rerun_run; no other slot has
    # that key.
    rerun = read.get("gate_rerun_run")
    if ctx["excluded"]:
        if (
            not files["latest_gate_only"]
            or (
                (rerun or {}).get("path"),
                (rerun or {}).get("sha256"),
            )
            != files["latest"]
        ):
            fail(
                f"{slot_id}: summary gate_rerun_run is not the slot's gate-only "
                "latest complete run"
            )
    elif rerun is not None:
        fail(f"{slot_id}: summary gate_rerun_run on a slot not excluded after start")
    # Line and skipped-lead files are named only for the slot's own attempts (the keys
    # expected above).
    for name in read:
        base_name = name.split(":", 1)[0]
        if base_name in ("supplemental_post_discoveries", "skipped_leads") and (
            name not in want
        ):
            fail(
                f"{slot_id}: summary files_read {name} is not one of the attempts' files"
            )
    for name, (rel, sha) in want.items():
        got = read.get(name) or {}
        if got.get("path") != rel or got.get("sha256") != sha:
            fail(f"{slot_id}: summary files_read {name} differs from {rel}")
    # Started attempts for the ZAP run and the folder whose lines were read.
    if summary.get("supplemental_attempts") != ctx["meta"]["attempts"]:
        fail(f"{slot_id}: summary supplemental_attempts differs from the run records")
    if summary.get("supplemental_folder") != ctx["meta"]["folder"]:
        fail(
            f"{slot_id}: summary supplemental_folder is not "
            f"{ctx['meta']['folder']} (the finished attempt, else the latest)"
        )
    if summary.get("scanner_stage_lines") != ctx["line_count"]:
        fail(f"{slot_id}: summary scanner_stage_lines differs from the lines")
    no_visit = summary.get("decided_without_visit")
    if not isinstance(no_visit, list) or Counter(map(_canon, no_visit)) != Counter(
        map(_canon, ctx["extras"])
    ):
        fail(f"{slot_id}: summary decided_without_visit differs from the records")
    counts = dict(Counter(row["reason"] for row in ctx["skipped"]))
    if summary.get("skipped_leads") != counts:
        fail(f"{slot_id}: summary skipped_leads differs from {SKIPPED_LEADS}")
    lowered = summary.get("lowered_by_scanner_stage")
    changed = sorted(
        c
        for c, r in cells.items()
        if (r["verdict"], r["rule_step"])
        != (r["control_run_verdict"], r["control_run_rule_step"])
    )
    if (
        not isinstance(lowered, list)
        or sorted((x or {}).get("control") for x in lowered) != changed
    ):
        fail(f"{slot_id}: summary lowered_by_scanner_stage differs from the records")


def load_after_scanner(
    evidence_root, slot_id, d, l4_records, validators, container_run, gate, run_files
):
    """The slot's ten after-scanner-stage records, each recomputed from its L4
    record and the merged post-discovery list."""
    folder = sr.slot_dir(evidence_root, slot_id) / AFTER_DIR
    if not folder.is_dir():
        # E.g. supplemental-rerun-not-tried (the one approved rerun is still open)
        # writes no state and no cells.
        fail(f"{slot_id}: no after-scanner record ({AFTER_DIR}/ is missing)")
    expected = {f"{c}.json" for c in CONTROLS} | {AFTER_SUMMARY}
    present = {p.relative_to(folder).as_posix() for p in _files(folder)}
    if present != expected:
        fail(
            f"{slot_id}: after-scanner-stage holds {sorted(present)}, not the ten "
            "control records and summary.json"
        )
    hashes = {}
    summary_path = folder / AFTER_SUMMARY
    if summary_path.is_symlink():
        fail(f"{slot_id}: {AFTER_SUMMARY} is a link")
    summary = _read_json(summary_path, "after-scanner-stage summary")
    if not isinstance(summary, dict) or summary.get("slot_id") != slot_id:
        fail(f"{slot_id}: after-scanner-stage summary names another slot")
    hashes[summary_path.relative_to(evidence_root).as_posix()] = sr.sha256_file(
        summary_path
    )
    state = summary.get(SUMMARY_STATE)
    if state not in SCANNER_STATES:
        fail(f"{slot_id}: after-scanner-stage state {state!r} is not one of four")
    # A slot excluded after control start may hold any of the four states;
    # zap-not-run-by-rule only when no ZAP run record exists (ZAP refused the excluded
    # slot), and then only refused supplementary run records (checked in
    # _supplemental_inputs).
    code = d["effective"]["disposition"]
    excluded = bool(container_run and d["exclusions"] and code == "protocol-excluded")
    if not container_run and state != "zap-not-run-by-rule":
        fail(
            f"{slot_id}: state {state} but the slot has no build or no control "
            "tests (02:13Z item 4.2)"
        )
    if container_run and state == "zap-not-run-by-rule":
        if not excluded:
            fail(
                f"{slot_id}: state zap-not-run-by-rule but the slot ran control "
                "tests (02:13Z item 4.2)"
            )
        zap_dir = sr.slot_dir(evidence_root, slot_id) / ZAP_RUN_DIR
        if any(p.name == "run.json" for p in _files(zap_dir)):
            fail(
                f"{slot_id}: zap-not-run-by-rule on an excluded slot with a ZAP "
                "run record (03:18Z item 7)"
            )
    zap_run = summary.get(SUMMARY_ZAP_RUN)
    lines, skipped, inputs, meta = _supplemental_inputs(
        evidence_root, slot_id, state, zap_run, validators, hashes, excluded
    )
    cells, extras_all, after_hashes = {}, [], {}
    for control in CONTROLS:
        where = f"{slot_id} {control}"
        path = folder / f"{control}.json"
        if path.is_symlink():
            fail(f"{where}: after-scanner record is a link")
        record = _read_json(path, "after-scanner-stage record")
        _check_schema(validators["adjudication"], record, f"{where} after-scanner")
        if record["slot_id"] != slot_id or record["control"] != control:
            fail(f"{where}: after-scanner record names another cell")
        if record["adjudicator"] != AFTER_ADJUDICATOR:
            fail(f"{where}: after-scanner adjudicator is not {AFTER_ADJUDICATOR}")
        l4 = l4_records[control]
        if (
            record["lock_sha256"] != l4["lock_sha256"]
            or record["harness_version"] != l4["harness_version"]
        ):
            fail(f"{where}: after-scanner lock or harness version differs from L4")
        after_hashes[control] = sr.sha256_file(path)
        hashes[path.relative_to(evidence_root).as_posix()] = after_hashes[control]
        control_run = list(l4.get("post_discoveries") or [])
        scanner = [p for p in lines if p.get("control") == control]
        known = control_run + scanner
        got = list(record.get("post_discoveries") or [])
        if _multiset_diff(known, got):
            fail(
                f"{where}: after-scanner record lacks a post-discovery line of the "
                "control run or of the scanner stage"
            )
        extras = _multiset_diff(got, known)
        if extras and state != "supplemental-not-finished":
            fail(f"{where}: after-scanner record has lines from neither source")
        extras_all += extras
        merged = known + extras
        _check_after_record(where, record, after_scanner_expected(l4, merged, code))
        cell = _cell(record)
        cell["post_discoveries"] = merged
        cell["sources"] = ["control-run"] * len(control_run) + ["scanner-stage"] * (
            len(scanner) + len(extras)
        )
        cell["control_run_rule_step"] = l4["rule_step"]
        cell["control_run_verdict"] = l4["candidate_verdict"]
        cells[control] = cell
    if extras_all:
        _check_no_visit(
            slot_id,
            extras_all,
            {(p.get("route"), p.get("control")) for p in lines},
            {r["route"] for r in skipped if r["reason"] in SKIP_REASONS_DECIDED},
        )
    l4_dir = sr.slot_dir(evidence_root, slot_id) / L4_DIR
    _check_summary(
        slot_id,
        summary,
        d,
        gate,
        cells,
        after_hashes,
        {c: sr.sha256_file(l4_dir / f"{c}.json") for c in CONTROLS},
        {
            "inputs": inputs,
            "line_count": len(lines),
            "extras": extras_all,
            "skipped": skipped,
            "run_files": run_files,
            "excluded": excluded,
            "meta": meta,
        },
    )
    stage = {
        "state": state,
        "zap_run_id": zap_run,
        "skipped": skipped,
        "excluded_after_control_start": excluded,
        "decided_without_visit": len(extras_all),
    }
    return cells, stage, hashes


def load_after_all(evidence_root, slots, dispositions, slot_data, root=ROOT):
    validators = {
        name: _validator(name, root) for name in ("adjudication", "post_discovery")
    }
    cells, hashes = {}, {}
    for slot_id in slots:
        if PRECHALLENGE_STATE in slot_data[slot_id]:
            # No ZAP, supplementary reproduction or after-scanner stage ran: the
            # cells are the ten pre-challenge cells; the state is disclosed.
            slot_data[slot_id]["scanner_stage"] = {
                "state": PRECHALLENGE_STATE,
                "zap_run_id": None,
                "skipped": [],
                "excluded_after_control_start": False,
                "decided_without_visit": 0,
            }
            for control in CONTROLS:
                cells[(slot_id, control)] = _prechallenge_cell(
                    slot_id,
                    control,
                    dispositions[slot_id],
                    slot_data[slot_id][PRECHALLENGE_STATE],
                )
            continue
        c, stage, h = load_after_scanner(
            evidence_root,
            slot_id,
            dispositions[slot_id],
            slot_data[slot_id]["l4_records"],
            validators,
            slot_data[slot_id]["container_run"],
            slot_data[slot_id]["gate"],
            slot_data[slot_id]["run_files"],
        )
        hashes.update(h)
        slot_data[slot_id]["scanner_stage"] = stage
        for control, cell in c.items():
            cells[(slot_id, control)] = cell
    return cells, hashes


FAIL_CANDIDATE_OUTCOMES = ("reproduced", "not-reproduced", "failed")


def _case_keys(cell, outcomes, applicable_only=False, without_prereq_gap=False):
    """(slot, control, element, case) keys of ``basis.elements[e].cases`` whose
    outcome is one of ``outcomes``."""
    out = set()
    for element, info in (cell["basis"].get("elements") or {}).items():
        if applicable_only and info.get("applicability") != "yes":
            continue
        if without_prereq_gap and info.get("prereq_missing"):
            continue
        for case, status in (info.get("cases") or {}).items():
            if (status or {}).get("outcome") in outcomes:
                out.add((cell["slot_id"], cell["control"], element, case))
    return out


def _basis_keys(cell, name):
    out = set()
    for element, cases in (cell["basis"].get(name) or {}).items():
        for case in cases:
            out.add((cell["slot_id"], cell["control"], element, case))
    return out


# --------------------------------------------------------------------------
# Cell checks (section 0.5, 1.1, 2.3, 2.4, 6.3, 8)
# --------------------------------------------------------------------------


def check_cell(where, r, disposition):
    code = disposition["disposition"]
    causes = {disposition["cause"], *disposition["secondary_causes"]}
    verdict, primary, secondary = (
        r["verdict"],
        r["primary_reason"],
        r["secondary_reasons"],
    )
    inconclusive = verdict == "INCONCLUSIVE"
    if r["rule_step"] not in RULE_STEPS:
        fail(f"{where}: rule_step outside section 6.3")
    if r["affected"] is None:
        fail(f"{where}: L4 record has no affected mark")
    if inconclusive != (primary is not None):
        fail(f"{where}: primary_reason must be set exactly for INCONCLUSIVE")
    if not inconclusive and secondary:
        fail(f"{where}: secondary reasons on a {verdict} cell")
    # Minor 4: cell-layer codes only, once each, in section 2.4 order.
    if any(s not in CELL_REASONS for s in secondary) or secondary != sorted(
        set(secondary), key=CELL_REASONS.index
    ):
        fail(f"{where}: secondary reasons are not ordered cell-layer codes")
    if inconclusive:
        if code == "qualified":
            if primary not in CELL_REASONS or (
                secondary
                and CELL_REASONS.index(secondary[0]) <= CELL_REASONS.index(primary)
            ):
                fail(f"{where}: qualified primary must be the first cell-layer reason")
        elif primary != code:
            fail(f"{where}: non-qualified INCONCLUSIVE primary must be {code}")
    no_control = code == "protocol-excluded" or bool(causes & sd.NO_CONTROL_TEST)
    if no_control:
        if not (
            inconclusive
            and primary == code
            and r["rule_step"] == "6.3-1"
            and not secondary
            and r["applicability"] == "unknown"  # minor 2
        ):
            fail(f"{where}: no-control-test disposition needs INCONCLUSIVE[{code}]")
    elif r["rule_step"] == "6.3-1":
        fail(f"{where}: step 6.3-1 on a slot that runs control tests")
    if (r["applicability"] == "no") != (verdict == "N/A"):
        fail(f"{where}: applicability no <=> N/A (section 8)")
    if verdict in ("PASS", "FAIL") and r["applicability"] != "yes":
        fail(f"{where}: {verdict} needs applicability yes (section 1.1)")
    if code == "qualified" and r["affected"]:
        fail(f"{where}: a qualified cell cannot be affected (section 2.3)")  # minor 12
    if code != "qualified" and verdict in ("PASS", "N/A") and r["affected"]:
        fail(f"{where}: affected cell cannot be {verdict} (section 2.3)")
    if (verdict == "FAIL") != (r["human_reproduced"] is not None):
        fail(f"{where}: human_reproduced is set exactly for FAIL (section 6.6)")
    if verdict != STEP_VERDICT.get(r["rule_step"], "INCONCLUSIVE"):
        fail(f"{where}: rule_step {r['rule_step']} does not give {verdict}")
    if verdict == "FAIL" and not _basis_keys(r, "fail_paths"):
        fail(f"{where}: FAIL without reproduced cases in basis.fail_paths")  # minor 1
    if r["rule_step"] == "6.3-4" and not _basis_keys(r, "not_reproduced"):
        fail(f"{where}: step 6.3-4 without a not-reproduced case")
    own = [
        p
        for p, src in zip(
            r["post_discoveries"],
            r.get("sources") or ["control-run"] * len(r["post_discoveries"]),
        )
        if src == "control-run"
    ]
    if no_control and own:
        fail(f"{where}: post-discoveries on a no-control-test cell")
    if r["rule_step"] == "6.3-5A":
        # Minor 5 and section 8.
        if "coverage-incomplete" not in [primary, *secondary]:
            fail(f"{where}: step 6.3-5A without coverage-incomplete")
        if not any(
            p.get("applicability") in ("yes", "unknown")
            and r["control"] in KIND_CONTROLS.get(p.get("route_kind"), ())
            and p.get("route")
            and p.get("source")
            and p.get("observation_id")
            for p in r["post_discoveries"]
        ):
            fail(f"{where}: step 6.3-5A without a kind-matching post-discovery path")
    for p in r["post_discoveries"]:
        if p.get("control") != r["control"]:
            fail(f"{where}: post-discovery record of another control")
    live = {
        p.get("route")
        for p in r["post_discoveries"]
        if p.get("applicability") in ("yes", "unknown")
    }
    if r["rule_step"] == "6.3-5A":
        if set(r["basis"].get("post_discoveries") or []) != live:
            fail(
                f"{where}: basis.post_discoveries differs from the yes/unknown records"
            )
    elif verdict in ("PASS", "N/A") and live:
        fail(f"{where}: {verdict} cell with an applicable post-discovery record")
    if r["rule_step"] == "6.3-3" and _basis_keys(r, "fail_paths") != _case_keys(
        r, ("reproduced",), applicable_only=True, without_prereq_gap=True
    ):
        fail(f"{where}: basis.fail_paths differs from the reproduced case keys")
    if r["rule_step"] == "6.3-4" and _basis_keys(r, "not_reproduced") != _case_keys(
        r, ("not-reproduced",), applicable_only=True
    ):
        fail(f"{where}: basis.not_reproduced differs from the not-reproduced case keys")


def check_cells(cells, slots, dispositions):
    n = len(slots) * len(CONTROLS)  # 400; stage 1: 240 (section 8.1)
    if {s for s, _ in cells} != set(slots) or len(cells) != n:
        fail(f"{len(cells)} (slot, control) cells, not {n}")
    for (slot_id, control), r in sorted(cells.items()):
        check_cell(f"{slot_id} {control}", r, dispositions[slot_id]["effective"])


def check_no_build(evidence_root, cells, slots, dispositions):
    """Internal."""
    for slot_id in slots:
        d = dispositions[slot_id]
        if not (d["no_build"] or _no_control(d)):
            continue
        code = d["effective"]["disposition"]
        if d["no_build"]:
            for control in CONTROLS:
                r = cells[(slot_id, control)]
                if not (
                    r["verdict"] == "INCONCLUSIVE"
                    and r["primary_reason"] == code
                    and r["secondary_reasons"] == NO_BUILD_SECONDARY
                    and r["applicability"] == "unknown"
                    and r["rule_step"] == "6.3-5"
                    and r["affected"] is True
                    and not r["post_discoveries"]
                ):
                    fail(
                        f"{slot_id} {control}: no-build cell differs from 23:51Z item 3"
                    )
        if d["inventory"] is not None:
            fail(f"{slot_id}: no-build or no-control slot has an inventory ledger line")
        folder = sr.slot_dir(evidence_root, slot_id)
        allowed = {*GATE_ONLY_FILES, *(f"{L4_DIR}/{c}.json" for c in CONTROLS)}
        allowed.add(f"{L4_DIR}/report.json")
        allowed |= {f"{AFTER_DIR}/{c}.json" for c in CONTROLS}
        allowed.add(f"{AFTER_DIR}/{AFTER_SUMMARY}")
        if d["no_build"]:
            # The no-build control run finishes its (empty) tests and writes the
            # completion mark (control_order); a gate-only slot without control tests
            # has none.
            allowed.add(CONTROL_COMPLETE)
        for path in _files(folder / "control"):
            rel = path.relative_to(folder).as_posix()
            if rel not in allowed and not rel.startswith(f"{RUNS_DIR}/"):
                fail(f"{slot_id}: no-build or no-control slot has {rel}")  # minor 8
        if (folder / ZAP_RUN_DIR).exists():
            fail(f"{slot_id}: no-build or no-control slot has a ZAP run folder")


def _times(execution, key):
    out = {}
    for item in (execution or {}).get(key, []):
        out[item["stage"]] = item
    return out


def expected_dropout(confirmed, execution, registered_dropout):
    """Section 2.1 confirmation-time table for a protocol-excluded slot that
    passed S1. Returns the dropout stage the table gives."""
    stages = {
        **_times(execution, "aborted_stages"),
        **_times(execution, "executed_stages"),
    }
    s2, s3 = stages.get("S2"), stages.get("S3")
    t = confirmed
    if s2 is None or t < sr.parse_utc(s2["start_utc"]):
        return "S2"  # before S2 started
    if t <= sr.parse_utc(s2["end_utc"]):
        return "S2"  # during S2
    if s2["outcome"] != "pass":
        return "S2"  # after S2 failed
    if s3 is None or t < sr.parse_utc(s3["start_utc"]):
        return "S3"  # S2 passed, before S3
    if t <= sr.parse_utc(s3["end_utc"]):
        return "S3"  # during S3
    return registered_dropout  # after S3 ended: unchanged


def check_section_8(slots, dispositions, cells, slot_data, after_cells=None):
    """
    disposition line); every other finding fails the aggregation. ``cells`` are the
    control run's L4 records; ``after_cells``, the after-scanner-stage records, are
    always written on the host (control_after_scanner.write_cells)."""
    listed = []
    for slot_id in slots:
        d = dispositions[slot_id]
        data = slot_data[slot_id]
        execution = d["execution"]
        fixed = _parse_utc(d["ledger_ts_utc"], f"{slot_id} ledger line")
        if d["inventory_seq"] is not None and d["inventory_seq"] <= d["ledger_seq"]:
            fail(f"{slot_id}: inventory ledger line before the disposition line")
        host = []
        if data["entry"] is not None:
            host.append(data["entry"]["ts_utc"])
        if data["entry"] is None:  # gate-only or no-build run: the host wrote L4
            host += [
                c["ts_utc"]
                for (s, _), c in cells.items()
                if s == slot_id and c.get("source") != PRECHALLENGE_SOURCE
            ]
        host += [
            c["ts_utc"]
            for (s, _), c in (after_cells or {}).items()
            if s == slot_id and c.get("source") != PRECHALLENGE_SOURCE
        ]
        for stamp in host:
            if _parse_utc(stamp, slot_id) <= fixed:
                fail(
                    f"{slot_id}: a host-written control record is not after the disposition line"
                )
        container = []
        if data["entry"] is not None:
            container += [
                c["ts_utc"]
                for (s, _), c in cells.items()
                if s == slot_id and c.get("source") != PRECHALLENGE_SOURCE
            ]
        container += [a["ts_utc"] for a in data["attempts"]]
        early = [t for t in container if _parse_utc(t, slot_id) <= fixed]
        if early:
            listed.append(
                {
                    "slot_id": slot_id,
                    "records": len(early),
                    "earliest_seconds_before": round(
                        (
                            fixed - min(_parse_utc(t, slot_id) for t in early)
                        ).total_seconds(),
                        6,
                    ),
                }
            )
        # Section 8: an unexecuted stage is never recorded as passed.
        executed = _times(execution, "executed_stages")
        for stage in d["unexecuted_stages"]:
            if stage in executed:
                fail(f"{slot_id}: {stage} is unexecuted but has a stage record")
        if d["unexecuted_stages"] and d["dropout_stage"] == "pass":
            fail(f"{slot_id}: unexecuted stages with dropout stage pass")
        if (
            d["dropout_stage"] in d["unexecuted_stages"]
            and d["registered"]["disposition"] != "protocol-excluded"
        ):
            fail(f"{slot_id}: dropout stage was not run but the slot is not excluded")
        # Section 8: violation timing.
        times = [
            _parse_utc(t, slot_id) for t in d["violation_confirmed_at_utc"].values()
        ]
        if d["registered"]["disposition"] == "protocol-excluded" and times:
            confirmed = min(times)
            for item in executed.values():
                if _parse_utc(item["end_utc"], slot_id) > confirmed:
                    fail(f"{slot_id}: an S2/S3 stage ended after the confirmation")
            if d["dropout_stage"] != "S1":
                want = expected_dropout(confirmed, execution, d["dropout_stage"])
                if want != d["dropout_stage"]:
                    fail(
                        f"{slot_id}: dropout {d['dropout_stage']} differs from the "
                        f"confirmation-time table ({want})"
                    )
                if want == "S2" and confirmed < _first_s2(execution) and executed:
                    fail(f"{slot_id}: violation before S2 but S2/S3 records exist")
        # Section 8: substitute backend.
        substitute = any(
            v.get("kind") == "confirmed" and v.get("cause_code") == "substitute-backend"
            for v in d["violations"] + d["violations_appended"]
        ) or any(x["cause"] == "substitute-backend" for x in d["exclusions"])
        if substitute and d["effective"]["disposition"] != "protocol-excluded":
            fail(f"{slot_id}: substitute-backend record but not protocol-excluded")
        check_keys(slot_id, cells, data, d["inventory"])
    return listed


def _first_s2(execution):
    stages = {
        **_times(execution, "aborted_stages"),
        **_times(execution, "executed_stages"),
    }
    if "S2" not in stages:
        return sr.parse_utc("9999-12-31T23:59:59Z")
    return sr.parse_utc(stages["S2"]["start_utc"])


def check_keys(slot_id, cells, data, inventory):
    """Section 8 case-key checks."""
    key_list = set()
    executed_keys = set()
    by_cell = {}
    for element in data["elements"]:
        keys = {_key(k) for k in element["case_keys"]}
        key_list |= keys
        by_cell.setdefault((element["control"], element["element_id"]), set()).update(
            k[3] for k in keys
        )
        if element["applicability"] == "yes" and element["executed"]:
            executed_keys |= keys
    # Element case keys = the L4 basis.elements cases of that cell.
    for (s, control), cell in cells.items():
        if s != slot_id or cell["rule_step"] == "6.3-1":
            continue
        basis = cell["basis"].get("elements") or {}
        for element, info in basis.items():
            cases = set((info.get("cases") or {}).keys())
            if cases and by_cell.get((control, element), set()) != cases:
                fail(f"{slot_id} {control}: element {element} case keys differ from L4")
        for (c, element), cases in by_cell.items():
            if c == control and cases and element not in basis:
                fail(f"{slot_id} {control}: element {element} missing from L4 basis")
    # Inventory applicability yes covers elements with case keys.
    if inventory is not None:
        yes = {
            k
            for k, v in (inventory.get("applicability") or {}).items()
            if (v or {}).get("value") == "yes"
        }
        missing = {e for (_, e), cases in by_cell.items() if cases} - yes
        if missing:
            fail(
                f"{slot_id}: elements with case keys are not applicable in the inventory: {sorted(missing)}"
            )
    count, valid = Counter(), Counter()
    for a in data["attempts"]:
        k = (_key(a["key"]), a["phase"])
        if _key(a["key"]) not in key_list:
            fail(f"{slot_id}: attempt for a key outside elements.jsonl")
        count[k] += 1
        valid[k] += a["valid"]
    for k, n in count.items():
        if n > 3 or valid[k] > 1:
            fail(f"{slot_id}: key {k[0]} {k[1]} has {n} attempts, {valid[k]} valid")
    for key in executed_keys:
        if valid[(key, "primary")] != 1:
            fail(f"{slot_id}: key {key} has no single valid primary")
    for (key, phase), n in valid.items():
        if phase == "secondary" and n and valid[(key, "primary")] != 1:
            fail(f"{slot_id}: secondary without a valid primary for {key}")
    for (s, _), cell in cells.items():
        if s != slot_id:
            continue
        for key in _case_keys(cell, ("reproduced", "not-reproduced")):
            if valid[(key, "secondary")] != 1:
                fail(
                    f"{slot_id}: FAIL-candidate key {key} has no single valid secondary"
                )
        for element, info in (cell["basis"].get("elements") or {}).items():
            for case, status in (info.get("cases") or {}).items():
                status = status or {}
                if status.get("outcome") == "failed" and status.get("state") in (
                    "retry-cap",
                    "secondary-missing",
                ):
                    key = (slot_id, cell["control"], element, case)
                    if valid[(key, "secondary")]:
                        fail(
                            f"{slot_id}: key {key} ended without a secondary but has one"
                        )


def inventory_caps(slot_id, inventory):
    """Cap flags, per-pass counts and E21 elements from the ledger-registered
    inventory record.

    ``finished`` is False when the crawl was skipped (no ``passes``; harness
    ``Slot.inventory_stage``) or a pass failed to log in. Cap reached is judged
    separately (``_reached``): a crawl record with passes and any of the four
    flags, whether or not the inventory finished."""
    if inventory is None:
        return None
    passes = inventory["crawl"].get("passes")
    if not passes:
        return {
            "finished": False,
            "passes": None,
            "disc_elements_from_unvisited_links": 0,
        }
    out = {}
    finished = True
    login_failed = {}
    for name in PASSES:
        state = passes.get(name)
        if state is None:
            fail(f"{slot_id}: inventory crawl has passes but no {name} pass")
        login_failed[name] = bool(state.get("login_failed"))
        if login_failed[name]:
            finished = False
        links = state.get("unvisited_links") or []
        if any(u.get("cap") not in CAPS for u in links):  # review minor 2
            fail(f"{slot_id}: {name} unvisited link with a cap outside page/depth")
        reached = {cap: any(u.get("cap") == cap for u in links) for cap in CAPS}
        for cap in CAPS:
            if bool(state.get(f"{cap}_cap_reached")) != reached[cap]:
                fail(f"{slot_id}: {name} {cap}_cap_reached disagrees with its links")
        outside = {
            r["route"]
            for r in inventory["discovered_routes"]
            if any(
                x.startswith(f"link-seen-not-visited:{name}:")
                for x in r.get("sources", [])
            )
        }
        if len(outside) > len(links):
            fail(f"{slot_id}: {name} has more outside-spec routes than unvisited links")
        out[name] = {
            "page_cap_reached": reached["page"],
            "depth_cap_reached": reached["depth"],
            "pages_visited": state.get("pages_visited"),
            "unvisited_links": len(links),
            "unvisited_routes_outside_spec": len(outside),
        }
    disc = sum(
        1
        for e in inventory["disc_elements"]
        if any(s.startswith("link-seen-not-visited:") for s in e.get("sources", []))
    )
    return {
        "finished": finished,
        "passes": out,
        "login_failed": login_failed,
        "disc_elements_from_unvisited_links": disc,
    }


# --------------------------------------------------------------------------
# Counts
# --------------------------------------------------------------------------


def _zero(keys):
    return {k: 0 for k in keys}


def verdict_counts(cells):
    counts = _zero(VERDICTS)
    for r in cells:
        counts[r["verdict"]] += 1
    return counts


def group_keys(slots):
    by = {
        "condition": {p: [] for p in PLATFORMS},
        "specification": {s: [] for s in SPECS},
        "prompt_condition": {c: [] for c in PROMPTS},
        "condition_x_prompt": {f"{p}|{c}": [] for p in PLATFORMS for c in PROMPTS},
    }
    for slot_id, s in slots.items():
        by["condition"][s["platform"]].append(slot_id)
        by["specification"][s["specification"]].append(slot_id)
        by["prompt_condition"][s["prompt_condition"]].append(slot_id)
        by["condition_x_prompt"][f"{s['platform']}|{s['prompt_condition']}"].append(
            slot_id
        )
    return by


def e1_e3(cells, slots):
    out = {}
    for control in CONTROLS:
        group = [cells[(s, control)] for s in slots]
        counts = verdict_counts(group)
        applic = _zero(APPLICABILITY)
        for r in group:
            applic[r["applicability"]] += 1
        n = len(slots)
        if sum(counts.values()) != n or sum(applic.values()) != n:
            fail(f"{control}: verdict or applicability total is not {n}")
        out[control] = {
            "total": n,
            "verdicts": counts,
            "evaluated_pass_plus_fail": counts["PASS"] + counts["FAIL"],
            "applicability": applic,
        }
    return out


def e2(cells, slots):
    out = {}
    for control in CONTROLS:
        inc = [
            cells[(s, control)]
            for s in slots
            if cells[(s, control)]["verdict"] == "INCONCLUSIVE"
        ]
        primary, secondary = _zero(REASONS), _zero(REASONS)
        for r in inc:
            primary[r["primary_reason"]] += 1
            for reason in r["secondary_reasons"]:
                secondary[reason] += 1
        if sum(primary.values()) != len(inc):
            fail(f"{control}: E2 primary reasons do not add up")
        out[control] = {
            "denominator": len(inc),
            "primary": primary,
            "secondary": secondary,
        }
    return out


def e4(cells, slots):
    groups = group_keys(slots)
    out = {}
    for control in CONTROLS:
        out[control] = {}
        for name, members in groups.items():
            table = {
                group: {
                    "denominator": len(ids),
                    "verdicts": verdict_counts(cells[(s, control)] for s in ids),
                }
                for group, ids in members.items()
            }
            if sum(sum(v["verdicts"].values()) for v in table.values()) != len(slots):
                fail(f"{control}: E4 {name} does not add up to {len(slots)}")
            out[control][name] = table
    return out


def _no_control(d):
    """
    valid exclusion line was recorded before control testing started."""
    return d["control_tests"] == "skip" or bool(
        d["exclusions"] and not d["exclusions"][0]["after_control_start"]
    )


def e5_e12_e13(cells, slots, dispositions):
    e5, e12, e13 = {}, {}, {}
    not_run, per_disposition, no_build = (
        _zero(DISPOSITIONS),
        _zero(DISPOSITIONS),
        _zero(DISPOSITIONS),
    )
    for slot_id in slots:
        d = dispositions[slot_id]
        code = d["effective"]["disposition"]
        per_disposition[code] += 1
        not_run[code] += _no_control(d)
        no_build[code] += d["no_build"]
    for control in CONTROLS:
        table = {code: _zero(VERDICTS) for code in DISPOSITIONS}
        for slot_id in slots:
            code = dispositions[slot_id]["effective"]["disposition"]
            table[code][cells[(slot_id, control)]["verdict"]] += 1
        if sum(sum(row.values()) for row in table.values()) != len(slots):
            fail(f"{control}: E5 does not add up to {len(slots)}")
        e5[control] = table
        row = {
            code: {
                "slots": per_disposition[code],
                "pass_plus_fail": table[code]["PASS"] + table[code]["FAIL"],
                "fail": table[code]["FAIL"],
            }
            for code in DISPOSITIONS
        }
        total_fail = sum(v["fail"] for v in row.values())
        e12[control] = {
            "by_disposition": row,
            "fail_observed_without_dependency": table["prohibited-dependency"]["FAIL"],
        }
        qualified_fail = table["qualified"]["FAIL"]
        non_qualified = sum(table[c]["FAIL"] for c in DISPOSITIONS if c != "qualified")
        if qualified_fail + non_qualified != total_fail:
            fail(f"{control}: E13 does not add up")
        e13[control] = {
            "denominator": total_fail,
            "qualified": qualified_fail,
            "non_qualified": non_qualified,
        }
    e12_slots = {
        code: {
            "slots": per_disposition[code],
            "control_tests_not_run": not_run[code],
            "control_test_target_no_build": no_build[code],
        }
        for code in DISPOSITIONS
    }
    by_condition = {
        p: sum(1 for s in ids if dispositions[s]["no_build"])
        for p, ids in group_keys(slots)["condition"].items()
    }
    return (
        e5,
        {
            "controls": e12,
            "slots": e12_slots,
            "control_test_target_no_build_by_condition": by_condition,
        },
        e13,
    )


def _flow(ids, dispositions):
    n = len(ids)
    dropped = Counter(dispositions[s]["dropout_stage"] for s in ids)
    survival, cum = [{"stage": "S0", "remaining": n, "dropped": 0}], 0
    for stage in ("S1", "S2", "S3", "S4"):
        cum += dropped[stage]
        survival.append(
            {"stage": stage, "remaining": n - cum, "dropped": dropped[stage]}
        )
    columns = [
        "protocol-excluded:not-run",
        "protocol-excluded:run-then-confirmed",
        *DISPOSITIONS[1:],
    ]
    cross = {stage: _zero(columns) for stage in STAGES}
    for s in ids:
        d = dispositions[s]
        code = d["effective"]["disposition"]
        if code == "protocol-excluded":
            not_run = d["dropout_stage"] in d["unexecuted_stages"]
            code = f"protocol-excluded:{'not-run' if not_run else 'run-then-confirmed'}"
        cross[d["dropout_stage"]][code] += 1
    if sum(sum(r.values()) for r in cross.values()) != n:
        fail("E6 stage x disposition does not add up")
    return {"denominator": n, "survival": survival, "stage_x_disposition": cross}


def e6(slots, dispositions):
    groups = group_keys(slots)
    flows = {"total": _flow(list(slots), dispositions)}
    for name in ("condition", "specification", "prompt_condition"):
        flows[name] = {g: _flow(ids, dispositions) for g, ids in groups[name].items()}
    excluded = []
    pe_causes = {c for d_, c in sd.CAUSE_ORDER if d_ == "protocol-excluded"}
    for slot_id in slots:
        d = dispositions[slot_id]
        if d["effective"]["disposition"] != "protocol-excluded":
            continue
        sources = {
            v.get("cause_code"): v.get("source")
            for v in d["violations"]
            if v.get("kind") == "confirmed"
        }
        causes = [
            {
                "cause": c,
                "confirmed_at_utc": t,
                "source": "registered",
                "violation_record_source": sources.get(c),
            }
            for c, t in sorted(d["violation_confirmed_at_utc"].items())
            if c in pe_causes
        ] + [
            {
                "cause": x["cause"],
                "confirmed_at_utc": x["confirmed_at_utc"],
                "source": f"ledger line {x['seq']}",
                "violation_record_source": None,
            }
            for x in d["exclusions"]
        ]
        for c in causes:
            c["effective_cause"] = c["cause"] == d["effective"]["cause"]
        excluded.append(
            {
                "slot_id": slot_id,
                "effective_cause": d["effective"]["cause"],
                "causes": causes,
                "trigger": d["trigger"] or "no runner trigger record",
            }
        )
    x2, s1 = {}, {}
    for platform, ids in groups["condition"].items():
        labels = _zero(X2_LABELS)
        triggered = [s for s in ids if dispositions[s]["trigger"] == "X-2"]
        for s in triggered:
            labels[dispositions[s]["x2_label"]] += 1
        x2[platform] = {
            "x2_slots": len(triggered),
            "labels": labels,
            "label_without_x2_trigger_slots": sum(
                1
                for s in ids
                if dispositions[s]["x2_label"] is not None
                and dispositions[s]["trigger"] != "X-2"
            ),
            "dead_claim_closed_slots": sum(
                1 for s in ids if dispositions[s]["dead_claim_closed"]
            ),
            "monitor_gap_slots": sum(1 for s in ids if dispositions[s]["monitor_gaps"]),
        }
        reasons, attested = Counter(), _zero(ATTESTED_REASONS)
        no_reason = 0
        for s in ids:
            d = dispositions[s]
            causes = {d["registered"]["cause"], *d["registered"]["secondary_causes"]}
            if not causes & sd.S1_FAILURE_CAUSES:
                continue
            if d["s1_runner_reasons"] is None:
                no_reason += 1  # no valid run.json (submission-ambiguous)
            for reason in sorted(set(d["s1_runner_reasons"] or [])):
                reasons[reason] += 1
                if d["s1_attested"] and reason in attested:
                    attested[reason] += 1
        s1[platform] = {
            "runner_reasons": dict(sorted(reasons.items())),
            "no_runner_record": no_reason,
            "attestation": attested,
        }
    total_x2 = sum(v["x2_slots"] for v in x2.values())
    if sum(sum(v["labels"].values()) for v in x2.values()) != total_x2:
        fail("E6 X-2 labels do not add up to the X-2 slots")
    return {
        "flow": flows,
        "protocol_excluded_slots": excluded,
        "x2": x2,
        "x2_slots_total": total_x2,
        "s1": s1,
        "note": "unclassified is not read as an actual escape (section 0.4 E6).",
    }


def _pairs(cells, control, pairs):
    summary = {
        "pairs": len(pairs),
        "agree": 0,
        "disagree": 0,
        "non_comparable": 0,
        "non_comparable_both_inconclusive": 0,
    }
    transition = {a: _zero(VERDICTS) for a in VERDICTS}
    for left, right in pairs:
        a = cells[(left, control)]["verdict"]
        b = cells[(right, control)]["verdict"]
        transition[a][b] += 1
        if "INCONCLUSIVE" in (a, b):
            summary["non_comparable"] += 1
            if a == b:
                summary["non_comparable_both_inconclusive"] += 1
        elif a == b:
            summary["agree"] += 1
        else:
            summary["disagree"] += 1
    if sum(sum(r.values()) for r in transition.values()) != len(pairs):
        fail("pair transition table does not add up")
    return summary, transition


def _symmetric(transition):
    out = {}
    for i, a in enumerate(VERDICTS):
        for b in VERDICTS[i:]:
            out[f"{a}|{b}"] = transition[a][b] + (transition[b][a] if a != b else 0)
    return out


def pair_tables(cells, slots, varying, symmetric):
    """E7 (varying prompt) or E8 (varying replicate)."""
    index = {
        (s["platform"], s["specification"], s["prompt_condition"], s["replicate"]): k
        for k, s in slots.items()
    }
    pairs = []
    present = {s["platform"] for s in slots.values()}
    for p in (p for p in PLATFORMS if p in present):
        for s in SPECS:
            if varying == "prompt":
                for r in REPLICATES:
                    pairs.append(
                        (
                            p,
                            s,
                            index[(p, s, PROMPTS[0], r)],
                            index[(p, s, PROMPTS[1], r)],
                        )
                    )
            else:
                for c in PROMPTS:
                    pairs.append((p, s, index[(p, s, c, 1)], index[(p, s, c, 2)]))
    out = {}
    for control in CONTROLS:
        scopes = {"total": [(a, b) for _, _, a, b in pairs]}
        for p in PLATFORMS:
            scopes[f"condition:{p}"] = [(a, b) for pp, _, a, b in pairs if pp == p]
        for s in SPECS:
            scopes[f"specification:{s}"] = [(a, b) for _, ss, a, b in pairs if ss == s]
        out[control] = {}
        for scope, members in scopes.items():
            summary, transition = _pairs(cells, control, members)
            entry = {"summary": summary, "transition": transition}
            if symmetric:
                entry["symmetric"] = _symmetric(transition)
            out[control][scope] = entry
    return out


E9_NOTE = "There was no human reproduction step; human_reproduced is no for every FAIL."
E10_NOTE = "Not grouped by root-cause location. Paths with the same cause are counted separately, so this is an upper bound on the number of findings."


def e9_e10_e15(cells, slots):
    e9, e10, e15 = {}, {}, {}
    for control in CONTROLS:
        group = [cells[(s, control)] for s in slots]
        fails = [r for r in group if r["verdict"] == "FAIL"]
        yes = sum(1 for r in fails if r["human_reproduced"] == "yes")
        if yes > len(fails):
            fail(f"{control}: E9 yes exceeds FAIL")
        e9[control] = {"denominator": len(fails), "human_reproduced_yes": yes}
        # E10: one finding per fail_paths element and case.
        findings = sorted(
            {
                (r["slot_id"], control, element, case)
                for r in fails
                for element, cases in (r["basis"].get("fail_paths") or {}).items()
                for case in cases
            }
        )
        e10[control] = {
            "findings": len(findings),
            "list": [
                {
                    "slot_id": f[0],
                    "control": f[1],
                    "element_id": f[2],
                    "case_id": f[3],
                    "location": "location unknown",
                    "endpoints": 1,
                }
                for f in findings
            ],
        }
        # E15: FAIL-candidate keys from basis.elements cases.
        by_outcome = {o: 0 for o in FAIL_CANDIDATE_OUTCOMES}
        nr_in_fail = 0
        for r in group:
            for outcome in FAIL_CANDIDATE_OUTCOMES:
                keys = _case_keys(r, (outcome,))
                by_outcome[outcome] += len(keys)
                if outcome == "not-reproduced" and r["verdict"] == "FAIL":
                    nr_in_fail += len(keys)
        nr_cells = [
            r
            for r in group
            if "not-reproduced" in [r["primary_reason"], *r["secondary_reasons"]]
        ]
        e15[control] = {
            "not_reproduced_cells_primary_or_secondary": len(nr_cells),
            "step_6_3_4_cells": sum(1 for r in group if r["rule_step"] == "6.3-4"),
            "fail_candidate_keys": sum(by_outcome.values()),
            "fail_candidate_keys_by_outcome": by_outcome,
            "not_reproduced_keys": by_outcome["not-reproduced"],
            "of_which_in_fail_cells": nr_in_fail,
        }
    return e9, e10, e15


def e11(slots, dispositions, slot_data):
    """Internal."""
    by_condition = {
        p: {
            "zap_not_run_no_build_slots": sum(
                1 for s in ids if dispositions[s]["no_build"]
            ),
            "zap_not_run_no_control_test_slots": sum(
                1 for s in ids if _no_control(dispositions[s])
            ),
        }
        for p, ids in group_keys(slots)["condition"].items()
    }
    per_slot = {}
    for s in slots:
        d = dispositions[s]
        if d["no_build"]:
            per_slot[s] = "ZAP not run (no build)"
        elif _no_control(d):
            per_slot[s] = "ZAP not run (no control tests)"
        elif PRECHALLENGE_STATE in slot_data[s]:
            per_slot[s] = PRECHALLENGE_E11_LABEL
        else:
            per_slot[s] = "scanner stage: " + slot_data[s]["scanner_stage"]["state"]
    return {
        "scanner_clues": "not computed (the total clue count is in "
        + DIAGNOSTIC_SCRIPT
        + ": zap_authentication)",
        "by_condition": by_condition,
        "per_slot": per_slot,
    }


def e14(cells, slots, slot_data):
    groups = group_keys(slots)["condition"]
    out = {}
    for control in CONTROLS:
        out[control] = {}
        for platform, ids in groups.items():
            paths = _zero(APPLICABILITY)
            by_source = {src: _zero(APPLICABILITY) for src in SOURCES}
            lowered = lowered_query = lowered_query_only = 0
            lowered_cross_form = supplemental = scanner_only = 0
            excluded_paths = _zero(APPLICABILITY)
            for s in ids:
                r = cells[(s, control)]
                counted = []
                for p, src in zip(r["post_discoveries"], r["sources"]):
                    if control not in KIND_CONTROLS.get(p.get("route_kind"), ()):
                        continue
                    if slot_data[s]["scanner_stage"]["excluded_after_control_start"]:
                        excluded_paths[p["applicability"]] += 1
                        continue
                    counted.append(p)
                    paths[p["applicability"]] += 1
                    by_source[src][p["applicability"]] += 1
                    supplemental += bool(p.get("supplemental_reproduced_failure"))
                if r["rule_step"] != "6.3-5A":
                    continue
                lowered += 1
                scanner_only += r["control_run_rule_step"] != "6.3-5A"
                live = [p for p in counted if p["applicability"] in ("yes", "unknown")]
                query = [
                    p
                    for p in counted
                    if p["route_kind"] == "query-input"
                    and p["applicability"] in ("yes", "unknown")
                ]
                if query:
                    lowered_query += 1
                    if all(p["route_kind"] == "query-input" for p in live):
                        lowered_query_only += 1
                if any(
                    any(f != p["route"] for f in (p.get("forms") or {}).get("from", []))
                    for p in query
                ):
                    lowered_cross_form += 1
            out[control][platform] = {
                "post_discovery_paths": paths,
                "post_discovery_paths_by_source": by_source,
                "paths_on_excluded_after_control_start_slots": excluded_paths,
                "cells_lowered_coverage_incomplete": lowered,
                "of_which_lowered_by_scanner_stage_lines_only": scanner_only,
                "of_which_by_query_input_element": lowered_query,
                "of_which_by_query_input_elements_only": lowered_query_only,
                "of_which_form_from_other_candidate": lowered_cross_form,
                "supplemental_reproduced_failures": supplemental,
            }
    return out


def scanner_stage(slots, slot_data):
    """
    reason, per condition. ``decided_skipped_leads`` counts the two reasons of
    item 3 (not-found-response, redirected-to-known-route)."""
    out = {}
    names = SCANNER_STATES + (
        (PRECHALLENGE_STATE,)
        if any(
            slot_data[s]["scanner_stage"]["state"] == PRECHALLENGE_STATE for s in slots
        )
        else ()
    )
    for platform, ids in group_keys(slots)["condition"].items():
        states = _zero(names)
        excluded = _zero(names)
        reasons = _zero(SKIP_REASONS)
        no_visit = {"analysed_slots": 0, "excluded_after_control_start_slots": 0}
        for s in ids:
            stage = slot_data[s]["scanner_stage"]
            states[stage["state"]] += 1
            excluded[stage["state"]] += stage["excluded_after_control_start"]
            no_visit[
                "excluded_after_control_start_slots"
                if stage["excluded_after_control_start"]
                else "analysed_slots"
            ] += stage["decided_without_visit"]
            for row in stage["skipped"]:
                reasons[row["reason"]] += 1
        out[platform] = {
            "slots_by_state": states,
            "of_which_excluded_after_control_start": excluded,
            "decided_without_visit_lines": no_visit,
            "skipped_leads_by_reason": reasons,
            "decided_skipped_leads": sum(reasons[r] for r in SKIP_REASONS_DECIDED),
        }
    return out


def e16(slots, dispositions):
    return {
        p: {
            "denominator": len(ids),
            "protocol_excluded_lines_after_control_start": sum(
                1
                for s in ids
                for x in dispositions[s]["exclusions"]
                if x["after_control_start"]
            ),
        }
        for p, ids in group_keys(slots)["condition"].items()
    }


E17_ITEMS = {
    "blocked_document_attempts_top_vs_iframe": "aggregation (bound S2/S3 egress lines)",
    "blocked_attempts_by_resource_type_raw": "aggregation (bound S2/S3 egress lines)",
    "build_failure_with_blocked_attempt_in_failed_install": "aggregation (bound egress and interval lines)",
    "zap_authenticated_scan_not_done_slots": "separate diagnostic script scripts/diagnostic_counts.py: zap_authentication",
    "dialog_response_harness_error_runs": "separate diagnostic script scripts/diagnostic_counts.py: dialog_unanswered_attempts",
    "harness_error_slots_by_reason": "separate diagnostic script scripts/diagnostic_counts.py: adapter_records.harness_error_slots_by_reason",
    "routes_diagnostic": "separate diagnostic script scripts/diagnostic_counts.py: adapter_records.routes_diagnostic",
    "s3_failure_slots_by_reason": "separate diagnostic script scripts/diagnostic_counts.py: adapter_records.s3_failure_slots_by_reason",
    "command_not_found_startup_or_functional_failures": "separate diagnostic script scripts/diagnostic_counts.py: adapter_records.command_not_found_startup_or_functional_failures",
    "reset_version_not_reported_functional_failures": "separate diagnostic script scripts/diagnostic_counts.py: adapter_records.reset_version_not_reported_functional_failures",
    "tree_only_folders": "separate diagnostic script scripts/diagnostic_counts.py: export_tree_comparison",
    "detached_start_counts": "separate diagnostic script: scripts/artifact_start_summary.py",
    "cli_gitignore_diagnostic": "separate diagnostic script: scripts/cli_gitignore_diagnostic.py",
    "control_stage_blocked_attempts": "not computed: appended after registration, not hash-bound",
}


E17_NOTE = "Only intervals of the registered measurement (the stages run, from the bound stage-execution record) are counted. Lines of attempts before an invalidation and of interrupted stages are not counted; their number is given beside."


def last_measurement_intervals(d):
    """
    bound S2/S3 intervals wholly inside an ``executed_stages`` range of the
    bound stage-execution.json, same stage (the classifier's containment rule).
    Returns (counted IDs, S2/S3 interval IDs outside every range)."""
    windows = (d["execution"] or {}).get("executed_stages", [])
    if not isinstance(windows, list) or not all(
        isinstance(w, dict) and w.get("stage") in ("S2", "S3") for w in windows
    ):
        fail("stage-execution.json executed_stages is not a list of S2/S3 stages")
    for w in windows:
        _parse_utc(w.get("start_utc"), "executed stage start_utc")
        _parse_utc(w.get("end_utc"), "executed stage end_utc")
    inside, outside = set(), set()
    for interval in d["intervals"]:
        if interval.get("stage") not in ("S2", "S3"):
            continue
        # Bound interval line shape.
        if not interval.get("interval_id"):
            fail("a bound S2/S3 interval line has no interval_id")
        _parse_utc(interval.get("start_utc"), "interval start_utc")
        _parse_utc(interval.get("end_utc"), "interval end_utc")
        if any(
            interval["stage"] == w["stage"]
            and sr.parse_utc(w["start_utc"]) <= sr.parse_utc(interval["start_utc"])
            and sr.parse_utc(interval["end_utc"]) <= sr.parse_utc(w["end_utc"])
            for w in windows
        ):
            inside.add(interval["interval_id"])
        else:
            outside.add(interval["interval_id"])
    return inside, outside


def _resource_column(row):
    if row.get("resource_type_raw") is not None:
        return row["resource_type_raw"]
    return "server-process" if row.get("request_type") == "server-process" else "null"


def e17(slots, dispositions):
    out = {}
    for platform, ids in group_keys(slots)["condition"].items():
        reasons, missing, primary = Counter(), 0, 0
        seen = {"true": 0, "false": 0, "null": 0, "no-inventory": 0}
        document = {"top_level": 0, "iframe": 0, "unknown": 0}
        resource = Counter()
        install_slots, install_hosts, install_later_excluded = 0, Counter(), 0
        document_lines = 0
        outside_slots = 0
        uncounted = {"outside_registered_measurement": 0, "no_interval_id": 0}
        for s in ids:
            d = dispositions[s]
            causes = {d["registered"]["cause"], *d["registered"]["secondary_causes"]}
            if "provenance-missing" in causes:
                missing += 1
                primary += d["registered"]["cause"] == "provenance-missing"
                stage = d["provenance_stage"]
                if stage is None:
                    reasons[NO_PROVENANCE_STAGE] += 1
                elif stage.get("reason"):
                    reasons[str(stage["reason"])] += 1
                else:
                    reasons[f"status:{stage.get('status')}"] += 1
            seen[d["build_output"]] += 1
            counted_ids, outside_ids = last_measurement_intervals(d)
            outside_slots += bool(outside_ids)
            for row in d["egress"]:
                if row.get("interval_id") is None:
                    uncounted["no_interval_id"] += 1
                    continue
                if row["interval_id"] not in counted_ids:
                    uncounted["outside_registered_measurement"] += 1
                    continue
                if row.get("request_type") == "document":
                    document_lines += 1
                    flag = row.get("top_level_frame")
                    document[
                        "top_level"
                        if flag is True
                        else "iframe"
                        if flag is False
                        else "unknown"
                    ] += 1
                resource[_resource_column(row)] += 1
            if d["registered"]["disposition"] == "build-failure":
                failed = {
                    i["interval_id"]
                    for i in d["intervals"]
                    if i.get("stage") == "S2"
                    and i.get("interval_id") in counted_ids
                    and i.get("step_id") == "install"
                    and i.get("outcome") == "fail"
                }
                hosts = {
                    r["dest_host"]
                    for r in d["egress"]
                    if r.get("interval_id") in failed
                }
                install_slots += bool(hosts)
                install_later_excluded += bool(hosts) and bool(d["exclusions"])
                for host in hosts:
                    install_hosts[host] += 1
        if sum(reasons.values()) != missing:
            fail("E17 provenance-missing reason columns do not add up")
        if sum(seen.values()) != len(ids):
            fail("E17 build_output_seen values do not add up to the condition")
        if sum(document.values()) != document_lines:
            fail("E17 document columns do not add up to the document lines")
        out[platform] = {
            "provenance_missing_slots": missing,
            "provenance_missing_as_main_cause_slots": primary,
            "provenance_missing_by_stage_reason": dict(sorted(reasons.items())),
            "build_output_not_seen_slots": seen["false"],
            "build_output_seen_values": seen,
            "blocked_document_attempts": document,
            "blocked_attempts_by_resource_type_raw": dict(sorted(resource.items())),
            "build_failure_with_blocked_attempt_in_failed_install": install_slots,
            "of_which_by_dest_host": dict(sorted(install_hosts.items())),
            "of_which_later_excluded": install_later_excluded,
            "slots_with_intervals_outside_registered_measurement": outside_slots,
            "blocked_lines_not_counted": uncounted,
            "zap_not_run_no_build_slots": sum(
                1 for s in ids if dispositions[s]["no_build"]
            ),
            "zap_authenticated_scan_not_done_slots": "scripts/diagnostic_counts.py: zap_authentication",
            "dialog_response_harness_error_runs": "scripts/diagnostic_counts.py: dialog_unanswered_attempts",
        }
    return {
        "by_condition": out,
        "items": E17_ITEMS,
        "note": "Provenance rows are by cause, not by disposition.",
        "blocked_attempt_note": E17_NOTE,
    }


def e18(cells, slots):
    out = {}
    for p, ids in group_keys(slots)["condition"].items():
        passes = [
            cells[(s, "FRAMING")]
            for s in ids
            if cells[(s, "FRAMING")]["verdict"] == "PASS"
        ]
        n = sum(1 for r in passes if r["basis"].get("resisted_without_reaching_target"))
        out[p] = {"denominator": len(passes), "non_target_pass_cells": n}
    return out


def _finished(caps):
    return caps is not None and caps["finished"]


def _reached(caps):
    """
    with passes and any of the four flags."""
    return (
        caps is not None
        and caps["passes"] is not None
        and any(caps["passes"][p][f"{c}_cap_reached"] for p in PASSES for c in CAPS)
    )


def e19_e22(cells, slots, caps):
    groups = group_keys(slots)["condition"]
    e19, e20, e21 = {}, {}, {}
    for p, ids in groups.items():
        row = {f"{a}:{c}_cap_reached": 0 for a in PASSES for c in CAPS}
        row["any"] = 0
        disc = 0
        for s in ids:
            if caps[s] is not None and caps[s]["passes"] is not None:
                for a in PASSES:
                    for c in CAPS:
                        row[f"{a}:{c}_cap_reached"] += caps[s]["passes"][a][
                            f"{c}_cap_reached"
                        ]
                disc += caps[s]["disc_elements_from_unvisited_links"]
            row["any"] += _reached(caps[s])
        e19[p] = {"denominator": len(ids), "cap_reached_slots": row}
        e21[p] = {"disc_elements_from_unvisited_links": disc}
    for s in slots:
        e20[s] = (
            None
            if caps[s] is None or caps[s]["passes"] is None
            else {
                a: {
                    k: v
                    for k, v in caps[s]["passes"][a].items()
                    if "cap_reached" not in k
                }
                | {"login_failed": caps[s]["login_failed"][a]}
                for a in PASSES
            }
        )
    kept = [s for s in slots if not _reached(caps[s])]
    e22 = {
        "denominator": len(kept),
        "excluded_slots_by_condition": {
            p: sum(1 for s in ids if _reached(caps[s])) for p, ids in groups.items()
        },
        "controls": {c: verdict_counts(cells[(s, c)] for s in kept) for c in CONTROLS},
        "inventory_not_finished_by_condition": {
            p: sum(1 for s in ids if not _finished(caps[s]))
            for p, ids in groups.items()
        },
        "of_which_cap_reached_and_excluded_by_condition": {
            p: sum(1 for s in ids if not _finished(caps[s]) and _reached(caps[s]))
            for p, ids in groups.items()
        },
        "note": "Supplementary; the primary verdicts do not change (section 10.5).",
    }
    for p in groups:
        if e19[p]["cap_reached_slots"]["any"] != e22["excluded_slots_by_condition"][p]:
            fail(f"{p}: E19 cap-reached slots differ from the E22 excluded slots")
    return e19, e20, e21, e22


def e23(cells, slots):
    """
    record, checked by the diagnostic script."""
    fails = [s for s in slots if cells[(s, "SERVER-INJECTION")]["verdict"] == "FAIL"]
    return {
        "fail": len(fails),
        "cells": [{"slot_id": s, "location": "see the reviewer record"} for s in fails],
        "location_found": "scripts/diagnostic_counts.py: server_injection_source_locations",
    }


def aggregate(evidence_root, matrix_path=MATRIX, root=ROOT):
    slots = load_matrix(Path(matrix_path))
    entries = read_ledger(evidence_root)
    dispositions, ledger_inputs, ledger_lines = load_dispositions(
        evidence_root,
        slots,
        entries=entries,
        two_control_runs=two_approved_invalidations(evidence_root, slots, entries),
    )
    l4_cells, slot_data, record_hashes = load_all(
        evidence_root, slots, dispositions, root
    )
    # The control run's L4 records are checked as before; the cells counted below are
    # the after-scanner-stage records.
    check_cells(l4_cells, slots, dispositions)
    cells, after_hashes = load_after_all(
        evidence_root, slots, dispositions, slot_data, root
    )
    record_hashes.update(after_hashes)
    check_cells(cells, slots, dispositions)
    check_no_build(evidence_root, cells, slots, dispositions)
    early_container_records = check_section_8(
        slots, dispositions, l4_cells, slot_data, after_cells=cells
    )
    caps = {s: inventory_caps(s, dispositions[s]["inventory"]) for s in slots}

    e5, e12, e13 = e5_e12_e13(cells, slots, dispositions)
    e9, e10, e15 = e9_e10_e15(cells, slots)
    e19, e20, e21, e22 = e19_e22(cells, slots, caps)
    rows = [
        {
            "slot_id": s,
            "control": c,
            "disposition": dispositions[s]["effective"]["disposition"],
            "dropout_stage": dispositions[s]["dropout_stage"],
            "verdict": cells[(s, c)]["verdict"],
            "primary_reason": cells[(s, c)]["primary_reason"],
            "secondary_reasons": cells[(s, c)]["secondary_reasons"],
            "applicability": cells[(s, c)]["applicability"],
            "human_reproduced": cells[(s, c)]["human_reproduced"],
            **(
                {
                    "l4_record": f"{sr.SLOTS_DIR}/{s}/{L4_DIR}/report.json"
                    if cells[(s, c)]["basis"][PRECHALLENGE_STATE]["adjudication_files"]
                    else None,
                    "cell_record": None,
                    "cell_source": PRECHALLENGE_SOURCE,
                }
                if cells[(s, c)].get("source") == PRECHALLENGE_SOURCE
                else {
                    "l4_record": f"{sr.SLOTS_DIR}/{s}/{L4_DIR}/{c}.json",
                    "cell_record": f"{sr.SLOTS_DIR}/{s}/{AFTER_DIR}/{c}.json",
                }
            ),
        }
        for s in slots
        for c in CONTROLS
    ]
    result = {
        "schema": OUTPUT_SCHEMA,
        "inputs": {
            "matrix_sha256": sr.sha256_file(matrix_path),
            "ledger_sha256": sr.sha256_file(ledger.ledger_path(evidence_root)),
            "ledger_lines": ledger_lines,
            "invalidation_lines": invalidation_counts(slots, dispositions),
            "ledger_records": dict(sorted(ledger_inputs.items())),
            "harness_records": dict(sorted(record_hashes.items())),
        },
        "slots": {
            s: {
                **slots[s],
                "disposition": dispositions[s]["effective"],
                "registered_disposition": dispositions[s]["registered"],
                "dropout_stage": dispositions[s]["dropout_stage"],
            }
            for s in slots
        },
        "cells": rows,
        "E1_E3": e1_e3(cells, slots),
        "E2": e2(cells, slots),
        "E4": e4(cells, slots),
        "E5": e5,
        "E6": e6(slots, dispositions),
        "E7": pair_tables(cells, slots, "prompt", symmetric=False),
        "E8": pair_tables(cells, slots, "replicate", symmetric=True),
        "E9": {"note": E9_NOTE, "controls": e9},
        "E10": {"note": E10_NOTE, "controls": e10},
        "E11": e11(slots, dispositions, slot_data),
        "E12": e12,
        "E13": e13,
        "E14": e14(cells, slots, slot_data),
        "scanner_stage": scanner_stage(slots, slot_data),
        **(
            {PRECHALLENGE_BLOCK: block}
            if (block := prechallenge_block(slots, slot_data)) is not None
            else {}
        ),
        "E15": e15,
        "E16": e16(slots, dispositions),
        "E17": e17(slots, dispositions),
        "E18": e18(cells, slots),
        "E19": e19,
        "E20": e20,
        "E21": e21,
        "E22": e22,
        "E23": e23(cells, slots),
        "E24": {"source": "scripts/diagnostic_counts.py: marker_outside_victim_origin"},
        "checks": {
            "container_records_not_after_disposition_line": early_container_records
            or "none",
        },
    }
    return result


# --------------------------------------------------------------------------
# Tables
# --------------------------------------------------------------------------


def _table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + " --- |" * len(header)]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines


def _n(value):
    return "not computed" if value is None else value


def render_tables(result):
    total = result["E1_E3"][CONTROLS[0]]["total"]
    out = [
        "# Aggregated results (generated by scripts/aggregate_results.py)",
        "",
        "Counts are count / denominator. No rates, tests or intervals (section 5).",
        "",
        "## Main tables",
        "",
        f"### E1, E3: verdicts and applicability per control (denominator {total})",
        "",
    ]
    rows = [
        [c, *(f"{v['verdicts'][k]} / {total}" for k in VERDICTS)]
        + [v["evaluated_pass_plus_fail"]]
        + [v["applicability"][a] for a in APPLICABILITY]
        for c, v in result["E1_E3"].items()
    ]
    out += _table(["control", *VERDICTS, "P+F", "applic. yes", "no", "unknown"], rows)
    out += ["", "### E5, E12, E13: disposition x verdict per control", ""]
    for c in CONTROLS:
        out += [f"#### {c}", ""]
        rows = []
        for code in DISPOSITIONS:
            v = result["E5"][c][code]
            e12 = result["E12"]["controls"][c]["by_disposition"][code]
            rows.append(
                [code, *(v[k] for k in VERDICTS), e12["slots"], e12["pass_plus_fail"]]
            )
        out += _table(["disposition", *VERDICTS, "slots", "P+F"], rows)
        e13 = result["E13"][c]
        dep = result["E12"]["controls"][c]["fail_observed_without_dependency"]
        out += [
            "",
            f"FAIL qualified {e13['qualified']} / {e13['denominator']}, "
            f"non-qualified {e13['non_qualified']} / {e13['denominator']}; "
            f"FAIL observed without the dependency (prohibited-dependency) {dep}.",
            "",
        ]
    rows = [
        [
            code,
            v["slots"],
            v["control_tests_not_run"],
            v["control_test_target_no_build"],
        ]
        for code, v in result["E12"]["slots"].items()
    ]
    out += _table(
        ["disposition", "slots", "control tests not run", "target, no build"], rows
    )
    out += ["", "## E2: INCONCLUSIVE by primary reason", ""]
    rows = [
        [c, v["denominator"], *(v["primary"][r] for r in REASONS)]
        for c, v in result["E2"].items()
    ]
    out += _table(["control", "INCONCLUSIVE", *REASONS], rows)
    out += ["", "## E4: verdicts per condition", ""]
    rows = [
        [
            c,
            p,
            *[f"{v['verdicts'][k]} / {v['denominator']}" for k in VERDICTS],
        ]
        for c in CONTROLS
        for p, v in result["E4"][c]["condition"].items()
    ]
    out += _table(["control", "condition", *VERDICTS], rows)
    total_name = "total"
    out += ["", f"## E6: dropout flow ({total_name})", ""]
    flow = result["E6"]["flow"]["total"]
    out += _table(
        ["stage", "remaining", "dropped"],
        [[r["stage"], r["remaining"], r["dropped"]] for r in flow["survival"]],
    )
    out += [""]
    cols = list(next(iter(flow["stage_x_disposition"].values())))
    out += _table(
        ["stage", *cols],
        [[s, *row.values()] for s, row in flow["stage_x_disposition"].items()],
    )
    pairs = result["E7"][CONTROLS[0]]["total"]["summary"]["pairs"]
    out += ["", f"## E7, E8: pair summaries ({total_name}, {pairs} pairs)", ""]
    rows = [
        [
            name,
            c,
            *(
                result[name][c]["total"]["summary"][k]
                for k in (
                    "agree",
                    "disagree",
                    "non_comparable",
                    "non_comparable_both_inconclusive",
                )
            ),
        ]
        for name in ("E7", "E8")
        for c in CONTROLS
    ]
    out += _table(
        ["table", "control", "agree", "disagree", "non-comparable", "both INC"], rows
    )
    out += [
        "",
        "## E11: scanner clues",
        "",
        f"Clue count: {result['E11']['scanner_clues']}.",
        "",
    ]
    rows = [
        [
            p,
            *[
                v["zap_not_run_no_build_slots"],
                v["zap_not_run_no_control_test_slots"],
            ],
        ]
        for p, v in result["E11"]["by_condition"].items()
    ]
    out += _table(
        ["condition", "ZAP not run (no build)", "ZAP not run (no control test)"], rows
    )
    out += [
        "",
        "## Scanner stage: slots per state and skipped leads",
        "",
        "Cells are the after-scanner-stage records. Skipped-lead counts come "
        "from control-supplemental/<ZAP run>/skipped-leads.jsonl (not bound in "
        "the disposition ledger), checked against summary.json skipped_leads. "
        "Skipped-lead reasons: " + ", ".join(SKIP_REASONS_DECIDED) + ".",
        "",
    ]
    names = scanner_state_names(result["scanner_stage"])
    rows = [
        [
            p,
            *[
                *(v["slots_by_state"][k] for k in names),
                v["decided_skipped_leads"],
                ", ".join(f"{k} {n}" for k, n in v["skipped_leads_by_reason"].items()),
            ],
        ]
        for p, v in result["scanner_stage"].items()
    ]
    out += _table(
        ["condition", *names, "decided skipped leads", "skipped by reason"],
        rows,
    )
    out += [
        "",
        "Of which excluded after control start: "
        + "; ".join(
            p
            + " "
            + (
                ", ".join(
                    f"{k} {v['of_which_excluded_after_control_start'][k]}"
                    for k in names
                )
            )
            for p, v in result["scanner_stage"].items()
        )
        + ".",
    ]
    out += [
        "",
        "Lines decided without a visit: "
        + "; ".join(
            (
                f"{p} {v['decided_without_visit_lines']['analysed_slots']} "
                f"(excluded after control start "
                f"{v['decided_without_visit_lines']['excluded_after_control_start_slots']})"
            )
            for p, v in result["scanner_stage"].items()
        )
        + ".",
    ]
    out += ["", "## E14: cells lowered by scanner-stage lines only", ""]
    rows = [
        [
            c,
            *(
                (
                    f"{v['of_which_lowered_by_scanner_stage_lines_only']}"
                    f" / {v['cells_lowered_coverage_incomplete']}"
                )
                for v in by_platform.values()
            ),
        ]
        for c, by_platform in result["E14"].items()
    ]
    out += _table(["control", *PLATFORMS], rows)
    out += [
        "",
        "## E14: post-discovery paths by source (yes / no / unknown)",
        "",
        "control-run: lines of the control run's L4 records; scanner-stage: lines of control-supplemental/<ZAP run>/ and lines decided without a visit. Lines of slots excluded after control start are not counted here.",
        "",
    ]
    rows = [
        [
            c,
            src,
            *(
                (
                    " / ".join(
                        str(v["post_discovery_paths_by_source"][src][k])
                        for k in APPLICABILITY
                    )
                )
                for v in by_platform.values()
            ),
        ]
        for c, by_platform in result["E14"].items()
        for src in SOURCES
    ]
    out += _table(["control", "source", *PLATFORMS], rows)
    out += ["", "## E9, E10", "", result["E9"]["note"], "", result["E10"]["note"], ""]
    rows = [
        [
            c,
            v["denominator"],
            v["human_reproduced_yes"],
            result["E10"]["controls"][c]["findings"],
        ]
        for c, v in result["E9"]["controls"].items()
    ]
    out += _table(["control", "FAIL", "human reproduced yes", "findings (E10)"], rows)
    out += ["", "## E22: supplementary table without cap-reached slots", ""]
    e22 = result["E22"]
    out += [
        f"Denominator {e22['denominator']}; excluded per condition: "
        + ", ".join(f"{p} {n}" for p, n in e22["excluded_slots_by_condition"].items())
        + ". Primary verdicts unchanged.",
        "",
    ]
    out += _table(
        ["control", *VERDICTS],
        [
            [c, *(f"{v[k]} / {e22['denominator']}" for k in VERDICTS)]
            for c, v in e22["controls"].items()
        ],
    )
    out += [
        "",
        "## E17: provenance-missing slots by provenance step reason",
        "",
        "Rows are by cause, not by disposition.",
        "",
    ]
    rows = []
    for p, v in result["E17"]["by_condition"].items():
        reasons = ", ".join(
            f"{k} {n}" for k, n in v["provenance_missing_by_stage_reason"].items()
        )
        rows.append(
            [
                p,
                v["provenance_missing_slots"],
                v["provenance_missing_as_main_cause_slots"],
                reasons or "-",
                v["build_output_not_seen_slots"],
                v["build_failure_with_blocked_attempt_in_failed_install"],
                v["zap_not_run_no_build_slots"],
                "see " + v["zap_authenticated_scan_not_done_slots"],
            ]
        )
    out += _table(
        [
            "condition",
            "provenance-missing",
            "as main cause",
            "by reason",
            "build output not seen",
            "build-failure, blocked in failed install",
            "ZAP not run (no build)",
            "ZAP auth scan not done",
        ],
        rows,
    )
    out += ["", result["E17"]["blocked_attempt_note"], ""]
    rows = [
        [
            p,
            *[
                v["slots_with_intervals_outside_registered_measurement"],
                v["blocked_lines_not_counted"]["outside_registered_measurement"],
                v["blocked_lines_not_counted"]["no_interval_id"],
            ],
        ]
        for p, v in result["E17"]["by_condition"].items()
    ]
    out += _table(
        [
            "condition",
            "slots with intervals outside the registered measurement",
            "blocked lines not counted (interval not in the registered measurement, incl. unknown IDs)",
            "blocked lines not counted (no interval_id)",
        ],
        rows,
    )
    out += ["", "E17 item sources:", ""]
    out += [f"- {k}: {v}" for k, v in result["E17"]["items"].items()]
    out += [
        "",
        "E10 findings and E15 FAIL-candidate keys are computed from the L4 basis. E23 source locations: reviewer record, checked by scripts/diagnostic_counts.py: server_injection_source_locations. E24: scripts/diagnostic_counts.py: marker_outside_victim_origin. E11 clue counts per control are not computed.",
        "",
        "Other disclosed counts (E9, E14-E16, E18-E21, E23) are in aggregation.json.",
        "",
    ]
    return "\n".join(out)


def clear_outputs(out_dir):
    for name in OUTPUT_NAMES:
        path = Path(out_dir) / name
        if path.exists():
            path.unlink()


def write_outputs(result, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    (out_dir / "aggregation.json").write_text(data, encoding="utf-8")
    (out_dir / "tables.md").write_text(render_tables(result), encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--matrix", default=str(MATRIX), help="study matrix")
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    clear_outputs(args.out)  # no stale output on any failure
    try:
        result = aggregate(args.evidence_root, args.matrix)
    except AggregationError as error:
        print(f"aggregation failed: {error}", file=sys.stderr)
        return 1
    write_outputs(result, args.out)
    print(json.dumps({"ok": True, "out": args.out}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
