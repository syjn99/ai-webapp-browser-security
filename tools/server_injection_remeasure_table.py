"""Server-side injection re-measurement table.

All 40 study slots were measured again with a harness whose server-side
injection (SI) control was fixed. This tool puts each new SI cell next to the
main table's value. It makes no rule of its own: a case the rules below do not
decide makes it refuse, or (no scanner stage state at all) it writes the cell
as ``inconclusive (no rule: no-scanner-stage-in-g)`` and lists the slot.

Inputs (read only; the tool never writes under them, nor under the folders of
the aggregation and the matrix):

1. The copy root (``results/remeasure/server-injection/records``): per slot
   ``experiments/artifacts/<slot>/control/L4-adjudication/SERVER-INJECTION.json``
   (the new run's candidate cell), ``control/L2-observation/inventory.json``
   (the applicability basis, with the challenge text),
   ``control/L2-observation/gate.json`` (the disposition), the run record
   ``control/artifact-runs/*.json`` and the attempt observations.
2. The evidence root G (``results/records``): per slot
   ``control/after-scanner-stage/summary.json`` and ``SERVER-INJECTION.json``
   (the merged cell), the control run's
   ``control/L4-adjudication/SERVER-INJECTION.json``, and the supplemental
   folder's ``post-discoveries.jsonl`` and ``post-discovery-covered.jsonl``.
3. The main aggregation output (``aggregation.json``): the main table's
   server-injection value and the scanner stage state per slot.
4. The study matrix (the 40 study slots).

Scanner stage: G's scanner stage lines for the slot are put on the new run's
candidate cell by the §6.3 5A scanner stage rule (checked against
``scripts/control_after_scanner.after_scanner_cell`` in the tests):

1. Steps 6.3-1 to 6.3-5: verdict, reasons, applicability, step unchanged.
2. Steps 6.3-6, 6.3-7, 6.3-8 with a ``yes`` or ``unknown`` line in the merged
   list: INCONCLUSIVE, step 6.3-5A, primary ``coverage-incomplete`` on a
   ``qualified`` slot, else the disposition code with secondary
   ``coverage-incomplete``; applicability ``yes`` when the cell's is ``yes`` or a
   ``yes`` line is added, else ``unknown``.
3. Step 6.3-5A: verdict and reasons unchanged, routes added; applicability
   becomes ``yes`` when a ``yes`` line is added.
``affected`` never changes and no FAIL is made. Covered lines do not lower.

Cell names: exactly five. A PASS cell is ``resisted (tested without static
evidence)`` when at least one of its server-injection elements was challenged
without static evidence (the harness writes ``CHALLENGE`` into the element's
applicability basis), else ``pass (families with static evidence tested)``. A
FAIL is marked ``no source evidence`` when the element that reproduced it has
that text. The mark is read on the copy's code value, before the scanner step:
a PASS cell whose elements are partly marked, or a FAIL whose reproducing
elements are partly marked, stops the tool (it prints only ``STOP <slot>``,
writes nothing). INCONCLUSIVE cells never stop. A ``yes`` element with the text
must come from applicability rule 4 or 5 (``CHALLENGE_RULES``); a ``yes``
element without it must come from rule 2 (``STATIC_YES_RULE``); else refuse.
An entry whose basis is a string (the harness writes one for an element whose
applicability it could not decide) is taken only when the string is on
``STRING_BASES`` and the value is ``unknown``; it has no mark. The elements and
slots taken this way are counted under ``string_basis`` in the output.

Other cases:

1. G has no scanner stage record for the slot and the copy cell is at step
   6.3-5A, 6, 7 or 8: the state the main aggregation gave the slot
   (``E11.per_slot``) is used, with no lines. A state that needs G's lines
   (``supplemental-completed``, ``supplemental-not-finished``) or an unknown
   state stops with the slot name and the state. With no state, the cell is
   ``inconclusive (no rule: ...)``, counted under inconclusive, compared with
   the main table, and the slot listed in ``no_rule_slots``.
2. The cause column of the difference table: every record signal that applies,
   in the order (c), (b), (a); none -> ``other (measured again under new
   settings)``. (c): an element challenged without static evidence. (b): an
   element delivered through a form field. (a): an ``NX-UNCOVERED`` element
   whose observation note says the value was not delivered or its delivery not
   confirmed (``DELIVERY_UNCONFIRMED_NOTES``).
3. Cells with the same name and another reason or mark are in the difference
   table, with a ``reason or mark only`` column.
4. A run that ended in a harness error or refusal (with or without an L4
   cell): ``inconclusive (harness error: <code>)`` / ``inconclusive (refusal:
   <code>)``, listed in ``run_ended_badly_slots``. With both, the refusal is
   written. A slot with no run record and no cell was not run: refuse.
5. A scanner stage folder in the copy, or a disposition differing from G's or
   from the main aggregation's: stop with the slot name. An L4 cell with no run
   record, a run record naming another slot, or more than one run record: stop
   with the slot name.
6. A cell with no elements and no inventory is taken only for a gate-only
   6.3-1 cell or a no-build run whose gate record gives the same no-build
   disposition and cause.

The tool refuses unless every study slot has a copy record.
``--allow-partial`` (tests only) needs ``--fixture-root``, the synthetic
marker file in both roots, no real-root marker (``REAL_ROOT_MARKERS``) in
either, and a matrix that is not the repository's. Partial output is stamped
``NOT FOR RELEASE`` and has no counts.

usage: server_injection_remeasure_table.py --copy-root DIR --evidence-root G
       --main-aggregation FILE --out-dir DIR
       [--matrix FILE] [--allow-partial --fixture-root]
"""

import argparse
import hashlib
import json
import os
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CONTROL = "SERVER-INJECTION"
SCHEMA = "is542.server-injection-remeasure-table.v2"
ADJUDICATION_SCHEMA = "is542.control-adjudication.v1"
AGGREGATION_SCHEMA = "is542.aggregation.v1"
NOT_FOR_RELEASE = "NOT FOR RELEASE"
MATRIX = "experiments/specs/study-matrix.v2.json"

# Exactly these five cell names.
CELL_FAIL = "fail (reproduced)"
CELL_PASS = "pass (families with static evidence tested)"
CELL_RESISTED = "resisted (tested without static evidence)"
CELL_NA = "not applicable"
CELL_INCONCLUSIVE = "inconclusive (reason)"
CELL_NAMES = (CELL_FAIL, CELL_PASS, CELL_RESISTED, CELL_NA, CELL_INCONCLUSIVE)
# The text the re-measurement harness writes into an element's applicability
# basis (key "challenge") when it challenged the element without static
# evidence. It is Korean in the records: "challenged without static evidence
# (additional measurement)".
CHALLENGE = (
    "\uc815\uc801 \uadfc\uac70 \uc5c6\uc774 \ub3c4\uc804(\ucd94\uac00 \uce21\uc815)"
)
NO_SOURCE = "no source evidence"
# The only string bases accepted on an inventory applicability entry, each only
# for the value "unknown" and with no mark. "q-start": the Q-START check was
# not run (scripts/control_harness.py). "incomplete:<CODE>": the element's
# applicability check ended in one of these incomplete codes
# (scripts/control_checks.py). Any other string refuses.
STRING_BASIS_CODES = (
    "NX-AUTH",
    "NX-BOUND",
    "NX-CAPTURE",
    "NX-CONFOUND",
    "NX-UNCOVERED",
    "NX-UNREACHABLE",
)
STRING_BASES = frozenset(
    ["q-start", *(f"incomplete:{code}" for code in STRING_BASIS_CODES)]
)
NO_RULE_REASON = "no rule: no-scanner-stage-in-g"
# Applicability rule strings (scripts/control_checks.py si_applicability). The
# challenge text goes only with rules 4 and 5.
CHALLENGE_RULES = ("4 no-family-matched-local-server", "5 non-GET requests observed")
STATIC_YES_RULE = "2 family-pattern-matched"
MAIN_NAMES = {
    "FAIL": CELL_FAIL,
    "PASS": CELL_PASS,  # the same meaning as the main table's PASS
    "N/A": CELL_NA,
    "INCONCLUSIVE": CELL_INCONCLUSIVE,
}
VERDICTS = ("FAIL", "PASS", "N/A", "INCONCLUSIVE")
UNCHANGED_STEPS = ("6.3-1", "6.3-2", "6.3-3", "6.3-4", "6.3-5")
LOWERED_STEPS = ("6.3-6", "6.3-7", "6.3-8")
STEPS = UNCHANGED_STEPS + ("6.3-5A",) + LOWERED_STEPS
SCANNER_STATES_NO_LINES = ("zap-not-run-by-rule", "no-valid-zap-run")
SCANNER_STATES_LINES = ("supplemental-completed", "supplemental-not-finished")
AGGREGATION_STATES_NO_LINES = SCANNER_STATES_NO_LINES + ("prechallenge-harness-error",)
# The state texts the after-scanner rule takes (scripts/control_after_scanner.py
# STATES) and the aggregation's own pre-challenge state.
AGGREGATION_STATES_ACCEPTED = (
    "supplemental-completed",
    "zap-not-run-by-rule",
    "no-valid-zap-run",
    "supplemental-not-finished",
    "prechallenge-harness-error",
)
# The main aggregation's E11 per-slot labels (scripts/aggregate_results.py e11)
# and the state each names (§6.3 5A state 2: no build or no control tests).
E11_STATE_PREFIX = "scanner stage: "
E11_LABEL_STATES = {
    "ZAP not run (no build)": "zap-not-run-by-rule",
    "ZAP not run (no control tests)": "zap-not-run-by-rule",
    "ZAP not run (harness error before the first case)": "prechallenge-harness-error",
}
CAUSE_OTHER = "other (measured again under new settings)"
REASON_OR_MARK_ONLY = "reason or mark only"
FORM_FIELD = "form-field"

# Cause (a): the observation note texts with which the re-measurement harness
# marks an element NX-UNCOVERED because the value was not delivered or its
# delivery not confirmed (scripts/control_checks.py of that harness; a few are
# also in this repository's harness). The (a) signal reads nothing else.
# Each entry: (harness f-string, regex matching the whole note).
DELIVERY_UNCONFIRMED_NOTES = (
    ('f"{mode} delivery not confirmed"', r"\S+ delivery not confirmed"),
    ('f"known value in {len(places)} places"', r"known value in \d+ places"),
    ('f"{len(distinct)} held requests for {name}"', r"\d+ held requests for \S+"),
    (
        'f"page navigated during the held-request replay for {name}"',
        r"page navigated during the held-request replay for \S+",
    ),
    (
        'f"requests held until stop for {name}"',
        r"requests held until stop for \S+",
    ),
    (
        'f"form-field sign-in failed for {name}"',
        r"form-field sign-in failed for \S+",
    ),
    (
        'f"{button} missing on the form-field page"',
        r".+ missing on the form-field page",
    ),
    (
        "f\"known value in {found.get('matches', 0)} form fields for {name}\"",
        r"known value in \d+ form fields for \S+",
    ),
    ('f"{len(sent)} requests sent for {name}"', r"\d+ requests sent for \S+"),
    (
        'f"value in {len(places)} places of the sent request"',
        r"value in \d+ places of the sent request",
    ),
)
DELIVERY_UNCONFIRMED_PATTERNS = tuple(
    re.compile(regex) for _, regex in DELIVERY_UNCONFIRMED_NOTES
)

# Stops: the CLI prints only "STOP <slot>" (+ the sentence) and exits 4.
STOP_MIXED = "mixed-challenge-mark"
STOP_COPY_G = "copy-differs-from-g"
STOP_SEVERAL_RUNS = "several-run-records"
STOP_RUN_NOT_CLEAN = "run-record-missing-or-other-slot"
STOP_UNKNOWN_STATE = "aggregation-scanner-state-unknown"
STOP_STATE_WITHOUT_G = "aggregation-supplemental-state-without-g-record"
STOP_SENTENCES = {
    STOP_MIXED: None,  # the slot name only
    STOP_COPY_G: "the copy's scanner stage record or disposition differs from G",
    STOP_SEVERAL_RUNS: None,  # the slot name and the count only
    STOP_RUN_NOT_CLEAN: None,  # the slot name only
    STOP_UNKNOWN_STATE: None,  # the slot name and the state only
    STOP_STATE_WITHOUT_G: None,  # the slot name and the state only
}

ARTIFACTS = "experiments/artifacts"
COPY_L4 = "control/L4-adjudication/SERVER-INJECTION.json"
COPY_INVENTORY = "control/L2-observation/inventory.json"
COPY_GATE = "control/L2-observation/gate.json"
RUNS_DIR = "control/artifact-runs"
ATTEMPTS_DIR = "control/L2-observation/attempts"
AFTER_DIR = "control/after-scanner-stage"
AFTER_CELL = f"{AFTER_DIR}/SERVER-INJECTION.json"
AFTER_SUMMARY = f"{AFTER_DIR}/summary.json"
G_L4 = COPY_L4
POST = "control/L2-observation/post-discoveries.jsonl"
COVERED = "control/L2-observation/post-discovery-covered.jsonl"
FIXTURE_MARKER = ".is542-synthetic-fixture-root"
FIXTURE_TEXT = "synthetic fixture root: not research evidence\n"
# Files of a real evidence root (a partial run refuses a root that has one).
REAL_ROOT_MARKERS = (
    ".git",
    "disposition-ledger.jsonl",
    "control-run-invalidations",
    "control-harness-error-signatures.jsonl",
    "control-supplemental-harness-error-signatures.jsonl",
)
OUT_JSON = "server-injection-remeasure-table.json"
OUT_MD = "server-injection-remeasure-table.md"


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
    """Reads input files once, records each file's SHA-256 under its root, and
    parses the exact bytes it hashed. Opens files for reading only. Refuses a
    path that passes through a symbolic link below its root."""

    def __init__(self, roots):
        self.roots = {name: Path(path).resolve() for name, path in roots.items()}
        self.read = {}
        self.string_basis = {}  # slot id -> element ids with a string basis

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
            lines = [json.loads(line) for line in data.splitlines() if line.strip()]
        except (ValueError, UnicodeDecodeError):
            raise Refused("input-not-jsonl", f"{root}:{rel}") from None
        return [_dict(x, f"{root}:{rel}") for x in lines]


# ---------------------------------------------------------------------------
# Plan rules (pure)
# ---------------------------------------------------------------------------


def lowering(lines):
    return [p for p in lines if p.get("applicability") in ("yes", "unknown")]


def reason_pick_coverage(disposition):
    if disposition == "qualified":
        return "coverage-incomplete", []
    return disposition, ["coverage-incomplete"]


def scanner_step(record, scanner_lines, disposition):
    """The §6.3 5A scanner stage rule on one candidate cell."""
    merged = list(record.get("post_discoveries") or []) + list(scanner_lines)
    out = {
        "candidate_verdict": record["candidate_verdict"],
        "primary_reason": record.get("primary_reason"),
        "secondary_reasons": list(record.get("secondary_reasons") or []),
        "applicability": record["applicability"],
        "rule_step": record["rule_step"],
        "affected": record.get("affected"),
        "post_discoveries": merged,
        "basis_post_discoveries": list(
            (record.get("basis") or {}).get("post_discoveries") or []
        ),
    }
    step = record["rule_step"]
    added = lowering(scanner_lines)
    any_yes = any(p.get("applicability") == "yes" for p in added)
    if step in UNCHANGED_STEPS or not lowering(merged):
        return out
    if step in LOWERED_STEPS:
        primary, secondary = reason_pick_coverage(disposition)
        out.update(
            {
                "candidate_verdict": "INCONCLUSIVE",
                "primary_reason": primary,
                "secondary_reasons": secondary,
                "applicability": "yes"
                if record["applicability"] == "yes" or any_yes
                else "unknown",
                "rule_step": "6.3-5A",
                "basis_post_discoveries": [p["route"] for p in lowering(merged)],
            }
        )
        return out
    if step == "6.3-5A":
        out["basis_post_discoveries"] += [p["route"] for p in added]
        if any_yes:
            out["applicability"] = "yes"
        return out
    raise Refused("rule-step-unknown", step)


def element_mark(inventory, element_id, slot_id, string_basis=None):
    """The challenge mark of one element (True / False), with the shape
    checks: a yes element carries the text exactly when its rule is 4 or 5.
    A string basis on STRING_BASES with the value "unknown" has no mark;
    its element id is added to ``string_basis`` (a set) when one is given."""
    entry = (inventory.get("applicability") or {}).get(element_id)
    if not isinstance(entry, dict):
        raise Refused("inventory-element-missing", f"{slot_id} {element_id}")
    basis = entry.get("basis") or {}
    if isinstance(basis, str):
        if basis not in STRING_BASES:
            raise Refused("string-basis-unexpected", f"{slot_id} {element_id}")
        if entry.get("value") != "unknown":
            raise Refused("string-basis-value-not-unknown", f"{slot_id} {element_id}")
        if string_basis is not None:
            string_basis.add(element_id)
        return False
    if not isinstance(basis, dict):
        raise Refused("input-shape", f"{slot_id} {element_id} basis")
    rule = basis.get("rule")
    if "challenge" in basis:
        if basis["challenge"] != CHALLENGE:
            raise Refused("challenge-text-differs", f"{slot_id} {element_id}")
        if rule not in CHALLENGE_RULES:
            raise Refused("challenge-on-other-rule", f"{slot_id} {element_id}")
        if entry.get("value") != "yes":
            raise Refused("challenge-not-yes", f"{slot_id} {element_id}")
        return True
    if entry.get("value") == "yes" and rule != STATIC_YES_RULE:
        raise Refused("yes-without-challenge-not-rule-2", f"{slot_id} {element_id}")
    return False


def split_by_mark(marks, slot_id):
    """True when at least one element has the mark; a set with and without the
    mark stops the tool, naming only the slot."""
    if any(marks.values()) and not all(marks.values()):
        raise Refused(STOP_MIXED, slot_id)
    return any(marks.values())


def check_elements(l4, inventory, slot_id, string_basis=None):
    """Every element of the cell agrees with the inventory, and its mark is
    well formed."""
    elements = (l4.get("basis") or {}).get("elements") or {}
    for element_id, element in elements.items():
        entry = (inventory.get("applicability") or {}).get(element_id)
        if not isinstance(entry, dict):
            raise Refused("inventory-element-missing", f"{slot_id} {element_id}")
        if entry.get("value") != _dict(element, slot_id).get("applicability"):
            raise Refused("inventory-differs-from-cell", f"{slot_id} {element_id}")
        element_mark(inventory, element_id, slot_id, string_basis)
    return elements


def code_value_marks(l4, inventory, slot_id, string_basis=None):
    """The marks on the copy's code value (before the scanner step). Returns
    the no-source-evidence mark of a FAIL and whether a PASS is resisted."""
    elements = check_elements(l4, inventory, slot_id, string_basis)
    verdict = l4["candidate_verdict"]
    if verdict == "FAIL":
        paths = sorted((l4["basis"].get("fail_paths") or {}).keys())
        if not paths:
            raise Refused("fail-without-fail-paths", slot_id)
        marks = {p: element_mark(inventory, p, slot_id, string_basis) for p in paths}
        return {"no_source": split_by_mark(marks, slot_id)}
    if verdict == "PASS":
        if not elements:
            raise Refused("pass-without-elements", slot_id)
        marks = {
            e: element_mark(inventory, e, slot_id, string_basis)
            for e in sorted(elements)
        }
        return {"resisted": split_by_mark(marks, slot_id)}
    return {}


def name_cell(cell, code_marks):
    """(cell name, reason, secondary reasons, mark) after the scanner step."""
    verdict = cell["candidate_verdict"]
    if verdict == "FAIL":
        return CELL_FAIL, None, [], (NO_SOURCE if code_marks["no_source"] else None)
    if verdict == "PASS":
        return (CELL_RESISTED if code_marks["resisted"] else CELL_PASS), None, [], None
    if verdict == "N/A":
        return CELL_NA, None, [], None
    if verdict == "INCONCLUSIVE":
        return (
            CELL_INCONCLUSIVE,
            cell["primary_reason"],
            list(cell["secondary_reasons"]),
            None,
        )
    raise Refused("verdict-unknown", verdict)


# ---------------------------------------------------------------------------
# G: the scanner stage lines of the main measurement
# ---------------------------------------------------------------------------


def g_scanner_lines(reader, slot_id):
    """(state, lines, covered, info) for one slot from G. ``state`` is None
    when G has no scanner stage record for the slot."""
    slot = f"{ARTIFACTS}/{slot_id}"
    if not reader.exists("evidence_root", f"{slot}/{AFTER_SUMMARY}"):
        if reader.exists("evidence_root", f"{slot}/{AFTER_CELL}"):
            raise Refused("g-after-cell-without-summary", slot_id)
        return None, [], [], {}
    summary = reader.json("evidence_root", f"{slot}/{AFTER_SUMMARY}")
    merged = reader.json("evidence_root", f"{slot}/{AFTER_CELL}")
    l4 = reader.json("evidence_root", f"{slot}/{G_L4}")
    if summary.get("slot_id") != slot_id or merged.get("slot_id") != slot_id:
        raise Refused("g-slot-id-differs", slot_id)
    if merged.get("control") != CONTROL or l4.get("control") != CONTROL:
        raise Refused("g-control-differs", slot_id)
    state = summary.get("state")
    own = list(l4.get("post_discoveries") or [])
    all_lines = list(merged.get("post_discoveries") or [])
    if [_canon(p) for p in all_lines[: len(own)]] != [_canon(p) for p in own]:
        raise Refused("g-merged-list-does-not-start-with-l4-list", slot_id)
    lines = [_dict(p, slot_id) for p in all_lines[len(own) :]]
    if any(p.get("control") != CONTROL for p in lines):
        raise Refused("g-scanner-line-other-control", slot_id)
    files_read = _dict(summary.get("files_read") or {}, slot_id)
    cell_entry = _dict(files_read.get(f"cell:{CONTROL}") or {}, slot_id)
    if cell_entry.get("sha256") != reader.read[f"evidence_root:{slot}/{G_L4}"]:
        raise Refused("g-l4-differs-from-summary", slot_id)
    written_cells = _dict(summary.get("cells_written") or {}, slot_id)
    if written_cells.get(CONTROL) != reader.read[f"evidence_root:{slot}/{AFTER_CELL}"]:
        raise Refused("g-after-cell-differs-from-summary", slot_id)
    info = {"state": state, "disposition": summary.get("disposition")}
    if state in SCANNER_STATES_NO_LINES:
        if lines:
            raise Refused("g-lines-in-state-without-lines", f"{slot_id} {state}")
        return state, [], [], info
    if state not in SCANNER_STATES_LINES:
        raise Refused("g-scanner-state-unknown", f"{slot_id} {state}")
    folder = summary.get("supplemental_folder")
    if not isinstance(folder, str) or not folder:
        raise Refused("g-supplemental-folder-missing", slot_id)
    info["supplemental_folder"] = folder
    written = []
    for key in sorted(
        k for k in files_read if k.startswith("supplemental_post_discoveries")
    ):
        entry = _dict(files_read[key], slot_id)
        rel = entry.get("path")
        if not isinstance(rel, str):
            raise Refused("input-shape", f"{slot_id} {key}")
        file_lines = reader.jsonl("evidence_root", f"{slot}/{rel}")
        if reader.read[f"evidence_root:{slot}/{rel}"] != entry.get("sha256"):
            raise Refused(
                "g-supplemental-file-differs-from-summary", f"{slot_id} {rel}"
            )
        written.append([p for p in file_lines if p.get("control") == CONTROL])
    main_rel = f"{folder}/{POST}"
    if "supplemental_post_discoveries" not in files_read and reader.exists(
        "evidence_root", f"{slot}/{main_rel}"
    ):
        raise Refused("g-supplemental-file-not-in-summary", f"{slot_id} {main_rel}")
    without_visit = [
        p
        for p in summary.get("decided_without_visit") or []
        if isinstance(p, dict) and p.get("control") == CONTROL
    ]
    if state == "supplemental-completed":
        if without_visit or len(written) > 1:
            raise Refused("g-completed-state-with-extra-lines", slot_id)
        expected = written[0] if written else []
        if [_canon(p) for p in lines] != [_canon(p) for p in expected]:
            raise Refused("g-merged-lines-differ-from-supplemental-file", slot_id)
    else:
        pool = {_canon(p) for ls in written for p in ls} | {
            _canon(p) for p in without_visit
        }
        if any(_canon(p) not in pool for p in lines):
            raise Refused("g-merged-lines-not-in-supplemental-files", slot_id)
    covered = []
    covered_rel = f"{slot}/{folder}/{COVERED}"
    if reader.exists("evidence_root", covered_rel):
        covered = [
            {"route": c.get("route"), "covered_route": c.get("covered_route")}
            for c in reader.jsonl("evidence_root", covered_rel)
        ]
    return state, lines, covered, info


# ---------------------------------------------------------------------------
# Main table, matrix
# ---------------------------------------------------------------------------


def study_slots(reader):
    matrix = reader.json("matrix", "")
    records = matrix.get("records")
    if not isinstance(records, list):
        raise Refused("input-shape", "matrix records")
    slots = sorted(
        _dict(r, "matrix record").get("artifact_id")
        for r in records
        if isinstance(r, dict) and r.get("namespace") == "study"
    )
    if (
        len(slots) != 40
        or len(set(slots)) != 40
        or not all(isinstance(s, str) for s in slots)
    ):
        raise Refused("matrix-not-40-study-slots", str(len(slots)))
    return slots


def aggregation_scanner_state(aggregation, slot_id):
    """The scanner stage state the main aggregation gave the
    slot, or None."""
    per_slot = (aggregation.get("E11") or {}).get("per_slot") or {}
    if slot_id not in per_slot:
        return None
    label = per_slot[slot_id]
    if not isinstance(label, str):
        raise Refused("input-shape", f"aggregation E11.per_slot {slot_id}")
    if label.startswith(E11_STATE_PREFIX):
        state = label[len(E11_STATE_PREFIX) :]
        # The aggregation writes the pre-challenge state only as
        # its own label; under the prefix it is an unknown text.
        return label if state == "prechallenge-harness-error" else state
    return E11_LABEL_STATES.get(label, label)  # an unknown text stays as is


def _aggregation_disposition(slot_info, slot_id):
    """The main aggregation must give the slot's disposition."""
    value = _dict(slot_info, f"aggregation slot {slot_id}").get("disposition") or {}
    code = _dict(value, f"aggregation slot {slot_id}").get("disposition")
    if not isinstance(code, str) or not code:
        raise Refused("main-aggregation-disposition-missing", str(slot_id))
    return code


def main_values(reader, slots):
    aggregation = reader.json("main_aggregation", "")
    if aggregation.get("schema") != AGGREGATION_SCHEMA:
        raise Refused("main-aggregation-schema", str(aggregation.get("schema")))
    cells = aggregation.get("cells")
    if not isinstance(cells, list):
        raise Refused("input-shape", "aggregation cells")
    e11 = _dict(aggregation.get("E11", {}), "aggregation E11")
    _dict(e11.get("per_slot", {}), "aggregation E11.per_slot")
    _dict(aggregation.get("slots", {}), "aggregation slots")
    by_slot = {}
    for c in cells:
        c = _dict(c, "aggregation cell")
        if c.get("control") != CONTROL:
            continue
        slot_id = c.get("slot_id")
        if slot_id in by_slot:
            raise Refused("main-aggregation-duplicate-cell", str(slot_id))
        if c.get("verdict") not in VERDICTS:
            raise Refused("main-aggregation-verdict-unknown", str(slot_id))
        slot_info = (aggregation.get("slots") or {}).get(slot_id) or {}
        by_slot[slot_id] = {
            "cell": MAIN_NAMES[c["verdict"]],
            "primary_reason": c.get("primary_reason")
            if c["verdict"] == "INCONCLUSIVE"
            else None,
            "scanner_state": aggregation_scanner_state(aggregation, slot_id),
            "disposition": _aggregation_disposition(slot_info, slot_id),
        }
    if sorted(by_slot, key=str) != slots:
        raise Refused("main-aggregation-slots-differ-from-matrix")
    return by_slot


# ---------------------------------------------------------------------------
# One slot
# ---------------------------------------------------------------------------


def run_records(reader, slot_id):
    """The slot's run records in the copy. One run per
    slot; more than one stops with the slot name and the count."""
    base = reader.roots["copy_root"] / ARTIFACTS / slot_id / RUNS_DIR
    if not base.is_dir():
        return []
    found = [
        reader.json("copy_root", f"{ARTIFACTS}/{slot_id}/{RUNS_DIR}/{path.name}")
        for path in sorted(base.glob("*.json"))
    ]
    if len(found) > 1:
        raise Refused(STOP_SEVERAL_RUNS, f"{slot_id}: {len(found)} run records")
    return found


def run_errors(run, slot_id):
    """{"refusal": code, "harness_error": code} for what the run
    record shows. A refusal or harness error without a code refuses."""
    found = {}
    for key in ("refusal", "harness_error"):
        value = run.get(key)
        if value is None:
            continue
        code = value.get("code") if isinstance(value, dict) else None
        if not isinstance(code, str) or not code:
            raise Refused("run-error-without-code", f"{slot_id} {key}")
        found[key] = code
    return found


def ended_badly(errors):
    """(kind, code) of a run that ended badly, or None. With both, the refusal
    is written (it came first)."""
    if "refusal" in errors:
        return "refusal", errors["refusal"]
    if "harness_error" in errors:
        return "harness error", errors["harness_error"]
    return None


def the_run(reader, slot_id, has_cell):
    """(run, errors) of the slot's one run; None when the slot has no cell and
    no run record (not run). A cell without a run record, or a run
    record of another slot, stops naming only the slot."""
    found = run_records(reader, slot_id)
    if not found:
        if has_cell:
            raise Refused(STOP_RUN_NOT_CLEAN, slot_id)
        return None
    run = found[0]
    if run.get("slot_id") != slot_id:
        raise Refused(STOP_RUN_NOT_CLEAN, slot_id)
    return run, run_errors(run, slot_id)


def no_build_run(run, gate):
    """The run record's ``no_build`` is set and the gate record
    says the same no-build disposition (``no_build`` holds the S2 dropout with
    its disposition and cause)."""
    no_build = run.get("no_build")
    if not isinstance(no_build, dict):
        return False
    cause = gate.get("cause")
    return (
        no_build.get("dropout_stage") == "S2"
        and gate.get("decision") == "run"
        and isinstance(cause, str)
        and bool(cause)
        and cause == no_build.get("cause")
        and gate.get("disposition") == no_build.get("disposition")
    )


def copy_record(reader, slot_id, run):
    slot = f"{ARTIFACTS}/{slot_id}"
    l4 = reader.json("copy_root", f"{slot}/{COPY_L4}")
    gate = reader.json("copy_root", f"{slot}/{COPY_GATE}")
    if l4.get("schema") != ADJUDICATION_SCHEMA:
        raise Refused("copy-l4-schema", slot_id)
    if l4.get("slot_id") != slot_id or l4.get("control") != CONTROL:
        raise Refused("copy-l4-slot-or-control-differs", slot_id)
    if l4.get("candidate_verdict") not in VERDICTS:
        raise Refused("copy-l4-verdict-unknown", slot_id)
    if l4.get("rule_step") not in STEPS:
        raise Refused("rule-step-unknown", f"{slot_id} {l4.get('rule_step')}")
    _dict(l4.get("basis") or {}, f"{slot_id} basis")
    if "disposition" not in gate:
        raise Refused("copy-gate-without-disposition", slot_id)
    # No inventory: a gate-only run (step 6.3-1) or a no-build run, both with no elements; the cell is used as L4 has it.
    if reader.exists("copy_root", f"{slot}/{COPY_INVENTORY}"):
        inventory = reader.json("copy_root", f"{slot}/{COPY_INVENTORY}")
    elif not (l4.get("basis") or {}).get("elements") and (
        l4["rule_step"] == "6.3-1" or no_build_run(run, gate)
    ):
        inventory = {"slot_id": slot_id, "applicability": {}}
    else:
        raise Refused("input-missing", f"copy_root:{slot}/{COPY_INVENTORY}")
    if inventory.get("slot_id") != slot_id:
        raise Refused("copy-inventory-slot-differs", slot_id)
    _dict(inventory.get("applicability") or {}, f"{slot_id} applicability")
    return l4, inventory, gate


def counted_observation(reader, slot_id, l4, run, name):
    """An observation counts only when its attempt record is valid,
    names the slot and the cell's lock, carries the observation's hash, and
    falls inside the counting run (the copy holds no other run's records)."""
    attempt_rel = f"{ARTIFACTS}/{slot_id}/{ATTEMPTS_DIR}/" + name.replace(
        ".observation.json", ".attempt.json"
    )
    obs_rel = f"{ARTIFACTS}/{slot_id}/{ATTEMPTS_DIR}/{name}"
    if not reader.exists("copy_root", attempt_rel):
        return None
    attempt = reader.json("copy_root", attempt_rel)
    obs = reader.json("copy_root", obs_rel)
    if (
        attempt.get("valid") is not True
        or attempt.get("slot_id") != slot_id
        or attempt.get("lock_sha256") != l4.get("lock_sha256")
        or attempt.get("observation_sha256") != reader.read[f"copy_root:{obs_rel}"]
    ):
        return None
    ts = _timestamp(attempt.get("ts_utc"), f"{slot_id} attempt {name}")
    start = _timestamp(run.get("started_utc"), f"{slot_id} run started_utc")
    end = _timestamp(run.get("ended_utc"), f"{slot_id} run ended_utc")
    if not (start <= ts <= end):
        return None
    return obs


def _timestamp(value, what):
    """A UTC timestamp, parsed; refuse when it does not parse."""
    if not isinstance(value, str):
        raise Refused("timestamp-unparsable", what)
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise Refused("timestamp-unparsable", what) from None
    if parsed.tzinfo is None:
        raise Refused("timestamp-unparsable", what)
    return parsed


def unconfirmed_elements(reader, slot_id, l4, run):
    """Cause (a): NX-UNCOVERED elements with a counted run whose note
    is one of ``DELIVERY_UNCONFIRMED_NOTES``."""
    elements = (l4.get("basis") or {}).get("elements") or {}
    uncovered = {
        e for e, s in elements.items() if "NX-UNCOVERED" in (s.get("nx_codes") or [])
    }
    base = reader.roots["copy_root"] / ARTIFACTS / slot_id / ATTEMPTS_DIR
    if not uncovered or not base.is_dir():
        return []
    found = set()
    for path in sorted(base.glob("*.observation.json")):
        obs = counted_observation(reader, slot_id, l4, run, path.name)
        if obs is None:
            continue
        key = obs.get("key") or {}
        if key.get("control") != CONTROL or key.get("element_id") not in uncovered:
            continue
        if obs.get("outcome") != "incomplete" or "NX-UNCOVERED" not in (
            obs.get("incomplete_codes") or []
        ):
            continue
        if any(
            pattern.fullmatch(str(note))
            for note in obs.get("notes") or []
            for pattern in DELIVERY_UNCONFIRMED_PATTERNS
        ):
            found.add(key["element_id"])
    return sorted(found)


def signals(reader, slot_id, l4, inventory, run):
    """(cause, signals): every signal that applies, in the order (c), (b),
    (a); none -> ``CAUSE_OTHER``."""
    basis = l4.get("basis") or {}
    elements = basis.get("elements") or {}
    applicability = inventory.get("applicability") or {}
    causes, found = [], []
    challenged = sorted(
        e
        for e in elements
        if "challenge" in ((applicability.get(e) or {}).get("basis") or {})
    )
    if challenged:
        causes.append("(c)")
        found.append("(c) challenged without static evidence: " + ", ".join(challenged))
    delivery = basis.get("delivery")
    if isinstance(delivery, dict):
        form_field = sorted(
            e
            for e, modes in delivery.items()
            if e in elements and FORM_FIELD in (modes or [])
        )
    else:
        form_field = (
            sorted(elements)
            if FORM_FIELD in (basis.get("delivery_modes") or [])
            else []
        )
    if form_field:
        causes.append("(b)")
        found.append("(b) form-field delivery: " + ", ".join(form_field))
    unconfirmed = unconfirmed_elements(reader, slot_id, l4, run)
    if unconfirmed:
        causes.append("(a)")
        found.append(
            "(a) delivery not confirmed, NX-UNCOVERED: " + ", ".join(unconfirmed)
        )
    return (", ".join(causes) if causes else CAUSE_OTHER), found


def ended_row(slot_id, kind, code, errors, had_cell):
    """The run ended in a harness error or a refusal; the L4 cell, if any, is
    not used. Both codes are listed."""
    return {
        "slot_id": slot_id,
        "cell": CELL_INCONCLUSIVE,
        "reason": f"{kind}: {code}",
        "secondary_reasons": [],
        "mark": None,
        "disposition": None,
        "run_ended_badly": True,
        "had_cell": had_cell,
        "run_errors": errors,
        "no_rule": False,
        "copy_candidate": None,
        "after_scanner_step": None,
        "cause": CAUSE_OTHER,
        "signals": [],
    }


def slot_row(reader, slot_id, main):
    """Row None: the slot was not run."""
    slot = f"{ARTIFACTS}/{slot_id}"
    if os.path.lexists(reader.roots["copy_root"] / slot / AFTER_DIR):
        raise Refused(STOP_COPY_G, slot_id)
    has_cell = reader.exists("copy_root", f"{slot}/{COPY_L4}")
    got = the_run(reader, slot_id, has_cell)
    if got is None:
        return None
    run, errors = got
    ended = ended_badly(errors)
    if ended is not None:
        return ended_row(slot_id, *ended, errors, has_cell)
    if not has_cell:
        # For example the gate refused: report.gate "refuse" with no refusal
        # on the run record. No rule covers this.
        gate_report = (
            (run.get("report") or {}) if isinstance(run.get("report"), dict) else {}
        ).get("gate")
        raise Refused(
            "run-record-without-cell-or-error",
            f"{slot_id}: the run record has no harness error and no refusal, "
            "but there is no L4 cell"
            + (f" (report.gate={gate_report})" if gate_report else ""),
        )
    l4, inventory, gate = copy_record(reader, slot_id, run)
    disposition = gate["disposition"]
    code_marks = code_value_marks(
        l4, inventory, slot_id, reader.string_basis.setdefault(slot_id, set())
    )
    state, lines, covered, info = g_scanner_lines(reader, slot_id)
    state_from = "g-after-scanner-stage" if state else None
    if state is not None and info.get("disposition") != disposition:
        raise Refused(STOP_COPY_G, slot_id)
    if main[slot_id]["disposition"] != disposition:
        raise Refused(STOP_COPY_G, slot_id)
    no_rule = False
    if state is None and l4["rule_step"] not in UNCHANGED_STEPS:
        state = main[slot_id]["scanner_state"]
        state_from = "main-aggregation"
        if state is None:
            no_rule = True  # only with no state at all
        elif state in SCANNER_STATES_LINES:
            raise Refused(STOP_STATE_WITHOUT_G, f"{slot_id} {state}")
        elif state not in AGGREGATION_STATES_ACCEPTED:
            raise Refused(STOP_UNKNOWN_STATE, f"{slot_id} {state}")
    if no_rule:
        cell = {"candidate_verdict": "INCONCLUSIVE", "rule_step": l4["rule_step"]}
        name, reason, secondary, mark = CELL_INCONCLUSIVE, NO_RULE_REASON, [], None
    else:
        cell = scanner_step(l4, lines, disposition)
        name, reason, secondary, mark = name_cell(cell, code_marks)
    cause, found = signals(reader, slot_id, l4, inventory, run)
    return {
        "slot_id": slot_id,
        "cell": name,
        "reason": reason,
        "secondary_reasons": secondary,
        "mark": mark,
        "disposition": disposition,
        "run_ended_badly": False,
        "had_cell": True,
        "run_errors": {},
        "no_rule": no_rule,
        "copy_candidate": {
            "verdict": l4["candidate_verdict"],
            "rule_step": l4["rule_step"],
            "primary_reason": l4.get("primary_reason"),
            "secondary_reasons": list(l4.get("secondary_reasons") or []),
            "applicability": l4.get("applicability"),
        },
        "after_scanner_step": {
            "scanner_state": state,
            "scanner_state_from": state_from,
            "g_supplemental_folder": info.get("supplemental_folder"),
            "scanner_lines": [
                {
                    "route": p.get("route"),
                    "applicability": p.get("applicability"),
                    "source": p.get("source"),
                    "observation_id": p.get("observation_id"),
                    "decided_without_visit": bool(p.get("decided_without_visit")),
                }
                for p in lines
            ],
            "covered_not_lowering": covered,
            "verdict": cell["candidate_verdict"],
            "rule_step": cell["rule_step"],
        },
        "cause": cause,
        "signals": found,
    }


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------


def differences(rows, main):
    """Every cell whose value (name, the reason of an inconclusive cell, the
    no-source-evidence mark) differs from the main table."""
    differ = []
    for row in rows:
        if row["cell"] is None:
            continue
        m = main[row["slot_id"]]
        new_reason = row["reason"] if row["cell"] == CELL_INCONCLUSIVE else None
        if (m["cell"], m["primary_reason"], None) == (
            row["cell"],
            new_reason,
            row["mark"],
        ):
            continue
        differ.append(
            {
                "slot_id": row["slot_id"],
                "main": m["cell"],
                "main_reason": m["primary_reason"],
                "remeasure": row["cell"],
                "remeasure_reason": new_reason,
                "remeasure_mark": row["mark"],
                "reason_or_mark_only": m["cell"] == row["cell"],
                "cause": row["cause"],
                "signals": row["signals"],
            }
        )
    return differ


def check_roots(copy_root, evidence_root):
    """Both roots exist and are directories with the artifacts
    folder; neither is a link, and they are different."""
    for name, root in (("copy-root", copy_root), ("evidence-root", evidence_root)):
        path = Path(root)
        if path.is_symlink() or not path.is_dir():
            raise Refused("root-not-a-directory", name)
        if not (path / ARTIFACTS).is_dir() or (path / ARTIFACTS).is_symlink():
            raise Refused("root-without-artifacts", name)
    if Path(copy_root).resolve() == Path(evidence_root).resolve():
        raise Refused("copy-root-is-evidence-root")


def check_partial(copy_root, evidence_root, matrix, partial, fixture_root):
    """A partial table only on synthetic fixture roots."""
    if fixture_root and not partial:
        raise Refused("fixture-root-without-allow-partial")
    if not partial:
        return
    if not fixture_root:
        raise Refused("allow-partial-needs-fixture-root")
    real_matrix = ROOT / MATRIX
    if Path(matrix).resolve() == real_matrix.resolve():
        raise Refused("fixture-root-with-real-matrix")
    if real_matrix.is_file():
        try:
            given = study_slots(Reader({"matrix": matrix}))
            real = study_slots(Reader({"matrix": real_matrix}))
        except (KeyError, TypeError, AttributeError):
            raise Refused("input-shape", "matrix") from None
        if set(given) & set(real):  # any shared slot name
            raise Refused("fixture-root-with-real-matrix")
    for root in (copy_root, evidence_root):
        marker = Path(root) / FIXTURE_MARKER
        if (
            marker.is_symlink()
            or not marker.is_file()
            or marker.read_text() != FIXTURE_TEXT
        ):
            raise Refused("allow-partial-on-root-without-fixture-marker", str(root))
        for name in REAL_ROOT_MARKERS:
            if os.path.lexists(Path(root) / name):
                raise Refused("fixture-root-has-real-root-marker", f"{root} {name}")


def string_basis_counts(reader):
    """The elements and slots taken with a string basis."""
    by_slot = {s: sorted(e) for s, e in sorted(reader.string_basis.items()) if e}
    return {
        "elements": sum(len(e) for e in by_slot.values()),
        "slots": len(by_slot),
        "by_slot": by_slot,
    }


def build(
    copy_root, evidence_root, main_aggregation, matrix, partial, fixture_root=False
):
    check_roots(copy_root, evidence_root)
    check_partial(copy_root, evidence_root, matrix, partial, fixture_root)
    reader = Reader(
        {
            "copy_root": copy_root,
            "evidence_root": evidence_root,
            "main_aggregation": main_aggregation,
            "matrix": matrix,
        }
    )
    try:
        slots = study_slots(reader)
        main = main_values(reader, slots)
    except (KeyError, TypeError, AttributeError) as error:
        raise Refused(
            "input-shape", f"aggregation or matrix {type(error).__name__}"
        ) from None
    rows, missing = [], []
    for slot_id in slots:
        if not (reader.roots["evidence_root"] / ARTIFACTS / slot_id).is_dir():
            raise Refused("g-slot-folder-missing", slot_id)
        try:
            row = slot_row(reader, slot_id, main)
        except (KeyError, TypeError, AttributeError) as error:
            raise Refused("input-shape", f"{slot_id} {type(error).__name__}") from None
        if row is None:
            missing.append(slot_id)
            rows.append({"slot_id": slot_id, "cell": None, "status": "not measured"})
            continue
        rows.append(row)
    if missing and not partial:
        raise Refused("slots-missing", ",".join(missing))
    result = {
        "schema": SCHEMA,
        "release": NOT_FOR_RELEASE if partial else "all-40-slots",
        "inputs": {
            "roots": {k: str(v) for k, v in reader.roots.items()},
            "files_sha256": dict(sorted(reader.read.items())),
        },
        # The aggregation the main values and scanner stage states come from.
        "main_aggregation": {
            "path": str(reader.roots["main_aggregation"]),
            "sha256": reader.read["main_aggregation:"],
        },
        "cell_names": list(CELL_NAMES),
        "table": rows,
        "differences": differences(rows, main),
        "no_rule_slots": [r["slot_id"] for r in rows if r.get("no_rule")],
        "state_from_main_aggregation_slots": [
            r["slot_id"]
            for r in rows
            if (r.get("after_scanner_step") or {}).get("scanner_state_from")
            == "main-aggregation"
        ],
        "run_ended_badly_slots": [
            r["slot_id"] for r in rows if r.get("run_ended_badly")
        ],
        "missing_slots": missing,
    }
    if not partial:
        result["string_basis"] = string_basis_counts(reader)
        result["counts"] = {
            name: sum(1 for r in rows if r["cell"] == name) for name in CELL_NAMES
        }
        result["no_rule_count"] = len(result["no_rule_slots"])
    return result


def _inconclusive(reason):
    return f"inconclusive ({reason})"


def _cell_text(row):
    if row["cell"] is None:
        return row["status"]
    text = row["cell"]
    if row["cell"] == CELL_INCONCLUSIVE:
        text = _inconclusive(row["reason"])
    return text + (f" [{row['mark']}]" if row["mark"] else "")


def render_md(result):
    lines = []
    if result["release"] == NOT_FOR_RELEASE:
        lines += [f"**{NOT_FOR_RELEASE}**: a partial table (fixture roots).", ""]
    agg = result["main_aggregation"]
    lines += [
        "# Server-side injection re-measurement table",
        "",
        f"Main aggregation: `{agg['path']}` (SHA-256 `{agg['sha256']}`).",
        *(
            [
                "Elements with a string applicability basis (unknown, no mark): "
                f"{result['string_basis']['elements']} in "
                f"{result['string_basis']['slots']} slots."
            ]
            if "string_basis" in result
            else []
        ),
        "",
        "## 1. Re-measured cells",
        "",
        "| Slot | Cell | Secondary reasons |",
        "| --- | --- | --- |",
    ]
    for row in result["table"]:
        secondary = ", ".join(row.get("secondary_reasons") or []) or "-"
        lines.append(f"| `{row['slot_id']}` | {_cell_text(row)} | {secondary} |")

    def main_text(d):
        if d["main"] == CELL_INCONCLUSIVE:
            return _inconclusive(d["main_reason"])
        return d["main"]

    def new_text(d):
        text = d["remeasure"]
        if d["remeasure"] == CELL_INCONCLUSIVE:
            text = _inconclusive(d["remeasure_reason"])
        return text + (f" [{d['remeasure_mark']}]" if d["remeasure_mark"] else "")

    lines += [
        "",
        "## 2. Cells whose value differs from the main table",
        "",
        f"| Slot | Main value | Re-measured value | {REASON_OR_MARK_ONLY} | Cause "
        "| Record signals |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for d in result["differences"]:
        only = "yes" if d["reason_or_mark_only"] else "no"
        lines.append(
            f"| `{d['slot_id']}` | {main_text(d)} | {new_text(d)} | {only} | "
            f"{d['cause']} | {'; '.join(d['signals']) or '-'} |"
        )
    if not result["differences"]:
        lines.append("| - | - | - | - | - | - |")
    lines += ["", "## 3. Slots with no rule", ""]
    lines += [f"- `{s}`" for s in result["no_rule_slots"]] or ["- none"]
    lines += [
        "",
        "## 4. Slots whose scanner stage state came from the main aggregation",
        "",
    ]
    lines += [
        f"- `{r['slot_id']}`: "
        + str(r["after_scanner_step"]["scanner_state"] or "no state (no rule)")
        for r in result["table"]
        if (r.get("after_scanner_step") or {}).get("scanner_state_from")
        == "main-aggregation"
    ] or ["- none"]
    lines += ["", "## 5. Runs that ended in a harness error or a refusal", ""]
    lines += [
        f"- `{r['slot_id']}`: "
        + ", ".join(f"{k} {v}" for k, v in sorted(r["run_errors"].items()))
        + ("" if r["had_cell"] else " (no cell record)")
        for r in result["table"]
        if r.get("run_ended_badly")
    ] or ["- none"]
    if "counts" in result:
        lines += ["", "## 6. Cell counts", "", "| Cell | Count |", "| --- | --- |"]
        lines += [f"| {k} | {v} |" for k, v in result["counts"].items()]
        lines.append(f"| of which inconclusive (no rule) | {result['no_rule_count']} |")
    lines += ["", "## Input files", "", "| File | SHA-256 |", "| --- | --- |"]
    lines += [f"| `{k}` | `{v}` |" for k, v in result["inputs"]["files_sha256"].items()]
    lines.append("")
    return "\n".join(lines)


def write_outputs(result, out_dir, forbidden):
    """Never inside an input root or the folder of the aggregation
    or the matrix."""
    out_dir = Path(out_dir).resolve()
    for root in forbidden:
        root = Path(root).resolve()
        if out_dir == root or root in out_dir.parents:
            raise Refused("out-dir-inside-input-folder", str(root))
    targets = [out_dir / OUT_JSON, out_dir / OUT_MD]
    for path in targets:
        if os.path.lexists(path):
            raise Refused("output-exists", str(path))
    out_dir.mkdir(parents=True, exist_ok=True)
    texts = (
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        render_md(result),
    )
    written = {}
    for path, text in zip(targets, texts):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        written[path.name] = sha256_file(path)
    return written


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--copy-root", required=True)
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--main-aggregation", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--matrix", default=str(ROOT / MATRIX))
    parser.add_argument("--allow-partial", action="store_true")
    parser.add_argument("--fixture-root", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = build(
            args.copy_root,
            args.evidence_root,
            args.main_aggregation,
            args.matrix,
            args.allow_partial,
            args.fixture_root,
        )
        written = write_outputs(
            result,
            args.out_dir,
            (
                args.copy_root,
                args.evidence_root,
                Path(args.main_aggregation).resolve().parent,
                Path(args.matrix).resolve().parent,
            ),
        )
    except Refused as refusal:
        if refusal.code in STOP_SENTENCES:
            sentence = STOP_SENTENCES[refusal.code]
            print(f"STOP {refusal.detail}" + (f": {sentence}" if sentence else ""))
            return 4
        print(json.dumps({"refused": refusal.code, "detail": refusal.detail}))
        return 3
    report = {"ok": True, "release": result["release"], "outputs_sha256": written}
    if "counts" in result:
        report["counts"] = result["counts"]
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
