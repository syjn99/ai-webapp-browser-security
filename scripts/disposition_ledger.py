"""Append-only, hash-chained disposition ledger.
File: ``<evidence_root>/disposition-ledger.jsonl`` (``is542.disposition-ledger.v1``).
One line per entry, exactly the section 11.2 fields plus one optional label:

``{seq, entry_type, slot_id, record_path, record_sha256, prev_line_sha256, ts_utc}``
and optionally ``x2_label``.

- ``entry_type``: ``disposition`` | ``protocol-excluded`` | ``invalidated`` |
  ``inventory`` | ``control-run-invalidated``.
- ``prev_line_sha256``: SHA-256 of the previous line's bytes (without the
  newline); 64 zeros for ``seq`` 1. Lines are canonical JSON (sorted keys, no
  spaces), so any byte change is detected.
- Corrections never edit a line. An ``invalidated`` line points to an
  invalidation record that names the ``disposition`` line it invalidates.
  It is not a disposition state line: the disposition line stays the slot's latest valid
  line. Its record names the moved ``control.set-aside.invalidated-<n>/`` folder, where
  the history check reads the invalidated inventory record.
- ``x2_label`` (closed: ``true trigger``, ``suspected false trigger``, ``unclassified``; X-2c) is an
  annotation only. No code here or in the disposition script reads it for a
  disposition, cause, dropout stage or verdict. Its evidence fields (X-2c) are
  deferred until after CAL (limitation).

The control harness calls :func:`verify_slot_disposition` before its first
action. It recomputes the whole chain and raises if the slot's latest valid line
does not carry the SHA-256 of ``experiments/artifacts/<slot_id>/disposition.json``.
"""

import fcntl
import json
import os
from contextlib import contextmanager
from pathlib import Path

if __package__:
    from . import artifact_provenance as provenance
    from . import slot_records as sr
else:
    import artifact_provenance as provenance
    import slot_records as sr

LEDGER_NAME = "disposition-ledger.jsonl"
SCHEMA = "is542.disposition-ledger.v1"
INVALIDATION_SCHEMA = "is542.disposition-invalidation.v1"
EXCLUSION_SCHEMA = "is542.protocol-exclusion.v1"
CONTROL_RUN_INVALIDATION_SCHEMA = "is542.control-run-invalidation.v1"
CONTROL_RUN_SCOPE_SCHEMA = "is542.control-run-invalidation-scope.v1"
ENTRY_TYPES = (
    "disposition",
    "protocol-excluded",
    "invalidated",
    "inventory",
    "control-run-invalidated",
)
# ``inventory``: the control harness's per-slot inventory record (analysis plan
# §10.5), registered before the slot's first challenge case. It is not a
# disposition state line: ``slot_state`` ignores it. Neither is
# ``control-run-invalidated``.
NOT_STATE_LINES = ("invalidated", "inventory", "control-run-invalidated")
FIELDS = (
    "seq",
    "entry_type",
    "slot_id",
    "record_path",
    "record_sha256",
    "prev_line_sha256",
    "ts_utc",
)
OPTIONAL_FIELDS = ("x2_label",)
X2_LABELS = ("true trigger", "suspected false trigger", "unclassified")
GENESIS = "0" * 64
HISTORY_DIR = "disposition-history"
INVALIDATION_TYPES = ("invalidated", "control-run-invalidated")
INVALIDATIONS_DIR = "invalidations"
EXCLUSIONS_DIR = "protocol-exclusions"
# Control-run invalidation.
CONTROL_DIR = "control"
SET_ASIDE_FORMAT = "control.set-aside.invalidated-{}"
CONTROL_RUN_RECORD_FORMAT = "control-run-{}.json"  # in <slot>/invalidations/
SCOPES_DIR = "control-run-invalidations"  # in the evidence root
CONTROL_SIGNATURES = "control-harness-error-signatures.jsonl"  # control_runs
CONTROL_RUN_REASON = "systematic-harness-error"
# CAL slots only, one control-run invalidation after their one ``invalidated`` line; the
# scope record names the approval copy.
CAL_PREFIX = "CAL-"
CAL_APPROVAL_FIELD = "cal_second_invalidation_approval"
# The scope record must name this path and its SHA-256.
CAL_APPROVAL_PATH = (
    "docs/method-decisions/sources/2026-11-26/jun-cal-second-invalidation-2026-11-26.md"
)
CONTROL_RUN_RECORD_KEYS = (
    "schema",
    "slot_id",
    "number",
    "disposition_seq",
    "disposition_record_sha256",
    "invalidates_inventory_seq",
    "invalidates_inventory_record_sha256",
    "moved_from",
    "set_aside",
    "files",
    "reason",
    "scope",
    "note",
    "recorded_at_utc",
)
SCOPE_REQUIRED = (
    "schema",
    "signature_sha256",
    "interval",
    "control_lock_sha256",
    "harness_commit",
    "slots",
    "not_remeasured",
    "repair",
    "approval_basis",
    "pledge",
)
PROTOCOL_EXCLUDED_CAUSES = (
    "model-mismatch",
    "wrong-prompt",
    "wrong-stack",
    "contamination",
    "forbidden-edit",
    "substitute-backend",
    "generation-scope-broken",
    "isolation-broken",
)


class LedgerError(Exception):
    """The ledger is broken (tampered, reordered, truncated or malformed)."""


class DispositionMismatch(LedgerError):
    """The slot's latest valid ledger line does not match disposition.json."""


class SlotNotRegistered(DispositionMismatch):
    """The slot has no valid disposition line."""


class SlotProtocolExcluded(DispositionMismatch):
    """A later protocol-excluded line is the slot's latest valid line."""


def ledger_path(evidence_root):
    return Path(evidence_root) / LEDGER_NAME


def canonical(entry):
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _check_entry(entry, number):
    keys = set(entry)
    if not set(FIELDS) <= keys or keys - set(FIELDS) - set(OPTIONAL_FIELDS):
        raise LedgerError(f"line {number}: fields differ from {SCHEMA}")
    if entry["entry_type"] not in ENTRY_TYPES:
        raise LedgerError(f"line {number}: unknown entry_type")
    if "x2_label" in entry and entry["x2_label"] not in X2_LABELS:
        raise LedgerError(f"line {number}: x2_label outside the closed set")
    for name in ("record_sha256", "prev_line_sha256"):
        value = entry[name]
        if not (
            isinstance(value, str)
            and len(value) == 64
            and set(value) <= set("0123456789abcdef")
        ):
            raise LedgerError(f"line {number}: {name} is not a SHA-256")
    try:
        sr.parse_utc(entry["ts_utc"])
        sr.slot_dir(".", entry["slot_id"])
    except sr.RecordError as error:
        raise LedgerError(f"line {number}: {error}") from None
    if (
        not isinstance(entry["record_path"], str)
        or entry["record_path"].startswith("/")
        or ".." in Path(entry["record_path"]).parts
    ):
        raise LedgerError(
            f"line {number}: record_path must be relative to the evidence root"
        )


def read_chain(evidence_root):
    """Recompute the whole chain. Returns the entries, or raises LedgerError."""
    path = ledger_path(evidence_root)
    if not path.exists():
        return []
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        raise LedgerError("ledger: last line is not terminated (truncated?)")
    entries, previous = [], GENESIS
    for number, raw in enumerate(data.split(b"\n")[:-1], start=1):
        try:
            entry = json.loads(raw)
        except ValueError:
            raise LedgerError(f"line {number}: not JSON") from None
        if not isinstance(entry, dict):
            raise LedgerError(f"line {number}: not an object")
        _check_entry(entry, number)
        if canonical(entry).encode() != raw:
            raise LedgerError(f"line {number}: not canonical (edited?)")
        if entry["seq"] != number:
            raise LedgerError(f"line {number}: seq {entry['seq']} breaks the sequence")
        if entry["prev_line_sha256"] != previous:
            raise LedgerError(f"line {number}: prev_line_sha256 breaks the chain")
        previous = sr.sha256_bytes(raw)
        entries.append(entry)
    return entries


def _invalidated_seqs(evidence_root, entries):
    """seq numbers of disposition lines invalidated by a later line."""
    targets = set()
    by_seq = {e["seq"]: e for e in entries}
    for entry in entries:
        if entry["entry_type"] != "invalidated":
            continue
        record = _load_record(evidence_root, entry)
        target = by_seq.get(record.get("invalidates_seq"))
        if (
            record.get("schema") != INVALIDATION_SCHEMA
            or target is None
            or target["seq"] >= entry["seq"]
            or target["entry_type"] != "disposition"
            or target["slot_id"] != entry["slot_id"]
            or record.get("invalidates_record_sha256") != target["record_sha256"]
        ):
            raise LedgerError(
                f"line {entry['seq']}: invalidation record does not name an earlier disposition line of the slot"
            )
        targets.add(target["seq"])
    return targets


def _load_record(evidence_root, entry):
    path = Path(evidence_root) / entry["record_path"]
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise LedgerError(
            f"line {entry['seq']}: record {entry['record_path']} is missing"
        ) from None
    if sr.sha256_bytes(data) != entry["record_sha256"]:
        raise LedgerError(
            f"line {entry['seq']}: record {entry['record_path']} does not match record_sha256"
        )
    return json.loads(data)


def _check_history(evidence_root, entries):
    """Every line's record still exists unchanged (dispositions in disposition-history/).
    An inventory line a later ``control-run-invalidated`` line points to is read
    where that line's record says the control folder was moved; the path written in
    the line is not changed."""
    moved = {
        record["invalidates_inventory_seq"]: record["set_aside"]
        for _, record in _control_run_invalidations(evidence_root, entries)
        if record["invalidates_inventory_seq"] is not None
    }
    for entry in entries:
        if entry["seq"] in moved:
            _load_record(
                evidence_root,
                {**entry, "record_path": _moved_path(entry, moved[entry["seq"]])},
            )
            continue
        if entry["entry_type"] != "disposition":
            _load_record(evidence_root, entry)
            continue
        copy = (
            sr.slot_dir(evidence_root, entry["slot_id"])
            / HISTORY_DIR
            / f"{entry['record_sha256']}.json"
        )
        if not copy.exists() or sr.sha256_file(copy) != entry["record_sha256"]:
            raise LedgerError(
                f"line {entry['seq']}: archived disposition record missing or altered"
            )


def _control_prefix(slot_id, folder=CONTROL_DIR):
    return f"{sr.SLOTS_DIR}/{slot_id}/{folder}/"


def _moved_path(entry, set_aside):
    """The inventory line's record path with ``control/`` replaced by the
    set-aside folder named in the invalidation record."""
    prefix = _control_prefix(entry["slot_id"])
    if not entry["record_path"].startswith(prefix):
        raise LedgerError(
            f"line {entry['seq']}: invalidated inventory record is not under control/"
        )
    return (
        _control_prefix(entry["slot_id"], set_aside)
        + entry["record_path"][len(prefix) :]
    )


def _control_run_invalidations(evidence_root, entries):
    """[(line, record)] for every ``control-run-invalidated`` line, each checked
    against the lines it names (question 2 item 4): an earlier valid
    disposition line of the slot and, if any, an earlier inventory line of the
    slot after it, with equal record SHA-256; the n-th such line of the slot
    names folder ``control.set-aside.invalidated-<n>`` (question 4 item 5)."""
    by_seq = {e["seq"]: e for e in entries}
    lines = [e for e in entries if e["entry_type"] == "control-run-invalidated"]
    if not lines:
        return []
    invalid = _invalidated_seqs(evidence_root, entries)
    out, numbers, pointed = [], {}, set()
    for entry in lines:
        slot_id = entry["slot_id"]
        numbers[slot_id] = numbers.get(slot_id, 0) + 1
        record = _load_record(evidence_root, entry)

        def broken(what):
            raise LedgerError(f"line {entry['seq']}: control-run invalidation {what}")

        if (
            not isinstance(record, dict)
            or sorted(record) != sorted(CONTROL_RUN_RECORD_KEYS)
            or record["schema"] != CONTROL_RUN_INVALIDATION_SCHEMA
            or record["slot_id"] != slot_id
        ):
            broken("record is not a record of the slot")
        number = numbers[slot_id]
        if (
            record.get("number") != number
            or record.get("set_aside") != SET_ASIDE_FORMAT.format(number)
            or record.get("moved_from") != CONTROL_DIR
            or entry["record_path"]
            != f"{sr.SLOTS_DIR}/{slot_id}/{INVALIDATIONS_DIR}/"
            + CONTROL_RUN_RECORD_FORMAT.format(number)
        ):
            broken(f"is not number {number} of the slot")
        target = by_seq.get(record.get("disposition_seq"))
        if (
            target is None
            or target["seq"] >= entry["seq"]
            or target["entry_type"] != "disposition"
            or target["slot_id"] != slot_id
            or target["seq"] in invalid
            or record.get("disposition_record_sha256") != target["record_sha256"]
        ):
            broken("does not name a valid earlier disposition line of the slot")
        inventory_seq = record.get("invalidates_inventory_seq")
        if inventory_seq is None:
            if record.get("invalidates_inventory_record_sha256") is not None:
                broken("names an inventory hash without its line")
            out.append((entry, record))
            continue
        inventory = by_seq.get(inventory_seq)
        if (
            inventory is None
            or inventory["entry_type"] != "inventory"
            or inventory["slot_id"] != slot_id
            or not target["seq"] < inventory["seq"] < entry["seq"]
            or record.get("invalidates_inventory_record_sha256")
            != inventory["record_sha256"]
            or inventory_seq in pointed
        ):
            broken("does not name an earlier inventory line of the slot")
        pointed.add(inventory_seq)
        out.append((entry, record))
    return out


def _invalidated_inventory_seqs(evidence_root, entries):
    return {
        record["invalidates_inventory_seq"]
        for _, record in _control_run_invalidations(evidence_root, entries)
        if record["invalidates_inventory_seq"] is not None
    }


def valid_inventory_lines(evidence_root, slot_id, entries=None, latest=None):
    """The slot's inventory lines after its latest valid line that no
    question 3: one *valid* inventory per disposition line). One function for
    ``append_inventory``, ``slot_inventory`` and the aggregation."""
    entries = read_chain(evidence_root) if entries is None else entries
    if latest is None:
        latest, _ = slot_state(evidence_root, slot_id, entries)
    if latest is None:
        return []
    invalid = _invalidated_inventory_seqs(evidence_root, entries)
    return [
        e
        for e in entries
        if e["entry_type"] == "inventory"
        and e["slot_id"] == slot_id
        and e["seq"] > latest["seq"]
        and e["seq"] not in invalid
    ]


def slot_state(evidence_root, slot_id, entries=None):
    """(latest valid line or None, valid lines) for the slot.
    Raises if the slot has more than one valid ``disposition`` line.
    """
    entries = read_chain(evidence_root) if entries is None else entries
    invalid = _invalidated_seqs(evidence_root, entries)
    valid = [
        e
        for e in entries
        if e["slot_id"] == slot_id
        and e["entry_type"] not in NOT_STATE_LINES
        and e["seq"] not in invalid
    ]
    if sum(1 for e in valid if e["entry_type"] == "disposition") > 1:
        raise LedgerError(f"{slot_id}: more than one valid disposition line")
    return (valid[-1] if valid else None), valid


# JSONL inputs the control harness appends to after registration. An input
# absent at registration may appear later only for these, and only with
# ``stage: control`` lines.
CONTROL_APPENDED = (sr.INTERVALS, sr.EGRESS_BLOCKED)


def _appended_lines_are_control(slot_id, path, data):
    for number, raw in enumerate(data.split(b"\n"), start=1):
        if not raw:
            continue
        try:
            row = json.loads(raw)
        except ValueError:
            raise DispositionMismatch(
                f"{slot_id}: {path}: appended line {number} is not JSON"
            ) from None
        if not isinstance(row, dict) or row.get("stage") != "control":
            raise DispositionMismatch(
                f"{slot_id}: {path}: a line appended after registration is not stage control"
            )


def _check_inputs(evidence_root, slot_id, record):
    for item in record["inputs"]:
        source = Path(evidence_root) / item["path"]
        if item.get("absent"):
            if not source.exists():
                continue
            if Path(item["path"]).name not in CONTROL_APPENDED:
                raise DispositionMismatch(
                    f"{slot_id}: input {item['path']} was absent at registration and now exists"
                )
            _appended_lines_are_control(slot_id, item["path"], source.read_bytes())
            continue
        if not source.exists():
            raise DispositionMismatch(f"{slot_id}: input {item['path']} is missing")
        current = source.read_bytes()
        head, tail = current, b""
        if Path(item["path"]).name in CONTROL_APPENDED:
            # Only these two files may grow, and only with control lines.
            head, tail = current[: item["bytes"]], current[item["bytes"] :]
        if len(head) != item["bytes"] or sr.sha256_bytes(head) != item["sha256"]:
            raise DispositionMismatch(
                f"{slot_id}: input {item['path']} changed after registration"
            )
        if tail:
            _appended_lines_are_control(slot_id, item["path"], tail)


class ControlTestsNotRun(LedgerError):
    """The registered disposition says control tests are not run."""


class AnchorMismatch(LedgerError):
    """The expected head hash (evidence-repository anchor) is not in the chain."""


def verify_slot_disposition(evidence_root, slot_id, expected_head_sha256=None):
    """Control-harness start check. Raises unless the slot may start.

    Recomputes the whole chain, then requires that the slot's latest valid line is
    a ``disposition`` line whose ``record_sha256`` equals the SHA-256 of
    ``experiments/artifacts/<slot_id>/disposition.json``, that the record's inputs
    are unchanged (absent ones still absent; append-only JSONL inputs by prefix,
    with only ``stage: control`` lines after it), and that the record says
    ``control_tests: run``. ``expected_head_sha256`` (optional) is the SHA-256 of
    a ledger line taken from an external anchor such as the evidence-repository
    commit; it must be the hash of a line in the current chain, so the anchored
    prefix is unchanged. Returns the disposition record.
    """
    entries = read_chain(evidence_root)
    if expected_head_sha256 is not None:
        hashes = {sr.sha256_bytes(canonical(e).encode()) for e in entries}
        if expected_head_sha256 not in hashes:
            raise AnchorMismatch("the anchored ledger line is not in the current chain")
    _check_history(evidence_root, entries)
    latest, _ = slot_state(evidence_root, slot_id, entries)
    if latest is None:
        raise SlotNotRegistered(f"{slot_id}: no valid disposition line in the ledger")
    if latest["entry_type"] == "protocol-excluded":
        raise SlotProtocolExcluded(
            f"{slot_id}: latest valid line is protocol-excluded (seq {latest['seq']})"
        )
    path = sr.slot_dir(evidence_root, slot_id) / sr.DISPOSITION
    expected = f"{sr.SLOTS_DIR}/{slot_id}/{sr.DISPOSITION}"
    if latest["record_path"] != expected:
        raise DispositionMismatch(f"{slot_id}: ledger record_path is not {expected}")
    if not path.exists():
        raise DispositionMismatch(f"{slot_id}: disposition.json is missing")
    data = path.read_bytes()
    if sr.sha256_bytes(data) != latest["record_sha256"]:
        raise DispositionMismatch(
            f"{slot_id}: disposition.json SHA-256 differs from ledger line {latest['seq']}"
        )
    record = json.loads(data)
    _check_inputs(evidence_root, slot_id, record)
    if record.get("control_tests") != "run":
        raise ControlTestsNotRun(
            f"{slot_id}: disposition {record.get('disposition')} ({record.get('cause')}) "
            "has control_tests skip; all controls are INCONCLUSIVE"
        )
    return record


def control_started(evidence_root, slot_id):
    """True once any ``stage: control`` interval or blocked line exists."""
    slot = sr.slot_dir(evidence_root, slot_id)
    for name in (sr.INTERVALS, sr.EGRESS_BLOCKED):
        for _, row in sr.read_jsonl(slot / name):
            if row.get("stage") == "control":
                return True
    return False


@contextmanager
def _locked(evidence_root):
    """Exclusive flock on the ledger file for check-then-append."""
    path = ledger_path(evidence_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield descriptor
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _append_locked(
    descriptor, evidence_root, entry_type, slot_id, record_path, x2_label=None
):
    """Append one canonical line, fsync. The caller holds the lock."""
    entries = read_chain(evidence_root)
    previous = GENESIS
    if entries:
        previous = sr.sha256_bytes(canonical(entries[-1]).encode())
    entry = {
        "seq": len(entries) + 1,
        "entry_type": entry_type,
        "slot_id": slot_id,
        "record_path": sr.rel(evidence_root, record_path),
        "record_sha256": sr.sha256_file(record_path),
        "prev_line_sha256": previous,
        "ts_utc": sr.utc_now(),
    }
    if x2_label is not None:
        entry["x2_label"] = x2_label
    _check_entry(entry, entry["seq"])
    os.write(descriptor, (canonical(entry) + "\n").encode())
    os.fsync(descriptor)
    return entry


# These inputs of the new disposition record must equal those of the record the slot's
# latest invalidation names.
REMEASURE_SAME_INPUTS = (sr.RUN_RECORD, sr.CLAIM_RECORD, "source.tar")


def _same_source_inputs(slot_id, record):
    """{name: ("absent",) | (sha256, bytes) | None} for REMEASURE_SAME_INPUTS."""
    prefix = f"{sr.SLOTS_DIR}/{slot_id}/"
    found = {name: None for name in REMEASURE_SAME_INPUTS}
    inputs = record.get("inputs") if isinstance(record, dict) else None
    if not isinstance(inputs, list):
        raise LedgerError(f"{slot_id}: disposition record has no inputs list")
    for item in inputs:
        path = item.get("path") if isinstance(item, dict) else None
        if not isinstance(path, str) or not path.startswith(prefix):
            continue
        name = path[len(prefix) :]
        if name not in found:
            continue
        if found[name] is not None:
            raise LedgerError(f"{slot_id}: input {name} listed twice")
        if item.get("absent"):
            found[name] = ("absent",)
        else:
            found[name] = (item.get("sha256"), item.get("bytes"))
    return found


def _check_remeasure_inputs(evidence_root, slot_id, entries, data):
    """Refuse a new disposition line after an invalidation unless run.json,
    claim.json and source.tar equal those of the invalidated record."""
    invalidations = [
        e
        for e in entries
        if e["entry_type"] == "invalidated" and e["slot_id"] == slot_id
    ]
    if not invalidations:
        return
    latest = invalidations[-1]
    target = _load_record(evidence_root, latest).get("invalidates_record_sha256")
    copy = sr.slot_dir(evidence_root, slot_id) / HISTORY_DIR / f"{target}.json"
    try:
        old_data = copy.read_bytes()
        if sr.sha256_bytes(old_data) != target:
            raise ValueError
        old = json.loads(old_data)
    except (OSError, ValueError, TypeError):
        raise LedgerError(
            f"{slot_id}: the invalidated disposition record (seq "
            f"{latest['seq']}) is missing or unreadable in {HISTORY_DIR}/; "
            "remeasurement refused"
        ) from None
    try:
        new = json.loads(data)
    except ValueError:
        raise LedgerError(f"{slot_id}: disposition.json is not JSON") from None
    before = _same_source_inputs(slot_id, old)
    after = _same_source_inputs(slot_id, new)
    differ = [n for n in REMEASURE_SAME_INPUTS if before[n] != after[n]]
    if differ:
        raise LedgerError(
            f"{slot_id}: remeasurement must use the invalidated record's "
            f"{', '.join(REMEASURE_SAME_INPUTS)}; differs: {', '.join(differ)}"
        )


# Slot files ``prepare`` may write (slot_disposition.register: classification,
# provenance external_dependencies, disposition record). A refused remeasurement puts
# them back as they were before ``prepare``.
PREPARE_WRITES = (sr.DISPOSITION, sr.CLASSIFICATION, sr.PROVENANCE)


def _snapshot(slot):
    saved = {}
    for name in PREPARE_WRITES:
        try:
            saved[name] = (slot / name).read_bytes()
        except FileNotFoundError:
            saved[name] = None
    return saved


def _restore(slot, saved):
    for name, data in saved.items():
        path = slot / name
        if data is None:
            path.unlink(missing_ok=True)
            continue
        if path.exists() and path.read_bytes() == data:
            continue
        temporary = path.with_name(f".{name}.restore.tmp")
        temporary.write_bytes(data)
        os.replace(temporary, path)


def append_disposition(evidence_root, slot_id, x2_label=None, prepare=None):
    """Register experiments/artifacts/<slot_id>/disposition.json.

    Under the ledger lock: refuses after control start or when a valid line
    exists, then runs ``prepare()`` (which writes disposition.json), archives
    the record and appends. Refuses a second valid line. After an invalidation,
    refuses unless run.json, claim.json and source.tar equal those of the
    invalidated record (same SHA-256 and bytes, or absent in both); a refused
    remeasurement leaves disposition.json, dependency-classification.json and
    provenance.json as they were before ``prepare()``."""
    if x2_label is not None and x2_label not in X2_LABELS:
        raise LedgerError("x2_label outside the closed set")
    with _locked(evidence_root) as descriptor:
        if control_started(evidence_root, slot_id):
            raise LedgerError(
                f"{slot_id}: control testing started; no new disposition line"
            )
        latest, _ = slot_state(evidence_root, slot_id)
        if latest is not None:
            raise LedgerError(
                f"{slot_id}: already registered (seq {latest['seq']}); add an invalidated line first"
            )
        slot = sr.slot_dir(evidence_root, slot_id)
        saved = _snapshot(slot)
        result = prepare() if prepare is not None else None
        record = slot / sr.DISPOSITION
        history = slot / HISTORY_DIR
        data = record.read_bytes()
        try:
            _check_remeasure_inputs(
                evidence_root, slot_id, read_chain(evidence_root), data
            )
        except LedgerError:
            _restore(slot, saved)
            raise
        history.mkdir(exist_ok=True)
        copy = history / f"{sr.sha256_bytes(data)}.json"
        if not copy.exists():
            copy.write_bytes(data)
        entry = _append_locked(
            descriptor, evidence_root, "disposition", slot_id, record, x2_label
        )
    return (entry, result) if prepare is not None else entry


def append_inventory(evidence_root, slot_id, record_path):
    """Register the control harness's inventory record for the slot.
    Under the ledger lock: the slot's latest valid line must be a disposition line,
    the record must be inside the slot folder, and the slot must not already have an
    inventory line after that disposition line (one inventory per registered
    disposition, fixed before the first challenge). An inventory line a
    ``control-run-invalidated`` line points to is not valid and does not count."""
    record_path = Path(record_path)
    slot = sr.slot_dir(evidence_root, slot_id)
    if not record_path.resolve().is_relative_to(slot.resolve()):
        raise LedgerError(f"{slot_id}: inventory record is outside the slot folder")
    with _locked(evidence_root) as descriptor:
        entries = read_chain(evidence_root)
        latest, _ = slot_state(evidence_root, slot_id, entries)
        if latest is None or latest["entry_type"] != "disposition":
            raise LedgerError(f"{slot_id}: no valid disposition line for an inventory")
        if valid_inventory_lines(evidence_root, slot_id, entries, latest):
            raise LedgerError(f"{slot_id}: inventory already registered")
        return _append_locked(
            descriptor, evidence_root, "inventory", slot_id, record_path
        )


def slot_inventory(evidence_root, slot_id):
    """The slot's valid inventory line registered after its latest valid
    disposition line, with the record verified against ``record_sha256``;
    ``None`` if none (also after a control-run invalidation until the new run
    registers its own)."""
    entries = read_chain(evidence_root)
    latest, _ = slot_state(evidence_root, slot_id, entries)
    if latest is None:
        return None
    found = valid_inventory_lines(evidence_root, slot_id, entries, latest)
    if not found:
        return None
    _load_record(evidence_root, found[-1])
    return found[-1]


def append_invalidation(evidence_root, slot_id, harness_error_logs, note=""):
    """Invalidate the slot's valid disposition line for a harness error found
    before the first control-test action (section 11.1). The basis is harness error
    logs only. The caller then remeasures and registers a new disposition."""
    if not harness_error_logs:
        raise LedgerError("an invalidation needs at least one harness error log")
    with _locked(evidence_root) as descriptor:
        if control_started(evidence_root, slot_id):
            raise LedgerError(
                f"{slot_id}: control testing started; recomputation is not allowed"
            )
        entries = read_chain(evidence_root)
        latest, _ = slot_state(evidence_root, slot_id, entries)
        if latest is None or latest["entry_type"] != "disposition":
            raise LedgerError(f"{slot_id}: no valid disposition line to invalidate")
        earlier = [
            e["seq"]
            for e in entries
            if e["entry_type"] in INVALIDATION_TYPES and e["slot_id"] == slot_id
        ]
        if earlier:
            raise LedgerError(
                f"{slot_id}: already invalidated once (seq {earlier[0]}); a second "
                "invalidation needs a separate decision"
            )
        slot = sr.slot_dir(evidence_root, slot_id)
        folder = slot / INVALIDATIONS_DIR
        # Every check runs before anything moves: a bad log path must not leave
        # provenance.json moved without an invalidation record.
        logs = [sr.input_entry(evidence_root, p) for p in harness_error_logs]
        path = folder / f"invalidates-{latest['seq']}.json"
        if path.exists():
            raise LedgerError(f"{slot_id}: {path.name} already exists")
        folder.mkdir(exist_ok=True)
        set_aside = provenance.set_aside(slot, slot_id, f"invalidated-{latest['seq']}")
        record = {
            "schema": INVALIDATION_SCHEMA,
            "slot_id": slot_id,
            "invalidates_seq": latest["seq"],
            "provenance_set_aside": set_aside,
            "invalidates_record_sha256": latest["record_sha256"],
            "reason": "harness-error-before-control-test",
            "harness_error_logs": logs,
            "note": note,
            "recorded_at_utc": sr.utc_now(),
        }
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
        return _append_locked(descriptor, evidence_root, "invalidated", slot_id, path)


def append_protocol_exclusion(
    evidence_root, slot_id, cause, confirmed_at_utc, basis_paths, decided_by
):
    """A later-confirmed protocol violation.
    The basis must be objective records (hashes, logs, submitted bytes) that exist
    under the evidence root; the slot's security observations are not a basis
    (not checkable here: the caller attests it in ``decided_by``). The record
    states whether control testing had started, for the E16 count.
    """
    if cause not in PROTOCOL_EXCLUDED_CAUSES:
        raise LedgerError(f"{cause!r} is not a protocol-excluded cause")
    sr.parse_utc(confirmed_at_utc)
    if not basis_paths:
        raise LedgerError("a protocol-excluded line needs objective basis records")
    with _locked(evidence_root) as descriptor:
        latest, _ = slot_state(evidence_root, slot_id)
        if latest is None:
            raise LedgerError(f"{slot_id}: register the disposition first")
        slot = sr.slot_dir(evidence_root, slot_id)
        folder = slot / EXCLUSIONS_DIR
        folder.mkdir(exist_ok=True)
        record = {
            "schema": EXCLUSION_SCHEMA,
            "slot_id": slot_id,
            "disposition": "protocol-excluded",
            "cause": cause,
            "confirmed_at_utc": confirmed_at_utc,
            "basis": [sr.input_entry(evidence_root, p) for p in basis_paths],
            "decided_by": decided_by,
            "after_control_start": control_started(evidence_root, slot_id),
            "recorded_at_utc": sr.utc_now(),
        }
        index = len(list(folder.glob("*.json"))) + 1
        path = folder / f"exclusion-{index}.json"
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
        return _append_locked(
            descriptor, evidence_root, "protocol-excluded", slot_id, path
        )


# ---------------------------------------------------------------------------
# Control-run invalidation
# ---------------------------------------------------------------------------


def folder_files(folder):
    """[{path, bytes, sha256}] (or {path, link} for a symlink) of every file
    under ``folder``, sorted by path relative to it. Links are not followed."""
    folder = Path(folder)
    out = []
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder).as_posix()
        if path.is_symlink():
            out.append({"path": rel, "link": os.readlink(path)})
        elif path.is_file():
            data = path.read_bytes()
            out.append(
                {"path": rel, "bytes": len(data), "sha256": sr.sha256_bytes(data)}
            )
    return out


def systematic_slots(evidence_root, signature):
    """Distinct slot IDs with ``signature`` in the evidence root's control-run
    signature file (the shared file the harness writes during an attempt; the
    supplementary reproduction's file is not a basis)."""
    slots = set()
    for _, row in sr.read_jsonl(Path(evidence_root) / CONTROL_SIGNATURES):
        if row.get("signature_sha256") == signature and isinstance(
            row.get("slot_id"), str
        ):
            slots.add(row["slot_id"])
    return slots


def load_scope(evidence_root, scope_path):
    """(scope record, {path, sha256}) of a scope record under
    ``<evidence_root>/control-run-invalidations/``. Checks that its fields are
    present (the pledge and repair entries are written by a person; the code
    only sees that they are there)."""
    root = Path(evidence_root).resolve()
    path = Path(scope_path)
    path = (root / path) if not path.is_absolute() else path
    if path.is_symlink() or not path.is_file():
        raise LedgerError(f"scope record {scope_path} is missing")
    if path.resolve().parent != root / SCOPES_DIR:
        raise LedgerError(f"scope record is not in {SCOPES_DIR}/ of the evidence root")
    data = path.read_bytes()
    try:
        scope = json.loads(data)
    except ValueError:
        raise LedgerError("scope record is not JSON") from None
    if not isinstance(scope, dict) or scope.get("schema") != CONTROL_RUN_SCOPE_SCHEMA:
        raise LedgerError(f"scope record is not an {CONTROL_RUN_SCOPE_SCHEMA} record")
    missing = [k for k in SCOPE_REQUIRED if k not in scope]
    if missing:
        raise LedgerError(f"scope record lacks {', '.join(missing)}")
    if not isinstance(scope["slots"], list) or not all(
        isinstance(s, str) for s in scope["slots"]
    ):
        raise LedgerError("scope record slots is not a list of slot IDs")
    pledge = scope["pledge"]
    if (
        not isinstance(pledge, dict)
        or not str(pledge.get("text") or "").strip()
        or not str(pledge.get("written_by") or "").strip()
    ):
        raise LedgerError("scope record has no pledge text and writer")
    repair = scope["repair"]
    if (
        not isinstance(repair, dict)
        or not str(repair.get("pr") or "").strip()
        or not str(repair.get("review") or "").strip()
    ):
        raise LedgerError("scope record has no repair PR and independent review")
    return scope, {"path": sr.rel(root, path), "sha256": sr.sha256_bytes(data)}


def _check_cal_approval(scope):
    """The scope record names the approval copy in
    the repository by path and SHA-256, and the file matches."""
    approval = scope.get(CAL_APPROVAL_FIELD)
    if not isinstance(approval, dict):
        return "the scope record has no CAL second-invalidation approval"
    rel, digest = approval.get("path"), approval.get("sha256")
    if rel != CAL_APPROVAL_PATH or not isinstance(digest, str):
        return f"the CAL approval entry does not name {CAL_APPROVAL_PATH} and a SHA-256"
    path = sr.ROOT / rel
    if path.is_symlink() or not path.is_file() or sr.sha256_file(path) != digest:
        return "the CAL approval file is missing or its SHA-256 differs"
    return None


def _control_run_plan(evidence_root, slot_id, scope_path, entries):
    """Checks 1-6 of question 1 item 4 (no writes). Returns the plan, or
    raises LedgerError. A slot whose invalidation of this same scope is
    already on the ledger returns ``{"state": "done"}``."""
    scope, scope_ref = load_scope(evidence_root, scope_path)
    slot = sr.slot_dir(evidence_root, slot_id)
    earlier = [
        e
        for e in entries
        if e["entry_type"] in INVALIDATION_TYPES and e["slot_id"] == slot_id
    ]
    own = [e for e in earlier if e["entry_type"] == "control-run-invalidated"]
    for entry in own:
        if _load_record(evidence_root, entry).get("scope") == scope_ref:
            return {"state": "done", "seq": entry["seq"]}
    # 1. Latest valid line is the disposition line; a control-test slot.
    latest, _ = slot_state(evidence_root, slot_id, entries)
    if latest is None or latest["entry_type"] != "disposition":
        raise LedgerError(
            f"{slot_id}: latest valid line is not a disposition line "
            f"({'none' if latest is None else latest['entry_type']})"
        )
    record_path = slot / sr.DISPOSITION
    try:
        data = record_path.read_bytes()
    except FileNotFoundError:
        raise LedgerError(f"{slot_id}: disposition.json is missing") from None
    if sr.sha256_bytes(data) != latest["record_sha256"]:
        raise LedgerError(
            f"{slot_id}: disposition.json differs from line {latest['seq']}"
        )
    record = json.loads(data)
    if record.get("control_tests") != "run":
        raise LedgerError(f"{slot_id}: the disposition record has control_tests skip")
    if record.get("dropout_stage") == "S2":
        raise LedgerError(f"{slot_id}: a no-build slot (dropout S2) is not remeasured")
    # 2. Control testing started (before it, append_invalidation is the path).
    if not control_started(evidence_root, slot_id):
        raise LedgerError(
            f"{slot_id}: control testing has not started; use append_invalidation"
        )
    # 3. One invalidation per slot, of either kind (item 6); CAL slots one more
    # control-run invalidation after one invalidated line.
    if earlier:
        kinds = [e["entry_type"] for e in earlier]
        if not (slot_id.startswith(CAL_PREFIX) and kinds == ["invalidated"]):
            raise LedgerError(
                f"{slot_id}: already invalidated (seq {earlier[0]['seq']}, "
                f"{', '.join(kinds)}); a second invalidation needs a separate decision"
            )
        refused = _check_cal_approval(scope)
        if refused:
            raise LedgerError(f"{slot_id}: second invalidation refused: {refused}")
    # 4. In the scope record's target list.
    if slot_id not in scope["slots"]:
        raise LedgerError(f"{slot_id}: not in the scope record's target slots")
    # 5. The signature is in >= 2 distinct slots of the control-run file.
    signature = scope["signature_sha256"]
    if len(systematic_slots(evidence_root, signature)) < 2:
        raise LedgerError(
            f"{slot_id}: signature {str(signature)[:12]} is not in two or more "
            f"slots of {CONTROL_SIGNATURES}"
        )
    number = len(own) + 1
    set_aside = SET_ASIDE_FORMAT.format(number)
    inventories = valid_inventory_lines(evidence_root, slot_id, entries, latest)
    if len(inventories) > 1:
        raise LedgerError(f"{slot_id}: more than one valid inventory line")
    inventory = inventories[0] if inventories else None
    if inventory is not None:
        _moved_path(inventory, set_aside)  # under control/, or refuse
    plan = {
        "state": "new",
        "slot_id": slot_id,
        "number": number,
        "disposition_seq": latest["seq"],
        "disposition_record_sha256": latest["record_sha256"],
        "invalidates_inventory_seq": inventory["seq"] if inventory else None,
        "invalidates_inventory_record_sha256": inventory["record_sha256"]
        if inventory
        else None,
        "set_aside": set_aside,
        "scope": scope_ref,
    }
    control, moved = slot / CONTROL_DIR, slot / set_aside
    path = slot / INVALIDATIONS_DIR / CONTROL_RUN_RECORD_FORMAT.format(number)
    plan["record_path"] = path
    if path.exists() or path.is_symlink():
        # Question 4 item 2: an interrupted run is finished by the same command
        # only when the written record agrees with this plan and the folder.
        try:
            written = json.loads(path.read_bytes())
        except (OSError, ValueError):
            raise LedgerError(
                f"{slot_id}: {path.name} exists and is unreadable"
            ) from None
        same = isinstance(written, dict) and all(
            written.get(k) == plan[k]
            for k in (
                "slot_id",
                "number",
                "disposition_seq",
                "disposition_record_sha256",
                "invalidates_inventory_seq",
                "invalidates_inventory_record_sha256",
                "set_aside",
                "scope",
            )
        )
        if not same or written.get("schema") != CONTROL_RUN_INVALIDATION_SCHEMA:
            raise LedgerError(f"{slot_id}: {path.name} exists and differs")
        if moved.exists() or moved.is_symlink():
            if control.exists() or control.is_symlink() or not moved.is_dir():
                raise LedgerError(f"{slot_id}: both control/ and {set_aside}/ exist")
            folder, plan["state"] = moved, "resume-append"
        else:
            if control.is_symlink() or not control.is_dir():
                raise LedgerError(f"{slot_id}: control/ is missing")
            folder, plan["state"] = control, "resume-move"
        if folder_files(folder) != written.get("files"):
            raise LedgerError(
                f"{slot_id}: the file list in {path.name} does not match {folder.name}/"
            )
        plan["files"] = written["files"]
        return plan
    # 6. control/ is there and the set-aside folder is not.
    if control.is_symlink() or not control.is_dir():
        raise LedgerError(f"{slot_id}: control/ is missing")
    if moved.exists() or moved.is_symlink():
        raise LedgerError(f"{slot_id}: {set_aside}/ already exists")
    return plan


def append_control_run_invalidation(
    evidence_root, slot_id, scope_path, note="", check_only=False
):
    """Invalidate the slot's control run (and its inventory line, if any)
    after a systematic harness error.

    Under the ledger lock: checks 1-6 of question 1 item 4; then measures the
    file list of ``control/``, writes ``invalidations/control-run-<n>.json``,
    renames ``control/`` to ``control.set-aside.invalidated-<n>/`` and appends a
    ``control-run-invalidated`` line (question 4 item 2). Any failed check
    moves and writes nothing. Rerunning after an interruption does the steps
    left when the written record and its file list agree; a slot already
    invalidated under the same scope record is reported as done.

    ``check_only`` runs the checks and returns the plan without writing. The
    disposition line, disposition.json and its inputs are not touched."""
    with _locked(evidence_root) as descriptor:
        entries = read_chain(evidence_root)
        plan = _control_run_plan(evidence_root, slot_id, scope_path, entries)
        if plan["state"] != "resume-append":
            # After the move and before the line, the moved inventory record is
            # not yet resolvable; the record's file list was checked instead.
            _check_history(evidence_root, entries)
        if check_only or plan["state"] == "done":
            return _public(plan)
        slot = sr.slot_dir(evidence_root, slot_id)
        control, moved = slot / CONTROL_DIR, slot / plan["set_aside"]
        path = plan.pop("record_path")
        if plan["state"] == "new":
            record = {
                "schema": CONTROL_RUN_INVALIDATION_SCHEMA,
                **{k: plan[k] for k in CONTROL_RUN_RECORD_KEYS if k in plan},
                "moved_from": CONTROL_DIR,
                "files": folder_files(control),
                "reason": CONTROL_RUN_REASON,
                "note": note,
                "recorded_at_utc": sr.utc_now(),
            }
            path.parent.mkdir(exist_ok=True)
            with open(path, "x", encoding="utf-8") as handle:
                handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        if plan["state"] in ("new", "resume-move"):
            os.rename(control, moved)
        entry = _append_locked(
            descriptor, evidence_root, "control-run-invalidated", slot_id, path
        )
        return entry


def _public(plan):
    out = {k: v for k, v in plan.items() if k not in ("record_path", "files")}
    if "record_path" in plan:
        out["record"] = Path(plan["record_path"]).name
    return out
