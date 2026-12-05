"""
A slot that the generation stage found to be
``model-missing``, ``model-mismatch`` or a protocol violation does not run S2
or S3. This entry reads ``<output_root>/<slot_id>/run.json`` written by
``scripts/generate_slot.py`` (main 906af6e), validates it with the runner's own
schema check, and appends one ``is542.harness-entry.v1`` line to
``<slot_dir>/harness-entry.jsonl`` recording the decision, the reasons, and the
stages that were not executed. It never writes ``run.json`` or
``external_dependencies`` (the runner leaves that ``[]`` for the classifier).

Output path search gate: a local CLI slot does not start S2 without the runner's
``output-path-search.json`` (valid, and citing this ``run.json`` and its logs), nor when
that record has a record-list suspicion and ``protocol-violations.jsonl`` has no
``suspected`` line with ``cause_code: generation-scope-broken``.

No retroactive use: a ``CAL-*`` slot whose ``stage-intervals.jsonl`` already
holds a valid S2 interval line (schema-valid, this slot, stage S2, end not
before start) passed S2 before this rule, so the gate is not applied to it
and the entry line says ``not-applied-past-s2``. An empty file or a
``stage-execution.json`` alone does not count. ``STUDY-*`` slots always get the gate (no
study slot
starts S2 before the runner writes the record).

A ``skip_reasons`` value is a harness entry reason, never an S1 cause code:
S1 causes come only from ``scripts/slot_disposition.py`` (same decision, (a)).

The slot directory layout, slot ID forms (``STUDY-*``, ``CAL-*``) and record name
come from the runner. The entry never creates or claims a slot directory. The
disposition ledger is out of scope. Even for ``proceed``, artifact deployment is
still denied by #7; this module only records the entry decision.
"""

import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import functional_egress as egress  # noqa: E402
from scripts import generate_slot as runner  # noqa: E402

ENTRY_SCHEMA = "is542.harness-entry.v1"
ENTRY_NAME = "harness-entry.jsonl"
SKIP_REASONS = ("model-missing", "model-mismatch")
SEARCH_MISSING = "output-path-search-missing"
SEARCH_INVALID = "output-path-search-invalid"
SUSPICION_UNRECORDED = "record-list-suspicion-unrecorded"
# S2 interval records: a valid S2 line here shows S2 already ran (no retroactive gate).
# stage-execution.json alone is not proof: a slot held on suspicion before S2 also gets
# one.
INTERVALS_NAME = "stage-intervals.jsonl"
INTERVAL_SCHEMA_PATH = (
    ROOT / "experiments/protocol/schemas/stage-interval.v1.schema.json"
)
VIOLATIONS_NAME = "protocol-violations.jsonl"
# The one closed cause for a record-list suspicion.
SUSPICION_CAUSE = "generation-scope-broken"
STAGES = ("S2", "S3")
DENIED = "approved bootstrap and network isolation unavailable; deployment denied"


class EntryError(Exception):
    pass


def slot_directory(
    slot_id, output_root=runner.DEFAULT_OUTPUT_ROOT, require_record=True
):
    """The runner's existing (claimed) slot folder. Refuses unknown ID forms."""
    study = slot_id.startswith("STUDY-") and runner.TOKEN_RE.fullmatch(slot_id)
    calibration = runner.CAL_RE.fullmatch(slot_id) and len(slot_id) <= 80
    if not (study or calibration):
        raise EntryError("slot ID is neither STUDY-* nor CAL-*")
    slot_dir = Path(output_root) / slot_id
    if slot_dir.is_symlink() or not slot_dir.is_dir():
        raise EntryError("slot folder not claimed")  # Not a finished slot yet.
    record_path = slot_dir / runner.RECORD_NAME
    if require_record and (not record_path.is_file() or record_path.is_symlink()):
        raise EntryError("slot has no runner record")
    return slot_dir


def decide(record):
    """Internal."""
    reasons = [r for r in SKIP_REASONS if r in record["failure_reasons"]]
    if record["disposition_code"] == "protocol-excluded":
        reasons.append("protocol-excluded")
    return reasons


def snapshot_reasons(slot_dir, record):
    """S1 causes derived from the record and the slot folder."""
    reasons = []
    tar_record = record.get("source_tar")
    tar_path = slot_dir / runner.TAR_NAME
    if tar_record is None or not tar_path.is_file() or tar_path.is_symlink():
        return ["snapshot-hash-failure"]
    data = tar_path.read_bytes()
    if (
        hashlib.sha256(data).hexdigest() != tar_record["sha256"]
        or len(data) != tar_record["bytes"]
    ):
        return ["snapshot-hash-failure"]
    scaffold = record.get("scaffold") or {}
    if (
        record.get("execution_mode") == "local-cli"
        and scaffold.get("tree_sha256") == tar_record["sha256"]
    ):
        reasons.append("export-missing")  # Generation added nothing to the scaffold.
    else:
        import io
        import tarfile

        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
                regular = any(member.isreg() for member in archive.getmembers())
        except tarfile.TarError:
            return ["snapshot-hash-failure"]
        if not regular:
            reasons.append("export-missing")
    return reasons


def past_s2(slot_id, slot_dir):
    """A CAL slot that already ran S2 before the search gate existed.

    Only a CAL-* slot whose stage-intervals.jsonl holds at least one line that
    validates as is542.stage-interval.v1, names this slot, has stage S2 and an
    end not before its start. An empty file, unreadable lines, other stages
    or a stage-execution.json alone (for example held-on-suspicion before S2)
    do not count. STUDY-* slots never count.
    """
    if not slot_id.startswith("CAL-"):
        return False
    path = slot_dir / INTERVALS_NAME
    if path.is_symlink() or not path.is_file():
        return False
    from datetime import datetime

    from scripts.validate_matrix import StrictValidator

    validator = StrictValidator(json.loads(INTERVAL_SCHEMA_PATH.read_text()))
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
            validator.validate(row)
        except Exception:
            continue
        if row["slot_id"] != slot_id or row["stage"] != "S2":
            continue
        start, end = (
            datetime.fromisoformat(row[k].replace("Z", "+00:00"))
            for k in ("start_utc", "end_utc")
        )
        if end >= start:
            return True
    return False


def has_suspected_line(slot_dir, slot_id):
    """True if protocol-violations.jsonl holds a `suspected` line of this slot
    with cause_code generation-scope-broken (other causes do not count)."""
    path = slot_dir / VIOLATIONS_NAME
    if not path.is_file() or path.is_symlink():
        return False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if (
            isinstance(row, dict)
            and row.get("kind") == "suspected"
            and row.get("slot_id") == slot_id
            and row.get("cause_code") == SUSPICION_CAUSE
        ):
            return True
    return False


def _event_key(event):
    """Fields a search event copies from run.json."""
    return tuple(event[k] for k in ("list", "scope", "path", "change", "triggers"))


def load_search(slot_dir, record, raw):
    """(search record SHA-256, document) or (reason, None) if missing/invalid."""
    path = slot_dir / runner.SEARCH_NAME
    if not path.exists() and not path.is_symlink():
        return SEARCH_MISSING, None
    try:
        data = runner.read_plain_file(path)
        document = json.loads(data)
        runner.validate_search(document)
    except Exception:
        return SEARCH_INVALID, None
    files = {f["name"]: f["sha256"] for f in document["searched_files"]}
    logs = record["logs"]
    expected = (
        {}
        if logs is None
        else {n: logs[f] for n, f in runner.SEARCH_LOG_HASH_FIELDS.items()}
    )
    targets = [e for e in document["events"] if runner.suspicion_target(e)]
    suspected = any(e["result"] == "match" for e in targets)
    monitor = record.get("safety_monitor")
    if (
        document["slot_id"] != record["slot_id"]
        or document["run_record"]["sha256"] != hashlib.sha256(raw).hexdigest()
        or files != expected
        or [_event_key(e) for e in document["events"]]
        != [_event_key(e) for e in (monitor or {}).get("events", [])]
        or document["record_list_check"]["suspected"] != suspected
    ):
        return SEARCH_INVALID, None
    return hashlib.sha256(data).hexdigest(), document


def search_gate(slot_id, slot_dir, record, raw):
    """(entry field, skip reasons) of the output path search gate."""
    if record is None or record["execution_mode"] != "local-cli":
        return {"state": "not-applicable", "record_sha256": None, "suspected": None}, []
    if past_s2(slot_id, slot_dir):
        state = {
            "state": "not-applied-past-s2",
            "record_sha256": None,
            "suspected": None,
        }
        return state, []
    digest, document = load_search(slot_dir, record, raw)
    if document is None:
        return {"state": digest, "record_sha256": None, "suspected": None}, [digest]
    suspected = document["record_list_check"]["suspected"]
    state = {"state": "checked", "record_sha256": digest, "suspected": suspected}
    if suspected and not has_suspected_line(slot_dir, slot_id):
        return state, [SUSPICION_UNRECORDED]
    return state, []


def _append_entry(slot_dir, entry):
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode()
    descriptor = os.open(
        slot_dir / ENTRY_NAME, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600
    )
    try:
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def enter_slot(slot_id, output_root=runner.DEFAULT_OUTPUT_ROOT):
    """Decide whether S2/S3 may start; record only the decision."""
    slot_dir = slot_directory(slot_id, output_root, require_record=False)
    record_path = slot_dir / runner.RECORD_NAME
    raw, record = None, None
    if record_path.is_file() and not record_path.is_symlink():
        raw = record_path.read_bytes()
        try:
            record = json.loads(raw)
            runner.validate_record(record)
        except Exception:
            record = None
    if record is not None and record["slot_id"] != slot_id:
        raise EntryError("runner record slot_id does not match its folder")
    if record is None:
        reasons = ["submission-ambiguous"]  # run.json missing or invalid.
    else:
        reasons = decide(record)
        if record["status"] != "succeeded":
            reasons.append("s1-failed")
        reasons += [r for r in snapshot_reasons(slot_dir, record) if r not in reasons]
    search, search_reasons = search_gate(slot_id, slot_dir, record, raw)
    reasons += [r for r in search_reasons if r not in reasons]
    entry = {
        "schema": ENTRY_SCHEMA,
        "slot_id": slot_id,
        "run_record": runner.RECORD_NAME,
        "run_record_sha256": hashlib.sha256(raw).hexdigest()
        if raw is not None
        else None,
        "run_status": record["status"] if record else None,
        "run_failure_reasons": record["failure_reasons"] if record else [],
        "run_disposition_code": record["disposition_code"] if record else None,
        "decision": "skip" if reasons else "proceed",
        "skip_reasons": reasons,
        "unexecuted_stages": list(STAGES) if reasons else [],
        "output_path_search": search,
        "rule": "harness entry: skip reasons and output path search gate",
        "ts_utc": egress.utc_now(),
    }
    _append_entry(slot_dir, entry)
    return entry


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 4) or argv[0] != "--slot":
        print(
            "usage: functional_entry.py --slot ID [--output-root DIR]", file=sys.stderr
        )
        return 2
    output_root = runner.DEFAULT_OUTPUT_ROOT
    if len(argv) == 4:
        if argv[2] != "--output-root":
            return 2
        output_root = Path(argv[3])
    try:
        entry = enter_slot(argv[1], output_root)
    except EntryError as error:
        print(json.dumps({"decision": "refused", "reason": str(error)}))
        return 3
    print(json.dumps(entry, indent=2))
    if entry["decision"] == "skip":
        return 0
    print(DENIED, file=sys.stderr)  # S2/S3 adapters are not enabled (#7).
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
