"""Shared helpers for the disposition script, the classifier and the ledger.

Layout: ``<evidence_root>/experiments/artifacts/<slot_id>/`` is the slot folder
(coordinator decision G6: the main runner and #8 layout; the plan follows) and ``<evidence_root>/disposition-ledger.jsonl`` is the ledger.
"""

import datetime
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from jsonschema.exceptions import ValidationError

if __package__:
    from .validate_matrix import FORMATS, StrictValidator
else:
    from validate_matrix import FORMATS, StrictValidator

ROOT = Path(__file__).resolve().parents[1]
LOCKS = ROOT / "harness" / "rules"
SLOTS_DIR = "experiments/artifacts"
UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
)
SLOT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# Record names inside <slot_dir>.
RUN_RECORD = "run.json"
CLAIM_RECORD = "claim.json"
PROVENANCE = "provenance.json"
VIOLATIONS = "protocol-violations.jsonl"
STAGE_EXECUTION = "stage-execution.json"
INTERVALS = "stage-intervals.jsonl"
EGRESS_BLOCKED = "egress-blocked.jsonl"
ISOLATION_BREACH = "isolation-breach.jsonl"
STAGE_CAUSES = "stage-failure-causes.jsonl"
ERROR_TEXTS = "error-texts"
CLASSIFICATION = "dependency-classification.json"
DISPOSITION = "disposition.json"


class RecordError(Exception):
    """An input record is missing, malformed or inconsistent. Nothing is computed."""


def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def parse_utc(value):
    if not isinstance(value, str) or not UTC_RE.match(value):
        raise RecordError(f"not a UTC timestamp: {value!r}")
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def slot_dir(evidence_root, slot_id):
    if not isinstance(slot_id, str) or not SLOT_ID_RE.match(slot_id):
        raise RecordError(f"invalid slot id: {slot_id!r}")
    return Path(evidence_root) / SLOTS_DIR / slot_id


def rel(evidence_root, path):
    return Path(path).resolve().relative_to(Path(evidence_root).resolve()).as_posix()


def read_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise
    except (OSError, ValueError) as error:
        raise RecordError(f"{Path(path).name}: unreadable JSON ({error})") from None


def read_jsonl(path):
    """Lines of a JSONL file as (line_number, object); [] when absent."""
    path = Path(path)
    if not path.exists():
        return []
    rows = []
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        raise RecordError(f"{path.name}: last line is not terminated")
    for number, line in enumerate(data.split(b"\n")[:-1], start=1):
        try:
            value = json.loads(line)
        except ValueError:
            raise RecordError(f"{path.name}:{number}: not JSON") from None
        if not isinstance(value, dict):
            raise RecordError(f"{path.name}:{number}: not an object")
        rows.append((number, value))
    return rows


def write_json_exclusive_or_replace(path, value):
    """Atomic write: a uniquely named temp file in the same folder, then rename."""
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def input_entry(evidence_root, path):
    """Input reference: path relative to the evidence root, SHA-256 and size.

    ``bytes`` lets a verifier check an append-only JSONL input by prefix: the
    control harness appends ``stage: control`` lines after registration.
    """
    data = Path(path).read_bytes()
    return {
        "path": rel(evidence_root, path),
        "sha256": sha256_bytes(data),
        "bytes": len(data),
    }


def absent_entry(evidence_root, path):
    """Input reference for an expected input that did not exist."""
    return {"path": rel_lexical(evidence_root, path), "absent": True}


def rel_lexical(evidence_root, path):
    return Path(path).absolute().relative_to(Path(evidence_root).absolute()).as_posix()


HARNESS8_LOCK = LOCKS / "harness8-schemas.v1.json"


def harness8_validator(name):
    """Validator for one of the #8 record schemas."""
    lock = json.loads(HARNESS8_LOCK.read_text(encoding="utf-8"))
    path = ROOT / lock["schemas"][name]["copy_path"]
    return StrictValidator(
        json.loads(path.read_text(encoding="utf-8")), format_checker=FORMATS
    )


def validate_rows(rows, name, filename):
    """Validate (line, object) rows against a pinned #8 schema; refuse any error."""
    validator = harness8_validator(name)
    for number, row in rows:
        try:
            validator.validate(row)
        except ValidationError as error:
            raise RecordError(
                f"{filename}:{number}: outside {name}: {error.message}"
            ) from None
    return rows


def validate_record(record, name, filename):
    validate_rows([(1, record)], name, filename)
    return record


def lock_digest(paths):
    """One SHA-256 over named files: sha256 of '<name>\\0<sha256>\\n' lines.

    <name> is the path relative to the repository root (absolute for a file
    outside it, which only tests use)."""

    def name(path):
        path = Path(path).resolve()
        try:
            return path.relative_to(ROOT).as_posix()
        except ValueError:
            return path.as_posix()

    lines = "".join(f"{name(p)}\0{sha256_file(p)}\n" for p in paths)
    return sha256_bytes(lines.encode())
