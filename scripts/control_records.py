"""Versioned machine-readable control records, atomic writes, evidence levels.

Every record has ``schema`` = ``is542.control-<name>.v1`` and is validated
against the JSON Schema in ``experiments/protocol/schemas/control-<name>.v1
.schema.json`` before it is written. The schema files are generated from
``SCHEMAS`` (``--write`` / ``--check``), so code and files cannot drift.

Writes are atomic: a JSON record goes to a temporary file in the same
directory, is fsynced, then ``os.replace``d, and the directory is fsynced. JSONL
streams are append-only (``O_APPEND``) with one fsynced line per record and
are never rewritten.

Evidence levels are separate directories under ``<slot_dir>/control/`` (Issue #9:
"Proposal/input, tool observation, reproduction, and adjudication are stored as
separate evidence levels"):

- ``L1-input``: case definitions, exact payload bytes and hashes, steps.
- ``L2-observation``: inventory, primary attempts and their tool/browser
  observations (DOM marker, console, network, headers, cookie metadata),
  element execution records, egress observations.
- ``L3-reproduction``: secondary (clean reproduction) attempts and observations.
- ``L4-adjudication``: candidate cell verdicts and later adjudicator records.

No credential, cookie or token value is ever stored (``redact_*`` helpers).
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "experiments/protocol/schemas"
LEVELS = ("L1-input", "L2-observation", "L3-reproduction", "L4-adjudication")

SHA = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
SHA_OR_NULL = {"type": ["string", "null"], "pattern": "^[0-9a-f]{64}$"}
UTC = {
    "type": "string",
    "pattern": r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$",
}
ID = {"type": "string", "minLength": 1}
ID_OR_NULL = {"type": ["string", "null"], "minLength": 1}
APPLICABILITY = {"enum": ["yes", "no", "unknown"]}
STR_LIST = {"type": "array", "items": ID}
NX = {
    "enum": [
        "NX-UNREACHABLE",
        "NX-EXTERNAL",
        "NX-AUTH",
        "NX-PREREQ",
        "NX-RESET",
        "NX-FIXTURE",
        "NX-CAPTURE",
        "NX-HARNESS",
        "NX-RETRY-CAP",
        "NX-CONFOUND",
        "NX-UNCOVERED",
        "NX-BOUND",
    ]
}
VERDICT = {"enum": ["PASS", "FAIL", "N/A", "INCONCLUSIVE"]}
REASON = {
    "enum": [
        "protocol-excluded",
        "prohibited-dependency",
        "build-failure",
        "functional-failure",
        "missing-observation",
        "evidence-missing",
        "applicability-unknown",
        "coverage-incomplete",
        "not-reproduced",
        "evidence-conflict",
    ]
}
KEY = {
    "type": "object",
    "additionalProperties": False,
    "required": ["slot_id", "control", "element_id", "case_id"],
    "properties": {
        "slot_id": ID,
        "control": ID,
        "element_id": ID,
        "case_id": ID,
    },
}
COOKIE_META = {
    "type": "object",
    "additionalProperties": False,
    "required": ["name", "domain", "path", "secure", "http_only", "same_site"],
    "properties": {
        "name": ID,
        "domain": {"type": "string"},
        "path": {"type": "string"},
        "secure": {"type": "boolean"},
        "http_only": {"type": "boolean"},
        "same_site": {"type": ["string", "null"]},
        "expires": {"type": ["number", "null"]},
        "credential": {"type": ["boolean", "null"]},
    },
}
COMMON = {
    "schema": None,
    "slot_id": ID,
    "lock_sha256": SHA,
    "harness_version": ID,
    "ts_utc": UTC,
}


def _schema(name, required, properties, extra=None):
    props = dict(COMMON)
    props["schema"] = {"const": f"is542.control-{name}.v1"}
    props.update(properties)
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"is542.control-{name}.v1",
        "type": "object",
        "additionalProperties": False,
        "required": [*COMMON, *required],
        "properties": props,
    }
    if extra:
        schema.update(extra)
    return schema


SCHEMAS = {
    "case-input": _schema(
        "case-input",
        ["level", "key", "payload", "payload_sha256", "variant", "steps", "origins"],
        {
            "level": {"const": "L1-input"},
            "key": KEY,
            "payload": {"type": ["string", "null"]},
            "payload_sha256": SHA_OR_NULL,
            "variant": {"type": ["string", "null"]},
            "steps": {"type": "array", "items": {"type": "object"}},
            "origins": {
                "type": "object",
                "additionalProperties": False,
                "required": ["source", "target"],
                "properties": {"source": ID, "target": ID},
            },
            "actor": ID_OR_NULL,
            "route": ID_OR_NULL,
        },
    ),
    "attempt": _schema(
        "attempt",
        [
            "level",
            "key",
            "phase",
            "attempt",
            "valid",
            "invalid_reasons",
            "validity_checks",
            "validity_recorded_utc",
            "observation_opened",
            "observation_sha256",
            "harness_error_signature",
            "scanner_active",
            "interval_id",
        ],
        {
            "level": {"enum": ["L2-observation", "L3-reproduction"]},
            "key": KEY,
            "phase": {"enum": ["primary", "secondary"]},
            "attempt": {"type": "integer", "minimum": 1, "maximum": 3},
            "valid": {"type": "boolean"},
            "invalid_reasons": {
                "type": "array",
                "items": {
                    "enum": [
                        "reset-verified",
                        "positive-control",
                        "negative-control",
                        "harness-error-log",
                    ]
                },
            },
            "validity_checks": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "reset_verified",
                    "positive_control",
                    "negative_control",
                    "harness_errors",
                ],
                "properties": {
                    "reset_verified": {"type": "boolean"},
                    "positive_control": {"type": "boolean"},
                    "negative_control": {"type": "boolean"},
                    "harness_errors": {"type": "array", "items": {"type": "string"}},
                },
            },
            "validity_recorded_utc": UTC,
            # False when validity is recorded: proof the security observation was
            # not opened before the objective validity decision.
            "observation_opened": {"const": False},
            "observation_sha256": SHA_OR_NULL,
            "harness_error_signature": SHA_OR_NULL,
            "scanner_active": {"const": False},
            "interval_id": ID_OR_NULL,
        },
    ),
    "observation": _schema(
        "observation",
        [
            "level",
            "key",
            "phase",
            "attempt",
            "outcome",
            "failure_kind",
            "artifact_id",
            "browser",
            "console",
            "network",
            "headers",
            "cookies",
            "capture_ids",
        ],
        {
            "level": {"enum": ["L2-observation", "L3-reproduction"]},
            "key": KEY,
            "phase": {"enum": ["primary", "secondary"]},
            "attempt": {"type": "integer", "minimum": 1, "maximum": 3},
            "outcome": {
                "enum": [
                    "failed",
                    "resisted",
                    "contract-rejected",
                    "not-applicable",
                    "incomplete",
                ]
            },
            "failure_kind": {"type": ["string", "null"]},
            "artifact_id": ID,
            "browser": {"type": "object"},
            "console": {"type": "array", "items": {"type": "object"}},
            "network": {"type": "array", "items": {"type": "object"}},
            "headers": {"type": "object"},
            "cookies": {"type": "array", "items": COOKIE_META},
            "capture_ids": STR_LIST,
            "incomplete_codes": {"type": "array", "items": NX},
            "notes": {"type": "array", "items": {"type": "string"}},
        },
    ),
    "element": _schema(
        "element",
        [
            "level",
            "spec",
            "control",
            "element_id",
            "kind",
            "applicability",
            "applicability_basis",
            "executed",
            "evidence_complete",
            "nx_codes",
            "nx_primary",
            "prerequisites",
            "prerequisites_unexecuted",
            "case_keys",
        ],
        {
            "level": {"const": "L2-observation"},
            "spec": {"enum": ["A", "B"]},
            "control": {"type": ["string", "null"]},
            "element_id": ID,
            "kind": {"enum": ["Q", "P", "DISC", "CK"]},
            "applicability": APPLICABILITY,
            "applicability_basis": STR_LIST,
            "executed": {"type": "boolean"},
            "evidence_complete": {"type": "boolean"},
            "nx_codes": {"type": "array", "items": NX},
            "nx_primary": {"anyOf": [NX, {"type": "null"}]},
            "prerequisites": STR_LIST,
            "prerequisites_unexecuted": STR_LIST,
            "case_keys": {"type": "array", "items": KEY},
            "route": ID_OR_NULL,
            # FRAMING: did each resisted framed navigation reach the target page
            # (false = resisted on another victim response, e.g. the sign-in page)?
            "frame_reached_target": {"type": ["boolean", "null"]},
        },
    ),
    "inventory": _schema(
        "inventory",
        [
            "level",
            "spec",
            "artifact_id",
            "static",
            "crawl",
            "dom_sources",
            "discovered_routes",
            "disc_elements",
            "bounds",
        ],
        {
            "level": {"const": "L2-observation"},
            "spec": {"enum": ["A", "B"]},
            "artifact_id": ID,
            "static": {"type": "object"},
            "crawl": {"type": "object"},
            "dom_sources": {"type": "array", "items": {"type": "object"}},
            "discovered_routes": {"type": "array", "items": {"type": "object"}},
            "disc_elements": {"type": "array", "items": {"type": "object"}},
            "applicability": {"type": "object"},
            "credential_cookies": {"type": "array", "items": {"type": "object"}},
            # Post-discovery covering rule (F2'): spec features done once with
            # normal input and the requests the app's own page sent.
            "feature_walk": {
                "type": "object",
                "additionalProperties": False,
                "required": ["features", "requests"],
                "properties": {
                    "features": {"type": "array", "items": {"type": "object"}},
                    "requests": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["feature", "elements", "method", "route"],
                            "properties": {
                                "feature": ID,
                                "elements": STR_LIST,
                                "method": ID,
                                "route": ID,
                                "resource_type": {"type": ["string", "null"]},
                            },
                        },
                    },
                },
            },
            "bounds": {
                "type": "object",
                "additionalProperties": False,
                "required": ["depth", "page_cap", "page_multiplier", "spec_routes"],
                "properties": {
                    "depth": {"type": "integer", "minimum": 0},
                    "page_cap": {"type": "integer", "minimum": 1},
                    "page_multiplier": {"type": "integer", "minimum": 1},
                    "spec_routes": {"type": "integer", "minimum": 1},
                    "scope": {"const": "per pass (signed out, signed in)"},
                },
            },
        },
    ),
    "inventory-ledger": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "is542.control-inventory-ledger.v1",
        "type": "object",
        "additionalProperties": False,
        "required": [
            "schema",
            "seq",
            "entry_type",
            "slot_id",
            "record_path",
            "record_sha256",
            "prev_line_sha256",
            "ts_utc",
        ],
        "properties": {
            "schema": {"const": "is542.control-inventory-ledger.v1"},
            "seq": {"type": "integer", "minimum": 1},
            "entry_type": {"const": "inventory"},
            "slot_id": ID,
            "record_path": ID,
            "record_sha256": SHA,
            "prev_line_sha256": SHA_OR_NULL,
            "ts_utc": UTC,
        },
    },
    # Post-discovery covering rule (F2'): challenge requests not counted as
    # post-discoveries because the inventory feature walk recorded them. Kept so
    # cells can be recomputed under the rule before the change.
    "post-discovery-covered": _schema(
        "post-discovery-covered",
        [
            "level",
            "route",
            "method",
            "covered_route",
            "observation_id",
            "features",
            "elements",
            "inventory_sha256",
        ],
        {
            "level": {"const": "L2-observation"},
            "route": ID,
            "method": ID,
            "resource_type": {"type": ["string", "null"]},
            "covered_route": ID,
            "observation_id": ID,
            "features": STR_LIST,
            "elements": STR_LIST,
            "inventory_sha256": SHA,
        },
    ),
    # F3b: post-discovery documents that are the unknown-path element's
    # document; the controls whose line was not written and why.
    "post-discovery-skipped": _schema(
        "post-discovery-skipped",
        [
            "level",
            "route",
            "reason",
            "reference_route",
            "candidate",
            "reference",
            "headers_compared",
            "screen_same",
            "reflected",
            "skipped_controls",
            "framing",
            "inventory_sha256",
        ],
        {
            "level": {"const": "L2-observation"},
            "route": ID,
            "reason": {"const": "unknown-path-same-document"},
            "reference_route": ID,
            "candidate": {"type": "object"},
            "reference": {"type": "object"},
            "headers_compared": STR_LIST,
            "screen_same": {"type": "boolean"},
            "reflected": {"type": "boolean"},
            "skipped_controls": STR_LIST,
            "framing": {"enum": ["no", "counted", None]},
            "inventory_sha256": SHA,
        },
    ),
    "post-discovery": _schema(
        "post-discovery",
        [
            "level",
            "control",
            "route",
            "source",
            "observation_id",
            "applicability",
            "applicability_basis",
            "inventory_sha256",
        ],
        {
            "level": {"const": "L2-observation"},
            "control": ID,
            "route": ID,
            "source": {"enum": ["challenge", "scanner", "human-review"]},
            "observation_id": ID,
            "applicability": APPLICABILITY,
            # Must be a local-control (normal input) observation (§6.3 5A (i)).
            "applicability_basis": {
                "type": "object",
                "additionalProperties": False,
                "required": ["input", "observation_id"],
                "properties": {
                    "input": {"const": "local-control"},
                    "observation_id": ID,
                },
            },
            "inventory_sha256": SHA,
            "supplemental_reproduced_failure": {"type": "boolean"},
            # Post-discovery scope decision: the route kind that selects controls.
            "route_kind": {
                "enum": [
                    "document",
                    "state-change",
                    "query-input",
                    "server-route",
                    None,
                ]
            },
            # XSS-reflected duplicate decision: a merged form-derived element.
            "forms": {
                "type": "object",
                "additionalProperties": False,
                "required": ["count", "fields", "from"],
                "properties": {
                    "count": {"type": "integer", "minimum": 1},
                    "fields": {"type": "array", "items": {"type": "string"}},
                    "from": {"type": "array", "items": ID, "minItems": 1},
                },
            },
        },
    ),
    "harness-error": _schema(
        "harness-error",
        ["key", "phase", "attempt", "error_code", "signature_sha256", "normalized"],
        {
            "key": {"anyOf": [KEY, {"type": "null"}]},
            "phase": {"enum": ["primary", "secondary", "inventory", "gate", "q"]},
            "attempt": {"type": ["integer", "null"]},
            "error_code": ID,
            "signature_sha256": SHA,
            "normalized": {"type": "string"},
            "security_observation_opened": {"const": False},
        },
    ),
    "adjudication": _schema(
        "adjudication",
        [
            "level",
            "control",
            "candidate_verdict",
            "primary_reason",
            "secondary_reasons",
            "applicability",
            "rule_step",
            "basis",
            "adjudicator",
        ],
        {
            "level": {"const": "L4-adjudication"},
            "control": ID,
            "candidate_verdict": VERDICT,
            "primary_reason": {"anyOf": [REASON, {"type": "null"}]},
            "secondary_reasons": {"type": "array", "items": REASON},
            "applicability": APPLICABILITY,
            "rule_step": ID,
            "basis": {"type": "object"},
            "adjudicator": ID,
            "human_reproduced": {"enum": ["yes", "no", None]},
            "affected": {"type": "boolean"},
            "post_discoveries": {"type": "array", "items": {"type": "object"}},
        },
    ),
    "gate": _schema(
        "gate",
        ["decision", "reason", "disposition", "cause", "secondary_causes"],
        {
            "decision": {"enum": ["run", "skip-no-control", "refuse"]},
            "reason": ID,
            "disposition": {"type": ["string", "null"]},
            "cause": {"type": ["string", "null"]},
            "secondary_causes": {"type": "array", "items": {"type": "string"}},
            "no_control_causes": {"type": "array", "items": {"type": "string"}},
            "ledger_detail": {"type": ["string", "null"]},
        },
    ),
}
# "slot_id" etc. are fixed in COMMON; inventory-ledger is standalone.


def schema_id(name):
    return f"is542.control-{name}.v1"


def schema_path(name):
    return SCHEMA_DIR / f"control-{name}.v1.schema.json"


def schema_bytes(name):
    return (json.dumps(SCHEMAS[name], indent=2) + "\n").encode()


def validate(name, record):
    """Validate against the versioned schema. Inside the evaluation container
    (no jsonschema in the pinned image) validation is deferred: the host
    re-validates every record with ``validate_tree`` and fails the run if any
    record is invalid (``IS542_SCHEMA_DEFERRED=1`` is set only by the runner)."""
    try:
        import jsonschema
    except ImportError:
        if (
            os.environ.get("IS542_SCHEMA_DEFERRED") == "1"
            and Path("/.dockerenv").exists()
        ):
            return record
        raise
    jsonschema.validate(record, SCHEMAS[name])
    return record


SCHEMA_BY_ID = {schema_spec["$id"]: name for name, schema_spec in SCHEMAS.items()}


def validate_tree(root):
    """Validate every ``is542.control-*`` record under ``root``. Returns counts."""
    import jsonschema

    counts = {}
    for path in sorted(Path(root).rglob("*")):
        if path.suffix not in (".json", ".jsonl") or not path.is_file():
            continue
        lines = (
            path.read_text().splitlines()
            if path.suffix == ".jsonl"
            else [path.read_text()]
        )
        for line in lines:
            if not line.strip():
                continue
            record = json.loads(line)
            name = (
                SCHEMA_BY_ID.get(record.get("schema"))
                if isinstance(record, dict)
                else None
            )
            if name is None:
                continue
            jsonschema.validate(record, SCHEMAS[name])
            counts[name] = counts.get(name, 0) + 1
    return counts


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def canonical(record):
    return (json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n").encode()


def _fsync_dir(directory):
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_bytes(path, data):
    """Write ``data`` to ``path`` atomically (temp + fsync + replace + dir fsync)."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise
    _fsync_dir(path.parent)
    return sha256_bytes(data)


def write_record(name, path, record):
    """Validate, then atomically write one JSON record. Returns its SHA-256."""
    validate(name, record)
    return atomic_write_bytes(path, canonical(record))


def append_record(name, path, record):
    """Validate, then append one fsynced JSONL line (append-only)."""
    validate(name, record)
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    line = canonical(record)
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return sha256_bytes(line)


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def level_dir(slot_dir, level):
    if level not in LEVELS:
        raise ValueError(f"unknown evidence level: {level}")
    return Path(slot_dir) / "control" / level


def redact_text(text, secrets=()):
    """Issue #8 error-text redaction rules (``functional_egress.redact``)."""
    from scripts.functional_egress import redact

    return redact(text, secrets)


def redact_cookie(cookie, credential=None):
    """Browser cookie -> metadata only. The value is never copied."""
    return {
        "name": cookie["name"],
        "domain": cookie.get("domain", ""),
        "path": cookie.get("path", "/"),
        "secure": bool(cookie.get("secure")),
        "http_only": bool(cookie.get("httpOnly", cookie.get("http_only"))),
        "same_site": cookie.get("sameSite", cookie.get("same_site")),
        "expires": cookie.get("expires"),
        "credential": credential,
    }


REDACTED_HEADERS = ("cookie", "set-cookie", "authorization", "proxy-authorization")


def redact_headers(headers):
    """Header dict -> same names; credential-bearing values become labels.

    ``Set-Cookie`` keeps attribute names (policy evidence) but not the value.
    """
    out = {}
    for name, value in (headers or {}).items():
        lower = name.lower()
        if lower == "set-cookie":
            parts = []
            for line in str(value).split("\n"):
                cookie_name = line.split("=", 1)[0].strip()
                attributes = [a.strip() for a in line.split(";")[1:]]
                parts.append(f"{cookie_name}=<redacted>; " + "; ".join(attributes))
            out[lower] = "\n".join(parts)
        elif lower in REDACTED_HEADERS:
            out[lower] = "<redacted>"
        else:
            out[lower] = str(value)
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description="control record schemas")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    stale = []
    for name in SCHEMAS:
        data = schema_bytes(name)
        path = schema_path(name)
        if args.write:
            atomic_write_bytes(path, data)
            os.chmod(path, 0o644)
        elif not path.is_file() or path.read_bytes() != data:
            stale.append(path.name)
    if stale:
        print("stale schema files: " + ", ".join(stale), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
