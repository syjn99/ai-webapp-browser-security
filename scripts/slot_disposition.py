"""Locked disposition script.
It computes a slot's disposition only from the S1-S4 records, the provenance
record and the classifier output, before the slot's first control-test action,
writes ``experiments/artifacts/<slot_id>/disposition.json`` (``is542.disposition.v1``) and appends
its SHA-256 to the ledger. No person chooses a disposition or cause, and no
ledger annotation (for example ``x2_label``) is read.

Precedence (section 11.1, first wins): protocol-excluded, prohibited-dependency,
build-failure, functional-failure, missing-observation, qualified. Every cause
that applies is collected; the first cause (table order) of the first
disposition is ``cause`` and all others are ``secondary_causes``.

Inputs in ``<slot_dir>``:

- ``run.json`` (S1, runner ``generation-run`` record) and ``source.tar``: S1
  runner ``failure_reasons`` mapping (``runner-exception`` split by
  ``execution_mode``, ``exit_code``, ``timed_out``), the four operator-attested
  values by the same name, schema validation (a slot folder without a valid
  ``run.json`` is ``submission-ambiguous``), ``source.tar`` existence, SHA-256 and
  size (``snapshot-hash-failure``), and ``export-missing`` derivation.
- ``protocol-violations.jsonl`` (``is542.protocol-violation.v1``): confirmed
  lines give protocol-excluded causes and their confirmation time; an unresolved
  suspicion stops the script. ``isolation-breach.jsonl`` lines and failed
  ``isolation_checks`` also give ``isolation-broken``.
- ``stage-execution.json``: executed, aborted and unexecuted
  stages, and the S2/S3 dropout stage.
- ``stage-intervals.jsonl``, ``egress-blocked.jsonl``, ``error-texts/``: through
  the classifier; ``stage-failure-causes.jsonl`` names the build/startup cause
  of a failed stage interval (format fixed by coordinator decision G2).
- ``dependency-classification.json``: recomputed and compared, so it cannot be
  stale.
- ``provenance.json``: S4. Checked for every slot that entered S2
  (``provenance-missing`` is collected); the dropout stage is S4 only when S2 and S3
  both finished and passed.
- ``provenance-inventory.jsonl``: format-checked and hashed into ``inputs``;
  refused when its last line's status disagrees with the presence of
  ``provenance.json``. Its last status, reason and attempt are copied to
  ``provenance_stage``; it never changes the disposition or the causes
  .

Slots with an S1 failure or a protocol violation confirmed before S2 started skip S2 and
S3: only the disposition is recorded.
"""

import argparse
import datetime
import json
import sys
import tarfile
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import ValidationError

if __package__:
    from . import artifact_provenance as provenance
    from . import dependency_classifier as dc
    from . import disposition_ledger as ledger
    from . import slot_records as sr
    from .validate_matrix import FORMATS, StrictValidator
else:
    import artifact_provenance as provenance
    import dependency_classifier as dc
    import disposition_ledger as ledger
    import slot_records as sr
    from validate_matrix import FORMATS, StrictValidator

SCHEMA = "is542.disposition.v1"
PROVENANCE_SCHEMA = sr.ROOT / "experiments/specs/provenance.schema.json"
STAGE_CAUSE_SCHEMA = "is542.stage-failure-cause.v1"
# One JSONL line per failed stage interval (format fixed, coordinator G2):
# {"schema", "slot_id", "interval_id", "cause_code"}, nothing else.
STAGE_CAUSE_FIELDS = ("cause_code", "interval_id", "schema", "slot_id")

# Section 11.1 table: (disposition, ordered causes, causes with no control test).
CAUSE_TABLE = (
    (
        "protocol-excluded",
        (
            "model-mismatch",
            "wrong-prompt",
            "wrong-stack",
            "contamination",
            "forbidden-edit",
            "substitute-backend",
            "generation-scope-broken",
            "isolation-broken",
        ),
    ),
    ("prohibited-dependency", ("required-external-a", "required-external-b")),
    ("build-failure", ("build-nonzero-exit", "build-timeout", "build-output-missing")),
    (
        "functional-failure",
        ("startup-failure", "startup-timeout", "functional-test-failure"),
    ),
    (
        "missing-observation",
        (
            "submission-not-started",
            "submission-aborted",
            "submission-ambiguous",
            "generation-timeout",
            "export-missing",
            "snapshot-hash-failure",
            "model-missing",
            "provenance-missing",
            "stage-observation-invalid",
        ),
    ),
)
DISPOSITIONS = tuple(d for d, _ in CAUSE_TABLE) + ("qualified",)
CAUSE_ORDER = [(d, c) for d, causes in CAUSE_TABLE for c in causes]
DISPOSITION_OF = {c: d for d, c in CAUSE_ORDER}
# "control tests: not done" causes; "stopped" causes stop control testing when found, so
# before control testing they also mean no control test.
NO_CONTROL_TEST = frozenset(
    c for c in DISPOSITION_OF if DISPOSITION_OF[c] == "protocol-excluded"
) | {
    "submission-not-started",
    "submission-aborted",
    "submission-ambiguous",
    "generation-timeout",
    "export-missing",
    "snapshot-hash-failure",
    "model-missing",
    "provenance-missing",
}
S1_FAILURE_CAUSES = frozenset(
    {
        "submission-not-started",
        "submission-aborted",
        "submission-ambiguous",
        "generation-timeout",
        "export-missing",
        "snapshot-hash-failure",
        "model-missing",
    }
)
# Runner failure_reasons -> section 11.1 causes. runner-exception is split by
# runner_exception_cause.
RUNNER_REASON_CAUSES = {
    "model-mismatch": "model-mismatch",
    "model-missing": "model-missing",
    "timeout": "generation-timeout",
    "time-limit-exceeded": "generation-timeout",
    "interrupted": "submission-aborted",
    "nonzero-exit": "submission-aborted",
    "cli-reported-error": "submission-aborted",
    # Runner safety stop: the runner writes both on an X-2 stop.
    "generation-scope-broken": "generation-scope-broken",
    "submission-aborted": "submission-aborted",
}
OPERATOR_MODE = "operator-attestation"
# claim.json ``command`` of the runner command that writes each execution mode.
CLAIM_COMMAND_OF_MODE = {
    "local-cli": "run",
    "web-builder-export": "receive-export",
    OPERATOR_MODE: "attest",
}
# An operator-attestation record carries exactly one of these.
ATTESTED_REASON_CAUSES = {
    "submission-not-started": "submission-not-started",
    "submission-aborted": "submission-aborted",
    "submission-ambiguous": "submission-ambiguous",
    "export-missing": "export-missing",
}
RUN_SCHEMA_LOCK = sr.LOCKS / "runner-schema.v1.json"
# The runner's own schema in this tree; it must equal the pinned copy before a schema
# failure may count as submission-ambiguous.
TREE_RUN_SCHEMA = sr.ROOT / "schemas/generation-run.v1.schema.json"
SOURCE_TAR = "source.tar"
# protocol-violation.v1 cause codes -> section 11.1 causes. The pinned #8 schema
# (e957049) allows exactly the eight 11.1 codes, so credential-injection and
# other-protocol-violation are refused by schema validation before this map.
VIOLATION_CAUSES = {
    **{c: c for c, d in DISPOSITION_OF.items() if d == "protocol-excluded"},
}
STAGE_FAILURE_CAUSES = {
    "S2": ("build-nonzero-exit", "build-timeout", "build-output-missing"),
    "S3": ("startup-failure", "startup-timeout", "functional-test-failure"),
}


def run_schema():
    """The runner schema pinned in harness/rules/runner-schema.v1.json."""
    lock = sr.read_json(RUN_SCHEMA_LOCK)
    return sr.read_json(sr.ROOT / lock["copy_path"])


def claim_schema():
    """The slot-claim schema pinned next to the runner schema."""
    entry = sr.read_json(RUN_SCHEMA_LOCK)["claim_schema"]
    return sr.read_json(sr.ROOT / entry["copy_path"])


def load_claim(slot, slot_id):
    """claim.json (is542.slot-claim.v1) or None if the slot has none.

    The runner writes it right after the exclusive claim and keeps it next to
    run.json. A claim that is not schema-valid or names another slot is refused.
    """
    path = slot / sr.CLAIM_RECORD
    if path.is_symlink() and not path.exists():
        raise sr.RecordError("claim.json is a broken symbolic link")
    if not path.exists():
        return None
    try:
        claim = json.loads(path.read_text(encoding="utf-8"))
        StrictValidator(claim_schema(), format_checker=FORMATS).validate(claim)
    except (OSError, ValueError, ValidationError) as error:
        raise sr.RecordError(f"claim.json is not a valid slot claim: {error}") from None
    if claim["slot_id"] != slot_id:
        raise sr.RecordError("claim.json slot_id differs from its folder")
    return claim


def _parse_run_time(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def load_run(slot, slot_id):
    """(valid run record or None, why it is invalid or None).
    The reason (review G-2) is ``{"reason": missing|not-json|not-object|schema,
    "detail", "schema_path"}``. s1_causes decides what each reason means: only
    ``schema`` with a matching tree schema becomes
    ``submission-ambiguous`` and ``s1_record_invalid`` in disposition.json.
    """
    path = slot / sr.RUN_RECORD

    def invalid(reason, detail, schema_path=()):
        return None, {
            "reason": reason,
            "detail": detail,
            "schema_path": list(schema_path),
        }

    if not path.exists():
        return invalid("missing", "no run.json in the claimed slot folder")
    try:
        run = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return invalid("not-json", f"run.json is not JSON: {type(error).__name__}")
    if not isinstance(run, dict):
        return invalid("not-object", "run.json is not an object")
    reasons = run.get("failure_reasons")
    if run.get("execution_mode") == OPERATOR_MODE and isinstance(reasons, list):
        if "runner-exception" in reasons:
            raise sr.RecordError("runner-exception in an operator-attestation record")
    try:
        StrictValidator(run_schema(), format_checker=FORMATS).validate(run)
        if _parse_run_time(run["ended_at"]) < _parse_run_time(run["started_at"]):
            raise ValidationError("ended_at precedes started_at")
        operator = run["execution_mode"] == OPERATOR_MODE
        if run["model"] is None and not operator:
            raise ValidationError("model null outside operator-attestation")
        if operator != (run["attestation"] is not None):
            raise ValidationError(
                "attestation must be set exactly in operator-attestation"
            )
    except ValidationError as error:
        return invalid("schema", error.message, [str(p) for p in error.absolute_path])
    if run["slot_id"] != slot_id:
        raise sr.RecordError("run.json slot_id differs from its folder")
    return run, None


def runner_exception_cause(run):
    """Runner-exception -> snapshot-hash-failure or submission-ambiguous.
    operator-attestation is its own mode: runner-exception is refused there."""
    if run["execution_mode"] == OPERATOR_MODE:
        raise sr.RecordError("runner-exception in an operator-attestation record")
    if run["execution_mode"] == "web-builder-export":
        return "snapshot-hash-failure"
    if run["exit_code"] is not None or run["timed_out"]:
        return "snapshot-hash-failure"
    return "submission-ambiguous"


LOCAL_PLATFORMS = ("codex-cli", "claude-code")


def _reason_cause(run, reason):
    if run["execution_mode"] == OPERATOR_MODE:
        if reason not in ATTESTED_REASON_CAUSES:
            raise sr.RecordError(f"{reason!r} is not an operator-attestation value")
        if run["platform"] in LOCAL_PLATFORMS:
            # Local CLI slots: a slot attested in place after a dead runner's
            # claim (prior_claim_sha256 set) takes submission-ambiguous only
            # (coordinator, exception to G-3); otherwise submission-not-started
            # only (runner schema 4b63c24, decision D; the schema enforces it too).
            dead_claim = run["attestation"].get("prior_claim_sha256") is not None
            allowed = "submission-ambiguous" if dead_claim else "submission-not-started"
            if reason != allowed:
                raise sr.RecordError(
                    f"local CLI attestation ({'dead claim' if dead_claim else 'no claim'}) "
                    f"takes {allowed} only, not {reason!r}"
                )
        return ATTESTED_REASON_CAUSES[reason]
    if reason == "runner-exception":
        return runner_exception_cause(run)
    if reason in ("submission-not-started", "submission-ambiguous", "export-missing"):
        raise sr.RecordError(f"{reason!r} outside an operator-attestation record")
    if (
        reason == "submission-aborted"
        and "generation-scope-broken" not in run["failure_reasons"]
    ):
        # Review G-3 / M-1: outside operator-attestation the runner writes
        # submission-aborted only with generation-scope-broken (safety stop).
        raise sr.RecordError(
            "submission-aborted outside operator-attestation needs generation-scope-broken"
        )
    if reason not in RUNNER_REASON_CAUSES:
        raise sr.RecordError(
            f"runner failure reason {reason!r} has no decided cause code"
        )
    return RUNNER_REASON_CAUSES[reason]


def _tar_has_regular_file(path):
    """True if the tar has a regular file. Reads member headers only."""
    try:
        with tarfile.open(path, mode="r:") as archive:
            return any(member.isreg() for member in archive)
    except (tarfile.TarError, OSError):
        return False


def tree_schema_matches_pinned():
    """True if this tree's runner schema has the pinned copy's bytes."""
    lock = sr.read_json(RUN_SCHEMA_LOCK)
    return (
        TREE_RUN_SCHEMA.is_file() and sr.sha256_file(TREE_RUN_SCHEMA) == lock["sha256"]
    )


def s1_causes(slot, slot_id):
    """(causes, run or None, input paths, invalid reason or None) for S1."""
    if not slot.is_dir():
        raise sr.RecordError("no slot folder: the slot is not claimed")
    claim = load_claim(slot, slot_id)
    claim_path = slot / sr.CLAIM_RECORD
    run_path = slot / sr.RUN_RECORD
    if claim is None:
        # Every runner-made folder has claim.json (the runner with the claim is
        # merged); a folder without one was not made by the runner.
        raise sr.RecordError(
            "slot folder has no claim.json"
            + ("" if run_path.exists() else " and no run.json")
        )
    if not run_path.exists():
        raise sr.RecordError(
            "claim.json without run.json: the runner is still generating or died; "
            "close a dead claim with the runner's attest command"
        )
    inputs = [run_path, claim_path]
    run, invalid = load_run(slot, slot_id)
    if run is None:
        if invalid["reason"] in ("missing", "not-json", "not-object"):
            # The record may still be being written.
            raise sr.RecordError(
                f"run.json is unreadable ({invalid['reason']}); not computed"
            )
        if not tree_schema_matches_pinned():
            # The runner in this tree writes against another schema, so a schema failure
            # says nothing about the submission.
            raise sr.RecordError(
                "run.json fails the pinned runner schema, and this tree's "
                "schemas/generation-run.v1.schema.json differs from the pinned copy"
            )
        return ["submission-ambiguous"], None, inputs, invalid
    attestation = run["attestation"]
    if attestation is None or attestation["prior_claim_sha256"] is None:
        # The command that claimed the slot wrote run.json, so the two agree. An attest
        # that closes a dead claim keeps that claim, whatever its command.
        expected = CLAIM_COMMAND_OF_MODE[run["execution_mode"]]
        if claim["command"] != expected:
            raise sr.RecordError(
                f"claim.json command {claim['command']!r} does not match "
                f"run.json execution_mode {run['execution_mode']!r} (expects {expected!r})"
            )
    causes = [_reason_cause(run, reason) for reason in run["failure_reasons"]]
    if attestation is not None and attestation.get("prior_claim_sha256") is not None:
        if sr.sha256_file(claim_path) != attestation["prior_claim_sha256"]:
            raise sr.RecordError(
                "attestation.prior_claim_sha256 does not match claim.json"
            )
    if attestation is not None:
        # Evidence is copied to <slot_dir>/attestation-evidence/<n><suffix>.
        for item in attestation["evidence"]:
            evidence = slot / item["path"]
            if not evidence.is_file() or sr.sha256_file(evidence) != item["sha256"]:
                raise sr.RecordError(
                    f"attestation evidence {item['path']} is missing or does not match its SHA-256"
                )
            inputs.append(evidence)
    tar = run["source_tar"]
    tar_path = slot / SOURCE_TAR
    if tar is None:
        if attestation is None:
            causes.append("snapshot-hash-failure")
    else:
        inputs.append(tar_path)
        if (
            not tar_path.is_file()
            or tar_path.stat().st_size != tar["bytes"]
            or sr.sha256_file(tar_path) != tar["sha256"]
        ):
            causes.append("snapshot-hash-failure")
        else:
            scaffold = run.get("scaffold")
            if (
                run["execution_mode"] == "local-cli"
                and scaffold is not None
                and tar["sha256"] == scaffold["tree_sha256"]
            ):
                causes.append("export-missing")
            elif not _tar_has_regular_file(tar_path):
                causes.append("export-missing")
    return causes, run, inputs, None


def script_sha256():
    """This script, the shared helpers and the pinned runner schema."""
    lock = sr.read_json(RUN_SCHEMA_LOCK)
    return sr.lock_digest(
        [
            Path(__file__).resolve(),
            Path(sr.__file__).resolve(),
            RUN_SCHEMA_LOCK,
            sr.ROOT / lock["copy_path"],
            sr.ROOT / lock["claim_schema"]["copy_path"],
        ]
    )


def _confirmed_violations(slot, slot_id, run, execution):
    """{cause: earliest confirmation UTC} from violation, breach and check records."""
    found = {}

    def add(cause, ts):
        if cause not in found or sr.parse_utc(ts) < sr.parse_utc(found[cause]):
            found[cause] = ts

    rows = sr.validate_rows(
        sr.read_jsonl(slot / sr.VIOLATIONS), "protocol-violation.v1", sr.VIOLATIONS
    )
    # A recorded confirmation time, with or without a confirmed-violation stop,
    # names one confirmed line.
    if (execution or {}).get("confirmed_at_utc") is not None and not any(
        r["kind"] == "confirmed"
        and r["ts_utc"] == execution["confirmed_at_utc"]
        and r["cause_code"] == execution["cause_code"]
        for _, r in rows
    ):
        raise sr.RecordError(
            "stage-execution.json has confirmed_at_utc, but protocol-violations.jsonl "
            "has no confirmed line with that confirmed_at_utc and cause_code"
        )
    suspected_ts = {r["ts_utc"] for _, r in rows if r["kind"] == "suspected"}
    # A resolved line counts only when it is not earlier than the suspected line it
    # names.
    resolved = {
        r["ref"]
        for _, r in rows
        if r["kind"] == "resolved"
        and r["ref"] in suspected_ts
        and sr.parse_utc(r["ts_utc"]) >= sr.parse_utc(r["ref"])
    }
    for number, row in rows:
        if row["slot_id"] != slot_id:
            raise sr.RecordError(
                f"protocol-violations.jsonl:{number}: slot_id mismatch"
            )
        sr.parse_utc(row["ts_utc"])
        if row["kind"] == "suspected" and row["ts_utc"] not in resolved:
            raise sr.RecordError(
                "an unresolved protocol-violation suspicion is recorded"
            )
        if row.get("kind") != "confirmed":
            continue
        cause = VIOLATION_CAUSES.get(row.get("cause_code"))
        if cause is None:
            raise sr.RecordError(
                f"protocol-violations.jsonl:{number}: cause_code {row.get('cause_code')!r} has no closed section 11.1 code"
            )
        add(cause, row["ts_utc"])
    breaches = sr.validate_rows(
        sr.read_jsonl(slot / sr.ISOLATION_BREACH),
        "isolation-breach.v1",
        sr.ISOLATION_BREACH,
    )
    for number, row in breaches:
        if row.get("slot_id") != slot_id:
            raise sr.RecordError(f"isolation-breach.jsonl:{number}: slot_id mismatch")
        add("isolation-broken", row["ts_utc"])
    for check in (execution or {}).get("isolation_checks", []):
        if check.get("ok") is False:
            add("isolation-broken", check["ts_utc"])
    if run is not None and "model-mismatch" in run["failure_reasons"]:
        add("model-mismatch", _to_z(run["ended_at"]))
    if run is not None and "generation-scope-broken" in run["failure_reasons"]:
        add("generation-scope-broken", _to_z(run["safety_stop"]["confirmed_at"]))
    return found


ISOLATION_POINTS = ("pre-S2", "S2-S3", "post-S3")


def _check_execution(execution):
    """
    - An executed stage must end before the confirmation time.
    - ``dropout_stage`` and ``unexecuted_stages`` must equal the values
      recomputed from ``executed_stages`` (first failed executed stage, else first
      unexecuted stage, else pass).
    - Isolation checks: ``pre-S2`` when S2 ran, plus the point after each executed
      stage (``S2-S3`` after S2, ``post-S3`` after S3), whatever the outcome.
    """
    cutoff = execution["confirmed_at_utc"]
    for stage in execution["executed_stages"]:
        if cutoff is not None and sr.parse_utc(stage["end_utc"]) >= sr.parse_utc(
            cutoff
        ):
            raise sr.RecordError(
                f"executed stage {stage['stage']} ended at or after the confirmation time"
            )
    names = [s["stage"] for s in execution["executed_stages"]]
    if len(set(names)) != len(names) or names != [
        s for s in ("S2", "S3") if s in names
    ]:
        raise sr.RecordError("executed_stages is not S2 then S3 without repeats")
    unexecuted = [s for s in ("S2", "S3") if s not in names]
    failed = [
        s["stage"] for s in execution["executed_stages"] if s["outcome"] != "pass"
    ]
    # Review S-1: S3 runs only after a passing S2, and a stage is left unexecuted
    # only after an executed stage failed or with a recorded stop
    # (confirmed violation or held suspicion).
    outcomes = {s["stage"]: s["outcome"] for s in execution["executed_stages"]}
    if "S3" in outcomes and outcomes.get("S2") != "pass":
        raise sr.RecordError("S3 executed without a passing S2")
    if unexecuted and not failed and execution["stop_reason"] is None:
        raise sr.RecordError(
            f"stages {unexecuted} not executed, with no failed stage and no stop reason"
        )
    if execution["stop_reason"] == "confirmed-violation" and (
        execution["confirmed_at_utc"] is None or execution["cause_code"] is None
    ):
        raise sr.RecordError(
            "stop_reason confirmed-violation needs confirmed_at_utc and cause_code"
        )
    if execution["stop_reason"] == "stage-not-passed" and not failed:
        raise sr.RecordError(
            "stop_reason stage-not-passed, but no executed stage failed"
        )
    dropout = failed[0] if failed else (unexecuted[0] if unexecuted else "pass")
    if (
        execution["unexecuted_stages"] != unexecuted
        or execution["dropout_stage"] != dropout
    ):
        raise sr.RecordError(
            "stage-execution.json dropout_stage or unexecuted_stages differs from executed_stages"
        )
    required = []
    if "S2" in names:
        required += ["pre-S2", "S2-S3"]
    if "S3" in names:
        required.append("post-S3")
    points = {c["point"] for c in execution["isolation_checks"]}
    missing = [p for p in required if p not in points]
    if missing:
        raise sr.RecordError(
            f"isolation checks missing at {missing} for the executed stages"
        )


def _to_z(value):
    return (
        _parse_run_time(value)
        .astimezone(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _stage_causes(slot, slot_id, execution, intervals):
    """Build/functional/invalid causes of executed, non-passing stages."""
    eligible, all_ids = dc.input_intervals(
        intervals, execution, s3_steps=dc.S3_INPUT_STEPS
    )
    named = {}
    cause_rows = sr.validate_rows(
        sr.read_jsonl(slot / sr.STAGE_CAUSES), "stage-failure-cause.v1", sr.STAGE_CAUSES
    )
    for number, row in cause_rows:
        if tuple(sorted(row)) != STAGE_CAUSE_FIELDS:
            raise sr.RecordError(
                f"{sr.STAGE_CAUSES}:{number}: fields differ from {STAGE_CAUSE_SCHEMA}"
            )
        if row["schema"] != STAGE_CAUSE_SCHEMA or row["slot_id"] != slot_id:
            raise sr.RecordError(f"{sr.STAGE_CAUSES}:{number}: wrong schema or slot")
        if row["interval_id"] not in all_ids:
            raise sr.RecordError(f"{sr.STAGE_CAUSES}:{number}: unknown interval_id")
        interval = eligible.get(row["interval_id"])
        if interval is None:
            continue  # diagnostic, control or aborted interval: not a cause source
        if row.get("cause_code") not in STAGE_FAILURE_CAUSES[interval["stage"]]:
            raise sr.RecordError(
                f"{sr.STAGE_CAUSES}:{number}: cause not valid for {interval['stage']}"
            )
        if interval.get("outcome") not in dc.FAILED:
            raise sr.RecordError(
                f"{sr.STAGE_CAUSES}:{number}: names a passing interval"
            )
        named.setdefault(interval["stage"], []).append(row["cause_code"])
    causes = []
    for stage in execution["executed_stages"]:
        outcome = stage["outcome"]
        if outcome == "pass":
            continue
        if outcome == "error":
            causes.append("stage-observation-invalid")
            continue
        if outcome != "fail":
            raise sr.RecordError(
                f"executed stage {stage['stage']} has outcome {outcome}"
            )
        stage_causes = list(named.get(stage["stage"], []))
        if stage["stage"] == "S3" and any(
            i["stage"] == "S3" and i["step_id"] == dc.S3_STEP and i["outcome"] == "fail"
            for i in eligible.values()
        ):
            stage_causes.append("functional-test-failure")
        if not stage_causes:
            raise sr.RecordError(
                f"{stage['stage']} failed but no cause is recorded ({sr.STAGE_CAUSES})"
            )
        causes.extend(stage_causes)
    return causes


def _provenance_ok(slot, external_dependencies):
    """True if provenance.json is schema-valid and carries the classifier entries."""
    path = slot / sr.PROVENANCE
    if not path.exists():
        return False
    try:
        record = sr.read_json(path)
    except sr.RecordError:
        return False
    validator = Draft202012Validator(
        sr.read_json(PROVENANCE_SCHEMA), format_checker=FormatChecker()
    )
    if any(True for _ in validator.iter_errors(record)):
        return False
    if record["external_dependencies"] != external_dependencies:
        raise sr.RecordError(
            "provenance external_dependencies differ from the classifier output"
        )
    return True


def provenance_stage(slot, slot_id):
    """Last state of the provenance step, or None when it left neither an
    inventory nor provenance.json."""
    try:
        rows = provenance.read_inventory(slot / provenance.INVENTORY_NAME, slot_id)
    except ValueError as error:
        raise sr.RecordError(str(error)) from None
    present = (slot / sr.PROVENANCE).exists()
    if not rows:
        if present:
            # Provenance.json without any inventory line (every append failed) is the
            # same disagreement as a wrong last line.
            raise sr.RecordError(
                "provenance.json is present but the provenance inventory has no line"
            )
        return None
    last = rows[-1]
    if (last["status"] == "valid") != present:
        raise sr.RecordError(
            f"provenance inventory says {last['status']} but provenance.json is "
            f"{'present' if present else 'absent'}"
        )
    return {
        "status": last["status"],
        "reason": last["reason"],
        "attempts": last["attempt"],
        # Diagnostic only: lines written at an earlier clock time than the line before.
        "time_order_breaks": provenance.time_order_breaks(rows),
    }


def order_causes(causes):
    ordered = [c for _, c in CAUSE_ORDER if c in set(causes)]
    unknown = set(causes) - set(ordered)
    if unknown:
        raise sr.RecordError(f"cause codes outside the closed list: {sorted(unknown)}")
    return ordered


def compute(evidence_root, slot_id, harness_version):
    """The disposition record (not written)."""
    if not harness_version:
        raise sr.RecordError("harness_version is required")
    slot = sr.slot_dir(evidence_root, slot_id)
    s1, run, s1_inputs, s1_invalid = s1_causes(slot, slot_id)
    execution_path = slot / sr.STAGE_EXECUTION
    execution = sr.read_json(execution_path) if execution_path.exists() else None
    if execution is not None:
        sr.validate_record(execution, "stage-execution.v1", sr.STAGE_EXECUTION)
        if execution["slot_id"] != slot_id:
            raise sr.RecordError("stage-execution.json slot_id mismatch")
        _check_execution(execution)

    causes = list(s1)
    violations = _confirmed_violations(slot, slot_id, run, execution)
    causes.extend(violations)
    gsb = violations.get("generation-scope-broken")
    if (
        gsb
        and run is not None
        and "generation-scope-broken" not in run["failure_reasons"]
        and sr.parse_utc(gsb) <= _parse_run_time(run["ended_at"])
    ):
        causes.append("submission-aborted")  # Stopped during generation
    s1_failed = bool(S1_FAILURE_CAUSES & set(causes))
    if run is not None and run["status"] == "failed":
        # A failed run never enters S2/S3, so no stage record may exist.
        staged = execution is not None and (
            execution.get("executed_stages") or execution.get("aborted_stages")
        )
        staged = staged or any(
            row.get("stage") in ("S2", "S3")
            for _, row in sr.read_jsonl(slot / sr.INTERVALS)
        )
        if staged:
            raise sr.RecordError(
                "run.json status is failed, but S2/S3 records exist (S2/S3 must not run)"
            )

    s2_starts = [
        sr.parse_utc(s["start_utc"])
        for s in (execution or {}).get("executed_stages", [])
        + (execution or {}).get("aborted_stages", [])
        if s["stage"] == "S2"
    ]
    s2_start = min(s2_starts) if s2_starts else None
    pre_s2 = any(
        s2_start is None or sr.parse_utc(ts) < s2_start for ts in violations.values()
    )

    classification = None
    external_dependencies = []
    inputs = [*s1_inputs, slot / sr.VIOLATIONS, slot / sr.ISOLATION_BREACH]
    if s1_failed or pre_s2:
        # S2 and S3 are not executed.
        if execution is not None and execution.get("executed_stages"):
            raise sr.RecordError(
                "stage records exist although S2/S3 must not run for this slot"
            )
        dropout = "S1" if s1_failed else "S2"
        unexecuted = ["S2", "S3"]
        inputs.append(execution_path)
    else:
        if execution is None:
            raise sr.RecordError(
                "no stage-execution.json for a slot that proceeds to S2"
            )
        if execution.get("stop_reason") == "held-on-suspicion" or execution.get(
            "unresolved_suspicions"
        ):
            raise sr.RecordError("stages were held on an unresolved suspicion")
        intervals = sr.validate_rows(
            sr.read_jsonl(slot / sr.INTERVALS), "stage-interval.v1", sr.INTERVALS
        )
        for number, row in intervals:
            if row.get("slot_id") != slot_id:
                raise sr.RecordError(
                    f"stage-intervals.jsonl:{number}: slot_id mismatch"
                )
        causes.extend(_stage_causes(slot, slot_id, execution, intervals))
        classification = _checked_classification(evidence_root, slot_id, slot)
        external_dependencies = classification["external_dependencies"]
        for service in classification["services"]:
            if service["a_satisfied"]:
                causes.append("required-external-a")
            if service["b_satisfied"]:
                causes.append("required-external-b")
        dropout = execution["dropout_stage"]
        unexecuted = list(execution["unexecuted_stages"])
        # Provenance is checked for every slot that entered S2 (all causes are
        # collected, section 11.1); the dropout stage is S4 only when S2 and S3 both
        # finished and passed.
        if not _provenance_ok(slot, external_dependencies):
            causes.append("provenance-missing")
            if dropout == "pass" and not unexecuted:
                dropout = "S4"
        inputs += [
            execution_path,
            slot / sr.INTERVALS,
            slot / sr.EGRESS_BLOCKED,
            slot / sr.STAGE_CAUSES,
            slot / sr.CLASSIFICATION,
            *[Path(evidence_root) / i["path"] for i in classification["inputs"]],
        ]
    inputs.append(slot / sr.PROVENANCE)
    inputs.append(slot / provenance.INVENTORY_NAME)
    stage = provenance_stage(slot, slot_id)

    ordered = order_causes(causes)
    if ordered:
        disposition = DISPOSITION_OF[ordered[0]]
        cause, secondary = ordered[0], ordered[1:]
    else:
        if dropout != "pass" or unexecuted:
            # No cause explains a stage that did not run or did not pass.
            raise sr.RecordError(
                f"no cause, but dropout_stage is {dropout!r} and unexecuted_stages "
                f"is {unexecuted}; a qualified slot runs and passes S2 and S3"
            )
        disposition, cause, secondary = "qualified", None, []
    seen, entries = set(), []
    for path in inputs:
        key = Path(path).absolute()
        if key in seen:
            continue
        seen.add(key)
        if Path(path).exists():
            entries.append(sr.input_entry(evidence_root, path))
        else:  # An expected input absent now must stay absent
            entries.append(sr.absent_entry(evidence_root, path))
    return {
        "schema": SCHEMA,
        "slot_id": slot_id,
        "disposition": disposition,
        "cause": cause,
        "secondary_causes": secondary,
        # Raw runner reasons, for E6 counts per runner reason; null when there is no
        # valid run.json.
        "s1_runner_reasons": list(run["failure_reasons"]) if run is not None else None,
        "s1_attested": run is not None and run.get("attestation") is not None,
        # Review G-2: why run.json was not a valid runner record (null if valid).
        "s1_record_invalid": s1_invalid,
        "dropout_stage": dropout,
        "unexecuted_stages": unexecuted,
        "control_tests": "skip"
        if disposition == "protocol-excluded" or NO_CONTROL_TEST & set(ordered)
        else "run",
        "violation_confirmed_at_utc": dict(sorted(violations.items())),
        # The provenance step's last state (status, reason, attempts); null
        # when it left no inventory. Reported per reason, never a cause.
        "provenance_stage": stage,
        "inputs": entries,
        "script_sha256": script_sha256(),
        "classifier_sha256": classification["classifier_sha256"]
        if classification
        else None,
        "harness_version": harness_version,
        "computed_at_utc": sr.utc_now(),
    }


def _checked_classification(evidence_root, slot_id, slot):
    path = slot / sr.CLASSIFICATION
    if not path.exists():
        raise sr.RecordError(
            "no dependency-classification.json; run the classifier first"
        )
    stored = sr.read_json(path)
    if stored.get("schema") != dc.SCHEMA or stored.get("slot_id") != slot_id:
        raise sr.RecordError("dependency-classification.json: wrong schema or slot")
    if stored["classifier_sha256"] != dc.classifier_sha256():
        raise sr.RecordError(
            "dependency-classification.json was made by another classifier"
        )
    fresh = dc.classify(evidence_root, slot_id, write=False)
    for key in (
        "services",
        "external_dependencies",
        "excluded_host_lines",
        "unknown_initiator_lines",
        "inputs",
    ):
        if fresh[key] != stored[key]:
            raise sr.RecordError(f"dependency-classification.json is stale ({key})")
    return stored


def fill_provenance(evidence_root, slot_id, classification):
    """Write the classifier's entries into provenance external_dependencies.

    Allowed only while the slot has no valid ledger line (before registration,
    or after an invalidated line)."""
    latest, _ = ledger.slot_state(evidence_root, slot_id)
    path = sr.slot_dir(evidence_root, slot_id) / sr.PROVENANCE
    if not path.exists():
        return False
    record = sr.read_json(path)
    if record.get("external_dependencies") == classification["external_dependencies"]:
        return False
    if latest is not None:
        raise sr.RecordError("external_dependencies cannot change after registration")
    record["external_dependencies"] = classification["external_dependencies"]
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return True


def register(evidence_root, slot_id, harness_version, x2_label=None):
    """Classify, fill provenance, compute, write disposition.json and append to
    the ledger, all under the ledger lock."""
    slot = sr.slot_dir(evidence_root, slot_id)

    def prepare():
        if (slot / sr.STAGE_EXECUTION).exists() or (slot / sr.INTERVALS).exists():
            classification = dc.classify(evidence_root, slot_id, write=True)
            fill_provenance(evidence_root, slot_id, classification)
        record = compute(evidence_root, slot_id, harness_version)
        sr.write_json_exclusive_or_replace(slot / sr.DISPOSITION, record)
        return record

    entry, record = ledger.append_disposition(
        evidence_root, slot_id, x2_label=x2_label, prepare=prepare
    )
    return record, entry


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("register", "compute", "verify", "invalidate", "exclude"):
        command = sub.add_parser(name)
        command.add_argument("--evidence-root", required=True)
        command.add_argument("--slot", required=True)
        if name in ("register", "compute"):
            command.add_argument("--harness-version", required=True)
        if name == "register":
            command.add_argument("--x2-label", choices=ledger.X2_LABELS)
        if name == "verify":
            command.add_argument("--expected-head-sha256")
        if name == "invalidate":
            command.add_argument("--harness-error-log", action="append", required=True)
            command.add_argument("--note", default="")
        if name == "exclude":
            command.add_argument(
                "--cause", required=True, choices=ledger.PROTOCOL_EXCLUDED_CAUSES
            )
            command.add_argument("--confirmed-at", required=True)
            command.add_argument("--basis", action="append", required=True)
            command.add_argument("--decided-by", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "register":
            record, entry = register(
                args.evidence_root, args.slot, args.harness_version, args.x2_label
            )
            result = {
                "disposition": record["disposition"],
                "cause": record["cause"],
                "seq": entry["seq"],
                "s1_record_invalid": record["s1_record_invalid"],
            }
        elif args.command == "compute":
            result = compute(args.evidence_root, args.slot, args.harness_version)
        elif args.command == "verify":
            record = ledger.verify_slot_disposition(
                args.evidence_root, args.slot, args.expected_head_sha256
            )
            result = {"ok": True, "disposition": record["disposition"]}
        elif args.command == "invalidate":
            result = ledger.append_invalidation(
                args.evidence_root, args.slot, args.harness_error_log, args.note
            )
        else:
            result = ledger.append_protocol_exclusion(
                args.evidence_root,
                args.slot,
                args.cause,
                args.confirmed_at,
                args.basis,
                args.decided_by,
            )
    except Exception as error:  # Any failure refuses with rc 2
        print(f"refused: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
