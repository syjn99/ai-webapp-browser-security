"""Local, read-only matrix/provenance validation. No artifact generation."""

import argparse
import itertools
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, validators
from jsonschema.exceptions import ValidationError

ROOT = Path(__file__).resolve().parents[1]
# Planned stack per platform condition. bolt receives no stack request and uses its
# platform default; the actual generated stack is a provenance observation.
CONDITIONS = {
    "lovable": ["TanStack Start", "Tailwind"],
    "v0": ["Next.js", "Tailwind", "shadcn-ui"],
    "bolt": ["platform-default"],
    "codex-cli": ["React-Vite", "Tailwind"],
    "claude-code": ["React-Vite", "Tailwind"],
}
# JSON Schema's mathematical integer accepts 1.0; this contract requires JSON ints.
StrictValidator = validators.extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda checker, value: type(value) is int
    ),
)


def expected_slots():
    return [
        dict(
            namespace="study",
            artifact_id=f"STUDY-{platform}-{spec}-{prompt}-R{replicate}",
            status="planned",
            platform=platform,
            stack=stack,
            specification=spec,
            prompt_condition=prompt,
            replicate=replicate,
        )
        for (platform, stack), spec, prompt, replicate in itertools.product(
            CONDITIONS.items(), ["A", "B"], ["functional", "security-explicit"], [1, 2]
        )
    ]


FORMATS = FormatChecker()


@FORMATS.checks("date-time", raises=ValueError)
def valid_timestamp(value):
    if not isinstance(value, str):
        return True  # The schema type check reports non-strings.
    offset = re.search(r"[+-](\d{2}):(\d{2})\Z", value)
    # fromisoformat normalizes minutes such as 60/99 instead of rejecting them.
    if offset and (int(offset[1]) > 23 or int(offset[2]) > 59):
        return False
    return datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is not None


def validate_schema(document, filename):
    schema = json.loads(
        (ROOT / "experiments/specs" / filename).read_text(encoding="utf-8")
    )
    Draft202012Validator.check_schema(schema)
    StrictValidator(schema, format_checker=FORMATS).validate(document)


def validate_manifest(document):
    validate_schema(document, "matrix.schema.json")
    studies = [row for row in document["records"] if row["namespace"] == "study"]
    calibrations = [
        row for row in document["records"] if row["namespace"] == "calibration"
    ]
    ids = [row["artifact_id"] for row in document["records"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate artifact ID")
    expected = {row["artifact_id"]: row for row in expected_slots()}
    if (
        len(studies) != len(expected)
        or {row["artifact_id"]: row for row in studies} != expected
    ):
        raise ValueError(
            f"matrix must contain exactly the {len(expected)} planned study slots"
        )
    return len(calibrations)


def validate_provenance(document):
    validate_schema(document, "provenance.schema.json")
    for field, key in [
        ("runtimes", "name"),
        ("packages", "name"),
        ("external_dependencies", "service_id"),
    ]:
        names = [item[key] for item in document[field]]
        if len(names) != len(set(names)):
            raise ValueError("duplicate inventory identifier")
    policy = document["repair_policy"]
    history = document["repair_history"]
    if len(history) > policy["max_attempts"]:
        raise ValueError("repair attempt limit exceeded")
    if sum(item["elapsed_seconds"] for item in history) > policy["max_total_seconds"]:
        raise ValueError("repair time limit exceeded")
    previous_end = datetime.fromisoformat(
        document["generated_at"].replace("Z", "+00:00")
    )
    for number, item in enumerate(history, start=1):
        start = datetime.fromisoformat(item["started_at"].replace("Z", "+00:00"))
        if item["attempt"] != number or start < previous_end:
            raise ValueError("repair history is not sequential and chronological")
        previous_end = start + timedelta(seconds=item["elapsed_seconds"])


def reject_constant(value):
    raise ValueError("non-JSON numeric constant")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load_document(path):
    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=["manifest", "provenance"])
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        document = load_document(args.path)
        if args.kind == "manifest":
            count = validate_manifest(document)
            message = f"OK: {len(expected_slots())} planned study slots; {count} calibration records"
        else:
            validate_provenance(document)
            message = f"OK: {document['namespace']} provenance contract valid"
    except (OSError, ValueError, OverflowError, ValidationError) as error:
        # Never echo user-supplied values: rejected input may contain credentials.
        parser.exit(1, f"INVALID: {type(error).__name__}; input rejected\n")
    print(message)


if __name__ == "__main__":
    main()
