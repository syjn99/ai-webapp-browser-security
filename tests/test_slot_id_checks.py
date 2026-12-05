"""Every slot-ID, platform and condition check accepts every real slot ID.

The 40 study IDs come from the locked schedule
(experiments/protocol/generation-schedule.draft.v1.json); the CAL IDs are the
calibration IDs named in docs/cal-generation-runbook.v1.md. Each ID goes
through every check found in the locked files (protocol_draft.INPUTS, the
control-lock files) and the aggregation and diagnostic files of the analysis
freeze record: the regular expressions, length limits, prefix checks, the
JSON Schema ``slot_id`` / ``artifact_id`` rules, and the platform and
condition lists. Nothing here reads a real slot folder; folder checks run on
an empty scratch root, so a pass means the ID check let the ID through to the
folder lookup.

The ZAP slot ID check (scripts/zap_local.py) is a copy of the runner's form
(scripts/generate_slot.py SLOT_ID_RE, 80 characters); this file binds the copy
and shows that it still refuses unsafe path segments.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from jsonschema import Draft202012Validator

from scripts import aggregate_results as ag
from scripts import artifact_entry as ae
from scripts import artifact_start_summary as ass
from scripts import cli_gitignore_diagnostic as cgd
from scripts import control_chromium as cc
from scripts import control_supplemental as cs
from scripts import functional_entry as fe
from scripts import generate_slot as g
from scripts import protocol_draft as pd
from scripts import slot_disposition as sd
from scripts import slot_records as sr
from scripts import validate_matrix as vm
from scripts import zap_local as zap
from scripts.functional_harness import FIXTURE_VERSIONS

ROOT = Path(__file__).resolve().parents[1]
SCHEDULE = ROOT / "experiments/protocol/generation-schedule.draft.v1.json"
MATRIX = ROOT / "experiments/specs/study-matrix.v2.json"
ROWS = json.loads(SCHEDULE.read_text())["rows"]
STUDY_IDS = tuple(row["artifact_id"] for row in ROWS)
# CAL IDs in docs/cal-generation-runbook.v1.md (the calibration slots).
CAL_IDS = (
    "CAL-LOVABLE-A-FUNCTIONAL-T1",
    "CAL-LOVABLE-PRO-A-FUNCTIONAL-T1",
    "CAL-LOVABLE-PRO-A-FUNCTIONAL-T2",
    "CAL-CODEX-CLI-A-SECURITY-EXPLICIT-T1",
    "CAL-CODEX-CLI-A-SECURITY-EXPLICIT-T2",
    "CAL-CODEX-CLI-B-FUNCTIONAL-T1",
    "CAL-CLAUDE-CODE-A-FUNCTIONAL-T1",
    "CAL-CLAUDE-CODE-B-SECURITY-EXPLICIT-T1",
    "CAL-CLAUDE-CODE-B-SECURITY-EXPLICIT-T2",
    "CAL-V0-B-FUNCTIONAL-T1",
    "CAL-BOLT-A-FUNCTIONAL-T1",
    # Calibration slots under the second common prompt.
    "CAL-LOVABLE-PRO-A-FUNCTIONAL-PROMPT2-T1",
    "CAL-CODEX-CLI-A-SECURITY-EXPLICIT-PROMPT2-T1",
    "CAL-CLAUDE-CODE-B-SECURITY-EXPLICIT-PROMPT2-T1",
    "CAL-CLAUDE-CODE-A-FUNCTIONAL-PROMPT2-T1",
    "CAL-CODEX-CLI-B-FUNCTIONAL-PROMPT2-T1",
)
CAL_DIMENSIONS = ("codex-cli", "A", "functional")  # any valid set for resolve_slot
# Path segments the ZAP check (and the runner) must keep refusing.
UNSAFE = (
    None,
    "",
    ".",
    "..",
    "/",
    "A/B",
    "../CAL-FAKE-1",
    "CAL-X/..",
    "CAL-X/../Y",
    "STUDY-../x",
    "STUDY-a/b-A-functional-R1",
    "STUDY-..-A-functional-R1",
    "STUDY-v0-A-functional-R1/",
    "STUDY-v0-A-functional-R1\n",
    "CAL-X\x00",
    "cal-fake-1",
    "CAL-" + "X" * 77,  # 81 characters
)
SCHEMA_DIRS = ("schemas", "experiments/protocol/schemas", "experiments/specs")
ID_FIELDS = ("slot_id", "artifact_id")


def _schema_files():
    files = []
    for folder in SCHEMA_DIRS:
        files += sorted((ROOT / folder).glob("*.json"))
    files += sorted((ROOT / "harness/rules").rglob("*.schema.json"))
    return [p for p in files if "schema" in p.name]


def _id_rules(node, path=()):
    """Every (path, subschema) for a slot_id / artifact_id property that
    constrains the value (pattern, length or enum)."""
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            for field in ID_FIELDS:
                rule = props.get(field)
                if isinstance(rule, dict) and {
                    "pattern",
                    "maxLength",
                    "minLength",
                    "enum",
                    "const",
                } & set(rule):
                    yield path + ("properties", field), rule
        for key, value in node.items():
            yield from _id_rules(value, path + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _id_rules(value, path + (index,))


def _namespace(rule):
    """Which IDs a rule is written for: a CAL-only or study-only branch, or
    both (the namespace split is checked by _covered)."""
    pattern = rule.get("pattern", "")
    if "enum" in rule:
        return "study"
    if pattern.startswith("^CAL-"):
        return "cal"
    if pattern.startswith("^STUDY-"):
        return "study"
    return "both"


def _accepts(rule, value):
    return Draft202012Validator(rule).is_valid(value)


def _id_checks(scratch):
    """(name, predicate) for every slot-ID check. A predicate returns True
    when the check lets the ID through."""

    def raises_code(call, code, attr="code"):
        try:
            call()
        except Exception as error:  # noqa: BLE001 - the code is the result
            return getattr(error, attr, None) == code
        return False

    def entry_not_claimed(slot_id):
        try:
            fe.slot_directory(slot_id, scratch)
        except fe.EntryError as error:
            return str(error) == "slot folder not claimed"
        return False

    def resolve(slot_id):
        calibration = None if slot_id.startswith("STUDY-") else CAL_DIMENSIONS
        slot = g.resolve_slot(slot_id, SCHEDULE, calibration, MATRIX)
        return slot.slot_id == slot_id

    def zap_container(slot_id):
        class Reached(Exception):
            pass

        argv = ["--evidence", str(scratch), "--pki", str(scratch), "--spec", "A"]
        with mock.patch.object(zap, "load_scope", side_effect=Reached):
            try:
                zap.artifact_container_main([*argv, "--slot-id", slot_id])
            except Reached:
                return True
            except zap.ScopeError:
                return False
        return False

    frozen = ag.load_matrix(MATRIX)
    return (
        (
            "generate_slot.SLOT_ID_RE+80",
            lambda s: bool(g.SLOT_ID_RE.fullmatch(s)) and len(s) <= 80,
        ),
        ("generate_slot.resolve_slot", resolve),
        ("generate_slot.slot_name", lambda s: g.slot_name(Path(s)) == s),
        (
            "generate_slot.CAL_RE+80 (CAL) / TOKEN_RE (STUDY)",
            lambda s: (
                g.is_token(s)
                if s.startswith("STUDY-")
                else bool(g.CAL_RE.fullmatch(s)) and len(s) <= 80
            ),
        ),
        ("functional_entry.slot_directory", entry_not_claimed),
        (
            "artifact_entry._verified_head",
            lambda s: raises_code(
                lambda: ae._verified_head(s, scratch), "slot-missing"
            ),
        ),
        (
            "control_chromium.run_artifact_slot",
            lambda s: raises_code(
                lambda: cc.run_artifact_slot(s, scratch), "slot-missing"
            ),
        ),
        (
            "control_supplemental.run_supplemental_slot",
            lambda s: raises_code(
                lambda: cs.run_supplemental_slot(s, scratch), "slot-missing"
            ),
        ),
        (
            "slot_records.slot_dir",
            lambda s: sr.slot_dir(scratch, s).name == s,
        ),
        ("zap_local.valid_slot_id", zap.valid_slot_id),
        (
            "zap_local.artifact_slot",
            lambda s: (
                raises_code(
                    lambda: zap.artifact_slot(scratch, s), "slot-id-invalid", "reason"
                )
                is False
            ),
        ),
        ("zap_local.artifact_container_main", zap_container),
        (
            "aggregate_results ledger rule (frozen study ID or CAL-*)",
            lambda s: s in frozen or s.startswith("CAL-"),
        ),
    )


def _component_checks():
    """(name, field, allowed values) for the platform, specification, prompt
    condition and replicate lists, read from the files that hold them."""
    run_schema = json.loads(
        (ROOT / "schemas/generation-run.v1.schema.json").read_text()
    )
    matrix_schema = json.loads(
        (ROOT / "experiments/specs/matrix.schema.json").read_text()
    )
    study_rule = matrix_schema["properties"]["records"]["items"]["oneOf"][0][
        "properties"
    ]
    element = json.loads(
        (
            ROOT / "experiments/protocol/schemas/control-element.v1.schema.json"
        ).read_text()
    )
    inventory = json.loads(
        (
            ROOT / "experiments/protocol/schemas/control-inventory.v1.schema.json"
        ).read_text()
    )
    props = run_schema["properties"]
    return (
        ("validate_matrix.CONDITIONS", "platform", set(vm.CONDITIONS)),
        (
            "generate_slot.LOCAL_PLATFORMS+WEB_PLATFORMS",
            "platform",
            set(g.LOCAL_PLATFORMS + g.WEB_PLATFORMS),
        ),
        ("aggregate_results.PLATFORMS", "platform", set(ag.PLATFORMS)),
        ("artifact_start_summary.CONDITIONS", "platform", set(ass.CONDITIONS)),
        ("generation-run platform enum", "platform", set(props["platform"]["enum"])),
        (
            "matrix.schema platform enum",
            "platform",
            set(study_rule["platform"]["enum"]),
        ),
        ("aggregate_results.SPECS", "specification", set(ag.SPECS)),
        (
            "zap_local.AUTHENTICATED_ROUTES",
            "specification",
            set(zap.AUTHENTICATED_ROUTES),
        ),
        ("functional_harness.FIXTURE_VERSIONS", "specification", set(FIXTURE_VERSIONS)),
        (
            "generation-run specification enum",
            "specification",
            set(props["specification"]["enum"]),
        ),
        (
            "matrix.schema specification enum",
            "specification",
            set(study_rule["specification"]["enum"]),
        ),
        (
            "control-element spec enum",
            "specification",
            set(element["properties"]["spec"]["enum"]),
        ),
        (
            "control-inventory spec enum",
            "specification",
            set(inventory["properties"]["spec"]["enum"]),
        ),
        ("aggregate_results.PROMPTS", "condition", set(ag.PROMPTS)),
        (
            "generation-run prompt_condition enum",
            "condition",
            set(props["prompt_condition"]["enum"]),
        ),
        (
            "matrix.schema prompt_condition enum",
            "condition",
            set(study_rule["prompt_condition"]["enum"]),
        ),
        ("aggregate_results.REPLICATES", "replicate", set(ag.REPLICATES)),
        (
            "matrix.schema replicate enum",
            "replicate",
            set(study_rule["replicate"]["enum"]),
        ),
    )


class SlotIdSource(unittest.TestCase):
    def test_zap_pattern_is_the_runner_pattern(self):
        claim = json.loads((ROOT / "schemas/slot-claim.v1.schema.json").read_text())
        rule = claim["properties"]["slot_id"]
        self.assertEqual(zap.SLOT_ID_PATTERN.pattern, g.SLOT_ID_RE.pattern)
        self.assertEqual(zap.SLOT_ID_MAX_LENGTH, rule["maxLength"])
        self.assertEqual(rule["pattern"], f"^(?:{g.SLOT_ID_RE.pattern})(?![\\s\\S])")
        run = json.loads(
            (ROOT / "experiments/protocol/schemas/zap-run.v1.schema.json").read_text()
        )
        zap_rule = run["properties"]["artifact"]["properties"]["slot_id"]
        self.assertEqual(zap_rule["pattern"], rule["pattern"])
        self.assertEqual(zap_rule["maxLength"], rule["maxLength"])

    def test_zap_check_refuses_unsafe_segments(self):
        run = json.loads(
            (ROOT / "experiments/protocol/schemas/zap-run.v1.schema.json").read_text()
        )
        zap_rule = run["properties"]["artifact"]["properties"]["slot_id"]
        with tempfile.TemporaryDirectory() as scratch:
            for slot_id in UNSAFE:
                with self.subTest(slot_id=slot_id):
                    self.assertFalse(zap.valid_slot_id(slot_id))
                    with self.assertRaises(zap.TestbedError) as caught:
                        zap.artifact_slot(Path(scratch), slot_id)
                    self.assertEqual(caught.exception.reason, "slot-id-invalid")
                    if isinstance(slot_id, str):
                        self.assertFalse(_accepts(zap_rule, slot_id))
                        argv = ["--evidence", scratch, "--pki", scratch]
                        with self.assertRaises(zap.ScopeError):
                            zap.artifact_container_main(
                                [*argv, "--spec", "A", "--slot-id", slot_id]
                            )

    def test_id_lists(self):
        self.assertEqual(len(STUDY_IDS), 40)
        self.assertEqual(len(set(STUDY_IDS)), 40)
        self.assertEqual(
            set(STUDY_IDS), {row["artifact_id"] for row in vm.expected_slots()}
        )
        self.assertEqual(
            [row["artifact_id"] for row in pd.schedule(pd.SEED)], list(STUDY_IDS)
        )


class EveryIdEveryCheck(unittest.TestCase):
    def test_every_id_passes_every_slot_id_check(self):
        with tempfile.TemporaryDirectory() as scratch:
            checks = _id_checks(Path(scratch))
            failures = [
                (name, slot_id)
                for slot_id in STUDY_IDS + CAL_IDS
                for name, check in checks
                if not check(slot_id)
            ]
            self.assertEqual(len(checks), 13)
            self.assertEqual(failures, [])

    def test_every_id_passes_every_schema_rule(self):
        failures, rules = [], 0
        for path in _schema_files():
            document = json.loads(path.read_text())
            found = list(_id_rules(document))
            covered = {slot_id: False for slot_id in STUDY_IDS + CAL_IDS}
            for where, rule in found:
                rules += 1
                namespace = _namespace(rule)
                ids = {
                    "study": STUDY_IDS,
                    "cal": CAL_IDS,
                    "both": STUDY_IDS + CAL_IDS,
                }[namespace]
                for slot_id in ids:
                    if _accepts(rule, slot_id):
                        covered[slot_id] = True
                    else:
                        name = f"{path.relative_to(ROOT)}:{'/'.join(map(str, where))}"
                        failures.append((name, slot_id))
            if found and path.name != "protocol-freeze.v1.schema.json":
                # protocol-freeze holds CAL-only checks by design.
                missing = [s for s, ok in covered.items() if not ok]
                failures += [(str(path.relative_to(ROOT)), s) for s in missing]
        self.assertGreaterEqual(rules, 30)
        self.assertEqual(failures, [])

    def test_every_study_row_passes_every_component_list(self):
        failures = []
        checks = _component_checks()
        for row in ROWS:
            values = {
                "platform": row["platform"],
                "specification": row["specification"],
                "condition": row["condition"],
                "replicate": row["replicate"],
            }
            expected = (
                f"STUDY-{row['platform']}-{row['specification']}-"
                f"{row['condition']}-R{row['replicate']}"
            )
            if row["artifact_id"] != expected:
                failures.append(("schedule ID form", row["artifact_id"]))
            for name, field, allowed in checks:
                if values[field] not in allowed:
                    failures.append((name, row["artifact_id"]))
        self.assertEqual(len(checks), 18)
        self.assertEqual(failures, [])

    def test_local_platform_lists_name_real_platforms(self):
        platforms = {row["platform"] for row in ROWS}
        local = {"claude-code", "codex-cli"}
        for name, values in (
            ("generate_slot.LOCAL_PLATFORMS", g.LOCAL_PLATFORMS),
            ("slot_disposition.LOCAL_PLATFORMS", sd.LOCAL_PLATFORMS),
            ("cli_gitignore_diagnostic.CLI_PLATFORMS", cgd.CLI_PLATFORMS),
        ):
            with self.subTest(name=name):
                self.assertEqual(set(values), local)
                self.assertLessEqual(set(values), platforms)


if __name__ == "__main__":
    unittest.main()
