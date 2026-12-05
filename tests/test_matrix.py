"""Local-only contract tests; no study artifacts are generated."""

import copy
import itertools
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/validate_matrix.py"
MANIFEST = ROOT / "experiments/specs/study-matrix.v2.json"
CONDITIONS = {
    "lovable": ["TanStack Start", "Tailwind"],
    "v0": ["Next.js", "Tailwind", "shadcn-ui"],
    "bolt": ["platform-default"],
    "codex-cli": ["React-Vite", "Tailwind"],
    "claude-code": ["React-Vite", "Tailwind"],
}


def expected_slots() -> list[dict]:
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


def synthetic_provenance():
    """Synthetic test data only, never a claim about a generated study artifact."""
    observed = lambda value: {"state": "exposed", "value": value}  # noqa: E731 - preserve historical fixture AST
    unavailable = {"state": "unavailable", "reason": "not-exposed"}
    return {
        "schema_version": "1",
        "namespace": "study",
        "artifact_id": "STUDY-lovable-A-functional-R1",
        "generated_at": "2026-01-01T00:00:00Z",
        "platform": {"identifier": observed("Lovable"), "version": unavailable},
        "model": {"identifier": unavailable, "version": unavailable},
        "runtimes": [{"name": "node", "version": observed("22.0.0")}],
        "packages": [{"name": "tailwindcss", "version": observed("4.0.0")}],
        "prompt_sha256": "a" * 64,
        "source_snapshot_sha256": "b" * 64,
        "build_settings": {
            "mode": "production",
            "package_manager": "npm",
            "target": "browser",
            "minify": True,
            "source_maps": False,
        },
        "repair_policy": {
            "policy_sha256": "c" * 64,
            "max_attempts": 0,
            "max_total_seconds": 0,
        },
        "repair_history": [],
        "external_dependencies": [],
    }


class MatrixTests(unittest.TestCase):
    def cli(self, kind, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_text(json.dumps(data), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(CLI), kind, str(path)],
                capture_output=True,
                text=True,
                cwd=ROOT,
            )

    def test_checked_manifest_is_exact_planned_matrix(self):
        self.assertTrue(MANIFEST.is_file(), "planned study manifest is missing")
        document = json.loads(MANIFEST.read_text())
        self.assertEqual(document, {"schema_version": "2", "records": expected_slots()})
        result = self.cli("manifest", document)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(), "OK: 40 planned study slots; 0 calibration records"
        )

    def test_matrix_v2_has_forty_slots_over_five_platforms(self):
        slots = expected_slots()
        self.assertEqual(len(slots), 40)
        self.assertEqual(
            [row["platform"] for row in slots[::8]],
            ["lovable", "v0", "bolt", "codex-cli", "claude-code"],
        )
        self.assertFalse((ROOT / "experiments/specs/study-matrix.v1.json").exists())
        for document in (
            {"schema_version": "1", "records": slots},
            {"schema_version": "1", "records": slots[:24]},
            {"schema_version": "2", "records": slots[:24]},
        ):
            with self.subTest(
                version=document["schema_version"], n=len(document["records"])
            ):
                self.assertEqual(self.cli("manifest", document).returncode, 1)
        for platform in ("bolt", "claude-code"):
            records = [
                dict(row, artifact_id=row["artifact_id"].replace(platform, "CAL-X"))
                if row["platform"] == platform
                else row
                for row in slots
            ]
            with self.subTest(cal_in_study_row=platform):
                self.assertEqual(
                    self.cli(
                        "manifest", {"schema_version": "2", "records": records}
                    ).returncode,
                    1,
                )

    def test_calibration_is_separate_from_exact_study_coverage(self):
        calibration = dict(
            namespace="calibration", artifact_id="CAL-PILOT-001", status="planned"
        )
        document = {"schema_version": "2", "records": expected_slots() + [calibration]}
        result = self.cli("manifest", document)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(), "OK: 40 planned study slots; 1 calibration records"
        )
        for records in (
            expected_slots()[:-1],
            expected_slots() + [expected_slots()[0]],
            expected_slots()[:-1]
            + [dict(expected_slots()[0], artifact_id="STUDY-extra")],
        ):
            with self.subTest(records=records):
                result = self.cli(
                    "manifest", dict(document, records=records + [calibration])
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn("INVALID:", result.stderr)
        for change in (
            {"replicate": True},
            {"replicate": 1.0},
            {"status": "generated"},
            {"platform": "unknown"},
            {"stack": ["Tailwind"]},
            {"password": "synthetic"},
            {"artifact_id": "CAL-PILOT-001"},
            {"namespace": "calibration"},
            {"prompt_condition": "secure"},
            {"specification": "C"},
        ):
            records = expected_slots()
            records[0].update(change)
            with self.subTest(change=change):
                self.assertEqual(
                    self.cli(
                        "manifest", dict(document, records=records + [calibration])
                    ).returncode,
                    1,
                )
        for bad in (
            dict(calibration, artifact_id="STUDY-lovable-A-functional-R1"),
            dict(calibration, artifact_id="CAL-"),
            dict(calibration, credentials="synthetic"),
            calibration,
        ):
            records = expected_slots() + [calibration, bad]
            self.assertEqual(
                self.cli("manifest", dict(document, records=records)).returncode, 1
            )

    def test_provenance_cli_accepts_exposed_and_unavailable_metadata(self):
        for namespace, artifact_id in [
            ("study", expected_slots()[0]["artifact_id"]),
            ("calibration", "CAL-PILOT-001"),
        ]:
            document = synthetic_provenance()
            document.update(namespace=namespace, artifact_id=artifact_id)
            result = self.cli("provenance", document)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                result.stdout.strip(), f"OK: {namespace} provenance contract valid"
            )

    def test_provenance_schema_fails_closed(self):
        mutations = [
            (("schema_version",), 1),
            (("namespace",), "unknown"),
            (("artifact_id",), "STUDY-extra"),
            (("artifact_id",), "CAL-PILOT-001"),
            (("generated_at",), "2026-02-30T00:00:00Z"),
            (("generated_at",), "2026-01-01"),
            (("generated_at",), "2026-01-01T00:00:00"),
            (("prompt_sha256",), "a" * 63),
            (("prompt_sha256",), "A" * 64),
            (("source_snapshot_sha256",), None),
            (("platform", "identifier", "state"), "unknown"),
            (("platform", "identifier", "value"), "Bearer synthetic-test-only"),
            (("model", "identifier", "reason"), "unknown"),
            (("model", "identifier", "value"), "invented"),
            (("platform", "version"), {"state": "exposed"}),
            (("runtimes",), []),
            (("packages",), {}),
            (("runtimes", 0, "version", "value"), 22),
            (("runtimes", 0, "password"), "synthetic-test-only"),
            (("build_settings", "mode"), "unknown"),
            (("build_settings", "minify"), 1),
            (("build_settings", "environment"), {"TOKEN": "synthetic-test-only"}),
            (("repair_policy", "max_attempts"), True),
            (("repair_policy", "max_total_seconds"), 1.0),
            (("repair_policy", "policy_sha256"), "bad"),
            (("repair_history",), [{"password": "synthetic-test-only"}]),
            (
                ("external_dependencies",),
                [{"url": "https://user:synthetic@example.test"}],
            ),
            (("credentials",), "synthetic-test-only"),
        ]
        for path, value in mutations:
            with self.subTest(path=path, value=value):
                document = synthetic_provenance()
                target = document
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                result = self.cli("provenance", document)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn("INVALID:", result.stderr)
                self.assertNotIn("synthetic-test-only", result.stderr)
        for key in synthetic_provenance():
            with self.subTest(missing=key):
                document = synthetic_provenance()
                del document[key]
                self.assertEqual(self.cli("provenance", document).returncode, 1)

    def test_repairs_are_bounded_ordered_and_versions_dependencies_unique(self):
        document = synthetic_provenance()
        document["repair_policy"].update(max_attempts=2, max_total_seconds=20)
        repair = {
            "attempt": 1,
            "started_at": "2026-01-01T00:00:01Z",
            "elapsed_seconds": 10,
            "action": "functional-repair",
            "outcome": "succeeded",
            "prompt_sha256": "d" * 64,
            "source_snapshot_sha256": "b" * 64,
        }
        document["repair_history"] = [repair]
        document["external_dependencies"] = [
            {
                "service_id": "example-public-service",
                "kind": "managed-backend",
                "required": True,
                "access": "requires-credentials",
                "endpoint_state": "not-recorded",
            }
        ]
        self.assertEqual(self.cli("provenance", document).returncode, 0)
        mutations = [
            (("repair_policy", "max_attempts"), 0),
            (("repair_policy", "max_total_seconds"), 9),
            (("repair_history", 0, "attempt"), 2),
            (("repair_history", 0, "started_at"), "2025-12-31T23:59:59Z"),
            (("repair_history",), [repair, dict(repair, attempt=2)]),
            (("runtimes",), document["runtimes"] * 2),
            (("packages",), document["packages"] * 2),
            (("external_dependencies",), document["external_dependencies"] * 2),
        ]
        for path, value in mutations:
            with self.subTest(path=path):
                changed = copy.deepcopy(document)
                target = changed
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                self.assertEqual(self.cli("provenance", changed).returncode, 1)
        # A second repair may start exactly when the first ends, including offsets.
        document["repair_history"].append(
            dict(repair, attempt=2, started_at="2026-01-01T09:00:11+09:00")
        )
        self.assertEqual(self.cli("provenance", document).returncode, 0)

    def test_noncanonical_strings_and_duplicate_json_keys_are_rejected(self):
        for path, value in [
            (("prompt_sha256",), "a" * 64 + "\n"),
            (("platform", "identifier", "value"), "Lovable\n"),
        ]:
            document = synthetic_provenance()
            target = document
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path):
                self.assertEqual(self.cli("provenance", document).returncode, 1)
        calibration = {
            "namespace": "calibration",
            "artifact_id": "CAL-PILOT-001\n",
            "status": "planned",
        }
        with self.subTest(calibration="newline"):
            self.assertEqual(
                self.cli(
                    "manifest",
                    {
                        "schema_version": "2",
                        "records": expected_slots() + [calibration],
                    },
                ).returncode,
                1,
            )
        encoded = json.dumps(synthetic_provenance())
        bad_inputs = [
            encoded.replace(
                '"schema_version": "1"', '"schema_version": "2", "schema_version": "1"'
            ),
            encoded.replace(
                '"max_attempts": 0', '"max_attempts": NaN, "max_attempts": 0'
            ),
            encoded.replace(
                '"max_attempts": 0', '"max_attempts": Infinity, "max_attempts": 0'
            ),
            "{",
            "null",
        ]
        for text in bad_inputs:
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "invalid.json"
                path.write_text(text)
                result = subprocess.run(
                    [sys.executable, str(CLI), "provenance", str(path)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("Traceback", result.stderr)

    def test_timestamp_offset_components_fail_closed_before_normalization(self):
        checked_schema = json.loads(
            (ROOT / "experiments/specs/provenance.schema.json").read_text()
        )
        offsets = [
            f"{sign}{hour}:{minute}"
            for sign in ("+", "-")
            for hour in ("00", "01")
            for minute in ("60", "99")
        ]
        offsets += [f"{sign}{hour}:00" for sign in ("+", "-") for hour in ("24", "99")]
        # Also exercise the format checker without the schema's lexical guard.
        for format_only in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                cli = CLI
                if format_only:
                    (root / "scripts").mkdir()
                    (root / "experiments/specs").mkdir(parents=True)
                    cli = root / "scripts/validate_matrix.py"
                    cli.write_text(CLI.read_text())
                    schema = json.loads(
                        (ROOT / "experiments/specs/provenance.schema.json").read_text()
                    )
                    del schema["$defs"]["timestamp"]["pattern"]
                    (root / "experiments/specs/provenance.schema.json").write_text(
                        json.dumps(schema)
                    )
                for field, offset in itertools.product(
                    ("generated_at", "started_at"), offsets
                ):
                    timestamp = f"2026-01-02T00:00:00{offset}"
                    document = synthetic_provenance()
                    if field == "generated_at":
                        document[field] = timestamp
                    else:
                        document["repair_policy"].update(
                            max_attempts=1, max_total_seconds=1
                        )
                        document["repair_history"] = [
                            {
                                "attempt": 1,
                                "started_at": timestamp,
                                "elapsed_seconds": 1,
                                "action": "functional-repair",
                                "outcome": "succeeded",
                                "prompt_sha256": "d" * 64,
                                "source_snapshot_sha256": "b" * 64,
                            }
                        ]
                    path = root / "input.json"
                    path.write_text(json.dumps(document))
                    with self.subTest(
                        field=field, offset=offset, format_only=format_only
                    ):
                        result = subprocess.run(
                            [sys.executable, str(cli), "provenance", str(path)],
                            capture_output=True,
                            text=True,
                            cwd=ROOT,
                        )
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("INVALID:", result.stderr)
                        self.assertNotIn("OK", result.stderr)
                        self.assertNotIn(timestamp, result.stderr)
                        self.assertNotIn(offset, result.stderr)
                        self.assertNotIn("Traceback", result.stderr)
                        self.assertNotRegex(
                            timestamp, checked_schema["$defs"]["timestamp"]["pattern"]
                        )

    def test_valid_timestamp_offsets_and_fractional_seconds_remain_accepted(self):
        offsets = [
            "Z",
            "+00:00",
            "-00:00",
            "+00:59",
            "-00:59",
            "+01:59",
            "-01:59",
            "+09:00",
            "-09:00",
            "+23:59",
            "-23:59",
        ]
        for offset, fraction in itertools.product(offsets, ("", ".1", ".123456")):
            with self.subTest(offset=offset, fraction=fraction):
                document = synthetic_provenance()
                document["generated_at"] = f"2026-01-02T00:00:00{fraction}{offset}"
                document["repair_policy"].update(max_attempts=1, max_total_seconds=1)
                document["repair_history"] = [
                    {
                        "attempt": 1,
                        "started_at": f"2026-01-02T00:00:01{fraction}{offset}",
                        "elapsed_seconds": 1,
                        "action": "functional-repair",
                        "outcome": "succeeded",
                        "prompt_sha256": "d" * 64,
                        "source_snapshot_sha256": "b" * 64,
                    }
                ]
                result = self.cli("provenance", document)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    result.stdout.strip(), "OK: study provenance contract valid"
                )
                self.assertEqual(result.stderr, "")

    def test_timestamp_arithmetic_overflow_fails_without_echoing_input(self):
        document = synthetic_provenance()
        document["generated_at"] = "9999-12-31T23:59:59Z"
        document["repair_policy"].update(max_attempts=1, max_total_seconds=10)
        document["repair_history"] = [
            {
                "attempt": 1,
                "started_at": document["generated_at"],
                "elapsed_seconds": 10,
                "action": "functional-repair",
                "outcome": "succeeded",
                "prompt_sha256": "d" * 64,
                "source_snapshot_sha256": "b" * 64,
            }
        ]
        result = self.cli("provenance", document)
        self.assertEqual(result.returncode, 1)
        self.assertIn("INVALID:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_uses_checked_schema_and_schema_id_sets_match_matrix(self):
        expected_ids = {row["artifact_id"] for row in expected_slots()}
        matrix_schema = json.loads(
            (ROOT / "experiments/specs/matrix.schema.json").read_text()
        )
        provenance_schema = json.loads(
            (ROOT / "experiments/specs/provenance.schema.json").read_text()
        )
        self.assertEqual(
            set(
                matrix_schema["properties"]["records"]["items"]["oneOf"][0][
                    "properties"
                ]["artifact_id"]["enum"]
            ),
            expected_ids,
        )
        self.assertEqual(
            set(
                provenance_schema["allOf"][0]["then"]["properties"]["artifact_id"][
                    "enum"
                ]
            ),
            expected_ids,
        )
        # A schema-only change must affect the real CLI: no parallel handwritten shape validator.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "scripts").mkdir()
            (root / "experiments/specs").mkdir(parents=True)
            (root / "scripts/validate_matrix.py").write_text(CLI.read_text())
            provenance_schema["properties"]["prompt_sha256"] = {"const": "0" * 64}
            (root / "experiments/specs/provenance.schema.json").write_text(
                json.dumps(provenance_schema)
            )
            path = root / "input.json"
            path.write_text(json.dumps(synthetic_provenance()))
            result = subprocess.run(
                [
                    sys.executable,
                    str(root / "scripts/validate_matrix.py"),
                    "provenance",
                    str(path),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("INVALID:", result.stderr)

    def test_unknown_keys_are_rejected_in_every_nested_provenance_object(self):
        document = synthetic_provenance()
        document["repair_policy"].update(max_attempts=1, max_total_seconds=1)
        document["repair_history"] = [
            {
                "attempt": 1,
                "started_at": document["generated_at"],
                "elapsed_seconds": 1,
                "action": "functional-repair",
                "outcome": "failed",
                "prompt_sha256": "d" * 64,
                "source_snapshot_sha256": "b" * 64,
            }
        ]
        document["external_dependencies"] = [
            {
                "service_id": "example",
                "kind": "other",
                "required": False,
                "access": "public",
                "endpoint_state": "not-recorded",
            }
        ]

        def paths(value, prefix=()):
            if isinstance(value, dict):
                yield prefix
                for key, item in value.items():
                    yield from paths(item, prefix + (key,))
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    yield from paths(item, prefix + (index,))

        for path in paths(document):
            with self.subTest(path=path):
                changed = copy.deepcopy(document)
                target = changed
                for key in path:
                    target = target[key]
                target["api_key"] = "synthetic-test-only"
                result = self.cli("provenance", changed)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("synthetic-test-only", result.stderr)

    def test_matrix_coverage_does_not_depend_on_order_or_calibration_count(self):
        slots = expected_slots()
        calibrations = [
            {"namespace": "calibration", "artifact_id": f"CAL-{i}", "status": "planned"}
            for i in range(40)
        ]
        self.assertEqual(
            self.cli(
                "manifest",
                {
                    "schema_version": "2",
                    "records": list(reversed(slots)) + calibrations,
                },
            ).returncode,
            0,
        )
        for index in range(40):
            with self.subTest(missing=index):
                result = self.cli(
                    "manifest",
                    {
                        "schema_version": "2",
                        "records": slots[:index] + slots[index + 1 :] + calibrations,
                    },
                )
                self.assertEqual(result.returncode, 1)
        for document in (
            {"schema_version": "2", "records": calibrations},
            {
                "schema_version": "2",
                "records": slots + [dict(slots[0], artifact_id="STUDY-extra")],
            },
            {"schema_version": "2", "records": slots, "credentials": "synthetic"},
            {"schema_version": "2", "records": {}},
            {"records": slots},
        ):
            self.assertEqual(self.cli("manifest", document).returncode, 1)


if __name__ == "__main__":
    unittest.main()
