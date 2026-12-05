"""S4 provenance step after S2. Owned synthetic fixture slots only; no Docker."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from scripts import artifact_adapter as adapter
from scripts import artifact_fixtures as fixtures
from scripts import artifact_provenance as provenance

ROOT = Path(__file__).resolve().parents[1]
PROBE = "node=v24.18.1\nnpm=11.6.2\nbun=1.4.5\ncorepack=0.34.0\n"
IMAGE = "sha256:" + "3" * 64


def tree_hashes(folder):
    return {
        p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(folder).rglob("*"))
        if p.is_file()
    }


def validator_rc(path):
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/validate_matrix.py"),
            "provenance",
            str(path),
        ],
        capture_output=True,
        text=True,
    ).returncode


class ProvenanceStepTests(unittest.TestCase):
    """write_after_s2 on real runner fixture slots, with a fixed probe."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="provenance-test-"))
        self.output = self.tmp / "experiments" / "artifacts"
        self.slot_id = "CAL-OWNED-NODE-OK"
        fixtures.make_slots(self.output, names={self.slot_id})
        self.slot = self.output / self.slot_id
        self.rules = adapter.load_rules()
        self.tree = self.tmp / "tree"
        fixtures.export_tree(self.tree, fixtures.VARIANTS[self.slot_id])
        self.commands = adapter.select_commands(self.tree, self.rules)
        self.before = tree_hashes(self.slot)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def steps(self, build_outcome="pass", build_exit=0):
        return [
            {
                "step": "install",
                "interval_id": "S2-install-1",
                "argv": self.commands["install"]["argv"],
                "exit_code": 0,
                "timed_out": False,
                "outcome": "pass",
                "output_sha256": "0" * 64,
            },
            {
                "step": "build",
                "interval_id": "S2-build-1",
                "argv": self.commands["build"]["argv"],
                "exit_code": build_exit,
                "timed_out": False,
                "outcome": build_outcome,
            },
        ]

    def write(
        self,
        steps=None,
        outcome="pass",
        probe=lambda: PROBE,
        tree=None,
        before=None,
        abort=None,
    ):
        return provenance.write_after_s2(
            self.slot,
            self.slot_id,
            tree or self.tree,
            self.commands,
            self.steps() if steps is None else steps,
            outcome,
            self.rules,
            IMAGE,
            probe,
            before=before,
            abort=abort,
        )

    def written(self, name):
        """A JSON file, or the last line of the inventory."""
        if name == provenance.INVENTORY_NAME:
            return self.lines()[-1]
        return json.loads((self.slot / name).read_text())

    def lines(self):
        return provenance.read_inventory(
            self.slot / provenance.INVENTORY_NAME, self.slot_id
        )

    def assert_generation_records_unchanged(self):
        after = tree_hashes(self.slot)
        for name, digest in self.before.items():
            self.assertEqual(after.get(name), digest, name)
        added = set(after) - set(self.before)
        allowed = {provenance.PROVENANCE_NAME, provenance.INVENTORY_NAME}
        allowed |= {provenance.REJECTED_PATTERN.format(n) for n in (1, 2, 3)}
        self.assertTrue(added <= allowed, added)

    def test_record_passes_schema_and_validator(self):
        inventory = self.write()
        self.assertEqual(inventory["status"], "valid", inventory)
        path = self.slot / provenance.PROVENANCE_NAME
        self.assertEqual(validator_rc(path), 0)
        record = self.written(provenance.PROVENANCE_NAME)
        run = json.loads((self.slot / "run.json").read_text())
        self.assertEqual(record["namespace"], "calibration")
        self.assertEqual(record["artifact_id"], self.slot_id)
        self.assertEqual(record["generated_at"], run["ended_at"])
        self.assertEqual(record["prompt_sha256"], run["prompt"]["sha256"])
        self.assertEqual(
            record["source_snapshot_sha256"],
            hashlib.sha256((self.slot / "source.tar").read_bytes()).hexdigest(),
        )
        runtimes = {r["name"]: r["version"] for r in record["runtimes"]}
        self.assertEqual(runtimes["node"], {"state": "exposed", "value": "v24.18.1"})
        self.assertEqual(runtimes["evaluation-image"]["value"], "3" * 64)
        self.assertEqual(
            record["packages"],
            [{"name": "ms", "version": {"state": "exposed", "value": "2.1.3"}}],
        )
        self.assertEqual(record["build_settings"]["package_manager"], "npm")
        self.assertEqual(record["build_settings"]["mode"], "production")
        self.assertEqual(record["repair_history"], [])
        self.assertEqual(record["repair_policy"]["max_attempts"], 0)
        # Web builder export: model is not exposed.
        self.assertEqual(record["model"]["identifier"]["reason"], "not-exposed")
        self.assertEqual(record["external_dependencies"], [])
        # The closed schema has no command field; the commands live beside it.
        self.assertNotIn("argv", json.dumps(record))
        self.assertEqual(
            [c["argv"] for c in inventory["build_commands"]],
            [self.commands["install"]["argv"], self.commands["build"]["argv"]],
        )
        lock = self.tree / "package-lock.json"
        self.assertEqual(
            inventory["lockfiles"],
            [
                {
                    "name": "package-lock.json",
                    "sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
                    "bytes": lock.stat().st_size,
                }
            ],
        )
        self.assertEqual(inventory["classifier"]["status"], "ok")
        line = dict(inventory)
        self.assertEqual(line.pop("inventory_write"), "written")
        self.assertEqual(self.lines(), [line])
        self.assertEqual(
            (inventory["source_unpacked"], inventory["packages_read"]), (True, True)
        )
        self.assertEqual(inventory["attempt"], 1)
        self.assert_generation_records_unchanged()

    def test_no_lockfile(self):
        (self.tree / "package-lock.json").unlink()
        self.commands = adapter.select_commands(self.tree, self.rules)
        self.assertEqual(self.commands["lockfiles"], [])
        inventory = self.write()
        self.assertEqual(inventory["status"], "valid", inventory)
        self.assertEqual(inventory["lockfiles"], [])
        record = self.written(provenance.PROVENANCE_NAME)
        # Declared but neither installed nor locked: listed, version not captured.
        self.assertEqual(
            record["packages"],
            [
                {
                    "name": "ms",
                    "version": {"state": "unavailable", "reason": "not-captured"},
                }
            ],
        )
        self.assertEqual(record["build_settings"]["package_manager"], "npm")
        self.assert_generation_records_unchanged()

    def test_installed_version_wins_over_lockfile(self):
        installed = self.tree / "node_modules" / "ms"
        installed.mkdir(parents=True)
        (installed / "package.json").write_text(json.dumps({"version": "2.1.2"}))
        self.write()
        record = self.written(provenance.PROVENANCE_NAME)
        self.assertEqual(record["packages"][0]["version"]["value"], "2.1.2")

    def test_build_failure_slot(self):
        steps = self.steps(build_outcome="fail", build_exit=2)
        inventory = self.write(steps=steps, outcome="fail")
        self.assertEqual(inventory["status"], "valid", inventory)
        self.assertEqual(inventory["s2_outcome"], "fail")
        self.assertEqual(inventory["build_commands"][-1]["exit_code"], 2)
        self.assertEqual(inventory["build_commands"][-1]["outcome"], "fail")
        record = self.written(provenance.PROVENANCE_NAME)
        # No build output: not a browser bundle, nothing minified, no maps.
        self.assertEqual(record["build_settings"]["target"], "node")
        self.assertFalse(record["build_settings"]["minify"])
        self.assertFalse(record["build_settings"]["source_maps"])
        self.assertEqual(validator_rc(self.slot / provenance.PROVENANCE_NAME), 0)
        self.assert_generation_records_unchanged()

    def test_build_output_rules(self):
        dist = self.tree / "dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text("<!doctype html>")
        (dist / "assets" / "app.js").write_text("x" * 2000)
        (dist / "assets" / "app.js.map").write_text("{}")
        self.write()
        settings = self.written(provenance.PROVENANCE_NAME)["build_settings"]
        self.assertEqual(
            (settings["target"], settings["minify"], settings["source_maps"]),
            ("browser", True, True),
        )

    def test_probe_failure_is_not_captured(self):
        def probe():
            raise adapter.AdapterRefusal("docker", "run")

        inventory = self.write(probe=probe)
        self.assertEqual(inventory["status"], "valid")
        self.assertFalse(inventory["runtime_probe"]["ok"])
        runtimes = {
            r["name"]: r["version"]
            for r in self.written(provenance.PROVENANCE_NAME)["runtimes"]
        }
        self.assertEqual(runtimes["node"]["state"], "unavailable")

    def test_invalid_record_is_kept_apart_from_missing(self):
        # A run.json ended_at the schema's timestamp form rejects: the record is
        # made but the validator refuses it, so provenance.json is never created.
        run_path = self.slot / "run.json"
        run = json.loads(run_path.read_text())
        run["ended_at"] = "not-a-time"
        run_path.write_text(json.dumps(run))
        self.before = tree_hashes(self.slot)
        inventory = self.write()
        self.assertEqual(inventory["status"], "invalid")
        self.assertEqual(inventory["reason"], "validator-rejected")
        self.assertEqual(inventory["validator"]["exit_code"], 1)
        self.assertFalse((self.slot / provenance.PROVENANCE_NAME).exists())
        # Rejected on every attempt (1 + RETRIES), each kept under its own name.
        self.assertEqual([r["attempt"] for r in self.lines()], [1, 2, 3])
        for number in (1, 2, 3):
            self.assertTrue(
                (self.slot / provenance.REJECTED_PATTERN.format(number)).exists()
            )
        self.assert_generation_records_unchanged()

    def test_missing_when_snapshot_differs(self):
        run_path = self.slot / "run.json"
        run = json.loads(run_path.read_text())
        run["source_tar"]["sha256"] = "f" * 64
        run_path.write_text(json.dumps(run))
        inventory = self.write()
        self.assertEqual(inventory["status"], "missing")
        self.assertEqual(inventory["reason"], "source-snapshot-mismatch")
        self.assertFalse((self.slot / provenance.PROVENANCE_NAME).exists())
        self.assertEqual(self.written(provenance.INVENTORY_NAME)["status"], "missing")

    def test_existing_record_never_replaced(self):
        self.write()
        first = (self.slot / provenance.PROVENANCE_NAME).read_bytes()
        inventory = self.write()
        self.assertEqual(inventory["status"], "missing")
        self.assertEqual(inventory["reason"], "provenance-exists")
        self.assertEqual((self.slot / provenance.PROVENANCE_NAME).read_bytes(), first)

    def test_unresolved_app_root(self):
        shutil.rmtree(self.tree)
        self.tree.mkdir()
        self.commands = adapter.select_commands(self.tree, self.rules)
        inventory = self.write(steps=[], outcome="pass")
        self.assertEqual(inventory["status"], "valid", inventory)
        record = self.written(provenance.PROVENANCE_NAME)
        self.assertEqual(record["packages"], [])
        self.assertEqual(record["build_settings"]["package_manager"], "none")
        self.assertEqual(record["build_settings"]["mode"], "development")

    def test_lockfile_not_an_object(self):
        # A build that rewrote the lockfile into a list.
        (self.tree / "package-lock.json").write_text("[1, 2]")
        inventory = self.write()
        self.assertEqual(inventory["status"], "valid", inventory)
        record = self.written(provenance.PROVENANCE_NAME)
        self.assertEqual(record["packages"][0]["version"]["state"], "unavailable")
        (self.tree / "package-lock.json").write_text('{"packages": [1]}')
        self.assertEqual(
            provenance.lockfile_versions(self.tree, ["package-lock.json"]), {}
        )
        bun = self.tmp / "bun"
        bun.mkdir()
        (bun / "bun.lock").write_text('["x",]')
        self.assertEqual(provenance.lockfile_versions(bun, ["bun.lock"]), {})

    def test_build_inputs_changed(self):
        before = provenance.input_hashes(self.tree, self.commands)
        self.assertIsNotNone(before["package-lock.json"])
        self.assertIsNone(before["yarn.lock"])
        (self.tree / "package-lock.json").write_text("{}")
        (self.tree / "yarn.lock").write_text("# made by the build\n")
        inventory = self.write(before=before)
        self.assertEqual(
            inventory["build_inputs"]["changed"], ["package-lock.json", "yarn.lock"]
        )
        self.assertEqual(
            self.written(provenance.INVENTORY_NAME)["build_inputs"]["changed"],
            ["package-lock.json", "yarn.lock"],
        )

    def test_build_inputs_unchanged_and_not_taken(self):
        before = provenance.input_hashes(self.tree, self.commands)
        self.assertEqual(self.write(before=before)["build_inputs"]["changed"], [])
        self.assertEqual(provenance.build_inputs(None, {})["changed"], None)

    def test_aborted_stage_writes_nothing(self):
        import threading

        abort = threading.Event()
        abort.set()
        self.assertIsNone(self.write(abort=abort))
        self.assertEqual(tree_hashes(self.slot), self.before)

    def test_abort_during_validation_writes_nothing(self):
        import threading

        abort = threading.Event()
        original = provenance.validate

        def validate(path):
            abort.set()
            return original(path)

        provenance.validate = validate
        try:
            self.assertIsNone(self.write(abort=abort))
        finally:
            provenance.validate = original
        self.assertEqual(tree_hashes(self.slot), self.before)
        self.assertEqual(
            [p.name for p in self.slot.iterdir() if p.name.startswith(".provenance")],
            [],
        )

    def test_inventory_write_error_is_not_raised(self):
        original = provenance._append

        def failing(slot_dir, record):
            return "error:PermissionError"

        provenance._append = failing
        try:
            record = provenance.record_missing(self.slot, self.slot_id, "x")
            self.assertEqual(record["inventory_write"], "error:PermissionError")
            inventory = self.write()
            self.assertEqual(inventory["status"], "valid")
            self.assertEqual(inventory["inventory_write"], "error:PermissionError")
            self.assertEqual(inventory["attempt"], 3)
        finally:
            provenance._append = original
        self.assertFalse((self.slot / provenance.INVENTORY_NAME).exists())
        self.assertTrue((self.slot / provenance.PROVENANCE_NAME).exists())

    def test_retry_after_write_failure_succeeds(self):
        # Attempt 1: classifier error (harness side); attempt 2 writes.
        original, calls = provenance.classifier_output, []

        def flaky(slot_dir, slot_id):
            calls.append(1)
            if len(calls) == 1:
                return None, {"status": "error", "error": "OSError"}
            return original(slot_dir, slot_id)

        provenance.classifier_output = flaky
        try:
            inventory = self.write()
        finally:
            provenance.classifier_output = original
        self.assertEqual(inventory["status"], "valid")
        self.assertEqual(
            [(r["attempt"], r["status"], r["reason"]) for r in self.lines()],
            [(1, "missing", "classifier-error"), (2, "valid", None)],
        )

    def test_retry_after_inventory_append_failure(self):
        # The record is written but its line is lost; the next attempt records
        # the same file without writing a second one.
        original, calls = provenance._append, []

        def flaky(slot_dir, record):
            calls.append(record["attempt"])
            if len(calls) == 1:
                return "error:OSError"
            return original(slot_dir, record)

        provenance._append = flaky
        try:
            inventory = self.write()
        finally:
            provenance._append = original
        self.assertEqual(
            (inventory["status"], inventory["attempt"], inventory["reason"]),
            ("valid", 2, "recorded-on-retry"),
        )
        self.assertEqual(len(self.lines()), 1)

    def test_retries_exhausted(self):
        original = provenance.classifier_output
        provenance.classifier_output = lambda slot_dir, slot_id: (
            None,
            {"status": "error", "error": "OSError"},
        )
        try:
            inventory = self.write()
        finally:
            provenance.classifier_output = original
        self.assertEqual(inventory["status"], "missing")
        self.assertEqual(
            [r["attempt"] for r in self.lines()], [1, 2, 1 + provenance.RETRIES]
        )
        self.assertFalse((self.slot / provenance.PROVENANCE_NAME).exists())

    def test_harness_exception_is_a_failed_attempt(self):
        original, calls = provenance.repair_policy, []

        def flaky():
            calls.append(1)
            if len(calls) == 1:
                raise OSError("policy read")
            return original()

        provenance.repair_policy = flaky
        try:
            inventory = self.write()
        finally:
            provenance.repair_policy = original
        self.assertEqual(inventory["status"], "valid")
        self.assertEqual(self.lines()[0]["reason"], "harness-error:OSError")

    def test_build_output_seen_rule(self):
        dist = self.tree / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("<!doctype html>")
        (dist / "app.js.map").write_text("{}")
        # Build ran and exited 0 with a file: seen.
        self.assertTrue(self.write()["build_output_seen"])
        cases = [
            (
                "ran, failed",
                self.steps(build_outcome="fail", build_exit=2),
                "production",
            ),
            ("not run", self.steps()[:1], "development"),
        ]
        for label, steps, mode in cases:
            with self.subTest(label):
                settings, basis, seen = provenance.build_settings(
                    self.tree, self.commands, self.rules, steps
                )
                self.assertFalse(seen)
                self.assertEqual(settings["mode"], mode)
                self.assertEqual(
                    (settings["target"], settings["minify"], settings["source_maps"]),
                    ("node", False, False),
                )
        shutil.rmtree(dist)
        dist.mkdir()  # ran and exited 0, but no file: not seen
        _, basis, seen = provenance.build_settings(
            self.tree, self.commands, self.rules, self.steps()
        )
        self.assertFalse(seen)
        self.assertEqual(basis["build_output_files"], 0)

    def test_disposition_accepts_the_record(self):
        from scripts import slot_disposition as sd

        self.write()
        self.assertTrue(sd._provenance_ok(self.slot, []))


class ParsingTests(unittest.TestCase):
    def test_probe_lines(self):
        self.assertEqual(
            provenance.parse_probe("node=v1.2.3\nbogus=1\nbun=\nnpm=1 2\n"),
            {"node": "v1.2.3", "bun": "", "npm": "1 2"},
        )
        entries = {
            r["name"]: r["version"] for r in provenance.runtimes({"npm": "1 2"}, "x")
        }
        self.assertEqual(entries["npm"]["state"], "unavailable")
        self.assertEqual(entries["evaluation-image"]["state"], "unavailable")

    def test_bun_lock(self):
        root = ROOT / "tests/fixtures/artifact-variants/bun"
        self.assertEqual(
            provenance.lockfile_versions(root, ["bun.lock"]), {"ms": "2.1.3"}
        )

    def test_unsafe_package_names_skipped(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "package.json").write_text(
                json.dumps({"dependencies": {"ok": "1", "bad name": "1", "../x": "1"}})
            )
            entries, skipped, _ = provenance.packages(Path(folder), [])
        self.assertEqual([e["name"] for e in entries], ["ok"])
        self.assertEqual(skipped, 2)


class BoundedReadTests(unittest.TestCase):
    """The built tree is read with limits, links and FIFOs refused."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="provenance-bounds-"))

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def sparse(self, name, size):
        path = self.root / name
        with open(path, "wb") as handle:
            handle.truncate(size)
        return path

    def test_large_sparse_lockfile(self):
        self.sparse("package-lock.json", provenance.HASH_LIMIT + 1)
        self.assertEqual(
            provenance.lockfile_versions(self.root, ["package-lock.json"]), {}
        )
        self.assertEqual(
            provenance.lockfile_entries(self.root, ["package-lock.json"]),
            [
                {
                    "name": "package-lock.json",
                    "sha256": None,
                    "bytes": provenance.HASH_LIMIT + 1,
                }
            ],
        )

    def test_parse_limit_below_hash_limit(self):
        path = self.sparse("package-lock.json", provenance.LOCKFILE_LIMIT + 1)
        self.assertIsNone(provenance._read(path, self.root, provenance.LOCKFILE_LIMIT))
        digest, size = provenance._hash(path, self.root)
        self.assertEqual(size, provenance.LOCKFILE_LIMIT + 1)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        prefix = provenance._read(path, self.root, 10, prefix=True)
        self.assertEqual(prefix, b"\0" * 10)

    def test_links_fifos_and_escapes(self):
        outside = Path(tempfile.mkdtemp(prefix="provenance-outside-"))
        try:
            (outside / "package-lock.json").write_text('{"packages": {}}')
            (self.root / "package-lock.json").symlink_to(outside / "package-lock.json")
            self.assertIsNone(
                provenance._read(self.root / "package-lock.json", outside, 100)
            )
            self.assertEqual(
                provenance._hash(self.root / "package-lock.json", self.root),
                (None, None),
            )
            os.mkfifo(self.root / "package.json")
            self.assertEqual(provenance.packages(self.root, []), ([], 0, False))
            (self.root / "dir").mkdir()
            self.assertIsNone(provenance._read(self.root / "dir", self.root, 100))
        finally:
            shutil.rmtree(outside, ignore_errors=True)

    def test_name_limit(self):
        count = provenance.NAME_LIMIT + 50
        deps = {f"p{i}": "1.0.0" for i in range(count)}
        (self.root / "package.json").write_text(json.dumps({"dependencies": deps}))
        started = time.monotonic()
        entries, skipped, _ = provenance.packages(self.root, [])
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(len(entries), provenance.NAME_LIMIT)
        self.assertEqual(skipped, 50)

    def test_oversize_manifest(self):
        self.sparse("package.json", provenance.MANIFEST_LIMIT + 1)
        self.assertEqual(provenance.packages(self.root, []), ([], 0, False))


class ProbeCleanupTests(unittest.TestCase):
    """A probe that times out never leaves its container."""

    def test_timeout_removes_container(self):
        class Docker:
            binary = "docker"
            image = IMAGE
            env = {}

            def __init__(self):
                self.removed = []

            def run(self, *args, **kwargs):
                raise subprocess.TimeoutExpired(args, 120)

            def remove(self, name):
                self.removed.append(name)

        with tempfile.TemporaryDirectory() as folder:
            docker = Docker()
            rules = adapter.load_rules()
            s2 = adapter.S2Build(
                docker, Path(folder), "CAL-OWNED-X", Path(folder), {}, rules, None, "t1"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                s2.runtime_probe()
            self.assertEqual(docker.removed, [f"{s2.prefix}-s2-provenance"])

    def test_hook_never_raises(self):
        original = provenance.record_missing

        def failing(*args, **kwargs):
            raise OSError("disk")

        provenance.record_missing = failing
        try:
            # tree None makes write_after_s2 fail; record_missing fails too.
            with tempfile.TemporaryDirectory() as folder:
                adapter.provenance_after_s2(
                    Path(folder) / "absent",
                    "CAL-OWNED-X",
                    None,
                    None,
                    [],
                    "pass",
                    {},
                    IMAGE,
                    lambda: PROBE,
                )
        finally:
            provenance.record_missing = original


def no_probe(rules, token):
    raise adapter.AdapterRefusal("container-unavailable", "unit test")


class AdapterHookTests(unittest.TestCase):
    def test_unsafe_archive_records_provenance(self):
        """
        its primary cause is stage-observation-invalid."""
        from scripts import dependency_classifier as dc
        from scripts import slot_disposition as sd

        original = adapter.unpack_refusal_probe
        adapter.unpack_refusal_probe = no_probe
        try:
            with tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "experiments" / "artifacts"
                slot_id = "CAL-OWNED-PATH-ESCAPE"
                fixtures.make_slots(output, names={slot_id})
                record = adapter.run_slot(slot_id, output)
                self.assertIsNone(fixtures.schema_errors(record))
                slot = output / slot_id
                self.assertTrue((slot / provenance.PROVENANCE_NAME).exists())
                rows = provenance.read_inventory(
                    slot / provenance.INVENTORY_NAME, slot_id
                )
                last = rows[-1]
                self.assertEqual(
                    (last["status"], last["reason"]),
                    ("valid", "s2-not-built:unsafe-archive"),
                )
                self.assertEqual(
                    (
                        last["source_unpacked"],
                        last["packages_read"],
                        last["build_output_seen"],
                    ),
                    (False, False, False),
                )
                self.assertFalse(last["runtime_probe"]["ok"])
                document = json.loads((slot / provenance.PROVENANCE_NAME).read_text())
                self.assertEqual(document["packages"], [])
                self.assertEqual(
                    document["build_settings"],
                    {
                        "mode": "development",
                        "package_manager": "none",
                        "target": "node",
                        "minify": False,
                        "source_maps": False,
                    },
                )
                dc.classify(Path(folder), slot_id, write=True)
                disposition = sd.compute(Path(folder), slot_id, "unit-test")
                self.assertEqual(disposition["cause"], "stage-observation-invalid")
                self.assertNotIn("provenance-missing", disposition["secondary_causes"])
                self.assertEqual(
                    disposition["provenance_stage"],
                    {
                        "status": "valid",
                        "reason": "s2-not-built:unsafe-archive",
                        "attempts": 1,
                        "time_order_breaks": [],
                    },
                )
                paths = [i["path"] for i in disposition["inputs"]]
                self.assertIn(
                    f"experiments/artifacts/{slot_id}/{provenance.INVENTORY_NAME}",
                    paths,
                )
        finally:
            adapter.unpack_refusal_probe = original


if __name__ == "__main__":
    unittest.main()
