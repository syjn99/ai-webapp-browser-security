"""Exercise the locked Ruff executable without touching research evidence."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROTECTED = (
    "experiments/artifacts",
    "generated-apps",
    "experiments/prompts",
    "results/exploratory",
    "experiments/specs",
    "experiments/results",
    "paper/proposal",
)
MANAGED = ("scripts", "tests")
SOURCE = "import os\nx=  1\n"
COMMANDS = (
    ("check",),
    ("check", "--fix"),
    ("format", "--check"),
    ("format",),
)


class RuffScopeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        shutil.copyfile(ROOT / "pyproject.toml", self.root / "pyproject.toml")

    def ruff(self, *args, source=None):
        return subprocess.run(
            [sys.executable, "-m", "ruff", *args],
            cwd=self.root,
            input=source,
            text=True,
            capture_output=True,
            check=False,
        )

    def fixture(self, directory):
        path = self.root / directory / "probe.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(SOURCE)
        return path

    def test_discovery_and_mass_edits_preserve_protected_files(self):
        protected = [self.fixture(directory) for directory in PROTECTED]
        managed = [self.fixture(directory) for directory in MANAGED]
        result = self.ruff("check", "--show-files", ".")
        self.assertEqual(result.returncode, 0, result.stderr)
        discovered = set(result.stdout.splitlines())
        for path in protected:
            self.assertNotIn(str(path), discovered)
        for path in managed:
            self.assertIn(str(path), discovered)
        for command in COMMANDS:
            # Reset managed fixtures so each mode has something to detect/change.
            for path in managed:
                path.write_text(SOURCE)
            with self.subTest(command=command):
                result = self.ruff(*command, ".")
                expected = 1 if command in (("check",), ("format", "--check")) else 0
                self.assertEqual(result.returncode, expected, result.stderr)
                for path in protected:
                    self.assertEqual(path.read_text(), SOURCE)
                if expected == 0:
                    for path in managed:
                        self.assertNotEqual(path.read_text(), SOURCE)

    def test_explicit_protected_paths_are_ignored(self):
        for directory in PROTECTED:
            path = self.fixture(directory)
            for command in COMMANDS:
                with self.subTest(directory=directory, command=command):
                    path.write_text(SOURCE)
                    result = self.ruff(*command, str(path.relative_to(self.root)))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(path.read_text(), SOURCE)

    def test_protected_stdin_filenames_are_ignored(self):
        for directory in PROTECTED:
            for command in COMMANDS:
                with self.subTest(directory=directory, command=command):
                    result = self.ruff(
                        *command,
                        "--stdin-filename",
                        f"{directory}/probe.py",
                        "-",
                        source=SOURCE,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    if command in (("check", "--fix"), ("format",)):
                        self.assertEqual(result.stdout, SOURCE)

    def test_managed_explicit_paths_and_stdin_remain_covered(self):
        for directory in MANAGED:
            path = self.fixture(directory)
            for command in COMMANDS:
                for stdin in (False, True):
                    with self.subTest(
                        directory=directory, command=command, stdin=stdin
                    ):
                        path.write_text(SOURCE)
                        filename = str(path.relative_to(self.root))
                        args = (
                            ("--stdin-filename", filename, "-")
                            if stdin
                            else (filename,)
                        )
                        result = self.ruff(
                            *command, *args, source=SOURCE if stdin else None
                        )
                        expected = (
                            1 if command in (("check",), ("format", "--check")) else 0
                        )
                        self.assertEqual(result.returncode, expected, result.stderr)
                        if expected == 0:
                            output = result.stdout if stdin else path.read_text()
                            self.assertNotEqual(output, SOURCE)


if __name__ == "__main__":
    unittest.main()
