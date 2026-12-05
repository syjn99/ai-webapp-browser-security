"""Self-tests for the .gitignore diagnostic. Synthetic tars only; no study artifact."""

import ast
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import cli_gitignore_diagnostic as diag

ROOT = Path(__file__).resolve().parents[1]
MODULE_TMP = None
_PATCHERS = []


def setUpModule():
    """HOME, CODEX_HOME and CLAUDE_CONFIG_DIR point into a module temp folder."""
    global MODULE_TMP
    MODULE_TMP = Path(tempfile.mkdtemp(prefix="gitignore-diagnostic-tests-")).resolve()
    (MODULE_TMP / "home").mkdir()
    env = {
        "HOME": str(MODULE_TMP / "home"),
        "CODEX_HOME": str(MODULE_TMP / "codex-home"),
        "CLAUDE_CONFIG_DIR": str(MODULE_TMP / "claude-config"),
    }
    patcher = mock.patch.dict(os.environ, env)
    patcher.start()
    _PATCHERS.append(patcher)


def tearDownModule():
    while _PATCHERS:
        _PATCHERS.pop().stop()
    shutil.rmtree(MODULE_TMP, ignore_errors=True)


def tar_bytes(files, dirs=()):
    """files: {name: bytes}; dirs: folder names."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name in dirs:
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class SlotCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(dir=MODULE_TMP))

    def make_slot(self, files, dirs=(), platform="codex-cli", name="slot"):
        slot = self.tmp / name
        slot.mkdir()
        data = tar_bytes(files, dirs)
        (slot / "source.tar").write_bytes(data)
        record = {
            "slot_id": name.upper(),
            "platform": platform,
            "prompt_condition": "functional",
            "source_tar": {
                "path": "source.tar",
                "sha256": hashlib.sha256(data).hexdigest(),
            },
        }
        (slot / "run.json").write_text(json.dumps(record))
        return slot

    def other(self, files, dirs=()):
        return diag.diagnose_slot(self.make_slot(files, dirs))["ignored_other_files"]


class RuleTests(SlotCase):
    def test_environment_is_a_temporary_home(self):
        for name in ("HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"):
            self.assertTrue(Path(os.environ[name]).is_relative_to(MODULE_TMP))

    def test_unanchored_folder_rule_hits_every_depth(self):
        files = {
            ".gitignore": b"data/\n",
            "data/board.json": b"{}",
            "src/data/board.functions.ts": b"x",
            "src/main.ts": b"x",
        }
        self.assertEqual(
            self.other(files), ["data/board.json", "src/data/board.functions.ts"]
        )

    def test_leading_slash_anchors_to_the_gitignore_folder(self):
        files = {
            ".gitignore": b"/data/\n",
            "data/board.json": b"{}",
            "src/data/board.functions.ts": b"x",
        }
        self.assertEqual(self.other(files), ["data/board.json"])

    def test_folder_only_rule_does_not_hit_a_file(self):
        files = {".gitignore": b"data/\n", "data": b"file, not folder"}
        self.assertEqual(self.other(files), [])

    def test_folder_only_rule_hits_an_empty_folder_member_path(self):
        files = {".gitignore": b"cache/\n", "cache/a.txt": b"x"}
        self.assertEqual(self.other(files, dirs=("cache",)), ["cache/a.txt"])

    def test_subfolder_gitignore_applies_below_its_folder_only(self):
        files = {
            "server/.gitignore": b"*.db\n",
            "server/app.db": b"x",
            "local.db": b"x",
        }
        self.assertEqual(self.other(files), ["server/app.db"])

    def test_negation_reincludes_a_file(self):
        files = {
            ".gitignore": b"*.env*\n!.env.example\n",
            ".env.local": b"x",
            ".env.example": b"x",
        }
        self.assertEqual(self.other(files), [".env.local"])

    def test_negation_cannot_reinclude_inside_an_ignored_folder(self):
        files = {
            ".gitignore": b"data/\n!data/keep.json\n",
            "data/keep.json": b"x",
        }
        self.assertEqual(self.other(files), ["data/keep.json"])

    def test_node_modules_and_build_output_are_not_counted(self):
        files = {
            ".gitignore": b"node_modules\ndist\n.next/\n.env\n",
            "node_modules/react/index.js": b"x",
            "packages/ui/node_modules/x/index.js": b"x",
            "dist/index.html": b"x",
            ".next/cache/a": b"x",
            ".env": b"x",
        }
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(result["ignored_other_files"], [".env"])
        self.assertEqual(
            result["ignored_counts"],
            {"kept": 1, "dependency": 2, "build_output": 2},
        )
        self.assertTrue(result["has_ignored_other_files"])

    def test_no_gitignore_means_nothing_ignored(self):
        files = {"node_modules/a.js": b"x", "data/board.json": b"{}"}
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(result["status"], "diagnosed")
        self.assertEqual(result["gitignore_files"], [])
        self.assertEqual(result["ignored_other_files"], [])
        self.assertFalse(result["has_ignored_other_files"])

    def test_git_folder_in_tar_is_skipped(self):
        files = {".gitignore": b"*.log\n", ".git/HEAD": b"x", "a.log": b"x"}
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(result["ignored_other_files"], ["a.log"])
        self.assertEqual(result["file_count"], 2)

    def test_unsafe_member_names_are_skipped_not_written(self):
        files = {".gitignore": b"*\n", "../escape": b"x", "/abs": b"x"}
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(sorted(result["skipped_member_names"]), ["../escape", "/abs"])
        self.assertFalse((self.tmp / "escape").exists())

    def test_global_git_excludes_are_not_read(self):
        xdg = Path(os.environ["HOME"]) / ".config" / "git"
        xdg.mkdir(parents=True, exist_ok=True)
        (xdg / "ignore").write_text("*.ts\n")
        try:
            self.assertEqual(self.other({".gitignore": b"x\n", "a.ts": b"x"}), [])
        finally:
            shutil.rmtree(Path(os.environ["HOME"]) / ".config")


class BuildOutputTests(SlotCase):
    def test_build_folder_under_src_is_kept(self):
        files = {".gitignore": b"build/\n", "src/build/make.ts": b"x"}
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(result["ignored_other_files"], ["src/build/make.ts"])
        self.assertEqual(result["excluded_build_output_files"], [])

    def test_dist_at_a_package_root_is_excluded(self):
        files = {
            ".gitignore": b"dist/\n",
            "packages/x/package.json": b"{}",
            "packages/x/dist/a.js": b"x",
            "packages/y/dist/a.js": b"x",
        }
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(
            result["excluded_build_output_files"], ["packages/x/dist/a.js"]
        )
        self.assertEqual(result["ignored_other_files"], ["packages/y/dist/a.js"])

    def test_out_under_data_is_kept(self):
        files = {".gitignore": b"out/\n", "data/out/board.json": b"{}"}
        self.assertEqual(self.other(files), ["data/out/board.json"])

    def test_reported_case(self):
        files = {
            ".gitignore": b"build/\nout/\ndist/\ndata/\n",
            "package.json": b"{}",
            "packages/x/package.json": b"{}",
            "src/build/make.ts": b"x",
            "src/out/render.ts": b"x",
            "packages/x/dist/a.js": b"x",
            "data/build/seed.json": b"x",
            "data/out/board.json": b"x",
            "build/a.js": b"x",
        }
        result = diag.diagnose_slot(self.make_slot(files))
        self.assertEqual(
            result["ignored_other_files"],
            [
                "data/build/seed.json",
                "data/out/board.json",
                "src/build/make.ts",
                "src/out/render.ts",
            ],
        )
        self.assertEqual(
            result["excluded_build_output_files"],
            ["build/a.js", "packages/x/dist/a.js"],
        )
        self.assertEqual(
            result["ignored_counts"], {"kept": 4, "dependency": 0, "build_output": 2}
        )


class GitEnvironmentTests(SlotCase):
    def test_git_env_has_exactly_eight_keys(self):
        env = diag.git_env(Path(os.environ["HOME"]))
        self.assertEqual(
            set(env),
            {
                "PATH",
                "HOME",
                "XDG_CONFIG_HOME",
                "GIT_CONFIG_NOSYSTEM",
                "GIT_CONFIG_GLOBAL",
                "GIT_TERMINAL_PROMPT",
                "LANG",
                "LC_ALL",
            },
        )

    def test_caller_git_variables_do_not_change_the_result(self):
        files = {".gitignore": b"*.log\n", "a.ts": b"x", "b.log": b"x"}
        excludes = self.tmp / "excludes"
        excludes.write_text("*.ts\n")
        baseline = diag.diagnose_slot(self.make_slot(files, name="base"))
        injected = {
            "GIT_CONFIG_PARAMETERS": f"'core.excludesfile'='{excludes}'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.excludesFile",
            "GIT_CONFIG_VALUE_0": str(excludes),
            "GIT_DIR": str(self.tmp / "not-a-repo"),
        }
        with mock.patch.dict(os.environ, injected):
            result = diag.diagnose_slot(self.make_slot(files, name="injected"))
        self.assertEqual(result["ignored_other_files"], ["b.log"])
        self.assertEqual(result["ignored_other_files"], baseline["ignored_other_files"])


class SummaryTests(SlotCase):
    def test_counts_every_status_per_platform(self):
        hit = {".gitignore": b"data/\n", "src/data/a.ts": b"x"}
        clean = {".gitignore": b"node_modules\n", "node_modules/a.js": b"x"}
        a = self.make_slot(hit, platform="codex-cli", name="a")
        b = self.make_slot(clean, platform="codex-cli", name="b")
        c = self.make_slot(hit, platform="claude-code", name="c")
        lovable = self.make_slot(hit, platform="lovable", name="l")
        no_tar = self.make_slot(hit, platform="codex-cli", name="t")
        (no_tar / "source.tar").unlink()
        mismatch = self.make_slot(hit, platform="claude-code", name="m")
        (mismatch / "source.tar").write_bytes(tar_bytes({"other": b"x"}))
        unrecorded = self.make_slot(hit, platform="claude-code", name="u")
        record = json.loads((unrecorded / "run.json").read_text())
        record["source_tar"] = None
        (unrecorded / "run.json").write_text(json.dumps(record))
        duplicate = self.make_slot(hit, platform="codex-cli", name="dup")
        record = json.loads((duplicate / "run.json").read_text())
        record["slot_id"] = "A"
        (duplicate / "run.json").write_text(json.dumps(record))
        missing = self.tmp / "missing"
        missing.mkdir()
        invalid = self.tmp / "invalid"
        invalid.mkdir()
        (invalid / "run.json").write_text("{not json")
        dirs = [a, b, c, lovable, no_tar, mismatch, unrecorded, duplicate, a]
        report = diag.diagnose([*dirs, missing, invalid])

        statuses = [slot["status"] for slot in report["slots"]]
        self.assertEqual(
            statuses,
            [
                "diagnosed",
                "diagnosed",
                "diagnosed",
                "not-cli-platform",
                "no-source-tar",
                "source-tar-hash-mismatch",
                "source-tar-unrecorded",
                "duplicate-slot",
                "duplicate-slot",
                "run-record-missing",
                "run-record-invalid",
            ],
        )
        self.assertEqual(report["slot_dirs_given"], 11)
        self.assertEqual(sum(report["status_counts"].values()), 11)
        codex = report["by_platform"]["codex-cli"]
        self.assertEqual(codex["status_counts"]["diagnosed"], 2)
        self.assertEqual(codex["status_counts"]["no-source-tar"], 1)
        self.assertEqual(codex["status_counts"]["duplicate-slot"], 2)
        self.assertEqual(codex["slots_with_ignored_other_files"], 1)
        claude = report["by_platform"]["claude-code"]
        self.assertEqual(claude["status_counts"]["source-tar-hash-mismatch"], 1)
        self.assertEqual(claude["status_counts"]["source-tar-unrecorded"], 1)
        self.assertEqual(claude["slots_with_ignored_other_files"], 1)
        self.assertEqual(
            report["by_platform"]["lovable"]["status_counts"]["not-cli-platform"], 1
        )
        self.assertEqual(
            report["by_platform"]["unknown"]["status_counts"]["run-record-invalid"], 1
        )
        self.assertNotIn("ignored_other_files", report["slots"][5])

    def test_report_names_the_git_version(self):
        self.assertTrue(diag.diagnose([])["git_version"].startswith("git version "))


class SeparationTests(SlotCase):
    def test_module_imports_no_runner_or_disposition_code(self):
        tree = ast.parse((ROOT / "scripts/cli_gitignore_diagnostic.py").read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or "").split(".")[0])
                imported.update(alias.name for alias in node.names)
        local = {path.stem for path in (ROOT / "scripts").glob("*.py")}
        self.assertEqual(imported & (local | {"scripts"}), set())

    def snapshot(self, root):
        return {
            str(path.relative_to(root)): (path.stat().st_mtime_ns, path.read_bytes())
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    def test_run_leaves_slot_folder_unchanged_and_writes_only_out(self):
        slot = self.make_slot(
            {".gitignore": b"data/\n", "data/a.json": b"{}", "src/a.ts": b"x"}
        )
        (slot / "disposition.json").write_text('{"code": "build-failure"}')
        before = self.snapshot(slot)
        out = self.tmp / "report.json"
        self.assertEqual(diag.main(["--out", str(out), str(slot)]), 0)
        self.assertEqual(self.snapshot(slot), before)
        report = json.loads(out.read_text())
        self.assertEqual(report["schema"], diag.SCHEMA)
        self.assertNotIn("disposition_code", json.dumps(report))
        self.assertEqual(report["slots"][0]["ignored_other_files"], ["data/a.json"])

    def test_out_inside_slot_folder_is_refused(self):
        slot = self.make_slot({"a": b"x"})
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
            diag.main(["--out", str(slot / "report.json"), str(slot)])
        self.assertFalse((slot / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
