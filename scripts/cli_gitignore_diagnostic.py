"""Diagnostic only: which files in a slot's source.tar its own .gitignore hides.

The CLI runner archives the whole work folder and does not apply .gitignore.
A platform download that follows git ignore rules would leave out the files
that the generated .gitignore matches. This script counts, per slot, the files
that such a download would have lost, apart from dependency and build output
folders, so that the two collection methods can be compared.

Boundaries:

- Read-only on the slot folder. source.tar is read as a stream; no member is
  extracted, and only the bytes of members named ``.gitignore`` are read.
  run.json is read for the slot ID, platform, prompt condition and recorded
  source.tar hash only.
- Git decides the rule meaning. A temporary empty repository receives the
  tar's folder skeleton, an empty file for each non-folder member, and the
  tar's .gitignore files. ``git ls-files --others --ignored --exclude-standard``
  then lists the ignored files. Git runs with a fixed environment of eight
  keys (``git_env``), so user, system and global git configuration and any
  ``GIT_*`` variable of the caller are not read, and no hook template is
  installed.
- Nothing from the archive is executed.
- The output is a separate diagnostic JSON. This module does not import the
  runner, disposition, ledger or record modules, and its output is not an
  input to disposition or adjudication.

What is not counted as a loss:

- ``node_modules``: a folder with this name at any depth (dependencies).
- Build output: a folder whose name is in BUILD_OUTPUT_DIRS and whose parent
  is the tar root or a folder that holds ``package.json`` (a package root).
  The same name elsewhere (``src/build``, ``data/out``) is counted. The
  excluded build output paths are listed per slot.

Why each BUILD_OUTPUT_DIRS name is on the list:

- ``dist``, ``build``: default output folder of Vite, Rollup, tsc and
  Create React App.
- ``out``: default output folder of ``next export`` / Next.js static export.
- ``.next``, ``.nuxt``, ``.output``, ``.svelte-kit``, ``.vinxi``: build output
  of Next.js, Nuxt, Nitro, SvelteKit and Vinxi (TanStack Start).
- ``.tanstack``: files that the TanStack Router plugin writes during a build or
  dev run; the model does not write them.
- ``.vercel``: Vercel CLI build output (``.vercel/output``) and project link;
  written by the tool, not by the model.
- ``.turbo``: Turborepo task cache, written when a task runs.
- ``.vite``: Vite dependency pre-bundle cache, written when the dev server or a
  build runs.
- ``.parcel-cache``: Parcel build cache.

Usage:

    python scripts/cli_gitignore_diagnostic.py --out OUT.json SLOT_DIR [SLOT_DIR ...]
"""

import argparse
import hashlib
import json
import os
import posixpath
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

SCHEMA = "is542.cli-gitignore-diagnostic.v1"
TAR_NAME = "source.tar"
RUN_RECORD_NAME = "run.json"

# The local CLI conditions. Other platforms are listed with a status, not
# diagnosed.
CLI_PLATFORMS = ("claude-code", "codex-cli")

DEPENDENCY_DIRS = ("node_modules",)

BUILD_OUTPUT_DIRS = (
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".output",
    ".svelte-kit",
    ".vinxi",
    ".tanstack",
    ".vercel",
    ".turbo",
    ".vite",
    ".parcel-cache",
)

PACKAGE_MANIFEST = "package.json"

# Git never adds a .git folder, so it is not a loss either way.
GIT_DIR = ".git"

MAX_GITIGNORE_BYTES = 1024 * 1024

# Slot statuses. Only "diagnosed" slots have a file list; every other status is
# counted so that no slot leaves the totals without a trace.
STATUSES = (
    "diagnosed",
    "run-record-missing",
    "run-record-invalid",
    "not-cli-platform",
    "duplicate-slot",
    "no-source-tar",
    "source-tar-unrecorded",
    "source-tar-hash-mismatch",
)

UNCERTAINTY = [
    "A build output folder name is left out only directly under the tar root "
    "or a folder with package.json; a source folder with such a name there is "
    "also left out (listed in excluded_build_output_files).",
    "Only files are listed. Empty folders are not.",
    "Members whose names differ only by letter case can collide on a "
    "case-insensitive file system; the collision count is reported per slot.",
]


class DiagnosticError(Exception):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_name(name):
    """Normalized relative POSIX path, or None for a name to skip."""
    if not name or "\x00" in name or name.startswith("/"):
        return None
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return "/".join(parts)


def read_members(tar_path):
    """Stream the tar. Returns (dirs, files, gitignores, skipped).

    files: non-folder member paths. gitignores: {path: bytes} for regular
    members named .gitignore. Nothing is extracted.
    """
    dirs, files, gitignores, skipped = set(), set(), {}, []
    with tarfile.open(tar_path, mode="r|") as archive:
        for member in archive:
            path = safe_name(member.name)
            if path is None:
                skipped.append(member.name)
                continue
            if GIT_DIR in path.split("/"):
                continue
            parent = posixpath.dirname(path)
            while parent:
                dirs.add(parent)
                parent = posixpath.dirname(parent)
            if member.isdir():
                dirs.add(path)
                continue
            files.add(path)
            if posixpath.basename(path) == ".gitignore" and member.isreg():
                if member.size > MAX_GITIGNORE_BYTES:
                    raise DiagnosticError(f"{path}: .gitignore is too large")
                handle = archive.extractfile(member)
                gitignores[path] = handle.read() if handle else b""
    overlap = files & dirs
    if overlap:
        raise DiagnosticError(f"member is both file and folder: {sorted(overlap)[0]}")
    return dirs, files, gitignores, skipped


def git_env(home):
    """The whole environment git runs with: exactly these eight keys."""
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "xdg"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "LANG": "C",
        "LC_ALL": "C",
    }


def git(args, cwd, env):
    result = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, check=False
    )
    if result.returncode != 0:
        raise DiagnosticError(
            f"git {args[0]} failed: {result.stderr.decode(errors='replace').strip()}"
        )
    return result.stdout


def git_version():
    with tempfile.TemporaryDirectory(prefix="gitignore-diagnostic-") as tmp:
        home = Path(tmp)
        return git(["--version"], home, git_env(home)).decode().strip()


def ignored_files(dirs, files, gitignores):
    """Files that git, given only these .gitignore files, does not add.

    Returns (sorted list, case collision count).
    """
    with tempfile.TemporaryDirectory(prefix="gitignore-diagnostic-") as tmp:
        tmp = Path(tmp)
        home = tmp / "home"
        home.mkdir()
        repo = tmp / "repo"
        repo.mkdir()
        env = git_env(home)
        git(["init", "--quiet", "--template=", "."], repo, env)
        git(["config", "core.ignorecase", "false"], repo, env)
        collisions = 0
        for path in sorted(dirs, key=lambda item: item.count("/")):
            (repo / path).mkdir(exist_ok=True)
        for path in sorted(files):
            target = repo / path
            if target.exists():
                collisions += 1
                continue
            with open(target, "xb") as handle:
                handle.write(gitignores.get(path, b""))
        output = git(
            ["ls-files", "-z", "--others", "--ignored", "--exclude-standard"],
            repo,
            env,
        )
    names = output.decode("utf-8", "surrogateescape").split("\0")
    return sorted(name for name in names if name), collisions


def classify(path, files):
    """'dependency', 'build_output' or 'kept' for one ignored file path."""
    folders = path.split("/")[:-1]
    if any(part in DEPENDENCY_DIRS for part in folders):
        return "dependency"
    for index, part in enumerate(folders):
        if part not in BUILD_OUTPUT_DIRS:
            continue
        parent = "/".join(folders[:index])
        manifest = f"{parent}/{PACKAGE_MANIFEST}" if parent else PACKAGE_MANIFEST
        if not parent or manifest in files:
            return "build_output"
    return "kept"


def read_run_record(slot_dir):
    """(record, status). status is None when run.json is a readable object."""
    path = slot_dir / RUN_RECORD_NAME
    if not path.is_file():
        return None, "run-record-missing"
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "run-record-invalid"
    if not isinstance(record, dict):
        return None, "run-record-invalid"
    return record, None


def diagnose_slot(slot_dir, seen=None):
    """One slot. `seen` holds the slot IDs and folders already diagnosed."""
    slot_dir = Path(slot_dir)
    seen = {"ids": set(), "dirs": set()} if seen is None else seen
    result = {"slot_dir": slot_dir.name}
    record, status = read_run_record(slot_dir)
    if status:
        result["status"] = status
        return result
    result.update(
        slot_id=record.get("slot_id"),
        platform=record.get("platform"),
        prompt_condition=record.get("prompt_condition"),
    )
    if result["platform"] not in CLI_PLATFORMS:
        result["status"] = "not-cli-platform"
        return result
    key = slot_dir.resolve()
    if result["slot_id"] in seen["ids"] or key in seen["dirs"]:
        result["status"] = "duplicate-slot"
        return result
    seen["ids"].add(result["slot_id"])
    seen["dirs"].add(key)
    tar_path = slot_dir / TAR_NAME
    if not tar_path.is_file():
        result["status"] = "no-source-tar"
        return result
    tar_sha = sha256_file(tar_path)
    result["source_tar_sha256"] = tar_sha
    recorded = (record.get("source_tar") or {}).get("sha256")
    if recorded is None:
        result["status"] = "source-tar-unrecorded"
        return result
    if recorded != tar_sha:
        result["recorded_source_tar_sha256"] = recorded
        result["status"] = "source-tar-hash-mismatch"
        return result
    dirs, files, gitignores, skipped = read_members(tar_path)
    result["file_count"] = len(files)
    result["skipped_member_names"] = skipped
    result["gitignore_files"] = [
        {"path": path, "sha256": hashlib.sha256(data).hexdigest()}
        for path, data in sorted(gitignores.items())
    ]
    if not gitignores:
        ignored, collisions = [], 0
    else:
        ignored, collisions = ignored_files(dirs, files, gitignores)
    groups = {"kept": [], "dependency": [], "build_output": []}
    for path in ignored:
        groups[classify(path, files)].append(path)
    result["status"] = "diagnosed"
    result["case_collisions"] = collisions
    result["ignored_counts"] = {key: len(value) for key, value in groups.items()}
    result["ignored_other_files"] = groups["kept"]
    result["excluded_build_output_files"] = groups["build_output"]
    result["has_ignored_other_files"] = bool(groups["kept"])
    return result


def summarize(slots):
    """Per platform: every status counted, plus the diagnosed counts."""
    by_platform = {}
    for slot in slots:
        platform = slot.get("platform")
        entry = by_platform.setdefault(
            "unknown" if platform is None else str(platform),
            {
                "status_counts": dict.fromkeys(STATUSES, 0),
                "slots_with_ignored_other_files": 0,
            },
        )
        entry["status_counts"][slot["status"]] += 1
        if slot["status"] == "diagnosed":
            entry["slots_with_ignored_other_files"] += int(
                slot["has_ignored_other_files"]
            )
    return dict(sorted(by_platform.items()))


def diagnose(slot_dirs):
    seen = {"ids": set(), "dirs": set()}
    slots = [diagnose_slot(path, seen) for path in slot_dirs]
    status_counts = dict.fromkeys(STATUSES, 0)
    for slot in slots:
        status_counts[slot["status"]] += 1
    return {
        "schema": SCHEMA,
        "purpose": "diagnostic only; not an input to disposition or adjudication",
        "git_version": git_version(),
        "cli_platforms": list(CLI_PLATFORMS),
        "dependency_dirs": list(DEPENDENCY_DIRS),
        "build_output_dirs": list(BUILD_OUTPUT_DIRS),
        "build_output_rule": (
            "a build output folder name counts only directly under the tar root "
            "or under a folder that holds package.json"
        ),
        "uncertainty": UNCERTAINTY,
        "slot_dirs_given": len(slots),
        "status_counts": status_counts,
        "by_platform": summarize(slots),
        "slots": slots,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("slot_dirs", nargs="+", type=Path)
    args = parser.parse_args(argv)
    out = args.out.resolve()
    for slot_dir in args.slot_dirs:
        if out.is_relative_to(slot_dir.resolve()):
            parser.error("--out must not be inside a slot folder")
    if out.exists():
        parser.error("--out already exists")
    try:
        report = diagnose(args.slot_dirs)
    except (DiagnosticError, tarfile.TarError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    with open(out, "x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
