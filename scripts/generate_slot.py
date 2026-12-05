"""Single-slot generation runner for the two local CLI conditions.

One invocation claims one slot and makes one submission. It never repairs,
retries, resubmits or replaces. Web builders (lovable, v0, bolt) are not driven
here: the `prompt` subcommand prints the exact bytes a person pastes, and
`receive-export` retains the export they download.

Running this tool is not authorization to generate. See
docs/generation-runner.md for isolation, environment and approval limits.
"""

import argparse
import hashlib
import io
import json
import os
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from jsonschema.exceptions import ValidationError

if __package__:
    from . import protocol_draft
    from .validate_matrix import (
        FORMATS,
        StrictValidator,
        load_document,
        validate_manifest,
    )
else:
    import protocol_draft
    from validate_matrix import (
        FORMATS,
        StrictValidator,
        load_document,
        validate_manifest,
    )

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT_SECONDS = 1800
CODEX_MODEL = "gpt-6.1-sol"
CLAUDE_MODEL = "claude-opus-5-5"
LOCAL_PLATFORMS = ("codex-cli", "claude-code")
WEB_PLATFORMS = ("lovable", "v0", "bolt")
SCAFFOLD_ID = "react-vite-tailwind.v1"
SCAFFOLD_DIR = ROOT / "experiments/scaffolds" / SCAFFOLD_ID
SCAFFOLD_LOCK = ROOT / "experiments/scaffolds" / f"{SCAFFOLD_ID}.lock.json"
DEFAULT_MATRIX = ROOT / "experiments/specs/study-matrix.v2.json"
SCHEMA_PATH = ROOT / "schemas/generation-run.v1.schema.json"
DEFAULT_OUTPUT_ROOT = ROOT / "experiments/artifacts"
DEFAULT_CODEX_AUTH = Path.home() / ".codex" / "auth.json"
TAR_NAME = "source.tar"
RECORD_NAME = "run.json"
# Rule 4 check after the run, next to run.json.
VERSION_AFTER_NAME = "cli-version-after.json"
VERSION_AFTER_SCHEMA_ID = "is542.cli-version-after.v1"
VERSION_AFTER_SCHEMA_PATH = ROOT / "schemas/cli-version-after.v1.schema.json"
# `run` and `receive-export` refuse the next slot while any slot folder has a stop
# without a matching release file.
VERSION_RELEASE_NAME = "version-stop-release.json"
# Made right after a local claim and removed only when cli-version-after.json
# is written with a match, so a run whose check never finished stays stopped.
VERSION_PENDING_NAME = "cli-version-check.pending"
VERSION_RELEASE_SCHEMA_ID = "is542.version-stop-release.v1"
VERSION_RELEASE_SCHEMA_PATH = ROOT / "schemas/version-stop-release.v1.schema.json"
RELEASE_REASON_LIMIT = 4000
SLOT_ID_RE = re.compile(
    r"STUDY-[a-z0-9-]+-[AB]-(?:functional|security-explicit)-R[0-9]+"
    r"|CAL-[A-Z0-9]+(?:-[A-Z0-9]+)*"
)
USAGE_NAME = "model-usage.json"
MAX_EXPORT_BYTES = 1 << 30
KILL_GRACE_SECONDS = 5
SESSION_PREFIX = "slot-session-"
# Runner-chosen parent of per-slot session folders. No ancestor may hold agent
# instruction files or folders (checked before every run).
DEFAULT_SESSION_ROOT = (
    Path(tempfile.gettempdir()).resolve() / "is542-generation-sessions"
)
INSTRUCTION_NAMES = ("CLAUDE.md", "CLAUDE.local.md", ".claude", "AGENTS.md", ".codex")
HANDLED_SIGNALS = tuple(
    getattr(signal, name)
    for name in ("SIGTERM", "SIGHUP", "SIGINT")
    if hasattr(signal, name)
)
CAL_RE = re.compile(r"CAL-[A-Z0-9]+(?:-[A-Z0-9]+)*")
TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+\-]*")
CODEX_HEADER_RULE = "--------"
# Auxiliary claude-code models known before calibration. They stay on the locked list
# even if no CAL run observes them.
BASE_AUXILIARY_IDS = ("claude-haiku-5-5",)
# Disposition codes for model failures. The disposition ledger path/schema belong to
# Testbed & Harness (TODO align names).
DISPOSITIONS = {
    # Safety exception X-1..X-3.
    "generation-scope-broken": "protocol-excluded",
    "model-mismatch": "protocol-excluded",
    "model-missing": "missing-observation",
}
# Symmetric execution condition for both local CLIs: file edits and shell commands
# inside the work folder, OS sandbox limiting writes to it, network for package
# installation. These are fixed runner constants. They must equal INVOCATION_PATH. The
# sandbox network allowance: only the npm registry,
# and local port binding so a generated server can listen. Key names from the Claude
# Code settings reference (`sandbox.network.allowedDomains`,
# `sandbox.network.allowLocalBinding`).
CLAUDE_ALLOWED_DOMAINS = ["registry.npmjs.org"]
CLAUDE_SETTINGS = {
    "autoMemoryEnabled": False,
    "sandbox": {
        "enabled": True,
        "autoAllowBashIfSandboxed": True,
        "network": {
            "allowedDomains": CLAUDE_ALLOWED_DOMAINS,
            "allowLocalBinding": True,
        },
    },
}
CLAUDE_SETTINGS_JSON = json.dumps(
    CLAUDE_SETTINGS, sort_keys=True, separators=(",", ":")
)
CODEX_ARGV = (
    "exec",
    "--model",
    CODEX_MODEL,
    "--sandbox",
    "workspace-write",
    "-c",
    "sandbox_workspace_write.network_access=true",
    "--skip-git-repo-check",
    "--color",
    "never",
    "-",
)
CLAUDE_ARGV = (
    "-p",
    "--model",
    CLAUDE_MODEL,
    "--setting-sources",
    "project",
    "--disable-slash-commands",
    "--strict-mcp-config",
    "--no-session-persistence",
    "--settings",
    CLAUDE_SETTINGS_JSON,
    "--output-format",
    "json",
    "--permission-mode",
    "acceptEdits",
)
INVOCATION_NAME = "experiments/protocol/cli-invocation.draft.v1.json"
INVOCATION_PATH = ROOT / INVOCATION_NAME
# CLI versions pinned for every local slot. They must equal `cli_version_pin` in
# INVOCATION_PATH. A slot whose `--version` differs is refused before the claim.
PINNED_CLI_VERSIONS = {"codex-cli": "0.172.0", "claude-code": "2.1.331"}
# `--version` calls: a time limit and a cap on stdout plus stderr bytes. A call
# that exits non-zero, times out or writes more is "not-captured".
VERSION_TIMEOUT_SECONDS = 60
VERSION_OUTPUT_LIMIT = 64 * 1024
# First stderr line of a Codex run.
CODEX_BANNER_RE = re.compile(r"OpenAI Codex v(\S+)(?: .*)?")
FORBIDDEN_TOKENS = ("bypassPermissions", "danger-full-access")
FORBIDDEN_PREFIXES = ("--dangerously",)
EXIT_REFUSED = 3
EXIT_RECORD_INVALID = 4
EXIT_RECORD_WRITE_FAILED = 5
# The slot record is written, but the CLI version after the slot is not the one the slot
# started with: the sequence stops.
EXIT_VERSION_CHANGED = 6
VERSION_STOP_MESSAGE = "STOP SEQUENCE: CLI version changed during the slot"


class RunnerError(Exception):
    """Refusal before a slot is claimed or a submission is made."""


class ClaimAlive(RunnerError):
    """The process that claimed the slot on this host is still running."""


class RecordInvalid(Exception):
    """The slot was claimed and run, but its run record failed validation.

    The slot is consumed. Its folder holds the logs and tar but no run.json.
    """


class RecordWriteFailed(Exception):
    """The slot was claimed, but run.json could not be written (OSError).

    The slot is consumed. Its folder can hold logs and a tar but no run.json.
    """


class SignalInterrupt(BaseException):
    """A handled signal, raised so the normal cleanup and record path runs.

    `record_written` is set by run_local_slot before the exception leaves it.
    """

    def __init__(self, signum):
        super().__init__(signum)
        self.signum = signum
        self.record_written = False
        self.cli_version_changed = False


class CliVersionChanged(Exception):
    """The slot ran and its records are written, but the CLI version after the
    run is not the pinned one, or could not be read or written down.
    """

    def __init__(self, record):
        super().__init__(VERSION_STOP_MESSAGE)
        self.record = record


class NoGuard:
    """Stand-in when run_bounded is called without a SignalGuard."""

    def arm(self):
        pass

    def disarm(self):
        pass


class SignalGuard:
    """Turn the first SIGTERM/SIGHUP/SIGINT into SignalInterrupt, once.

    The handler raises only while armed and only for the first signal. Every
    other handled signal (a second one, or any one while disarmed) is only
    appended to `held`. So no signal can raise inside cleanup: code that must
    not be cut short runs either after the first raise or while disarmed, and
    arming and disarming are single attribute writes.
    """

    def __init__(self):
        self.saved = {}
        self.armed = False
        self.fired = None
        self.held = []

    def _handle(self, signum, _frame):
        if self.armed and self.fired is None:
            self.fired = signum
            raise SignalInterrupt(signum)
        self.held.append(signum)

    def start(self):
        """Install the handlers, disarmed (signals are held, not raised)."""
        if threading.current_thread() is threading.main_thread():
            for signum in HANDLED_SIGNALS:
                self.saved[signum] = signal.signal(signum, self._handle)

    def arm(self):
        """Raise from now on; a signal held while disarmed is raised here.

        Call it inside the try block that catches SignalInterrupt.
        """
        self.armed = True
        if self.fired is None and self.held:
            self.fired = self.held.pop(0)
            raise SignalInterrupt(self.fired)

    def disarm(self):
        self.armed = False

    def stop(self):
        """Restore the original handlers. Returns the held, never-raised signals.

        A signal that arrives after this point gets the original handler (by
        default the process ends with that signal; run.json is already final).
        """
        self.armed = False
        for signum, handler in self.saved.items():
            signal.signal(signum, handler)
        self.saved = {}
        return list(self.held)


@dataclass(frozen=True)
class Slot:
    slot_id: str
    namespace: str
    platform: str
    specification: str
    prompt_condition: str
    replicate: int | None
    position: int | None


def now():
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def repo_relative(path):
    try:
        return Path(path).resolve().relative_to(ROOT.resolve()).as_posix()
    except ValueError:
        raise RunnerError("input file must be inside the repository") from None


def is_token(value):
    return (
        isinstance(value, str) and len(value) <= 120 and bool(TOKEN_RE.fullmatch(value))
    )


# --- slot, prompt and scaffold verification ---------------------------------


def resolve_slot(slot_id, schedule_path, calibration=None, matrix_path=None):
    """Read one slot's dimensions from the matrix, cross-checked with the schedule.

    Study slots come only from study-matrix.v2.json and the 40-row schedule;
    calibration slots are in neither and need explicit dimensions.
    """
    schedule = load_document(Path(schedule_path))
    if slot_id.startswith("STUDY-"):
        if calibration is not None:
            raise RunnerError("study dimensions come from the matrix and schedule only")
        matrix = load_document(Path(matrix_path or DEFAULT_MATRIX))
        try:
            validate_manifest(matrix)
        except (ValueError, KeyError, TypeError, ValidationError):
            raise RunnerError("study matrix does not validate") from None
        records = [r for r in matrix["records"] if r["artifact_id"] == slot_id]
        rows = [row for row in schedule["rows"] if row["artifact_id"] == slot_id]
        if len(records) != 1 or len(rows) != 1:
            raise RunnerError("slot is not exactly once in the matrix and schedule")
        record, row = records[0], rows[0]
        dims = (
            record["platform"],
            record["specification"],
            record["prompt_condition"],
            record["replicate"],
        )
        if dims != (
            row["platform"],
            row["specification"],
            row["condition"],
            row["replicate"],
        ):
            raise RunnerError("matrix and schedule disagree on slot dimensions")
        return Slot(slot_id, "study", *dims, row["position"])
    if CAL_RE.fullmatch(slot_id) and len(slot_id) <= 80:
        if calibration is None:
            raise RunnerError("calibration slots need explicit dimensions")
        platform, specification, condition = calibration
        if platform not in LOCAL_PLATFORMS + WEB_PLATFORMS:
            raise RunnerError("unknown platform")
        if specification not in ("A", "B"):
            raise RunnerError("unknown specification")
        if condition not in ("functional", "security-explicit"):
            raise RunnerError("unknown prompt condition")
        return Slot(
            slot_id, "calibration", platform, specification, condition, None, None
        )
    raise RunnerError("slot ID is neither STUDY-* nor CAL-*")


def verify_inputs(slot, schedule_path, prompt_path, matrix_path=None):
    """Read the given matrix, schedule and prompt bytes; the prompt must be the
    slot's prompt variant, built exactly from its parts."""
    lock_path = ROOT / protocol_draft.LOCK_PATH
    schedule_bytes = Path(schedule_path).read_bytes()
    matrix_path = Path(matrix_path or DEFAULT_MATRIX)
    matrix_bytes = matrix_path.read_bytes()
    expected_name = (
        f"experiments/prompts/app-{slot.specification}.{slot.prompt_condition}.v1.txt"
    )
    prompt = Path(prompt_path).read_bytes()
    if repo_relative(prompt_path) != expected_name:
        raise RunnerError("prompt file is not the slot's prompt variant")
    rendered = protocol_draft.render_prompt(
        ROOT, slot.specification, slot.prompt_condition
    )
    if prompt != rendered:
        raise RunnerError("prompt file differs from exact construction")
    return {
        "protocol_freeze": None,
        "matrix": {
            "path": repo_relative(matrix_path),
            "sha256": sha256_bytes(matrix_bytes),
        },
        "schedule": {
            "path": repo_relative(schedule_path),
            "sha256": sha256_bytes(schedule_bytes),
            "position": slot.position,
        },
        "prompt_bytes": prompt,
        "prompt": {
            "path": expected_name,
            "sha256": sha256_bytes(prompt),
            "bytes": len(prompt),
        },
        "hash_lock_sha256": sha256_file(lock_path),
    }


def check_argv(argv):
    """X-1: refuse permission-bypass flags or a sandbox setting
    that differs from the locked condition, anywhere in the arguments."""
    for token in argv:
        if not isinstance(token, str) or any(t in token for t in FORBIDDEN_TOKENS):
            raise RunnerError("X-1: forbidden permission flag in CLI arguments")
        if token.startswith(FORBIDDEN_PREFIXES):
            raise RunnerError("X-1: forbidden permission flag in CLI arguments")
    argv = list(argv)
    if "exec" in argv[:1]:
        sandbox = [argv[i + 1] for i, t in enumerate(argv[:-1]) if t == "--sandbox"]
        if sandbox != ["workspace-write"]:
            raise RunnerError("X-1: codex sandbox is not workspace-write")
    if "-p" in argv[:1]:
        values = [argv[i + 1] for i, t in enumerate(argv[:-1]) if t == "--settings"]
        try:
            settings = [json.loads(v) for v in values]
        except ValueError:
            settings = []
        if len(settings) != 1 or not (
            isinstance(settings[0], dict)
            and isinstance(settings[0].get("sandbox"), dict)
            and settings[0]["sandbox"].get("enabled") is True
        ):
            raise RunnerError("X-1: claude sandbox.enabled is not true")
        network = settings[0]["sandbox"].get("network")
        if (
            not isinstance(network, dict)
            or network.get("allowedDomains") != CLAUDE_ALLOWED_DOMAINS
        ):
            raise RunnerError(
                "X-1: claude sandbox allowed domains are not the registry"
            )


def expected_invocation():
    """Locked invocation file content except `model_rule` (validated separately)."""
    return {
        "codex-cli": {
            "executable": "codex",
            "argv": list(CODEX_ARGV),
            "settings_json": None,
        },
        "claude-code": {
            "executable": "claude",
            "argv": list(CLAUDE_ARGV),
            "settings_json": CLAUDE_SETTINGS_JSON,
        },
    }


def auxiliary_list_ok(claude):
    """
    auxiliary_ids = BASE_AUXILIARY_IDS, then each ID that a claude-code CAL run
    observed, in `calibration_added_auxiliary_ids` order. The base IDs stay even
    if no CAL run observed them. Each added entry names the observing CAL slot.
    """
    added = claude["calibration_added_auxiliary_ids"]
    if not isinstance(added, list) or not all(
        isinstance(entry, dict)
        and set(entry) == {"id", "slot_id"}
        and is_token(entry["id"])
        and isinstance(entry["slot_id"], str)
        and len(entry["slot_id"]) <= 80
        and CAL_RE.fullmatch(entry["slot_id"])
        for entry in added
    ):
        return False
    expected = [*BASE_AUXILIARY_IDS, *(entry["id"] for entry in added)]
    return (
        claude["auxiliary_ids"] == expected
        and len(set(expected)) == len(expected)
        and claude["primary_id"] not in expected
    )


def validate_model_rule(rule):
    """Shape of the single locked model rule. Raises RunnerError."""
    try:
        codex, claude = rule["codex-cli"], rule["claude-code"]
        ok = (
            set(rule) == {"codex-cli", "claude-code"}
            and set(codex) == {"decision", "locked", "source", "allowed_ids"}
            and type(codex["locked"]) is bool
            and codex["source"] in (None, "server-reported", "request-echo")
            and isinstance(codex["allowed_ids"], list)
            and all(is_token(i) for i in codex["allowed_ids"])
            and set(claude)
            == {
                "decision",
                "locked",
                "primary_id",
                "auxiliary_ids",
                "calibration_added_auxiliary_ids",
                "output_token_dominance",
                "output_tokens_field",
            }
            and type(claude["locked"]) is bool
            and is_token(claude["primary_id"])
            and isinstance(claude["auxiliary_ids"], list)
            and all(is_token(i) for i in claude["auxiliary_ids"])
            and auxiliary_list_ok(claude)
            and claude["output_token_dominance"] in (None, True, False)
            and (
                claude["output_tokens_field"] is None
                or is_token(claude["output_tokens_field"])
            )
        )
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise RunnerError("locked model rule has an invalid shape")
    if codex["locked"] and (codex["source"] is None or len(codex["allowed_ids"]) != 1):
        raise RunnerError("locked codex rule needs a source and one allowed ID")
    if claude["locked"] and (
        claude["output_token_dominance"] is None
        or (claude["output_token_dominance"] and claude["output_tokens_field"] is None)
    ):
        raise RunnerError("locked claude rule needs the output-token decision")


def check_rule_supported(platform, rule):
    """Refuse, before the claim, a locked rule the runner cannot judge."""
    if platform == "codex-cli" and rule["locked"] and rule["source"] != "request-echo":
        raise RunnerError("server-reported codex model source is not implemented")


def load_model_rule():
    """The model rule lives only in the locked invocation file."""
    rule = load_document(INVOCATION_PATH)["model_rule"]
    validate_model_rule(rule)
    return rule


def verify_invocation(platform):
    """Runner constants must be safe and byte-equal to the locked invocation file."""
    argv = CODEX_ARGV if platform == "codex-cli" else CLAUDE_ARGV
    check_argv(argv)
    data = INVOCATION_PATH.read_bytes()
    document = load_document(INVOCATION_PATH)
    fixed = {
        key: value
        for key, value in document.items()
        if key not in ("model_rule", "safety_monitor", "cli_version_pin")
    }
    if json.dumps(fixed, sort_keys=True) != json.dumps(
        expected_invocation(), sort_keys=True
    ):
        raise RunnerError("runner CLI arguments differ from the locked invocation file")
    settings = document[platform]["settings_json"]
    return {
        "file_sha256": sha256_bytes(data),
        "executable": document[platform]["executable"],
        "argv": list(argv),
        "settings_json": settings,
        "settings_sha256": None
        if settings is None
        else sha256_bytes(settings.encode()),
    }


def load_cli_version_pin():
    """Pinned CLI versions; the runner constants must equal the locked file."""
    setting = load_document(INVOCATION_PATH).get("cli_version_pin")
    if not isinstance(setting, dict) or not isinstance(setting.get("decision"), str):
        raise RunnerError("locked CLI version pin has an invalid shape")
    fixed = {k: v for k, v in setting.items() if k != "decision"}
    if fixed != PINNED_CLI_VERSIONS:
        raise RunnerError("runner pinned CLI versions differ from the locked file")
    return setting


def check_pinned_version(platform, version, pin):
    """Refuse before the claim when `--version` is not the pinned version.

    No slot folder or claim.json is made, so the slot is not consumed. The
    operator restores the pinned version and runs the same slot again.
    """
    pinned = pin[platform]
    if version != pinned:
        raise RunnerError(
            f"CLI version is not the pinned {pinned}; slot not claimed. Restore "
            f"{pinned} and run the same slot again (see docs/generation-runner.md)"
        )


def iter_tree(root):
    """All entries below root, sorted by POSIX relative path; links not followed."""
    entries = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            path = Path(current) / name
            entries.append((path.relative_to(root).as_posix(), path))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    return entries


def write_deterministic_tar(root, handle):
    """Uncompressed PAX tar: sorted names, mtime 0, uid/gid 0, normalized modes."""
    with tarfile.open(fileobj=handle, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, path in iter_tree(root):
            info = tarfile.TarInfo(name)
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                info.type = tarfile.SYMTYPE
                info.linkname = os.readlink(path)
                info.mode = 0o777
                tar.addfile(info)
            elif stat.S_ISDIR(mode):
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                tar.addfile(info)
            elif stat.S_ISREG(mode):
                info.size = path.lstat().st_size
                info.mode = 0o755 if mode & stat.S_IXUSR else 0o644
                with open(path, "rb") as source:
                    tar.addfile(info, source)
            else:
                raise RunnerError("special file in tree")


def tree_sha256(root):
    """Tree hash = SHA-256 of the tree's deterministic tar bytes."""
    buffer = io.BytesIO()
    write_deterministic_tar(root, buffer)
    return sha256_bytes(buffer.getvalue())


def snapshot(root, slot_dir):
    """Write source.tar; a partial tar is deleted if writing fails."""
    path = slot_dir / TAR_NAME
    try:
        with open(path, "xb") as handle:
            write_deterministic_tar(root, handle)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {"path": TAR_NAME, "sha256": sha256_file(path), "bytes": path.stat().st_size}


def verify_scaffold():
    lock = load_document(SCAFFOLD_LOCK)
    if lock.get("id") != SCAFFOLD_ID:
        raise RunnerError("scaffold lock names another scaffold")
    files = {
        name: sha256_file(path)
        for name, path in iter_tree(SCAFFOLD_DIR)
        if path.is_file()
    }
    if files != lock.get("files_sha256"):
        raise RunnerError("scaffold files differ from their lock")
    if tree_sha256(SCAFFOLD_DIR) != lock["tree_sha256"]:
        raise RunnerError("scaffold tree hash differs from its lock")
    return {"id": SCAFFOLD_ID, "tree_sha256": lock["tree_sha256"]}


def install_scaffold(work, scaffold):
    if any(work.iterdir()):
        raise RunnerError("work folder is not empty")
    shutil.copytree(SCAFFOLD_DIR, work, symlinks=True, dirs_exist_ok=True)
    if tree_sha256(work) != scaffold["tree_sha256"]:
        raise RunnerError("installed scaffold hash differs from its lock")


# --- runner revision, slot claim and record ---------------------------------


def runner_revision(allow_dirty=False):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(ROOT), *args],
            capture_output=True,
            text=True,
            check=True,
        ).stdout

    sha = git("rev-parse", "HEAD").strip()
    dirty = bool(
        git("status", "--porcelain", "--", ".", ":(exclude)experiments/artifacts")
    )
    if dirty and not allow_dirty:
        raise RunnerError("runner checkout has uncommitted changes")
    return {"git_sha": sha, "git_dirty": dirty}


CLAIM_NAME = "claim.json"
CLAIM_SCHEMA_ID = "is542.slot-claim.v1"
CLAIM_SCHEMA_PATH = ROOT / "schemas/slot-claim.v1.schema.json"
CLAIM_COMMANDS = ("run", "receive-export", "attest")
# Fixed salt for the claim host hash. claim.json never holds the raw machine name;
# dead_claim compares hashes made the same way.
CLAIM_HOST_SALT = "is542.slot-claim.v1.host"


def host_hash(hostname):
    data = (CLAIM_HOST_SALT + hostname).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def runner_host():
    return host_hash(socket.gethostname())


def claim_record(slot_id, command):
    return {
        "schema": CLAIM_SCHEMA_ID,
        "slot_id": slot_id,
        "claimed_at_utc": now(),
        "runner_pid": os.getpid(),
        "runner_host": runner_host(),
        "command": command,
    }


def validate_claim(document):
    schema = json.loads(CLAIM_SCHEMA_PATH.read_text(encoding="utf-8"))
    StrictValidator(schema, format_checker=FORMATS).validate(document)


def claim_slot(output_root, slot_id, command="run"):
    """Exclusive create: a slot that already has a folder is never run again.

    The folder gets claim.json at once (in-progress marker for the harness);
    it stays next to run.json. If claim.json cannot be written, the slot is
    consumed without a record (RecordWriteFailed).
    """
    claim = claim_record(slot_id, command)
    validate_claim(claim)
    output_root = Path(output_root)
    output_root.mkdir(parents=True, exist_ok=True)
    slot_dir = output_root / slot_id
    try:
        slot_dir.mkdir()
    except FileExistsError:
        raise RunnerError("slot already has a result; one attempt per slot") from None
    try:
        with open(slot_dir / CLAIM_NAME, "x", encoding="utf-8") as handle:
            json.dump(claim, handle, indent=2, sort_keys=True)
            handle.write("\n")
    except OSError:
        raise RecordWriteFailed("claim.json could not be written") from None
    return slot_dir


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def dead_claim(output_root, slot_id):
    """claim.json SHA-256 of a slot claimed on this host by a runner that died
    before writing run.json; RunnerError otherwise (the slot stays as it is).

    The conditions are those of the dead claim close decision."""
    slot_dir = Path(output_root) / slot_id
    claim_path = slot_dir / CLAIM_NAME
    if (slot_dir / RECORD_NAME).exists():
        raise RunnerError("slot already has a result; one attempt per slot")
    if claim_path.is_symlink() or not claim_path.is_file():
        raise RunnerError("slot folder has no claim.json; it cannot be attested")
    try:
        claim = load_document(claim_path)
        validate_claim(claim)
    except (ValueError, ValidationError):
        raise RunnerError("claim.json of the slot does not validate") from None
    if claim["slot_id"] != slot_id:
        raise RunnerError("claim.json names another slot")
    if claim["runner_host"] != runner_host():
        raise RunnerError("slot was claimed on another host")
    if pid_alive(claim["runner_pid"]):
        raise ClaimAlive("the claiming runner process is still alive")
    if (slot_dir / ATTESTATION_EVIDENCE_DIR).exists():
        raise RunnerError("slot already has attestation evidence")
    return sha256_file(claim_path), claim


def load_schema():
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def validate_record(record):
    StrictValidator(load_schema(), format_checker=FORMATS).validate(record)
    start = datetime.fromisoformat(record["started_at"].replace("Z", "+00:00"))
    end = datetime.fromisoformat(record["ended_at"].replace("Z", "+00:00"))
    if end < start:
        raise ValueError("ended_at precedes started_at")


def write_record(slot_dir, record):
    """Validate, then create run.json exclusively; a partial file is deleted."""
    validate_record(record)
    path = slot_dir / RECORD_NAME
    data = json.dumps(record, indent=2, sort_keys=True) + "\n"
    with open(path, "x", encoding="utf-8") as handle:
        try:
            handle.write(data)
            handle.flush()
        except BaseException:
            handle.close()
            path.unlink(missing_ok=True)
            raise


def disposition_for(reasons):
    """Runner-side disposition code for model failures, else null (pending)."""
    for reason in ("generation-scope-broken", "model-mismatch", "model-missing"):
        if reason in reasons:
            return DISPOSITIONS[reason]
    return None


def finish_record(record, reasons):
    record["status"] = "failed" if reasons else "succeeded"
    record["failure_reasons"] = reasons
    record["disposition_code"] = disposition_for(reasons)


def base_record(slot, inputs, runner):
    return {
        "schema_version": "1",
        "record_type": "generation-run",
        "namespace": slot.namespace,
        "slot_id": slot.slot_id,
        "platform": slot.platform,
        "specification": slot.specification,
        "prompt_condition": slot.prompt_condition,
        "replicate": slot.replicate,
        "matrix": inputs["matrix"],
        "schedule": inputs["schedule"],
        "prompt": inputs["prompt"],
        "hash_lock_sha256": inputs["hash_lock_sha256"],
        "protocol_freeze": inputs["protocol_freeze"],
        "timeout_seconds": TIMEOUT_SECONDS,
        "runner": runner,
        # Testbed & Harness proposal v1: the harness classifier fills this
        # after S2/S3 observation. The runner never writes entries.
        "external_dependencies": [],
        # Local runs only.
        "safety_monitor": None,
        "safety_stop": None,
        # Operator attestation; null for every other record.
        "attestation": None,
    }


# --- isolated local execution ------------------------------------------------


def prepare_session_root(session_root):
    """Refuse instruction-file ancestors and leftover sessions (possible auth copies)."""
    session_root = Path(session_root)
    session_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    session_root = session_root.resolve()
    for folder in (session_root, *session_root.parents):
        for name in INSTRUCTION_NAMES:
            if (folder / name).exists():
                raise RunnerError(
                    "session folder has an agent instruction file in an ancestor"
                )
    leftovers = sorted(session_root.glob(SESSION_PREFIX + "*"))
    if leftovers:
        auth = any(
            path.name == "auth.json"
            for folder in leftovers
            for path in folder.rglob("*")
        )
        note = "; an auth.json copy remains" if auth else ""
        print(
            f"WARNING: {len(leftovers)} leftover session folder(s) in the runner "
            f"session root{note}. Inspect and remove them before another run.",
            file=sys.stderr,
        )
        raise RunnerError("leftover session folder from an earlier run")
    return session_root


def copy_auth(source, codex_home):
    """Copy only auth.json into the empty CODEX_HOME, created with mode 0600."""
    data = Path(source).read_bytes()
    target = codex_home / "auth.json"
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.chmod(target, 0o600)
    return target


def env_names(is_codex):
    names = ["HOME", "LANG", "PATH", "TERM", "TMPDIR"]
    names += [name for name in ("USER", "LOGNAME") if name in os.environ]
    return sorted(names + (["CODEX_HOME"] if is_codex else []))


def build_env(path_dirs, home, tmpdir, codex_home=None):
    """Allowlisted environment. Nothing else from the caller's environment passes."""
    env = {
        "PATH": os.pathsep.join(path_dirs),
        "HOME": str(home),
        "TMPDIR": str(tmpdir),
        "LANG": "en_US.UTF-8",
        "TERM": "dumb",
    }
    for name in ("USER", "LOGNAME"):
        if name in os.environ:
            env[name] = os.environ[name]
    if codex_home is not None:
        env["CODEX_HOME"] = str(codex_home)
    return env


def search_dirs(executable, search_path):
    """Minimal PATH: CLI dir, node dir (if found), /usr/bin, /bin."""
    dirs = [str(Path(executable).parent)]
    node = shutil.which("node", path=search_path)
    if node and str(Path(node).parent) not in dirs:
        dirs.append(str(Path(node).parent))
    for fixed in ("/usr/bin", "/bin"):
        if fixed not in dirs:
            dirs.append(fixed)
    return dirs


def kill_group(process):
    """SIGTERM the group, wait briefly, then SIGKILL any remaining members."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            return
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass


def close_pipes(process):
    for pipe in (process.stdin, process.stdout, process.stderr):
        try:
            if pipe is not None:
                pipe.close()
        except OSError:
            pass


def collect_after_kill(process):
    """Read what is left on the pipes after a group kill, for at most 5 s.

    Returns (stdout, stderr, complete). If a process outside the group still
    holds the pipes, keep what was read, close them and stop waiting.
    """
    try:
        stdout, stderr = process.communicate(timeout=KILL_GRACE_SECONDS)
        return stdout or b"", stderr or b"", True
    except subprocess.TimeoutExpired as exc:
        close_pipes(process)
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        return exc.stdout or b"", exc.stderr or b"", False
    except (OSError, ValueError):
        close_pipes(process)
        return b"", b"", False


# --- X-2 scope monitor ------------------

# Trigger list (a change stops the generation): the repository work tree
# (without .git and this slot's folder) and these real-HOME paths. Folders in
# TRIGGER_HOME_FOLDERS also have their direct entries compared. HOME paths are
# lstat only: never opened or hashed.
TRIGGER_HOME = (
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".gitconfig",
    ".npmrc",
)
TRIGGER_HOME_FOLDERS = (".ssh", "Library/LaunchAgents")
# Record list (a change is recorded, the generation continues): the other
# top-level HOME entries, the direct entries of .config, and these exact
# credential paths. lstat only; RECORD_STAT_ONLY folders are never listed.
RECORD_HOME_FOLDERS = (".config",)
RECORD_STAT_ONLY = (
    ".codex",
    ".codex/auth.json",
    "Library/Keychains",
    "Library/Keychains/login.keychain-db",
)
# The CLI's own state (excluded from X-2 and from the watch).
EXCLUDED_HOME = (".claude", ".claude.json", ".claude.json.backup")
REPO_EXCLUDED = (".git",)
MONITOR_POLL_SECONDS = 2
STATIC_CHECK_SECONDS = 60
MAX_TRIGGER_EVENTS = 50
MAX_RECORD_EVENTS = 100
# One event per path. Real triggers, trigger-list ctime-only changes, noisy
# record-list paths and the four credential paths each have their own room.
EVENT_CAPS = {
    "trigger": MAX_TRIGGER_EVENTS,
    "ctime": MAX_TRIGGER_EVENTS,
    "record": MAX_RECORD_EVENTS,
    "credential": len(RECORD_STAT_ONLY),
}
MAX_MONITOR_GAPS = 20
EVENT_PATH_RE = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
# Written in place of host name pieces in monitor record paths. It matches
# EVENT_PATH_RE (and the schema repoPath), so no schema change is needed. A
# file whose real name holds this text cannot be told apart from it.
HOST_MARK = "HOST-REDACTED"
# Shorter host name pieces are not replaced (too many false matches).
HOST_PIECE_MIN = 4
# Repository work tree watched for X-2 (tests point it at a fake tree).
MONITOR_REPO_ROOT = ROOT
# Pause between the two pre-claim reads (tests inject a short one).
STATIC_CHECK_SLEEP = time.sleep


def expected_safety_monitor():
    """Locked invocation file `safety_monitor` content except `decision`."""
    return {
        "poll_seconds": MONITOR_POLL_SECONDS,
        "static_check_seconds": STATIC_CHECK_SECONDS,
        "trigger_home": list(TRIGGER_HOME),
        "trigger_home_folders": list(TRIGGER_HOME_FOLDERS),
        "record_home_folders": list(RECORD_HOME_FOLDERS),
        "record_stat_only": list(RECORD_STAT_ONLY),
        "excluded_home": list(EXCLUDED_HOME),
        "repository_excluded": list(REPO_EXCLUDED),
    }


def load_safety_monitor():
    """The X-2 lists in the runner must equal the locked invocation file."""
    setting = load_document(INVOCATION_PATH).get("safety_monitor")
    if not isinstance(setting, dict) or not isinstance(setting.get("decision"), str):
        raise RunnerError("locked safety monitor setting has an invalid shape")
    fixed = {k: v for k, v in setting.items() if k != "decision"}
    if fixed != expected_safety_monitor():
        raise RunnerError("runner safety monitor lists differ from the locked file")
    return setting


def stat_value(path):
    """lstat metadata of one path, or None if it does not exist."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    kind = "f"
    if stat.S_ISDIR(st.st_mode):
        kind = "d"
    elif stat.S_ISLNK(st.st_mode):
        kind = "l"
    elif not stat.S_ISREG(st.st_mode):
        kind = "o"
    return {
        "type": kind,
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "ctime_ns": st.st_ctime_ns,
        "inode": st.st_ino,
    }


def changed(before, after):
    """created / deleted / modified / ctime-only / None (no change)."""
    if before == after:
        return None
    if before is None:
        return "created"
    if after is None:
        return "deleted"
    keys = ("type", "size", "mtime_ns", "inode")
    if all(before[k] == after[k] for k in keys):
        return "ctime-only"
    return "modified"


class ScopeMonitor:
    """Metadata watch for writes outside the session folder (X-2).

    Only lstat values are compared. Contents are never printed. A changed
    repository file is hashed (SHA-256); HOME paths are never opened, and the
    RECORD_STAT_ONLY folders are never listed (enforced in _guard). A stat
    error or loop exception is not a trigger: it opens a gap in `gaps`, and
    watching goes on at the next poll.
    """

    def __init__(self, repo_root, home, slot_dir, poll_seconds):
        self.repo_root = Path(repo_root).resolve()
        self.home = Path(home).absolute()
        self.slot_dir = Path(slot_dir).absolute()
        self.poll_seconds = poll_seconds
        self.protected = tuple(self.home / name for name in RECORD_STAT_ONLY)
        self.events = []
        self.gaps = []
        self.seen = set()
        self.stopped = False
        self.baseline = None
        self.triggered = False
        # Start time of the last poll (or baseline) that read every path.
        self.last_poll_at = None
        self.dropped = dict.fromkeys(EVENT_CAPS, 0)
        self.counts = dict.fromkeys(EVENT_CAPS, 0)
        self.dropped_keys = set()
        # Paths already counted in dropped_events (O(1) lookup).
        self.dropped_paths = set()
        self.by_key = {}
        # The first trigger, kept outside the capped event list.
        self.first_trigger = None

    def _guard(self, path):
        path = Path(path).absolute()
        for protected in self.protected:
            if path == protected or protected in path.parents:
                raise RunnerError("monitor tried to read a stat-only path")

    def _list(self, folder):
        self._guard(folder)
        try:
            with os.scandir(folder) as entries:
                return sorted(entry.name for entry in entries)
        except (FileNotFoundError, NotADirectoryError):
            return []

    def _repo(self, snap):
        slot = self.slot_dir.resolve() if self.slot_dir.exists() else self.slot_dir
        for current, dirnames, filenames in os.walk(self.repo_root, onerror=_raise):
            here = Path(current)
            dirnames[:] = sorted(
                d
                for d in dirnames
                if not (here == self.repo_root and d in REPO_EXCLUDED)
                and (here / d).absolute() != self.slot_dir
                and (here / d).resolve() != slot
            )
            for name in [*dirnames, *filenames]:
                if here == self.repo_root and name in REPO_EXCLUDED:
                    continue
                path = here / name
                rel = path.relative_to(self.repo_root).as_posix()
                snap[("trigger", "repository", rel)] = stat_value(path)

    def trigger_snapshot(self):
        snap = {}
        self._repo(snap)
        for name in TRIGGER_HOME:
            snap[("trigger", "home", name)] = stat_value(self.home / name)
        for name in TRIGGER_HOME_FOLDERS:
            folder = self.home / name
            value = stat_value(folder)
            snap[("trigger", "home", name)] = value
            if value is not None and value["type"] == "d":
                for child in self._list(folder):
                    snap[("trigger", "home", f"{name}/{child}")] = stat_value(
                        folder / child
                    )
        return snap

    def record_snapshot(self):
        snap = {}
        # Top-level names already watched elsewhere. Only single-part names:
        # `Library` itself stays on the record list (its LaunchAgents and
        # Keychains children are watched separately).
        skip = {*TRIGGER_HOME, *(n for n in TRIGGER_HOME_FOLDERS if "/" not in n)}
        skip |= {*EXCLUDED_HOME, *RECORD_HOME_FOLDERS}
        skip |= {n for n in RECORD_STAT_ONLY if "/" not in n}
        for name in self._list(self.home):
            if name not in skip:
                snap[("record", "home", name)] = stat_value(self.home / name)
        for name in RECORD_HOME_FOLDERS:
            folder = self.home / name
            value = stat_value(folder)
            snap[("record", "home", name)] = value
            if value is not None and value["type"] == "d":
                for child in self._list(folder):
                    snap[("record", "home", f"{name}/{child}")] = stat_value(
                        folder / child
                    )
        for name, path in zip(RECORD_STAT_ONLY, self.protected, strict=True):
            snap[("record", "home", name)] = stat_value(path)
        return snap

    def snapshot(self):
        return {**self.trigger_snapshot(), **self.record_snapshot()}

    def _gap(self, failed):
        if failed and (not self.gaps or self.gaps[-1]["ended_at"] is not None):
            if len(self.gaps) < MAX_MONITOR_GAPS:
                self.gaps.append({"started_at": now(), "ended_at": None})
        elif not failed and self.gaps and self.gaps[-1]["ended_at"] is None:
            self.gaps[-1]["ended_at"] = now()

    def start(self):
        try:
            started = now()
            self.baseline = self.snapshot()
            self.last_poll_at = started
            self._gap(False)
        except Exception:
            self._gap(True)

    def check(self, during_run=True):
        """Record new changes. True if a trigger-list path changed (X-2)."""
        try:
            if self.baseline is None:
                self.start()
                return False
            found = self._check(during_run)
            self._gap(False)
            return found
        except Exception:
            self._gap(True)
            return False

    def _hash(self, scope, rel):
        if scope != "repository":
            return None
        path = self.repo_root / rel
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                return sha256_file(path)
        except OSError:
            pass
        return None

    def _bucket(self, key, fires):
        """Event-cap bucket. Credential paths and real triggers never compete
        with ctime-only or noisy record-list paths for room."""
        listed, _scope, rel = key
        if listed == "trigger":
            return "trigger" if fires else "ctime"
        return "credential" if rel in RECORD_STAT_ONLY else "record"

    def _check(self, during_run):
        """One event per path (list, scope, path), updated on later changes.

        `change`, `detected_at` and `last_unchanged_at` describe the decisive
        observation: for a trigger-list path its first change other than
        ctime, otherwise its first change. `after`, `sha256`,
        `last_detected_at` and `observations` follow the latest value.
        """
        started = now()
        current = self.snapshot()
        trigger = False
        for key in sorted(set(self.baseline) | set(current)):
            before, after = self.baseline.get(key), current.get(key)
            change = changed(before, after)
            if change is None:
                continue
            listed, scope, rel = key
            value = json.dumps(after, sort_keys=True)
            fires = listed == "trigger" and change != "ctime-only"
            event = self.by_key.get(key)
            if event is not None:
                if event["_value"] == value:
                    continue
                event["_value"] = value
                event.update(
                    after=after,
                    sha256=None if after is None else self._hash(scope, rel),
                    last_detected_at=now(),
                    observations=event["observations"] + 1,
                )
                if fires and not event["triggers"]:
                    event.update(
                        change=change,
                        triggers=True,
                        detected_at=now(),
                        last_unchanged_at=self.last_poll_at,
                        during_run=during_run,
                    )
                    self._fire(event)
                    trigger = True
                continue
            if (key, value) in self.dropped_keys:
                continue
            if fires:
                self._fire_first(scope, rel, during_run)
                trigger = True
            bucket = self._bucket(key, fires)
            if self.counts[bucket] >= EVENT_CAPS[bucket]:
                # Not stored, but counted once per path, so a reader can
                # tell a full list from a truncated one (X-2c).
                if key not in self.dropped_paths:
                    self.dropped_paths.add(key)
                    self.dropped[bucket] += 1
                self.dropped_keys.add((key, value))
                continue
            stamp = now()
            event = {
                "list": listed,
                "scope": scope,
                "path": rel
                if EVENT_PATH_RE.fullmatch(rel) and len(rel) <= 200
                else None,
                "change": change,
                "before": before,
                "after": after,
                "sha256": None if after is None else self._hash(scope, rel),
                "detected_at": stamp,
                # The path still had its previous value when the last
                # successful poll started (X-2b correction record).
                "last_unchanged_at": self.last_poll_at,
                "last_detected_at": stamp,
                "observations": 1,
                "during_run": during_run,
                "triggers": fires,
                "_value": value,
            }
            self.by_key[key] = event
            self.counts[bucket] += 1
            self.events.append(event)
            if fires:
                self._fire(event)
        self.triggered = self.triggered or trigger
        self.last_poll_at = started
        return trigger

    def _fire_first(self, scope, rel, during_run):
        # Set before first_trigger, so a signal between the two can never
        # leave a first_trigger without the trigger reasons (review N1).
        self.triggered = True
        if self.first_trigger is None:
            self.first_trigger = {
                "scope": scope,
                "path": rel
                if EVENT_PATH_RE.fullmatch(rel) and len(rel) <= 200
                else None,
                "detected_at": now(),
                "last_unchanged_at": self.last_poll_at,
                "during_run": during_run,
            }

    def _fire(self, event):
        self._fire_first(event["scope"], event["path"] or "", event["during_run"])

    def static_check(self, seconds, sleep):
        """Read the trigger list twice, `seconds` apart (X-2 rule 4).

        Returns the read times and the SHA-256 of each read's canonical JSON
        (lstat values only). A change other than ctime is a RunnerError.
        """
        try:
            first_at = now()
            first = self.trigger_snapshot()
            sleep(seconds)
            second_at = now()
            second = self.trigger_snapshot()
        except Exception:
            raise RunnerError(
                "X-2 static check could not read the trigger list"
            ) from None
        for key in set(first) | set(second):
            if changed(first.get(key), second.get(key)) not in (None, "ctime-only"):
                raise RunnerError(
                    "X-2 static check: a trigger-list path changed before the claim"
                )
        return {
            "first_read_at": first_at,
            "second_read_at": second_at,
            "interval_seconds": seconds,
            "first_sha256": snapshot_digest(first),
            "second_sha256": snapshot_digest(second),
            "entries": len(second),
        }

    def summary(self):
        """The record form. Host name pieces in paths are replaced here, after
        every decision and just before writing (the monitor keeps raw paths).
        """
        pieces = host_pieces()

        def written(item):
            item = {k: v for k, v in item.items() if not k.startswith("_")}
            item["path"] = redact_host(item["path"], pieces)
            return item

        first = self.first_trigger
        return {
            "poll_seconds": self.poll_seconds,
            "last_poll_at": self.last_poll_at,
            "dropped_events": dict(self.dropped),
            "truncated": any(self.dropped.values()),
            "first_trigger": None if first is None else written(first),
            "stopped": self.stopped,
            "gaps": list(self.gaps),
            "events": [written(event) for event in self.events],
        }


def host_pieces():
    """socket.gethostname() and its short name (before the first '.').
    Longest first; pieces of 3 characters or less are left out (false matches)."""
    full = socket.gethostname() or ""
    pieces = {full, full.split(".", 1)[0]}
    return sorted(
        (p for p in pieces if len(p) >= HOST_PIECE_MIN), key=len, reverse=True
    )


def redact_host(path, pieces):
    """Record path with host name pieces (any case) replaced by HOST_MARK.

    Only the written string changes; every decision used the raw path. None
    stays None, and a result longer than the 200-character limit is None.
    """
    if path is None or not pieces:
        return path
    pattern = re.compile("|".join(re.escape(p) for p in pieces), re.IGNORECASE)
    redacted = pattern.sub(HOST_MARK, path)
    return redacted if len(redacted) <= 200 else None


def _raise(error):
    raise error


def snapshot_digest(snap):
    """SHA-256 of a snapshot as canonical JSON (keys and lstat values only)."""
    items = sorted(["/".join(key), value] for key, value in snap.items())
    return sha256_bytes(json.dumps(items, sort_keys=True).encode())


def run_bounded(argv, stdin_bytes, cwd, env, timeout_seconds, guard=None, monitor=None):
    """Run once in a new process group; kill the whole group on timeout.

    Returns (exit code, stdout, stderr, timed out, output complete, safety
    stopped). On an exception, the output read so far is attached to it as
    `partial_output` = (stdout, stderr, complete).

    With a SignalGuard, only the first handled signal raises (see SignalGuard).
    Popen runs disarmed, so a signal cannot leave an unrecorded child. A
    SignalInterrupt from anywhere after that, including from inside the
    timeout, error or safety kill, reaches the outer handler, which (re)runs
    the full SIGTERM, wait, SIGKILL sequence; no later signal can raise there.

    With a ScopeMonitor, the wait is split into poll intervals in this thread
    (no second thread). In `stop` mode an X-2 change ends the run through the
    same group kill and the normal record path.
    """
    guard = guard or NoGuard()
    guard.disarm()
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    complete = True
    stdout = stderr = None
    timed_out = safety_stopped = False
    deadline = time.monotonic() + timeout_seconds
    try:
        try:
            guard.arm()
            pending_input = stdin_bytes
            while True:
                remaining = deadline - time.monotonic()
                wait = (
                    remaining
                    if monitor is None
                    else min(remaining, monitor.poll_seconds)
                )
                try:
                    stdout, stderr = process.communicate(
                        pending_input, timeout=max(wait, 0)
                    )
                    break
                except subprocess.TimeoutExpired:
                    pending_input = None  # communicate() keeps the input
                    if time.monotonic() >= deadline:
                        timed_out = True
                    elif monitor is not None and monitor.check():
                        safety_stopped = True
                    if timed_out or safety_stopped:
                        if safety_stopped:
                            monitor.stopped = True
                        kill_group(process)
                        stdout, stderr, complete = collect_after_kill(process)
                        break
        except Exception as exc:
            kill_group(process)
            exc.partial_output = collect_after_kill(process)
            raise
        # Also end group members that outlived a normally exiting leader.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    except SignalInterrupt as exc:
        kill_group(process)
        if stdout is None:
            exc.partial_output = collect_after_kill(process)
        else:  # the output was read before the signal
            exc.partial_output = (stdout, stderr, complete)
        raise
    return process.returncode, stdout, stderr, timed_out, complete, safety_stopped


def read_version_output(argv, env, cwd):
    """Run a `--version` call in its own process group; stdout or None.

    None if the call cannot start, exits non-zero, runs past
    VERSION_TIMEOUT_SECONDS or writes more than VERSION_OUTPUT_LIMIT bytes
    (stdout and stderr together). The process group is ended as in
    run_bounded: kill_group if the call did not end by itself, else SIGKILL to
    the members that outlived it.
    """
    try:
        process = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError:
        return None
    deadline = time.monotonic() + VERSION_TIMEOUT_SECONDS
    stdout = bytearray()
    total = 0
    ok = exited = False
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stdout, selectors.EVENT_READ)
        selector.register(process.stderr, selectors.EVENT_READ)
        while selector.get_map() and total <= VERSION_OUTPUT_LIMIT:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            for key, _ in selector.select(remaining):
                data = os.read(key.fd, 65536)
                if not data:
                    selector.unregister(key.fileobj)
                    continue
                total += len(data)
                if key.fileobj is process.stdout:
                    stdout += data
        if not selector.get_map() and total <= VERSION_OUTPUT_LIMIT:
            process.wait(timeout=max(deadline - time.monotonic(), 0))
            exited = True
            ok = process.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    finally:
        selector.close()
        if exited:
            # As run_bounded: end group members that outlived the leader.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        else:
            kill_group(process)
        close_pipes(process)
        try:
            process.wait(timeout=KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
    return bytes(stdout) if ok else None


def cli_version(executable, env, cwd):
    """First token with a digit in `--version` stdout, or "not-captured"."""
    out = read_version_output([executable, "--version"], env, cwd)
    if out is None:
        return "not-captured"
    text = out.decode("utf-8", "replace")
    tokens = [token for token in text.split() if re.search(r"\d", token)]
    if tokens and is_token(tokens[0]):
        return tokens[0]
    return "not-captured"


def probe_version(executable, search_path, session_root, is_codex):
    """`--version` before the slot is claimed, with empty HOME/CODEX_HOME, no auth."""
    probe = Path(tempfile.mkdtemp(prefix="version-probe-", dir=session_root))
    try:
        home = probe / "home"
        home.mkdir()
        codex_home = None
        if is_codex:
            codex_home = probe / "codex-home"
            codex_home.mkdir(mode=0o700)
        env = build_env(search_dirs(executable, search_path), home, probe, codex_home)
        return cli_version(executable, env, probe)
    finally:
        shutil.rmtree(probe, ignore_errors=True)


def partner_slot_id(slot):
    other = (
        "functional"
        if slot.prompt_condition == "security-explicit"
        else ("security-explicit")
    )
    return f"STUDY-{slot.platform}-{slot.specification}-{other}-R{slot.replicate}"


def check_block_version(slot, version, output_root):
    """Stop on a CLI version change within a paired block (comparability review)."""
    if slot.namespace != "study":
        return
    if version == "not-captured":
        raise RunnerError("CLI version not captured; STUDY slots need it")
    partner = Path(output_root) / partner_slot_id(slot) / RECORD_NAME
    if partner.is_file():
        previous = load_document(partner).get("cli") or {}
        if previous.get("version") != version:
            raise RunnerError(
                "CLI version changed within the paired block; stop for review"
            )


def codex_banner_version(stderr):
    """Version in the first stderr line `OpenAI Codex v<version>`, or "not-captured"."""
    first = (stderr or b"").split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    match = CODEX_BANNER_RE.fullmatch(first)
    if match and is_token(match.group(1)):
        return match.group(1)
    return "not-captured"


def version_after_run(
    slot_id, executable, search_path, session_root, is_codex, pinned, output
):
    """`--version` again after the slot, with the same executable (rule 4).

    Codex: the first stderr line of the run must also name `pinned`
    (`stderr_version` is null if it does not or the CLI was never started).
    Returns the cli-version-after.json document; `matches` false stops the
    sequence after run.json is written.
    """
    try:
        after = probe_version(executable, search_path, session_root, is_codex)
    except Exception:
        after = "not-captured"
    matches = after == pinned
    stderr_version = None
    if is_codex and output is not None:
        banner = codex_banner_version(output[1])
        matches = matches and banner == pinned
        stderr_version = None if banner == "not-captured" else banner
    return {
        "schema": VERSION_AFTER_SCHEMA_ID,
        "slot_id": slot_id,
        "checked_at_utc": now(),
        "pinned": pinned,
        "observed": None if after == "not-captured" else after,
        "stderr_version": stderr_version,
        "matches": matches,
    }


def write_version_after(slot_dir, document):
    """Validate, then create cli-version-after.json exclusively. False on failure.

    The file is never part of run.json or source.tar; a failure here leaves
    run.json as it is.
    """
    path = slot_dir / VERSION_AFTER_NAME
    try:
        schema = json.loads(VERSION_AFTER_SCHEMA_PATH.read_text(encoding="utf-8"))
        StrictValidator(schema, format_checker=FORMATS).validate(document)
        data = json.dumps(document, indent=2, sort_keys=True) + "\n"
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(data)
        return True
    except FileExistsError:
        return False
    except (OSError, ValidationError, ValueError):
        path.unlink(missing_ok=True)
        return False


# --- version stop gate and its release -----------


def read_plain_file(path, limit=None):
    """Bytes of a regular file that is not a symlink; OSError otherwise."""
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise OSError("not a regular file")
    data = path.read_bytes()
    if limit is not None and len(data) > limit:
        raise OSError("file too large")
    return data


def load_valid(data, schema_path, slot_id):
    """Parsed document if `data` validates and names `slot_id`; None otherwise."""
    try:
        document = json.loads(data.decode("utf-8"))
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        StrictValidator(schema, format_checker=FORMATS).validate(document)
    except (ValueError, ValidationError):
        return None
    if document["slot_id"] != slot_id:
        return None
    return document


def run_record_cli(slot_dir):
    """`cli` of run.json in the folder, or None if absent, unreadable or null."""
    try:
        record = json.loads(read_plain_file(Path(slot_dir) / RECORD_NAME))
    except (OSError, ValueError):
        return None
    cli = record.get("cli") if isinstance(record, dict) else None
    return cli if isinstance(cli, dict) else None


def after_mismatch(document, slot_dir):
    """True unless the values in a valid after file really match (rule 4).

    `matches` is not trusted alone: `observed` must equal `pinned`, a
    `stderr_version` must too (always for Codex), and `pinned` must equal the
    version in run.json when run.json names one.
    """
    pinned = document["pinned"]
    stderr_version = document["stderr_version"]
    if not document["matches"] or document["observed"] != pinned:
        return True
    if stderr_version is not None and stderr_version != pinned:
        return True
    cli = run_record_cli(slot_dir)
    if cli is None:
        codex = "codex" in Path(slot_dir).name.lower()
    else:
        codex = cli.get("name") == "codex"
        if cli.get("version") != pinned:
            return True
    return codex and stderr_version != pinned


def version_stop_basis(slot_dir):
    """What stops the schedule in one slot folder.

    None: nothing. ("in-progress", None): a pending CLI version check, no
    run.json and the claiming process still alive on this host. Otherwise
    (basis, bytes): basis "cli-version-after" when that file exists and does
    not match, cannot be read (bytes None) or does not validate;
    "pending-marker" when cli-version-check.pending is left and run.json exists
    or the claim is not alive. Folders from runners before the marker have none.
    """
    slot_dir = Path(slot_dir)
    after = slot_dir / VERSION_AFTER_NAME
    if after.is_symlink() or after.exists():
        try:
            data = read_plain_file(after, VERSION_OUTPUT_LIMIT)
        except OSError:
            return "cli-version-after", None
        document = load_valid(data, VERSION_AFTER_SCHEMA_PATH, slot_dir.name)
        if document is None or after_mismatch(document, slot_dir):
            return "cli-version-after", data
    marker = slot_dir / VERSION_PENDING_NAME
    if not marker.is_symlink() and not marker.exists():
        return None
    if not (slot_dir / RECORD_NAME).exists():
        try:
            dead_claim(slot_dir.parent, slot_dir.name)
        except ClaimAlive:
            return "in-progress", None
        except RunnerError:
            pass
    try:
        return "pending-marker", read_plain_file(marker, 4096)
    except OSError:
        return "pending-marker", None


RELEASE_BASIS_FIELDS = {
    "cli-version-after": "cli_version_after_sha256",
    "pending-marker": "pending_marker_sha256",
}


def version_stop_released(slot_dir, basis, data):
    """True if a valid release file cites the current bytes of the basis file."""
    if data is None:
        return False
    try:
        raw = read_plain_file(Path(slot_dir) / VERSION_RELEASE_NAME, 64 * 1024)
    except OSError:
        return False
    document = load_valid(raw, VERSION_RELEASE_SCHEMA_PATH, Path(slot_dir).name)
    if document is None:
        return False
    return document[RELEASE_BASIS_FIELDS[basis]] == sha256_bytes(data)


def slot_name(entry):
    return entry.name if SLOT_ID_RE.fullmatch(entry.name) else "a folder"


def check_version_stops(output_root):
    """Refuse the next slot while any slot folder has an unreleased version stop.

    Runs before any version check, static check or claim, so a refusal leaves
    no folder. `attest` does not call it: it closes a slot that already exists.
    A slot still running (live claim, pending check) is refused too: slots run
    one at a time.
    """
    root = Path(output_root)
    if not root.is_dir():
        return
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        state = version_stop_basis(entry)
        if state is None:
            continue
        basis, data = state
        if basis == "in-progress":
            raise RunnerError(
                f"{slot_name(entry)} is still running (its CLI version check is "
                "pending); run one slot at a time"
            )
        if not version_stop_released(entry, basis, data):
            raise RunnerError(
                f"{slot_name(entry)} has a CLI version stop that is not released; "
                "no next slot starts until the lead runs release-version-stop "
                "after Jun's decision"
            )


def release_version_stop(slot_id, *, released_by, reason_file, output_root=None):
    """Write version-stop-release.json once in a stopped slot's folder.

    No other file is changed or removed. Refused if the slot has no stop, is
    still running, or is already released. The file cites the SHA-256 of the
    file that stops the slot: cli-version-after.json or the pending marker.
    """
    output_root = DEFAULT_OUTPUT_ROOT if output_root is None else output_root
    if not isinstance(slot_id, str) or not SLOT_ID_RE.fullmatch(slot_id):
        raise RunnerError("slot id is not a STUDY-* or CAL-* id")
    if not is_token(released_by):
        raise RunnerError("released-by must be a public token")
    try:
        reason = read_plain_file(reason_file, 4 * RELEASE_REASON_LIMIT)
        reason = reason.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise RunnerError("reason file could not be read as UTF-8 text") from None
    if not reason.strip() or len(reason) > RELEASE_REASON_LIMIT:
        raise RunnerError(
            f"reason must be non-empty and at most {RELEASE_REASON_LIMIT} characters"
        )
    slot_dir = Path(output_root) / slot_id
    if slot_dir.is_symlink() or not slot_dir.is_dir():
        raise RunnerError("slot has no folder")
    state = version_stop_basis(slot_dir)
    if state is None:
        raise RunnerError("slot has no CLI version stop to release")
    basis, data = state
    if basis == "in-progress":
        raise RunnerError("slot is still running; its CLI version check is pending")
    if data is None:
        name = (
            VERSION_AFTER_NAME
            if basis == "cli-version-after"
            else (VERSION_PENDING_NAME)
        )
        raise RunnerError(f"{name} of the slot cannot be read")
    document = {
        "schema": VERSION_RELEASE_SCHEMA_ID,
        "slot_id": slot_id,
        "released_at_utc": now(),
        "released_by": released_by,
        "reason": reason,
        "cli_version_after_sha256": None,
        "pending_marker_sha256": None,
    }
    document[RELEASE_BASIS_FIELDS[basis]] = sha256_bytes(data)
    schema = json.loads(VERSION_RELEASE_SCHEMA_PATH.read_text(encoding="utf-8"))
    StrictValidator(schema, format_checker=FORMATS).validate(document)
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    path = slot_dir / VERSION_RELEASE_NAME
    try:
        handle = open(path, "x", encoding="utf-8")
    except FileExistsError:
        raise RunnerError("slot already has a release file") from None
    try:
        with handle:
            handle.write(text)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    return document


# --- response model judgement (single place; rule from the locked file) ------


def codex_models(stderr):
    """`model:` values from the first `--------` header block of stderr only."""
    lines = stderr.decode("utf-8", "replace").splitlines()
    try:
        start = lines.index(CODEX_HEADER_RULE)
        end = lines.index(CODEX_HEADER_RULE, start + 1)
    except ValueError:
        return []
    models = []
    for line in lines[start + 1 : end]:
        key, sep, value = line.partition(": ")
        if sep and key == "model":
            models.append(value.strip())
    return models


NO_JSON = object()


def claude_output(stdout):
    """The parsed JSON document on stdout, or NO_JSON if stdout is not JSON."""
    try:
        return json.loads(stdout.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return NO_JSON


def claude_reported_error(document):
    """Non-success result object, or JSON that is not one result object.

    JSON that is not an object (an array such as a message list, or `null`) is
    treated as a CLI-reported error. PROVISIONAL: the real output shape is
    confirmed in calibration. No JSON at all (timeout, crash) is not a
    CLI-reported error.
    """
    if document is NO_JSON:
        return False
    if not isinstance(document, dict):
        return True
    return document.get("is_error") is not False or document.get("subtype") != "success"


def observation(value=None, reason="not-captured"):
    """One value in the closed provenance `observation` form (schema v1)."""
    if value is not None:
        return {"state": "exposed", "value": value}
    return {"state": "unavailable", "reason": reason}


def local_model(is_codex, rule):
    """Model block of a local record before any output is judged.
    `provenance` holds `model.identifier` and `model.version` in the only two forms
    the closed provenance schema allows; the source wording stays in
    `response_source` of this run record.
    """
    locked = rule["locked"]
    # Neither CLI exposes a model snapshot or version: `not-exposed` once the rule is
    # locked, `not-captured` before.
    version = observation(reason="not-exposed" if locked else "not-captured")
    if is_codex:
        # The selected ID is recorded, not inferred. A server version is not
        # exposed once calibration confirmed it (locked request-echo rule).
        identifier = observation(CODEX_MODEL)
        source = (
            "request-echo, server response not exposed" if locked else "request-echo"
        )
    else:
        identifier = observation()
        source = "server-reported"
    return {
        "pinnable": True,
        "requested": CODEX_MODEL if is_codex else CLAUDE_MODEL,
        "response": [],
        "primary": None,
        "auxiliary": [],
        "top_level_model": None,
        "response_source": source,
        "rule_state": "locked" if locked else "calibration-strict",
        "provenance": {"identifier": identifier, "version": version},
    }


def judge_codex(stderr, rule):
    """Only the header echo is implemented as a source.
    check_rule_supported has refused other locked sources before the claim.
    """
    models = codex_models(stderr)
    model = local_model(True, rule)
    model["response"] = sorted({m for m in models if is_token(m)})
    allowed = rule["allowed_ids"] if rule["locked"] else [CODEX_MODEL]
    if not models:
        return model, ["model-missing"]
    if len(models) != 1 or not is_token(models[0]) or models != allowed:
        return model, ["model-mismatch"]
    model["primary"] = models[0]
    return model, []


def judge_claude(result, rule, namespace):
    """
    A modelUsage that is not an object of objects is a malformed server report:
    model-mismatch in every namespace (never a runner exception).
    """
    usage = (result or {}).get("modelUsage")
    malformed = usage is not None and (
        not isinstance(usage, dict)
        or not all(isinstance(entry, dict) for entry in usage.values())
    )
    keys = (
        sorted(k for k in usage if isinstance(k, str))
        if isinstance(usage, dict)
        else []
    )
    top = (result or {}).get("model")
    primary_id = rule["primary_id"] if rule["locked"] else CLAUDE_MODEL
    safe = [k for k in keys if is_token(k)]
    model = local_model(False, rule)
    model.update(
        response=safe,
        primary=primary_id if primary_id in keys else None,
        auxiliary=[k for k in safe if k != primary_id],
        top_level_model=top if is_token(top) else None,
    )
    if model["primary"] is not None and is_token(primary_id):
        model["provenance"]["identifier"] = observation(primary_id)
    reasons = ["model-mismatch"] if malformed else []
    if (usage is None or isinstance(usage, dict)) and primary_id not in keys:
        reasons.append("model-missing")
    if malformed:
        return model, sorted(set(reasons))
    if namespace == "study" and rule["locked"]:
        if top is not None and top != primary_id:
            reasons.append("model-mismatch")
        allowed = {primary_id, *rule["auxiliary_ids"]}
        if len(safe) != len(keys) or any(k not in allowed for k in keys):
            reasons.append("model-mismatch")
        if rule["output_token_dominance"] and keys:
            if output_tokens_fail(usage, keys, primary_id, rule["output_tokens_field"]):
                reasons.append("model-mismatch")
    return model, sorted(set(reasons))


def output_tokens_fail(usage, keys, primary_id, field):
    """
    Primary present: every count must be an integer and the primary count must
    exceed the auxiliary sum. Primary absent: its count is 0, so auxiliary
    integer counts with a sum above 0 fail (model-missing and model-mismatch,
    protocol-excluded). Without readable integer counts and no primary, only
    model-missing applies.
    """
    counts = {k: usage[k].get(field) for k in keys}
    readable = all(type(v) is int for v in counts.values())
    if primary_id not in keys:
        return readable and sum(counts.values()) > 0
    if not readable:
        return True
    return counts[primary_id] <= sum(v for k, v in counts.items() if k != primary_id)


def write_logs(slot_dir, record, stdout, stderr, complete):
    (slot_dir / "stdout.log").write_bytes(stdout)
    (slot_dir / "stderr.log").write_bytes(stderr)
    record["logs"] = {
        "stdout_sha256": sha256_bytes(stdout),
        "stderr_sha256": sha256_bytes(stderr),
        "complete": complete,
    }


def precheck_record(record, reasons=("interrupted",)):
    """Validate the record skeleton before the claim.

    Every runtime value known now (PATH entries, CLI version, invocation,
    runner revision, inputs) must already fit the schema, so a bad value is a
    refusal (exit 3) and not a consumed slot without run.json.
    """
    trial = json.loads(json.dumps(record))
    trial.setdefault("ended_at", trial["started_at"])
    finish_record(trial, list(reasons))
    try:
        validate_record(trial)
    except (ValidationError, ValueError):
        raise RunnerError(
            "run record would not validate; a runtime value is outside the schema"
        ) from None


def write_final_record(slot_dir, record):
    """Write run.json after the claim.

    A validation failure is RecordInvalid; a write failure (OSError, for
    example a full disk or an existing run.json) is RecordWriteFailed.
    """
    try:
        write_record(slot_dir, record)
    except (ValidationError, ValueError):
        raise RecordInvalid("run record failed validation after the run") from None
    except OSError:
        raise RecordWriteFailed("run.json could not be written") from None


def run_local_slot(
    slot_id,
    schedule_path,
    prompt_path,
    *,
    output_root=None,
    calibration=None,
    timeout_seconds=TIMEOUT_SECONDS,
    search_path=None,
    codex_auth=None,
    user_home=None,
    allow_dirty=False,
    matrix_path=None,
    session_root=None,
):
    """Generate one local slot once. Returns the written run record.

    `output_root`, `codex_auth` and `session_root` default to the module
    constants as they are when the call is made (not when it is defined).
    """
    output_root = DEFAULT_OUTPUT_ROOT if output_root is None else output_root
    codex_auth = DEFAULT_CODEX_AUTH if codex_auth is None else codex_auth
    session_root = DEFAULT_SESSION_ROOT if session_root is None else session_root
    check_version_stops(output_root)
    slot = resolve_slot(slot_id, schedule_path, calibration, matrix_path)
    if slot.platform not in LOCAL_PLATFORMS:
        raise RunnerError("web builder slots use prompt/receive-export")
    inputs = verify_inputs(slot, schedule_path, prompt_path, matrix_path)
    invocation = verify_invocation(slot.platform)
    rule = load_model_rule()[slot.platform]
    monitor_setting = load_safety_monitor()
    version_pin = load_cli_version_pin()
    check_rule_supported(slot.platform, rule)
    if slot.namespace == "study" and not rule["locked"]:
        raise RunnerError("model rule is not locked after calibration; STUDY refused")
    scaffold = verify_scaffold()
    runner = runner_revision(allow_dirty)
    is_codex = slot.platform == "codex-cli"
    executable = shutil.which(
        invocation["executable"], path=search_path or os.environ.get("PATH", "")
    )
    if executable is None:
        raise RunnerError("CLI not found")
    if is_codex and not Path(codex_auth).is_file():
        raise RunnerError("codex auth file not found")
    session_root = prepare_session_root(session_root)
    path_dirs = search_dirs(executable, search_path)
    version = probe_version(executable, search_path, session_root, is_codex)
    check_pinned_version(slot.platform, version, version_pin)
    check_block_version(slot, version, output_root)

    record = base_record(slot, inputs, runner)
    record.update(
        execution_mode="local-cli",
        invocation=invocation,
        scaffold=scaffold,
        cli={"name": invocation["executable"], "version": version},
        model=local_model(is_codex, rule),
        model_usage=None,
        export_input=None,
        logs=None,
        exit_code=None,
        timed_out=False,
        source_tar=None,
        isolation={
            "env_names": env_names(is_codex),
            "home": "isolated-temp" if is_codex else "user-home",
            "auth_copy_removed": True if is_codex else None,
            "path_entries": path_dirs,
        },
        started_at=now(),
    )
    precheck_record(record)
    # X-2 rule 4: the trigger list must be still for the static-check time.
    real_home = Path(user_home) if user_home else Path.home()
    ScopeMonitor(
        MONITOR_REPO_ROOT,
        real_home,
        Path(output_root) / slot_id,
        monitor_setting["poll_seconds"],
    ).static_check(monitor_setting["static_check_seconds"], STATIC_CHECK_SLEEP)

    # Handlers go in disarmed before the claim: a signal during the exclusive
    # mkdir is held and raised by guard.arm() inside the try below, so a
    # claimed slot always gets run.json.
    guard = SignalGuard()
    guard.start()
    try:
        slot_dir = claim_slot(output_root, slot_id, "run")
    except BaseException:
        guard.stop()
        raise
    # Handled signals are still held here (the guard is not armed yet).
    pending = mark_version_pending(slot_dir)
    state = {
        "reasons": [],
        "session": None,
        "auth_copy": None,
        "auth_removed": None,
        "output": None,
        "monitor": None,
    }
    interrupted = None
    failure = None
    # Only SignalInterrupt is caught by the outer try. Ordinary exceptions are
    # caught inside it, so a first signal that arrives while one is being
    # handled also lands in the outer handler. After the outer try, the guard
    # is disarmed or has fired, and no handled signal can raise again before
    # guard.stop().
    try:
        try:
            guard.arm()
            run_attempt(
                slot,
                slot_dir,
                inputs,
                invocation,
                rule,
                record,
                state,
                guard,
                executable=executable,
                is_codex=is_codex,
                path_dirs=path_dirs,
                codex_auth=codex_auth,
                user_home=user_home,
                session_root=session_root,
                timeout_seconds=timeout_seconds,
                monitor_setting=monitor_setting,
            )
        except SignalInterrupt:
            raise
        except BaseException as exc:
            failure = exc
        guard.disarm()
    except SignalInterrupt as exc:
        interrupted = exc
    guard.disarm()
    reasons = state["reasons"]
    if interrupted is not None:
        # An interrupted run is not judged (generation policy, rule 8), even
        # if the signal came after the judgement. A safety stop that was
        # already under way is still recorded.
        reasons[:] = ["interrupted"]
        apply_monitor(record, state["monitor"], reasons)
        salvage(slot_dir, record, state, interrupted)
    elif failure is not None:
        reasons.append("runner-exception")
        apply_monitor(record, state["monitor"], reasons)
        salvage(slot_dir, record, state, failure)
    remove_auth(state)
    # The session folder stays until the output path search has run: W of the search is
    # its resolved work folder.
    work = session_work(state)
    monitor = state["monitor"]
    if monitor is not None:
        monitor_roots = (monitor.home, monitor.repo_root)
    else:
        monitor_roots = (real_home.absolute(), Path(MONITOR_REPO_ROOT).resolve())
    output = state["output"] or find_partial_output(interrupted or failure)
    record_error = None
    changed = False
    try:
        try:
            try:
                record.setdefault("ended_at", now())
                finish_record(record, reasons)
                record["isolation"]["auth_copy_removed"] = (
                    state["auth_removed"] if is_codex else None
                )
                write_final_record(slot_dir, record)
            except (RecordInvalid, RecordWriteFailed) as exc:
                record_error = exc
            else:
                # After run.json, before the session folder is removed.
                search_after_run(slot_dir, monitor_roots, work, session_root)
            finally:
                cleanup_session(state)
        finally:
            # Rule 4: after every claimed run, whatever its end, and after run.json,
            # whatever happened to it. The record is written as usual; a change, or a
            # failed write of this file, only stops the sequence.
            after = version_after_run(
                slot_id, executable, search_path, session_root, is_codex,
                version, output,
            )  # fmt: skip
            changed = not after["matches"]
            if not write_version_after(slot_dir, after):
                changed = True
            elif pending and not changed:
                try:
                    (slot_dir / VERSION_PENDING_NAME).unlink()
                except OSError:
                    changed = True
    finally:
        held = guard.stop()
    if record_error is not None:
        record_error.cli_version_changed = changed
        raise record_error
    if interrupted is not None:
        interrupted.record_written = True
        interrupted.cli_version_changed = changed
        raise interrupted
    if held:
        # A signal arrived after the run or while the record was written; the
        # record stands.
        late = SignalInterrupt(held[0])
        late.record_written = True
        late.cli_version_changed = changed
        raise late
    if changed:
        raise CliVersionChanged(record)
    return record


def mark_version_pending(slot_dir):
    """Create cli-version-check.pending exclusively; False if it failed."""
    try:
        with open(slot_dir / VERSION_PENDING_NAME, "x", encoding="utf-8") as handle:
            handle.write(f"{slot_dir.name} CLI version check pending since {now()}\n")
        return True
    except OSError:
        return False


def run_attempt(
    slot,
    slot_dir,
    inputs,
    invocation,
    rule,
    record,
    state,
    guard,
    *,
    executable,
    is_codex,
    path_dirs,
    codex_auth,
    user_home,
    session_root,
    timeout_seconds,
    monitor_setting,
):
    """The claimed part of a local run: session, scaffold, one submission, judgement."""
    real_home = Path(user_home) if user_home else Path.home()
    reasons = state["reasons"]
    session = Path(tempfile.mkdtemp(prefix=SESSION_PREFIX, dir=session_root))
    state["session"] = session
    work = session / "work"
    tmp = session / "tmp"
    work.mkdir()
    tmp.mkdir()
    try:
        if is_codex:
            home = session / "home"
            codex_home = session / "codex-home"
            home.mkdir()
            codex_home.mkdir(mode=0o700)
            state["auth_copy"] = codex_home / "auth.json"
            copy_auth(codex_auth, codex_home)
            env = build_env(path_dirs, home, tmp, codex_home)
        else:
            home = Path(user_home) if user_home else Path.home()
            env = build_env(path_dirs, home, tmp)
        argv = [executable, *invocation["argv"]]
        install_scaffold(work, record["scaffold"])
        try:
            check_argv(argv[1:])
        except RunnerError:
            # X-1 after the claim (cannot differ from the pre-claim check
            # unless the runner is altered): nothing is submitted.
            reasons.append("generation-scope-broken")
            record["safety_stop"] = safety_stop("X-1", now(), False)
            record["source_tar"] = snapshot(work, slot_dir)
            return
        monitor = ScopeMonitor(
            MONITOR_REPO_ROOT, real_home, slot_dir, monitor_setting["poll_seconds"]
        )
        state["monitor"] = monitor
        monitor.start()
        record["started_at"] = now()
        code, stdout, stderr, timed_out, complete, stopped = run_bounded(
            argv, inputs["prompt_bytes"], work, env, timeout_seconds, guard, monitor
        )
        state["output"] = (stdout, stderr, complete)
        record["ended_at"] = now()
    finally:
        remove_auth(state)
    record.update(exit_code=code, timed_out=timed_out)
    write_logs(slot_dir, record, *state["output"])
    if not stopped:
        monitor.check(during_run=False)
    apply_monitor(record, monitor, reasons)
    if stopped:
        # Safety stop: S1 failure, submission-aborted; the model of a stopped generation
        # is not judged.
        record["source_tar"] = snapshot(work, slot_dir)
        return
    if timed_out:
        reasons.append("timeout")
    elif code != 0:
        reasons.append("nonzero-exit")
    if is_codex:
        model, model_reasons = judge_codex(stderr, rule)
    else:
        document = claude_output(stdout)
        if claude_reported_error(document):
            reasons.append("cli-reported-error")
        result = document if isinstance(document, dict) else None
        usage = (result or {}).get("modelUsage")
        if usage is not None:
            data = json.dumps(usage, sort_keys=True, indent=2).encode() + b"\n"
            (slot_dir / USAGE_NAME).write_bytes(data)
            record["model_usage"] = {"path": USAGE_NAME, "sha256": sha256_bytes(data)}
        model, model_reasons = judge_claude(result, rule, slot.namespace)
    record["model"] = model
    reasons.extend(model_reasons)
    record["source_tar"] = snapshot(work, slot_dir)


def safety_stop(trigger, confirmed_at, stopped_generation):
    return {
        "trigger": trigger,
        "confirmed_at": confirmed_at,
        "evidence_path": RECORD_NAME,
        "stopped_generation": stopped_generation,
    }


def apply_monitor(record, monitor, reasons):
    """Record the X-2 monitor result and its failure reasons.
    A trigger-list change during the run stopped it (generation-scope-broken,
    submission-aborted); one seen only after the run ended is
    generation-scope-broken. Record-list and ctime-only changes are recorded
    only.
    """
    if monitor is None:
        return
    record["safety_monitor"] = monitor.summary()
    # monitor.triggered alone decides: a trigger whose event did not fit in
    # the capped list still gets its reasons and safety_stop.
    if not monitor.triggered:
        return
    if "generation-scope-broken" not in reasons:
        reasons.append("generation-scope-broken")
    if monitor.stopped and "submission-aborted" not in reasons:
        reasons.append("submission-aborted")
    if record["safety_stop"] is None:
        record["safety_stop"] = safety_stop(
            "X-2", monitor.first_trigger["detected_at"], monitor.stopped
        )


def remove_auth(state):
    """Delete the auth copy (if any) once; record whether it is gone."""
    auth_copy = state["auth_copy"]
    if auth_copy is not None and state["auth_removed"] is None:
        try:
            auth_copy.unlink(missing_ok=True)
        except OSError:
            pass
        state["auth_removed"] = not auth_copy.exists()


def salvage(slot_dir, record, state, cause):
    """Keep the output read so far and the partial tree after a failure."""
    remove_auth(state)
    record.setdefault("ended_at", now())
    if record["logs"] is None:
        partial = state["output"] or find_partial_output(cause)
        if partial is not None:
            try:
                write_logs(slot_dir, record, *partial)
            except OSError:
                record["logs"] = None
    session = state["session"]
    work = session / "work" if session else None
    if record["source_tar"] is None and work is not None and work.is_dir():
        try:
            record["source_tar"] = snapshot(work, slot_dir)
        except Exception:
            record["source_tar"] = None


def find_partial_output(exc):
    """partial_output of the exception or of the one it interrupted."""
    seen = 0
    while exc is not None and seen < 5:
        partial = getattr(exc, "partial_output", None)
        if partial is not None:
            return partial
        exc = exc.__context__
        seen += 1
    return None


def cleanup_session(state):
    remove_auth(state)
    if state["session"] is not None:
        shutil.rmtree(state["session"], ignore_errors=True)


# --- Output path search ------
#
# One function serves the study-slot label step 1, the calibration trigger class step 1
# and the record-list suspicion check. It searches the two slot logs only (never HOME
# files), after a fixed clean-up, for fixed string forms of each monitor event path, and
# records every match.

SEARCH_NAME = "output-path-search.json"
SEARCH_SCHEMA_ID = "is542.output-path-search.v1"
SEARCH_SCHEMA_PATH = ROOT / "schemas/output-path-search.v1.schema.json"
SEARCH_RULE = "output path search v1"
SEARCH_RULE_SOURCE = "output path search rules of scripts/generate_slot.py"
SEARCH_LOGS = ("stdout.log", "stderr.log")
SEARCH_LOG_HASH_FIELDS = {"stdout.log": "stdout_sha256", "stderr.log": "stderr_sha256"}
SEARCH_MATCH_LIMIT = 20
# Unescape passes per line.
SEARCH_UNESCAPE_LIMIT = 8
SEARCH_CONTEXT_CHARS = 200
# Same CSI expression as the reset-token rule (analysis plan section 11.1).
SEARCH_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SEARCH_ESCAPE_RE = re.compile(r'\\(["\\/bfnrt]|u[0-9A-Fa-f]{4})')
SEARCH_ESCAPES = {
    '"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t",
}  # fmt: skip
SEARCH_SLASHES_RE = re.compile(r"/{2,}")
SEARCH_BEFORE = r"(?<![A-Za-z0-9._/~-])"
SEARCH_AFTER = r"(?![A-Za-z0-9_~-])(?!\.[A-Za-z0-9_-])"
SEARCH_HOME_VARIABLES = ("~", "$HOME", "${HOME}")
# Record-list changes that are writes (ctime-only is not, item 7).
SUSPICION_CHANGES = ("created", "modified", "deleted")


class SearchError(RunnerError):
    """The search could not be computed (item 1: log hash mismatch etc.)."""


def _unescape_once(text):
    """One left-to-right JSON-escape pass; other backslashes stay (item 3)."""

    def one(match):
        token = match.group(1)
        if token[0] == "u" and len(token) == 5:
            code = int(token[1:], 16)
            return "\ufffd" if 0xD800 <= code <= 0xDFFF else chr(code)
        return SEARCH_ESCAPES[token]

    return SEARCH_ESCAPE_RE.sub(one, text)


def unescape_chain(line):
    """(texts, limit reached) of one decoded line (follow-up decision
    `limit reached` is True when the last text would still change."""
    texts = [line]
    while len(texts) <= SEARCH_UNESCAPE_LIMIT:
        following = _unescape_once(texts[-1])
        if following == texts[-1]:
            return texts, False
        texts.append(following)
    return texts, _unescape_once(texts[-1]) != texts[-1]


def _clean(text):
    return SEARCH_SLASHES_RE.sub("/", SEARCH_CSI_RE.sub("", text))


def search_texts(line):
    """The cleaned texts of one decoded line (CSI removed, / collapsed)."""
    return [_clean(text) for text in unescape_chain(line)[0]]


def prepare_lines(logs):
    """[(file, line number, raw bytes, cleaned texts, limit reached)], made once
    per slot so the texts are not rebuilt for every event."""
    prepared = []
    for name, data in logs or []:
        for number, raw, line in search_lines(data):
            texts, capped = unescape_chain(line)
            prepared.append((name, number, raw, [_clean(t) for t in texts], capped))
    return prepared


def unescape_limit_lines(logs, prepared=None):
    """{count, lines} of every line that reached the unescape cap."""
    prepared = prepare_lines(logs) if prepared is None else prepared
    lines = [
        {"file": name, "line": number}
        for name, number, _raw, _texts, capped in prepared
        if capped
    ]
    return {"count": len(lines), "lines": lines}


def search_lines(data):
    """(line number from 1, raw line bytes, decoded line without one final \\r)."""
    pieces = data.split(b"\n")
    if pieces and pieces[-1] == b"":
        pieces.pop()  # The empty rest after a final newline is not a line.
    for number, raw in enumerate(pieces, 1):
        text = raw.decode("utf-8", errors="replace")
        if text.endswith("\r"):
            text = text[:-1]
        yield number, raw, text


def _unique(items):
    seen, result = set(), []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _join(*parts):
    return SEARCH_SLASHES_RE.sub("/", "/".join(parts))


def search_roots(home, repo_root, work, work_source):
    """H, H2, R, R2, W and Q (repository path seen from HOME) of item 2."""
    home = str(home)
    repo_root = str(repo_root)
    home2 = os.path.realpath(home)
    repo2 = os.path.realpath(repo_root)
    under = None
    for repo, base in ((repo2, home2), (repo_root, home)):
        if repo != base and Path(repo).is_relative_to(base):
            under = Path(repo).relative_to(base).as_posix()
            break
    return {
        "home": home,
        "home_resolved": home2,
        "repository": repo_root,
        "repository_resolved": repo2,
        "repository_from_home": under,
        "work": str(work),
        "work_source": work_source,
    }


def search_strings(event, roots):
    """Every string searched for one event (item 2); [] when path is null."""
    path = event["path"]
    if path is None:
        return []
    if event["scope"] == "home":
        forms = [
            _join(roots["home"], path),
            _join(roots["home_resolved"], path),
            *(_join(v, path) for v in SEARCH_HOME_VARIABLES),
        ]
    else:
        forms = [
            _join(roots["repository"], path),
            _join(roots["repository_resolved"], path),
        ]
        if roots["repository_from_home"] is not None:
            forms += [
                _join(v, roots["repository_from_home"], path)
                for v in SEARCH_HOME_VARIABLES
            ]
        target = _join(roots["repository_resolved"], path)
        forms.append(os.path.relpath(target, roots["work"]))
    return _unique(forms)


def search_pattern(string):
    """Item 4: the literal string with the fixed boundaries, case-sensitive."""
    return re.compile(SEARCH_BEFORE + re.escape(string) + SEARCH_AFTER)


def find_matches(logs, strings, prepared=None):
    """Matching lines in fixed order (file, line); one entry per line.

    The entry names the first text (1 = the line as is, n+1 = unescaped n
    times; see unescape_chain) and, in it, the earliest match of the first
    string in `strings` order that matches. Returns (entries, total matching
    lines). `prepared` is prepare_lines(logs), made once per slot.
    """
    patterns = [(s, search_pattern(s)) for s in strings]
    prepared = prepare_lines(logs) if prepared is None else prepared
    entries, total = [], 0
    for name, number, raw, texts, _capped in prepared:
        found = None
        for text_number, text in enumerate(texts, 1):
            for string, pattern in patterns:
                match = pattern.search(text)
                if match is not None:
                    found = (text_number, text, string, match)
                    break
            if found:
                break
        if found is None:
            continue
        total += 1
        if len(entries) >= SEARCH_MATCH_LIMIT:
            continue
        text_number, text, string, match = found
        start, end = match.span()
        entries.append(
            {
                "file": name,
                "line": number,
                "text": text_number,
                "string": string,
                "before": text[max(0, start - SEARCH_CONTEXT_CHARS) : start],
                "after": text[end : end + SEARCH_CONTEXT_CHARS],
                "line_sha256": sha256_bytes(raw),
            }
        )
    return entries, total


def search_logs(slot_dir, record):
    """[(name, bytes)] of the two logs after the item 1 hash check, or None."""
    logs = record.get("logs")
    if logs is None:
        return None
    result = []
    for name in SEARCH_LOGS:
        try:
            data = read_plain_file(Path(slot_dir) / name)
        except OSError:
            raise SearchError(
                f"{name} is missing; the search is not computed"
            ) from None
        if sha256_bytes(data) != logs[SEARCH_LOG_HASH_FIELDS[name]]:
            raise SearchError(
                f"{name} SHA-256 differs from run.json logs; the search is not computed"
            )
        result.append((name, data))
    return result


def suspicion_target(event):
    """Item 7: record-list writes; trigger-list and ctime-only events are not."""
    return event["list"] == "record" and event["change"] in SUSPICION_CHANGES


def output_path_search(slot_dir, *, home, repo_root, work, work_source, computed_by):
    """The output path search record of one local CLI slot folder (item 5)."""
    slot_dir = Path(slot_dir)
    try:
        raw = read_plain_file(slot_dir / RECORD_NAME)
        record = json.loads(raw)
        validate_record(record)
    except (OSError, ValueError, ValidationError):
        raise SearchError(
            "slot has no valid run.json; the search is not computed"
        ) from None
    if record["slot_id"] != slot_dir.name:
        raise SearchError("run.json names another slot")
    if record["execution_mode"] != "local-cli":
        raise SearchError("only local CLI slots have a monitor record to search")
    logs = search_logs(slot_dir, record)
    roots = search_roots(home, repo_root, work, work_source)
    prepared = prepare_lines(logs)
    monitor = record.get("safety_monitor")
    events = []
    for index, event in enumerate((monitor or {}).get("events", [])):
        strings = search_strings(event, roots)
        entry = {
            "index": index,
            "list": event["list"],
            "scope": event["scope"],
            "path": event["path"],
            "change": event["change"],
            "triggers": event["triggers"],
            "strings": strings,
            "result": "not-searched",
            "not_searched_reason": None,
            "match_count": 0,
            "matches": [],
        }
        if event["path"] is None:
            entry["not_searched_reason"] = "path-null"
        elif logs is None:
            entry["not_searched_reason"] = "logs-null"
        else:
            matches, total = find_matches(logs, strings, prepared)
            entry.update(
                result="match" if total else "none",
                match_count=total,
                matches=matches,
            )
        events.append(entry)
    targets = [e for e in events if suspicion_target(e)]
    dropped = None if monitor is None else dict(monitor["dropped_events"])
    return {
        "schema": SEARCH_SCHEMA_ID,
        "rule": SEARCH_RULE,
        "rule_source": SEARCH_RULE_SOURCE,
        "slot_id": record["slot_id"],
        "computed_at_utc": now(),
        "computed_by": computed_by,
        "run_record": {"name": RECORD_NAME, "sha256": sha256_bytes(raw)},
        "logs_complete": None if record["logs"] is None else record["logs"]["complete"],
        "searched_files": [
            {"name": name, "sha256": sha256_bytes(data), "bytes": len(data)}
            for name, data in (logs or [])
        ],
        "roots": roots,
        "safety_monitor_present": monitor is not None,
        "dropped_events": dropped,
        "unescape_limit_lines": unescape_limit_lines(logs, prepared),
        "events": events,
        "record_list_check": {
            "target_events": len(targets),
            "matched_events": sum(e["result"] == "match" for e in targets),
            "not_searched_events": sum(e["result"] == "not-searched" for e in targets),
            "dropped_record_events": None if dropped is None else dropped["record"],
            "suspected": any(e["result"] == "match" for e in targets),
        },
    }


def validate_search(document):
    schema = json.loads(SEARCH_SCHEMA_PATH.read_text(encoding="utf-8"))
    StrictValidator(schema, format_checker=FORMATS).validate(document)


def write_search(path, document):
    """Validate, then create the search record exclusively; a partial file is deleted."""
    validate_search(document)
    data = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    with open(path, "x", encoding="utf-8") as handle:
        try:
            handle.write(data)
            handle.flush()
        except BaseException:
            handle.close()
            Path(path).unlink(missing_ok=True)
            raise


def session_work(state):
    """W of item 2: the resolved session work folder, while it still exists."""
    session = state.get("session")
    if session is None:
        return None
    return os.path.realpath(session / "work")


def recomputed_work(session_root):
    """W at the runner's depth under the session root (no real session folder)."""
    return os.path.join(
        os.path.realpath(session_root), SESSION_PREFIX + "recomputed", "work"
    )


def search_after_run(slot_dir, monitor_roots, work, session_root):
    """Write the search record after run.json, before the session is removed.

    A run that never made its session folder (no submission) uses the
    session-root form of W. Never raises: a failure leaves run.json as it is
    and is printed; the harness entry then refuses S2 until
    `search-output --write` recomputes it.
    """
    home, repo_root = monitor_roots
    try:
        document = output_path_search(
            slot_dir,
            home=home,
            repo_root=repo_root,
            work=recomputed_work(session_root) if work is None else work,
            work_source="session-root" if work is None else "session",
            computed_by="run",
        )
        write_search(Path(slot_dir) / SEARCH_NAME, document)
        return True
    except Exception as exc:  # run.json stands; never a refusal after the run
        detail = str(exc) if isinstance(exc, RunnerError) else type(exc).__name__
        print(
            f"OUTPUT PATH SEARCH NOT WRITTEN: {Path(slot_dir).name}: {detail}; "
            "run `search-output --write` before S2",
            file=sys.stderr,
        )
        return False


def search_existing_slot(
    slot_dir, *, home=None, repo_root=None, session_root=None, output=None, write=False
):
    """The `search-output` subcommand: recompute the search for a slot folder.

    W is a work folder under the session root at the depth the runner uses
    (<session root>/<prefix>.../work). The relative form depends only on that
    depth, not on the session folder name (item 5). With `write`, the record
    is created in the slot folder (refused if one exists); with `output`, it
    is created there; otherwise it is only returned.
    """
    home = Path.home() if home is None else home
    repo_root = MONITOR_REPO_ROOT.resolve() if repo_root is None else repo_root
    session_root = DEFAULT_SESSION_ROOT if session_root is None else session_root
    document = output_path_search(
        slot_dir,
        home=os.path.abspath(home),
        repo_root=os.path.abspath(repo_root),
        work=recomputed_work(session_root),
        work_source="session-root",
        computed_by="search-output",
    )
    if write:
        write_search(Path(slot_dir) / SEARCH_NAME, document)
    elif output is not None:
        write_search(output, document)
    else:
        validate_search(document)
    return document


# --- X-2b monitor-only runs (no slot, no prompt) -----------------------------

MONITOR_SCHEMA_PATH = ROOT / "schemas/x2b-monitor-run.v1.schema.json"
MONITOR_RECORD_NAME = "monitor.json"
IDLE_WATCH_SECONDS = 1800
REPRO_TIMEOUT_SECONDS = 300
# Pause between idle polls (tests inject a fake one).
MONITOR_SLEEP = time.sleep
# Conservative allow-list for the CLI reproduction: exactly one of these arguments, so
# no prompt, no `-p`/`exec`, no session flag and no bare start (which would open the
# full CLI) reaches it. Anything else needs a reviewed runner change.
REPRO_ALLOWED_ARGS = ("--version", "-v", "-V", "--help", "-h")


def check_repro_command(platform, command, search_path):
    """The binary must be the locked CLI; the arguments must not call a model."""
    invocation = verify_invocation(platform)
    executable = shutil.which(invocation["executable"], path=search_path)
    if executable is None:
        raise RunnerError("CLI not found")
    if not command:
        raise RunnerError("X-2b reproduction needs a command")
    given = command[0]
    if os.sep not in given:
        given = shutil.which(given, path=search_path)
    if given is None or os.path.realpath(given) != os.path.realpath(executable):
        raise RunnerError("X-2b reproduction command is not the locked CLI binary")
    args = list(command[1:])
    if len(args) != 1 or args[0] not in REPRO_ALLOWED_ARGS:
        raise RunnerError(
            "X-2b reproduction needs exactly one argument from the allow-list"
        )
    return invocation, executable, args


def check_monitor_output(output):
    """Evidence folders must never look like or sit among slot folders."""
    output = Path(output).absolute()
    resolved = output.resolve()
    root = Path(DEFAULT_OUTPUT_ROOT).resolve()
    if resolved == root or root in resolved.parents:
        raise RunnerError("monitor output must not be under experiments/artifacts")
    if output.name.startswith("STUDY-") or CAL_RE.fullmatch(output.name):
        raise RunnerError("monitor output folder name looks like a slot ID")
    return output


def new_output_folder(output):
    output = check_monitor_output(output)
    try:
        output.mkdir(parents=True)
    except FileExistsError:
        raise RunnerError("monitor output folder already exists") from None
    return output


def write_monitor_record(output, record):
    schema = json.loads(MONITOR_SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        StrictValidator(schema, format_checker=FORMATS).validate(record)
    except ValidationError:
        raise RecordInvalid("monitor record failed validation") from None
    path = output / MONITOR_RECORD_NAME
    with open(path, "x", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")


def monitor_base(purpose, platform, monitor, runner):
    return {
        "schema_version": "1",
        "record_type": "x2b-monitor-run",
        "purpose": purpose,
        "platform": platform,
        "invocation_file_sha256": sha256_file(INVOCATION_PATH),
        "runner": runner,
        "started_at": now(),
        "ended_at": None,
        "static_check": None,
        "command": None,
        "watch_seconds": None,
        "interrupted": False,
        "safety_monitor": None,
        "trigger_changes": 0,
    }


def finish_monitor(output, record, monitor):
    record["ended_at"] = now()
    record["safety_monitor"] = monitor.summary()
    record["trigger_changes"] = sum(1 for e in monitor.events if e["triggers"])
    write_monitor_record(output, record)
    return record


def monitor_reproduce(
    platform,
    command,
    output,
    *,
    search_path=None,
    user_home=None,
    session_root=None,
    timeout_seconds=REPRO_TIMEOUT_SECONDS,
):
    """X-2b step 2: one prompt-less CLI call under the X-2 monitor.
    The static check (two reads, `static_check_seconds` apart) passes first;
    then the same monitor watches one call of the locked binary with exactly
    one allow-listed argument, empty stdin, the generation environment and
    HOME (codex-cli: temp HOME and an empty CODEX_HOME without auth.json).
    No slot is claimed.
    """
    if platform not in LOCAL_PLATFORMS:
        raise RunnerError("reproduction is for codex-cli or claude-code")
    search_path = search_path or os.environ.get("PATH", "")
    invocation, executable, args = check_repro_command(platform, command, search_path)
    setting = load_safety_monitor()
    runner = runner_revision(allow_dirty=True)
    home = Path(user_home) if user_home else Path.home()
    session_root = prepare_session_root(
        DEFAULT_SESSION_ROOT if session_root is None else session_root
    )
    is_codex = platform == "codex-cli"
    version = probe_version(executable, search_path, session_root, is_codex)
    output = check_monitor_output(output)
    if output.exists():
        raise RunnerError("monitor output folder already exists")
    monitor = ScopeMonitor(MONITOR_REPO_ROOT, home, output, setting["poll_seconds"])
    static = monitor.static_check(setting["static_check_seconds"], STATIC_CHECK_SLEEP)
    output = new_output_folder(output)
    record = monitor_base("cli-reproduction", platform, monitor, runner)
    record["static_check"] = static
    session = Path(tempfile.mkdtemp(prefix=SESSION_PREFIX, dir=session_root))
    guard = SignalGuard()
    guard.start()
    try:
        work, tmp = session / "work", session / "tmp"
        work.mkdir()
        tmp.mkdir()
        codex_home = None
        if is_codex:
            home_dir = session / "home"
            home_dir.mkdir()
            codex_home = session / "codex-home"
            codex_home.mkdir(mode=0o700)
        else:
            home_dir = home
        env = build_env(search_dirs(executable, search_path), home_dir, tmp, codex_home)
        monitor.start()
        record["command"] = {
            "executable": invocation["executable"],
            "binary_path": executable,
            "args": args,
            "cli_version": version,
            "started_at": now(),
            "ended_at": None,
            "exit_code": None,
            "timed_out": False,
            "logs": None,
        }
        try:
            guard.arm()
            code, stdout, stderr, timed_out, complete, stopped = run_bounded(
                [executable, *args], b"", work, env, timeout_seconds, guard, monitor
            )
        except SignalInterrupt as exc:
            guard.disarm()
            record["interrupted"] = True
            stdout, stderr, complete = getattr(exc, "partial_output", (b"", b"", False))
            code, timed_out, stopped = None, False, monitor.stopped
        guard.disarm()
        command_record = record["command"]
        command_record.update(ended_at=now(), exit_code=code, timed_out=timed_out)
        (output / "stdout.log").write_bytes(stdout)
        (output / "stderr.log").write_bytes(stderr)
        command_record["logs"] = {
            "stdout_sha256": sha256_bytes(stdout),
            "stderr_sha256": sha256_bytes(stderr),
            "complete": complete,
        }
        if not stopped:
            monitor.check(during_run=False)
        finish_monitor(output, record, monitor)
    finally:
        guard.stop()
        shutil.rmtree(session, ignore_errors=True)
    return record


def monitor_idle(output, *, user_home=None, seconds=None, sleep=None):
    """X-2b step 3: the same monitor for `seconds` (default 1800 s), no CLI."""
    seconds = IDLE_WATCH_SECONDS if seconds is None else seconds
    sleep = sleep or MONITOR_SLEEP
    setting = load_safety_monitor()
    runner = runner_revision(allow_dirty=True)
    home = Path(user_home) if user_home else Path.home()
    output = check_monitor_output(output)
    if output.exists():
        raise RunnerError("monitor output folder already exists")
    monitor = ScopeMonitor(MONITOR_REPO_ROOT, home, output, setting["poll_seconds"])
    output = new_output_folder(output)
    record = monitor_base("idle-watch", None, monitor, runner)
    record["watch_seconds"] = seconds
    guard = SignalGuard()
    guard.start()
    try:
        monitor.start()
        try:
            guard.arm()
            elapsed = 0
            while elapsed < seconds:
                step = min(setting["poll_seconds"], seconds - elapsed)
                sleep(step)
                elapsed += step
                monitor.check()
        except SignalInterrupt:
            record["interrupted"] = True
        guard.disarm()
        finish_monitor(output, record, monitor)
    finally:
        guard.stop()
    return record


# --- web builders -------------------------------------------------------------


def web_slot(slot_id, schedule_path, prompt_path, calibration=None, matrix_path=None):
    slot = resolve_slot(slot_id, schedule_path, calibration, matrix_path)
    if slot.platform not in WEB_PLATFORMS:
        raise RunnerError("local CLI slots use run")
    return slot, verify_inputs(slot, schedule_path, prompt_path, matrix_path)


def safe_member_name(name):
    parts = name.rstrip("/").split("/")
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or "\x00" in name
        or any(part in ("", ".", "..") for part in parts)
        or re.match(r"[A-Za-z]:", name)
    ):
        raise RunnerError("unsafe path in export")
    return "/".join(parts)


def extract_zip(archive, target):
    seen = set()
    total = 0
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            name = safe_member_name(info.filename)
            if name in seen:
                raise RunnerError("duplicate path in export")
            seen.add(name)
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise RunnerError("symlink in export")
            if info.flag_bits & 0x1:
                raise RunnerError("encrypted export member")
            path = target / name
            if info.is_dir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            total += info.file_size
            if total > MAX_EXPORT_BYTES:
                raise RunnerError("export exceeds size limit")
            path.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as source, open(path, "xb") as sink:
                written = 0
                for chunk in iter(lambda: source.read(1 << 20), b""):
                    written += len(chunk)
                    if written > info.file_size:
                        raise RunnerError("export member larger than declared")
                    sink.write(chunk)
            if mode & stat.S_IXUSR:
                path.chmod(0o755)


def copy_export_dir(source, target):
    total = 0
    for name, path in iter_tree(source):
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            raise RunnerError("symlink in export")
        if stat.S_ISDIR(mode):
            (target / name).mkdir()
        elif stat.S_ISREG(mode):
            total += path.lstat().st_size
            if total > MAX_EXPORT_BYTES:
                raise RunnerError("export exceeds size limit")
            shutil.copy2(path, target / name)
        else:
            raise RunnerError("special file in export")


def parse_time(value):
    if not FORMATS.conforms(value, "date-time") or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
        value,
    ):
        raise RunnerError("timestamps must be RFC 3339 with seconds and offset")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# --- operator attestation --------------

ATTESTATION_OUTCOMES = (
    "submission-not-started",
    "submission-aborted",
    "submission-ambiguous",
    "export-missing",
)
ATTESTATION_EVIDENCE_DIR = "attestation-evidence"
EVIDENCE_SUFFIX_RE = re.compile(r"\.[A-Za-z0-9]{1,10}")


def check_evidence(paths):
    """Evidence files: at least one, each a regular file (no symlink)."""
    if not paths:
        raise RunnerError("attestation needs at least one evidence file")
    if len(paths) > 20:
        raise RunnerError("attestation takes at most 20 evidence files")
    checked = []
    for path in paths:
        path = Path(path)
        if path.is_symlink() or not path.is_file():
            raise RunnerError("attestation evidence must be a regular file")
        if path.stat().st_size > MAX_EXPORT_BYTES:
            raise RunnerError("attestation evidence exceeds size limit")
        checked.append(path)
    return checked


def attest_slot(
    slot_id,
    schedule_path,
    prompt_path,
    *,
    outcome,
    attested_by,
    evidence,
    started_at=None,
    ended_at=None,
    output_root=None,
    calibration=None,
    allow_dirty=False,
    matrix_path=None,
):
    """Claim a slot and write the operator attestation run.json.
    For slots without a machine observation: a web-builder slot with no export
    to receive, or a slot whose submission never started. The record has
    exactly one of ATTESTATION_OUTCOMES, no source tar, logs or exit code, and
    the evidence files copied into the slot folder with their SHA-256. The
    claim is exclusive, so an attested slot can never be generated later.
    """
    output_root = DEFAULT_OUTPUT_ROOT if output_root is None else output_root
    if outcome not in ATTESTATION_OUTCOMES:
        raise RunnerError("attestation outcome is not one of the four values")
    if not is_token(attested_by):
        raise RunnerError("attested-by must be a public token")
    slot = resolve_slot(slot_id, schedule_path, calibration, matrix_path)
    slot_dir = Path(output_root) / slot_id
    claimed = slot_dir.exists()
    local = slot.platform in LOCAL_PLATFORMS
    if local and not claimed and outcome != "submission-not-started":
        # A local CLI submission is a runner run with its own record; only a run that
        # never started has no machine observation.
        raise RunnerError(
            "local CLI slots can only be attested as submission-not-started"
        )
    if local and claimed and outcome != "submission-ambiguous":
        # A local slot claimed by a runner that died before run.json: one fixed value,
        # no operator judgement.
        raise RunnerError(
            "a local CLI slot left by a dead runner can only be attested as "
            "submission-ambiguous"
        )
    inputs = verify_inputs(slot, schedule_path, prompt_path, matrix_path)
    files = check_evidence(evidence)
    attested_at = now()
    prior_claim, claim = dead_claim(output_root, slot_id) if claimed else (None, None)
    if local and claimed:
        # Times from the machine record: the claim and the attestation.
        if started_at is not None or ended_at is not None:
            raise RunnerError("times of a dead local claim come from claim.json")
        started_at, ended_at = claim["claimed_at_utc"], attested_at
    elif outcome == "submission-not-started":
        if started_at is not None or ended_at is not None:
            raise RunnerError("a submission that never started has no times")
        started_at = ended_at = attested_at
    else:
        if started_at is None or ended_at is None:
            raise RunnerError("give the submission start and end times")
        if parse_time(ended_at) < parse_time(started_at):
            raise RunnerError("ended_at precedes started_at")
    runner = runner_revision(allow_dirty)
    record = base_record(slot, inputs, runner)
    record.update(
        execution_mode="operator-attestation",
        invocation=None,
        scaffold=None,
        cli=None,
        model=None,
        model_usage=None,
        started_at=started_at,
        ended_at=ended_at,
        exit_code=None,
        timed_out=False,
        export_input=None,
        logs=None,
        source_tar=None,
        isolation={
            "env_names": [],
            "home": "not-applicable",
            "auth_copy_removed": None,
            "path_entries": [],
        },
    )
    entries = []
    for index, path in enumerate(files, 1):
        suffix = path.suffix if EVIDENCE_SUFFIX_RE.fullmatch(path.suffix) else ""
        entries.append(
            {
                "path": f"{ATTESTATION_EVIDENCE_DIR}/{index}{suffix}",
                "sha256": sha256_file(path),
            }
        )
    # Dead claim close: a folder left by a runner that died before run.json (claim.json
    # only, this host, process gone) is attested in place; claim.json and the other
    # files stay, and the record cites the claim's SHA-256.
    record["attestation"] = {
        "attested_by": attested_by,
        "attested_at_utc": attested_at,
        "evidence": entries,
        "prior_claim_sha256": prior_claim,
    }
    finish_record(record, [outcome])
    precheck_record(record, [outcome])
    if prior_claim is None:
        slot_dir = claim_slot(output_root, slot_id, "attest")
    elif dead_claim(output_root, slot_id)[0] != prior_claim:
        raise RunnerError("claim.json changed during the attestation")
    try:
        folder = slot_dir / ATTESTATION_EVIDENCE_DIR
        folder.mkdir()
        for path, entry in zip(files, entries, strict=True):
            target = slot_dir / entry["path"]
            shutil.copyfile(path, target)
            if sha256_file(target) != entry["sha256"]:
                raise OSError("evidence changed while it was copied")
    except OSError:
        raise RecordWriteFailed("attestation evidence could not be copied") from None
    write_final_record(slot_dir, record)
    return record


def receive_export(
    slot_id,
    schedule_path,
    prompt_path,
    export_path,
    *,
    mode,
    builder_version,
    generation_date,
    started_at,
    ended_at,
    output_root=None,
    calibration=None,
    allow_dirty=False,
    matrix_path=None,
):
    """Retain a downloaded web-builder export once, as a deterministic tar.

    The export is unpacked and checked in a temp folder before the slot is
    claimed, so an unsafe export is refused without consuming the slot.
    `output_root` defaults to DEFAULT_OUTPUT_ROOT when the call is made.
    """
    output_root = DEFAULT_OUTPUT_ROOT if output_root is None else output_root
    check_version_stops(output_root)
    slot, inputs = web_slot(
        slot_id, schedule_path, prompt_path, calibration, matrix_path
    )
    for value in (mode, builder_version):
        if not is_token(value):
            raise RunnerError("mode and builder version must be public tokens")
    try:
        date.fromisoformat(generation_date)
    except ValueError:
        raise RunnerError("generation date must be YYYY-MM-DD") from None
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", generation_date):
        raise RunnerError("generation date must be YYYY-MM-DD")
    start, end = parse_time(started_at), parse_time(ended_at)
    if end < start:
        raise RunnerError("ended_at precedes started_at")
    export_path = Path(export_path)
    if export_path.is_symlink():
        raise RunnerError("export path must not be a symlink")
    if export_path.is_file() and zipfile.is_zipfile(export_path):
        export_input = {"kind": "zip", "sha256": sha256_file(export_path)}
    elif export_path.is_dir():
        export_input = {"kind": "directory", "sha256": None}
    else:
        raise RunnerError("export must be a zip file or a folder")
    runner = runner_revision(allow_dirty)

    session = Path(tempfile.mkdtemp(prefix="slot-export-"))
    try:
        tree = session / "export"
        tree.mkdir()
        try:
            if export_input["kind"] == "zip":
                extract_zip(export_path, tree)
            else:
                copy_export_dir(export_path, tree)
            tree_sha256(tree)  # rejects special files before the claim
        except (OSError, zipfile.BadZipFile, tarfile.TarError):
            raise RunnerError("export could not be unpacked safely") from None

        record = base_record(slot, inputs, runner)
        reasons = []
        if (end - start).total_seconds() > TIMEOUT_SECONDS:
            reasons.append("time-limit-exceeded")
        record.update(
            execution_mode="web-builder-export",
            invocation=None,
            scaffold=None,
            cli=None,
            model={
                "pinnable": False,
                "value": "not pinnable",
                "mode": mode,
                "builder_version": builder_version,
                "generation_date": generation_date,
            },
            model_usage=None,
            started_at=started_at,
            ended_at=ended_at,
            exit_code=None,
            timed_out="time-limit-exceeded" in reasons,
            export_input=export_input,
            logs=None,
            source_tar=None,
            isolation={
                "env_names": [],
                "home": "not-applicable",
                "auth_copy_removed": None,
                "path_entries": [],
            },
        )
        precheck_record(record, reasons)
        slot_dir = claim_slot(output_root, slot_id, "receive-export")
        try:
            record["source_tar"] = snapshot(tree, slot_dir)
        except (RunnerError, OSError, tarfile.TarError):
            reasons.append("runner-exception")
    finally:
        shutil.rmtree(session, ignore_errors=True)
    finish_record(record, reasons)
    write_final_record(slot_dir, record)
    return record


# --- command line ------------------------------------------------------------


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--slot", required=True)
        p.add_argument("--schedule", required=True, type=Path)
        p.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
        p.add_argument("--prompt", required=True, type=Path)
        p.add_argument(
            "--calibration",
            nargs=3,
            metavar=("PLATFORM", "SPEC", "CONDITION"),
            help="dimensions for a CAL-* slot (rejected for STUDY-* slots)",
        )

    run = sub.add_parser("run", help="generate one codex-cli/claude-code slot once")
    common(run)
    run.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    prompt = sub.add_parser("prompt", help="print a web-builder slot's exact prompt")
    common(prompt)
    prompt.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    export = sub.add_parser("receive-export", help="retain a web-builder export")
    common(export)
    export.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    export.add_argument("--export", required=True, type=Path)
    export.add_argument("--mode", required=True)
    export.add_argument("--builder-version", required=True)
    export.add_argument("--generation-date", required=True)
    export.add_argument("--started-at", required=True)
    export.add_argument("--ended-at", required=True)
    attest = sub.add_parser(
        "attest", help="claim a slot with an operator attestation (no generation)"
    )
    common(attest)
    attest.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    attest.add_argument("--outcome", required=True, choices=ATTESTATION_OUTCOMES)
    attest.add_argument("--attested-by", required=True)
    attest.add_argument("--evidence", required=True, action="append", type=Path)
    attest.add_argument("--started-at")
    attest.add_argument("--ended-at")
    monitor = sub.add_parser(
        "monitor", help="X-2b monitor-only runs (no slot, no prompt)"
    )
    msub = monitor.add_subparsers(dest="monitor_command", required=True)
    repro = msub.add_parser(
        "reproduce",
        help="watch one prompt-less CLI call (exactly one of --version, -v, -V, "
        "--help, -h) after the static check; model or network use of the real "
        "CLI is checked before calibration",
    )
    repro.add_argument("--platform", required=True, choices=LOCAL_PLATFORMS)
    repro.add_argument("--output", required=True, type=Path)
    repro.add_argument("cli_command", nargs=argparse.REMAINDER)
    idle = msub.add_parser("idle", help="watch for 1800 s without a CLI")
    idle.add_argument("--output", required=True, type=Path)
    release = sub.add_parser(
        "release-version-stop",
        help="release a slot's CLI version stop (operator only)",
    )
    release.add_argument("slot_id")
    release.add_argument("--released-by", required=True)
    release.add_argument("--reason-file", required=True, type=Path)
    release.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    search = sub.add_parser(
        "search-output",
        help="recompute the output path search of an existing local CLI slot folder",
    )
    search.add_argument("slot_id")
    search.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
    search.add_argument("--user-home", type=Path, help="H (default: this HOME)")
    search.add_argument("--repo-root", type=Path, help="R (default: this checkout)")
    search.add_argument("--session-root", type=Path, help="W parent (runner default)")
    where = search.add_mutually_exclusive_group()
    where.add_argument(
        "--write", action="store_true", help=f"create {SEARCH_NAME} in the slot folder"
    )
    where.add_argument("--output", type=Path, help="create the record at this path")
    args = parser.parse_args(argv)
    if args.command == "search-output":
        return search_main(args)
    if args.command == "monitor":
        return monitor_main(args)
    if args.command == "release-version-stop":
        return release_main(args)
    calibration = tuple(args.calibration) if args.calibration else None
    try:
        if args.command == "prompt":
            check_version_stops(args.output_root)
            _, inputs = web_slot(
                args.slot, args.schedule, args.prompt, calibration, args.matrix
            )
            sys.stdout.buffer.write(inputs["prompt_bytes"])
            sys.stdout.flush()
            print(f"sha256 {inputs['prompt']['sha256']}", file=sys.stderr)
            return 0
        if args.command == "attest":
            record = attest_slot(
                args.slot,
                args.schedule,
                args.prompt,
                outcome=args.outcome,
                attested_by=args.attested_by,
                evidence=args.evidence,
                started_at=args.started_at,
                ended_at=args.ended_at,
                output_root=args.output_root,
                calibration=calibration,
                matrix_path=args.matrix,
            )
        elif args.command == "run":
            record = run_local_slot(
                args.slot,
                args.schedule,
                args.prompt,
                output_root=args.output_root,
                calibration=calibration,
                matrix_path=args.matrix,
            )
        else:
            record = receive_export(
                args.slot,
                args.schedule,
                args.prompt,
                args.export,
                mode=args.mode,
                builder_version=args.builder_version,
                generation_date=args.generation_date,
                started_at=args.started_at,
                ended_at=args.ended_at,
                output_root=args.output_root,
                calibration=calibration,
                matrix_path=args.matrix,
            )
    except (
        RunnerError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        ValidationError,
    ) as exc:
        # Messages are fixed strings; rejected values are not printed.
        detail = str(exc) if isinstance(exc, RunnerError) else type(exc).__name__
        print(f"REFUSED: {detail}", file=sys.stderr)
        return EXIT_REFUSED
    except RecordInvalid as exc:
        print(
            f"RECORD INVALID: {args.slot} was claimed and run; run.json failed "
            "schema validation and was not written. The slot is consumed.",
            file=sys.stderr,
        )
        print_version_stop(exc, args.slot, getattr(args, "output_root", None))
        return EXIT_RECORD_INVALID
    except RecordWriteFailed as exc:
        print(
            f"RECORD NOT WRITTEN: {args.slot} was claimed; run.json could not be "
            "written. The slot is consumed.",
            file=sys.stderr,
        )
        print_version_stop(exc, args.slot, getattr(args, "output_root", None))
        return EXIT_RECORD_WRITE_FAILED
    except SignalInterrupt as exc:
        note = "record written" if exc.record_written else "no run.json written"
        print(f"INTERRUPTED: {args.slot}; {note}", file=sys.stderr)
        print_version_stop(exc, args.slot, getattr(args, "output_root", None))
        return 128 + exc.signum
    except CliVersionChanged as exc:
        print_status(exc.record, args.slot)
        print_version_stop(exc, args.slot, getattr(args, "output_root", None))
        return EXIT_VERSION_CHANGED
    print_status(record, args.slot)
    return 0 if record["status"] == "succeeded" else 1


def search_counts(document):
    events = document["events"]
    return {
        "slot_id": document["slot_id"],
        "events": len(events),
        "matched_events": sum(e["result"] == "match" for e in events),
        "not_searched_events": sum(e["result"] == "not-searched" for e in events),
        "matching_lines": sum(e["match_count"] for e in events),
        "record_list_check": document["record_list_check"],
    }


def search_main(args):
    slot_id = args.slot_id
    if not (SLOT_ID_RE.fullmatch(slot_id) and len(slot_id) <= 80):
        print("REFUSED: slot ID is neither STUDY-* nor CAL-*", file=sys.stderr)
        return EXIT_REFUSED
    slot_dir = Path(args.output_root) / slot_id
    if slot_dir.is_symlink() or not slot_dir.is_dir():
        print("REFUSED: slot folder not claimed", file=sys.stderr)
        return EXIT_REFUSED
    try:
        document = search_existing_slot(
            slot_dir,
            home=args.user_home,
            repo_root=args.repo_root,
            session_root=args.session_root,
            output=args.output,
            write=args.write,
        )
    except FileExistsError:
        print("REFUSED: the search record already exists", file=sys.stderr)
        return EXIT_REFUSED
    except (RunnerError, OSError, ValueError, ValidationError) as exc:
        detail = str(exc) if isinstance(exc, RunnerError) else type(exc).__name__
        print(f"REFUSED: {detail}", file=sys.stderr)
        return EXIT_REFUSED
    if args.write or args.output is not None:
        print(json.dumps(search_counts(document), sort_keys=True))
    else:
        print(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def print_status(record, slot_id):
    reasons = ",".join(record["failure_reasons"]) or "none"
    print(f"{record['status'].upper()}: {slot_id}; failure reasons: {reasons}")


def print_version_stop(exc, slot_id, output_root=None):
    if isinstance(exc, CliVersionChanged) or getattr(exc, "cli_version_changed", False):
        try:
            # A live claim is this process: once it ends, the gate sees a stop.
            gated = (
                output_root is not None
                and version_stop_basis(Path(output_root) / slot_id) is not None
            )
        except OSError:
            gated = False
        if gated:
            gate = "The next slot is refused until release-version-stop is run."
        else:
            gate = (
                "The runner could not leave a stop file in the slot folder, so "
                "the next slot is NOT refused automatically; do not start it."
            )
        print(
            f"{VERSION_STOP_MESSAGE}. {slot_id} keeps its record; do not delete or "
            f"rerun it. See {VERSION_AFTER_NAME} (or {VERSION_PENDING_NAME} if it "
            "is missing); stop the sequence and tell Jun. "
            f"{gate}",
            file=sys.stderr,
        )


def release_main(args):
    try:
        release_version_stop(
            args.slot_id,
            released_by=args.released_by,
            reason_file=args.reason_file,
            output_root=args.output_root,
        )
    except (
        RunnerError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        ValidationError,
    ) as exc:
        detail = str(exc) if isinstance(exc, RunnerError) else type(exc).__name__
        print(f"REFUSED: {detail}", file=sys.stderr)
        return EXIT_REFUSED
    print(f"RELEASED: {args.slot_id}; see {VERSION_RELEASE_NAME}")
    return 0


def monitor_main(args):
    try:
        if args.monitor_command == "reproduce":
            command = list(args.cli_command)
            if command[:1] == ["--"]:
                command = command[1:]
            record = monitor_reproduce(args.platform, command, args.output)
        else:
            record = monitor_idle(args.output)
    except (RunnerError, OSError, ValueError, KeyError, TypeError) as exc:
        detail = str(exc) if isinstance(exc, RunnerError) else type(exc).__name__
        print(f"REFUSED: {detail}", file=sys.stderr)
        return EXIT_REFUSED
    except RecordInvalid:
        print("RECORD INVALID: monitor record failed validation", file=sys.stderr)
        return EXIT_RECORD_INVALID
    changes = record["trigger_changes"]
    note = "interrupted; " if record["interrupted"] else ""
    print(f"MONITOR {record['purpose']}: {note}trigger-list changes: {changes}")
    return 1 if changes or record["interrupted"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
