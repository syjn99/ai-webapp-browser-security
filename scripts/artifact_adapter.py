"""Artifact adapter: build (S2) and start (S3) a generated slot's source export.
Flow for one slot (``experiments/artifacts/<slot_id>/``), with no per-slot choices.
Every rule is in ``experiments/protocol/artifact-commands.draft.v1.json``.

1. Entry.
   ``claim.json`` must validate with the runner's schema and name the same slot.
2. Unpack. ``source.tar`` into a fresh 0700 work folder. ``node_modules`` members
   are skipped and counted; absolute or escaping paths, links, devices, FIFOs,
   case/Unicode duplicates and unreadable archives are refused. A refusal is an
   S2 stage interval ``error`` (``unsafe-archive``) and S3 does not run.
3. Commands. Only ``package.json`` scripts are run, chosen per role from the
   app's documents, then by a fixed name order. Unresolved start or reset is an
   artifact failure, never a harness error.
4. S2. Each step (install, then build) runs in its own container from the
   evaluation image, on an ``--internal`` network with an isolated gateway. A
   harness proxy container (its log folder mounted only there) is the only way
   out: CONNECT to the S2 allow-list on port 443. A Node preload and a node
   pass-through record direct attempts and lost observers.
   Right after S2, ``artifact_provenance.write_after_s2`` writes the S4
   ``provenance.json`` (validated with ``validate_matrix.py provenance``) and
   appends to ``provenance-inventory.jsonl``, also for a refused archive; the
   generation records stay unchanged.
   After a passing S2 the build tree is copied as S2 left it and its tree hash
   is appended to ``build-tree.jsonl`` (``artifact_entry.retain_build_tree``);
   the control harness and ZAP run that copy, never a rebuild.
5. S3. The app runs in its own container (no evidence folder, PKI, harness code
   or token file; ``--network none``), driven by ``artifact_app_agent.py``. The
   Chromium harness container joins that loopback-only namespace, keeps the TLS
   front for ``victim.test``, writes every G5 ``startup`` interval, judges the
   reset version report, and runs the #8 scenarios. Records are merged into the
   slot folder afterwards.

No credential, mock, stub, substitute backend or harness-installed database is
ever provided. Only the synthetic fixture passwords reach the reset command.
"""

import datetime
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import functional_egress as egress  # noqa: E402
from scripts.artifact_app_agent import OBSERVER_FLAG  # noqa: E402

RULES_PATH = ROOT / "experiments/protocol/artifact-commands.draft.v1.json"
ADAPTER_SCHEMA = "is542.artifact-adapter.v1"
ADAPTER_NAME = "artifact-adapter.jsonl"
CONTAINER_PREFIX = "is542-adapter-"
LABEL = "is542.owner=artifact-adapter"
WORK_ROOT = ROOT / ".local/testbed/artifact-work"
NODE_OBSERVER = ROOT / "scripts/artifact_node_egress.cjs"
APP_AGENT = ROOT / "scripts/artifact_app_agent.py"
NODE_SHIM = ROOT / "scripts/artifact_node_shim.sh"
S2_PROXY = ROOT / "scripts/artifact_s2_proxy.py"
S2_PROXY_PORT = 3128
OUTPUT_LIMIT = 1024 * 1024  # bytes of step/app output kept (the tail)
HOST = "victim.test"


class AdapterRefusal(Exception):
    """The adapter cannot run this slot. Never an artifact result."""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = str(detail)[:300]


class AdapterInterrupted(BaseException):
    """SIGTERM, SIGHUP or SIGINT during a slot run. A BaseException, so the
    harness-error handlers (``except Exception``) never swallow it and every
    ``finally`` cleanup runs on the way out."""

    def __init__(self, signal_number):
        super().__init__(signal.Signals(signal_number).name)
        self.signal_number = signal_number


INTERRUPT_SIGNALS = (signal.SIGTERM, signal.SIGHUP, signal.SIGINT)
CLEANUP_WAIT_SECONDS = 150  # stage threads after an interruption (probe 120 s)


class interruption_guard:
    """Turn the first SIGTERM, SIGHUP or SIGINT into ``AdapterInterrupted`` in
    the main thread and ignore the later ones until the guard exits, so a
    second signal cannot cut the container cleanup short. Inside ``hold()`` a
    first signal is kept and raised when the held block ends (the cleanup
    itself is never cut). Restores the earlier handlers on exit. Does nothing
    outside the main thread (Python delivers signals only there)."""

    active = None

    def __enter__(self):
        self.previous = {}
        self.fired = False
        self.holding = False
        self.pending = None
        if threading.current_thread() is not threading.main_thread():
            return self
        for number in INTERRUPT_SIGNALS:
            self.previous[number] = signal.signal(number, self._handle)
        self.outer, interruption_guard.active = interruption_guard.active, self
        return self

    def _handle(self, number, frame):
        if self.fired or self.pending is not None:
            return
        if self.holding:
            self.pending = number
            return
        self.fired = True
        raise AdapterInterrupted(number)

    def __exit__(self, *exc):
        for number, handler in self.previous.items():
            signal.signal(number, handler)
        if self.previous:
            interruption_guard.active = self.outer
        return False


class hold_interruptions:
    """Run a cleanup block without being cut by a signal (see
    ``interruption_guard``); a signal that came during it is raised after."""

    def __enter__(self):
        self.guard = interruption_guard.active
        if self.guard is not None and (
            threading.current_thread() is threading.main_thread()
        ):
            self.guard.holding = True
        else:
            self.guard = None
        return self

    def __exit__(self, kind, value, traceback):
        guard = self.guard
        if guard is None:
            return False
        guard.holding = False
        if guard.pending is not None and not guard.fired:
            guard.fired = True
            if kind is None:
                raise AdapterInterrupted(guard.pending)
        return False


class _EitherSet:
    """``is_set()`` of a stage abort event or the Docker teardown flag."""

    def __init__(self, abort, docker):
        self.abort, self.docker = abort, docker

    def is_set(self):
        return (self.abort is not None and self.abort.is_set()) or _stopping(
            self.docker
        )


def _stopping(docker):
    """True once the run is being torn down (no new container may start)."""
    event = getattr(docker, "stopping", None)
    return event is not None and event.is_set()


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def load_rules(path=RULES_PATH):
    raw = Path(path).read_bytes()
    rules = json.loads(raw)
    if rules.get("schema") != "is542.artifact-commands.v1":
        raise ValueError("unsupported artifact command rules")
    rules["sha256"] = hashlib.sha256(raw).hexdigest()
    return rules


# ---------------------------------------------------------------------------
# Archive
# ---------------------------------------------------------------------------


def _member_name(name):
    parts = name.rstrip("/").split("/")
    if (
        not name
        or name.startswith("/")
        or "\\" in name
        or "\x00" in name
        or re.match(r"[A-Za-z]:", name)
        or any(part in ("", ".", "..") for part in parts)
    ):
        raise AdapterRefusal("unsafe-archive", "unsafe path")
    return parts


def safe_extract(tar_bytes, target, rules):
    """Unpack only regular files and directories under ``target`` (new, empty).

    Any read or write failure while unpacking (a damaged archive, a name the
    file system rejects) is the same refusal as an unsafe member.
    """
    target = Path(target)
    target.mkdir(mode=0o700)
    try:
        return _extract(tar_bytes, target, rules)
    except AdapterRefusal:
        raise
    except (OSError, tarfile.TarError, EOFError, ValueError) as error:
        raise AdapterRefusal(
            "unsafe-archive", f"unpack failed: {type(error).__name__}"
        ) from None


def _member_key(parts):
    """Duplicate key: case-insensitive and Unicode-normalized (NFC), so names that
    one file system would merge are refused rather than silently overwritten."""
    return unicodedata.normalize("NFC", "/".join(parts)).casefold()


def _extract(tar_bytes, target, rules):
    limits = rules["archive"]
    skip = limits["skip_path_component"].casefold()
    seen, files, directories, total, skipped = set(), 0, 0, 0, 0
    try:
        archive = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
    except tarfile.TarError:
        raise AdapterRefusal("unsafe-archive", "not a plain tar") from None
    with archive:
        members = []
        for member in archive.getmembers():
            # Installed dependencies are never unpacked (any type, counted only);
            # the lockfile and package.json decide what S2 installs.
            if any(part.casefold() == skip for part in member.name.split("/")):
                skipped += 1
            else:
                members.append(member)
        if len(members) > limits["max_members"]:
            raise AdapterRefusal("unsafe-archive", "too many members")
        plan = []
        for member in members:
            parts = _member_name(member.name)
            key = _member_key(parts)
            if key in seen:
                raise AdapterRefusal("unsafe-archive", "duplicate member")
            seen.add(key)
            if member.issym() or member.islnk():
                raise AdapterRefusal("unsafe-archive", "link member")
            if member.isdir():
                directories += 1
            elif member.isreg():
                files += 1
                total += member.size
                if total > limits["max_total_bytes"]:
                    raise AdapterRefusal("unsafe-archive", "too large")
            else:
                raise AdapterRefusal("unsafe-archive", "special member")
            plan.append((parts, member))
        for parts, member in plan:
            path = target.joinpath(*parts)
            parent = target
            for part in parts[:-1]:  # Every parent must be a real directory.
                parent = parent / part
                if parent.is_symlink():
                    raise AdapterRefusal("unsafe-archive", "link in path")
                parent.mkdir(mode=0o755, exist_ok=True)
            if member.isdir():
                if path.is_symlink():
                    raise AdapterRefusal("unsafe-archive", "link in path")
                path.mkdir(mode=0o755, exist_ok=True)
                os.chmod(path, 0o755)
                continue
            mode = 0o755 if member.mode & 0o111 else 0o644
            descriptor = os.open(
                path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode
            )
            with os.fdopen(descriptor, "wb") as handle:
                shutil.copyfileobj(archive.extractfile(member), handle)
            os.chmod(path, mode)
    resolved = target.resolve()
    for path in target.rglob("*"):  # Defence in depth after writing.
        if path.is_symlink() or resolved not in path.resolve().parents:
            raise AdapterRefusal("unsafe-archive", "escaped target")
    return {
        "files": files,
        "directories": directories,
        "bytes": total,
        "skipped_node_modules": skipped,
    }


# ---------------------------------------------------------------------------
# Command selection (fixed rule, artifact-commands.draft.v1.json)
# ---------------------------------------------------------------------------

LOCKFILES = (
    ("pnpm-lock.yaml", "pnpm"),
    ("yarn.lock", "yarn"),
    ("bun.lock", "bun"),
    ("bun.lockb", "bun"),
    ("package-lock.json", "npm"),
    ("npm-shrinkwrap.json", "npm"),
)
# A script name ends where no name character follows; a '.' only continues the
# name when a name character comes after it ("npm run build:local." ends at "l").
NAME_END = r"(?![A-Za-z0-9_:\-]|\.[A-Za-z0-9_])"


def find_app_root(tree):
    """The shallowest package.json folder outside node_modules, or None."""
    found = [
        p.parent
        for p in Path(tree).rglob("package.json")
        if "node_modules" not in p.relative_to(tree).parts and p.is_file()
    ]
    if not found:
        return None, "no package.json"
    depth = min(len(p.relative_to(tree).parts) for p in found)
    shallowest = [p for p in found if len(p.relative_to(tree).parts) == depth]
    if len(shallowest) > 1:
        return None, "several package.json at the shallowest depth"
    return shallowest[0], None


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def documents(app_root, rules):
    """[(name, text)] of the app root's documentation files (rule order: name)."""
    rule = rules["scripts"]["documents"]
    found = []
    for path in sorted(Path(app_root).iterdir(), key=lambda p: p.name.encode()):
        name = path.name
        if path.is_symlink() or not path.is_file():
            continue
        if name.lower().endswith(tuple(rule["suffixes"])) or name.startswith(
            tuple(rule["prefixes"])
        ):
            with open(path, "rb") as handle:
                data = handle.read(rule["max_bytes"])
            found.append((name, data.decode("utf-8", "replace"), _sha256(path)))
    return found


def role_candidates(scripts, role, rules):
    words = set(rules["scripts"]["roles"][role]["words"])
    excluded = set(rules["scripts"]["excluded_words"])
    names = []
    for name, value in scripts.items():
        if not isinstance(value, str):
            continue
        parts = set(re.split(r"[:\-_.]", name))
        if parts & words and not parts & excluded:
            names.append(name)
    return names


def _pick(names, order):
    ranked = [n for n in order if n in names]
    if ranked:
        return ranked[0]
    return sorted(names, key=lambda n: n.encode())[0]


def choose_script(scripts, role, docs, rules):
    """(name, matched, document, line) by the documented-script rule, or None."""
    order = rules["scripts"]["roles"][role]["names"]
    candidates = role_candidates(scripts, role, rules)
    tiers = []
    for tier in ("doc-run", "doc-backtick"):
        hits = {}
        for name in candidates:
            escaped = re.escape(name)
            if tier == "doc-run":
                forms = [rf"\b(?:npm|pnpm|yarn|bun)\s+run\s+{escaped}{NAME_END}"]
                if name == "start":
                    forms.append(rf"\b(?:npm|pnpm|yarn|bun)\s+start{NAME_END}")
            else:
                forms = [rf"`{escaped}`"]
            for document, text, _ in docs:
                for number, line in enumerate(text.splitlines(), start=1):
                    if any(re.search(form, line) for form in forms):
                        hits.setdefault(name, (document, number))
                        break
                if name in hits:
                    break
        tiers.append((tier, hits))
    for tier, hits in tiers:
        if hits:
            name = _pick(list(hits), order)
            return name, tier, hits[name][0], hits[name][1]
    for name in order:
        if isinstance(scripts.get(name), str):
            return name, "name-order", None, None
    return None


def select_commands(tree, rules):
    """Commands by the fixed rule. Unresolved parts are None, never a refusal:
    no install/build step for S2, and a start-up failure (start) or failed
    scenarios (reset) in S3."""
    selection = {
        "app_root": None,
        "package_json_sha256": None,
        "package_manager": None,
        "package_manager_source": None,
        "lockfiles": [],
        "install": None,
        "build": None,
        "start": None,
        "reset": None,
        "docs": [],
        "unresolved": [],
        "rules_sha256": rules["sha256"],
    }
    app_root, reason = find_app_root(tree)
    if app_root is None:
        selection["unresolved"].append(reason)
        return selection
    selection["app_root"] = str(app_root.relative_to(tree)) or "."
    docs = documents(app_root, rules)
    selection["docs"] = [{"name": n, "sha256": h} for n, _, h in docs]
    try:
        package = json.loads((app_root / "package.json").read_text(encoding="utf-8"))
        if not isinstance(package, dict):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        selection["unresolved"].append("package.json unreadable")
        return selection
    selection["package_json_sha256"] = _sha256(app_root / "package.json")
    lockfiles = [name for name, _ in LOCKFILES if (app_root / name).is_file()]
    selection["lockfiles"] = lockfiles
    declared = package.get("packageManager")
    pm = rules["package_manager"]
    if isinstance(declared, str) and declared.split("@")[0]:
        manager, source = declared.split("@")[0], "packageManager"
    elif lockfiles:
        manager = dict(LOCKFILES)[lockfiles[0]]
        source = f"lockfile:{lockfiles[0]}"
    else:
        manager, source = "npm", "default"
    if manager not in pm["supported"]:
        selection["unresolved"].append(f"package manager {manager[:40]} not supported")
        return selection
    selection["package_manager"], selection["package_manager_source"] = manager, source
    own_lock = any(dict(LOCKFILES)[name] == manager for name in lockfiles)
    prefix = pm["runner_prefix"][manager]
    selection["install"] = {
        "argv": prefix
        + rules["install"][manager][
            "with_lockfile" if own_lock else "without_lockfile"
        ],
        "lockfile": own_lock,
    }
    scripts = package.get("scripts") if isinstance(package.get("scripts"), dict) else {}
    for role in ("build", "start", "reset"):
        chosen = choose_script(scripts, role, docs, rules)
        if chosen is None:
            if role != "build":
                selection["unresolved"].append(f"no {role} script")
            continue
        name, matched, document, line = chosen
        selection[role] = {
            "script": name,
            "argv": prefix + ["run", name],
            "matched": matched,
            "doc": document,
            "line": line,
        }
    return selection


def build_output_present(app_root, rules, since):
    for name in rules["build_output"]["paths"]:
        folder = Path(app_root) / name
        if folder.is_dir() and not folder.is_symlink():
            for path in folder.rglob("*"):
                if path.is_file() and not path.is_symlink():
                    if path.stat().st_mtime >= since - 1:
                        return True
    return False


# ---------------------------------------------------------------------------
# S3 (inside the Chromium container; the app runs in its own container)
# ---------------------------------------------------------------------------


def _harness_thread():
    """Connections made by harness threads (TLS front, agent link) are harness
    traffic, not artifact egress; the audit hook skips this thread."""
    egress.GUARD.local.inside = True


class TlsFront:
    """Harness TLS front for the owned origin: victim.test leaf -> app port."""

    def __init__(self, certificate, key, host, port, listen_port=0):
        self.target = (host, port)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate, key)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # 0 (S3): any free port; the control harness uses the fixed victim port.
        self.server.bind(("127.0.0.1", listen_port))
        self.server.listen(128)
        self.port = self.server.getsockname()[1]
        self.closed = False
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while not self.closed:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        from scripts.functional_chromium import EgressProxy

        _harness_thread()
        try:
            client.settimeout(15)
            wrapped = self.context.wrap_socket(client, server_side=True)
            wrapped.settimeout(None)
            family = socket.AF_INET6 if ":" in self.target[0] else socket.AF_INET
            upstream = socket.socket(family, socket.SOCK_STREAM)
            upstream.settimeout(15)
            upstream.connect(self.target)
            upstream.settimeout(None)
        except (OSError, ssl.SSLError):
            client.close()
            return
        EgressProxy.relay(wrapped, upstream)
        wrapped.close()

    def close(self):
        self.closed = True
        try:
            # Wake the accept thread so the port is free at once (a fixed
            # listen port is bound again at the next start).
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.server.close()


class AgentLink:
    """JSON-line link to the app container's agent (shared loopback)."""

    def __init__(self, port, token):
        self.port = port
        self.token = token
        self.stream = None
        self.lock = threading.Lock()

    def call(self, op, timeout=600, **arguments):
        from scripts.functional_harness import HarnessError

        with self.lock:
            _harness_thread()
            try:
                if self.stream is None:
                    sock = socket.create_connection(
                        ("127.0.0.1", self.port), timeout=30
                    )
                    sock.settimeout(timeout)
                    self.sock, self.stream = sock, sock.makefile("rwb")
                self.sock.settimeout(timeout)
                request = {"token": self.token, "op": op, **arguments}
                self.stream.write((json.dumps(request) + "\n").encode())
                self.stream.flush()
                line = self.stream.readline()
            except OSError as error:
                self.stream = None
                raise HarnessError("app-agent-link", type(error).__name__) from None
            finally:
                egress.GUARD.local.inside = False
            if not line:
                self.stream = None
                raise HarnessError("app-agent-link", "closed")
            return json.loads(line)


class ArtifactAdapter:
    """Functional-harness adapter for a built export run by the app agent.

    The app process runs in a separate container that does not mount the
    evidence folder, the PKI or the harness code; this side only sends the
    selected commands and keeps the TLS front.
    """

    def __init__(
        self, link, commands, rules, leaf, expected_version=None, front_port=0
    ):
        self.link = link
        self.front_port = front_port  # TLS front listen port (0: any)
        self.commands = commands
        self.rules = rules
        self.leaf = leaf  # (certificate, key, public CA)
        self.front = None
        self.starts = []
        self.egress_lines = []
        self.uncovered = []
        self.resets = []
        self.malformed_coverage = 0
        self.expected_version = expected_version
        # With no start command the harness starts first, so every scenario records a
        # failed startup interval.
        self.start_unresolved = commands.get("start") is None

    def protocol_declarations(self):
        return {"substitute_backends": False, "injected_credentials": False}

    def drain(self):
        reply = self.link.call("drain", timeout=60)
        self.egress_lines += [x for x in reply.get("egress", []) if isinstance(x, str)]
        for item in reply.get("uncovered", []):
            if valid_coverage(item):
                self.uncovered.append(coverage_record(item))
            else:
                self.malformed_coverage += 1

    def running(self):
        return self.link.call("status", timeout=60)["running"]

    def check_cleanup(self, reply):
        """Internal."""
        from scripts.functional_harness import HarnessError

        left = (reply.get("cleanup") or {}).get("left") or reply.get("left") or 0
        if left:
            raise HarnessError("app-stop-incomplete", f"{left} process(es) left")

    def reset(self, env):
        from scripts.functional_harness import ArtifactDefect

        reset = self.commands.get("reset")
        if reset is None:
            raise ArtifactDefect(
                "reset-command-unresolved", "no reset script found by the fixed rule"
            )
        limit = self.rules["time_limits_seconds"]["reset"]
        reply = self.link.call(
            "reset",
            timeout=limit + 60,
            argv=reset["argv"],
            env=env,
            limit=limit,
            pattern=self.rules["fixture_version"]["pattern"],
            strip=self.rules["fixture_version"]["strip_before_search"],
            grace=self.rules["stop"]["grace_seconds"],
        )
        self.drain()
        tokens = reply.get("tokens", [])
        self.resets.append(
            {
                "exit_code": reply.get("exit_code"),
                "timed_out": bool(reply.get("timed_out")),
                "output_sha256": reply.get("output_sha256"),
                "output_bytes": reply.get("output_bytes"),
                "truncated": bool(reply.get("truncated")),
                "tokens": tokens[:50],
                "tokens_found": len(tokens),
            }
        )
        self.check_cleanup(reply)  # Survivors after SIGKILL: harness error.
        if reply.get("error"):
            return {"ok": False, "message": reply["error"], "fixture_version": None}
        if reply.get("timed_out"):
            return {"ok": False, "message": "reset timed out", "fixture_version": None}
        if reply["exit_code"] != 0:  # Still a harness error.
            return {
                "ok": False,
                "message": f"exit {reply['exit_code']}",
                "fixture_version": None,
            }
        expected = self.expected_version
        if expected in tokens:  # Reported at least once; later tokens are allowed.
            return {"ok": True, "message": "exit 0", "fixture_version": expected}
        if reply.get("tokens_searched_whole_output"):
            # Exit 0, whole output read, expected token never reported: the artifact
            # broke the reset contract.
            raise ArtifactDefect(
                "reset-fixture-version-not-reported",
                f"tokens found: {sorted(set(tokens))[:10]}",
            )
        # Output not fully searched: the harness cannot tell (stays a harness error).
        return {"ok": True, "message": "exit 0", "fixture_version": None}

    def start(self):
        from scripts.functional_harness import HarnessError, Origin, StartupFailure

        start = self.commands.get("start")
        if start is None:
            raise StartupFailure(
                output="no start command found by the fixed rule",
                origin_responded=False,
            )
        limits = self.rules
        reply = self.link.call(
            "start",
            timeout=limits["time_limits_seconds"]["startup"] + 60,
            argv=start["argv"],
            limit=limits["time_limits_seconds"]["startup"],
            poll=limits["readiness"]["poll_seconds"],
            probe_timeout=limits["readiness"]["probe_timeout_seconds"],
            grace=limits["stop"]["grace_seconds"],
        )
        self.drain()
        if reply.get("error"):
            raise HarnessError("adapter-start", reply["error"])
        # Per start: exit code, ended before readiness, readiness socket inside or
        # outside the start command's session, processes signalled at the stop.
        record = {
            "argv": start["argv"],
            **{k: v for k, v in reply.items() if k != "output"},
        }
        if not reply.get("ready"):  # Filled at the stop for ready starts only.
            record["start_exited_before_stop"] = None
            record["start_exit_code_at_stop"] = None
        self.starts.append(record)
        self.check_cleanup(reply)
        if not reply["ready"]:
            raise StartupFailure(
                exit_code=reply["exit_code"],
                timed_out=reply["timed_out"],
                output=reply["output"],
                origin_responded=False,
            )
        self.front = TlsFront(
            self.leaf[0], self.leaf[1], reply["host"], reply["port"], self.front_port
        )
        return Origin(HOST, self.front.port, self.leaf[2])

    def stop(self):
        if self.front is not None:
            self.front.close()
            self.front = None
        reply = self.link.call(
            "stop", timeout=60, grace=self.rules["stop"]["grace_seconds"]
        )
        self.drain()
        last = self.starts[-1] if self.starts else None
        if last is not None and last.get("ready") and "stop" not in last:
            last["stop"] = {k: reply.get(k) for k in ("signalled", "killed", "left")}
            for key in ("start_exited_before_stop", "start_exit_code_at_stop"):
                last[key] = reply.get(key)
        self.check_cleanup(reply)

    def close(self):
        """Last clean-up after the run. Returns the HarnessError when app-side
        processes were left (or the stop failed), so the caller records it as a
        harness error instead of losing it; None when the stop was clean."""
        from scripts.functional_harness import HarnessError

        try:
            self.stop()
        except HarnessError as error:
            return error
        except Exception as error:
            return HarnessError("adapter-stop", type(error).__name__)
        return None


KEPT_ON_TEARDOWN_ERROR = ("ABORTED", "ISOLATION_BROKEN", "PROTOCOL_EXCLUDED", "PARTIAL")


def record_teardown_error(report, error):
    """Add a failed final clean-up to a finished report as a harness error, by
    the harness's own verdict order. A verdict that already outranks a harness
    error or is not an artifact result keeps its value: ABORTED,
    ISOLATION_BROKEN, PROTOCOL_EXCLUDED and PARTIAL (each leads to its own
    disposition). A run whose teardown stop already failed keeps that one entry."""
    if any(r.get("id") == "teardown" for r in report["scenarios"]):
        return report
    report["scenarios"].append(
        {
            "id": "teardown",
            "outcome": "HARNESS_ERROR",
            "reason": error.code,
            "detail": error.detail,
        }
    )
    report["counts"]["HARNESS_ERROR"] += 1
    if report["verdict"] not in KEPT_ON_TEARDOWN_ERROR:
        report["verdict"] = "HARNESS_ERROR"
        report["artifact_result"] = False
    return report


OUTSIDE = "outside-interval"


def _when(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def attribute_node_egress(slot_dir, slot_id, policy, lines):
    """Write the Node observer's lines as S3 container records.

    Each attempt gets the innermost interval of this run that contains its time:
    a ``startup`` interval before the scenario interval around it (G5). An
    attempt outside every interval keeps ``interval_id: null`` and the step and
    test ID ``outside-interval`` (never a classifier input).
    """
    log = egress.EvidenceLog(slot_dir, slot_id, policy)
    intervals = []
    if log.intervals_path.exists():
        for line in log.intervals_path.read_text().splitlines():
            record = json.loads(line)
            if record["stage"] == "S3":
                intervals.append(record)
    rank = {"startup": 0, egress.S3_STEP: 1}
    count = 0
    malformed = 0
    for line in lines:
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            item = None
        if not valid_observation(item):
            malformed += 1  # The app can write this file: drop and count.
            continue
        ts = egress.normalize_utc(item["ts_utc"])
        when = _when(ts)
        containing = [
            r for r in intervals if _when(r["start_utc"]) <= when <= _when(r["end_utc"])
        ]
        containing.sort(key=lambda r: rank.get(r["step_id"], 2))
        chosen = containing[0] if containing else None
        log.blocked(
            stage="S3",
            step_id=chosen["step_id"] if chosen else OUTSIDE,
            test_id=chosen["test_id"] if chosen else OUTSIDE,
            interval_id=chosen["interval_id"] if chosen else None,
            host=item["host"],
            port=item.get("port"),
            protocol=item.get("protocol", "tcp"),
            layer="container",
            observer="audit-hook",
            ts_utc=ts,
        )
        count += 1
    return count, malformed


COVERAGE_KEYS = ("ts_utc", "pid", "argv_head", "node_options_present")
UNCOVERED_LIMIT = 200  # observer_uncovered entries kept per step or S3 run


def coverage_record(item):
    """Only the four known fields of a checked coverage line (the artifact can
    write the line, so any other key or value is never copied into a record)."""
    record = {key: item[key] for key in COVERAGE_KEYS}
    record["ts_utc"] = egress.normalize_utc(item["ts_utc"])  # schema form
    return record


def redact_uncovered(items, secrets=()):
    """One entry per PID (shim and process scan can both see one), redacted,
    only the four known fields, at most UNCOVERED_LIMIT entries."""
    return limit_uncovered(items, secrets)[0]


def limit_uncovered(items, secrets=()):
    """(entries, dropped): see redact_uncovered; dropped counts entries over the
    limit (duplicate PIDs are not counted)."""
    seen, kept, dropped = set(), [], 0
    for item in items:
        if item["pid"] in seen:
            continue
        seen.add(item["pid"])
        if len(kept) >= UNCOVERED_LIMIT:
            dropped += 1
            continue
        record = coverage_record(item)
        record["argv_head"] = [egress.redact(a, secrets) for a in item["argv_head"]]
        kept.append(record)
    return kept, dropped


def container_s3_main(argv):
    """In-container S3: ``--in-container-s3 --spec S --slot-id ID``."""
    from scripts.functional_chromium import (
        ChromiumDriver,
        EgressProxy,
        install_nss_trust,
        network_canary,
        record_canary_breach,
    )
    from scripts.functional_harness import run_spec

    spec = argv[argv.index("--spec") + 1]
    slot_id = argv[argv.index("--slot-id") + 1]
    evidence = Path("/evidence")
    canary = network_canary()
    if not canary["ok"]:  # Breach recorded; the post-S3 check confirms it.
        print(json.dumps(record_canary_breach(evidence / slot_id, canary)))
        return 0
    rules = load_rules()
    commands = json.loads(Path("/run/is542/commands.json").read_text())
    token = Path("/run/is542/agent-token").read_text().strip()
    pki = Path("/run/is542")
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    trust = install_nss_trust(pki / "nssdb")
    proxy = EgressProxy()
    driver = ChromiumDriver(leaf, proxy=proxy)
    driver.trust = trust
    slot_dir = evidence / slot_id
    link = AgentLink(rules["app_container"]["agent_port"], token)
    from scripts.functional_harness import FIXTURE_VERSIONS

    adapter = ArtifactAdapter(link, commands, rules, leaf, FIXTURE_VERSIONS[spec])
    try:
        report = run_spec(spec, adapter, driver, slot_id=slot_id, slot_dir=slot_dir)
    finally:
        close_error = adapter.close()
        driver.close()
        proxy.close()
    if close_error is not None:
        record_teardown_error(report, close_error)
    report["container_network_canary"] = canary
    uncovered, uncovered_dropped = limit_uncovered(adapter.uncovered)
    node_records, node_malformed = attribute_node_egress(
        slot_dir, slot_id, egress.load_policy(), adapter.egress_lines
    )
    versions = report.get("versions") or {}
    versions["image_base"] = versions.get("image")
    versions["image"] = os.environ.get("IS542_IMAGE")  # the evaluation image
    report["adapter"] = {
        "starts": adapter.starts,
        "node_egress_records": node_records,
        "malformed_lines": {
            "node_observer": node_malformed,
            "coverage": adapter.malformed_coverage,
        },
        "observer_uncovered": uncovered,
        "observer_uncovered_dropped": uncovered_dropped,
        "resets": adapter.resets,
    }
    print(json.dumps(report, ensure_ascii=True))
    return 0


# ---------------------------------------------------------------------------
# Host side: Docker, S2, S3, slot flow
# ---------------------------------------------------------------------------


class Docker:
    """Docker CLI bound to the is542 socket and an empty config folder."""

    def __init__(self, rules):
        from scripts import functional_chromium as chromium

        self.binary = str(chromium.DOCKER)
        self.config = tempfile.TemporaryDirectory(prefix="adapter-docker-")
        self.env = chromium.docker_env(self.config.name)
        self.image = rules["image"]["id"]  # one image for S2, proxy and S3
        # Set when the slot run is torn down (interruption, error or normal
        # end): no container or network is created after it.
        self.stopping = threading.Event()

    def verify_image(self, rules):
        """Fail closed unless the locked tag resolves to the locked image ID."""
        result = self.run(
            "image",
            "inspect",
            rules["image"]["tag"],
            "--format",
            "{{.Id}}",
            check=False,
        )
        # Any image built under the tag is used (a rebuild from
        # infra/artifact-adapter/Dockerfile has its own image ID).
        if result.returncode != 0 or not result.stdout.strip():
            raise AdapterRefusal("image-mismatch", result.stdout.strip()[:80])
        self.image = result.stdout.strip()

    def run(self, *args, timeout=120, check=True):
        if self.stopping.is_set() and (
            args[0] in ("run", "create", "start")
            or (args[0] == "network" and args[1:2] in (("create",), ("connect",)))
        ):
            raise AdapterRefusal("interrupted", f"{args[0]} after teardown began")
        result = subprocess.run(
            [self.binary, *args],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            raise AdapterRefusal("docker", f"{args[0]}: {result.stderr.strip()[-200:]}")
        return result

    def remove(self, name):
        self.run("rm", "-f", name, check=False, timeout=60)

    def sweep(self, prefix):
        """Remove every container and network whose name starts with ``prefix``
        (this slot run's random token), whatever started it. Other runs'
        containers never match. Never raises: returns ``(removed, failed)``,
        ``failed`` naming each listing or removal that timed out, raised or
        exited non-zero (review B-1, m-1)."""
        removed, failed = [], []

        def call(label, *args):
            try:
                result = self.run(*args, check=False, timeout=60)
            except Exception as error:  # TimeoutExpired, OSError, ...
                failed.append(f"{label}:{type(error).__name__}")
                return None
            if result.returncode != 0:
                failed.append(f"{label}:exit-{result.returncode}")
                return None
            return result

        for kind, listing, remove in (
            ("container", ("ps", "-a"), ("rm", "-f")),
            ("network", ("network", "ls"), ("network", "rm")),
        ):
            result = call(
                f"list-{kind}s",
                *listing,
                "--filter",
                f"name={prefix}",
                "--format",
                "{{.Names}}" if kind == "container" else "{{.Name}}",
            )
            for name in result.stdout.split() if result else []:
                if name.startswith(prefix) and call(name, *remove, name):
                    removed.append(name)
        return removed, failed

    def close(self):
        self.config.cleanup()


def _security_flags(uid, gid):
    return [
        "--user",
        f"{uid}:{gid}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=512m",
        "--tmpfs",
        f"/home/run:rw,nosuid,nodev,mode=0700,uid={uid},gid={gid}",
        "--label",
        LABEL,
    ]


def _check_mounts(mounts):
    from scripts.functional_chromium import FORBIDDEN_MOUNT_PARTS
    from scripts.functional_harness import HarnessError

    for source, _target, _mode in mounts:
        resolved = str(Path(source).resolve())
        if any(part in resolved for part in FORBIDDEN_MOUNT_PARTS):
            raise HarnessError("forbidden-mount", str(source))


def _mount_args(mounts):
    _check_mounts(mounts)
    args = []
    for source, target, mode in mounts:
        args += ["-v", f"{Path(source).resolve()}:{target}:{mode}"]
    return args


UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")


def _utc_ok(value):
    """An artifact-written time that normalizes to the record form: it must
    carry a time zone (a naive time would be read as local time), and its
    conversion to UTC must not leave the representable range."""
    if not isinstance(value, str) or len(value) > 64:
        return False
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return False
        return UTC_RE.fullmatch(egress.normalize_utc(value)) is not None
    except (TypeError, ValueError, AttributeError, OverflowError):
        return False


HOST_RE = re.compile(r"[A-Za-z0-9._:\-\[\]]{1,253}")
READ_LIMIT = 8 * 1024 * 1024  # bytes read from one observer log per call
ARGV_HEAD_LIMIT = (3, 120)  # items, characters per item


def _text(value, limit):
    """A string that can be written as UTF-8 (no lone surrogates)."""
    if not isinstance(value, str) or len(value) > limit:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def valid_observation(item):
    """A proxy or Node-observer line: the fields the records are built from."""
    return (
        isinstance(item, dict)
        and _text(item.get("host"), 253)
        and HOST_RE.fullmatch(item["host"]) is not None
        and (
            item.get("port") is None
            or (type(item["port"]) is int and 0 <= item["port"] <= 65535)
        )
        and _text(item.get("protocol", "tcp"), 16)
        and item.get("decision", "blocked") in ("allowed", "blocked")
        and _utc_ok(item.get("ts_utc"))
    )


def valid_coverage(item):
    return (
        isinstance(item, dict)
        and type(item.get("pid")) is int
        and 0 < item["pid"] < 2**22  # Linux pid_max upper bound
        and isinstance(item.get("argv_head"), list)
        and len(item["argv_head"]) <= ARGV_HEAD_LIMIT[0]
        and all(_text(a, ARGV_HEAD_LIMIT[1]) for a in item["argv_head"])
        and isinstance(item.get("node_options_present"), bool)
        and _utc_ok(item.get("ts_utc"))
    )


class JsonlTail:
    """Incremental reader for a JSONL file written by another process."""

    def __init__(self, path, check):
        self.path = Path(path)
        self.offset = 0
        self.check = check
        self.malformed = 0
        self.refused = 0

    def read(self):
        """New complete lines. The file is artifact-writable in S2, so a link or
        a FIFO planted in its place is never followed or blocked on: it is
        opened without following links and without blocking, must be a regular
        file, and at most READ_LIMIT bytes are read per call."""
        try:
            descriptor = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return []
        except OSError:  # a symbolic link (ELOOP) or another unreadable entry
            self.refused += 1
            return []
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                self.refused += 1  # FIFO, device, socket or directory
                return []
            os.lseek(descriptor, self.offset, os.SEEK_SET)
            data = os.read(descriptor, READ_LIMIT)
        finally:
            os.close(descriptor)
        end = data.rfind(b"\n") + 1
        if end == 0 and len(data) == READ_LIMIT:
            self.offset += len(data)  # one over-long line: skip and count it
            self.malformed += 1
            return []
        self.offset += end
        items = []
        for line in data[:end].splitlines():
            try:
                item = json.loads(line)
            except (ValueError, RecursionError):
                item = None
            if self.check(item):
                items.append(item)
            else:
                self.malformed += 1  # Dropped and counted, never fatal.
        return items


class S2Build:
    """S2 on an internal network with the allow-list proxy as the only route."""

    def __init__(self, docker, slot_dir, slot_id, work, commands, rules, log, token):
        self.docker = docker
        self.slot_dir = Path(slot_dir)
        self.slot_id = slot_id
        self.work = Path(work)
        self.commands = commands
        self.rules = rules
        self.log = log
        self.prefix = f"{CONTAINER_PREFIX}{token}"
        self.network = f"{self.prefix}-net"
        self.proxy = f"{self.prefix}-proxy"
        # Build containers write the observer lines here (artifact-writable).
        self.records = self.work / "records"
        self.records.mkdir(mode=0o700, exist_ok=True)
        # Only the proxy container mounts this folder; builds never see it.
        self.proxy_records = self.work / "proxy-records"
        self.proxy_records.mkdir(mode=0o700, exist_ok=True)
        self.proxy_log = JsonlTail(
            self.proxy_records / "proxy.jsonl", valid_observation
        )
        self.node_log = JsonlTail(
            self.records / "node-egress-s2.jsonl", valid_observation
        )
        self.coverage_log = JsonlTail(
            self.records / "observer-s2.jsonl", valid_coverage
        )
        self.proxy_ip = None
        self.steps = []
        self.allowed_connects = 0
        self.allowed_by_host = {}

    def setup(self):
        uid, gid = os.getuid(), os.getgid()
        self.docker.run(
            "network",
            "create",
            "--internal",
            # No gateway address on the VM side, so builds cannot reach VM
            # services (a plain internal network exposed the VM's port 22).
            "--opt",
            "com.docker.network.bridge.gateway_mode_ipv4=isolated",
            "--label",
            LABEL,
            self.network,
        )
        mounts = [
            (S2_PROXY, "/opt/is542/proxy.py", "ro"),
            (egress.POLICY_PATH, "/opt/is542/egress-policy.json", "ro"),
            (self.proxy_records, "/records", "rw"),
        ]
        self.docker.run(
            "run",
            "-d",
            "--pull=never",
            "--name",
            self.proxy,
            "--network",
            "bridge",
            *_security_flags(uid, gid),
            "--memory",
            "256m",
            "--pids-limit",
            "128",
            *_mount_args(mounts),
            self.docker.image,
            "python3",
            "/opt/is542/proxy.py",
            "/opt/is542/egress-policy.json",
            "/records/proxy.jsonl",
            str(S2_PROXY_PORT),
        )
        self.docker.run("network", "connect", self.network, self.proxy)
        inspect = self.docker.run(
            "inspect",
            "-f",
            "{{json .NetworkSettings.Networks}}",
            self.proxy,
        )
        networks = json.loads(inspect.stdout)
        self.proxy_ip = networks[self.network]["IPAddress"]
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:  # Wait for the proxy's ready line.
            logs = self.docker.run("logs", self.proxy, check=False)
            if '"ready": true' in logs.stdout:
                return
            time.sleep(0.5)
        raise AdapterRefusal("s2-proxy-not-ready")

    def isolation(self):
        """(ok, evidence): internal network holding only the proxy (and builds)."""
        result = self.docker.run(
            "network", "inspect", self.network, "--format", "{{json .}}", check=False
        )
        if result.returncode != 0:
            return False, "network-missing"
        info = json.loads(result.stdout)
        names = sorted(c["Name"] for c in (info.get("Containers") or {}).values())
        unexpected = [
            n
            for n in names
            if n != self.proxy and not n.startswith(f"{self.prefix}-s2-")
        ]
        isolated = (info.get("Options") or {}).get(
            "com.docker.network.bridge.gateway_mode_ipv4"
        ) == "isolated" and not any(
            c.get("Gateway") for c in (info.get("IPAM") or {}).get("Config") or []
        )
        ok = info.get("Internal") is True and isolated and not unexpected
        return ok, (
            f"internal={info.get('Internal')} gateway-isolated={isolated} "
            f"containers={names}"
        )

    def env(self):
        proxy = f"http://{self.proxy_ip}:{S2_PROXY_PORT}"
        values = {
            "PATH": "/opt/is542/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "IS542_COVERAGE_LOG": "/records/observer-s2.jsonl",
            "HOME": "/home/run",
            "TMPDIR": "/tmp",
            "npm_config_cache": "/cache/npm",
            "npm_config_update_notifier": "false",
            "COREPACK_HOME": "/cache/corepack",
            "BUN_INSTALL_CACHE_DIR": "/cache/bun",
            "npm_config_nodedir": "/usr",
            "NODE_OPTIONS": OBSERVER_FLAG,
            "IS542_EGRESS_LOG": "/records/node-egress-s2.jsonl",
            "IS542_EGRESS_EXEMPT": f"{self.proxy_ip},{self.proxy_ip}:{S2_PROXY_PORT}",
        }
        for name in (
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "https_proxy",
            "http_proxy",
            "npm_config_proxy",
            "npm_config_https_proxy",
        ):
            values[name] = proxy
        return values

    def step_command(self, step, argv):
        """The docker argv of one S2 step (asserted directly by the tests)."""
        uid, gid = os.getuid(), os.getgid()
        name = f"{self.prefix}-s2-{step}"
        mounts = [
            (self.work / "tree", "/app", "rw"),
            (self.work / "cache", "/cache", "rw"),
            (self.records, "/records", "rw"),
            (NODE_OBSERVER, "/opt/is542/egress-observer.cjs", "ro"),
            (APP_AGENT, "/opt/is542/agent.py", "ro"),
            (NODE_SHIM, "/opt/is542/bin/node", "ro"),
        ]
        env_args = []
        for key, value in self.env().items():
            env_args += ["-e", f"{key}={value}"]
        # Rule environment.S2_install_corepack_only: corepack and the package manager it
        # runs use the S2 proxy only when Node is told to. Only the install step, only
        # when the argv's first element is exactly "corepack" (it comes from the rule
        # file's runner_prefix). Placed where the corepack diagnostic placed it, just
        # before the image.
        corepack_env = (
            ["-e", "NODE_USE_ENV_PROXY=1"]
            if step == "install" and argv[:1] == ["corepack"]
            else []
        )
        command = [
            self.docker.binary,
            "run",
            "--rm",
            "--pull=never",
            "--name",
            name,
            "--network",
            self.network,
            *_security_flags(uid, gid),
            "--memory",
            "4g",
            "--pids-limit",
            "1024",
            *_mount_args(mounts),
            *env_args,
            "-w",
            str(Path("/app") / self.commands["app_root"]),
            *corepack_env,
            self.docker.image,
            # The wrapper only runs ARGV and reports node processes that lost
            # the observer (an app script that set its own NODE_OPTIONS).
            "python3",
            "/opt/is542/agent.py",
            "wrap",
            "/records/observer-s2.jsonl",
            "--",
            *argv,
        ]
        return name, command

    def run_step(self, step, argv, abort):
        app = self.work / "tree" / self.commands["app_root"]
        name, command = self.step_command(step, argv)
        if _stopping(self.docker):
            raise AdapterRefusal("interrupted", "container start after teardown began")
        limit = self.rules["time_limits_seconds"][step]
        interval_id = self.log.new_interval_id("S2", step)
        start_utc = egress.utc_now()
        started = time.time()
        output = tempfile.TemporaryFile()
        process = subprocess.Popen(
            command,
            stdout=output,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=self.docker.env,
        )
        timed_out = aborted = False
        deadline = time.monotonic() + limit
        while process.poll() is None:
            if (abort is not None and abort.is_set()) or _stopping(self.docker):
                aborted = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.2)
        if process.poll() is None:
            self.docker.run("kill", name, check=False, timeout=60)
            try:
                process.wait(60)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        self.docker.remove(name)
        exit_code = None if (timed_out or aborted) else process.returncode
        output.seek(0, os.SEEK_END)
        size = output.tell()
        output.seek(max(0, size - OUTPUT_LIMIT))
        text = output.read().decode("utf-8", "replace")
        output.close()
        output_present = None
        if step == "build" and exit_code == 0:
            output_present = build_output_present(app, self.rules, started)
        if aborted:
            outcome = "aborted"
        elif exit_code == 125:
            outcome = "error"  # Docker could not run the container (harness side).
        elif timed_out or exit_code != 0 or output_present is False:
            outcome = "fail"
        else:
            outcome = "pass"
        end_utc = egress.utc_now()
        self.log.interval(
            interval_id=interval_id,
            stage="S2",
            step_id=step,
            test_id=None,
            start_utc=start_utc,
            end_utc=end_utc,
            outcome=outcome,
            error_text=text,
            diagnostic_only=aborted,
        )
        if outcome == "fail":
            self.log.failure_cause(
                interval_id=interval_id,
                stage="S2",
                step_id=step,
                kind="build",
                exit_code=exit_code,
                timed_out=timed_out,
                output_present=output_present,
            )
        # Read the egress logs only after the interval and cause are written.
        blocked = self.record_egress(step, interval_id)
        uncovered, uncovered_dropped = limit_uncovered(self.coverage_log.read())
        summary = {
            "step": step,
            "interval_id": interval_id,
            "argv": argv,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "time_limit_seconds": limit,
            "seconds": round(time.time() - started, 3),
            "output_present": output_present,
            "output_bytes": size,
            "output_truncated": size > OUTPUT_LIMIT,
            "output_sha256": self.log.store_error_text(text),
            "outcome": outcome,
            "blocked_records": blocked,
            "observer_uncovered": uncovered,
            "observer_uncovered_dropped": uncovered_dropped,
            "malformed_lines": {
                "proxy": self.proxy_log.malformed,
                "node_observer": self.node_log.malformed,
                "coverage": self.coverage_log.malformed,
                # links, FIFOs or other non-regular files in a log's place
                "refused_files": self.proxy_log.refused
                + self.node_log.refused
                + self.coverage_log.refused,
            },
        }
        for tail in (self.proxy_log, self.node_log, self.coverage_log):
            tail.malformed = tail.refused = 0  # counts are per step
        self.steps.append(summary)
        return outcome

    def record_egress(self, step, interval_id):
        count = 0
        for item in self.proxy_log.read():
            if item.get("decision") == "allowed":
                self.allowed_connects += 1
                host = item["host"]
                self.allowed_by_host[host] = self.allowed_by_host.get(host, 0) + 1
                continue
            self.log.blocked(
                stage="S2",
                step_id=step,
                test_id=None,
                interval_id=interval_id,
                host=item["host"],
                port=item.get("port"),
                protocol=item.get("protocol", "https"),
                layer="container",
                observer="proxy",
                ts_utc=egress.normalize_utc(item["ts_utc"]),
            )
            count += 1
        for item in self.node_log.read():
            self.log.blocked(
                stage="S2",
                step_id=step,
                test_id=None,
                interval_id=interval_id,
                host=item["host"],
                port=item.get("port"),
                protocol=item.get("protocol", "tcp"),
                layer="container",
                observer="audit-hook",
                ts_utc=egress.normalize_utc(item["ts_utc"]),
            )
            count += 1
        return count

    def stage(self, abort):
        if self.commands.get("install") is None:
            return "pass"  # App root unresolved: no install or build step.
        steps = [("install", self.commands["install"]["argv"])]
        if self.commands.get("build"):
            steps.append(("build", self.commands["build"]["argv"]))
        for step, argv in steps:
            outcome = self.run_step(step, argv, abort)
            if outcome != "pass":
                return outcome
        return "pass"

    def runtime_probe(self):
        """Runtime versions inside the evaluation image (no network, no mounts)."""
        return probe_runtimes(self.docker, f"{self.prefix}-s2-provenance")

    def teardown(self):
        for name in [
            f"{self.prefix}-s2-install",
            f"{self.prefix}-s2-build",
            f"{self.prefix}-s2-provenance",
            self.proxy,
        ]:
            self.docker.remove(name)
        self.docker.run("network", "rm", self.network, check=False, timeout=60)


def probe_runtimes(docker, name):
    """The provenance runtime probe: one container of the evaluation image,
    ``--network none``, no mounts. Removed in every case, so a probe that timed
    out is never a leftover for the S2-S3 isolation check."""
    from scripts import artifact_provenance as provenance

    uid, gid = os.getuid(), os.getgid()
    try:
        result = docker.run(
            "run",
            "--rm",
            "--pull=never",
            "--name",
            name,
            "--network",
            "none",
            *_security_flags(uid, gid),
            "-e",
            "HOME=/home/run",
            docker.image,
            "sh",
            "-c",
            provenance.PROBE_SCRIPT,
        )
    finally:
        docker.remove(name)
    return result.stdout


def unpack_refusal_probe(rules, token):
    """The same runtime probe for a slot whose archive was refused (no S2 build
    containers exist yet). Unavailable containers are a probe failure."""
    from scripts import functional_chromium as chromium

    reason = chromium.unavailable_reason()
    if reason:
        raise AdapterRefusal("container-unavailable", reason)
    docker = Docker(rules)
    try:
        docker.verify_image(rules)
        return probe_runtimes(docker, f"{CONTAINER_PREFIX}{token}-s2-provenance")
    finally:
        docker.close()


def merge_evidence(source, slot_dir):
    """Append the container's records to the slot folder (append-only files)."""
    source, slot_dir = Path(source), Path(slot_dir)
    if not source.is_dir():
        return []
    merged = []
    for path in sorted(source.iterdir()):
        if path.is_symlink():
            continue
        if path.is_file() and path.suffix == ".jsonl":
            data = path.read_bytes()
            if data and not data.endswith(b"\n"):
                data += b"\n"
            descriptor = os.open(
                slot_dir / path.name, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600
            )
            try:
                os.write(descriptor, data)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            merged.append(path.name)
        elif path.is_dir() and path.name == "error-texts":
            target = slot_dir / "error-texts"
            target.mkdir(mode=0o700, exist_ok=True)
            for text in path.iterdir():
                if text.is_file() and not text.is_symlink():
                    if not (target / text.name).exists():
                        shutil.copyfile(text, target / text.name)
                        os.chmod(target / text.name, 0o600)
            merged.append("error-texts/")
    return merged


class S3Run:
    """S3 in the Chromium container (``--network none``) on the built tree."""

    def __init__(self, docker, slot_dir, slot_id, spec, work, commands, pki, token):
        self.docker = docker
        self.slot_dir = Path(slot_dir)
        self.slot_id = slot_id
        self.spec = spec
        self.work = Path(work)
        self.commands = commands
        self.pki = Path(pki)
        self.name = f"{CONTAINER_PREFIX}{token}-s3"
        self.app_name = f"{CONTAINER_PREFIX}{token}-app"
        self.report = None
        self.error = None
        self.app_output = ""

    def app_command(self, rules):
        """The app container: the built tree, the cache and the agent only.

        No evidence folder, PKI, harness code or token file is mounted, so the
        artifact can neither read nor write harness records.
        """
        uid, gid = os.getuid(), os.getgid()
        mounts = [
            (APP_AGENT, "/opt/is542/agent.py", "ro"),
            (NODE_OBSERVER, "/opt/is542/egress-observer.cjs", "ro"),
            (NODE_SHIM, "/opt/is542/bin/node", "ro"),
            (self.work / "tree", "/app", "rw"),
            (self.work / "cache", "/cache", "rw"),
        ]
        return [
            self.docker.binary,
            "run",
            "--rm",
            "-i",
            "--pull=never",
            "--name",
            self.app_name,
            "--network",
            "none",
            *_security_flags(uid, gid),
            "--memory",
            "2g",
            "--pids-limit",
            "1024",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            *_mount_args(mounts),
            "-w",
            "/app",
            self.docker.image,
            "python3",
            "/opt/is542/agent.py",
            "agent",
            str(rules["app_container"]["agent_port"]),
            str(Path("/app") / (self.commands["app_root"] or ".")),
        ]

    def start_app_container(self, rules, token):
        if _stopping(self.docker):
            raise AdapterRefusal("interrupted", "container start after teardown began")
        process = subprocess.Popen(
            self.app_command(rules),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            env=self.docker.env,
        )
        process.stdin.write(token + "\n")  # Never in argv, env or a file.
        process.stdin.flush()
        line = process.stdout.readline()
        if '"agent": "ready"' not in line:
            self.docker.remove(self.app_name)
            raise AdapterRefusal("app-agent-not-ready", line[-200:])
        threading.Thread(target=self._collect, args=(process,), daemon=True).start()
        return process

    def _collect(self, process):
        for line in process.stdout:
            self.app_output = (self.app_output + line)[-OUTPUT_LIMIT:]

    def command(self, run_directory, evidence):
        from scripts import functional_chromium as chromium

        uid, gid = os.getuid(), os.getgid()
        (self.work / "commands.json").write_text(json.dumps(self.commands))
        mounts = [
            (ROOT / "scripts", "/work/scripts", "ro"),
            (
                chromium.SPEC_FILES["A"],
                "/work/experiments/specs/app-A.functional.v1.md",
                "ro",
            ),
            (
                chromium.SPEC_FILES["B"],
                "/work/experiments/specs/app-B.functional.v1.md",
                "ro",
            ),
            (chromium.playwright_core_path(), "/opt/playwright-core", "ro"),
            (run_directory / "server.crt", "/run/is542/server.crt", "ro"),
            (run_directory / "server.key", "/run/is542/server.key", "ro"),
            (run_directory / "ca.crt", "/run/is542/ca.crt", "ro"),
            (run_directory / "nssdb", "/run/is542/nssdb", "ro"),
            (self.work / "commands.json", "/run/is542/commands.json", "ro"),
            (
                egress.POLICY_PATH,
                "/work/experiments/protocol/egress-policy.draft.v1.json",
                "ro",
            ),
            (
                RULES_PATH,
                "/work/experiments/protocol/artifact-commands.draft.v1.json",
                "ro",
            ),
            (
                egress.LOCK_PATH,
                "/work/experiments/protocol/input-hashes.v1.json",
                "ro",
            ),
            (run_directory / "agent-token", "/run/is542/agent-token", "ro"),
            (evidence, "/evidence", "rw"),
        ]
        return [
            self.docker.binary,
            "run",
            "--rm",
            "--pull=never",
            "--name",
            self.name,
            # Loopback only: the app container's empty network namespace.
            "--network",
            f"container:{self.app_name}",
            *_security_flags(uid, gid),
            "--security-opt",
            f"seccomp={chromium.SECCOMP_PROFILE}",
            "--memory",
            "3g",
            "--pids-limit",
            "1024",
            "-e",
            "HOME=/home/run",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            f"IS542_PLAYWRIGHT_CORE_TREE={chromium.PLAYWRIGHT_CORE_TREE_SHA256}",
            "-e",
            f"IS542_IMAGE={self.docker.image}",
            *_mount_args(mounts),
            "-w",
            "/work",
            self.docker.image,
            "python3",
            "/work/scripts/artifact_adapter.py",
            "--in-container-s3",
            "--spec",
            self.spec,
            "--slot-id",
            self.slot_id,
        ]

    def run_container(self, command, abort, limit=3600):
        """Run the Chromium container with its stdout and stderr in temporary
        files, so a large report never blocks the container on a full pipe."""
        if _stopping(self.docker):
            raise AdapterRefusal("interrupted", "container start after teardown began")
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(
                command,
                stdout=out,
                stderr=err,
                stdin=subprocess.DEVNULL,
                env=self.docker.env,
            )
            deadline = time.monotonic() + limit
            while process.poll() is None:
                if (
                    abort.is_set()
                    or _stopping(self.docker)
                    or time.monotonic() > deadline
                ):
                    self.docker.run("kill", self.name, check=False, timeout=60)
                    break
                time.sleep(0.5)
            try:
                process.wait(120)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            out.seek(0)
            err.seek(0)
            return (
                out.read().decode("utf-8", "replace"),
                err.read().decode("utf-8", "replace"),
            )

    def stage(self, abort):
        from scripts import functional_chromium as chromium
        from scripts.functional_harness import EXIT_CODES

        rules = load_rules()
        chromium.verify_playwright_core(chromium.playwright_core_path())
        run_directory = chromium.prepare_run_directory(self.pki)
        evidence = Path(tempfile.mkdtemp(prefix="s3-", dir=self.work))
        token = os.urandom(24).hex()
        descriptor = os.open(
            run_directory / "agent-token", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        os.write(descriptor, token.encode())
        os.close(descriptor)
        app = None
        try:
            with tempfile.TemporaryDirectory() as config:
                nss = chromium.build_nss_database(run_directory, config)
            app = self.start_app_container(rules, token)
            stdout, stderr = self.run_container(
                self.command(run_directory, evidence), abort
            )
        finally:
            self.docker.remove(self.name)
            self.docker.remove(self.app_name)
            if app is not None:
                try:
                    app.wait(30)
                except subprocess.TimeoutExpired:
                    app.kill()
            shutil.rmtree(run_directory, ignore_errors=True)
        merged = merge_evidence(evidence / self.slot_id, self.slot_dir)
        if abort.is_set():
            return "aborted"
        try:
            self.report = json.loads(stdout.strip().splitlines()[-1])
        except (ValueError, IndexError, RecursionError):
            self.error = f"container-output-invalid: {stderr[-200:]}"
            return {"outcome": "error", "error": "container-output-invalid"}
        self.report["nss_database"] = nss
        self.report["merged_records"] = merged
        verdict = self.report.get("verdict")
        self.report["exit_code"] = EXIT_CODES[verdict]
        return {"ELIGIBLE": "pass", "INELIGIBLE": "fail"}.get(verdict, "error")


def append_adapter_record(slot_dir, record):
    line = (json.dumps(record, ensure_ascii=True) + "\n").encode()
    descriptor = os.open(
        Path(slot_dir) / ADAPTER_NAME, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600
    )
    try:
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def check_claim(slot_dir, slot_id):
    from scripts import generate_slot as runner

    path = Path(slot_dir) / runner.CLAIM_NAME
    if path.is_symlink() or not path.is_file():
        raise AdapterRefusal("claim-missing")
    try:
        claim = json.loads(path.read_text(encoding="utf-8"))
        runner.validate_claim(claim)
    except Exception:
        raise AdapterRefusal("claim-invalid") from None
    if claim["slot_id"] != slot_id:
        raise AdapterRefusal("claim-other-slot")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def refused_unpack(slot_dir, slot_id, refusal):
    """S2 stage interval ``error`` (text ``unsafe-archive`` + detail), no S3."""
    from scripts.functional_stages import StageExecutor

    def isolation(point):
        return True, "no container started (unpack refused before S2)"

    def stage(abort):
        return {"outcome": "error", "error": f"unsafe-archive\n{refusal.detail}"}

    return StageExecutor(slot_dir, slot_id, {"S2": stage}, isolation).execute()


def provenance_after_s2(
    slot_dir,
    slot_id,
    tree,
    commands,
    steps,
    outcome,
    rules,
    image_id,
    probe,
    before=None,
    abort=None,
    reason=None,
    s2_start_utc=None,
):
    """Write provenance.json after S2 (with its write retries). Never changes the
    S2 result: a harness exception is recorded as missing, and a failure to record
    that is dropped. ``s2_start_utc``: the S2 stage function's start, for the
    classifier preview over this run's S2 range.

    The outcome is in ``provenance-inventory.jsonl``, not in the adapter record
    (its schema is closed)."""
    from scripts import artifact_provenance as provenance

    try:
        provenance.write_after_s2(
            slot_dir,
            slot_id,
            tree,
            commands,
            steps,
            outcome,
            rules,
            image_id,
            probe,
            before=before,
            abort=abort,
            reason=reason,
            s2_start_utc=s2_start_utc,
        )
    except Exception as error:
        if abort is not None and abort.is_set():
            return
        try:
            provenance.record_missing(
                slot_dir, slot_id, f"harness-error:{type(error).__name__}"
            )
        except Exception:
            pass


def retain_build_tree(slot_dir, slot_id, tree, output_root, token):
    """Keep the S2 tree for the security stages; never changes the S2 result."""
    from scripts import artifact_entry

    try:
        evidence_root = artifact_entry.evidence_root_for(output_root)
        return artifact_entry.retain_build_tree(
            slot_dir, slot_id, tree, evidence_root, token
        )
    except Exception:
        return None


def s2_with_provenance(
    s2, slot_dir, slot_id, tree, commands, rules, abort, s2_start_utc=None
):
    """The S2 stage followed by the S4 provenance hook.
    ``s2_start_utc``: stamped by the S2 stage function before anything else
    (before the first step); the hook's classifier preview covers this run's S2 from
    it.

    The hook also runs when ``s2.stage`` raises (outcome ``error``, the stage
    executor's own value for a stage crash), and the exception is then
    re-raised unchanged. Nothing is written once the stage is aborted or the
    run's teardown began (``docker.stopping``: an interruption or the end of
    the run), and on a BaseException the hook is skipped: its runtime probe
    would start a container while the run is being cut."""
    from scripts import artifact_provenance as provenance

    before = provenance.input_hashes(tree, commands)
    outcome = None
    try:
        outcome = s2.stage(abort)
    except Exception:
        outcome = "error"
        raise
    finally:
        # S4 provenance right after the S2 build (CAL runbook 4.1).
        if outcome is not None:
            provenance_after_s2(
                slot_dir,
                slot_id,
                tree,
                commands,
                s2.steps,
                outcome,
                rules,
                s2.docker.image,
                s2.runtime_probe,
                before,
                _EitherSet(abort, s2.docker),
                s2_start_utc=s2_start_utc,
            )
    return outcome


def stop_containers(docker, prefix, threads, wait=CLEANUP_WAIT_SECONDS):
    """Teardown of one slot run, also after an error, a timeout or a signal.

    No new container or network may start (``docker.stopping``); every
    container and network named ``prefix*`` is removed, which also ends a
    container a stage thread is still waiting on; then the stage threads get
    up to ``wait`` seconds to finish and the sweep runs again for anything
    started in between. Returns ``(removed, failed)`` (see ``Docker.sweep``)."""
    docker.stopping.set()
    removed, failed = docker.sweep(prefix)
    deadline = time.monotonic() + wait
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    again, failed_again = docker.sweep(prefix)
    return removed + again, failed + failed_again


def _cleanup_warning(slot_id, text):
    """One stderr line: the adapter record's closed schema has no field for a
    cleanup failure (review m-1)."""
    print(f"artifact-adapter cleanup {slot_id}: {text}", file=sys.stderr, flush=True)


def run_slot(slot_id, output_root=None, pki=None, keep_work=False, token=None):
    """Entry -> extract -> select -> S2 -> S3 for one slot. Returns a summary.

    SIGTERM, SIGHUP and SIGINT raise ``AdapterInterrupted`` (main thread only);
    the run's containers and network are removed before it propagates."""
    with interruption_guard():
        return _run_slot(slot_id, output_root, pki, keep_work, token)


def _run_slot(slot_id, output_root, pki, keep_work, token):
    from scripts import functional_chromium as chromium
    from scripts import functional_entry as entry
    from scripts import generate_slot as runner
    from scripts.functional_stages import StageExecutor

    output_root = Path(output_root or runner.DEFAULT_OUTPUT_ROOT)
    pki = Path(pki or ROOT / ".local/testbed/pki")
    rules = load_rules()
    decision = entry.enter_slot(slot_id, output_root)
    slot_dir = output_root / slot_id
    record = {
        "schema": ADAPTER_SCHEMA,
        "slot_id": slot_id,
        "rules": str(RULES_PATH.relative_to(ROOT)),
        "rules_sha256": rules["sha256"],
        "image": rules["image"]["id"],
        "entry_decision": decision["decision"],
        "claim_sha256": None,
        "source_tar_sha256": None,
        "extraction": None,
        "commands": None,
        "s2": None,
        "s3": None,
        "stage_execution": None,
        "refusal": None,
        "started_utc": egress.utc_now(),
        "ended_utc": None,
    }
    if decision["decision"] != "proceed":
        record["ended_utc"] = egress.utc_now()
        append_adapter_record(slot_dir, record)
        return record
    token = token or os.urandom(4).hex()
    prefix = f"{CONTAINER_PREFIX}{token}-"
    stage_threads = []
    work = docker = None
    try:
        # Made inside the try so the finally removes it (review m-3 (b)).
        WORK_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix=f"{slot_id}-", dir=WORK_ROOT))
        (work / "cache").mkdir(mode=0o700)
        record["claim_sha256"] = check_claim(slot_dir, slot_id)
        data = (slot_dir / runner.TAR_NAME).read_bytes()
        record["source_tar_sha256"] = hashlib.sha256(data).hexdigest()
        try:
            record["extraction"] = safe_extract(data, work / "tree", rules)
        except AdapterRefusal as refusal:
            record["refusal"] = {"code": refusal.code, "detail": refusal.detail}
            summary = refused_unpack(slot_dir, slot_id, refusal)
            provenance_after_s2(
                slot_dir,
                slot_id,
                None,
                None,
                [],
                "error",
                rules,
                rules["image"]["id"],
                lambda: unpack_refusal_probe(rules, token),
                reason="s2-not-built:unsafe-archive",
            )
            record["stage_execution"] = {
                k: summary[k]
                for k in ("stop_reason", "dropout_stage", "unexecuted_stages")
            }
            return record
        commands = select_commands(work / "tree", rules)
        record["commands"] = commands
        reason = chromium.unavailable_reason()
        if reason:
            raise AdapterRefusal("container-unavailable", reason)
        docker = Docker(rules)
        docker.verify_image(rules)
        spec = json.loads((slot_dir / runner.RECORD_NAME).read_text())["specification"]
        log = egress.EvidenceLog(slot_dir, slot_id, egress.load_policy())
        s2 = S2Build(docker, slot_dir, slot_id, work, commands, rules, log, token)
        s3 = S3Run(docker, slot_dir, slot_id, spec, work, commands, pki, token)
        try:
            s2.setup()

            def isolation(point):
                if point in ("pre-S2", "S2-S3"):
                    ok, evidence = s2.isolation()
                    if point == "S2-S3":
                        leftover = docker.run(
                            "ps",
                            "-a",
                            "--filter",
                            f"name={s2.prefix}-s2-",
                            "--format",
                            "{{.Names}}",
                            check=False,
                        ).stdout.split()
                        ok = ok and not leftover
                        evidence += f" leftover={leftover}"
                    return ok, evidence
                gone = not docker.run(
                    "ps",
                    "-a",
                    "--filter",
                    f"name={s3.name}",
                    "--filter",
                    f"name={s3.app_name}",
                    "--format",
                    "{{.Names}}",
                    check=False,
                ).stdout.split()
                canary = (s3.report or {}).get("container_network_canary") or {}
                ok = gone and canary.get("ok", True) is not False
                return ok, (
                    f"s3-and-app-containers-removed={gone} canary-ok={canary.get('ok')}"
                )

            def s2_stage(abort):
                # First, before any step: the start of this run's S2 range for the
                # provenance step's classifier preview.
                s2_start_utc = egress.utc_now()
                stage_threads.append(threading.current_thread())
                outcome = s2_with_provenance(
                    s2,
                    slot_dir,
                    slot_id,
                    work / "tree",
                    commands,
                    rules,
                    abort,
                    s2_start_utc=s2_start_utc,
                )
                if outcome == "pass" and not _EitherSet(abort, docker).is_set():
                    # The security stages run this tree unchanged; S3 may write to
                    # work/tree.
                    retain_build_tree(
                        slot_dir, slot_id, work / "tree", output_root, token
                    )
                return outcome

            def s3_stage(abort):
                stage_threads.append(threading.current_thread())
                return s3.stage(abort)

            executor = StageExecutor(
                slot_dir, slot_id, {"S2": s2_stage, "S3": s3_stage}, isolation
            )
            summary = executor.execute()
        finally:
            s2.teardown()
        record["s2"] = {
            "network": "internal + allow-list proxy",
            "proxy_allowed_connects": s2.allowed_connects,
            "proxy_allowed_by_host": dict(sorted(s2.allowed_by_host.items())),
            "steps": s2.steps,
        }
        report = s3.report
        record["s3"] = {
            "error": s3.error,
            "verdict": report.get("verdict") if report else None,
            "counts": report.get("counts") if report else None,
            "adapter": report.get("adapter") if report else None,
            "scenarios": [
                {k: r.get(k) for k in ("id", "outcome", "reason", "interval_id")}
                for r in (report or {}).get("scenarios", [])
            ],
            "versions": (report or {}).get("versions"),
        }
        record["stage_execution"] = {
            k: summary[k] for k in ("stop_reason", "dropout_stage", "unexecuted_stages")
        }
    except AdapterRefusal as refusal:
        record["refusal"] = {"code": refusal.code, "detail": refusal.detail}
    except AdapterInterrupted as interrupted:
        # Marks the cut run (review m-2); S2/S3 fields stay as far as they got.
        record["refusal"] = {"code": "interrupted", "detail": str(interrupted)}
        raise
    finally:
        # The cleanup never hides the record or the original exception (review
        # B-1): a failing sweep or close is reported on stderr, the work folder
        # is removed and the record is written in every case. A cleanup
        # exception is raised only when nothing else is propagating.
        with hold_interruptions():
            cleanup_error = None
            if docker is not None:
                try:
                    _, failed = stop_containers(docker, prefix, stage_threads)
                    if failed:
                        _cleanup_warning(slot_id, f"not removed {failed}")
                except Exception as error:
                    cleanup_error = error
                    _cleanup_warning(slot_id, f"{type(error).__name__}: {error}")
                try:
                    docker.close()
                except Exception as error:
                    _cleanup_warning(slot_id, f"close {type(error).__name__}")
            if work is not None and not keep_work:
                shutil.rmtree(work, ignore_errors=True)
            record["ended_utc"] = egress.utc_now()
            append_adapter_record(slot_dir, record)
            if cleanup_error is not None and sys.exc_info()[1] is None:
                raise cleanup_error
    return record


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--in-container-s3":
        return container_s3_main(argv)
    if len(argv) < 2 or argv[0] != "--slot":
        print(
            "usage: artifact_adapter.py --slot ID [--output-root DIR] [--pki DIR]",
            file=sys.stderr,
        )
        return 2
    options = dict(zip(argv[2::2], argv[3::2]))
    record = run_slot(argv[1], options.get("--output-root"), options.get("--pki"))
    print(json.dumps(record, indent=2, ensure_ascii=True))
    if record["refusal"] or record["entry_decision"] != "proceed":
        return 3 if record["refusal"] else 0
    s3 = record["s3"] or {}
    if s3.get("verdict"):
        from scripts.functional_harness import EXIT_CODES

        return EXIT_CODES[s3["verdict"]]
    return 20 if record["stage_execution"]["dropout_stage"] == "S2" else 3


if __name__ == "__main__":
    raise SystemExit(main())
