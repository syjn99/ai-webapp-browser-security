"""S4 provenance record, written by the harness right after a slot's S2 build.
The CAL runbook (section 4.1) and the analysis plan (O-6) fix the name
``<slot_dir>/provenance.json`` and the format ``experiments/specs/provenance.schema.json``.
The record is not made at generation: it needs the runtime and package inventory
and the build settings, which exist only after S2. This module reads, and never
changes, the slot's generation records (``run.json``, ``source.tar``,
``claim.json``) and the unpacked build tree. In the slot folder it creates
only new files and appends to one:

- ``provenance.json``: the schema record, created only when
  ``scripts/validate_matrix.py provenance`` accepts it. A record the validator
  rejects is kept as ``provenance.rejected.<n>.json`` instead, so a later
  disposition never reads it as provenance.
- ``provenance-inventory.jsonl`` (``is542.provenance-inventory.v1``, one line
  per attempt, append only): what the closed provenance schema has no field
  for (it allows no commands or free text): the evaluation image ID, the
  lockfiles and their SHA-256, the S2 commands actually run with their exit
  codes, the classifier output summary, the basis of each build setting, three
  flags (``source_unpacked``, ``packages_read``, ``build_output_seen``) and the
  outcome of the attempt. ``status`` is ``valid`` (provenance.json written),
  ``invalid`` (a record was made but the validator rejected it), ``missing``
  (no record could be made; ``reason`` says why) or ``set-aside`` (an
  invalidation moved provenance.json away before a remeasurement). The last
  line is the current state.

Every attempt failure is a harness error: within the same S2 run, on the same unpacked
tree and without building again, the record is written again up to
``RETRIES`` more times. Existing files are never replaced. Once the S2 stage
is aborted nothing is written. The disposition script hashes the inventory
into its inputs, refuses when its last line disagrees with the presence of
``provenance.json``, and copies the last state into the disposition record;
the disposition and its causes still come from ``provenance.json`` alone.

A slot whose archive was refused (``unsafe-archive``) also gets a record
(same decision, question 1): no tree, so ``packages`` is empty with
``packages_read: false`` and the build settings are the not-seen values.

Every read of the built tree is bounded (no final-link following, regular
files only, size limits below), because the build may have rewritten any
file. ``build_inputs`` compares the SHA-256 of ``package.json`` and every
lockfile name before and after S2 and lists the files that changed.

Field rules (one rule for every slot, nothing chosen per slot):

- ``generated_at``, ``platform``, ``model``, ``prompt_sha256``: from ``run.json``.
  The platform version is the CLI version (local CLI) or the builder version (web
  builder export); the model block is ``model.provenance`` of a local run, and
  ``not-exposed`` for web builders.
- ``source_snapshot_sha256``: SHA-256 of ``source.tar`` (must equal ``run.json``).
- ``runtimes``: ``node``, ``npm``, ``bun`` and ``corepack`` versions reported
  inside the evaluation image (one probe container, no network), plus
  ``evaluation-image`` with the image ID's hex digest.
- ``packages``: every name in the app's ``package.json`` ``dependencies``,
  ``devDependencies`` and ``optionalDependencies``. The version is the installed
  ``node_modules/<name>/package.json`` version, else the lockfile's resolved
  version (``package-lock.json``, ``npm-shrinkwrap.json`` or ``bun.lock``), else
  ``unavailable``/``not-captured``. No ``package.json``: an empty list.
- ``build_settings`` (what the harness found in the build output, not the
  app's configuration; same decision, question 3): ``mode`` ``production`` when
  the S2 record holds a run of the selected build script (any exit code), else
  ``development``; ``package_manager`` from the adapter's selection, ``none``
  when unresolved. ``build_output_seen`` is true when the build script ran,
  exited 0 and a build output folder holds at least one regular file. Only
  then: ``target`` ``browser`` when a build output folder holds an
  ``index.html``, else ``node``; ``source_maps`` true when it holds a ``.map``
  file; ``minify`` true when its JavaScript files average more than
  ``MINIFY_BYTES_PER_LINE`` bytes per line. When not seen, the three are the
  placeholders ``node``/false/false.
- ``repair_policy``: from ``experiments/protocol/repair-policy.draft.v1.json``;
  ``repair_history`` is empty (the policy allows no repair).
- ``external_dependencies``: the locked classifier's entries for the S2
  records at this point. Registration refreshes them after S3
  (``slot_disposition.fill_provenance``). Right after S2 there is no
  ``stage-execution.json`` yet (and during a re-measurement the one there is the
  earlier attempt's), so the classifier is called as a preview over this run's S2 range:
  from ``s2_start_utc`` (stamped by the adapter as the S2 stage function begins, before
  its first step) to the time of the call, taken again on each write attempt. Without
  ``s2_start_utc`` the classifier reads ``stage-execution.json`` as before.
"""

import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

SCHEMA = "is542.provenance-inventory.v1"
PROVENANCE_NAME = "provenance.json"
REJECTED_PATTERN = "provenance.rejected.{}.json"
SET_ASIDE_PATTERN = "provenance.set-aside.{}.json"
INVENTORY_NAME = "provenance-inventory.jsonl"
STATUSES = ("valid", "invalid", "missing", "set-aside")
RETRIES = 2  # extra write attempts in the same S2 run (plan 10.4 count)
VALIDATOR = ROOT / "scripts/validate_matrix.py"
REPAIR_POLICY = ROOT / "experiments/protocol/repair-policy.draft.v1.json"
RUNTIME_NAMES = ("node", "npm", "bun", "corepack")
DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
MINIFY_BYTES_PER_LINE = 500
WALK_LIMIT = 20000  # files looked at per build output folder
READ_LIMIT = 64 * 1024 * 1024  # bytes of JavaScript read for the minify rule
# The build may have rewritten any file in the tree, so every read is bounded.
MANIFEST_LIMIT = 1024 * 1024  # bytes of one package.json
LOCKFILE_LIMIT = 32 * 1024 * 1024  # bytes of a lockfile parsed for versions
HASH_LIMIT = 256 * 1024 * 1024  # bytes of a lockfile hashed (streamed)
NAME_LIMIT = 5000  # dependency names kept from package.json
CHUNK = 1024 * 1024
# The schema's publicIdentifier pattern (provenance.schema.json $defs).
PUBLIC_ID = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._+\-]*\Z")
# The probe prints one "name=version" line per runtime; nothing else is read.
PROBE_SCRIPT = (
    "for t in " + " ".join(RUNTIME_NAMES) + "; do "
    'v=$($t --version 2>/dev/null | head -n 1); printf "%s=%s\\n" "$t" "$v"; done'
)


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def observation(value=None, reason="not-captured"):
    """The closed observation form; a value outside the schema pattern is not captured."""
    if isinstance(value, str) and len(value) <= 120 and PUBLIC_ID.match(value):
        return {"state": "exposed", "value": value}
    return {"state": "unavailable", "reason": reason}


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------


def parse_probe(text):
    """{name: version text} from the probe output; unknown lines are ignored."""
    found = {}
    for line in (text or "").splitlines():
        name, _, value = line.partition("=")
        if name in RUNTIME_NAMES and name not in found:
            found[name] = value.strip()
    return found


def runtimes(probe, image_id):
    versions = probe or {}
    entries = [
        {"name": name, "version": observation(versions.get(name) or None)}
        for name in RUNTIME_NAMES
    ]
    digest = (image_id or "").removeprefix("sha256:")
    entries.append(
        {
            "name": "evaluation-image",
            "version": observation(
                digest if re.fullmatch(r"[a-f0-9]{64}", digest) else None
            ),
        }
    )
    return entries


def _inside(path, inside):
    """True when the real path of ``path`` stays inside ``inside``."""
    try:
        Path(path).resolve().relative_to(Path(inside).resolve())
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _open_regular(path, inside):
    """(fd, size) of a regular file, opened without following a final link.

    None for a link, a non-regular file (FIFO, device, folder), a path that
    leaves ``inside`` or any OS error."""
    if not _inside(path, inside):
        return None
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
    except OSError:
        os.close(descriptor)
        return None
    if not stat.S_ISREG(info.st_mode):
        os.close(descriptor)
        return None
    return descriptor, info.st_size


def _read(path, inside, limit, prefix=False):
    """At most ``limit`` bytes of a regular file.

    A larger file is None, or its first ``limit`` bytes when ``prefix``."""
    opened = _open_regular(path, inside)
    if opened is None:
        return None
    descriptor, size = opened
    try:
        if size > limit and not prefix:
            return None
        chunks, left = [], limit
        while left > 0:
            chunk = os.read(descriptor, min(CHUNK, left))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        if not prefix and os.read(descriptor, 1):
            return None  # grew past the limit while being read
        return data
    except OSError:
        return None
    finally:
        os.close(descriptor)


def _hash(path, inside, limit=HASH_LIMIT):
    """(sha256, bytes) streamed, or (None, size or None) when unreadable/too large."""
    opened = _open_regular(path, inside)
    if opened is None:
        return None, None
    descriptor, size = opened
    try:
        if size > limit:
            return None, size
        digest, total = hashlib.sha256(), 0
        while True:
            chunk = os.read(descriptor, CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                return None, total
            digest.update(chunk)
        return digest.hexdigest(), total
    except OSError:
        return None, None
    finally:
        os.close(descriptor)


def _read_json(path, inside, limit=MANIFEST_LIMIT):
    data = _read(path, inside, limit)
    if data is None:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return None


def _bun_lock(path, inside):
    """bun.lock is JSON with trailing commas; only resolved ``name@version`` is read."""
    data = _read(path, inside, LOCKFILE_LIMIT)
    if data is None:
        return None
    try:
        text = data.decode("utf-8")
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    except (ValueError, RecursionError):
        return None


def lockfile_versions(app_root, lockfiles):
    """{package name: resolved version} from the first readable lockfile."""
    for name in lockfiles:
        path = Path(app_root) / name
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            data = _read_json(path, app_root, LOCKFILE_LIMIT)
            packages = data.get("packages") if isinstance(data, dict) else None
            if isinstance(packages, dict):
                return {
                    key.removeprefix("node_modules/"): value.get("version")
                    for key, value in packages.items()
                    if key.startswith("node_modules/")
                    and "/node_modules/" not in key
                    and isinstance(value, dict)
                }
        elif name == "bun.lock":
            data = _bun_lock(path, app_root)
            packages = data.get("packages") if isinstance(data, dict) else None
            if isinstance(packages, dict):
                found = {}
                for key, value in packages.items():
                    if isinstance(value, list) and value and isinstance(value[0], str):
                        resolved = value[0]
                        if resolved.startswith(f"{key}@"):
                            found[key] = resolved[len(key) + 1 :]
                return found
    return {}


def packages(app_root, lockfiles):
    """(entries, skipped_names, read): direct dependencies with version
    observations; ``read`` is false when no package.json object was read.

    Names outside the schema pattern and names past ``NAME_LIMIT`` are skipped
    and counted."""
    if app_root is None:
        return [], 0, False
    manifest = _read_json(Path(app_root) / "package.json", app_root)
    if not isinstance(manifest, dict):
        return [], 0, False
    names, skipped = set(), 0
    for field in DEPENDENCY_FIELDS:
        declared = manifest.get(field)
        if not isinstance(declared, dict):
            continue
        for name in declared:
            if not (
                isinstance(name, str) and len(name) <= 120 and PUBLIC_ID.match(name)
            ):
                skipped += 1
            elif name in names:
                continue
            elif len(names) >= NAME_LIMIT:
                skipped += 1
            else:
                names.add(name)
    locked = lockfile_versions(app_root, lockfiles)
    entries = []
    for name in sorted(names, key=str.encode):
        installed = _read_json(
            Path(app_root) / "node_modules" / name / "package.json", app_root
        )
        version = installed.get("version") if isinstance(installed, dict) else None
        if not observation(version)["state"] == "exposed":
            version = locked.get(name)
        entries.append({"name": name, "version": observation(version)})
    return entries, skipped, True


def lockfile_entries(app_root, lockfiles):
    """Lockfiles after the build; ``sha256`` is null when unreadable or too large."""
    entries = []
    for name in lockfiles:
        digest, size = _hash(Path(app_root) / name, app_root)
        entries.append({"name": name, "sha256": digest, "bytes": size})
    return entries


def input_hashes(tree, commands):
    """{file: sha256 or None} of package.json and every lockfile name in the app root.

    Taken before and after S2 so a build that rewrote them is visible. Never raises.
    """
    try:
        from scripts.artifact_adapter import LOCKFILES

        app = (commands or {}).get("app_root")
        if app is None:
            return {}
        app_root = Path(tree) / app
        return {
            name: _hash(app_root / name, app_root)[0]
            for name in ["package.json", *(n for n, _ in LOCKFILES)]
        }
    except Exception:
        return {}


def build_inputs(before, after):
    if before is None:
        return {"before": None, "after": after, "changed": None}
    names = sorted(set(before) | set(after))
    changed = [n for n in names if before.get(n) != after.get(n)]
    return {"before": before, "after": after, "changed": changed}


def _output_files(app_root, rules):
    """Regular, non-link files under the build output folders (bounded)."""
    for folder_name in rules["build_output"]["paths"]:
        folder = Path(app_root) / folder_name
        if folder.is_symlink() or not folder.is_dir():
            continue
        seen = 0
        for directory, subdirs, files in os.walk(folder):
            subdirs[:] = sorted(
                d for d in subdirs if not (Path(directory) / d).is_symlink()
            )
            for name in sorted(files):
                path = Path(directory) / name
                seen += 1
                if seen > WALK_LIMIT:
                    break
                if not path.is_symlink() and path.is_file():
                    yield path
            if seen > WALK_LIMIT:
                break


def build_settings(app_root, commands, rules, steps=()):
    """(settings, basis) by the fixed rule in the module docstring."""
    manager = (commands or {}).get("package_manager")
    builds = [step for step in steps or [] if step.get("step") == "build"]
    ran = bool(builds)
    index = maps = False
    files = js_bytes = js_lines = read = 0
    if app_root is not None and ran:
        for path in _output_files(app_root, rules):
            files += 1
            if path.name == "index.html":
                index = True
            if path.suffix == ".map":
                maps = True
            if path.suffix in (".js", ".mjs", ".cjs") and read < READ_LIMIT:
                data = _read(path, app_root, READ_LIMIT - read, prefix=True) or b""
                read += len(data)
                js_bytes += len(data)
                js_lines += data.count(b"\n") + 1
    seen = ran and builds[-1].get("exit_code") == 0 and files > 0
    average = js_bytes / js_lines if js_lines else 0
    settings = {
        "mode": "production" if ran else "development",
        "package_manager": manager
        if manager in ("npm", "pnpm", "yarn", "bun")
        else "none",
        "target": "browser" if seen and index else "node",
        "minify": seen and average > MINIFY_BYTES_PER_LINE,
        "source_maps": seen and maps,
    }
    build = (commands or {}).get("build") or {}
    basis = {
        "build_script": build.get("script"),
        "build_script_ran": ran,
        "build_exit_code": builds[-1].get("exit_code") if ran else None,
        "package_manager_source": (commands or {}).get("package_manager_source"),
        "build_output_files": files,
        "build_output_index_html": index,
        "build_output_source_map": maps,
        "build_output_js_bytes": js_bytes,
        "build_output_js_lines": js_lines,
        "minify_bytes_per_line_threshold": MINIFY_BYTES_PER_LINE,
    }
    return settings, basis, seen


def repair_policy():
    raw = REPAIR_POLICY.read_bytes()
    policy = json.loads(raw)
    return {
        "policy_sha256": _sha256(raw),
        "max_attempts": policy["max_attempts"],
        "max_total_seconds": policy["max_total_active_seconds"],
    }


def platform_and_model(run):
    model = run.get("model")
    cli = run.get("cli")
    if isinstance(model, dict) and model.get("pinnable") is True:
        version = observation(cli.get("version") if isinstance(cli, dict) else None)
        block = model["provenance"]
    elif isinstance(model, dict) and model.get("pinnable") is False:
        version = observation(model.get("builder_version"))
        block = {
            "identifier": observation(reason="not-exposed"),
            "version": observation(reason="not-exposed"),
        }
    else:
        version = observation()
        block = {"identifier": observation(), "version": observation()}
    platform = {"identifier": observation(run.get("platform")), "version": version}
    return platform, {"identifier": block["identifier"], "version": block["version"]}


def classifier_output(slot_dir, slot_id, s2_start_utc=None):
    """(external_dependencies, summary) from the locked classifier, without writing.

    The classifier reads ``<evidence_root>/experiments/artifacts/<slot_id>/``.
    ``s2_start_utc``: this run's S2 start; the classifier then previews the S2
    range from it to now and does not read ``stage-execution.json``. None keeps
    the classifier's own path (``stage-execution.json``).
    """
    from scripts import dependency_classifier as dc

    slot_dir = Path(slot_dir)
    if slot_dir.parent.parts[-2:] != ("experiments", "artifacts"):
        return None, {"status": "error", "error": "slot-folder-layout"}
    options = {}
    if s2_start_utc is not None:
        options["executed_stages"] = [
            {"stage": "S2", "start_utc": s2_start_utc, "end_utc": _utc_now()}
        ]
    try:
        result = dc.classify(slot_dir.parents[2], slot_id, write=False, **options)
    except Exception as error:  # A classifier refusal is recorded, not raised.
        return None, {"status": "error", "error": type(error).__name__}
    return result["external_dependencies"], {
        "status": "ok",
        "classifier_sha256": result["classifier_sha256"],
        "external_dependencies": result["external_dependencies"],
    }


def build_commands(steps):
    keys = ("step", "interval_id", "argv", "exit_code", "timed_out", "outcome")
    return [{k: step.get(k) for k in keys} for step in steps or []]


# ---------------------------------------------------------------------------
# Writing
# ---------------------------------------------------------------------------


def _fsync_dir(folder):
    try:
        descriptor = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _dump(value):
    return (
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    ).encode()


def validate(path):
    """(ok, exit_code, output line) of ``validate_matrix.py provenance PATH``."""
    result = subprocess.run(
        [sys.executable, str(VALIDATOR), "provenance", str(path)],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=ROOT,
    )
    line = (result.stdout.strip() or result.stderr.strip()).splitlines()
    return result.returncode == 0, result.returncode, (line[-1] if line else "")[:200]


def _utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _line(slot_id, status, reason, attempt, **fields):
    record = {
        "schema": SCHEMA,
        "slot_id": slot_id,
        "attempt": attempt,
        "written_utc": _utc_now(),
        "status": status,
        "reason": reason,
        "source_unpacked": None,
        "packages_read": None,
        "build_output_seen": None,
        "provenance": None,
        "validator": None,
        "image": None,
        "runtime_probe": None,
        "package_json_sha256": None,
        "lockfiles": [],
        "packages_skipped_names": 0,
        "build_commands": [],
        "s2_outcome": None,
        "build_settings_basis": None,
        "build_inputs": None,
        "classifier": None,
    }
    record.update(fields)
    return record


def _append(slot_dir, record):
    """Append one inventory line; returns "written" or "error:<name>", never raises."""
    line = (json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n").encode()
    try:
        descriptor = os.open(
            Path(slot_dir) / INVENTORY_NAME,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.write(descriptor, line)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as error:
        return f"error:{type(error).__name__}"
    return "written"


def record_missing(slot_dir, slot_id, reason, attempt=1, **fields):
    """Append a ``status: missing`` line. The returned line carries
    ``inventory_write`` (not stored in the file)."""
    record = _line(slot_id, "missing", reason, attempt, **fields)
    return dict(record, inventory_write=_append(slot_dir, record))


def read_inventory(path, slot_id):
    """Checked inventory lines (list of dicts); [] when the file is absent.

    Raises ValueError on a malformed line, another slot or an unknown status.
    Time order is not a refusal (a VM clock can step back); see
    ``time_order_breaks``."""
    path = Path(path)
    if not path.exists():
        return []
    if path.is_symlink() or not path.is_file():
        raise ValueError("provenance inventory is not a regular file")
    data = path.read_bytes()
    if data and not data.endswith(b"\n"):
        raise ValueError("provenance inventory: last line is not terminated")
    keys = set(_line(slot_id, "missing", None, 1))
    rows = []
    for number, raw in enumerate(data.split(b"\n")[:-1], start=1):
        try:
            row = json.loads(raw)
        except ValueError:
            raise ValueError(f"provenance inventory:{number}: not JSON") from None
        if not isinstance(row, dict) or set(row) != keys:
            raise ValueError(f"provenance inventory:{number}: wrong fields")
        if row["schema"] != SCHEMA or row["slot_id"] != slot_id:
            raise ValueError(f"provenance inventory:{number}: wrong schema or slot")
        if row["status"] not in STATUSES:
            raise ValueError(f"provenance inventory:{number}: unknown status")
        if not isinstance(row["attempt"], int) or row["attempt"] < 0:
            raise ValueError(f"provenance inventory:{number}: bad attempt")
        rows.append(row)
    return rows


def time_order_breaks(rows):
    """Line numbers whose ``written_utc`` is earlier than the line before
    ."""
    return [
        number
        for number, (previous, row) in enumerate(zip(rows, rows[1:]), start=2)
        if row["written_utc"] < previous["written_utc"]
    ]


def set_aside(slot_dir, slot_id, label):
    """Move provenance.json to ``provenance.set-aside.<label>.json`` (kept, never
    replaced) and append a ``set-aside`` line. Used by an invalidation before a
    remeasurement (same decision, question 2 item 7). Returns the new name or None."""
    slot_dir = Path(slot_dir)
    source = slot_dir / PROVENANCE_NAME
    if not source.exists():
        return None
    target = slot_dir / SET_ASIDE_PATTERN.format(label)
    os.link(source, target)  # FileExistsError if the name is taken
    data = target.read_bytes()
    source.unlink()
    _fsync_dir(slot_dir)
    record = _line(
        slot_id,
        "set-aside",
        f"invalidated:{label}",
        0,
        provenance={"path": target.name, "sha256": _sha256(data)},
    )
    if _append(slot_dir, record) != "written":
        raise OSError("provenance inventory append failed")
    return target.name


def _aborted(abort):
    return abort is not None and abort.is_set()


def _rejected_name(slot_dir):
    number = 1
    while (Path(slot_dir) / REJECTED_PATTERN.format(number)).exists():
        number += 1
    return Path(slot_dir) / REJECTED_PATTERN.format(number)


def write_after_s2(
    slot_dir,
    slot_id,
    tree,
    commands,
    steps,
    s2_outcome,
    rules,
    image_id,
    probe,
    before=None,
    abort=None,
    reason=None,
    s2_start_utc=None,
):
    """Make, validate and write the S4 provenance record after S2, with up to
    ``RETRIES`` further write attempts in the same run (no new build).

    ``tree``: the unpacked export (read only), or None when the archive was not
    unpacked. ``probe``: callable returning the probe output text (the adapter
    runs one container, once per call); an exception is recorded and the runtime
    versions become ``not-captured``. ``before``: ``input_hashes`` taken before
    S2. ``abort``: the stage's abort event; once it is set nothing more is
    written and None is returned. ``reason``: kept on a valid line (for example
    ``s2-not-built:unsafe-archive``). ``s2_start_utc``: this run's S2 start
    (``classifier_output``).
    Returns the last inventory line (with ``inventory_write``).
    """
    if _aborted(abort):
        return None
    try:
        probe_result = {"ok": True, "values": parse_probe(probe())}
    except Exception as error:
        probe_result = {"ok": False, "error": type(error).__name__}
    state = {"written_sha256": None}
    record = None
    for attempt in range(1, RETRIES + 2):
        try:
            record = _attempt(
                slot_dir,
                slot_id,
                tree,
                commands,
                steps,
                s2_outcome,
                rules,
                image_id,
                probe_result,
                before,
                abort,
                reason,
                attempt,
                state,
                s2_start_utc,
            )
        except Exception as error:  # a harness exception is a failed attempt
            if _aborted(abort):
                return None
            record = record_missing(
                slot_dir, slot_id, f"harness-error:{type(error).__name__}", attempt
            )
        if record is None:
            return None
        if record["status"] == "valid" and record["inventory_write"] == "written":
            return record
    return record


def _attempt(
    slot_dir,
    slot_id,
    tree,
    commands,
    steps,
    s2_outcome,
    rules,
    image_id,
    probe_result,
    before,
    abort,
    reason,
    attempt,
    state,
    s2_start_utc=None,
):
    slot_dir = Path(slot_dir)
    fields = {
        "image": {"id": image_id, "tag": rules["image"]["tag"]},
        "build_commands": build_commands(steps),
        "s2_outcome": s2_outcome,
        "package_json_sha256": (commands or {}).get("package_json_sha256"),
        "source_unpacked": tree is not None,
        "runtime_probe": probe_result,
    }
    final = slot_dir / PROVENANCE_NAME
    if final.exists():
        # This run's own record whose inventory line was not written: record it.
        if (
            state["written_sha256"]
            and _hash(final, slot_dir)[0] == state["written_sha256"]
        ):
            record = state["record"]
            record = dict(record, attempt=attempt, reason="recorded-on-retry")
            return dict(record, inventory_write=_append(slot_dir, record))
        return record_missing(slot_dir, slot_id, "provenance-exists", attempt, **fields)
    try:
        run = json.loads((slot_dir / "run.json").read_text(encoding="utf-8"))
        tar = (slot_dir / "source.tar").read_bytes()
    except (OSError, ValueError) as error:
        return record_missing(
            slot_dir,
            slot_id,
            f"generation-record-unreadable:{type(error).__name__}",
            attempt,
            **fields,
        )
    snapshot = _sha256(tar)
    if (run.get("source_tar") or {}).get("sha256") != snapshot:
        return record_missing(
            slot_dir, slot_id, "source-snapshot-mismatch", attempt, **fields
        )
    app_root = None
    if tree is not None and (commands or {}).get("app_root") is not None:
        app_root = Path(tree) / commands["app_root"]
    lockfiles = list((commands or {}).get("lockfiles") or [])
    fields["build_inputs"] = (
        build_inputs(before, input_hashes(tree, commands)) if tree is not None else None
    )
    # Without an S2 start the call is the one made before the preview existed.
    preview = () if s2_start_utc is None else (s2_start_utc,)
    external, fields["classifier"] = classifier_output(slot_dir, slot_id, *preview)
    if external is None:
        return record_missing(slot_dir, slot_id, "classifier-error", attempt, **fields)
    package_entries, fields["packages_skipped_names"], fields["packages_read"] = (
        packages(app_root, lockfiles)
    )
    fields["lockfiles"] = lockfile_entries(app_root, lockfiles) if app_root else []
    settings, fields["build_settings_basis"], fields["build_output_seen"] = (
        build_settings(app_root, commands, rules, steps)
    )
    platform, model = platform_and_model(run)
    document = {
        "schema_version": "1",
        "namespace": run.get("namespace"),
        "artifact_id": slot_id,
        "generated_at": run.get("ended_at"),
        "platform": platform,
        "model": model,
        "runtimes": runtimes(probe_result.get("values"), image_id),
        "packages": package_entries,
        "prompt_sha256": (run.get("prompt") or {}).get("sha256"),
        "source_snapshot_sha256": snapshot,
        "build_settings": settings,
        "repair_policy": repair_policy(),
        "repair_history": [],
        "external_dependencies": external,
    }
    data = _dump(document)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".provenance.", suffix=".tmp", dir=slot_dir
    )
    temporary = Path(temporary)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        ok, code, line = validate(temporary)
        if _aborted(abort):
            return None
        target = final if ok else _rejected_name(slot_dir)
        try:
            os.link(temporary, target)  # fails if the name exists; never replaces
        except FileExistsError:
            return record_missing(
                slot_dir, slot_id, "provenance-exists", attempt, **fields
            )
        _fsync_dir(slot_dir)
    finally:
        temporary.unlink(missing_ok=True)
    fields["provenance"] = {"path": target.name, "sha256": _sha256(data)}
    fields["validator"] = {
        "command": "scripts/validate_matrix.py provenance",
        "exit_code": code,
        "output": line,
    }
    record = _line(
        slot_id,
        "valid" if ok else "invalid",
        reason if ok else "validator-rejected",
        attempt,
        **fields,
    )
    if ok:
        state["written_sha256"], state["record"] = _sha256(data), record
    return dict(record, inventory_write=_append(slot_dir, record))
