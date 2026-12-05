"""The pinned corepack folder for the security stages' app container.
Every app container of those stages, for every slot alike, gets one more mount: a pinned
corepack home holding
``pnpm@12.3.4`` and its ``@pnpm/exe.linux-arm64@12.3.4`` binary, at
``/cache/corepack`` (the app environment's unchanged ``COREPACK_HOME``).
Commands, environment variables and the network stay as they are.

The expected values live in ``experiments/protocol/corepack-pin.v1.json``, not
in the command rule file: any byte change there changes the rules SHA-256 and
``artifact_entry.verify_artifact_entry`` would refuse every slot whose S2/S3
ran before (``adapter-rules-changed``, artifact_entry.py check 5). That file is
part of the control-harness lock (``control_lock.build_lock``).

Before the mount the folder's file-list manifest (:func:`manifest`) must have
the recorded SHA-256; otherwise the stage stops with a harness error
(:class:`PinError`). The run record gets :func:`stage`'s record.
"""

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN_FILE = ROOT / "experiments/protocol/corepack-pin.v1.json"
PIN_SCHEMA = "is542.corepack-pin.v1"
TARGET = "/cache/corepack"
MODES = ("ro", "rw-copy")


class PinError(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = str(detail)[:300]


def manifest(root):
    """File list of ``root``, links never followed, sorted by relative path.

    One line per entry: ``<type>\\t<mode octal>\\t<size>\\t<sha256 | link
    target | ->\\t<relative path>`` (type f, d, l or o). Times and owners are
    left out. Same format as the pin build tool that recorded the value."""
    root = Path(root)
    lines = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            mode = format(stat.S_IMODE(info.st_mode), "o")
            if stat.S_ISLNK(info.st_mode):
                lines.append(f"l\t{mode}\t0\t{os.readlink(path)}\t{rel}")
            elif stat.S_ISDIR(info.st_mode):
                lines.append(f"d\t{mode}\t0\t-\t{rel}")
            elif stat.S_ISREG(info.st_mode):
                digest = hashlib.sha256()
                with open(path, "rb") as handle:
                    for chunk in iter(lambda: handle.read(1 << 20), b""):
                        digest.update(chunk)
                lines.append(f"f\t{mode}\t{info.st_size}\t{digest.hexdigest()}\t{rel}")
            else:
                lines.append(f"o\t{mode}\t0\t-\t{rel}")
    lines.sort(key=lambda line: line.split("\t", 4)[4])
    return "".join(line + "\n" for line in lines)


def manifest_sha256(root):
    return hashlib.sha256(manifest(root).encode()).hexdigest()


def load_pin(path=PIN_FILE):
    pin = json.loads(Path(path).read_text(encoding="utf-8"))
    if pin.get("schema") != PIN_SCHEMA or pin.get("mode") not in MODES:
        raise PinError("corepack-pin-file-invalid", str(path))
    return pin


def pin_folder(pin, root=ROOT):
    return Path(root) / pin["location"]


def verify(folder, pin):
    """The manifest record of ``folder``; PinError unless it is a real folder
    (not a link) whose manifest SHA-256 equals the pinned one."""
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise PinError("corepack-pin-missing", str(folder))
    actual = manifest_sha256(folder)
    if actual != pin["manifest_sha256"]:
        raise PinError("corepack-pin-mismatch", f"{actual} != {pin['manifest_sha256']}")
    return actual


def _record(pin, checked):
    return {
        "schema": PIN_SCHEMA,
        "manifest_sha256": checked,
        "mode": pin["mode"],
        "target": TARGET,
        "pnpm": pin["packages"]["pnpm"]["version"],
    }


def check(pin=None, root=ROOT):
    """Hash check of the pinned folder only (before any control action)."""
    pin = load_pin() if pin is None else pin
    return _record(pin, verify(pin_folder(pin, root), pin))


def stage(work, pin=None, root=ROOT):
    """The mount and the run-record entry for one app container.

    ``ro``: the pinned folder itself, read-only. ``rw-copy``: a per-run copy in
    ``<work>/corepack-pin`` (removed with the work folder), checked again after
    copying, mounted read-write. Either way the hash check comes first."""
    pin = load_pin() if pin is None else pin
    folder = pin_folder(pin, root)
    checked = verify(folder, pin)
    if pin["mode"] == "rw-copy":
        copy = Path(work) / "corepack-pin"
        shutil.copytree(folder, copy, symlinks=True)
        checked = verify(copy, pin)
        mount = (copy, TARGET, "rw")
    else:
        mount = (folder, TARGET, "ro")
    return mount, _record(pin, checked)


def after(mount, record):
    """Re-check the mounted folder after the run (review m2) and add
    ``manifest_after`` to ``record``. A read-only pin that changed meanwhile
    returns a harness error dict ({code, detail}); otherwise None. A per-run
    rw copy may change by design: recorded only."""
    folder, _target, mode = mount
    try:
        record["manifest_after"] = manifest_sha256(folder)
    except OSError as error:
        record["manifest_after"] = None
        return {"code": "corepack-pin-changed", "detail": type(error).__name__}
    if mode == "ro" and record["manifest_after"] != record["manifest_sha256"]:
        return {
            "code": "corepack-pin-changed",
            "detail": f"{record['manifest_after']} != {record['manifest_sha256']}",
        }
    return None


def with_mount(app_command, mount):
    """Wrap ``S3Run.app_command`` so its argv gets one more ``-v`` right before
    ``-w``; every other byte of the command is unchanged."""
    from scripts import artifact_adapter as aa

    def command(rules):
        argv = app_command(rules)
        at = argv.index("-w")
        return argv[:at] + aa._mount_args([mount]) + argv[at:]

    return command


def attach(s3, work, pin=None, root=ROOT):
    """Check the pin, add its mount to ``s3``'s app container and return the
    run-record entry. Raises PinError (a harness error) before any start."""
    mount, record = stage(work, pin, root)
    s3.app_command = with_mount(s3.app_command, mount)
    return record
