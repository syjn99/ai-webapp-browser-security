"""
Ledger check -> control tests -> reset -> ZAP -> reset and ZAP state removal ->
supplementary reproduction of ZAP leads (scanner off, fresh context). One slot
at a time (each tool already refuses while another slot's container is alive).

Two gates, both read-only checks of the slot folder:

- ``control_complete``: ZAP artifact mode starts only when the slot's control
  run has finished. ``control_chromium.run_artifact_slot`` writes the completion
  mark ``control/control-complete.json`` (write-once, after the run record) only
  for a run with a report, cells, no stop, no refusal and no harness error.
  A missing or changed mark, a changed run record or entry record, or a mark
  from a run with fewer than all controls (owned ``CAL-OWNED-*`` fixtures may
  run a subset) refuses with ``control-run-not-complete``.
- ``zap_complete``: the supplementary reproduction starts only after a ZAP
  artifact scan of the same slot that started after the control run ended,
  finished ``COMPLETED``, reset the app and removed the scanner and browser
  state, and left nothing behind. Otherwise ``zap-run-not-complete``.

No judgment code is read or changed here.
"""

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

COMPLETE_SCHEMA = "is542.control-complete.v1"
COMPLETE_NAME = "control-complete.json"  # in <slot>/control/
ENTRY_RECORD = "control/L1-input/artifact-entry.json"
ZAP_DIR = "zap-local"
PARTIAL_PREFIX = "CAL-OWNED-"  # owned fixtures may run a subset of controls
COMPLETE_KEYS = (
    "schema",
    "slot_id",
    "run_token",
    "run_record",
    "run_record_sha256",
    "entry_record_sha256",
    "controls",
    "no_build",
    "ended_utc",
)
ZAP_CLEANUP = (
    "container_removed",
    "app_container_removed",
    "run_directory_removed",
    "work_removed",
    "slot_unchanged",
)


class OrderRefused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _utc(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def run_completed(run):
    """True for a control run record whose control tests finished, or that
    wrote the ten cells of a slot without a build."""
    report = run.get("report") or {}
    if run.get("no_build"):
        return (
            (run.get("precheck") or {}).get("decision") == "run"
            and run.get("refusal") is None
            and run.get("harness_error") is None
            and report.get("gate") == "run"
            and sorted(report.get("cells") or {}) == sorted(_controls())
            and run.get("entry_record_sha256") is None
            and run.get("slot_records_unchanged") is True
        )
    return (
        (run.get("precheck") or {}).get("decision") == "run"
        and run.get("refusal") is None
        and run.get("harness_error") is None
        and bool(report.get("cells"))
        and "stopped" not in report
        and not report.get("harness_error")
        and bool(run.get("entry_record_sha256"))
        and run.get("slot_records_unchanged") is True
    )


def _controls():
    from scripts import control_lock as lockmod

    return list(lockmod.CONTROLS)


def no_build_cells_ok(slot_dir):
    """The ten L4 records of a slot without a build: INCONCLUSIVE, step 6.3-5,
    applicability unknown (decision item 3)."""
    base = Path(slot_dir) / "control" / "L4-adjudication"
    for control in _controls():
        path = base / f"{control}.json"
        if path.is_symlink() or not path.is_file():
            return False
        try:
            record = json.loads(path.read_text())
        except (OSError, ValueError):
            return False
        if (
            record.get("candidate_verdict"),
            record.get("rule_step"),
            record.get("applicability"),
        ) != ("INCONCLUSIVE", "6.3-5", "unknown"):
            return False
    return True


def write_control_complete(slot_dir, run, run_record_path):
    """Write the completion mark once, after the run record. Returns its path,
    or None when the run did not finish its control tests."""
    if not run_completed(run):
        return None
    slot_dir = Path(slot_dir)
    record = {
        "schema": COMPLETE_SCHEMA,
        "slot_id": run["slot_id"],
        "run_token": run["token"],
        "run_record": Path(run_record_path).relative_to(slot_dir).as_posix(),
        "run_record_sha256": _sha256(run_record_path),
        "entry_record_sha256": run["entry_record_sha256"],
        "controls": list(run["controls"]),
        "no_build": bool(run.get("no_build")),
        "ended_utc": run["ended_utc"],
    }
    path = slot_dir / "control" / COMPLETE_NAME
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
    os.chmod(path, 0o400)
    return path


def control_complete(slot_dir, slot_id):
    """The completion mark of the slot's control run, checked against the run
    record and the entry record. Refuses with ``control-run-not-complete``."""
    from scripts import control_lock as lockmod

    def refuse(detail):
        raise OrderRefused("control-run-not-complete", detail)

    slot_dir = Path(slot_dir)
    path = slot_dir / "control" / COMPLETE_NAME
    if path.is_symlink() or not path.is_file():
        refuse("mark-missing")
    try:
        mark = json.loads(path.read_text())
    except (OSError, ValueError):
        refuse("mark-unreadable")
    if not isinstance(mark, dict) or sorted(mark) != sorted(COMPLETE_KEYS):
        refuse("mark-invalid")
    if mark["schema"] != COMPLETE_SCHEMA or mark["slot_id"] != slot_id:
        refuse("mark-invalid")
    record = slot_dir / mark["run_record"]
    if (
        record.is_symlink()
        or not record.is_file()
        or record.resolve().parent != (slot_dir / "control/artifact-runs").resolve()
    ):
        refuse("run-record-missing")
    if _sha256(record) != mark["run_record_sha256"]:
        refuse("run-record-changed")
    run = json.loads(record.read_text())
    if not run_completed(run) or run.get("token") != mark["run_token"]:
        refuse("run-not-completed")
    if bool(run.get("no_build")) != mark["no_build"]:
        refuse("mark-invalid")
    if mark["no_build"]:
        # Cells only: no entry record, no ZAP, no supplementary reproduction.
        if (slot_dir / ENTRY_RECORD).exists() or not no_build_cells_ok(slot_dir):
            refuse("no-build-cells")
        return {**mark, "sha256": _sha256(path)}
    entry = slot_dir / ENTRY_RECORD
    if not entry.is_file() or _sha256(entry) != mark["entry_record_sha256"]:
        refuse("entry-record-changed")
    if run["entry_record_sha256"] != mark["entry_record_sha256"]:
        refuse("entry-record-changed")
    if mark["controls"] != list(lockmod.CONTROLS) and not slot_id.startswith(
        PARTIAL_PREFIX
    ):
        refuse("controls-partial")
    return {**mark, "sha256": _sha256(path)}


def zap_complete(slot_dir, completion):
    """The latest ZAP artifact scan of the slot, which must follow the control
    run and have finished with its reset and state removal. Returns
    (run_id, run). Refuses with ``zap-run-not-complete``."""
    slot_dir = Path(slot_dir)
    base = slot_dir / ZAP_DIR
    runs = []
    if base.is_dir() and not base.is_symlink():
        for path in sorted(base.glob("*/run.json")):
            if path.is_symlink() or path.parent.is_symlink():
                continue
            try:
                run = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if isinstance(run, dict) and run.get("started_utc"):
                runs.append((run["started_utc"], path.parent.name, run))
    if not runs:
        raise OrderRefused("zap-run-not-complete", "no-zap-run")
    _, run_id, run = max(runs, key=lambda item: _utc(item[0]))
    problems = []
    if run.get("run_id") != run_id:
        problems.append("run-id")
    if (run.get("artifact") or {}).get("slot_id") != completion["slot_id"]:
        problems.append("slot-id")
    if _utc(run["started_utc"]) <= _utc(completion["ended_utc"]):
        problems.append("before-control-run")
    if run.get("status") != "COMPLETED":
        problems.append(f"status-{run.get('status')}")
    restore = run.get("restore") or {}
    if not restore.get("ok") or not (restore.get("app_reset") or {}).get("ok"):
        problems.append("restore")
    host = run.get("host") or {}
    if not all(host.get(key) is True for key in ZAP_CLEANUP):
        problems.append("host-cleanup")
    if (host.get("control_complete") or {}).get("sha256") != completion["sha256"]:
        problems.append("control-mark")
    leads = slot_dir / ZAP_DIR / run_id / "raw" / "leads.jsonl"
    if not (run.get("leads") or {}).get("collected") or not leads.is_file():
        problems.append("leads-missing")
    if problems:
        raise OrderRefused("zap-run-not-complete", ",".join(problems))
    return run_id, run
