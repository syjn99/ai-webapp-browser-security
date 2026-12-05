"""Batch control-run invalidation after a systematic harness error.
Three commands on one evidence root:

- ``scope``: write the scope record of one batch invalidation to
  ``<evidence_root>/control-run-invalidations/``. The target list is drawn by
  :func:`draw_scope` from the shared control-run signature file and the host
  run records; a person adds only the repair PR, the independent review and
  the pledge (core tension item 4.3), and nobody edits the list.
- ``check``: ``append_control_run_invalidation(check_only=True)`` for every
  target slot. Writes nothing.
- ``run``: the same checks for every target first; if any slot is refused,
  nothing is written for any slot (item 7). Otherwise the invalidations in the
  original run order, then a ledger check of the whole evidence root.

What is read: the signature file lines (slot, signature, time, lock), the run
records' ``slot_id``, ``token``, ``commit``, ``started_utc``, ``ended_utc`` and
``entry_record_sha256`` fields, the entry record's control-lock hash, and the
ledger. Verdict records, run-record reports (cells), ZAP output and
supplementary reproduction output are never read for the scope (item 4.3).
"""

import argparse
import json
import sys
from pathlib import Path

if __package__:
    from . import disposition_ledger as ledger
    from . import slot_records as sr
else:  # pragma: no cover - run as a script
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts import disposition_ledger as ledger
    from scripts import slot_records as sr

APPROVAL_BASIS = (
    "batch remeasurement by time interval and harness version, no slot selection"
)
PLEDGE_TEXT = (
    "The person who drew this scope did not open the verdict records, ZAP "
    "alerts or supplementary reproduction output of the target slots. No "
    "verdict of a target slot, and no count by verdict or by reason, has left "
    "the evidence records of the side that runs the evaluation."
)
RUN_FIELDS = (
    "slot_id",
    "token",
    "commit",
    "started_utc",
    "ended_utc",
    "entry_record_sha256",
)
ENTRY_RECORD = "control/L1-input/artifact-entry.json"
RUNS_DIR = "control/artifact-runs"


class ScopeError(Exception):
    """The records do not give a scope mechanically; ask again (do not fill
    in by hand)."""


def _time(value, what):
    try:
        return sr.parse_utc(value)
    except sr.RecordError:
        raise ScopeError(f"{what}: not a UTC time") from None


def signature_interval(evidence_root, signature):
    """(start, end, control lock, harness versions) of the signature: start is
    the time of its first line in the control-run signature file, end the time
    of the line that put it in a second distinct slot (the stop)."""
    rows = [
        row
        for _, row in sr.read_jsonl(Path(evidence_root) / ledger.CONTROL_SIGNATURES)
        if row.get("signature_sha256") == signature
    ]
    if not rows:
        raise ScopeError("the signature is not in the control-run signature file")
    seen, end = set(), None
    for row in rows:
        seen.add(row.get("slot_id"))
        if len(seen) >= 2:
            end = row
            break
    if end is None:
        raise ScopeError("the signature is in one slot only; no systematic stop")
    locks = {row.get("lock_sha256") for row in rows}
    if len(locks) != 1 or not isinstance(next(iter(locks)), str):
        raise ScopeError("the signature lines name more than one control lock")
    times = [_time(row.get("ts_utc"), "signature line") for row in rows]
    return (
        min(times),
        _time(end.get("ts_utc"), "signature line"),
        next(iter(locks)),
        sorted({str(row.get("harness_version")) for row in rows}),
    )


def _control_runs(evidence_root, slot_id):
    """Host run records of the slot's current ``control/`` that started the
    harness container (an entry record was written), with only RUN_FIELDS and
    the entry record's control-lock hash."""
    slot = sr.slot_dir(evidence_root, slot_id)
    folder = slot / RUNS_DIR
    out = []
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            raw = json.loads(path.read_bytes())
        except ValueError:
            raise ScopeError(f"{slot_id}: run record {path.name} is not JSON") from None
        if not isinstance(raw, dict):
            raise ScopeError(f"{slot_id}: run record {path.name} is not an object")
        run = {k: raw.get(k) for k in RUN_FIELDS}
        del raw  # the report (cells) is not looked at
        if run["entry_record_sha256"] is None:
            continue  # refused before any control action
        entry = slot / ENTRY_RECORD
        if not entry.is_file() or sr.sha256_file(entry) != run["entry_record_sha256"]:
            raise ScopeError(f"{slot_id}: entry record of run {run['token']} not found")
        lock = (json.loads(entry.read_bytes()).get("hashes") or {}).get("control_lock")
        if not isinstance(lock, str):
            raise ScopeError(f"{slot_id}: entry record has no control-lock hash")
        out.append({**run, "control_lock_sha256": lock})
    return out


def _not_remeasured_reason(evidence_root, slot_id, entries):
    """Why a slot in the interval is not remeasured (core tension item 6), or
    None. A rule, not a choice."""
    latest, _ = ledger.slot_state(evidence_root, slot_id, entries)
    if latest is None:
        return "no-valid-disposition-line"
    if latest["entry_type"] == "protocol-excluded":
        return "protocol-excluded"
    record = sr.read_json(sr.slot_dir(evidence_root, slot_id) / sr.DISPOSITION)
    if record.get("control_tests") != "run":
        return "control-tests-skip"
    if record.get("dropout_stage") == "S2":
        return "no-build"
    return None


def _entry_without_run(evidence_root, slot_id):
    """True when ``control/`` holds an entry record that no host run record
    names: the harness container started but the host stopped before it wrote
    the run record (review B-1). Its run times are then unknown."""
    slot = sr.slot_dir(evidence_root, slot_id)
    entry = slot / ENTRY_RECORD
    if not entry.is_file() and not entry.is_symlink():
        return False
    if entry.is_symlink():
        return True
    digest = sr.sha256_file(entry)
    folder = slot / RUNS_DIR
    for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
        try:
            raw = json.loads(path.read_bytes())
        except ValueError:
            continue
        if isinstance(raw, dict) and raw.get("entry_record_sha256") == digest:
            return False
    return True


def draw_scope(evidence_root, signature):
    """The machine part of a scope record: interval, control lock, harness
    commits and versions, target slots in run order and the slots in the
    interval that are not remeasured, with the reason.

    Stops (``ScopeError``) instead of leaving a slot out silently (review B-1;
    core tension item 4.2, "every slot"): a slot with an entry record and no
    run record naming it, or a slot with a line of this signature that ends
    up neither a target nor a listed slot not remeasured (for example a run
    that started after the stop)."""
    start, end, lock, versions = signature_interval(evidence_root, signature)
    entries = ledger.read_chain(evidence_root)
    base = Path(evidence_root) / sr.SLOTS_DIR
    found, other_lock = [], []
    for folder in sorted(base.iterdir()) if base.is_dir() else []:
        if not folder.is_dir() or folder.is_symlink():
            continue
        slot_id = folder.name
        if _entry_without_run(evidence_root, slot_id):
            raise ScopeError(
                f"{slot_id}: entry record without a host run record; the run's "
                "times are unknown, so the scope cannot be drawn by machine"
            )
        for run in _control_runs(evidence_root, slot_id):
            began = _time(run["started_utc"], f"{slot_id} run started_utc")
            ended = _time(run["ended_utc"], f"{slot_id} run ended_utc")
            if began > end or ended < start:
                continue  # before or after the interval
            if run["control_lock_sha256"] != lock:
                other_lock.append(slot_id)
                continue
            found.append((began, slot_id, run["commit"]))
    found.sort()
    targets, skipped, commits = [], [], set()
    for _, slot_id, commit in found:
        if slot_id in targets or slot_id in {s["slot_id"] for s in skipped}:
            continue
        reason = _not_remeasured_reason(evidence_root, slot_id, entries)
        if reason:
            skipped.append({"slot_id": slot_id, "reason": reason})
            continue
        targets.append(slot_id)
        commits.add(json.dumps(commit, sort_keys=True))
    skipped += [
        {"slot_id": s, "reason": "other-control-lock"} for s in sorted(set(other_lock))
    ]
    listed = set(targets) | {s["slot_id"] for s in skipped}
    missing = sorted(ledger.systematic_slots(evidence_root, signature) - listed)
    if missing:
        raise ScopeError(
            "slots with this signature are neither targets nor listed as not "
            f"remeasured: {', '.join(missing)}"
        )
    return {
        "schema": ledger.CONTROL_RUN_SCOPE_SCHEMA,
        "signature_sha256": signature,
        "interval": {
            "start_utc": start.isoformat().replace("+00:00", "Z"),
            "end_utc": end.isoformat().replace("+00:00", "Z"),
        },
        "control_lock_sha256": lock,
        "harness_versions": versions,
        "harness_commit": [json.loads(c) for c in sorted(commits)],
        "slots": targets,
        "not_remeasured": skipped,
    }


def write_scope(
    evidence_root,
    signature,
    repair_pr,
    review,
    written_by,
    pledge_text=PLEDGE_TEXT,
    cal_approval=None,
    note="",
):
    """Write the scope record (exclusive create). ``cal_approval`` is a path in"""
    scope = draw_scope(evidence_root, signature)
    scope.update(
        repair={"pr": repair_pr, "review": review},
        approval_basis=APPROVAL_BASIS,
        pledge={"text": pledge_text, "written_by": written_by},
        note=note,
        drawn_at_utc=sr.utc_now(),
    )
    if cal_approval is not None:
        path = Path(cal_approval).resolve()
        if not path.is_file() or not path.is_relative_to(sr.ROOT):
            raise ScopeError("the CAL approval copy is not a file in the repository")
        scope[ledger.CAL_APPROVAL_FIELD] = {
            "path": path.relative_to(sr.ROOT).as_posix(),
            "sha256": sr.sha256_file(path),
        }
    folder = Path(evidence_root) / ledger.SCOPES_DIR
    folder.mkdir(exist_ok=True)
    stamp = scope["drawn_at_utc"].replace("-", "").replace(":", "")[:15]
    path = folder / f"{stamp}Z-{signature[:12]}.json"
    with open(path, "x", encoding="utf-8") as handle:
        handle.write(json.dumps(scope, indent=2, sort_keys=True) + "\n")
    return path


def check_redrawn(evidence_root, scope):
    """The scope record's lists equal a fresh ``draw_scope``: a
    list edited by hand is refused."""
    fresh = draw_scope(evidence_root, scope["signature_sha256"])
    for key in ("slots", "not_remeasured", "interval", "control_lock_sha256"):
        if fresh[key] != scope.get(key):
            raise ScopeError(f"scope record {key} differs from the drawn scope")


def check_all(evidence_root, scope_path):
    """{slot: plan or refusal} for every target, no writes. Before any slot
    of this scope is invalidated, the lists are drawn again and must equal the
    record (after that, the moved run records are no longer in ``control/``;
    the first run already passed this check before it wrote anything)."""
    scope, _ = ledger.load_scope(evidence_root, scope_path)
    out = {}
    for slot_id in scope["slots"]:
        try:
            out[slot_id] = ledger.append_control_run_invalidation(
                evidence_root, slot_id, scope_path, check_only=True
            )
        except (ledger.LedgerError, sr.RecordError) as error:
            out[slot_id] = {"refused": f"{type(error).__name__}: {error}"}
    if all(v.get("state") == "new" for v in out.values()):
        check_redrawn(evidence_root, scope)
    return out


def run_all(evidence_root, scope_path, note=""):
    """All checks first; on any refusal nothing is written. Then the
    invalidations in run order and a whole-ledger history check."""
    checks = check_all(evidence_root, scope_path)
    # An interrupted earlier run of this scope (question 4 item 2): its slot
    # passed its own checks; finish it first, then check the others again.
    resumed = [s for s, v in checks.items() if v.get("state", "").startswith("resume")]
    for slot_id in resumed:
        ledger.append_control_run_invalidation(evidence_root, slot_id, scope_path, note)
    if resumed:
        checks = check_all(evidence_root, scope_path)
    refused = {s: v for s, v in checks.items() if "refused" in v}
    if refused:
        # Lines a resumed slot wrote are reported too.
        return {"written": False, "refused": refused, "resumed": resumed}
    scope, _ = ledger.load_scope(evidence_root, scope_path)
    lines = {}
    for slot_id in scope["slots"]:
        result = ledger.append_control_run_invalidation(
            evidence_root, slot_id, scope_path, note
        )
        lines[slot_id] = result.get("seq")
    entries = ledger.read_chain(evidence_root)
    ledger._check_history(evidence_root, entries)
    return {
        "written": True,
        "lines": lines,
        "resumed": resumed,
        "ledger_lines": len(entries),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scope = sub.add_parser("scope")
    scope.add_argument("--evidence-root", required=True)
    scope.add_argument("--signature", required=True)
    scope.add_argument("--repair-pr", required=True)
    scope.add_argument("--review", required=True)
    scope.add_argument("--written-by", required=True)
    scope.add_argument("--cal-approval")
    scope.add_argument("--note", default="")
    scope.add_argument("--print-only", action="store_true")
    for name in ("check", "run"):
        command = sub.add_parser(name)
        command.add_argument("--evidence-root", required=True)
        command.add_argument("--scope", required=True)
        if name == "run":
            command.add_argument("--note", default="")
    args = parser.parse_args(argv)
    try:
        if args.command == "scope" and args.print_only:
            result = draw_scope(args.evidence_root, args.signature)
        elif args.command == "scope":
            path = write_scope(
                args.evidence_root,
                args.signature,
                args.repair_pr,
                args.review,
                args.written_by,
                cal_approval=args.cal_approval,
                note=args.note,
            )
            result = {"scope": sr.rel(args.evidence_root, path)}
        elif args.command == "check":
            result = check_all(args.evidence_root, args.scope)
            if any("refused" in v for v in result.values()):
                print(json.dumps(result, indent=2, default=str), file=sys.stderr)
                return 2
        else:
            result = run_all(args.evidence_root, args.scope, args.note)
            if not result["written"]:
                print(json.dumps(result, indent=2, default=str), file=sys.stderr)
                return 2
    except Exception as error:  # any failure refuses with rc 2
        print(f"refused: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
