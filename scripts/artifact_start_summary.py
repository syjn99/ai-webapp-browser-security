"""Per-condition counts of where the widened stop and readiness rules were used,
reported next to E17. Descriptive only: never used for a verdict or a disposition.

Reads only existing slot records: ``<root>/<slot_id>/run.json`` (the condition
is its ``platform``) and the last record of ``artifact-adapter.jsonl`` (its
``s3.adapter.starts``). Both counts are taken among the slots with at least one
ready S3 start:

- ``start_exited_before_stop``: slots with a ready start whose start command had
  already ended when the stop sent its first signal, split by that exit code
  (0, not 0; a slot can be in both).
- ``socket_outside_start_session``: slots with a ready start whose readiness
  socket had no holder in the start command's session.
- ``either``: slots in at least one of the two.

Each comes with the slots' S3 results. A slot whose ready starts lack a field
(recorded before the rule) is listed as ``not_recorded``, never counted as 0.
Slots left out of the counts are counted by reason in ``excluded``. Per-slot
rows still carry ``starts_exit_zero_before_ready`` (the readiness-time count,
not reported, because it depends on timing).

usage: artifact_start_summary.py ROOT [ROOT ...]
"""

import json
import sys
from pathlib import Path

CONDITIONS = ("lovable", "v0", "bolt", "codex-cli", "claude-code")
ADAPTER_NAME = "artifact-adapter.jsonl"
NOTE = (
    "This is a descriptive statistic, not used for verdicts or dispositions. "
    "For a start that launches a separate server, the start command may end "
    "before or after the app is ready, so counts based on the moment of "
    "readiness were not used."
)
FIELDS = ("start_exited_before_stop", "socket_in_start_session")
EXCLUDED = (
    "no-run-record",
    "no-adapter-record",
    "s3-null",
    "no-start-records",
    "no-ready-start",
)


def _last_record(path):
    lines = [line for line in path.read_text().splitlines() if line.strip()]
    return json.loads(lines[-1]) if lines else None


def slot_row(slot_dir):
    """(row, None) for a slot in the counts, or (None, exclusion reason)."""
    slot_dir = Path(slot_dir)
    if not (slot_dir / "run.json").is_file():
        return None, "no-run-record"
    adapter_path = slot_dir / ADAPTER_NAME
    record = _last_record(adapter_path) if adapter_path.is_file() else None
    if record is None:
        return None, "no-adapter-record"
    s3 = record.get("s3")
    if not s3:
        return None, "s3-null"
    starts = (s3.get("adapter") or {}).get("starts") or []
    if not starts:
        return None, "no-start-records"
    ready = [start for start in starts if start.get("ready")]
    if not ready:
        return None, "no-ready-start"
    run = json.loads((slot_dir / "run.json").read_text())
    exited = [s for s in ready if s.get("start_exited_before_stop") is True]
    return {
        "slot_id": record.get("slot_id") or slot_dir.name,
        "condition": run.get("platform"),
        "recorded": all(all(key in s for key in FIELDS) for s in ready),
        "starts": len(starts),
        "ready_starts": len(ready),
        "starts_exited_before_stop": len(exited),
        "exit_zero": any(s.get("start_exit_code_at_stop") == 0 for s in exited),
        "exit_nonzero": any(
            s.get("start_exit_code_at_stop") not in (0, None) for s in exited
        ),
        "starts_socket_outside_start_session": sum(
            1 for s in ready if s.get("socket_in_start_session") is False
        ),
        "starts_exit_zero_before_ready": sum(
            1
            for s in starts
            if s.get("exited_before_ready") is True and s.get("exit_code") == 0
        ),
        "verdict": s3.get("verdict"),
        "counts": s3.get("counts"),
    }, None


def _results(rows):
    return [{k: r[k] for k in ("slot_id", "verdict", "counts")} for r in rows]


def summarize(roots):
    rows, excluded = [], {reason: [] for reason in EXCLUDED}
    for root in roots:
        for slot_dir in sorted(Path(root).iterdir()):
            if slot_dir.is_dir():
                row, reason = slot_row(slot_dir)
                if row is None:
                    excluded[reason].append(slot_dir.name)
                else:
                    rows.append(row)
    conditions = {}
    for condition in CONDITIONS + tuple(
        sorted({r["condition"] for r in rows} - set(CONDITIONS), key=str)
    ):
        mine = [r for r in rows if r["condition"] == condition]
        recorded = [r for r in mine if r["recorded"]]
        exited = [r for r in recorded if r["starts_exited_before_stop"]]
        outside = [r for r in recorded if r["starts_socket_outside_start_session"]]
        either = [r for r in recorded if r in exited or r in outside]
        conditions[condition] = {
            "slots_with_ready_start": len(mine),
            "not_recorded": [r["slot_id"] for r in mine if not r["recorded"]],
            "start_exited_before_stop": {
                "slots": len(exited),
                "exit_code_0": sum(1 for r in exited if r["exit_zero"]),
                "exit_code_not_0": sum(1 for r in exited if r["exit_nonzero"]),
                "results": _results(exited),
            },
            "socket_outside_start_session": {
                "slots": len(outside),
                "results": _results(outside),
            },
            "either": {"slots": len(either), "results": _results(either)},
            "rows": mine,
        }
    return {
        "conditions": conditions,
        "excluded": {k: {"slots": len(v), "ids": v} for k, v in excluded.items()},
        "note": NOTE,
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    print(json.dumps(summarize(argv), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
