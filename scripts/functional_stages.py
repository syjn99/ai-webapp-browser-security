"""S2/S3 stage executor with protocol-violation stops.
Rules implemented, with no operator discretion:

1. After a violation is **confirmed**, no stage starts, and a running stage is
   aborted at once. The confirmation time is the UTC of the first ``confirmed``
   line in ``<slot_dir>/protocol-violations.jsonl``: a harness log time when the
   harness detects it, or a ledger-note time when a person confirms it.
2. A stage counts as executed only if its end record (exit and stage outcome)
   has a UTC earlier than the confirmation time. An aborted stage is written to
   ``stage-intervals.jsonl`` with ``outcome: aborted`` and ``diagnostic_only:
   true``, and its window is listed in ``diagnostic_only_windows``. Records in that
   window must not feed cause codes or the ``required`` classifier.
3. While a ``suspected`` line has no matching ``resolved`` line, the next stage
   does not start (gate). The slot stops with ``held-on-suspicion``.
4. Isolation is checked automatically at three fixed points, ``pre-S2``, ``S2-S3``
   and ``post-S3``. A failed check writes an isolation-breach record and a
   harness-confirmed ``isolation-broken`` violation.
"""

import json
import os
import threading
import time
from pathlib import Path

from scripts import functional_egress as egress

VIOLATION_SCHEMA = "is542.protocol-violation.v1"
EXECUTION_SCHEMA = "is542.stage-execution.v1"
VIOLATIONS_NAME = "protocol-violations.jsonl"
EXECUTION_NAME = "stage-execution.json"
STAGES = ("S2", "S3")
CHECKPOINTS = ("pre-S2", "S2-S3", "post-S3")
# Closed list = analysis plan §11.1 (main) causes of disposition protocol-excluded.
# substitute-backend also covers credential injection (§11.1 definition).
CAUSES = (
    "model-mismatch",
    "wrong-prompt",
    "wrong-stack",
    "contamination",
    "forbidden-edit",
    "substitute-backend",
    "generation-scope-broken",
    "isolation-broken",
)
STAGE_STEP = "stage"


def _append(path, record):
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _when(value):
    """Datetime for comparisons; strings may differ in precision."""
    import datetime

    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def record_violation(
    slot_dir, slot_id, kind, cause_code, source, ts_utc=None, ref=None
):
    """Append a suspected/confirmed/resolved line. ``ref`` links resolved to suspected."""
    if kind not in ("suspected", "confirmed", "resolved"):
        raise ValueError("kind")
    if cause_code not in CAUSES:
        raise ValueError("cause_code")
    if source not in ("harness", "ledger-note"):
        raise ValueError("source")
    record = {
        "schema": VIOLATION_SCHEMA,
        "slot_id": slot_id,
        "kind": kind,
        "cause_code": cause_code,
        "source": source,
        # The reference to a suspected line uses the same 6-digit form.
        "ref": egress.normalize_utc(ref) if ref else ref,
        # Always the 6-digit UTC form, so comparisons are exact.
        "ts_utc": egress.normalize_utc(ts_utc) if ts_utc else egress.utc_now(),
    }
    _append(Path(slot_dir) / VIOLATIONS_NAME, record)
    return record


def violation_state(slot_dir):
    """(first confirmed record or None, unresolved suspected records)."""
    path = Path(slot_dir) / VIOLATIONS_NAME
    if not path.exists():
        return None, []
    records = [json.loads(line) for line in path.read_text().splitlines() if line]
    confirmed = sorted(
        (r for r in records if r["kind"] == "confirmed"),
        key=lambda r: _when(r["ts_utc"]),
    )
    resolved = {
        _when(r["ref"]) for r in records if r["kind"] == "resolved" and r["ref"]
    }
    suspected = [
        r
        for r in records
        if r["kind"] == "suspected" and _when(r["ts_utc"]) not in resolved
    ]
    return (confirmed[0] if confirmed else None), suspected


class StageExecutor:
    """Stage callables get an abort event."""

    def __init__(self, slot_dir, slot_id, stages, isolation_check, poll_seconds=0.05):
        self.slot_dir = Path(slot_dir)
        self.slot_id = slot_id
        self.stages = stages  # {"S2": fn(abort_event) -> "pass"|"fail", "S3": ...}
        self.isolation_check = isolation_check  # fn(point) -> (ok: bool, evidence)
        self.poll = poll_seconds
        self.log = egress.EvidenceLog(self.slot_dir, slot_id, egress.load_policy())

    def checkpoint(self, point, checks):
        ok, evidence = self.isolation_check(point)
        ts = egress.utc_now()
        checks.append(
            {"point": point, "ok": bool(ok), "ts_utc": ts, "evidence": evidence}
        )
        if not ok:
            self.log.breach(
                evidence=f"isolation-check-failed:{point}:{evidence}",
                stage="preflight",
                step_id=f"isolation-check-{point}",
                test_id=None,
                host="isolation-check",
                port=None,
                protocol="check",
                layer="container",
                observer="isolation-check",
                ts_utc=ts,
            )
            record_violation(
                self.slot_dir,
                self.slot_id,
                "confirmed",
                "isolation-broken",
                "harness",
                ts,
            )

    def gate(self):
        confirmed, suspected = violation_state(self.slot_dir)
        if confirmed:
            return "confirmed-violation"
        if suspected:
            return "held-on-suspicion"
        return None

    def run_stage(self, stage):
        abort = threading.Event()
        result = {}

        def target():
            try:
                returned = self.stages[stage](abort)
                if isinstance(returned, dict):  # Structured build/start-up result.
                    result.update(returned)
                else:
                    result["outcome"] = returned
            except Exception as error:  # A stage crash is an error outcome.
                result["outcome"] = "error"
                result["error"] = type(error).__name__

        start = egress.utc_now()
        interval_id = self.log.new_interval_id(stage, STAGE_STEP)
        worker = threading.Thread(target=target, daemon=True)
        worker.start()
        aborted_at = None
        while worker.is_alive():
            worker.join(self.poll)
            confirmed, _ = violation_state(self.slot_dir)
            if confirmed and worker.is_alive():
                aborted_at = egress.utc_now()
                abort.set()  # Cooperative stop; stage must also kill its processes.
                worker.join(30)
                break
        end = egress.utc_now()
        confirmed, _ = violation_state(self.slot_dir)
        if (
            aborted_at is None
            and confirmed
            and _when(confirmed["ts_utc"]) <= _when(end)
        ):
            aborted_at = end  # Confirmed before the end record was written.
        outcome = "aborted" if aborted_at else result.get("outcome", "error")
        self.log.interval(
            interval_id=interval_id,
            stage=stage,
            step_id=STAGE_STEP,
            test_id=None,
            start_utc=start,
            end_utc=end,
            outcome=outcome,
            error_text=result.get("error", outcome),
            diagnostic_only=outcome == "aborted",
        )
        if outcome in ("fail", "error") and result.get("kind") in ("build", "startup"):
            self.log.failure_cause(
                interval_id=interval_id,
                stage=stage,
                # The interval written above is this stage's whole-stage interval.
                step_id=STAGE_STEP,
                kind=result["kind"],
                exit_code=result.get("exit_code"),
                timed_out=result.get("timed_out", False),
                output_present=result.get("output_present"),
                origin_responded=result.get("origin_responded"),
            )
        return {"stage": stage, "start_utc": start, "end_utc": end, "outcome": outcome}

    def execute(self):
        checks, ran, stop_reason = [], [], None
        self.checkpoint("pre-S2", checks)
        for index, stage in enumerate(STAGES):
            stop_reason = self.gate()
            if stop_reason:
                break
            ran.append(self.run_stage(stage))
            if ran[-1]["outcome"] == "aborted":
                stop_reason = "confirmed-violation"
                break
            self.checkpoint("S2-S3" if stage == "S2" else "post-S3", checks)
            if ran[-1]["outcome"] != "pass":
                stop_reason = "stage-not-passed"  # No S3 on a failed build.
                break
        if stop_reason in (None, "stage-not-passed"):
            # A confirmed violation or held suspicion names the stop even when a stage
            # also failed.
            stop_reason = self.gate() or stop_reason
        return self.summarize(checks, ran, stop_reason)

    def summarize(self, checks, ran, stop_reason):
        confirmed, suspected = violation_state(self.slot_dir)
        cutoff = confirmed["ts_utc"] if confirmed else None
        executed = [
            r
            for r in ran
            if r["outcome"] != "aborted"
            and (cutoff is None or _when(r["end_utc"]) < _when(cutoff))
        ]
        executed_names = [r["stage"] for r in executed]
        unexecuted = [s for s in STAGES if s not in executed_names]
        failed = [r["stage"] for r in executed if r["outcome"] != "pass"]
        if failed:
            dropout = failed[0]
        elif unexecuted:
            dropout = unexecuted[0]
        else:
            dropout = "pass"
        summary = {
            "schema": EXECUTION_SCHEMA,
            "slot_id": self.slot_id,
            "rule": "stage execution summary",
            "confirmed_at_utc": cutoff,
            "cause_code": confirmed["cause_code"] if confirmed else None,
            "confirmation_source": confirmed["source"] if confirmed else None,
            "stop_reason": stop_reason,
            "unresolved_suspicions": len(suspected),
            "executed_stages": executed,
            "aborted_stages": [r for r in ran if r["outcome"] == "aborted"],
            "unexecuted_stages": unexecuted,
            "dropout_stage": dropout,
            "diagnostic_only_windows": [
                {
                    "stage": r["stage"],
                    "start_utc": r["start_utc"],
                    "end_utc": r["end_utc"],
                }
                for r in ran
                if r not in executed
            ],
            "isolation_checks": checks,
            "computed_at_utc": egress.utc_now(),
        }
        path = self.slot_dir / EXECUTION_NAME
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(summary, indent=2) + "\n")
        os.replace(temporary, path)
        return summary


def functional_stage(spec, adapter, driver, slot_id, slot_dir, only=None, reports=None):
    """S3 stage callable: the functional harness, stopping between scenarios on abort."""
    from scripts.functional_harness import run_spec

    def stage(abort):
        report = run_spec(
            spec,
            adapter,
            driver,
            only=only,
            slot_id=slot_id,
            slot_dir=slot_dir,
            abort=abort,
        )
        if reports is not None:
            reports.append(report)
        return {"ELIGIBLE": "pass", "INELIGIBLE": "fail"}.get(
            report["verdict"], "error"
        )

    return stage


def wait_or_abort(abort, seconds):
    """Helper for stage callables: sleep cooperatively; True if aborted."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if abort.wait(0.01):
            return True
    return False
