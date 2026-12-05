"""
Host only, no browser. One slot, written once.

After the supplementary reproduction of the ZAP leads, the post-discovery
lines of the supplemental folder (``control-supplemental/<zap run>/``, source
``scanner`` and ``challenge`` alike) lower cells by the same rule as the
control run's own post-discovery lines. The control run's records
(``control/L4-adjudication/``, ``report.json``, the completion mark, the
inventory, its post-discovery lines) are never rewritten. Instead each cell is
written again under ``control/after-scanner-stage/<control>.json`` with the
adjudication record schema and ``adjudicator: after-scanner-stage``, together
with ``summary.json`` (state, files read and their SHA-256, lowered cells).
Analysis and aggregation read these cells.

Rule (decision item 2). ``cell_verdict`` reads post-discoveries only at step
5A, so applying §6.3 again with the merged list (control run lines plus
scanner stage lines) is the same as:

1. Steps 6.3-1 to 6.3-5: verdict, reasons, applicability and step unchanged;
   only the lines are added to the list.
2. Steps 6.3-6, 6.3-7, 6.3-8 with at least one ``yes`` or ``unknown`` line in
   the merged list: INCONCLUSIVE, step 6.3-5A, reasons as ``_reason_pick``
   gives for ``coverage-incomplete``, applicability ``yes`` when the record's
   applicability is ``yes`` or a line is ``yes``, else ``unknown``.
3. Step 6.3-5A already: verdict and reasons unchanged, routes added;
   applicability becomes ``yes`` when a ``yes`` line is added.

``affected`` never changes and no FAIL is made (a reproduced supplemental
failure stays ``supplemental_reproduced_failure``).

States (decision item 4), from the records only:

- ``supplemental-completed``: the supplementary reproduction of the slot's
  valid ZAP run ended without refusal, harness error or stop. With an unfinished attempt
  and its one rerun, the finished attempt's records are read; with two unfinished
  attempts, the latest one's.
- ``zap-not-run-by-rule``: a no-build slot, or a slot without control tests:
  cells copied unchanged. Also a slot excluded after its control tests started
  (``protocol-excluded`` gate rerun) with no ZAP run after the completion mark.
- ``no-valid-zap-run``: the latest ZAP run after the control run did not end
  ``COMPLETED``: cells copied unchanged, its leads not used.
- ``supplemental-not-finished``: ZAP completed but every supplementary run
  for it ended with a harness error, a stop or no report. Lines already written are
  used, and every in-scope lead route outside the inventory with no line is decided
  without a visit (``post_discovery_plan`` with a failed observation;
  ``decided_without_visit: true``). Also a slot excluded after its control tests started
  whose valid ZAP run has no unrefused supplementary run but a ``control-tests-skip``
  refusal record. Its cells stay 6.3-1.

Anything else (no ZAP run yet, no supplementary run started for the valid ZAP
run, a control run record that differs from its completion mark) refuses.

usage: control_after_scanner.py --slot ID --evidence-root DIR
"""

import hashlib
import json
import os
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import control_cell as cell_mod  # noqa: E402
from scripts import control_lock as lockmod  # noqa: E402
from scripts import control_order  # noqa: E402
from scripts import control_records as records  # noqa: E402

OUT_DIR = "control/after-scanner-stage"
ADJUDICATOR = "after-scanner-stage"
SUMMARY_SCHEMA = "is542.control-after-scanner-stage-summary.v1"
STATES = (
    "supplemental-completed",
    "zap-not-run-by-rule",
    "no-valid-zap-run",
    "supplemental-not-finished",
)
UNCHANGED_STEPS = ("6.3-1", "6.3-2", "6.3-3", "6.3-4", "6.3-5")
LOWERED_STEPS = ("6.3-6", "6.3-7", "6.3-8")


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _utc(value):
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _jsonl(path):
    path = Path(path)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# ---------------------------------------------------------------------------
# The rule (pure)
# ---------------------------------------------------------------------------


def lowering(lines):
    return [p for p in lines if p.get("applicability") in ("yes", "unknown")]


def after_scanner_cell(record, scanner_lines, disposition_code):
    """The cell after the scanner stage from a control-run adjudication record
    and the scanner stage's lines for the same control (decision item 2)."""
    merged = list(record.get("post_discoveries") or []) + list(scanner_lines)
    out = {
        **record,
        "adjudicator": ADJUDICATOR,
        "post_discoveries": merged,
        "basis": dict(record.get("basis") or {}),
    }
    step = record["rule_step"]
    added = lowering(scanner_lines)
    any_yes = any(p.get("applicability") == "yes" for p in added)
    if step in UNCHANGED_STEPS or not lowering(merged):
        return out
    if step in LOWERED_STEPS:
        qualified = disposition_code == "qualified"
        primary, secondary = cell_mod._reason_pick(
            ["coverage-incomplete"], qualified, disposition_code
        )
        out.update(
            {
                "candidate_verdict": "INCONCLUSIVE",
                "primary_reason": primary,
                "secondary_reasons": secondary,
                "applicability": "yes"
                if record["applicability"] == "yes" or any_yes
                else "unknown",
                "rule_step": "6.3-5A",
            }
        )
        out["basis"]["post_discoveries"] = [p["route"] for p in lowering(merged)]
        return out
    if step == "6.3-5A":
        out["basis"]["post_discoveries"] = list(
            out["basis"].get("post_discoveries") or []
        ) + [p["route"] for p in added]
        if any_yes:
            out["applicability"] = "yes"
        return out
    raise Refused("rule-step-unknown", step)


# ---------------------------------------------------------------------------
# State and inputs from the records
# ---------------------------------------------------------------------------


def skip_run(slot_dir):
    """The gate-only run record of the slot (precheck ``skip-no-control``,
    ten cells, no refusal or harness error). With several, the one with the latest
    ``ended_utc``; on equal times the first by file name, as the aggregation's
    ``max`` over sorted paths keeps the first maximum."""
    from scripts import slot_records as sr

    best = None
    for path in sorted((Path(slot_dir) / "control/artifact-runs").glob("*.json")):
        run = json.loads(path.read_text())
        report = run.get("report") or {}
        if not (
            (run.get("precheck") or {}).get("decision") == "skip-no-control"
            and run.get("refusal") is None
            and run.get("harness_error") is None
            and report.get("gate") == "skip-no-control"
            and sorted(report.get("cells") or {}) == sorted(lockmod.CONTROLS)
        ):
            continue
        try:
            ended = sr.parse_utc(run.get("ended_utc"))
        except sr.RecordError:
            raise Refused("control-run-record-invalid", path.name) from None
        if best is None or ended > best[0]:
            best = (ended, path, run)
    return None if best is None else (best[1], best[2])


def zap_runs_after(slot_dir, ended_utc):
    out = []
    for path in sorted((Path(slot_dir) / control_order.ZAP_DIR).glob("*/run.json")):
        try:
            run = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        started = run.get("started_utc")
        if started and _utc(started) > _utc(ended_utc):
            out.append((_utc(started), path, run))
    return [item[1:] for item in sorted(out, key=lambda item: item[0])]


def supplemental_runs(slot_dir, zap_run_id):
    """Started supplementary runs for one ZAP run, oldest first
    (``control_supplemental.started_runs``)."""
    from scripts import control_supplemental as cs

    return cs.started_runs(slot_dir, zap_run_id)


def supplemental_finished(run):
    from scripts import control_supplemental as cs

    return cs.run_finished(run)


def excluded_after_control(slot_dir):
    """
    mark of a container control run that is not no-build is checked by the
    caller): a complete gate-only run record (precheck ``skip-no-control``, ten
    cells) and a gate record whose disposition is ``protocol-excluded``.
    Returns that run record's path, or None."""
    skipped = skip_run(slot_dir)
    gate = Path(slot_dir) / "control/L2-observation/gate.json"
    if skipped is None or not gate.is_file():
        return None
    if json.loads(gate.read_text()).get("disposition") != "protocol-excluded":
        return None
    return skipped[0]


def skip_refusals(slot_dir):
    """Supplementary run records refused with ``control-tests-skip``, oldest
    first (by ``ended_utc``)."""
    from scripts import control_supplemental as cs

    found = []
    base = Path(slot_dir) / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
    for path in sorted(base.glob("*.json")):
        run = json.loads(path.read_text())
        if (run.get("refusal") or {}).get("code") == "control-tests-skip":
            found.append((run.get("ended_utc") or "", path))
    return [path for _, path in sorted(found)]


def decide_state(slot_dir, slot_id):
    """(state, inputs): the state of the scanner stage and the files it used."""
    slot_dir = Path(slot_dir)
    inputs = {}
    if not (slot_dir / "control" / control_order.COMPLETE_NAME).exists():
        skipped = skip_run(slot_dir)
        if skipped is not None:
            inputs["control_run"] = skipped[0]
            return "zap-not-run-by-rule", inputs, skipped[1], None, None
    try:  # the run record and the entry record must equal the mark
        mark = control_order.control_complete(slot_dir, slot_id)
    except control_order.OrderRefused as refusal:
        raise Refused(refusal.code, refusal.detail) from None
    run_path = slot_dir / mark["run_record"]
    run = json.loads(run_path.read_text())
    inputs["control_run"] = run_path
    inputs["control_complete"] = slot_dir / "control" / control_order.COMPLETE_NAME
    if mark["no_build"]:
        return "zap-not-run-by-rule", inputs, run, mark, None
    excluded = excluded_after_control(slot_dir)
    if excluded is not None:
        inputs["gate_rerun_run"] = excluded
    zaps = zap_runs_after(slot_dir, mark["ended_utc"])
    if not zaps:
        if excluded is not None:
            return "zap-not-run-by-rule", inputs, run, mark, None
        raise Refused("zap-run-missing")
    zap_path, zap = zaps[-1]
    inputs["zap_run"] = zap_path
    try:
        zap_run_id, _ = control_order.zap_complete(slot_dir, mark)
    except control_order.OrderRefused:
        if zap.get("status") != "COMPLETED":
            return "no-valid-zap-run", inputs, run, mark, None
        raise Refused("zap-run-not-complete", "completed-without-reset-or-leads")
    leads = slot_dir / control_order.ZAP_DIR / zap_run_id / "raw/leads.jsonl"
    inputs["leads"] = leads
    supplemental = supplemental_runs(slot_dir, zap_run_id)
    if not supplemental:
        refused = skip_refusals(slot_dir) if excluded is not None else []
        if refused:
            inputs["supplemental_run"] = refused[-1]
            return "supplemental-not-finished", inputs, run, mark, zap_run_id
        raise Refused("supplemental-run-missing", zap_run_id)
    finished = [item for item in supplemental if supplemental_finished(item[1])]
    if finished:
        inputs["supplemental_run"] = finished[-1][0]
        return "supplemental-completed", inputs, run, mark, zap_run_id
    inputs["supplemental_run"] = supplemental[-1][0]
    rerun_allowed_without_record(slot_dir, zap_run_id)
    return "supplemental-not-finished", inputs, run, mark, zap_run_id


RULE_REFUSALS = (
    "control-tests-skip",
    "supplemental-rerun-used",
    "supplemental-rerun-needs-approval",
)


def rerun_allowed_without_record(slot_dir, zap_run_id):
    """Lead decision A: when another attempt is still allowed
    for the ZAP run and no supplementary run record was refused by a rule
    (``RULE_REFUSALS``), the state is not on record yet: refuse with
    ``supplemental-rerun-not-tried``."""
    from scripts import control_supplemental as cs

    try:
        cs.output_folder(slot_dir, zap_run_id)
    except cs.RerunRefused:
        return  # no further attempt allowed: the state is on record
    base = Path(slot_dir) / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
    for path in sorted(base.glob("*.json")):
        run = json.loads(path.read_text())
        code = (run.get("refusal") or {}).get("code")
        if code not in RULE_REFUSALS:
            continue
        if (
            code == "control-tests-skip"
            or (run.get("order") or {}).get("zap_run_id") == zap_run_id
        ):
            return
    raise Refused("supplemental-rerun-not-tried", zap_run_id)


def without_visit_lines(
    slot_dir, slot_id, spec, zap_run_id, controls, written, skipped=()
):
    """Decision item 4.4: in-scope lead routes outside the inventory with no
    line, decided as a failed visit by ``post_discovery_plan``. Routes the
    unfinished run already skipped after its visit (404, redirect to a known
    route; ``skipped-leads.jsonl``) stay skipped."""
    from scripts import control_harness as harness
    from scripts import control_supplemental as cs

    inventory = json.loads(
        (Path(slot_dir) / "control/L2-observation/inventory.json").read_text()
    )
    lock = lockmod.load_lock()
    elements = route_elements(lock, spec, controls, inventory["disc_elements"])
    applicability = {
        k: (v["value"], v["basis"], v["codes"])
        for k, v in inventory["applicability"].items()
    }
    plan = cs.plan_leads(
        spec, cs.read_leads(slot_dir, zap_run_id), inventory, elements, applicability
    )
    known = {r["route"] for r in inventory["discovered_routes"]} | {
        p["route"] for p in inventory["crawl"]["pages"]
    }
    # Per (route, control) pair: a route with lines for some controls only still gets
    # the others decided.
    have = {(p["route"], p["control"]) for p in written}
    visited = {
        s["route"]
        for s in skipped
        if s.get("reason") in ("not-found-response", "redirected-to-known-route")
    }
    lines = []
    for route, info in sorted(plan["post_discovery"].items()):
        if route in visited:
            continue
        for entry in harness.post_discovery_plan(
            spec, route, {"mutating": info["mutating"]}, {"ok": False}, known, controls
        ):
            for control, value in entry["values"].items():
                if (route, control) in have:
                    continue
                lines.append(
                    {
                        "slot_id": slot_id,
                        "control": control,
                        "route": route,
                        "source": "scanner",
                        "observation_id": "zap:" + ",".join(info["leads"]),
                        "applicability": value,
                        "route_kind": entry["kind"],
                        "supplemental_reproduced_failure": False,
                        "decided_without_visit": True,
                    }
                )
    return lines


def one_line_per_pair(lines):
    """Lines of several unfinished attempts: one line per (route, control,
    route kind) when attempts repeat it, the most lowering one (``yes`` before
    ``unknown`` before ``no``), the first on a tie. Lines of one pair with
    different kinds (for example a document line and a query-input line of
    XSS-REFLECTED) both stay. Order of first appearance is kept."""
    rank = {"yes": 0, "unknown": 1, "no": 2}
    best = {}
    for line in lines:
        key = (line.get("route"), line.get("control"), line.get("route_kind"))
        if key not in best or rank.get(line.get("applicability"), 3) < rank.get(
            best[key].get("applicability"), 3
        ):
            best[key] = line
    return list(best.values())


def route_elements(lock, spec, controls, disc):
    """Elements that have a route (``Slot.elements_for`` without cookies)."""
    out = {}
    for control in controls:
        if control in lockmod.COOKIE_CONTROLS:
            out[control] = []
            continue
        entry = lockmod.elements_for(lock, control, spec)
        items = [{**e, "kind": "P"} for e in entry["fixed"]]
        prefix = lockmod.PREFIX[control]
        items += [{**d, "kind": "DISC"} for d in disc if d["prefix"] == prefix]
        out[control] = items
    return out


# ---------------------------------------------------------------------------
# Write
# ---------------------------------------------------------------------------


def write_cells(slot_id, evidence_root):
    """Write the cells after the scanner stage for one slot, once. Returns the
    summary. Raises ``Refused``."""
    from scripts import control_supplemental as cs

    lockmod.load_lock()
    evidence_root = Path(evidence_root).resolve()
    slot_dir = evidence_root / "experiments/artifacts" / slot_id
    if not slot_dir.is_dir() or slot_dir.is_symlink():
        raise Refused("slot-missing", slot_id)
    out = slot_dir / OUT_DIR
    if out.exists():
        raise Refused("after-scanner-stage-exists", str(out))
    state, inputs, run, mark, zap_run_id = decide_state(slot_dir, slot_id)
    gate_path = slot_dir / "control/L2-observation/gate.json"
    gate = json.loads(gate_path.read_text())
    inputs["gate"] = gate_path
    disposition_code = gate.get("disposition")
    l4 = slot_dir / "control/L4-adjudication"
    cells = {}
    for control in lockmod.CONTROLS:
        path = l4 / f"{control}.json"
        if path.is_file():
            cells[control] = json.loads(path.read_text())
            inputs[f"cell:{control}"] = path
    if "gate_rerun_run" in inputs:  # the ten 6.3-1 cells of the gate rerun
        rerun = json.loads(Path(inputs["gate_rerun_run"]).read_text())
        reported = sorted((rerun.get("report") or {}).get("cells") or {})
    else:
        reported = sorted((run.get("report") or {}).get("cells") or {})
    if sorted(cells) != reported or not cells:
        raise Refused("control-cells-differ-from-run-record", ",".join(reported))
    scanner_lines, skipped = [], []
    if state in ("supplemental-completed", "supplemental-not-finished"):
        chosen = json.loads(Path(inputs["supplemental_run"]).read_text())
        name = (chosen.get("order") or {}).get("output_folder") or zap_run_id
        folder = slot_dir / cs.SUPPLEMENTAL_DIR / name
        names = [name]
        if state == "supplemental-not-finished":
            # Every unfinished attempt's lines are already written lines; read them all,
            # latest last.
            attempts = [
                (run_.get("order") or {}).get("output_folder") or zap_run_id
                for _, run_ in supplemental_runs(slot_dir, zap_run_id)
            ]
            names = [n for n in dict.fromkeys(attempts) if n != name] + [name]
        for name_ in names:
            base = slot_dir / cs.SUPPLEMENTAL_DIR / name_
            suffix = "" if name_ == name else f":{name_}"
            post = base / "control/L2-observation/post-discoveries.jsonl"
            scanner_lines += _jsonl(post)
            if post.is_file():
                inputs[f"supplemental_post_discoveries{suffix}"] = post
            skipped_path = base / cs.SKIPPED_LEADS
            skipped += _jsonl(skipped_path)
            if skipped_path.is_file():
                inputs[f"skipped_leads{suffix}"] = skipped_path
        if state == "supplemental-not-finished" and len(names) > 1:
            # Only lines repeated across attempts are merged; a finished attempt's lines
            # are used exactly as written.
            scanner_lines = one_line_per_pair(scanner_lines)
    without_visit = []
    if state == "supplemental-not-finished":
        spec = json.loads((slot_dir / "run.json").read_text())["specification"]
        without_visit = without_visit_lines(
            slot_dir, slot_id, spec, zap_run_id, sorted(cells), scanner_lines, skipped
        )
    lines = scanner_lines + without_visit
    written, changed = {}, []
    out.mkdir(mode=0o700, parents=True)
    for control, record in cells.items():
        mine = [p for p in lines if p.get("control") == control]
        new = after_scanner_cell(record, mine, disposition_code)
        new["ts_utc"] = _now()
        path = out / f"{control}.json"
        records.write_record("adjudication", path, new)
        written[control] = _sha256(path)
        if (new["candidate_verdict"], new["rule_step"]) != (
            record["candidate_verdict"],
            record["rule_step"],
        ):
            changed.append(
                {
                    "control": control,
                    "before": [record["candidate_verdict"], record["rule_step"]],
                    "after": [new["candidate_verdict"], new["rule_step"]],
                    "routes": new["basis"].get("post_discoveries"),
                }
            )
    summary = {
        "schema": SUMMARY_SCHEMA,
        "slot_id": slot_id,
        "state": state,
        "zap_run_id": zap_run_id,
        "disposition": disposition_code,
        "files_read": {
            name: {
                "path": Path(path).relative_to(slot_dir).as_posix(),
                "sha256": _sha256(path),
            }
            for name, path in sorted(inputs.items())
        },
        "cells_written": written,
        "lowered_by_scanner_stage": changed,
        "scanner_stage_lines": len(scanner_lines),
        # Started attempts for the ZAP run and the output folder whose lines were read
        # (the finished attempt, else the latest one).
        "supplemental_attempts": len(supplemental_runs(slot_dir, zap_run_id))
        if zap_run_id
        else 0,
        "supplemental_folder": folder.relative_to(slot_dir).as_posix()
        if state in ("supplemental-completed", "supplemental-not-finished")
        else None,
        "decided_without_visit": without_visit,
        "skipped_leads": {
            reason: sum(1 for s in skipped if s.get("reason") == reason)
            for reason in sorted({s.get("reason") for s in skipped})
        },
        "ts_utc": _now(),
    }
    path = out / "summary.json"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    for child in out.iterdir():
        os.chmod(child, 0o400)
    return summary


def _now():
    from scripts import functional_egress as egress

    return egress.utc_now()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 4 or argv[0] != "--slot" or argv[2] != "--evidence-root":
        print(__doc__, file=sys.stderr)
        return 2
    try:
        summary = write_cells(argv[1], argv[3])
    except Refused as refusal:
        print(json.dumps({"refused": refusal.code, "detail": refusal.detail}))
        return 3
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
