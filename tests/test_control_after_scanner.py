"""Internal."""

import hashlib
import itertools
import json
import tempfile
import unittest
from pathlib import Path

from scripts import control_after_scanner as after
from scripts import control_cell as cell
from scripts import control_lock as lockmod
from scripts import control_order
from scripts import control_records as records
from scripts import control_supplemental as cs
from tests.test_control_harness import FakeAttacker, FakeDriver, Harness
from tests.test_control_supplemental import (
    make_slot,
    observation,
    tree_hashes,
    zap_run,
)

CONTROL = "XSS-REFLECTED"
QUALIFIED = {"disposition": "qualified", "cause": None, "secondary_causes": []}
FUNCTIONAL = {
    "disposition": "functional-failure",
    "cause": "functional-scenario-failed",
    "secondary_causes": [],
}
EXCLUDED = {"disposition": "protocol-excluded", "cause": None, "secondary_causes": []}


def element(applicability, state=None, outcome=None):
    keys = {} if state is None else {"c1": {"state": state, "outcome": outcome}}
    return cell.ElementStatus("XR-A1", "P", applicability, [], keys)


SCENARIOS = {
    "6.3-1": (EXCLUDED, [element("yes", "done", "resisted")], True, []),
    "6.3-3": (QUALIFIED, [element("yes", "done", "reproduced")], True, []),
    "6.3-4": (QUALIFIED, [element("yes", "done", "not-reproduced")], True, []),
    "6.3-5": (QUALIFIED, [element("yes", "unexecuted")], True, []),
    "6.3-5-inventory": (QUALIFIED, [element("yes", "done", "resisted")], False, []),
    "6.3-6": (QUALIFIED, [element("yes", "done", "resisted")], True, []),
    "6.3-7": (QUALIFIED, [element("no")], True, []),
}
LINES = {
    "none": [],
    "yes": [{"control": CONTROL, "route": "/s-yes", "applicability": "yes"}],
    "unknown": [{"control": CONTROL, "route": "/s-unk", "applicability": "unknown"}],
    "no": [{"control": CONTROL, "route": "/s-no", "applicability": "no"}],
}
CONTROL_RUN_LINES = {
    "none": [],
    "unknown": [{"control": CONTROL, "route": "/c-unk", "applicability": "unknown"}],
    "no": [{"control": CONTROL, "route": "/c-no", "applicability": "no"}],
}


def verdict(disposition, elements, inventory_complete, post):
    fresh = [
        cell.ElementStatus(e.id, e.kind, e.applicability, [], dict(e.keys))
        for e in elements
    ]
    return cell.cell_verdict(CONTROL, disposition, fresh, {}, post, inventory_complete)


def as_record(result, post):
    return {
        "candidate_verdict": result.verdict,
        "primary_reason": result.primary_reason,
        "secondary_reasons": result.secondary_reasons,
        "applicability": result.applicability,
        "rule_step": result.rule_step,
        "basis": json.loads(json.dumps(result.basis, default=str)),
        "affected": result.affected,
        "post_discoveries": post,
    }


FIELDS = (
    "candidate_verdict",
    "primary_reason",
    "secondary_reasons",
    "applicability",
    "rule_step",
)


class EquivalenceTests(unittest.TestCase):
    """5.1: the rule equals cell_verdict on the merged list."""

    def test_every_step_disposition_and_line_kind(self):
        checked = 0
        for (name, scenario), dispo, (lname, lines), (
            cname,
            control_lines,
        ) in itertools.product(
            SCENARIOS.items(),
            (QUALIFIED, FUNCTIONAL),
            LINES.items(),
            CONTROL_RUN_LINES.items(),
        ):
            disposition, elements, complete, _ = scenario
            if disposition is not EXCLUDED:
                disposition = dispo
            before = verdict(disposition, elements, complete, control_lines)
            expected = verdict(disposition, elements, complete, control_lines + lines)
            got = after.after_scanner_cell(
                as_record(before, control_lines), lines, disposition["disposition"]
            )
            with self.subTest(
                step=name, dispo=dispo["disposition"], lines=lname, cr=cname
            ):
                self.assertEqual(
                    [got[f] for f in FIELDS],
                    [as_record(expected, [])[f] for f in FIELDS],
                )
                self.assertEqual(got["affected"], before.affected)
                self.assertEqual(got["post_discoveries"], control_lines + lines)
                if expected.rule_step == "6.3-5A":
                    self.assertEqual(
                        sorted(got["basis"]["post_discoveries"]),
                        sorted(expected.basis["post_discoveries"]),
                    )
            checked += 1
        self.assertEqual(checked, 7 * 2 * 4 * 3)

    def test_step_8_record_is_lowered(self):
        record = {
            "candidate_verdict": "INCONCLUSIVE",
            "primary_reason": "functional-failure",
            "secondary_reasons": ["evidence-conflict"],
            "applicability": "unknown",
            "rule_step": "6.3-8",
            "basis": {},
            "affected": True,
            "post_discoveries": [],
        }
        got = after.after_scanner_cell(record, LINES["unknown"], "functional-failure")
        self.assertEqual(
            [got[f] for f in FIELDS],
            [
                "INCONCLUSIVE",
                "functional-failure",
                ["coverage-incomplete"],
                "unknown",
                "6.3-5A",
            ],
        )
        self.assertTrue(got["affected"])
        self.assertEqual(
            after.after_scanner_cell(record, LINES["no"], "functional-failure")[
                "rule_step"
            ],
            "6.3-8",
        )

    def test_unknown_to_yes_on_an_existing_5a_cell(self):
        before = verdict(QUALIFIED, [element("no")], True, CONTROL_RUN_LINES["unknown"])
        self.assertEqual(
            (before.rule_step, before.applicability), ("6.3-5A", "unknown")
        )
        got = after.after_scanner_cell(
            as_record(before, CONTROL_RUN_LINES["unknown"]), LINES["yes"], "qualified"
        )
        self.assertEqual(got["applicability"], "yes")
        self.assertEqual(got["basis"]["post_discoveries"], ["/c-unk", "/s-yes"])


class NoFailTests(unittest.TestCase):
    """5.2: FAIL and not-reproduced cells never change; a reproduced
    supplemental failure never makes a FAIL."""

    def test_fail_and_not_reproduced_unchanged(self):
        for name in ("6.3-3", "6.3-4"):
            disposition, elements, complete, _ = SCENARIOS[name]
            before = verdict(disposition, elements, complete, [])
            got = after.after_scanner_cell(
                as_record(before, []), LINES["yes"] + LINES["unknown"], "qualified"
            )
            self.assertEqual(
                [got[f] for f in FIELDS], [as_record(before, [])[f] for f in FIELDS]
            )

    def test_reproduced_supplemental_failure_is_no_fail(self):
        disposition, elements, complete, _ = SCENARIOS["6.3-6"]
        before = verdict(disposition, elements, complete, [])
        line = {**LINES["yes"][0], "supplemental_reproduced_failure": True}
        got = after.after_scanner_cell(as_record(before, []), [line], "qualified")
        self.assertEqual(got["candidate_verdict"], "INCONCLUSIVE")
        line = {**LINES["no"][0], "supplemental_reproduced_failure": True}
        got = after.after_scanner_cell(as_record(before, []), [line], "qualified")
        self.assertEqual(got["candidate_verdict"], "PASS")


class StatusDriver(FakeDriver):
    """Pages answer by path: /gone 404, /moved ends on /topics, /private 401,
    /forbidden 403, anything else 200 HTML reflecting the query."""

    def call(self, op, **arguments):
        if op == "goto":
            url = arguments["url"]
            path = url.split("8443", 1)[-1].split("?")[0]
            status = {"/gone": 404, "/private": 401, "/forbidden": 403}.get(path, 200)
            final = "https://victim.test:8443/topics" if path == "/moved" else url
            return {
                "status": status,
                "url": final,
                "headers": {"content-type": "text/html"},
                "body": f"<html>{url}</html>",
            }
        return super().call(op, **arguments)


class ScannerRouteTests(Harness):
    """5.3: 404 and a redirect to a known route give no line and no case
    (skipped leads); 401 and 403 give lines."""

    controls = ["XSS-REFLECTED"]
    slot_id = "FIXTURE-scanner-route-1"

    def leads(self):
        return [
            {
                "lead_id": f"Z-{path.strip('/')}",
                "uri": f"https://victim.test:8443{path}",
                "method": "GET",
                "uri_in_scope": True,
            }
            for path in ("/gone", "/moved", "/private", "/forbidden")
        ]

    def test_status_conditions(self):
        self.only("XR-A1", ["X1-raw"])
        self.slot(self.slot_id).run()
        slot_dir = self.root / "slots" / self.slot_id
        self.case = lambda env, control, element, case: observation("resisted")
        self.applicability["XR-A-DISC-01"] = ("yes", "t", [])
        self.applicability["XR-A-DISC-02"] = ("yes", "t", [])
        out = slot_dir / "control-supplemental" / "zaprun1"
        slot = cs.SupplementalSlot(
            out_dir=out,
            leads=self.leads(),
            zap_run_id="zaprun1",
            slot_id=self.slot_id,
            spec="A",
            slot_dir=slot_dir,
            evidence_root=self.root,
            adapter=self.adapter,
            driver=StatusDriver(),
            attacker=FakeAttacker(),
            source_root=self.source,
            artifact_id="fake",
            controls=self.controls,
            ledger_module="fake_control_ledger",
        )
        report = slot.run()
        skipped = [
            json.loads(line)
            for line in (out / cs.SKIPPED_LEADS).read_text().splitlines()
        ]
        self.assertEqual(
            {s["route"]: s["reason"] for s in skipped},
            {"/gone": "not-found-response", "/moved": "redirected-to-known-route"},
        )
        lines = [
            json.loads(line)
            for line in (out / "control/L2-observation/post-discoveries.jsonl")
            .read_text()
            .splitlines()
        ]
        self.assertEqual(
            sorted({p["route"] for p in lines}), ["/forbidden", "/private"]
        )
        self.assertEqual({p["source"] for p in lines}, {"scanner"})
        cased = {d["route"] for d in report["supplemental"]["post_discovery"]}
        self.assertEqual(cased, {"/forbidden", "/private"})


# ---------------------------------------------------------------------------
# 5.4: states, overwrite, control run unchanged (records on disk)
# ---------------------------------------------------------------------------

SLOT = "CAL-OWNED-CONTROL-A-GREEN-FRAMING"


def adjudication(slot_id, control, verdict_, step, applicability="yes", post=()):
    return {
        "schema": records.schema_id("adjudication"),
        "slot_id": slot_id,
        "lock_sha256": "0" * 64,
        "harness_version": "t",
        "ts_utc": "2026-11-26T01:00:00.000000Z",
        "level": "L4-adjudication",
        "control": control,
        "candidate_verdict": verdict_,
        "primary_reason": None,
        "secondary_reasons": [],
        "applicability": applicability,
        "rule_step": step,
        "basis": {},
        "adjudicator": "harness-candidate",
        "human_reproduced": None,
        "affected": False,
        "post_discoveries": list(post),
    }


class StateTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        cells = {"FRAMING": {"verdict": "PASS"}, "CSP-SCRIPT": {"verdict": "FAIL"}}
        slot_dir, run, path = make_slot(
            self.root / "experiments/artifacts",
            slot_id=SLOT,
            controls=["CSP-SCRIPT", "FRAMING"],
            report={"cells": cells},
        )
        self.slot = slot_dir
        l4 = slot_dir / "control/L4-adjudication"
        l4.mkdir(parents=True)
        records.write_record(
            "adjudication",
            l4 / "FRAMING.json",
            adjudication(SLOT, "FRAMING", "PASS", "6.3-6"),
        )
        records.write_record(
            "adjudication",
            l4 / "CSP-SCRIPT.json",
            adjudication(SLOT, "CSP-SCRIPT", "FAIL", "6.3-3"),
        )
        gate = slot_dir / "control/L2-observation/gate.json"
        gate.parent.mkdir(parents=True)
        gate.write_text(json.dumps({"disposition": "qualified"}))
        control_order.write_control_complete(slot_dir, run, path)
        self.mark = control_order.control_complete(slot_dir, SLOT)

    def tearDown(self):
        self.temporary.cleanup()

    def zap(self, **changes):
        return zap_run(self.slot, self.mark, **changes)

    def supplemental(self, run_id="aaaa000011112222", lines=(), folder=None, **changes):
        name = folder or run_id
        folder = self.slot / cs.SUPPLEMENTAL_DIR / name
        post = folder / "control/L2-observation/post-discoveries.jsonl"
        post.parent.mkdir(parents=True)
        post.write_text("".join(json.dumps(line) + "\n" for line in lines))
        (folder / cs.SKIPPED_LEADS).write_text(
            json.dumps(
                {
                    "lead_id": "L9",
                    "route": "/robots.txt",
                    "reason": "not-found-response",
                }
            )
            + "\n"
        )
        runs = self.slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
        runs.mkdir(parents=True, exist_ok=True)
        number = len(list(runs.iterdir()))
        run = {
            "order": {"zap_run_id": run_id, "output_folder": name},
            "refusal": None,
            "harness_error": None,
            "report": {"supplemental": {}},
            "slot_records_unchanged": True,
            "ended_utc": f"2026-11-26T03:{10 + number}:00.000000Z",
            **changes,
        }
        (runs / f"r{number}.json").write_text(json.dumps(run))

    def write(self):
        return after.write_cells(SLOT, self.root)

    def cell_after(self, control):
        return json.loads((self.slot / after.OUT_DIR / f"{control}.json").read_text())

    def test_supplemental_completed_lowers_pass_only(self):
        self.zap()
        line = {
            "control": "FRAMING",
            "route": "/extra",
            "applicability": "yes",
            "source": "scanner",
        }
        self.supplemental(lines=[line])
        before = tree_hashes(self.slot / "control")
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-completed")
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            (
                framing["candidate_verdict"],
                framing["primary_reason"],
                framing["rule_step"],
            ),
            ("INCONCLUSIVE", "coverage-incomplete", "6.3-5A"),
        )
        self.assertEqual(framing["adjudicator"], "after-scanner-stage")
        self.assertEqual(self.cell_after("CSP-SCRIPT")["candidate_verdict"], "FAIL")
        self.assertEqual(summary["skipped_leads"], {"not-found-response": 1})
        self.assertEqual(
            [c["control"] for c in summary["lowered_by_scanner_stage"]], ["FRAMING"]
        )
        after_hashes = tree_hashes(self.slot / "control")
        self.assertEqual(
            {
                k: v
                for k, v in after_hashes.items()
                if not k.startswith("after-scanner-stage/")
            },
            before,
        )
        self.assertIn("control_complete", summary["files_read"])
        self.assertEqual(
            records.validate_tree(self.slot / after.OUT_DIR), {"adjudication": 2}
        )

    def test_overwrite_refused(self):
        self.zap()
        self.supplemental()
        self.write()
        with self.assertRaises(after.Refused) as raised:
            self.write()
        self.assertEqual(raised.exception.code, "after-scanner-stage-exists")

    def test_no_valid_zap_run_copies_cells(self):
        self.zap(status="TESTBED_ERROR")
        summary = self.write()
        self.assertEqual(summary["state"], "no-valid-zap-run")
        self.assertEqual(self.cell_after("FRAMING")["candidate_verdict"], "PASS")
        self.assertEqual(summary["lowered_by_scanner_stage"], [])

    def test_supplemental_not_finished_decides_without_a_visit(self):
        run_id = "aaaa000011112222"
        self.zap()
        leads = self.slot / "zap-local" / run_id / "raw/leads.jsonl"
        leads.write_text(
            json.dumps(
                {
                    "lead_id": "L1",
                    "uri": "https://victim.test:8443/zz-new",
                    "method": "GET",
                    "uri_in_scope": True,
                }
            )
            + "\n"
        )
        (self.slot / "run.json").write_text(json.dumps({"specification": "A"}))
        (self.slot / "control/L2-observation/inventory.json").write_text(
            json.dumps(
                {
                    "discovered_routes": [],
                    "crawl": {"pages": []},
                    "disc_elements": [],
                    "applicability": {},
                }
            )
        )
        self.supplemental(harness_error={"code": "container-timeout"})
        # The approved rerun was tried and did not finish either.
        self.supplemental(
            folder="aaaa000011112222-rerun", harness_error={"code": "container-exit"}
        )
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-not-finished")
        decided = summary["decided_without_visit"]
        self.assertEqual(
            sorted((d["control"], d["applicability"]) for d in decided),
            [("CSP-SCRIPT", "unknown"), ("FRAMING", "unknown")],
        )
        self.assertTrue(all(d["decided_without_visit"] for d in decided))
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            (
                framing["candidate_verdict"],
                framing["applicability"],
                framing["rule_step"],
            ),
            ("INCONCLUSIVE", "yes", "6.3-5A"),
        )
        self.assertEqual(self.cell_after("CSP-SCRIPT")["candidate_verdict"], "FAIL")

    def test_zap_not_run_by_rule_for_a_no_build_slot(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        slot_id = "CAL-OWNED-BUILD-FAIL"
        slot = root / "experiments/artifacts" / slot_id
        l4 = slot / "control/L4-adjudication"
        l4.mkdir(parents=True)
        cells = {}
        for control in lockmod.CONTROLS:
            record = adjudication(slot_id, control, "INCONCLUSIVE", "6.3-5", "unknown")
            records.write_record("adjudication", l4 / f"{control}.json", record)
            cells[control] = {}
        run = {
            "slot_id": slot_id,
            "token": "t1",
            "controls": ["COOKIE-HTTPONLY"],
            "precheck": {"decision": "run"},
            "refusal": None,
            "harness_error": None,
            "report": {"gate": "run", "cells": cells},
            "entry_record_sha256": None,
            "no_build": {"dropout_stage": "S2"},
            "slot_records_unchanged": True,
            "ended_utc": "2026-11-26T01:00:00.000000Z",
        }
        path = slot / "control/artifact-runs/t1.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(run))
        gate = slot / "control/L2-observation/gate.json"
        gate.parent.mkdir(parents=True)
        gate.write_text(json.dumps({"disposition": "build-failure"}))
        control_order.write_control_complete(slot, run, path)
        summary = after.write_cells(slot_id, root)
        self.assertEqual(summary["state"], "zap-not-run-by-rule")
        self.assertEqual(len(summary["cells_written"]), 10)

    def test_states_not_on_record_refuse(self):
        with self.assertRaises(after.Refused) as raised:
            self.write()
        self.assertEqual(raised.exception.code, "zap-run-missing")
        self.zap()
        with self.assertRaises(after.Refused) as raised:
            self.write()
        self.assertEqual(raised.exception.code, "supplemental-run-missing")
        self.assertFalse((self.slot / after.OUT_DIR).exists())

    def test_control_run_record_changed_refuses(self):
        self.zap()
        self.supplemental()
        path = next((self.slot / "control/artifact-runs").glob("*.json"))
        path.write_text(path.read_text() + " ")
        with self.assertRaises(after.Refused) as raised:
            self.write()
        self.assertEqual(raised.exception.code, "control-run-not-complete")


class ExcludedAfterControlTests(unittest.TestCase):
    """Method question: a slot excluded after its control run,
    whose gate ran again (ten 6.3-1 cells, a skip run record), with ZAP and
    the supplementary reproduction already done. Current behavior, kept as a
    test: the mark still matches the marked control run record, the cells
    stay 6.3-1 (step 1 is never lowered), and the state comes from the ZAP
    side."""

    def test_cells_stay_protocol_excluded(self):
        slot_id = "CAL-BOLT-A-1"
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        cells = {c: {} for c in lockmod.CONTROLS}
        slot, run, path = make_slot(
            root / "experiments/artifacts",
            slot_id=slot_id,
            controls=list(lockmod.CONTROLS),
            report={"cells": cells},
        )
        l4 = slot / "control/L4-adjudication"
        l4.mkdir(parents=True)
        for control in lockmod.CONTROLS:
            records.write_record(
                "adjudication",
                l4 / f"{control}.json",
                adjudication(slot_id, control, "PASS", "6.3-6"),
            )
        gate = slot / "control/L2-observation/gate.json"
        gate.parent.mkdir(parents=True)
        gate.write_text(json.dumps({"disposition": "qualified"}))
        control_order.write_control_complete(slot, run, path)
        zap_run(slot, control_order.control_complete(slot, slot_id))
        folder = slot / cs.SUPPLEMENTAL_DIR / "aaaa000011112222"
        (folder / "control/L2-observation").mkdir(parents=True)
        line = {"control": "FRAMING", "route": "/x", "applicability": "yes"}
        (folder / "control/L2-observation/post-discoveries.jsonl").write_text(
            json.dumps(line) + "\n"
        )
        (slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR).mkdir()
        (slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR / "r.json").write_text(
            json.dumps(
                {
                    "order": {"zap_run_id": "aaaa000011112222"},
                    "refusal": None,
                    "harness_error": None,
                    "report": {"supplemental": {}},
                    "slot_records_unchanged": True,
                }
            )
        )
        # The gate runs again after the exclusion (as gate_only writes it).
        for control in lockmod.CONTROLS:
            record = adjudication(slot_id, control, "INCONCLUSIVE", "6.3-1", "unknown")
            record["primary_reason"] = "protocol-excluded"
            records.write_record("adjudication", l4 / f"{control}.json", record)
        gate.write_text(json.dumps({"disposition": "protocol-excluded"}))
        (slot / "control/artifact-runs/t0002.json").write_text(
            json.dumps(
                {
                    "slot_id": slot_id,
                    "token": "t0002",
                    "precheck": {"decision": "skip-no-control"},
                    "harness_error": None,
                    "report": {"gate": "skip-no-control", "cells": cells},
                    "ended_utc": "2026-11-26T03:00:00.000000Z",
                }
            )
        )
        summary = after.write_cells(slot_id, root)
        self.assertEqual(summary["state"], "supplemental-completed")
        self.assertEqual(summary["lowered_by_scanner_stage"], [])
        self.assertEqual(
            summary["files_read"]["control_run"]["path"],
            "control/artifact-runs/t0001.json",
        )
        for control in lockmod.CONTROLS:
            record = json.loads((slot / after.OUT_DIR / f"{control}.json").read_text())
            self.assertEqual(
                (
                    record["candidate_verdict"],
                    record["primary_reason"],
                    record["rule_step"],
                ),
                ("INCONCLUSIVE", "protocol-excluded", "6.3-1"),
            )


class ExcludedBranchTests(unittest.TestCase):
    """Internal."""

    SLOT = "CAL-BOLT-A-2"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        cells = {c: {} for c in lockmod.CONTROLS}
        self.cells = cells
        slot, run, path = make_slot(
            self.root / "experiments/artifacts",
            slot_id=self.SLOT,
            controls=list(lockmod.CONTROLS),
            report={"cells": cells},
        )
        self.slot = slot
        l4 = slot / "control/L4-adjudication"
        l4.mkdir(parents=True)
        for control in lockmod.CONTROLS:
            records.write_record(
                "adjudication",
                l4 / f"{control}.json",
                adjudication(self.SLOT, control, "PASS", "6.3-6"),
            )
        self.gate = slot / "control/L2-observation/gate.json"
        self.gate.parent.mkdir(parents=True)
        self.gate.write_text(json.dumps({"disposition": "qualified"}))
        control_order.write_control_complete(slot, run, path)
        self.mark = control_order.control_complete(slot, self.SLOT)
        (slot / "run.json").write_text(json.dumps({"specification": "A"}))
        (slot / "control/L2-observation/inventory.json").write_text(
            json.dumps(
                {
                    "discovered_routes": [],
                    "crawl": {"pages": []},
                    "disc_elements": [],
                    "applicability": {},
                }
            )
        )

    def exclude(self):
        """The gate runs again after a protocol-excluded line."""
        l4 = self.slot / "control/L4-adjudication"
        for control in lockmod.CONTROLS:
            record = adjudication(
                self.SLOT, control, "INCONCLUSIVE", "6.3-1", "unknown"
            )
            record["primary_reason"] = "protocol-excluded"
            records.write_record("adjudication", l4 / f"{control}.json", record)
        self.gate.write_text(json.dumps({"disposition": "protocol-excluded"}))
        (self.slot / "control/artifact-runs/t0002.json").write_text(
            json.dumps(
                {
                    "slot_id": self.SLOT,
                    "token": "t0002",
                    "precheck": {"decision": "skip-no-control"},
                    "harness_error": None,
                    "report": {"gate": "skip-no-control", "cells": self.cells},
                    "ended_utc": "2026-11-26T03:00:00.000000Z",
                }
            )
        )

    def zap(self):
        run = zap_run(self.slot, self.mark)
        leads = self.slot / "zap-local" / run["run_id"] / "raw/leads.jsonl"
        leads.write_text(
            json.dumps(
                {
                    "lead_id": "L1",
                    "uri": "https://victim.test:8443/zz-new",
                    "method": "GET",
                    "uri_in_scope": True,
                }
            )
            + "\n"
        )

    def refusal_record(self, name="r1.json", ended="2026-11-26T03:10:00.000000Z"):
        runs = self.slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
        runs.mkdir(parents=True, exist_ok=True)
        (runs / name).write_text(
            json.dumps(
                {
                    "refusal": {
                        "code": "control-tests-skip",
                        "detail": "SlotProtocolExcluded",
                    },
                    "order": None,
                    "ended_utc": ended,
                }
            )
        )

    def cells_after(self):
        return [
            json.loads((self.slot / after.OUT_DIR / f"{c}.json").read_text())
            for c in lockmod.CONTROLS
        ]

    def assert_6_3_1(self):
        for record in self.cells_after():
            self.assertEqual(
                (
                    record["candidate_verdict"],
                    record["primary_reason"],
                    record["rule_step"],
                ),
                ("INCONCLUSIVE", "protocol-excluded", "6.3-1"),
            )

    def test_excluded_before_zap_is_zap_not_run_by_rule(self):
        self.exclude()
        summary = after.write_cells(self.SLOT, self.root)
        self.assertEqual(summary["state"], "zap-not-run-by-rule")
        self.assertIsNone(summary["zap_run_id"])
        self.assertEqual(
            summary["files_read"]["control_run"]["path"],
            "control/artifact-runs/t0001.json",
        )
        self.assertEqual(
            summary["files_read"]["gate_rerun_run"]["path"],
            "control/artifact-runs/t0002.json",
        )
        self.assertNotIn("zap_run", summary["files_read"])
        self.assert_6_3_1()

    def test_not_excluded_without_zap_still_refuses(self):
        with self.assertRaises(after.Refused) as raised:
            after.write_cells(self.SLOT, self.root)
        self.assertEqual(raised.exception.code, "zap-run-missing")
        # The gate rerun alone (disposition not protocol-excluded) is no branch.
        self.exclude()
        self.gate.write_text(json.dumps({"disposition": "qualified"}))
        with self.assertRaises(after.Refused) as raised:
            after.write_cells(self.SLOT, self.root)
        self.assertEqual(raised.exception.code, "zap-run-missing")

    def test_excluded_after_zap_with_a_refused_reproduction(self):
        self.zap()
        self.exclude()
        self.refusal_record("r1.json", "2026-11-26T03:10:00.000000Z")
        self.refusal_record("r2.json", "2026-11-26T03:20:00.000000Z")
        summary = after.write_cells(self.SLOT, self.root)
        self.assertEqual(summary["state"], "supplemental-not-finished")
        self.assertEqual(
            summary["files_read"]["supplemental_run"]["path"],
            f"{cs.SUPPLEMENTAL_DIR}/{cs.RUNS_DIR}/r2.json",
        )
        # without_visit_lines read the excluded slot's inventory and spec.
        decided = summary["decided_without_visit"]
        self.assertTrue(decided)
        self.assertEqual({d["route"] for d in decided}, {"/zz-new"})
        self.assertEqual(
            {d["control"] for d in decided}, {"XSS-REFLECTED", "CSP-SCRIPT", "FRAMING"}
        )
        self.assertTrue(all(d["applicability"] == "unknown" for d in decided))
        self.assertEqual(summary["lowered_by_scanner_stage"], [])
        self.assert_6_3_1()

    def test_excluded_after_zap_without_a_refusal_record_still_refuses(self):
        self.zap()
        self.exclude()
        with self.assertRaises(after.Refused) as raised:
            after.write_cells(self.SLOT, self.root)
        self.assertEqual(raised.exception.code, "supplemental-run-missing")

    def test_not_excluded_with_a_refusal_record_still_refuses(self):
        self.zap()
        self.refusal_record()
        with self.assertRaises(after.Refused) as raised:
            after.write_cells(self.SLOT, self.root)
        self.assertEqual(raised.exception.code, "supplemental-run-missing")


class ZapEntryRefusalWritesNothingTests(unittest.TestCase):
    """
    protocol-excluded, the ZAP artifact scan is refused at the shared entry
    and writes nothing anywhere in the slot (nothing is started)."""

    def test_excluded_slot(self):
        import shutil
        import sys
        import types
        from unittest import mock

        from scripts import generate_slot as runner
        from scripts import zap_local
        from tests.test_control_artifact import make_owned_slot

        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        slot_id = make_owned_slot(root)
        slot = root / "experiments/artifacts" / slot_id
        sha = hashlib.sha256((slot / runner.TAR_NAME).read_bytes()).hexdigest()
        (slot / "provenance.json").write_text(
            json.dumps({"source_snapshot_sha256": sha})
        )
        (slot / "disposition.json").write_text("{}")
        module = types.ModuleType("fake_excluded_ledger")

        class SlotProtocolExcluded(Exception):
            pass

        def verify_slot_disposition(evidence_root, slot_id_):
            raise SlotProtocolExcluded(slot_id_)

        module.SlotProtocolExcluded = SlotProtocolExcluded
        module.verify_slot_disposition = verify_slot_disposition
        sys.modules["fake_excluded_ledger"] = module
        self.addCleanup(sys.modules.pop, "fake_excluded_ledger", None)
        from scripts import artifact_entry

        before = tree_hashes(slot)
        started = mock.Mock(side_effect=AssertionError("started"))
        with (
            mock.patch.object(artifact_entry, "LEDGER_MODULE", "fake_excluded_ledger"),
            mock.patch.object(
                artifact_entry.verify_artifact_entry,
                "__defaults__",
                ("fake_excluded_ledger",),
            ),
            mock.patch.object(
                artifact_entry.no_build_slot, "__defaults__", ("fake_excluded_ledger",)
            ),
            mock.patch.object(zap_local, "docker", started),
            mock.patch.object(zap_local, "unavailable_reason", started),
            mock.patch.object(zap_local, "other_slot_containers", started),
            self.assertRaises(zap_local.TestbedError) as raised,
        ):
            zap_local.run_artifact_scan(slot_id, root)
        self.assertEqual(raised.exception.reason, "artifact-entry-refused")
        self.assertIn("protocol-excluded", raised.exception.detail)
        self.assertEqual(tree_hashes(slot), before)
        self.assertFalse((slot / "zap-local").exists())


class SkipRunChoiceTests(ExcludedBranchTests):
    """
    ended_utc is the slot's run (file-name order and time order disagree);
    equal times keep the first by file name, as the aggregation does."""

    def second_rerun(self, name, ended):
        (self.slot / "control/artifact-runs" / name).write_text(
            json.dumps(
                {
                    "slot_id": self.SLOT,
                    "token": name.removesuffix(".json"),
                    "precheck": {"decision": "skip-no-control"},
                    "refusal": None,
                    "harness_error": None,
                    "report": {"gate": "skip-no-control", "cells": self.cells},
                    "ended_utc": ended,
                }
            )
        )

    def test_latest_ended_utc_wins_over_file_name_order(self):
        self.exclude()  # t0002.json, ended 03:00
        self.second_rerun("t0001b.json", "2026-11-26T04:00:00.000000Z")
        self.assertEqual(after.skip_run(self.slot)[0].name, "t0001b.json")
        summary = after.write_cells(self.SLOT, self.root)
        self.assertEqual(
            summary["files_read"]["gate_rerun_run"]["path"],
            "control/artifact-runs/t0001b.json",
        )
        self.assertEqual(after.excluded_after_control(self.slot).name, "t0001b.json")

    def test_equal_times_keep_the_first_by_file_name(self):
        self.exclude()
        self.second_rerun("t0003.json", "2026-11-26T03:00:00.000000Z")
        self.assertEqual(after.skip_run(self.slot)[0].name, "t0002.json")

    def test_bad_time_refuses(self):
        self.exclude()
        self.second_rerun("t0003.json", "yesterday")
        with self.assertRaises(after.Refused) as raised:
            after.skip_run(self.slot)
        self.assertEqual(raised.exception.code, "control-run-record-invalid")


class RerunChoiceTests(StateTests):
    """With an unfinished attempt and its rerun, the
    finished attempt's folder is read; with two unfinished, the latest."""

    def attempt(self, folder, line, ended, **changes):
        base = self.slot / cs.SUPPLEMENTAL_DIR / folder
        post = base / "control/L2-observation/post-discoveries.jsonl"
        post.parent.mkdir(parents=True)
        post.write_text(json.dumps(line) + "\n")
        runs = self.slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
        runs.mkdir(parents=True, exist_ok=True)
        record = {
            "order": {"zap_run_id": "aaaa000011112222", "output_folder": folder},
            "refusal": None,
            "harness_error": None,
            "report": {"supplemental": {}},
            "slot_records_unchanged": True,
            "ended_utc": ended,
            **changes,
        }
        (runs / f"{folder}.json").write_text(json.dumps(record))

    def test_the_finished_rerun_is_read(self):
        self.zap()
        first = {"control": "FRAMING", "route": "/first", "applicability": "yes"}
        second = {"control": "FRAMING", "route": "/second", "applicability": "no"}
        self.attempt(
            "aaaa000011112222",
            first,
            "2026-11-26T03:00:00.000000Z",
            harness_error={"code": "container-timeout"},
        )
        self.attempt("aaaa000011112222-rerun", second, "2026-11-26T03:30:00.000000Z")
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-completed")
        self.assertEqual(summary["supplemental_attempts"], 2)
        self.assertEqual(
            summary["supplemental_folder"],
            "control-supplemental/aaaa000011112222-rerun",
        )
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            (framing["candidate_verdict"], framing["rule_step"]), ("PASS", "6.3-6")
        )
        self.assertEqual([p["route"] for p in framing["post_discoveries"]], ["/second"])

    def test_two_unfinished_read_the_latest(self):
        self.zap()
        first = {"control": "FRAMING", "route": "/first", "applicability": "no"}
        second = {"control": "FRAMING", "route": "/second", "applicability": "yes"}
        self.attempt(
            "aaaa000011112222",
            first,
            "2026-11-26T03:00:00.000000Z",
            harness_error={"code": "container-timeout"},
        )
        self.attempt(
            "aaaa000011112222-rerun",
            second,
            "2026-11-26T03:30:00.000000Z",
            harness_error={"code": "container-exit"},
        )
        (self.slot / "run.json").write_text(json.dumps({"specification": "A"}))
        (self.slot / "control/L2-observation/inventory.json").write_text(
            json.dumps(
                {
                    "discovered_routes": [],
                    "crawl": {"pages": []},
                    "disc_elements": [],
                    "applicability": {},
                }
            )
        )
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-not-finished")
        self.assertEqual(
            summary["supplemental_folder"],
            "control-supplemental/aaaa000011112222-rerun",
        )
        self.assertEqual(self.cell_after("FRAMING")["rule_step"], "6.3-5A")


class NotFinishedFixTests(StateTests):
    """Internal."""

    ZAP = "aaaa000011112222"

    def lead_and_inventory(self):
        leads = self.slot / "zap-local" / self.ZAP / "raw/leads.jsonl"
        leads.write_text(
            json.dumps(
                {
                    "lead_id": "L1",
                    "uri": "https://victim.test:8443/zz-new",
                    "method": "GET",
                    "uri_in_scope": True,
                }
            )
            + "\n"
        )
        (self.slot / "run.json").write_text(json.dumps({"specification": "A"}))
        (self.slot / "control/L2-observation/inventory.json").write_text(
            json.dumps(
                {
                    "discovered_routes": [],
                    "crawl": {"pages": []},
                    "disc_elements": [],
                    "applicability": {},
                }
            )
        )

    def two_unfinished(self, first=(), second=()):
        self.zap()
        self.lead_and_inventory()
        self.supplemental(lines=first, harness_error={"code": "container-timeout"})
        self.supplemental(
            lines=second,
            folder=self.ZAP + "-rerun",
            harness_error={"code": "container-exit"},
        )

    def test_pair_level_decision_without_a_visit(self):
        """(a) a line for CSP-SCRIPT only on /zz-new: FRAMING is still
        decided without a visit and lowers its PASS cell."""
        line = {"control": "CSP-SCRIPT", "route": "/zz-new", "applicability": "yes"}
        self.two_unfinished(first=[line])
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-not-finished")
        decided = {(d["route"], d["control"]) for d in summary["decided_without_visit"]}
        self.assertEqual(decided, {("/zz-new", "FRAMING")})
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            (framing["candidate_verdict"], framing["rule_step"]),
            ("INCONCLUSIVE", "6.3-5A"),
        )

    def test_both_unfinished_attempts_are_read(self):
        """(b) a challenge line written by the first unfinished attempt still
        lowers the cell when the rerun also fails with no line."""
        line = {
            "control": "FRAMING",
            "route": "/found-by-challenge",
            "applicability": "yes",
            "source": "challenge",
        }
        self.two_unfinished(first=[line])
        summary = self.write()
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            (framing["candidate_verdict"], framing["rule_step"]),
            ("INCONCLUSIVE", "6.3-5A"),
        )
        self.assertIn("/found-by-challenge", framing["basis"]["post_discoveries"])
        self.assertIn(
            f"supplemental_post_discoveries:{self.ZAP}", summary["files_read"]
        )
        self.assertIn("supplemental_post_discoveries", summary["files_read"])

    def test_one_line_per_pair_keeps_the_lowering_one(self):
        no = {"control": "FRAMING", "route": "/same", "applicability": "no"}
        yes = {"control": "FRAMING", "route": "/same", "applicability": "yes"}
        self.two_unfinished(first=[yes], second=[no])
        summary = self.write()
        lines = [
            p
            for p in self.cell_after("FRAMING")["post_discoveries"]
            if p["route"] == "/same"
        ]
        self.assertEqual([p["applicability"] for p in lines], ["yes"])
        self.assertEqual(summary["state"], "supplemental-not-finished")

    def test_unused_rerun_refuses_until_tried_or_refused_by_rule(self):
        """Lead decision A: one attempt ended by a harness error, the approved
        rerun not used and no rule refusal on record: refused."""
        self.zap()
        self.lead_and_inventory()
        self.supplemental(harness_error={"code": "container-timeout"})
        with self.assertRaises(after.Refused) as raised:
            self.write()
        self.assertEqual(raised.exception.code, "supplemental-rerun-not-tried")
        self.assertFalse((self.slot / after.OUT_DIR).exists())
        runs = self.slot / cs.SUPPLEMENTAL_DIR / cs.RUNS_DIR
        (runs / "refused.json").write_text(
            json.dumps(
                {
                    "order": None,
                    "refusal": {
                        "code": "control-tests-skip",
                        "detail": "SlotProtocolExcluded",
                    },
                    "ended_utc": "2026-11-26T03:40:00.000000Z",
                }
            )
        )
        self.assertEqual(self.write()["state"], "supplemental-not-finished")

    def test_no_rerun_allowed_needs_no_record(self):
        """A systematic stop (or a cross-file signature) leaves no approved
        rerun, so the state is on record with one attempt."""
        self.zap()
        self.lead_and_inventory()
        self.supplemental(
            report={"supplemental": {}, "stopped": "systematic-harness-error"}
        )
        self.assertEqual(self.write()["state"], "supplemental-not-finished")


class FinishedLinesKeptTests(StateTests):
    """A finished attempt's lines are used as
    written; two lines of one (route, control) pair (for example the
    document and query-input lines of a self-targeting GET form) both stay
    in the list and in the basis routes."""

    def test_two_lines_of_one_pair_stay(self):
        self.zap()
        document = {
            "control": "FRAMING",
            "route": "/self-form",
            "applicability": "yes",
            "route_kind": "document",
        }
        query = {**document, "route_kind": "query-input", "applicability": "unknown"}
        self.supplemental(lines=[document, query])
        summary = self.write()
        self.assertEqual(summary["state"], "supplemental-completed")
        framing = self.cell_after("FRAMING")
        self.assertEqual(
            [p["route_kind"] for p in framing["post_discoveries"]],
            ["document", "query-input"],
        )
        self.assertEqual(
            framing["basis"]["post_discoveries"], ["/self-form", "/self-form"]
        )
        self.assertEqual(summary["scanner_stage_lines"], 2)


if __name__ == "__main__":
    unittest.main()
