"""
Fake slot fixtures from ``tests.test_slot_disposition`` under a temporary
evidence root. No network, browser or container.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import aggregate_results as agg
from scripts import control_run_invalidation as cri
from scripts import disposition_ledger as ledger
from scripts import slot_records as sr
from tests import test_slot_disposition as tsd

ROOT = Path(__file__).resolve().parents[1]
SIGNATURE = "5" * 64
LOCK = "6" * 64
APPROVAL = (
    "docs/method-decisions/sources/2026-11-26/jun-cal-second-invalidation-2026-11-26.md"
)
BASE_COMMIT = "1cfcee9"  # main before this change (test 16)


def signature_line(slot_id, ts, signature=SIGNATURE):
    return {
        "schema": "is542.control-harness-error.v1",
        "slot_id": slot_id,
        "lock_sha256": LOCK,
        "harness_version": "test",
        "ts_utc": ts,
        "signature_sha256": signature,
    }


def register_set_aside(evidence_root, slot_id, folder):
    """Fixture helper for tests that build ``control.set-aside.invalidated-<n>/``
    directly: write its invalidation record (file list as the folder is now,
    no inventory line) and the matching ``control-run-invalidated`` line, as
    the command would. Skips the command's checks (a fixture, not a run)."""
    folder = Path(folder)
    entries = ledger.read_chain(evidence_root)
    _, valid = ledger.slot_state(evidence_root, slot_id, entries)
    line = [e for e in valid if e["entry_type"] == "disposition"][0]
    number = int(folder.name.rsplit("-", 1)[1])
    record = {
        "schema": ledger.CONTROL_RUN_INVALIDATION_SCHEMA,
        "slot_id": slot_id,
        "number": number,
        "disposition_seq": line["seq"],
        "disposition_record_sha256": line["record_sha256"],
        "invalidates_inventory_seq": None,
        "invalidates_inventory_record_sha256": None,
        "moved_from": ledger.CONTROL_DIR,
        "set_aside": folder.name,
        "files": ledger.folder_files(folder),
        "reason": ledger.CONTROL_RUN_REASON,
        "scope": {"path": f"{ledger.SCOPES_DIR}/fixture.json", "sha256": "0" * 64},
        "note": "fixture",
        "recorded_at_utc": sr.utc_now(),
    }
    path = (
        sr.slot_dir(evidence_root, slot_id)
        / ledger.INVALIDATIONS_DIR
        / ledger.CONTROL_RUN_RECORD_FORMAT.format(number)
    )
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    with ledger._locked(evidence_root) as descriptor:
        return ledger._append_locked(
            descriptor, evidence_root, "control-run-invalidated", slot_id, path
        )


def control_line(n):
    return {"stage": "control", "interval_id": f"control-{n}", "outcome": "pass"}


class Base(tsd.Base):
    def registered(self, slot_id="STUDY-bolt-A-functional-R1", **fields):
        """A registered slot: run.json and stage-intervals.jsonl as pinned
        inputs and a disposition record written in the ledger's prepare step
        (as ``tests.test_aggregate_results.Fixture``)."""
        slot = types.SimpleNamespace(slot_id=slot_id)
        slot.dir = sr.slot_dir(self.root, slot_id)
        slot.dir.mkdir(parents=True, exist_ok=True)
        (slot.dir / sr.RUN_RECORD).write_text('{"safety_stop": null}\n')
        (slot.dir / sr.INTERVALS).write_text('{"stage": "S2", "interval_id": "s2"}\n')
        self.write_disposition(slot, **fields)
        ledger.append_disposition(self.root, slot_id)
        return slot

    def write_disposition(self, slot, **fields):
        inputs = [
            sr.input_entry(self.root, slot.dir / sr.RUN_RECORD),
            sr.input_entry(self.root, slot.dir / sr.INTERVALS),
        ]
        record = {
            "schema": "is542.disposition.v1",
            "slot_id": slot.slot_id,
            "disposition": "qualified",
            "cause": None,
            "secondary_causes": [],
            "dropout_stage": "pass",
            "control_tests": "run",
            "inputs": inputs,
            **fields,
        }
        (slot.dir / sr.DISPOSITION).write_text(json.dumps(record, indent=2))

    def control_start(self, slot, n=1):
        with open(slot.dir / sr.INTERVALS, "a") as handle:
            handle.write(json.dumps(control_line(n)) + "\n")

    def started(self, slot, inventory=True, text="first"):
        """A control run: a stage control line, a control/ folder, and the
        inventory line the harness registers before the first case."""
        self.control_start(slot)
        obs = slot.dir / "control" / "L2-observation"
        obs.mkdir(parents=True, exist_ok=True)
        (obs / "harness-errors.jsonl").write_text('{"x": 1}\n')
        runs = slot.dir / "control" / "artifact-runs"
        runs.mkdir(parents=True, exist_ok=True)
        (runs / "old.json").write_text('{"token": "old"}\n')
        if inventory:
            path = obs / "inventory.json"
            path.write_text(json.dumps({"inventory": text}) + "\n")
            return ledger.append_inventory(self.root, slot.slot_id, path)
        return None

    def after_correction(self, slot_id, other="STUDY-bolt-A-functional-R2"):
        """A slot after a ledger correction: disposition, invalidated,
        disposition (as seq 1-15 of the calibration ledger), then a started
        control run in it and in ``other`` with one signature in both."""
        a = self.registered(slot_id)
        log = a.dir / "harness-error.log"
        log.write_text("x\n")
        ledger.append_invalidation(self.root, a.slot_id, [log])
        self.write_disposition(a, computed_at_utc="again")
        ledger.append_disposition(self.root, a.slot_id)
        b = self.registered(other)
        self.started(a)
        self.started(b)
        self.signatures(a.slot_id, b.slot_id)
        return a, b

    def run_record(self, slot, token, start, end, entry=True):
        runs = slot.dir / "control" / "artifact-runs"
        runs.mkdir(parents=True, exist_ok=True)
        sha = None
        if entry:
            path = slot.dir / cri.ENTRY_RECORD
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"hashes": {"control_lock": LOCK}}))
            sha = sr.sha256_file(path)
        record = {
            "slot_id": slot.slot_id,
            "token": token,
            "commit": {"sha": "abc"},
            "started_utc": start,
            "ended_utc": end,
            "entry_record_sha256": sha,
            # Never read for the scope:
            "report": {"cells": {"XSS-REFLECTED": {"verdict": "FAIL"}}},
        }
        (runs / f"{token}.json").write_text(json.dumps(record))

    def drawn(self, a, b):
        """Run records inside the signature interval of ``two_started`` (08:00
        in a, 08:01 in b) and the scope record the helper draws from them."""
        self.run_record(a, "a", "2026-11-26T07:59:00Z", "2026-11-26T08:00:30Z")
        self.run_record(b, "b", "2026-11-26T08:00:40Z", "2026-11-26T08:01:10Z")
        return cri.write_scope(self.root, SIGNATURE, "#test", "review", "lead")

    def signatures(self, *slot_ids):
        path = self.root / ledger.CONTROL_SIGNATURES
        with open(path, "a") as handle:
            for n, slot_id in enumerate(slot_ids):
                ts = f"2026-11-26T08:0{n}:00Z"
                handle.write(json.dumps(signature_line(slot_id, ts)) + "\n")

    def scope(self, slots, approval=None, name="scope-1.json", **changes):
        folder = self.root / ledger.SCOPES_DIR
        folder.mkdir(exist_ok=True)
        record = {
            "schema": ledger.CONTROL_RUN_SCOPE_SCHEMA,
            "signature_sha256": SIGNATURE,
            "interval": {"start_utc": "x", "end_utc": "y"},
            "control_lock_sha256": LOCK,
            "harness_commit": [],
            "slots": list(slots),
            "not_remeasured": [],
            "repair": {"pr": "a pull request", "review": "independent review"},
            "approval_basis": cri.APPROVAL_BASIS,
            "pledge": {"text": cri.PLEDGE_TEXT, "written_by": "lead"},
        }
        if approval is not None:
            record[ledger.CAL_APPROVAL_FIELD] = approval
        record.update(changes)
        path = folder / name
        path.write_text(json.dumps(record, indent=2))
        return path

    def invalidate(self, slot, scope, **kwargs):
        return ledger.append_control_run_invalidation(
            self.root, slot.slot_id, scope, **kwargs
        )

    def tree(self):
        """Every file under the evidence root with its bytes."""
        return {
            p.relative_to(self.root).as_posix(): p.read_bytes()
            for p in sorted(self.root.rglob("*"))
            if p.is_file()
        }

    def two_started(self, inventory=True):
        a = self.registered("STUDY-bolt-A-functional-R1")
        b = self.registered("STUDY-bolt-A-functional-R2")
        self.started(a, inventory)
        self.started(b, inventory)
        self.signatures(a.slot_id, b.slot_id)
        return a, b, self.scope([a.slot_id, b.slot_id])


class InvalidationTests(Base):
    def test_moves_control_and_appends_a_line(self):
        a, b, scope = self.two_started()
        old = (a.dir / "control/L2-observation/inventory.json").read_bytes()
        files = ledger.folder_files(a.dir / "control")
        entry = self.invalidate(a, scope, note="batch")
        self.assertEqual(entry["entry_type"], "control-run-invalidated")
        self.assertFalse((a.dir / "control").exists())
        moved = a.dir / "control.set-aside.invalidated-1"
        self.assertEqual((moved / "L2-observation/inventory.json").read_bytes(), old)
        record = json.loads((a.dir / "invalidations/control-run-1.json").read_text())
        self.assertEqual(record["files"], files)
        self.assertEqual(record["reason"], "systematic-harness-error")
        self.assertEqual(record["set_aside"], moved.name)
        self.assertEqual(
            record["scope"]["path"], "control-run-invalidations/scope-1.json"
        )
        self.assertIsNotNone(record["invalidates_inventory_seq"])
        # The disposition line stays the latest valid line; both slots start.
        ledger.verify_slot_disposition(self.root, a.slot_id)
        ledger.verify_slot_disposition(self.root, b.slot_id)
        self.assertIsNone(ledger.slot_inventory(self.root, a.slot_id))

    def test_check_only_writes_nothing(self):
        a, _, scope = self.two_started()
        before = self.tree()
        plan = self.invalidate(a, scope, check_only=True)
        self.assertEqual(plan["state"], "new")
        self.assertEqual(plan["set_aside"], "control.set-aside.invalidated-1")
        self.assertEqual(self.tree(), before)

    def test_slot_without_inventory_line(self):
        a, _, scope = self.two_started(inventory=False)
        self.invalidate(a, scope)
        record = json.loads((a.dir / "invalidations/control-run-1.json").read_text())
        self.assertIsNone(record["invalidates_inventory_seq"])
        self.assertIsNone(record["invalidates_inventory_record_sha256"])
        ledger.verify_slot_disposition(self.root, a.slot_id)

    def test_same_scope_again_is_done(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        before = self.tree()
        self.assertEqual(self.invalidate(a, scope)["state"], "done")
        self.assertEqual(self.tree(), before)


class RefusalTests(Base):
    """Item 11: each refusal moves and writes nothing."""

    def refused(self, slot, scope, pattern):
        before = self.tree()
        with self.assertRaisesRegex(ledger.LedgerError, pattern):
            self.invalidate(slot, scope)
        with self.assertRaisesRegex(ledger.LedgerError, pattern):
            self.invalidate(slot, scope, check_only=True)
        self.assertEqual(self.tree(), before)

    def test_before_control_start(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        b = self.registered("STUDY-bolt-A-functional-R2")
        self.started(b)
        (a.dir / "control").mkdir()
        self.signatures(a.slot_id, b.slot_id)
        self.refused(a, self.scope([a.slot_id]), "has not started")

    def test_already_invalidated_line(self):
        # An invalidated line before control start, then the remeasured
        # disposition; the study slot may not take a control-run one after it.
        a, b = self.after_correction("STUDY-bolt-A-functional-R1")
        self.refused(a, self.scope([a.slot_id]), "already invalidated")

    def test_already_control_run_invalidated(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        (a.dir / "control").mkdir()
        self.refused(
            a, self.scope([a.slot_id], name="scope-2.json"), "already invalidated"
        )

    def test_signature_in_one_slot_only(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        self.started(a)
        self.signatures(a.slot_id, a.slot_id)
        self.refused(a, self.scope([a.slot_id]), "two or more")

    def test_supplemental_signature_file_is_not_a_basis(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        self.started(a)
        self.signatures(a.slot_id)
        (self.root / "control-supplemental-harness-error-signatures.jsonl").write_text(
            json.dumps(
                signature_line("STUDY-v0-A-functional-R1", "2026-11-26T09:00:00Z")
            )
            + "\n"
        )
        self.refused(a, self.scope([a.slot_id]), "two or more")

    def test_slot_not_in_scope(self):
        a, b, _ = self.two_started()
        self.refused(
            a, self.scope([b.slot_id], name="scope-b.json"), "not in the scope"
        )

    def test_protocol_excluded_latest_line(self):
        a, _, scope = self.two_started()
        basis = a.dir / "submitted-bytes.sha256"
        basis.write_text("deadbeef\n")
        ledger.append_protocol_exclusion(
            self.root,
            a.slot_id,
            "wrong-prompt",
            "2026-11-26T08:30:00Z",
            [basis],
            "lead",
        )
        self.refused(a, scope, "not a disposition line")

    def test_control_tests_skip_slot(self):
        a = self.registered("STUDY-bolt-A-functional-R1", control_tests="skip")
        b = self.registered("STUDY-bolt-A-functional-R2")
        self.started(b)
        self.control_start(a)
        (a.dir / "control").mkdir()
        self.signatures(a.slot_id, b.slot_id)
        self.refused(a, self.scope([a.slot_id]), "control_tests skip")

    def test_scope_record_outside_its_folder_or_without_pledge(self):
        a, _, scope = self.two_started()
        outside = self.root / "scope.json"
        shutil.copy(scope, outside)
        self.refused(a, outside, "not in control-run-invalidations")
        self.refused(
            a,
            self.scope(
                [a.slot_id], name="s3.json", pledge={"text": "", "written_by": ""}
            ),
            "pledge",
        )
        self.refused(
            a, self.scope([a.slot_id], name="s4.json", repair={"pr": "#1"}), "repair"
        )

    def test_set_aside_folder_already_there(self):
        a, _, scope = self.two_started()
        (a.dir / "control.set-aside.invalidated-1").mkdir()
        self.refused(a, scope, "already exists")

    def test_batch_writes_nothing_when_one_slot_is_refused(self):
        a, b, _ = self.two_started()
        c = self.registered("STUDY-bolt-B-functional-R1")  # not started
        (c.dir / "control").mkdir()
        scope = self.scope([a.slot_id, b.slot_id, c.slot_id], name="batch.json")
        before = self.tree()
        result = cri.run_all(self.root, scope)
        self.assertFalse(result["written"])
        self.assertEqual(list(result["refused"]), [c.slot_id])
        self.assertEqual(self.tree(), before)


class KeptTests(Base):
    """Item 12."""

    def test_disposition_paths_still_refused_after_invalidation(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        log = a.dir / "harness-error.log"
        log.write_text("x\n")
        with self.assertRaisesRegex(ledger.LedgerError, "control testing started"):
            ledger.append_invalidation(self.root, a.slot_id, [log])
        with self.assertRaisesRegex(ledger.LedgerError, "control testing started"):
            ledger.append_disposition(self.root, a.slot_id)

    def test_append_invalidation_counts_both_kinds(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        log = a.dir / "harness-error.log"
        log.write_text("x\n")
        with mock.patch.object(ledger, "control_started", return_value=False):
            with self.assertRaisesRegex(ledger.LedgerError, "already invalidated once"):
                ledger.append_invalidation(self.root, a.slot_id, [log])

    def test_disposition_records_and_inputs_unchanged(self):
        a, b, _ = self.two_started()
        scope = self.drawn(a, b)
        c = self.registered("STUDY-bolt-B-functional-R1")  # unrelated slot
        record = json.loads((a.dir / sr.DISPOSITION).read_text())
        pinned = {i["path"] for i in record["inputs"] if not i.get("absent")}
        pinned |= {f"{sr.SLOTS_DIR}/{a.slot_id}/{sr.DISPOSITION}"}
        pinned |= {
            p.relative_to(self.root).as_posix()
            for p in (a.dir / ledger.HISTORY_DIR).iterdir()
        }
        before = {p: (self.root / p).read_bytes() for p in pinned}
        ledger.verify_slot_disposition(self.root, c.slot_id)
        self.assertTrue(cri.run_all(self.root, scope)["written"])
        # The remeasured run appends stage control lines; prefixes hold.
        self.control_start(a, 2)
        after = {p: (self.root / p).read_bytes() for p in pinned}
        for name in pinned:
            if Path(name).name in ledger.CONTROL_APPENDED:
                self.assertTrue(after[name].startswith(before[name]), name)
            else:
                self.assertEqual(after[name], before[name], name)
        for slot in (a, b, c):
            ledger.verify_slot_disposition(self.root, slot.slot_id)


class DamageTests(Base):
    """Item 13: the ledger check or the aggregation fails."""

    def test_moved_inventory_changed(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        path = a.dir / "control.set-aside.invalidated-1/L2-observation/inventory.json"
        path.write_text('{"inventory": "edited"}\n')
        with self.assertRaisesRegex(ledger.LedgerError, "record_sha256"):
            ledger.verify_slot_disposition(self.root, a.slot_id)

    def test_moved_inventory_missing(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        shutil.rmtree(a.dir / "control.set-aside.invalidated-1")
        with self.assertRaisesRegex(ledger.LedgerError, "missing"):
            ledger.verify_slot_disposition(self.root, a.slot_id)

    def test_hand_move_without_line_breaks_the_ledger(self):
        a, b, _ = self.two_started()
        os.rename(a.dir / "control", a.dir / "control.set-aside.invalidated-1")
        with self.assertRaisesRegex(ledger.LedgerError, "missing"):
            ledger.verify_slot_disposition(self.root, b.slot_id)

    def test_pair_check(self):
        a, _, scope = self.two_started(inventory=False)
        entries = ledger.read_chain(self.root)
        # Folder without a line (also a hand-made -invalidated-2).
        (a.dir / "control.set-aside.invalidated-2").mkdir()
        with self.assertRaises(agg.AggregationError):
            agg._set_aside_pairs(self.root, a.slot_id, entries)
        (a.dir / "control.set-aside.invalidated-2").rmdir()
        self.invalidate(a, scope)
        entries = ledger.read_chain(self.root)
        self.assertEqual(
            agg._set_aside_pairs(self.root, a.slot_id, entries),
            {"invalidated": 0, "control-run-invalidated": 1},
        )
        (a.dir / "control.set-aside.invalidated-2").mkdir()
        with self.assertRaisesRegex(agg.AggregationError, "without its ledger line"):
            agg._set_aside_pairs(self.root, a.slot_id, entries)
        (a.dir / "control.set-aside.invalidated-2").rmdir()
        # Line without its folder (no inventory, so the history check passes).
        os.rename(a.dir / "control.set-aside.invalidated-1", self.tmp / "away")
        with self.assertRaisesRegex(agg.AggregationError, "without its set-aside"):
            agg._set_aside_pairs(self.root, a.slot_id, entries)

    def test_line_pointing_at_another_slot_is_a_ledger_error(self):
        a, b, scope = self.two_started()
        self.invalidate(a, scope)
        path = a.dir / "invalidations/control-run-1.json"
        record = json.loads(path.read_text())
        other = next(
            e
            for e in ledger.read_chain(self.root)
            if e["entry_type"] == "inventory" and e["slot_id"] == b.slot_id
        )
        record["invalidates_inventory_seq"] = other["seq"]
        record["invalidates_inventory_record_sha256"] = other["record_sha256"]
        lines = ledger.ledger_path(self.root).read_bytes().split(b"\n")[:-1]
        path.write_text(json.dumps(record))
        # Re-chain the last line so only the pointer is wrong.
        entry = json.loads(lines[-1])
        entry["record_sha256"] = sr.sha256_file(path)
        lines[-1] = ledger.canonical(entry).encode()
        ledger.ledger_path(self.root).write_bytes(b"".join(x + b"\n" for x in lines))
        with self.assertRaisesRegex(ledger.LedgerError, "inventory line of the slot"):
            ledger.verify_slot_disposition(self.root, b.slot_id)


class InventoryTests(Base):
    """Item 14."""

    def test_new_inventory_after_invalidation(self):
        a, _, scope = self.two_started()
        self.invalidate(a, scope)
        self.assertIsNone(ledger.slot_inventory(self.root, a.slot_id))
        self.started(a, text="remeasured")
        line = ledger.slot_inventory(self.root, a.slot_id)
        self.assertEqual(
            line["record_path"],
            f"{sr.SLOTS_DIR}/{a.slot_id}/control/L2-observation/inventory.json",
        )
        path = a.dir / "control/L2-observation/inventory.json"
        with self.assertRaisesRegex(ledger.LedgerError, "already registered"):
            ledger.append_inventory(self.root, a.slot_id, path)
        # The old line is read from the moved folder; both verify.
        ledger.verify_slot_disposition(self.root, a.slot_id)
        entries = ledger.read_chain(self.root)
        self.assertEqual(
            len(ledger.valid_inventory_lines(self.root, a.slot_id, entries)), 1
        )


class InterruptionTests(Base):
    """Item 15: interrupted after the record, and after the move."""

    def interrupted(self, after):
        a, b, scope = self.two_started()
        real_rename, real_append = os.rename, ledger._append_locked

        def stop(*args, **kwargs):
            raise KeyboardInterrupt

        target = "rename" if after == "record" else "append"
        with mock.patch.object(
            ledger.os if target == "rename" else ledger,
            "rename" if target == "rename" else "_append_locked",
            side_effect=stop,
        ):
            with self.assertRaises(KeyboardInterrupt):
                self.invalidate(a, scope)
        del real_rename, real_append
        return a, b, scope

    def test_after_record(self):
        a, b, scope = self.interrupted("record")
        self.assertTrue((a.dir / "control").is_dir())
        self.assertTrue((a.dir / "invalidations/control-run-1.json").exists())
        self.assertEqual(
            self.invalidate(a, scope, check_only=True)["state"], "resume-move"
        )
        self.invalidate(a, scope)
        self.assertTrue((a.dir / "control.set-aside.invalidated-1").is_dir())
        for slot in (a, b):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_after_move(self):
        a, b, scope = self.interrupted("move")
        self.assertFalse((a.dir / "control").exists())
        # The whole ledger stops until the command finishes (question 2 risk 1).
        with self.assertRaises(ledger.LedgerError):
            ledger.verify_slot_disposition(self.root, b.slot_id)
        plan = self.invalidate(a, scope, check_only=True)
        self.assertEqual(plan["state"], "resume-append")
        self.invalidate(a, scope)
        for slot in (a, b):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_resume_refused_when_folder_differs(self):
        a, _, scope = self.interrupted("record")
        (a.dir / "control/extra.txt").write_text("later\n")
        with self.assertRaisesRegex(ledger.LedgerError, "file list"):
            self.invalidate(a, scope)

    def test_batch_rerun_after_interruption(self):
        a, b, scope = self.interrupted("move")
        result = cri.run_all(self.root, scope)
        self.assertTrue(result["written"])
        for slot in (a, b):
            ledger.verify_slot_disposition(self.root, slot.slot_id)
        self.assertEqual(cri.run_all(self.root, scope)["written"], True)


class CalSecondInvalidationTests(Base):
    """CAL slots, one control-run invalidation after
    their one invalidated line, with the approval named in the scope record."""

    def cal_after_correction(self):
        return self.after_correction("CAL-X-A-FUNCTIONAL-T1", "CAL-X-B-FUNCTIONAL-T1")

    def approval(self):
        return {"path": APPROVAL, "sha256": sr.sha256_file(ROOT / APPROVAL)}

    def test_cal_slot_without_or_with_wrong_approval(self):
        a, _ = self.cal_after_correction()
        before = self.tree()
        with self.assertRaisesRegex(ledger.LedgerError, "no CAL second"):
            self.invalidate(a, self.scope([a.slot_id], name="none.json"))
        bad = {"path": APPROVAL, "sha256": "0" * 64}
        with self.assertRaisesRegex(ledger.LedgerError, "differs"):
            self.invalidate(a, self.scope([a.slot_id], approval=bad, name="bad.json"))
        names = {"none.json", "bad.json"}
        self.assertEqual(
            {k: v for k, v in self.tree().items() if Path(k).name not in names}, before
        )


class ScopeHelperTests(Base):
    """Item 7: the target list from the signature file and run records."""

    def test_draws_targets_in_run_order(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        b = self.registered("STUDY-bolt-A-functional-R2")
        before = self.registered("STUDY-bolt-B-functional-R1")
        excluded = self.registered("STUDY-bolt-B-functional-R2")
        self.run_record(b, "b", "2026-11-26T07:30:00Z", "2026-11-26T08:00:30Z")
        self.run_record(a, "a", "2026-11-26T08:00:40Z", "2026-11-26T08:01:10Z")
        self.run_record(before, "c", "2026-11-26T06:00:00Z", "2026-11-26T07:00:00Z")
        self.run_record(excluded, "d", "2026-11-26T07:59:00Z", "2026-11-26T08:00:50Z")
        basis = excluded.dir / "basis.txt"
        basis.write_text("x\n")
        ledger.append_protocol_exclusion(
            self.root,
            excluded.slot_id,
            "wrong-prompt",
            "2026-11-26T08:30:00Z",
            [basis],
            "lead",
        )
        self.signatures(b.slot_id, a.slot_id)  # 08:00 and 08:01
        scope = cri.draw_scope(self.root, SIGNATURE)
        self.assertEqual(scope["slots"], [b.slot_id, a.slot_id])
        self.assertEqual(
            scope["not_remeasured"],
            [{"slot_id": excluded.slot_id, "reason": "protocol-excluded"}],
        )
        self.assertEqual(scope["interval"]["start_utc"], "2026-11-26T08:00:00Z")
        self.assertEqual(scope["interval"]["end_utc"], "2026-11-26T08:01:00Z")
        self.assertNotIn("FAIL", json.dumps(scope))

    def test_one_slot_signature_has_no_scope(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        self.signatures(a.slot_id)
        with self.assertRaisesRegex(cri.ScopeError, "one slot"):
            cri.draw_scope(self.root, SIGNATURE)

    def test_cli_scope_check_run(self):
        a, b, _ = self.two_started()
        self.run_record(a, "a", "2026-11-26T07:59:00Z", "2026-11-26T08:00:30Z")
        self.run_record(b, "b", "2026-11-26T08:00:40Z", "2026-11-26T08:01:10Z")
        cli = [sys.executable, str(ROOT / "scripts/control_run_invalidation.py")]
        common = ["--evidence-root", str(self.root)]
        out = subprocess.run(
            [
                *cli,
                "scope",
                *common,
                "--signature",
                SIGNATURE,
                "--repair-pr",
                "#1",
                "--review",
                "r",
                "--written-by",
                "lead",
            ],  # fmt: skip
            capture_output=True,
            text=True,
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        scope = json.loads(out.stdout)["scope"]
        check = subprocess.run(
            [*cli, "check", *common, "--scope", scope], capture_output=True, text=True
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertTrue((a.dir / "control").is_dir())
        run = subprocess.run(
            [*cli, "run", *common, "--scope", scope], capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue((a.dir / "control.set-aside.invalidated-1").is_dir())
        self.assertTrue((b.dir / "control.set-aside.invalidated-1").is_dir())


class ReviewFixTests(Base):
    """Internal."""

    def three(self):
        a = self.registered("STUDY-bolt-A-functional-R1")
        b = self.registered("STUDY-bolt-A-functional-R2")
        c = self.registered("STUDY-bolt-B-functional-R1")
        for slot in (a, b, c):
            self.started(slot)
        return a, b, c

    def test_b1_stopped_slot_without_run_record_stops_the_scope(self):
        """E5-i: the stopping slot has an entry record but the host died
        before its run record; the scope is not drawn without it."""
        a, b, c = self.three()
        self.run_record(a, "a1", "2026-11-26T07:59:00Z", "2026-11-26T08:00:30Z")
        self.run_record(c, "c1", "2026-11-26T08:00:40Z", "2026-11-26T08:00:50Z")
        self.run_record(b, "b1", "2026-11-26T08:00:55Z", "2026-11-26T08:01:30Z")
        self.signatures(a.slot_id, b.slot_id)
        self.assertEqual(
            cri.draw_scope(self.root, SIGNATURE)["slots"],
            [a.slot_id, c.slot_id, b.slot_id],
        )
        scope = cri.write_scope(self.root, SIGNATURE, "#t", "r", "lead")
        (b.dir / "control/artifact-runs/b1.json").unlink()
        with self.assertRaisesRegex(cri.ScopeError, "without a host run record"):
            cri.draw_scope(self.root, SIGNATURE)
        before = self.tree()
        with self.assertRaisesRegex(cri.ScopeError, "without a host run record"):
            cri.run_all(self.root, scope)
        self.assertEqual(self.tree(), before)

    def test_b1_signature_slot_outside_the_interval_stops_the_scope(self):
        """E5-ii: a run started after the stop hit the same signature;
        the slot is neither a target nor listed, so the scope stops."""
        a, b, c = self.three()
        self.run_record(a, "a1", "2026-11-26T07:59:00Z", "2026-11-26T08:00:30Z")
        self.run_record(b, "b1", "2026-11-26T08:00:55Z", "2026-11-26T08:01:30Z")
        self.run_record(c, "c1", "2026-11-26T08:01:40Z", "2026-11-26T08:02:00Z")
        self.signatures(a.slot_id, b.slot_id, c.slot_id)
        with self.assertRaisesRegex(cri.ScopeError, "neither targets nor listed"):
            cri.draw_scope(self.root, SIGNATURE)

    def test_n8_hand_edited_scope_list_is_refused(self):
        a, b, _ = self.two_started()
        scope = self.drawn(a, b)
        record = json.loads(scope.read_text())
        record["slots"] = [a.slot_id]
        edited = scope.with_name("edited.json")
        edited.write_text(json.dumps(record))
        before = self.tree()
        for call in (cri.check_all, cri.run_all):
            with self.assertRaisesRegex(cri.ScopeError, "slots differs"):
                call(self.root, edited)
        self.assertEqual(self.tree(), before)
        self.assertTrue(cri.run_all(self.root, scope)["written"])

    def test_n4_resumed_slots_are_reported(self):
        a, b, _ = self.two_started()
        scope = self.drawn(a, b)
        with mock.patch.object(ledger, "_append_locked", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                ledger.append_control_run_invalidation(self.root, a.slot_id, scope)
        result = cri.run_all(self.root, scope)
        self.assertTrue(result["written"])
        self.assertEqual(result["resumed"], [a.slot_id])

    def test_n4_resumed_slots_reported_when_another_is_refused(self):
        a, b, _ = self.two_started()
        scope = self.drawn(a, b)
        with mock.patch.object(ledger, "_append_locked", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                ledger.append_control_run_invalidation(self.root, a.slot_id, scope)
        basis = b.dir / "basis.txt"  # b is then refused (protocol-excluded)
        basis.write_text("x\n")
        ledger.append_protocol_exclusion(
            self.root,
            b.slot_id,
            "wrong-prompt",
            "2026-11-26T08:30:00Z",
            [basis],
            "lead",
        )
        result = cri.run_all(self.root, scope)
        self.assertFalse(result["written"])
        self.assertEqual(result["resumed"], [a.slot_id])
        self.assertEqual(list(result["refused"]), [b.slot_id], result)

    def pairs_with(self, slot_id, kinds):
        """Hand-written invalidation lines (no command checks) and their
        set-aside folders, then the aggregation's pair check."""
        slot = self.registered(slot_id)
        number = 0
        for kind in kinds:
            if kind == "invalidated":
                log = slot.dir / "harness-error.log"
                log.write_text("x\n")
                ledger.append_invalidation(self.root, slot_id, [log])
                self.write_disposition(slot, computed_at_utc=f"again-{len(kinds)}")
                ledger.append_disposition(self.root, slot_id)
            else:
                number += 1
                folder = slot.dir / ledger.SET_ASIDE_FORMAT.format(number)
                folder.mkdir()
                register_set_aside(self.root, slot_id, folder)
        return agg._set_aside_pairs(self.root, slot_id, ledger.read_chain(self.root))

    def test_n1_study_slot_second_control_run_line_fails_aggregation(self):
        with self.assertRaisesRegex(agg.AggregationError, "more invalidation lines"):
            self.pairs_with(
                "STUDY-bolt-A-functional-R1",
                ["control-run-invalidated", "control-run-invalidated"],
            )

    def test_n1_study_slot_both_kinds_fails_aggregation(self):
        with self.assertRaisesRegex(agg.AggregationError, "more invalidation lines"):
            self.pairs_with(
                "STUDY-bolt-A-functional-R1", ["invalidated", "control-run-invalidated"]
            )

    def test_n1_cal_slot_one_of_each_passes_two_control_run_fails(self):
        self.assertEqual(
            self.pairs_with(
                "CAL-X-A-FUNCTIONAL-T1", ["invalidated", "control-run-invalidated"]
            ),
            {"invalidated": 1, "control-run-invalidated": 1},
        )
        with self.assertRaisesRegex(agg.AggregationError, "more invalidation lines"):
            self.pairs_with(
                "CAL-X-B-FUNCTIONAL-T1",
                ["control-run-invalidated", "control-run-invalidated"],
            )


class ConstantTests(unittest.TestCase):
    """The new constants equal their sources."""

    def test_constants_equal_their_sources(self):
        from scripts import control_chromium, control_runs

        self.assertEqual(ledger.CONTROL_SIGNATURES, control_runs.SIGNATURES_FILE)
        harness = (ROOT / "scripts/control_harness.py").read_text()
        self.assertIn(f'SlotStopped("{ledger.CONTROL_RUN_REASON}")', harness)
        self.assertEqual(cri.ENTRY_RECORD, agg.ENTRY_RECORD)
        self.assertEqual(
            cri.ENTRY_RECORD, f"control/L1-input/{control_chromium.ENTRY_RECORD_NAME}"
        )
        self.assertEqual(cri.RUNS_DIR, agg.RUNS_DIR)
        self.assertIn(
            '"control" / "artifact-runs"',
            (ROOT / "scripts/control_chromium.py").read_text(),
        )
        for n in (1, 2, 12):
            name = ledger.SET_ASIDE_FORMAT.format(n)
            self.assertTrue(name.startswith(agg.SET_ASIDE_PREFIX))

    def test_pledge_text_states_condition_4(self):
        self.assertTrue(
            "left the lead" not in cri.PLEDGE_TEXT
            and "evidence records" in cri.PLEDGE_TEXT
        )


def _old_ledger_module():
    """disposition_ledger.py as on main before this change, or None."""
    try:
        source = subprocess.run(
            ["git", "show", f"{BASE_COMMIT}:scripts/disposition_ledger.py"],
            cwd=ROOT,
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    module = types.ModuleType("disposition_ledger_before")
    module.__package__ = "scripts"
    exec(compile(source, "disposition_ledger_before.py", "exec"), module.__dict__)
    return module


def outcomes(module, root, slots):
    """Every read-side result the ledger gives, as comparable values."""
    out = {}

    def call(name, fn):
        try:
            value = fn()
            out[name] = ("ok", json.dumps(value, sort_keys=True, default=str))
        except Exception as error:  # noqa: BLE001 - compared as text
            out[name] = (type(error).__name__, str(error))

    entries = module.read_chain(root)
    call("history", lambda: module._check_history(root, entries))
    for slot_id in slots:
        call(f"{slot_id} verify", lambda: module.verify_slot_disposition(root, slot_id))
        call(f"{slot_id} state", lambda: module.slot_state(root, slot_id))
        call(f"{slot_id} inventory", lambda: module.slot_inventory(root, slot_id))
    return out


class UnpointedLedgerTests(Base):
    """Item 16: on a ledger with no control-run-invalidated line, the results
    before and after this change are the same."""

    def setUp(self):
        super().setUp()
        self.before = _old_ledger_module()
        if self.before is None:
            self.skipTest(f"git show {BASE_COMMIT} unavailable")

    def test_same_results_on_every_line_kind(self):
        a, b = (
            self.registered("STUDY-bolt-A-functional-R1"),
            self.registered("STUDY-bolt-A-functional-R2"),
        )
        self.started(a)
        basis = b.dir / "basis.txt"
        basis.write_text("x\n")
        ledger.append_protocol_exclusion(
            self.root,
            b.slot_id,
            "wrong-prompt",
            "2026-11-26T08:30:00Z",
            [basis],
            "lead",
        )
        c = self.registered("STUDY-bolt-B-functional-R1")
        log = c.dir / "harness-error.log"
        log.write_text("x\n")
        ledger.append_invalidation(self.root, c.slot_id, [log])
        slots = [a.slot_id, b.slot_id, c.slot_id, "STUDY-v0-A-functional-R1"]
        self.assertEqual(
            outcomes(self.before, self.root, slots), outcomes(ledger, self.root, slots)
        )
        # And a damaged ledger fails the same way.
        (a.dir / "control/L2-observation/inventory.json").write_text("{}\n")
        self.assertEqual(
            outcomes(self.before, self.root, slots), outcomes(ledger, self.root, slots)
        )


def rockfish_copy():
    """IS542_CAL_LEDGER_COPY: a temporary copy of a calibration evidence root
    (never the original)."""
    value = os.environ.get("IS542_CAL_LEDGER_COPY")
    return Path(value) if value else None


@unittest.skipUnless(rockfish_copy(), "IS542_CAL_LEDGER_COPY not set")
class CalibrationLedgerCopyTests(unittest.TestCase):
    """Item 16 and the CAL approval on a copy of the calibration ledger."""

    def test_same_results_before_and_after(self):
        before = _old_ledger_module()
        if before is None:
            self.skipTest("git show unavailable")
        root = rockfish_copy()
        slots = sorted({e["slot_id"] for e in ledger.read_chain(root)})
        self.assertEqual(outcomes(before, root, slots), outcomes(ledger, root, slots))

    def test_check_only_passes_for_the_corrected_cal_slots(self):
        """Each CAL slot with an invalidated line (seq 6-10)
        and its remeasured disposition line (seq 11-15) passes the check-only
        call, on a second copy of the ledger records with a synthetic control
        start, control/ folder, signature lines and scope record."""
        source = rockfish_copy()
        entries = ledger.read_chain(source)
        corrected = sorted(
            {e["slot_id"] for e in entries if e["entry_type"] == "invalidated"}
        )
        self.assertTrue(corrected)
        tmp = Path(tempfile.mkdtemp(prefix="is542-cal-copy-"))
        self.addCleanup(shutil.rmtree, tmp)
        root = tmp / "evidence"
        root.mkdir()
        shutil.copy(ledger.ledger_path(source), ledger.ledger_path(root))
        for slot_id in {e["slot_id"] for e in entries}:
            src, dst = sr.slot_dir(source, slot_id), sr.slot_dir(root, slot_id)
            dst.mkdir(parents=True)
            for name in (ledger.HISTORY_DIR, ledger.INVALIDATIONS_DIR):
                if (src / name).is_dir():
                    shutil.copytree(src / name, dst / name)
            shutil.copy(src / sr.DISPOSITION, dst / sr.DISPOSITION)
        rows = []
        for n, slot_id in enumerate(corrected):
            slot = sr.slot_dir(root, slot_id)
            (slot / sr.INTERVALS).write_text(json.dumps(control_line(1)) + "\n")
            (slot / "control" / "L2-observation").mkdir(parents=True)
            rows.append(signature_line(slot_id, f"2026-11-26T08:{n:02d}:00Z"))
        (root / ledger.CONTROL_SIGNATURES).write_text(
            "".join(json.dumps(r) + "\n" for r in rows)
        )
        folder = root / ledger.SCOPES_DIR
        folder.mkdir()
        scope = {
            "schema": ledger.CONTROL_RUN_SCOPE_SCHEMA,
            "signature_sha256": SIGNATURE,
            "interval": {},
            "control_lock_sha256": LOCK,
            "harness_commit": [],
            "slots": corrected,
            "not_remeasured": [],
            "repair": {"pr": "test", "review": "test"},
            "approval_basis": cri.APPROVAL_BASIS,
            "pledge": {"text": cri.PLEDGE_TEXT, "written_by": "test"},
            ledger.CAL_APPROVAL_FIELD: {
                "path": APPROVAL,
                "sha256": sr.sha256_file(ROOT / APPROVAL),
            },
        }
        (folder / "scope.json").write_text(json.dumps(scope))
        before = ledger.ledger_path(root).read_bytes()
        for slot_id, plan in cri.check_all(root, folder / "scope.json").items():
            record = json.loads(
                (sr.slot_dir(root, slot_id) / sr.DISPOSITION).read_text()
            )
            if record["dropout_stage"] == "S2":
                # A no-build slot runs no harness container and is never
                # remeasured (core tension item 6): refused by rule.
                self.assertIn("no-build", plan.get("refused", ""), slot_id)
                continue
            self.assertEqual(plan.get("state"), "new", (slot_id, plan))
        self.assertEqual(ledger.ledger_path(root).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
