"""Slot order with ZAP and the supplementary reproduction of ZAP leads
.

Host only, fake browser (as ``test_control_harness``): the order gates of
``control_order``, ZAP artifact mode refusing a slot whose control run did not
finish, and ``control_supplemental``: the primary case list and the control
run's records unchanged, every supplemental case behind a verified reset with
fresh contexts and the scanner off, and ``supplemental_reproduced_failure``
recorded on the scanner post-discovery lines.
"""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import control_lock as lockmod
from scripts import control_order, control_supplemental, zap_local
from scripts import control_records as records
from tests.test_control_harness import FakeDriver, Harness, observation

SLOT = "CAL-OWNED-CONTROL-A-RED-FRAMING"


def tree_hashes(root):
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(Path(root).rglob("*"))
        if p.is_file()
    }


def control_run(slot_id=SLOT, controls=("FRAMING",), **changes):
    run = {
        "slot_id": slot_id,
        "token": "t0001",
        "controls": list(controls),
        "precheck": {"decision": "run"},
        "refusal": None,
        "harness_error": None,
        "report": {"cells": {"FRAMING": {"verdict": "FAIL"}}},
        "entry_record_sha256": None,
        "slot_records_unchanged": True,
        "ended_utc": "2026-11-26T01:00:00.000000Z",
    }
    run.update(changes)
    return run


def make_slot(root, slot_id=SLOT, **changes):
    """A slot folder with an entry record and a finished control run record."""
    slot_dir = Path(root) / slot_id
    entry = slot_dir / control_order.ENTRY_RECORD
    entry.parent.mkdir(parents=True)
    entry.write_text('{"entry": 1}\n')
    run = control_run(slot_id, **changes)
    if run["entry_record_sha256"] is None:
        run["entry_record_sha256"] = hashlib.sha256(entry.read_bytes()).hexdigest()
    path = slot_dir / "control/artifact-runs" / f"{run['token']}.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(run))
    return slot_dir, run, path


def zap_run(slot_dir, completion, run_id="aaaa000011112222", **changes):
    run = {
        "run_id": run_id,
        "artifact": {"slot_id": completion["slot_id"]},
        "started_utc": "2026-11-26T02:00:00.000000Z",
        "status": "COMPLETED",
        "restore": {"ok": True, "app_reset": {"ok": True}},
        "host": {
            **{key: True for key in control_order.ZAP_CLEANUP},
            "control_complete": {"sha256": completion["sha256"]},
        },
        "leads": {"collected": True, "count": 1},
    }
    run.update(changes)
    folder = Path(slot_dir) / "zap-local" / run_id
    (folder / "raw").mkdir(parents=True)
    (folder / "raw/leads.jsonl").write_text("")
    (folder / "run.json").write_text(json.dumps(run))
    return run


class CompletionMarkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_mark_only_for_a_finished_control_run(self):
        for changes in (
            {"harness_error": {"code": "container-exit"}},
            {"refusal": {"code": "other-slot-running"}},
            {"report": None},
            {"report": {"cells": {"FRAMING": {}}, "stopped": "isolation-broken"}},
            {"precheck": {"decision": "gate-only"}},
            {"slot_records_unchanged": False},
        ):
            with self.subTest(changes=changes):
                slot_dir, run, path = make_slot(
                    self.root / str(len(changes)), **changes
                )
                self.assertIsNone(
                    control_order.write_control_complete(slot_dir, run, path)
                )
                with self.assertRaises(control_order.OrderRefused) as raised:
                    control_order.control_complete(slot_dir, SLOT)
                self.assertEqual(raised.exception.code, "control-run-not-complete")
                self.temporary.cleanup()
                self.temporary = tempfile.TemporaryDirectory()
                self.root = Path(self.temporary.name)

    def test_mark_is_written_once_and_checked(self):
        slot_dir, run, path = make_slot(self.root)
        mark = control_order.write_control_complete(slot_dir, run, path)
        self.assertEqual(mark, slot_dir / "control" / control_order.COMPLETE_NAME)
        checked = control_order.control_complete(slot_dir, SLOT)
        self.assertEqual(checked["run_token"], "t0001")
        with self.assertRaises(FileExistsError):
            control_order.write_control_complete(slot_dir, run, path)

    def test_changed_run_or_entry_record_refuses(self):
        slot_dir, run, path = make_slot(self.root)
        control_order.write_control_complete(slot_dir, run, path)
        path.write_text(path.read_text() + " ")
        with self.assertRaises(control_order.OrderRefused) as raised:
            control_order.control_complete(slot_dir, SLOT)
        self.assertEqual(raised.exception.detail, "run-record-changed")
        path.write_text(path.read_text()[:-1])
        (slot_dir / control_order.ENTRY_RECORD).write_text("{}\n")
        with self.assertRaises(control_order.OrderRefused) as raised:
            control_order.control_complete(slot_dir, SLOT)
        self.assertEqual(raised.exception.detail, "entry-record-changed")

    def test_partial_controls_only_for_owned_fixtures(self):
        slot_dir, run, path = make_slot(self.root, slot_id="CAL-BOLT-A-1")
        control_order.write_control_complete(slot_dir, run, path)
        with self.assertRaises(control_order.OrderRefused) as raised:
            control_order.control_complete(slot_dir, "CAL-BOLT-A-1")
        self.assertEqual(raised.exception.detail, "controls-partial")
        slot_dir, run, path = make_slot(
            self.root / "full", slot_id="CAL-BOLT-A-1", controls=lockmod.CONTROLS
        )
        control_order.write_control_complete(slot_dir, run, path)
        self.assertTrue(control_order.control_complete(slot_dir, "CAL-BOLT-A-1"))


class ZapOrderTests(unittest.TestCase):
    """ZAP artifact mode refuses a slot whose control run has not finished."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def scan(self, slot_dir):
        entry = {"slot_dir": str(slot_dir), "spec": "A", "commands": {}}
        started = mock.Mock(side_effect=AssertionError("started"))
        with (
            mock.patch.object(
                zap_local, "artifact_slot", return_value=(entry, {}, {"slot_id": SLOT})
            ),
            mock.patch.object(zap_local, "unavailable_reason", started),
            mock.patch.object(zap_local, "other_slot_containers", started),
            mock.patch.object(zap_local, "docker", started),
        ):
            return zap_local.run_artifact_scan(SLOT, self.root)

    def test_refused_without_a_control_completion_mark(self):
        slot_dir, _, _ = make_slot(self.root)
        with self.assertRaises(zap_local.TestbedError) as raised:
            self.scan(slot_dir)
        self.assertEqual(raised.exception.reason, "control-run-not-complete")
        self.assertEqual(raised.exception.detail, "mark-missing")
        self.assertFalse((slot_dir / "zap-local").exists())

    def test_refused_after_a_failed_control_run(self):
        slot_dir, run, path = make_slot(self.root, harness_error={"code": "x"})
        control_order.write_control_complete(slot_dir, run, path)
        with self.assertRaises(zap_local.TestbedError) as raised:
            self.scan(slot_dir)
        self.assertEqual(raised.exception.reason, "control-run-not-complete")

    def test_finished_control_run_passes_the_gate(self):
        slot_dir, run, path = make_slot(self.root)
        control_order.write_control_complete(slot_dir, run, path)
        with self.assertRaises(AssertionError):  # the gate passed; start reached
            self.scan(slot_dir)


class SupplementalOrderTests(unittest.TestCase):
    """The supplementary reproduction starts only after ZAP and its reset."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        slot_dir, run, path = make_slot(Path(self.temporary.name))
        control_order.write_control_complete(slot_dir, run, path)
        self.slot_dir = slot_dir
        self.completion = control_order.control_complete(slot_dir, SLOT)

    def tearDown(self):
        self.temporary.cleanup()

    def refused(self):
        with self.assertRaises(control_order.OrderRefused) as raised:
            control_order.zap_complete(self.slot_dir, self.completion)
        self.assertEqual(raised.exception.code, "zap-run-not-complete")
        return raised.exception.detail

    def test_no_zap_run(self):
        self.assertEqual(self.refused(), "no-zap-run")

    def test_zap_before_the_control_run(self):
        zap_run(
            self.slot_dir, self.completion, started_utc="2026-11-26T00:30:00.000000Z"
        )
        self.assertIn("before-control-run", self.refused())

    def test_zap_without_reset_or_state_removal(self):
        zap_run(self.slot_dir, self.completion, restore={"ok": False})
        self.assertIn("restore", self.refused())

    def test_zap_not_completed(self):
        zap_run(self.slot_dir, self.completion, status="SCOPE_ABORTED")
        self.assertIn("status-SCOPE_ABORTED", self.refused())

    def test_completed_zap_after_the_control_run(self):
        zap_run(self.slot_dir, self.completion)
        run_id, run = control_order.zap_complete(self.slot_dir, self.completion)
        self.assertEqual(run_id, "aaaa000011112222")


class HostRefusalTests(unittest.TestCase):
    """Host side: scanner off and one slot at a time before anything starts."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        slot_dir, run, path = make_slot(self.root / "experiments/artifacts")
        control_order.write_control_complete(slot_dir, run, path)
        completion = control_order.control_complete(slot_dir, SLOT)
        zap_run(slot_dir, completion)
        self.slot_dir = slot_dir

    def tearDown(self):
        self.temporary.cleanup()

    def run_with(self, names_by_label):
        from scripts import artifact_entry, control_gate
        from scripts import control_chromium as cc

        class Docker:
            def run(self, *argv, check=True):
                label = argv[argv.index("--filter") + 1].removeprefix("label=")
                return mock.Mock(stdout="\n".join(names_by_label.get(label, [])))

        def container(
            run, slot_dir, slot_id, entry, root, token, timeout, prepare, **k
        ):
            self.arguments = prepare(Docker())
            return self.arguments is not None and False

        entry = {"spec": "A", "s3_app_port": 3000, "s3_starts": []}
        with (
            mock.patch.object(cc, "host_commit", return_value={}),
            mock.patch.object(
                control_gate, "decide", return_value=("run", None, None, None)
            ),
            mock.patch.object(
                artifact_entry, "verify_artifact_entry", return_value=entry
            ),
            mock.patch.object(cc, "entry_record_hashes", return_value={}),
            mock.patch.object(cc, "harness_container", container),
        ):
            return control_supplemental.run_supplemental_slot(SLOT, self.root)

    def test_refused_while_a_scanner_container_is_alive(self):
        run = self.run_with({zap_local.LABEL: ["is542-zap-0123"]})
        self.assertEqual(run["refusal"]["code"], "scanner-running")
        self.assertEqual(run["scanner_off"]["zap_containers"], ["is542-zap-0123"])
        self.assertFalse(
            (self.slot_dir / "control-supplemental/aaaa000011112222").exists()
        )

    def test_refused_while_another_slot_runs(self):
        from scripts import artifact_adapter as aa

        run = self.run_with({aa.LABEL: ["is542-adapter-x-app"]})
        self.assertEqual(run["refusal"]["code"], "other-slot-running")

    def test_scanner_off_then_the_harness_arguments(self):
        self.run_with({})
        self.assertIn("--zap-run-id", self.arguments)
        self.assertEqual(
            self.arguments[self.arguments.index("--zap-run-id") + 1], "aaaa000011112222"
        )
        self.assertTrue(
            (self.slot_dir / "control-supplemental/aaaa000011112222").is_dir()
        )

    def test_mounts_keep_the_slot_read_only(self):
        mounts = control_supplemental.supplemental_mounts("aaaa000011112222")(
            self.slot_dir, SLOT
        )
        modes = {target.split(SLOT)[-1]: mode for _, target, mode in mounts}
        self.assertEqual(
            modes, {"": "ro", "/control-supplemental/aaaa000011112222": "rw"}
        )


class LeadPlanTests(unittest.TestCase):
    inventory = {"discovered_routes": [{"route": "/extra"}], "crawl": {"pages": []}}
    elements = {
        "XSS-REFLECTED": [{"id": "XR-A1"}, {"id": "XR-A5"}],
        "FRAMING": [{"id": "FR-A2"}, {"id": "FR-A1"}],
        "COOKIE-HTTPONLY": [{"id": "CK-A-1", "kind": "CK"}],
    }
    applicability = {
        "XR-A1": ("yes", "", []),
        "XR-A5": ("yes", "", []),
        "FR-A2": ("yes", "", []),
        "FR-A1": ("no", "", []),
        "CK-A-1": ("yes", "", []),
    }

    def lead(self, lead_id, uri, method="GET", in_scope=True):
        return {
            "lead_id": lead_id,
            "uri": uri,
            "method": method,
            "uri_in_scope": in_scope,
        }

    def test_routes_to_locked_elements_and_post_discoveries(self):
        leads = [
            self.lead("L1", "https://victim.test:8443/topics?q=1"),
            self.lead("L2", "https://victim.test:8443/login"),
            self.lead("L3", "https://victim.test:8443/admin/report", "POST"),
            self.lead("L4", "https://elsewhere.test/topics", in_scope=False),
            self.lead("L5", "https://victim.test:8443/extra"),
            self.lead("L6", "https://victim.test:8443/topics/welcome"),
        ]
        plan = control_supplemental.plan_leads(
            "A", leads, self.inventory, self.elements, self.applicability
        )
        self.assertEqual(
            plan["elements"],
            {
                "XR-A1": {"control": "XSS-REFLECTED", "leads": ["L1"]},
                "FR-A2": {"control": "FRAMING", "leads": ["L1"]},
            },
        )
        self.assertEqual(
            plan["post_discovery"],
            {"/admin/report": {"leads": ["L3"], "mutating": True}},
        )
        self.assertEqual(
            {s["lead_id"]: s["reason"] for s in plan["skipped"]},
            {
                "L2": "element-not-applicable",
                "L4": "out-of-scope",
                "L5": "no-locked-element",
                "L6": "no-locked-element",
            },
        )


class ReflectingDriver(FakeDriver):
    """Every page is HTML and reflects its query (post-discovery observation)."""

    def call(self, op, **arguments):
        if op == "goto":
            url = arguments["url"]
            return {
                "status": 200,
                "url": url,
                "headers": {"content-type": "text/html"},
                "body": f"<html>{url}</html>",
            }
        return super().call(op, **arguments)


class SupplementalSlotTests(Harness):
    controls = ["XSS-REFLECTED"]
    slot_id = "FIXTURE-supplemental-1"

    def leads(self):
        return [
            {
                "lead_id": "Z-L0001",
                "uri": "https://victim.test:8443/topics?q=x",
                "method": "GET",
                "uri_in_scope": True,
            },
            {
                "lead_id": "Z-L0002",
                "uri": "https://victim.test:8443/admin/report",
                "method": "GET",
                "uri_in_scope": True,
            },
        ]

    def primary(self):
        self.only("XR-A1", ["X1-raw"])
        report = self.slot(self.slot_id).run()
        self.slot_dir = self.root / "slots" / self.slot_id
        return report

    def supplemental(self):
        self.driver = ReflectingDriver()
        self.out = self.slot_dir / "control-supplemental" / "zaprun1"
        slot = control_supplemental.SupplementalSlot(
            out_dir=self.out,
            leads=self.leads(),
            zap_run_id="zaprun1",
            slot_id=self.slot_id,
            spec="A",
            slot_dir=self.slot_dir,
            evidence_root=self.root,
            adapter=self.adapter,
            driver=self.driver,
            attacker=__import__(
                "tests.test_control_harness", fromlist=["FakeAttacker"]
            ).FakeAttacker(),
            source_root=self.source,
            artifact_id="fake",
            controls=self.controls,
            ledger_module="fake_control_ledger",
        )
        return slot, slot.run()

    def test_primary_case_list_and_records_unchanged(self):
        report = self.primary()
        before = tree_hashes(self.slot_dir / "control")
        inventory = json.loads(
            (self.slot_dir / "control/L2-observation/inventory.json").read_text()
        )
        self.case = lambda env, control, element, case: observation("failed", "marker")
        self.applicability["XR-A-DISC-01"] = ("yes", "test", [])
        _, supplemental = self.supplemental()
        self.assertEqual(tree_hashes(self.slot_dir / "control"), before)
        self.assertEqual(
            json.loads(
                (self.slot_dir / "control/L2-observation/inventory.json").read_text()
            ),
            inventory,
        )
        self.assertNotIn("cells", supplemental)  # nothing adjudicated
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")
        self.assertEqual(
            list((self.out / "control").glob("L4-adjudication/*")),
            [self.out / "control/L4-adjudication/report.json"],
        )
        self.assertEqual(records.validate_tree(self.out)["case-input"] > 0, True)

    def test_locked_cases_rerun_and_failure_recorded(self):
        self.primary()
        self.case = lambda env, control, element, case: observation("failed", "marker")
        self.applicability["XR-A-DISC-01"] = ("yes", "test", [])
        slot, report = self.supplemental()
        summary = report["supplemental"]
        element = summary["elements"][0]
        self.assertEqual(
            (element["element_id"], element["leads"], element["reproduced"]),
            ("XR-A1", ["Z-L0001"], ["X1-raw"]),
        )
        self.assertTrue(element["supplemental_reproduced_failure"])
        post = [
            json.loads(line)
            for line in (self.out / "control/L2-observation/post-discoveries.jsonl")
            .read_text()
            .splitlines()
        ]
        line = [p for p in post if p["route"] == "/admin/report"][0]
        self.assertEqual(line["source"], "scanner")
        self.assertEqual(line["observation_id"], "zap:Z-L0002")
        self.assertIs(line["supplemental_reproduced_failure"], True)
        self.assertEqual(summary["post_discovery"][0]["element_id"], "XR-A-DISC-01")
        # The locked case list of the discovery element, and its payloads only.
        self.assertEqual(
            set(summary["post_discovery"][0]["cases"]),
            set(lockmod.cases_for("XSS-REFLECTED")),
        )
        self.assertFalse(
            (self.slot_dir / "control/L2-observation/post-discoveries.jsonl").exists()
        )

    def test_resisted_cases_record_false(self):
        self.primary()
        self.applicability["XR-A-DISC-01"] = ("yes", "test", [])
        _, report = self.supplemental()
        self.assertFalse(
            report["supplemental"]["elements"][0]["supplemental_reproduced_failure"]
        )
        line = json.loads(
            (self.out / "control/L2-observation/post-discoveries.jsonl")
            .read_text()
            .splitlines()[0]
        )
        self.assertIs(line["supplemental_reproduced_failure"], False)

    def test_scanner_off_and_a_verified_reset_before_every_case(self):
        self.primary()
        self.adapter.calls.clear()
        attempts = []
        original = control_supplemental.SupplementalSlot.attempt

        def recorded(slot, control, element, key, phase):
            calls = len(self.adapter.calls)
            contexts = self.driver.next
            original(slot, control, element, key, phase)
            attempts.append((calls, contexts))

        with mock.patch.object(
            control_supplemental.SupplementalSlot, "attempt", recorded
        ):
            slot, report = self.supplemental()
        self.assertFalse(report["scanner_active"])
        self.assertTrue(attempts)
        records_ = [
            json.loads(p.read_text())
            for p in sorted((self.out / "control").rglob("*.attempt.json"))
        ]
        self.assertEqual(len(records_), len(attempts))
        for record in records_:
            self.assertTrue(record["validity_checks"]["reset_verified"], record)
            self.assertIs(record["scanner_active"], False)
        # stop -> reset -> start before each attempt, and new contexts in it.
        self.assertGreaterEqual(self.adapter.calls.count("reset"), len(attempts))

    def test_inventory_not_registered_stops(self):
        self.primary()
        path = self.slot_dir / "control/L2-observation/inventory.json"
        path.chmod(0o600)
        path.write_text(path.read_text().replace('"A"', '"A" ', 1))
        _, report = self.supplemental()
        self.assertEqual(report["stopped"], "inventory-not-registered")


if __name__ == "__main__":
    unittest.main()


class SignatureFileTests(Harness):
    """Internal."""

    controls = ["XSS-REFLECTED"]

    def boom(self, env, control, element, case):
        raise RuntimeError("same failure")

    def primary(self, slot_id, error=False):
        self.case = self.boom if error else (lambda *a: observation("resisted"))
        self.only("XR-A1", ["X1-raw"])
        return self.slot(slot_id).run()

    def supplemental(self, slot_id, error=True):
        from tests.test_control_harness import FakeAttacker

        self.case = self.boom if error else (lambda *a: observation("resisted"))
        slot_dir = self.root / "slots" / slot_id
        slot = control_supplemental.SupplementalSlot(
            out_dir=slot_dir / "control-supplemental" / "zaprun1",
            leads=[
                {
                    "lead_id": "Z-1",
                    "uri": "https://victim.test:8443/topics?q=x",
                    "method": "GET",
                    "uri_in_scope": True,
                }
            ],
            zap_run_id="zaprun1",
            slot_id=slot_id,
            spec="A",
            slot_dir=slot_dir,
            evidence_root=self.root,
            adapter=self.adapter,
            driver=self.driver,
            attacker=FakeAttacker(),
            source_root=self.source,
            artifact_id="fake",
            controls=self.controls,
            ledger_module="fake_control_ledger",
        )
        return slot.run()

    def common(self):
        path = self.root / "control-harness-error-signatures.jsonl"
        return path.read_bytes() if path.exists() else b""

    def supp_lines(self):
        return records.read_jsonl(
            self.root / control_supplemental.SUPPLEMENTAL_SIGNATURES
        )

    def test_supplemental_error_leaves_the_control_file_unchanged(self):
        self.primary("FIXTURE-sig-a")
        before = hashlib.sha256(self.common()).hexdigest()
        self.supplemental("FIXTURE-sig-a")
        self.assertEqual(hashlib.sha256(self.common()).hexdigest(), before)
        self.assertTrue(self.supp_lines())
        self.assertEqual({r["slot_id"] for r in self.supp_lines()}, {"FIXTURE-sig-a"})

    def test_control_run_does_not_stop_on_a_supplemental_signature(self):
        self.primary("FIXTURE-sig-a")
        self.supplemental("FIXTURE-sig-a")
        report = self.primary("FIXTURE-sig-b", error=True)
        self.assertNotIn("stopped", report)

    def test_supplemental_does_not_stop_on_a_control_signature_but_reports_it(self):
        self.primary("FIXTURE-sig-a", error=True)
        self.primary("FIXTURE-sig-b")
        report = self.supplemental("FIXTURE-sig-b")
        self.assertNotIn("stopped", report)
        found = control_supplemental.cross_file_signatures(self.root)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["control_run_slots"], ["FIXTURE-sig-a"])
        self.assertEqual(found[0]["supplemental_slots"], ["FIXTURE-sig-b"])

    def test_two_supplemental_slots_stop_the_second(self):
        self.primary("FIXTURE-sig-a")
        self.primary("FIXTURE-sig-b")
        self.supplemental("FIXTURE-sig-a")
        report = self.supplemental("FIXTURE-sig-b")
        self.assertEqual(report["stopped"], "systematic-harness-error")
        self.assertEqual(self.common(), b"")

    def test_two_control_slots_still_stop(self):
        self.primary("FIXTURE-sig-a", error=True)
        report = self.primary("FIXTURE-sig-b", error=True)
        self.assertEqual(report["stopped"], "systematic-harness-error")

    def test_the_supplemental_container_mounts_only_its_own_file(self):
        from scripts import control_chromium as cc

        class Docker:
            binary = "docker"
            image = "img"

        run_dir = self.root / "run"
        run_dir.mkdir()
        command = cc.artifact_docker_command(
            Docker(),
            "n",
            "a",
            run_dir,
            self.root,
            self.root / "slots",
            "CAL-X",
            self.root,
            mounts=lambda slot_dir, slot_id: [],
            entrypoint="--in-container-supplemental",
            signatures_file=control_supplemental.SUPPLEMENTAL_SIGNATURES,
        )
        text = " ".join(command)
        self.assertIn(control_supplemental.SUPPLEMENTAL_SIGNATURES, text)
        self.assertNotIn("/control-harness-error-signatures.jsonl", text)


class RerunTests(HostRefusalTests):
    """One rerun of an attempt
    that could not finish because of a harness fault, never more."""

    ZAP_ID = "aaaa000011112222"

    def attempt(self, name, folder=None, **changes):
        folder = folder or self.ZAP_ID
        (self.slot_dir / "control-supplemental" / folder).mkdir(parents=True)
        runs = self.slot_dir / "control-supplemental/runs"
        runs.mkdir(parents=True, exist_ok=True)
        record = {
            "order": {"zap_run_id": self.ZAP_ID, "output_folder": folder},
            "refusal": None,
            "harness_error": None,
            "report": {"supplemental": {}},
            "slot_records_unchanged": True,
            "ended_utc": f"2026-11-26T03:0{len(list(runs.iterdir()))}:00.000000Z",
            **changes,
        }
        (runs / name).write_text(json.dumps(record))

    def test_one_rerun_after_a_harness_error(self):
        self.attempt("p1.json", harness_error={"code": "container-timeout"})
        run = self.run_with({})
        self.assertIsNone(run["refusal"])
        folder = self.arguments[self.arguments.index("--output-folder") + 1]
        self.assertEqual(folder, self.ZAP_ID + "-rerun")
        self.assertEqual(run["order"]["rerun_of"], "control-supplemental/runs/p1.json")
        self.assertTrue((self.slot_dir / "control-supplemental" / folder).is_dir())

    def test_one_rerun_after_a_stop_that_is_not_systematic(self):
        self.attempt("p1.json", report={"stopped": "isolation-broken"})
        run = self.run_with({})
        self.assertIsNone(run["refusal"])
        self.assertEqual(run["order"]["output_folder"], self.ZAP_ID + "-rerun")

    def test_second_rerun_refused(self):
        self.attempt("p1.json", harness_error={"code": "container-timeout"})
        self.attempt(
            "p2.json",
            folder=self.ZAP_ID + "-rerun",
            harness_error={"code": "container-timeout"},
        )
        run = self.run_with({})
        self.assertEqual(run["refusal"]["code"], "supplemental-rerun-used")

    def test_refused_after_a_finished_attempt(self):
        self.attempt("p1.json")
        run = self.run_with({})
        self.assertEqual(run["refusal"]["code"], "supplemental-run-exists")
        self.assertFalse(
            (self.slot_dir / "control-supplemental" / (self.ZAP_ID + "-rerun")).exists()
        )

    def test_systematic_stop_needs_approval(self):
        self.attempt("p1.json", report={"stopped": "systematic-harness-error"})
        run = self.run_with({})
        self.assertEqual(run["refusal"]["code"], "supplemental-rerun-needs-approval")

    def test_excluded_slot_is_refused_by_rule(self):
        from scripts import control_gate

        self.attempt("p1.json", harness_error={"code": "container-timeout"})
        with (
            mock.patch.object(
                control_gate,
                "decide",
                return_value=("skip-no-control", "SlotProtocolExcluded", None, None),
            ),
        ):
            from scripts import control_chromium as cc

            with mock.patch.object(cc, "host_commit", return_value={}):
                run = control_supplemental.run_supplemental_slot(SLOT, self.root)
        self.assertEqual(run["refusal"]["code"], "control-tests-skip")
        self.assertFalse(
            (self.slot_dir / "control-supplemental" / (self.ZAP_ID + "-rerun")).exists()
        )


class RefusalLeavesNoFolderTests(RerunTests):
    """Method question: a refused supplementary attempt leaves only its
    run record (control-supplemental/runs/<token>.json), never an output
    folder (control-supplemental/<zap run>/ or -rerun/). The output folder is
    made only in prepare(), after every refusal."""

    def run_case(
        self, decide=("run", None, None, None), entry=None, error=None, names=None
    ):
        from scripts import artifact_entry, control_gate
        from scripts import control_chromium as cc

        class Docker:
            def run(self, *argv, check=True):
                label = argv[argv.index("--filter") + 1].removeprefix("label=")
                return mock.Mock(stdout="\n".join((names or {}).get(label, [])))

        def container(
            run, slot_dir, slot_id, entry_, root, token, timeout, prepare, **k
        ):
            self.arguments = prepare(Docker())
            return False

        verify = (
            mock.patch.object(
                artifact_entry, "verify_artifact_entry", side_effect=error
            )
            if error
            else mock.patch.object(
                artifact_entry,
                "verify_artifact_entry",
                return_value=entry
                or {"spec": "A", "s3_app_port": 3000, "s3_starts": []},
            )
        )
        with (
            mock.patch.object(cc, "host_commit", return_value={}),
            mock.patch.object(control_gate, "decide", return_value=decide),
            verify,
            mock.patch.object(cc, "entry_record_hashes", return_value={}),
            mock.patch.object(cc, "harness_container", container),
        ):
            return control_supplemental.run_supplemental_slot(SLOT, self.root)

    def folders(self):
        base = self.slot_dir / "control-supplemental"
        return (
            sorted(p.name for p in base.iterdir() if p.is_dir() and p.name != "runs")
            if base.exists()
            else []
        )

    def check(self, run, code, folders_before):
        key = "refusal" if run["refusal"] else "harness_error"
        self.assertEqual(run[key]["code"], code)
        self.assertEqual(self.folders(), folders_before)
        self.assertTrue(Path(run["run_record"]).is_file())
        self.assertEqual(Path(run["run_record"]).parent.name, "runs")

    def test_every_refusal_leaves_no_output_folder(self):
        from scripts import artifact_entry

        cases = [
            (
                "control-tests-skip",
                dict(decide=("skip-no-control", "SlotProtocolExcluded", None, None)),
            ),
            (
                "build-tree-missing",
                dict(error=artifact_entry.EntryRefused("build-tree-missing")),
            ),
            (
                "fixed-port-collision",
                dict(entry={"spec": "A", "s3_app_port": 8443, "s3_starts": []}),
            ),
            (
                "other-slot-running",
                dict(names={"is542.owner=artifact-adapter": ["x-app"]}),
            ),
            ("scanner-running", dict(names={zap_local.LABEL: ["is542-zap-1"]})),
        ]
        for code, kwargs in cases:
            with self.subTest(code=code):
                self.check(self.run_case(**kwargs), code, [])

    def test_order_refusals_leave_no_output_folder(self):
        mark = self.slot_dir / "control" / control_order.COMPLETE_NAME
        zap = self.slot_dir / "zap-local" / self.ZAP_ID / "run.json"
        original = zap.read_text()
        zap.write_text(original.replace('"COMPLETED"', '"TESTBED_ERROR"'))
        self.check(self.run_case(), "zap-run-not-complete", [])
        zap.write_text(original)
        mark.chmod(0o600)
        mark.unlink()
        self.check(self.run_case(), "control-run-not-complete", [])

    def test_rerun_refusals_leave_no_new_folder(self):
        self.attempt("p1.json")  # finished
        self.check(self.run_case(), "supplemental-run-exists", [self.ZAP_ID])
        runs = self.slot_dir / "control-supplemental/runs"
        (runs / "p1.json").write_text(
            (runs / "p1.json")
            .read_text()
            .replace(
                '"harness_error": null',
                '"harness_error": {"code": "container-timeout"}',
            )
        )
        self.attempt(
            "p2.json",
            folder=self.ZAP_ID + "-rerun",
            harness_error={"code": "container-timeout"},
        )
        self.check(
            self.run_case(),
            "supplemental-rerun-used",
            [self.ZAP_ID, self.ZAP_ID + "-rerun"],
        )

    def test_systematic_stop_refusal_leaves_no_rerun_folder(self):
        self.attempt("p1.json", report={"stopped": "systematic-harness-error"})
        self.check(self.run_case(), "supplemental-rerun-needs-approval", [self.ZAP_ID])


class CrossFileRerunTests(RerunTests):
    """Lead decision B (narrowed): only an attempt whose own harness-error"""

    OWN = "a" * 64

    def failed_attempt(self, reported):
        self.attempt(
            "p1.json",
            harness_error={"code": "container-timeout"},
            cross_file_signatures=[
                {
                    "signature_sha256": signature,
                    "control_run_slots": ["CAL-OTHER"],
                    "supplemental_slots": [slot],
                }
                for signature, slot in reported
            ],
        )
        errors = (
            self.slot_dir
            / "control-supplemental"
            / self.ZAP_ID
            / "control/L2-observation/harness-errors.jsonl"
        )
        errors.parent.mkdir(parents=True, exist_ok=True)
        errors.write_text(json.dumps({"signature_sha256": self.OWN}) + "\n")

    def test_own_signature_reported_needs_approval(self):
        self.failed_attempt([(self.OWN, SLOT)])
        run = self.run_with({})
        self.assertEqual(run["refusal"]["code"], "supplemental-rerun-needs-approval")
        self.assertEqual(run["refusal"]["detail"], "cross-file-signatures")
        self.assertFalse(
            (self.slot_dir / "control-supplemental" / (self.ZAP_ID + "-rerun")).exists()
        )

    def test_other_signature_or_other_slot_is_not_affected(self):
        # The record lists a cross-file signature, but not this attempt's own:
        # another slot's signature, and a different signature of this slot.
        self.failed_attempt([("b" * 64, "CAL-OTHER-SUPP"), ("c" * 64, SLOT)])
        run = self.run_with({})
        self.assertIsNone(run["refusal"])
        self.assertEqual(run["order"]["output_folder"], self.ZAP_ID + "-rerun")
