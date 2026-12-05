"""The provenance step's classifier preview over this run's S2 range.
The slot goes through the real adapter functions: ``run_slot`` -> ``StageExecutor`` ->
S2 (``S2Build.run_step``, the real ``EvidenceLog``) -> the provenance step
(``write_after_s2``, the classifier preview) -> S3 -> ``stage-execution.json`` ->
classification and registration (``slot_disposition.register``). Only the container
layer is scripted: the docker CLI is a stand-in that runs no container, and S3 writes
its intervals through the real ``EvidenceLog`` without a browser. Owned synthetic
fixture slots only; no Docker, no CAL slot.
"""

import io
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from scripts import artifact_adapter as adapter
from scripts import artifact_fixtures as fixtures
from scripts import artifact_provenance as provenance
from scripts import dependency_classifier as dc
from scripts import disposition_ledger as ledger
from scripts import functional_egress as egress
from scripts import slot_disposition as sd
from scripts import slot_records as sr
from tests import test_slot_disposition as tsd

HV = "harness-test@0000000"
PROBE = "node=v24.18.1\nnpm=11.6.2\nbun=1.4.5\ncorepack=0.34.0\n"
IMAGE = "sha256:" + "a" * 64
HOST = "c.supabase.co"

# The docker CLI stand-in for the S2 step containers (``S2Build.run_step``
# starts ``<binary> run --rm ... -- ARGV``). It runs nothing; from
# IS542_FAKE_S2 it writes a Node-observer blocked line into the mounted
# /records folder, makes the build output and exits with the scripted code.
FAKE_CLI = r"""
import datetime, json, os, sys
args = sys.argv[1:]
mounts = {}
for flag, value in zip(args, args[1:]):
    if flag == "-v":
        source, target, _ = value.rsplit(":", 2)
        mounts[target] = source
argv = args[args.index("--") + 1:]
step = "build" if "build" in argv else "install"
plan = json.loads(os.environ.get("IS542_FAKE_S2", "{}"))
workdir = args[args.index("-w") + 1]
app = os.path.join(mounts["/app"], os.path.relpath(workdir, "/app"))
now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="microseconds")
if plan.get("blocked_step") == step:
    with open(os.path.join(mounts["/records"], "node-egress-s2.jsonl"), "a") as log:
        log.write(json.dumps({"host": plan["blocked_host"], "port": 443,
                              "protocol": "tcp", "ts_utc": now.replace("+00:00", "Z")}) + "\n")
fail = plan.get("fail_step") == step
if step == "build" and not fail:
    os.makedirs(os.path.join(app, "dist"), exist_ok=True)
    with open(os.path.join(app, "dist", "index.html"), "w") as page:
        page.write("<!doctype html>\n")
print(f"fake {step}: {'npm ERR! ' + plan.get('blocked_host', 'x') if fail else 'ok'}")
sys.exit(1 if fail else 0)
"""


class ScriptedDocker:
    """Docker stand-in: the CLI calls the adapter makes, answered without a
    daemon (an isolated internal network holding only the proxy, the proxy's
    ready line, no leftover containers, the runtime probe output)."""

    image = IMAGE
    binary = None  # set per test (the FAKE_CLI wrapper)
    plan = {}

    def __init__(self, rules):
        self.stopping = threading.Event()
        self.env = dict(os.environ, IS542_FAKE_S2=json.dumps(type(self).plan))
        self.calls = []

    def run(self, *args, timeout=120, check=True):
        import subprocess

        self.calls.append(args)
        out = ""
        if args[:2] == ("inspect", "-f"):
            network = next(a for a in self.calls if a[:2] == ("network", "create"))[-1]
            out = json.dumps({network: {"IPAddress": "10.9.9.9"}})
        elif args[:1] == ("logs",):
            out = '{"ready": true}\n'
        elif args[:2] == ("network", "inspect"):
            out = json.dumps(
                {
                    "Internal": True,
                    "Options": {
                        "com.docker.network.bridge.gateway_mode_ipv4": "isolated"
                    },
                    "IPAM": {"Config": [{}]},
                    "Containers": {},
                }
            )
        elif args[:1] == ("run",) and "--network" in args and "none" in args:
            out = PROBE  # the provenance runtime probe container
        return subprocess.CompletedProcess(["docker", *args], 0, out, "")

    remove = adapter.Docker.remove
    sweep = adapter.Docker.sweep

    def verify_image(self, rules):
        return None

    def close(self):
        return None


def fake_s3(scenarios):
    """``S3Run.stage`` without a browser: the startup interval and the numbered
    scenarios through the slot's real EvidenceLog; returns the stage outcome."""

    def stage(self, abort):
        log = egress.EvidenceLog(self.slot_dir, self.slot_id, egress.load_policy())
        start = egress.utc_now()
        log.interval(
            interval_id=log.new_interval_id("S3", "startup"),
            stage="S3",
            step_id="startup",
            test_id=None,
            start_utc=start,
            end_utc=egress.utc_now(),
            outcome="pass",
            error_text="",
        )
        for test_id, outcome in scenarios:
            start = egress.utc_now()
            log.interval(
                interval_id=log.new_interval_id("S3", test_id),
                stage="S3",
                step_id=dc.S3_STEP,
                test_id=test_id,
                start_utc=start,
                end_utc=egress.utc_now(),
                outcome=outcome,
                error_text=f"{test_id}.text-mismatch",
            )
        return "fail" if any(o == "fail" for _, o in scenarios) else "pass"

    return stage


class AdapterPathCase(unittest.TestCase):
    """One owned fixture slot through ``adapter.run_slot`` with the container
    layer scripted; everything from the stage executor to registration real."""

    slot_id = "CAL-OWNED-NODE-OK"

    def setUp(self):
        from scripts import functional_chromium as chromium

        self.tmp = Path(tempfile.mkdtemp(prefix="provenance-range-test-"))
        self.root = self.tmp / "evidence"
        self.output = self.root / "experiments" / "artifacts"
        fixtures.make_slots(self.output, names={self.slot_id})
        self.slot = self.output / self.slot_id
        cli = self.tmp / "docker"
        (self.tmp / "fake_cli.py").write_text(FAKE_CLI)
        cli.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" "{self.tmp / "fake_cli.py"}" "$@"\n'
        )
        cli.chmod(cli.stat().st_mode | stat.S_IXUSR)
        ScriptedDocker.binary = str(cli)
        self.patches = [
            mock.patch.object(adapter, "Docker", ScriptedDocker),
            mock.patch.object(chromium, "unavailable_reason", lambda: None),
        ]
        for patch in self.patches:
            patch.start()
        self.previews = []
        real_classify = dc.classify

        self.fail_previews = 0  # preview calls to refuse before the real one

        def spy(evidence_root, slot_id, write=True, **options):
            if options.get("executed_stages") is not None:
                self.previews.append(options["executed_stages"])
                if self.fail_previews:
                    self.fail_previews -= 1
                    raise sr.RecordError("unit test: refused preview attempt")
            return real_classify(evidence_root, slot_id, write=write, **options)

        spy_patch = mock.patch.object(dc, "classify", spy)
        spy_patch.start()
        self.patches.append(spy_patch)

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def measure(self, plan=None, scenarios=(("A-01", "pass"), ("A-02", "pass"))):
        ScriptedDocker.plan = plan or {}
        with mock.patch.object(adapter.S3Run, "stage", fake_s3(list(scenarios))):
            record = adapter.run_slot(self.slot_id, self.output, token="0badc0de")
        self.assertIsNone(record["refusal"], record["refusal"])
        return record

    def inventory(self):
        return provenance.read_inventory(
            self.slot / provenance.INVENTORY_NAME, self.slot_id
        )

    def intervals(self):
        return [r for _, r in sr.read_jsonl(self.slot / sr.INTERVALS)]

    def register(self):
        record, _ = sd.register(self.root, self.slot_id, HV)
        return record

    def assert_provenance_valid(self):
        document = self.slot / provenance.PROVENANCE_NAME
        self.assertTrue(document.exists())
        ok, code, line = provenance.validate(document)
        self.assertTrue(ok, (code, line))
        rows = self.inventory()
        self.assertNotIn("classifier-error", [r["reason"] for r in rows])
        last = rows[-1]
        self.assertEqual(
            (last["status"], last["classifier"]["status"]), ("valid", "ok")
        )
        return last


class RealAdapterPathTests(AdapterPathCase):
    """Decision 4.1: S2 -> provenance step (classifier preview) -> S3 ->
    stage-execution.json -> classification and registration."""

    def test_clean_slot_is_qualified_with_provenance(self):
        record = self.measure()
        self.assertEqual(record["stage_execution"]["dropout_stage"], "pass")
        last = self.assert_provenance_valid()
        self.assertEqual(last["classifier"]["external_dependencies"], [])
        self.assertEqual(len(self.previews), 1)  # the provenance step's call
        disposition = self.register()
        self.assertEqual(disposition["disposition"], "qualified")
        self.assertIsNone(disposition["cause"])
        self.assertNotIn("provenance-missing", disposition["secondary_causes"])
        self.assertEqual(disposition["secondary_causes"], [])
        self.assertEqual(disposition["control_tests"], "run")
        self.assertEqual(disposition["provenance_stage"]["status"], "valid")

    def test_preview_range_is_this_runs_s2(self):
        """Decision 1.5 and the residual risk on the start time: the preview
        range starts before the first S2 step interval, inside the executor's
        S2 range, and ends after the last S2 step interval."""
        self.measure()
        (preview,) = self.previews
        self.assertEqual([s["stage"] for s in preview], ["S2"])
        execution = json.loads((self.slot / sr.STAGE_EXECUTION).read_text())
        (s2,) = [s for s in execution["executed_stages"] if s["stage"] == "S2"]
        steps = [
            r
            for r in self.intervals()
            if r["stage"] == "S2" and r["step_id"] != "stage"
        ]
        self.assertEqual([r["step_id"] for r in steps], ["install", "build"])
        when = sr.parse_utc
        self.assertLessEqual(when(s2["start_utc"]), when(preview[0]["start_utc"]))
        self.assertLessEqual(when(preview[0]["start_utc"]), when(steps[0]["start_utc"]))
        self.assertLessEqual(when(steps[-1]["end_utc"]), when(preview[0]["end_utc"]))
        self.assertLessEqual(when(preview[0]["end_utc"]), when(s2["end_utc"]))

    def test_retry_takes_a_new_end_time(self):
        """Each write attempt takes the end of the S2 range again; the start
        stays the S2 stage function's stamp."""
        self.fail_previews = 1
        self.measure()
        rows = self.inventory()
        self.assertEqual(
            [(r["attempt"], r["status"], r["reason"]) for r in rows],
            [(1, "missing", "classifier-error"), (2, "valid", None)],
        )
        first, second = self.previews
        self.assertEqual(first[0]["start_utc"], second[0]["start_utc"])
        self.assertLess(
            sr.parse_utc(first[0]["end_utc"]), sr.parse_utc(second[0]["end_utc"])
        )
        self.assertEqual(self.register()["disposition"], "qualified")

    def test_build_failure_keeps_provenance(self):
        record = self.measure({"fail_step": "build"})
        self.assertEqual(record["stage_execution"]["dropout_stage"], "S2")
        self.assert_provenance_valid()
        disposition = self.register()
        self.assertEqual(
            (disposition["disposition"], disposition["cause"]),
            ("build-failure", "build-nonzero-exit"),
        )
        self.assertEqual(disposition["secondary_causes"], [])
        self.assertEqual(disposition["control_tests"], "run")

    def test_functional_failure_keeps_provenance(self):
        self.measure(scenarios=(("A-01", "fail"), ("A-02", "pass")))
        self.assert_provenance_valid()
        disposition = self.register()
        self.assertEqual(
            (disposition["disposition"], disposition["cause"]),
            ("functional-failure", "functional-test-failure"),
        )
        self.assertEqual(disposition["secondary_causes"], [])
        self.assertEqual(disposition["dropout_stage"], "S3")
        self.assertEqual(disposition["control_tests"], "run")


class ClassifierCommandLineTests(AdapterPathCase):
    """The classifier's command line keeps the no-range path (decision 4.6,
    residual risk "the classifier's command line"): it reads
    stage-execution.json, and refuses S2 records without it."""

    def run_main(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            code = dc.main(["--evidence-root", str(self.root), "--slot", self.slot_id])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_after_the_stages(self):
        self.measure()
        code, stdout, _ = self.run_main()
        self.assertEqual((code, json.loads(stdout)), (0, {"required": []}))
        self.assertTrue((self.slot / sr.CLASSIFICATION).exists())

    def test_right_after_s2_is_refused(self):
        self.measure()
        (self.slot / sr.STAGE_EXECUTION).unlink()
        (self.slot / sr.CLASSIFICATION).unlink(missing_ok=True)
        code, _, stderr = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("without stage-execution.json", stderr)
        self.assertFalse((self.slot / sr.CLASSIFICATION).exists())


class RemeasureTests(AdapterPathCase):
    """Decision 4.2: an earlier attempt's stage-execution.json, failed S2
    interval and blocked attempt stay in the slot; the new S2 is clean."""

    def invalidate(self):
        log = self.slot / "harness-error.log"
        log.write_text("HarnessError: install proxy crashed\n")
        ledger.append_invalidation(self.root, self.slot_id, [log], "prior attempt")

    def test_clean_remeasure_after_a_blocked_failed_install(self):
        self.measure(
            {"fail_step": "install", "blocked_step": "install", "blocked_host": HOST}
        )
        first = self.register()
        self.assertEqual(first["disposition"], "prohibited-dependency")
        self.invalidate()
        stale = json.loads((self.slot / sr.STAGE_EXECUTION).read_text())
        self.assertEqual(stale["dropout_stage"], "S2")
        self.measure()
        last = self.assert_provenance_valid()
        self.assertEqual(last["classifier"]["external_dependencies"], [])
        document = json.loads((self.slot / provenance.PROVENANCE_NAME).read_text())
        self.assertEqual(document["external_dependencies"], [])
        disposition = self.register()
        self.assertEqual(disposition["disposition"], "qualified")
        self.assertEqual(disposition["secondary_causes"], [])
        classification = json.loads((self.slot / sr.CLASSIFICATION).read_text())
        self.assertEqual(classification["services"], [])
        # The earlier attempt's lines are still there (append-only files).
        blocked = [r for _, r in sr.read_jsonl(self.slot / sr.EGRESS_BLOCKED)]
        self.assertEqual([r["dest_host"] for r in blocked], [HOST])


class RealDependencyTests(AdapterPathCase):
    """Decision 4.3: a blocked attempt in the new S2's failed interval shows in
    the preview and in the registered classification."""

    def assert_required(self, services):
        self.assertEqual(
            [(s["service_id"], s["required"]) for s in services], [("supabase", True)]
        )

    def check(self):
        last = self.assert_provenance_valid()
        self.assert_required(last["classifier"]["external_dependencies"])
        disposition = self.register()
        self.assertEqual(disposition["disposition"], "prohibited-dependency")
        classification = json.loads((self.slot / sr.CLASSIFICATION).read_text())
        self.assert_required(classification["services"])
        install = [
            r["interval_id"]
            for r in self.intervals()
            if r["step_id"] == "install" and r["outcome"] == "fail"
        ][-1]
        self.assertEqual(
            classification["services"][0]["basis_refs"]["interval_ids"], [install]
        )

    def test_first_measurement(self):
        self.measure(
            {"fail_step": "install", "blocked_step": "install", "blocked_host": HOST}
        )
        self.check()

    def test_remeasurement(self):
        self.measure()
        self.register()
        log = self.slot / "harness-error.log"
        log.write_text("HarnessError: S3 bridge lost\n")
        ledger.append_invalidation(self.root, self.slot_id, [log], "prior attempt")
        self.measure(
            {"fail_step": "install", "blocked_step": "install", "blocked_host": HOST}
        )
        self.check()


class PreviewCannotWriteTests(unittest.TestCase):
    """Decision 4.4 and 1.4: a range together with a write is refused; the
    no-range path is unchanged."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="provenance-range-write-"))
        self.root = self.tmp / "evidence"
        output = self.root / "experiments" / "artifacts"
        self.slot_id = "CAL-OWNED-NODE-OK"
        fixtures.make_slots(output, names={self.slot_id})
        self.slot = output / self.slot_id
        self.range = [
            {
                "stage": "S2",
                "start_utc": "2026-11-26T00:00:00.000000Z",
                "end_utc": "2026-11-26T00:10:00.000000Z",
            }
        ]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_range_with_write_is_refused(self):
        for options in ({"write": True}, {}):
            with self.subTest(options=options):
                with self.assertRaisesRegex(sr.RecordError, "cannot write"):
                    dc.classify(
                        self.root, self.slot_id, executed_stages=self.range, **options
                    )
                self.assertFalse((self.slot / sr.CLASSIFICATION).exists())

    def test_range_without_write_is_a_preview(self):
        result = dc.classify(
            self.root, self.slot_id, write=False, executed_stages=self.range
        )
        self.assertEqual(result["services"], [])
        self.assertFalse((self.slot / sr.CLASSIFICATION).exists())

    def test_range_is_used_in_place_of_stage_execution(self):
        interval = {
            "interval_id": "S2-install-x-1",
            "stage": "S2",
            "step_id": "install",
            "start_utc": "2026-11-26T00:01:00.000000Z",
            "end_utc": "2026-11-26T00:02:00.000000Z",
            "diagnostic_only": False,
        }
        chosen, _ = dc.input_intervals(
            [(1, interval)], None, executed_stages=self.range
        )
        self.assertEqual(list(chosen), ["S2-install-x-1"])
        outside = [dict(self.range[0], start_utc="2026-11-26T00:01:30.000000Z")]
        chosen, _ = dc.input_intervals([(1, interval)], None, executed_stages=outside)
        self.assertEqual(chosen, {})
        with self.assertRaisesRegex(sr.RecordError, "in place of execution"):
            dc.input_intervals([(1, interval)], {}, executed_stages=self.range)
        with self.assertRaisesRegex(sr.RecordError, "without stage-execution"):
            dc.input_intervals([(1, interval)], None)

    def test_bad_ranges_are_refused(self):
        start, end = self.range[0]["start_utc"], self.range[0]["end_utc"]
        for bad in (
            {"stage": "S2"},
            [{"stage": "control", "start_utc": start, "end_utc": end}],
            [{"stage": "S2", "start_utc": end, "end_utc": start}],
            [self.range[0], dict(self.range[0])],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(sr.RecordError):
                    dc.classify(
                        self.root, self.slot_id, write=False, executed_stages=bad
                    )


class EmptyExecutedRangeTests(tsd.Base):
    """An empty executed stage range (in stage-execution.json or given) with an
    S2/S3 non-diagnostic interval outside the aborted-stage windows is refused,
    as a missing stage-execution.json is; it never yields a silent empty input."""

    def test_empty_range_in_stage_execution_is_refused(self):
        slot = tsd.Slot(self.root)
        slot.s2()
        slot.stages = []
        slot.execution()
        with self.assertRaisesRegex(sr.RecordError, "empty executed_stages"):
            dc.classify(self.root, slot.slot_id, write=False)
        with self.assertRaisesRegex(sr.RecordError, "empty executed_stages"):
            self.register(slot)

    def test_empty_given_range_is_refused(self):
        slot = tsd.Slot(self.root)
        slot.s2()
        with self.assertRaisesRegex(sr.RecordError, "empty executed_stages"):
            dc.classify(self.root, slot.slot_id, write=False, executed_stages=[])

    def test_interval_inside_an_aborted_stage_window_is_still_skipped(self):
        slot = tsd.Slot(self.root)
        slot.s2()
        slot.stages = []
        slot.execution(
            windows=[{"stage": "S2", "start_utc": tsd.t(200), "end_utc": tsd.t(300)}]
        )
        result = dc.classify(self.root, slot.slot_id, write=False)
        self.assertEqual(result["services"], [])


if __name__ == "__main__":
    unittest.main()
