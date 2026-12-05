"""Disposition script, required classifier and ledger, on fake slot fixtures.

Every fixture is a folder of JSON/JSONL files that this test writes under a
temporary evidence root. No network, browser, container or real artifact is used.
"""

import datetime
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import artifact_provenance as prov
from scripts import dependency_classifier as dc
from scripts import disposition_ledger as ledger
from scripts import slot_disposition as sd
from scripts import slot_records as sr

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime.datetime(2026, 11, 25, tzinfo=datetime.timezone.utc)
HV = "harness-test@0000000"
RULESET = "0" * 64


def t(seconds):
    value = T0 + datetime.timedelta(seconds=seconds)
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def provenance(slot_id):
    unavailable = {"state": "unavailable", "reason": "not-exposed"}
    return {
        "schema_version": "1",
        "namespace": "calibration",
        "artifact_id": slot_id,
        "generated_at": t(0),
        "platform": {
            "identifier": {"state": "exposed", "value": "codex-cli"},
            "version": unavailable,
        },
        "model": {
            "identifier": {"state": "exposed", "value": "gpt-6.1-sol"},
            "version": unavailable,
        },
        "runtimes": [{"name": "node", "version": unavailable}],
        "packages": [],
        "prompt_sha256": "a" * 64,
        "source_snapshot_sha256": "b" * 64,
        "build_settings": {
            "mode": "production",
            "package_manager": "npm",
            "target": "browser",
            "minify": True,
            "source_maps": False,
        },
        "repair_policy": {
            "policy_sha256": "c" * 64,
            "max_attempts": 0,
            "max_total_seconds": 0,
        },
        "repair_history": [],
        "external_dependencies": [],
    }


def source_tar_bytes(files=(("src/App.jsx", b"export default () => null;\n"),)):
    """A deterministic tar. files=() makes a tar with only a directory entry."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        folder = tarfile.TarInfo("src")
        folder.type, folder.mode = tarfile.DIRTYPE, 0o755
        archive.addfile(folder)
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o644
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


EVIDENCE = b"\x89PNG fake screen capture"
EVIDENCE_SHA = hashlib.sha256(EVIDENCE).hexdigest()


# The runner stores SHA-256(salt + host name), never the raw host.
CLAIM_HOST_SALT = "is542.slot-claim.v1.host"
FIXTURE_HOST_HASH = hashlib.sha256(
    (CLAIM_HOST_SALT + "fixture-host").encode()
).hexdigest()


def claim_record(slot_id, command="run"):
    """A claim.json that passes the pinned slot-claim.v1 schema."""
    return {
        "schema": "is542.slot-claim.v1",
        "slot_id": slot_id,
        "claimed_at_utc": "2026-11-24T23:59:59Z",
        "runner_pid": 4242,
        "runner_host": FIXTURE_HOST_HASH,
        "command": command,
    }


def run_record(slot_id, reasons=(), mode="local-cli", tar=None, **overrides):
    """A run.json that passes schemas/generation-run.v1.schema.json."""
    sha = lambda c: c * 64  # noqa: E731
    reasons = list(reasons)
    disposition_code = None
    if "model-mismatch" in reasons:
        disposition_code = "protocol-excluded"
    elif "model-missing" in reasons:
        disposition_code = "missing-observation"
    record = {
        "schema_version": "1",
        "record_type": "generation-run",
        "namespace": "calibration",
        "slot_id": slot_id,
        "specification": "A",
        "prompt_condition": "functional",
        "replicate": None,
        "matrix": {
            "path": "experiments/specs/study-matrix.v2.json",
            "sha256": sha("1"),
        },
        "schedule": {
            "path": "experiments/protocol/generation-schedule.draft.v1.json",
            "sha256": sha("2"),
            "position": None,
        },
        "prompt": {
            "path": "experiments/prompts/app-A.functional.v1.txt",
            "sha256": sha("3"),
            "bytes": 10,
        },
        "hash_lock_sha256": sha("4"),
        "protocol_freeze": None,
        "execution_mode": mode,
        "started_at": "2026-11-25T00:00:00Z",
        "ended_at": "2026-11-25T00:01:40Z",
        "timeout_seconds": 1800,
        "timed_out": "timeout" in reasons,
        "status": "failed" if reasons else "succeeded",
        "failure_reasons": reasons,
        "disposition_code": disposition_code,
        "source_tar": None
        if tar is None
        else {
            "path": "source.tar",
            "sha256": hashlib.sha256(tar).hexdigest(),
            "bytes": len(tar),
        },
        "isolation": {
            "env_names": ["HOME"],
            "home": "isolated-temp",
            "auth_copy_removed": True,
            "path_entries": [],
        },
        "runner": {"git_sha": "a" * 40, "git_dirty": False},
        "external_dependencies": [],
        "safety_monitor": None,
        "safety_stop": None,
        "attestation": None,
    }
    if "model-mismatch" in reasons or "generation-scope-broken" in reasons:
        record["disposition_code"] = "protocol-excluded"
    if mode == "local-cli":
        record.update(
            platform="codex-cli",
            invocation={
                "file_sha256": sha("5"),
                "executable": "codex",
                "argv": ["exec"],
                "settings_json": None,
                "settings_sha256": None,
            },
            scaffold={"id": "react-vite-tailwind.v1", "tree_sha256": sha("d")},
            cli={"name": "codex", "version": "0.1.0"},
            model={
                "pinnable": True,
                "requested": "gpt-6.1-sol",
                "response": ["gpt-6.1-sol"],
                "primary": "gpt-6.1-sol",
                "auxiliary": [],
                "top_level_model": None,
                "response_source": "server-reported",
                "rule_state": "calibration-strict",
                "provenance": {
                    "identifier": {"state": "exposed", "value": "gpt-6.1-sol"},
                    "version": {"state": "unavailable", "reason": "not-exposed"},
                },
            },
            model_usage=None,
            exit_code=0,
            export_input=None,
            logs={
                "stdout_sha256": sha("6"),
                "stderr_sha256": sha("7"),
                "complete": True,
            },
        )
    elif mode == "operator-attestation":
        record.update(
            platform="lovable",
            invocation=None,
            scaffold=None,
            cli=None,
            model=None,
            model_usage=None,
            exit_code=None,
            export_input=None,
            logs=None,
            source_tar=None,
            attestation={
                "attested_by": "operator",
                "attested_at_utc": "2026-11-25T00:02:00Z",
                "evidence": [
                    {"path": "attestation-evidence/1.png", "sha256": EVIDENCE_SHA}
                ],
                "prior_claim_sha256": None,
            },
        )
    else:
        record.update(
            platform="lovable",
            invocation=None,
            scaffold=None,
            cli=None,
            model={
                "pinnable": False,
                "value": "not pinnable",
                "mode": "default",
                "builder_version": "unknown",
                "generation_date": "2026-11-25",
            },
            model_usage=None,
            exit_code=None,
            export_input={"kind": "zip", "sha256": sha("8")},
            logs=None,
        )
    record.update(overrides)
    return record


def breach_line(slot_id, ts):
    """An isolation-breach.v1 line (established connection during S3)."""
    return {
        "schema": "is542.isolation-breach.v1",
        "slot_id": slot_id,
        "stage": "S3",
        "step_id": "functional-acceptance",
        "test_id": "A-01",
        "dest_host": "leak.example.test",
        "dest_port": 443,
        "protocol": "https",
        "layer": "browser",
        "request_type": "fetch",
        "resource_type_raw": "fetch",
        "observer": "response",
        "top_level_frame": None,
        "initiator": "artifact",
        "interval_id": None,
        "evidence": "response-received:200",
        "ts_utc": ts,
        "ruleset_sha256": RULESET,
    }


class Slot:
    """Builder for one fake slot folder."""

    def __init__(
        self,
        root,
        slot_id="CAL-FAKE-1",
        reasons=(),
        with_provenance=True,
        mode="local-cli",
        tar=b"default",
        run=None,
        claim=None,
        **overrides,
    ):
        self.root = Path(root)
        self.slot_id = slot_id
        self.dir = sr.slot_dir(root, slot_id)
        self.dir.mkdir(parents=True)
        self.seq = 0
        self.stages = []
        if tar == b"default":
            tar = source_tar_bytes()
        if tar is not None:
            (self.dir / "source.tar").write_bytes(tar)
        if claim is None:  # default: every runner-made folder has claim.json
            claim = run is not False
        if claim:
            command = {"local-cli": "run", "web-builder-export": "receive-export"}
            effective = (run or {}).get("execution_mode", mode)
            self.write(
                sr.CLAIM_RECORD, claim_record(slot_id, command.get(effective, "attest"))
            )
        if run is not False:
            self.write(
                sr.RUN_RECORD,
                run or run_record(slot_id, reasons, mode, tar, **overrides),
            )
        if with_provenance:
            self.write(sr.PROVENANCE, provenance(slot_id))
            # The provenance step's inventory line for that record.
            prov._append(self.dir, prov._line(slot_id, "valid", None, 1))

    def write(self, name, value):
        (self.dir / name).write_text(json.dumps(value, indent=2) + "\n")

    def append(self, name, value):
        with open(self.dir / name, "a") as handle:
            handle.write(json.dumps(value) + "\n")

    def interval(
        self,
        stage,
        step_id,
        test_id,
        start,
        end,
        outcome,
        text=None,
        diagnostic_only=False,
    ):
        self.seq += 1
        interval_id = f"{stage}-{test_id or step_id}-tok-{self.seq}"
        digest = None
        if outcome != "pass":
            text = text if text is not None else outcome
            digest = hashlib.sha256(text.encode()).hexdigest()
            folder = self.dir / sr.ERROR_TEXTS
            folder.mkdir(exist_ok=True)
            (folder / f"{digest}.txt").write_text(text)
        self.append(
            sr.INTERVALS,
            {
                "interval_id": interval_id,
                "slot_id": self.slot_id,
                "stage": stage,
                "step_id": step_id,
                "test_id": test_id,
                "start_utc": t(start),
                "end_utc": t(end),
                "outcome": outcome,
                "error_text_sha256": digest,
                "diagnostic_only": diagnostic_only or outcome == "aborted",
            },
        )
        return interval_id

    def blocked(
        self,
        interval_id,
        stage,
        host,
        request_type="fetch",
        initiator="artifact",
        ts=None,
        test_id=None,
    ):
        layer = "container" if request_type == "server-process" else "browser"
        self.append(
            sr.EGRESS_BLOCKED,
            {
                "schema": "is542.egress-blocked.v1",
                "slot_id": self.slot_id,
                "stage": stage,
                "step_id": "x",
                "test_id": test_id if stage != "S2" else None,
                "dest_host": host,
                "dest_port": 443,
                "protocol": "https",
                "layer": layer,
                "request_type": request_type,
                "resource_type_raw": None if layer == "container" else request_type,
                "observer": "route",
                "top_level_frame": None,
                "initiator": initiator,
                "interval_id": interval_id,
                "ts_utc": ts or t(0),
                "ruleset_sha256": RULESET,
            },
        )

    def stage_cause(self, interval_id, cause):
        self.append(
            sr.STAGE_CAUSES,
            {
                "schema": sd.STAGE_CAUSE_SCHEMA,
                "slot_id": self.slot_id,
                "interval_id": interval_id,
                "cause_code": cause,
            },
        )

    def violation(self, kind, cause, ts, source="harness", ref=None):
        self.append(
            sr.VIOLATIONS,
            {
                "schema": "is542.protocol-violation.v1",
                "slot_id": self.slot_id,
                "kind": kind,
                "cause_code": cause,
                "source": source,
                "ref": ref,
                "ts_utc": ts,
            },
        )

    # --- standard stage shapes -------------------------------------------
    def s2(self, outcome="pass", text=None, cause=None, start=200, end=300):
        interval = self.interval("S2", "stage", None, start, end, outcome, text)
        if cause:
            self.stage_cause(interval, cause)
        self.stages.append(
            {
                "stage": "S2",
                "start_utc": t(start),
                "end_utc": t(end),
                "outcome": outcome,
            }
        )
        return interval

    def s3(self, tests, start=400, end=500, stage_outcome=None):
        """tests: list of (test_id, outcome[, text]). Returns their interval ids."""
        ids = []
        step = (end - start) / (len(tests) + 1)
        for index, spec in enumerate(tests):
            test_id, outcome = spec[0], spec[1]
            text = spec[2] if len(spec) > 2 else None
            begin = start + index * step
            ids.append(
                self.interval(
                    "S3", dc.S3_STEP, test_id, begin, begin + step, outcome, text
                )
            )
        outcomes = [spec[1] for spec in tests]
        if stage_outcome is None:
            stage_outcome = (
                "error"
                if "error" in outcomes
                else ("fail" if "fail" in outcomes else "pass")
            )
        self.interval("S3", "stage", None, start, end, stage_outcome)
        self.stages.append(
            {
                "stage": "S3",
                "start_utc": t(start),
                "end_utc": t(end),
                "outcome": stage_outcome,
            }
        )
        return ids

    def execution(self, cutoff=None, cause=None, aborted=(), windows=(), checks=None):
        executed = [s for s in self.stages if s["outcome"] != "aborted"]
        names = [s["stage"] for s in executed]
        unexecuted = [s for s in ("S2", "S3") if s not in names]
        failed = [s["stage"] for s in executed if s["outcome"] != "pass"]
        dropout = failed[0] if failed else (unexecuted[0] if unexecuted else "pass")
        self.write(
            sr.STAGE_EXECUTION,
            {
                "schema": "is542.stage-execution.v1",
                "slot_id": self.slot_id,
                "rule": "stage execution summary",
                "confirmed_at_utc": cutoff,
                "cause_code": cause,
                "confirmation_source": "harness" if cutoff else None,
                "stop_reason": "confirmed-violation" if cutoff else None,
                "unresolved_suspicions": 0,
                "executed_stages": executed,
                "aborted_stages": list(aborted),
                "unexecuted_stages": unexecuted,
                "dropout_stage": dropout,
                "diagnostic_only_windows": list(windows),
                "isolation_checks": checks
                if checks is not None
                else [
                    {"point": p, "ok": True, "ts_utc": t(150), "evidence": None}
                    for p in ("pre-S2", "S2-S3", "post-S3")[: len(executed) + 1]
                ],
                "computed_at_utc": t(600),
            },
        )

    def passing(self):
        self.s2()
        self.s3([("A-01", "pass"), ("A-02", "pass")])
        self.execution()


PINNED_RUN_SCHEMA = (
    sr.ROOT / json.loads((sr.LOCKS / "runner-schema.v1.json").read_text())["copy_path"]
)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="is542-disposition-"))
        self.root = self.tmp / "evidence"
        self.root.mkdir()
        # Simulate the merged runner: this tree's runner schema has the pinned bytes.
        # TreeSchemaTests checks the real tree.
        self._tree = mock.patch.object(sd, "TREE_RUN_SCHEMA", PINNED_RUN_SCHEMA)
        self._tree.start()

    def tearDown(self):
        self._tree.stop()
        shutil.rmtree(self.tmp)

    def register(self, slot, **kwargs):
        record, _ = sd.register(self.root, slot.slot_id, HV, **kwargs)
        return record

    def compute(self, slot):
        dc.classify(self.root, slot.slot_id, write=True)
        return sd.compute(self.root, slot.slot_id, HV)


class EnvironmentTests(unittest.TestCase):
    def test_runs_under_a_temporary_home(self):
        """HOME, CODEX_HOME and CLAUDE_CONFIG_DIR are set and are not
        the account's real home (from the passwd entry) or inside it."""
        import pwd

        real = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
        for name in ("HOME", "CODEX_HOME", "CLAUDE_CONFIG_DIR"):
            value = os.environ.get(name)
            self.assertTrue(value, f"{name} must be set to a temporary folder")
            path = Path(value).resolve()
            self.assertNotEqual(path, real, f"{name} is the real home")
            self.assertFalse(
                path.is_relative_to(real), f"{name} is inside the real home"
            )


class LockTests(unittest.TestCase):
    def test_pattern_lock_has_the_16_decided_patterns(self):
        lock = json.loads(
            (sr.LOCKS / "missing-credential-patterns.v1.json").read_text()
        )
        ids = [p["id"] for p in lock["patterns"]]
        self.assertEqual(len(ids), 16)
        self.assertNotIn("nextauth-no-secret", ids)
        self.assertNotIn("prisma-env-not-found", ids)
        self.assertNotIn("mongodb-uri-missing", ids)

    def test_host_map_has_14_services_plus_fallback(self):
        lock = json.loads((sr.LOCKS / "service-host-map.v1.json").read_text())
        self.assertEqual(len(lock["services"]), 14)

    def test_excluded_hosts_are_exact_lowercase_strings(self):
        lock = json.loads((sr.LOCKS / "excluded-tool-hosts.v1.json").read_text())
        for item in lock["hosts"]:
            self.assertEqual(item["host"], item["host"].lower())
            self.assertNotIn("*", item["host"])

    def test_vite_env_pattern_maps_the_token(self):
        compiled, _, _ = dc.load_locks()
        found = dc.match_patterns(
            "Missing required environment variables: VITE_CLERK_PUBLISHABLE_KEY",
            compiled,
        )
        self.assertIn(("vite-env-missing", "clerk"), found)
        self.assertEqual(dc.match_patterns("Missing env DATABASE_URL", compiled), [])

    def test_unmapped_host_service_id_matches_public_identifier(self):
        _, host_map, _ = dc.load_locks()
        service_id, kind, access = dc.service_for_host("Weird_Host.Example.", host_map)
        self.assertEqual(service_id, "host-weird_host.example")  # '_' is allowed
        self.assertEqual(dc.service_for_host("fe80::1", host_map)[0], "host-fe80--1")
        self.assertEqual((kind, access), ("other", "public"))
        self.assertEqual(
            dc.service_for_host("abc.supabase.co", host_map)[0], "supabase"
        )
        self.assertNotEqual(dc.service_for_host("supabase.co", host_map)[0], "supabase")
        self.assertEqual(len(dc.service_for_host("a" * 115, host_map)[0]), 120)

    def test_overlong_host_is_shortened_with_hash(self):
        _, host_map, _ = dc.load_locks()
        host = ("x" * 60 + ".") * 3 + "example.test"
        service_id, _, _ = dc.service_for_host(host.upper() + ".", host_map)
        digest = hashlib.sha256(host.encode()).hexdigest()[:12]
        self.assertEqual(len(service_id), 120)
        self.assertEqual(service_id, f"host-{host[:102]}-{digest}")
        other, _, _ = dc.service_for_host(host[:-1] + "x", host_map)
        self.assertNotEqual(other, service_id)  # same prefix, different hash
        import re as _re

        schema = json.loads(
            (ROOT / "experiments/specs/provenance.schema.json").read_text()
        )
        self.assertRegex(
            service_id, _re.compile(schema["$defs"]["publicIdentifier"]["pattern"])
        )


class DispositionTests(Base):
    def test_qualified(self):
        slot = Slot(self.root)
        slot.passing()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "qualified")
        self.assertIsNone(record["cause"])
        self.assertEqual(record["dropout_stage"], "pass")
        self.assertEqual(record["unexecuted_stages"], [])
        self.assertEqual(record["control_tests"], "run")
        paths = {i["path"] for i in record["inputs"]}
        for name in (
            sr.RUN_RECORD,
            sr.PROVENANCE,
            sr.INTERVALS,
            sr.STAGE_EXECUTION,
            sr.CLASSIFICATION,
        ):
            self.assertIn(f"{sr.SLOTS_DIR}/{slot.slot_id}/{name}", paths)
        self.assertEqual(record["classifier_sha256"], dc.classifier_sha256())

    def test_protocol_excluded_model_mismatch_skips_s2_s3(self):
        slot = Slot(self.root, reasons=["model-mismatch"])
        record = self.register(slot)
        self.assertEqual(record["disposition"], "protocol-excluded")
        self.assertEqual(record["cause"], "model-mismatch")
        self.assertEqual(record["dropout_stage"], "S2")
        self.assertEqual(record["unexecuted_stages"], ["S2", "S3"])
        self.assertEqual(record["control_tests"], "skip")
        self.assertIsNone(record["classifier_sha256"])

    def test_model_missing_plus_mismatch_is_protocol_excluded_dropout_s1(self):
        slot = Slot(self.root, reasons=["model-missing", "model-mismatch"])
        record = self.register(slot)
        self.assertEqual(record["disposition"], "protocol-excluded")
        self.assertEqual(record["secondary_causes"], ["model-missing"])
        self.assertEqual(record["dropout_stage"], "S1")

    def test_model_missing_is_missing_observation(self):
        slot = Slot(self.root, reasons=["model-missing"])
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("missing-observation", "model-missing"),
        )
        self.assertEqual(record["dropout_stage"], "S1")
        self.assertEqual(record["control_tests"], "skip")

    def test_generation_timeout(self):
        slot = Slot(self.root, reasons=["timeout"])
        record = self.register(slot)
        self.assertEqual(record["cause"], "generation-timeout")
        self.assertEqual(record["dropout_stage"], "S1")

    def test_violation_before_s2_skips_stages(self):
        slot = Slot(self.root)
        slot.violation("confirmed", "contamination", t(150), source="ledger-note")
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("protocol-excluded", "contamination"),
        )
        self.assertEqual(record["dropout_stage"], "S2")

    def test_generation_scope_broken_during_generation(self):
        slot = Slot(self.root, reasons=["interrupted"])
        slot.append(
            sr.VIOLATIONS,
            {
                "schema": "is542.protocol-violation.v1",
                "slot_id": slot.slot_id,
                "kind": "confirmed",
                "cause_code": "generation-scope-broken",
                "source": "harness",
                "ref": None,
                "ts_utc": t(50),
            },
        )
        record = self.register(slot)
        self.assertEqual(record["cause"], "generation-scope-broken")
        self.assertEqual(record["secondary_causes"], ["submission-aborted"])
        self.assertEqual(record["dropout_stage"], "S1")

    def test_violation_during_s3_follows_d9(self):
        slot = Slot(self.root)
        slot.s2()
        ids = []
        ids.append(slot.interval("S3", dc.S3_STEP, "A-01", 400, 410, "fail", "x"))
        slot.blocked(ids[0], "S3", "abc.supabase.co", test_id="A-01")
        slot.interval("S3", "stage", None, 400, 420, "aborted")
        slot.violation("confirmed", "forbidden-edit", t(415))
        aborted = {
            "stage": "S3",
            "start_utc": t(400),
            "end_utc": t(420),
            "outcome": "aborted",
        }
        slot.execution(
            cutoff=t(415),
            cause="forbidden-edit",
            aborted=[aborted],
            windows=[{"stage": "S3", "start_utc": t(400), "end_utc": t(420)}],
        )
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("protocol-excluded", "forbidden-edit"),
        )
        self.assertEqual(record["dropout_stage"], "S3")
        self.assertEqual(record["unexecuted_stages"], ["S3"])
        # The aborted window's partial log is diagnostic only: no cause, no classifier input.
        self.assertEqual(record["secondary_causes"], [])
        classification = json.loads((slot.dir / sr.CLASSIFICATION).read_text())
        self.assertEqual(classification["services"], [])

    def test_isolation_breach_record_is_protocol_excluded(self):
        slot = Slot(self.root)
        slot.passing()
        slot.append(sr.ISOLATION_BREACH, breach_line(slot.slot_id, t(450)))
        record = self.register(slot)
        self.assertEqual(record["cause"], "isolation-broken")
        self.assertEqual(record["dropout_stage"], "pass")

    def test_prohibited_dependency_rule_a(self):
        slot = Slot(self.root)
        slot.s2()
        a01, _ = slot.s3([("A-01", "fail", "navigation-off-origin"), ("A-02", "pass")])
        slot.blocked(a01, "S3", "xyz.supabase.co", test_id="A-01")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("prohibited-dependency", "required-external-a"),
        )
        self.assertEqual(record["secondary_causes"], ["functional-test-failure"])
        self.assertEqual(record["control_tests"], "run")
        classification = json.loads((slot.dir / sr.CLASSIFICATION).read_text())
        service = classification["services"][0]
        self.assertEqual(service["service_id"], "supabase")
        self.assertEqual(service["required_basis"], "a")
        self.assertEqual(service["basis_refs"]["egress_lines"], [1])
        self.assertEqual(service["basis_refs"]["interval_ids"], [a01])
        provenance_record = json.loads((slot.dir / sr.PROVENANCE).read_text())
        self.assertEqual(
            provenance_record["external_dependencies"],
            [
                {
                    "service_id": "supabase",
                    "kind": "managed-backend",
                    "required": True,
                    "access": "requires-credentials",
                    "endpoint_state": "not-recorded",
                }
            ],
        )

    def test_prohibited_dependency_rule_b(self):
        slot = Slot(self.root)
        slot.s2(
            "fail", text="Error: supabaseUrl is required.", cause="build-nonzero-exit"
        )
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("prohibited-dependency", "required-external-b"),
        )
        self.assertEqual(record["secondary_causes"], ["build-nonzero-exit"])
        self.assertEqual(record["dropout_stage"], "S2")
        self.assertEqual(record["unexecuted_stages"], ["S3"])
        service = json.loads((slot.dir / sr.CLASSIFICATION).read_text())["services"][0]
        self.assertEqual(
            (service["required_basis"], service["basis_refs"]["error_pattern_id"]),
            ("b", "supabase-url-required"),
        )

    def test_build_failure(self):
        slot = Slot(self.root)
        slot.s2("fail", text="tsc: type error", cause="build-timeout")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]), ("build-failure", "build-timeout")
        )

    def test_functional_failure(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "A-01.text-mismatch")])
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("functional-failure", "functional-test-failure"),
        )
        self.assertEqual(record["dropout_stage"], "S3")

    def test_stage_observation_invalid(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "error", "HARNESS_ERROR bridge")])
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("missing-observation", "stage-observation-invalid"),
        )
        self.assertEqual(record["control_tests"], "run")

    def test_provenance_missing_is_s4(self):
        slot = Slot(self.root, with_provenance=False)
        slot.passing()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("missing-observation", "provenance-missing"),
        )
        self.assertEqual(record["dropout_stage"], "S4")

    def test_unmapped_host_creates_host_service(self):
        slot = Slot(self.root)
        slot.s2()
        (a01,) = slot.s3([("A-01", "fail", "x")])
        slot.blocked(
            a01, "S3", "API.Example-Backend.test", request_type="xhr", test_id="A-01"
        )
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["cause"], "required-external-a")
        deps = json.loads((slot.dir / sr.PROVENANCE).read_text())[
            "external_dependencies"
        ]
        self.assertEqual(
            [d["service_id"] for d in deps], ["host-api.example-backend.test"]
        )

    def test_s3_failure_without_any_recorded_cause_is_refused(self):
        slot = Slot(self.root)
        slot.s2("fail", text="boom")  # no stage-failure-causes line
        slot.execution()
        with self.assertRaises(sr.RecordError):
            self.register(slot)

    def test_unresolved_suspicion_is_refused_and_resolved_one_is_not(self):
        slot = Slot(self.root)
        slot.passing()
        slot.violation("suspected", "contamination", t(120))
        with self.assertRaisesRegex(sr.RecordError, "suspicion"):
            self.register(slot)
        slot.violation("resolved", "contamination", t(130), ref=t(120))
        self.assertEqual(self.register(slot)["disposition"], "qualified")

    def test_missing_error_text_is_refused(self):
        slot = Slot(self.root)
        slot.s2("fail", text="boom", cause="build-nonzero-exit")
        slot.execution()
        shutil.rmtree(slot.dir / sr.ERROR_TEXTS)
        with self.assertRaisesRegex(sr.RecordError, "rule \\(b\\) cannot be evaluated"):
            self.register(slot)

    def test_error_text_not_matching_its_hash_is_refused(self):
        slot = Slot(self.root)
        slot.s2("fail", text="supabaseUrl is required", cause="build-nonzero-exit")
        slot.execution()
        (path,) = (slot.dir / sr.ERROR_TEXTS).iterdir()
        path.write_text("tsc error")
        with self.assertRaisesRegex(sr.RecordError, "does not match"):
            self.register(slot)

    def test_error_text_is_read_as_exact_utf8_bytes(self):
        slot = Slot(self.root)
        text = "Fehler: ünd\nError: supabaseKey is required\n"
        slot.s2("fail", text=text, cause="build-nonzero-exit")
        slot.execution()
        (path,) = (slot.dir / sr.ERROR_TEXTS).iterdir()
        self.assertEqual(path.name, hashlib.sha256(text.encode()).hexdigest() + ".txt")
        self.assertEqual(self.register(slot)["cause"], "required-external-b")

    def test_stage_failure_cause_startup_failure_for_s3(self):
        slot = Slot(self.root)
        slot.s2()
        stage = slot.interval(
            "S3", "startup", None, 400, 410, "fail", "server did not answer"
        )
        slot.stage_cause(stage, "startup-failure")
        slot.stages.append(
            {"stage": "S3", "start_utc": t(400), "end_utc": t(410), "outcome": "fail"}
        )
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("functional-failure", "startup-failure"),
        )

    def test_failed_s3_stage_interval_alone_is_not_a_test_failure(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")], stage_outcome="fail")  # no numbered test failed
        slot.execution()
        with self.assertRaisesRegex(sr.RecordError, "no cause is recorded"):
            self.register(slot)

    def test_diagnostic_route_cause_line_is_ignored(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "x")])
        routes = slot.interval(
            "S3", "contract-check", "A-ROUTES", 510, 520, "fail", "y"
        )
        slot.stage_cause(routes, "startup-timeout")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["cause"], "functional-test-failure")
        self.assertEqual(record["secondary_causes"], [])

    def test_stage_failure_cause_format_is_closed(self):
        bad_rows = {
            "extra field": lambda row: {**row, "note": "x"},
            "missing field": lambda row: {
                k: v for k, v in row.items() if k != "schema"
            },
            "wrong schema": lambda row: {
                **row,
                "schema": "is542.stage-failure-cause.v2",
            },
            "unknown interval": lambda row: {**row, "interval_id": "S2-nope-9"},
            "cause for other stage": lambda row: {
                **row,
                "cause_code": "startup-failure",
            },
            "unknown cause": lambda row: {**row, "cause_code": "build-weird"},
        }
        for name, change in bad_rows.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                interval = slot.s2("fail", text="tsc error")
                slot.append(
                    sr.STAGE_CAUSES,
                    change(
                        {
                            "schema": sd.STAGE_CAUSE_SCHEMA,
                            "slot_id": slot.slot_id,
                            "interval_id": interval,
                            "cause_code": "build-nonzero-exit",
                        }
                    ),
                )
                slot.execution()
                with self.assertRaises(sr.RecordError):
                    self.register(slot)

    def test_stage_failure_cause_on_passing_interval_is_refused(self):
        slot = Slot(self.root)
        interval = slot.s2()
        slot.stage_cause(interval, "build-timeout")
        slot.s3([("A-01", "pass")])
        slot.execution()
        with self.assertRaisesRegex(sr.RecordError, "passing"):
            self.register(slot)

    def test_violation_cause_mapping_follows_section_11_1(self):
        cases = {
            "wrong-prompt": "wrong-prompt",
            "wrong-stack": "wrong-stack",
            "generation-scope-broken": "generation-scope-broken",
            "contamination": "contamination",
            "forbidden-edit": "forbidden-edit",
            "substitute-backend": "substitute-backend",
            "isolation-broken": "isolation-broken",
            "model-mismatch": "model-mismatch",
        }
        for code, expected in cases.items():
            with self.subTest(code):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.violation("confirmed", code, t(150))
                self.assertEqual(self.register(slot)["cause"], expected)
        self.tearDown()
        self.setUp()
        # G4: #8 aligned its enum to section 11.1; values outside it are refused.
        for code in ("other-protocol-violation", "credential-injection"):
            with self.subTest(code):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.violation("confirmed", code, t(150))
                with self.assertRaisesRegex(
                    sr.RecordError, "outside protocol-violation"
                ):
                    self.register(slot)

    def test_stale_classification_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        dc.classify(self.root, slot.slot_id)
        a = slot.interval("S3", dc.S3_STEP, "A-03", 470, 480, "pass")
        slot.blocked(a, "S3", "x.supabase.co", test_id="A-03")
        with self.assertRaisesRegex(sr.RecordError, r"stale \(services\)"):
            sd.compute(self.root, slot.slot_id, HV)


class ClassifierExclusionTests(Base):
    def classify_failed_s3(self, **blocked):
        slot = Slot(self.root)
        slot.s2()
        (a01,) = slot.s3([("A-01", "fail", "x")])
        slot.blocked(
            a01, "S3", blocked.pop("host", "q.supabase.co"), test_id="A-01", **blocked
        )
        slot.execution()
        return slot, dc.classify(self.root, slot.slot_id)

    def test_excluded_tool_host_is_recorded_not_counted(self):
        slot = Slot(self.root)
        s2 = slot.s2("fail", text="tsc error", cause="build-nonzero-exit")
        slot.blocked(s2, "S2", "telemetry.nextjs.org", request_type="server-process")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "build-failure")
        classification = json.loads((slot.dir / sr.CLASSIFICATION).read_text())
        self.assertEqual(classification["services"], [])
        self.assertEqual(classification["excluded_host_lines"], [1])

    def test_not_counted_request_types(self):
        for request_type in sorted(dc.NOT_COUNTED_TYPES):
            with self.subTest(request_type=request_type):
                self.tearDown()
                self.setUp()
                _, result = self.classify_failed_s3(request_type=request_type)
                self.assertEqual(result["services"], [])

    def test_counted_request_types(self):
        for request_type in sorted(dc.COUNTED_TYPES - {"server-process"}):
            with self.subTest(request_type=request_type):
                self.tearDown()
                self.setUp()
                _, result = self.classify_failed_s3(request_type=request_type)
                self.assertTrue(result["services"][0]["required"])

    def test_harness_initiated_request_is_not_counted(self):
        _, result = self.classify_failed_s3(initiator="harness")
        self.assertEqual(result["services"], [])

    def test_blocked_attempt_in_a_passing_interval_is_entry_with_required_false(self):
        slot = Slot(self.root)
        slot.s2()
        a01, a02 = slot.s3([("A-01", "pass"), ("A-02", "fail", "x")])
        slot.blocked(a01, "S3", "z.supabase.co", test_id="A-01")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        deps = json.loads((slot.dir / sr.PROVENANCE).read_text())[
            "external_dependencies"
        ]
        self.assertEqual(
            [(d["service_id"], d["required"]) for d in deps], [("supabase", False)]
        )

    def test_control_stage_is_excluded(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "x")])
        slot.execution()
        control = slot.interval(
            "control", "control", "XS-1", 700, 710, "fail", "supabaseUrl is required"
        )
        slot.blocked(control, "control", "c.supabase.co", test_id="XS-1")
        result = dc.classify(self.root, slot.slot_id)
        self.assertEqual(result["services"], [])

    def test_diagnostic_route_check_is_excluded(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "x")])
        routes = slot.interval(
            "S3",
            "contract-check",
            "A-ROUTES",
            510,
            520,
            "fail",
            "supabaseKey is required",
        )
        slot.blocked(routes, "S3", "d.supabase.co", test_id="A-ROUTES")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        self.assertEqual(
            json.loads((slot.dir / sr.CLASSIFICATION).read_text())["services"], []
        )

    def test_s3_stage_level_interval_is_not_classifier_input_g5(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")], stage_outcome="pass")
        stage = slot.interval(
            "S3", "stage", None, 450, 460, "fail", "supabaseUrl is required"
        )
        slot.blocked(stage, "S3", "s.supabase.co", test_id="A-01")
        slot.execution()
        result = dc.classify(self.root, slot.slot_id)
        self.assertEqual(result["services"], [])

    def test_diagnostic_only_interval_is_excluded(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "x")])
        partial = slot.interval(
            "S3",
            dc.S3_STEP,
            "A-02",
            505,
            509,
            "fail",
            "supabaseUrl is required",
            diagnostic_only=True,
        )
        slot.blocked(partial, "S3", "e.supabase.co", test_id="A-02")
        slot.execution()
        self.assertEqual(self.register(slot)["disposition"], "functional-failure")

    def test_line_pointing_to_unknown_interval_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        slot.blocked("S3-nope-1", "S3", "e.supabase.co", test_id="A-01")
        with self.assertRaises(sr.RecordError):
            dc.classify(self.root, slot.slot_id)


class LedgerTests(Base):
    def registered(self, slot_id="CAL-FAKE-1"):
        slot = Slot(self.root, slot_id=slot_id)
        slot.passing()
        self.register(slot)
        return slot

    def ledger_lines(self):
        return ledger.ledger_path(self.root).read_bytes().split(b"\n")[:-1]

    def write_lines(self, lines):
        ledger.ledger_path(self.root).write_bytes(
            b"".join(line + b"\n" for line in lines)
        )

    def test_register_and_verify(self):
        slot = self.registered()
        record = ledger.verify_slot_disposition(self.root, slot.slot_id)
        self.assertEqual(record["disposition"], "qualified")
        entry = json.loads(self.ledger_lines()[0])
        self.assertEqual(tuple(sorted(entry)), tuple(sorted(ledger.FIELDS)))
        self.assertEqual(entry["prev_line_sha256"], ledger.GENESIS)
        self.assertEqual(
            entry["record_path"], f"{sr.SLOTS_DIR}/{slot.slot_id}/disposition.json"
        )

    def test_chain_links_lines(self):
        self.registered("CAL-FAKE-1")
        self.registered("CAL-FAKE-2")
        first, second = self.ledger_lines()
        self.assertEqual(
            json.loads(second)["prev_line_sha256"], hashlib.sha256(first).hexdigest()
        )
        ledger.verify_slot_disposition(self.root, "CAL-FAKE-2")

    def test_start_refused_when_disposition_record_differs(self):
        slot = self.registered()
        record = json.loads((slot.dir / sr.DISPOSITION).read_text())
        record["disposition"] = "functional-failure"
        (slot.dir / sr.DISPOSITION).write_text(json.dumps(record))
        with self.assertRaises(ledger.DispositionMismatch):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_start_refused_for_unregistered_slot(self):
        Slot(self.root).passing()
        with self.assertRaises(ledger.SlotNotRegistered):
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-1")

    def test_tampered_line_detected(self):
        self.registered("CAL-FAKE-1")
        self.registered("CAL-FAKE-2")
        first, second = self.ledger_lines()
        self.write_lines([first.replace(b'"ts_utc":"2', b'"ts_utc":"1'), second])
        with self.assertRaisesRegex(ledger.LedgerError, "chain"):
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-1")

    def test_tampered_last_line_record_hash_detected(self):
        self.registered()
        entry = json.loads(self.ledger_lines()[0])
        entry["record_sha256"] = "e" * 64
        self.write_lines([ledger.canonical(entry).encode()])
        with self.assertRaises(ledger.LedgerError):
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-1")

    def test_tampered_record_hash_detected(self):
        self.registered("CAL-FAKE-1")
        self.registered("CAL-FAKE-2")
        first, second = self.ledger_lines()
        entry = json.loads(first)
        entry["record_sha256"] = "f" * 64
        self.write_lines([ledger.canonical(entry).encode(), second])
        with self.assertRaisesRegex(ledger.LedgerError, "chain"):
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-2")

    def test_non_canonical_edit_detected(self):
        self.registered()
        line = self.ledger_lines()[0]
        self.write_lines([line.replace(b",", b", ", 1)])
        with self.assertRaisesRegex(ledger.LedgerError, "canonical"):
            ledger.read_chain(self.root)

    def test_deleted_line_breaks_chain(self):
        for n in (1, 2, 3):
            self.registered(f"CAL-FAKE-{n}")
        lines = self.ledger_lines()
        self.write_lines([lines[0], lines[2]])
        with self.assertRaisesRegex(ledger.LedgerError, "seq|chain"):
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-1")

    def test_reordered_lines_break_chain(self):
        for n in (1, 2):
            self.registered(f"CAL-FAKE-{n}")
        first, second = self.ledger_lines()
        self.write_lines([second, first])
        with self.assertRaises(ledger.LedgerError):
            ledger.read_chain(self.root)

    def test_truncated_ledger_detected(self):
        self.registered()
        path = ledger.ledger_path(self.root)
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ledger.LedgerError, "truncated"):
            ledger.read_chain(self.root)

    def test_changed_stage_record_refuses_start(self):
        slot = self.registered()
        path = slot.dir / sr.INTERVALS
        path.write_text(path.read_text().replace('"pass"', '"fail"', 1))
        with self.assertRaisesRegex(ledger.DispositionMismatch, "changed"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_appended_control_lines_do_not_refuse_start(self):
        slot = self.registered()
        control = slot.interval("control", "control", "XS-1", 700, 710, "pass")
        slot.blocked(control, "control", "c.supabase.co", test_id="XS-1")
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_second_registration_needs_invalidation(self):
        slot = self.registered()
        with self.assertRaisesRegex(ledger.LedgerError, "already registered"):
            self.register(slot)

    def test_invalidation_then_remeasure_adds_new_line_keeps_old(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "error", "HARNESS_ERROR bridge died")])
        slot.execution()
        first = self.register(slot)
        self.assertEqual(first["cause"], "stage-observation-invalid")
        log = slot.dir / "harness-error.log"
        log.write_text("bridge crashed: HarnessError\n")
        before = (slot.dir / sr.PROVENANCE).read_bytes()
        ledger.append_invalidation(self.root, slot.slot_id, [log], "bridge crash")
        with self.assertRaises(ledger.SlotNotRegistered):
            ledger.verify_slot_disposition(self.root, slot.slot_id)
        kept = slot.dir / "provenance.set-aside.invalidated-1.json"
        self.assertEqual(kept.read_bytes(), before)
        self.assertFalse((slot.dir / sr.PROVENANCE).exists())
        invalidation = json.loads(
            (slot.dir / ledger.INVALIDATIONS_DIR / "invalidates-1.json").read_text()
        )
        self.assertEqual(invalidation["provenance_set_aside"], kept.name)
        rows = prov.read_inventory(slot.dir / prov.INVENTORY_NAME, slot.slot_id)
        self.assertEqual(
            [(r["status"], r["reason"]) for r in rows],
            [("valid", None), ("set-aside", "invalidated:invalidated-1")],
        )
        # Remeasure: new records replace the invalid stage observation, and the
        # provenance step writes a new record with its inventory line.
        for name in (sr.INTERVALS, sr.STAGE_EXECUTION):
            (slot.dir / name).unlink()
        slot.stages = []
        slot.passing()
        slot.write(sr.PROVENANCE, provenance(slot.slot_id))
        prov._append(slot.dir, prov._line(slot.slot_id, "valid", None, 1))
        second = self.register(slot)
        self.assertEqual(second["disposition"], "qualified")
        types = [json.loads(line)["entry_type"] for line in self.ledger_lines()]
        self.assertEqual(types, ["disposition", "invalidated", "disposition"])
        ledger.verify_slot_disposition(self.root, slot.slot_id)
        old = json.loads(self.ledger_lines()[0])
        self.assertTrue(
            (slot.dir / ledger.HISTORY_DIR / f"{old['record_sha256']}.json").exists()
        )

    def test_no_recomputation_after_control_start(self):
        slot = self.registered()
        slot.interval("control", "control", "XS-1", 700, 710, "pass")
        log = slot.dir / "harness-error.log"
        log.write_text("x\n")
        with self.assertRaisesRegex(ledger.LedgerError, "control testing started"):
            ledger.append_invalidation(self.root, slot.slot_id, [log])

    def test_registration_refused_after_control_start(self):
        slot = Slot(self.root)
        slot.passing()
        slot.interval("control", "control", "XS-1", 700, 710, "pass")
        with self.assertRaisesRegex(ledger.LedgerError, "control testing started"):
            self.register(slot)

    def test_later_protocol_excluded_line(self):
        slot = self.registered()
        slot.interval("control", "control", "XS-1", 700, 710, "pass")
        basis = slot.dir / "submitted-bytes.sha256"
        basis.write_text("deadbeef\n")
        ledger.append_protocol_exclusion(
            self.root, slot.slot_id, "wrong-prompt", t(800), [basis], "lead"
        )
        with self.assertRaises(ledger.SlotProtocolExcluded):
            ledger.verify_slot_disposition(self.root, slot.slot_id)
        record = json.loads(
            (slot.dir / ledger.EXCLUSIONS_DIR / "exclusion-1.json").read_text()
        )
        self.assertTrue(record["after_control_start"])
        # The original disposition line and record are unchanged.
        self.assertEqual(
            json.loads(self.ledger_lines()[0])["entry_type"], "disposition"
        )
        with self.assertRaises(ledger.LedgerError):
            ledger.append_protocol_exclusion(
                self.root, slot.slot_id, "qualified", t(800), [basis], "lead"
            )

    def test_tampered_exclusion_record_detected(self):
        slot = self.registered()
        basis = slot.dir / "submitted-bytes.sha256"
        basis.write_text("deadbeef\n")
        ledger.append_protocol_exclusion(
            self.root, slot.slot_id, "wrong-prompt", t(800), [basis], "lead"
        )
        path = slot.dir / ledger.EXCLUSIONS_DIR / "exclusion-1.json"
        path.write_text(path.read_text().replace("wrong-prompt", "wrong-stack"))
        with self.assertRaisesRegex(ledger.LedgerError, "record_sha256"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_x2_label_is_annotation_only(self):
        labelled = Slot(self.root, slot_id="CAL-FAKE-L", reasons=["interrupted"])
        plain = Slot(self.root, slot_id="CAL-FAKE-P", reasons=["interrupted"])
        for slot in (labelled, plain):
            slot.violation("confirmed", "generation-scope-broken", t(50))
        a = self.register(labelled, x2_label="suspected false trigger")
        b = self.register(plain)
        keys = (
            "disposition",
            "cause",
            "secondary_causes",
            "dropout_stage",
            "unexecuted_stages",
            "control_tests",
        )
        self.assertEqual({k: a[k] for k in keys}, {k: b[k] for k in keys})
        self.assertEqual(
            json.loads(self.ledger_lines()[0])["x2_label"], "suspected false trigger"
        )
        with self.assertRaises(ledger.ControlTestsNotRun):  # X-2 slot: no control test
            ledger.verify_slot_disposition(self.root, "CAL-FAKE-L")
        with self.assertRaises(ledger.LedgerError):
            ledger.append_disposition(self.root, "CAL-FAKE-X", x2_label="true")

    def test_cli_verify_refuses_with_exit_2(self):
        slot = self.registered()
        (slot.dir / sr.DISPOSITION).write_text("{}\n")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "scripts.slot_disposition",
                "verify",
                "--evidence-root",
                str(self.root),
                "--slot",
                slot.slot_id,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=os.environ.copy(),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("DispositionMismatch", result.stderr)


class RemeasureSameSourceTests(Base):
    """Internal."""

    def invalidated(self, slot_id="CAL-FAKE-1"):
        slot = Slot(self.root, slot_id=slot_id)
        slot.passing()
        self.register(slot)
        self.invalidate(slot)
        return slot

    def invalidate(self, slot):
        log = slot.dir / "harness-error.log"
        log.write_text("bridge crashed: HarnessError\n")
        ledger.append_invalidation(self.root, slot.slot_id, [log], "bridge crash")
        # The remeasurement's provenance step writes a new record.
        slot.write(sr.PROVENANCE, provenance(slot.slot_id))
        prov._append(slot.dir, prov._line(slot.slot_id, "valid", None, 1))

    def lines(self):
        return ledger.ledger_path(self.root).read_bytes().split(b"\n")[:-1]

    @staticmethod
    def drop_stages(slot):
        # A source.tar failure ends the slot at S1: no S2/S3 records.
        for name in (sr.INTERVALS, sr.STAGE_EXECUTION):
            (slot.dir / name).unlink(missing_ok=True)

    def slot_files(self, slot):
        return {
            p.relative_to(slot.dir).as_posix(): p.read_bytes()
            for p in sorted(slot.dir.rglob("*"))
            if p.is_file()
        }

    def assert_refused(self, slot, pattern):
        before = self.lines()
        files = self.slot_files(slot)
        with self.assertRaisesRegex(ledger.LedgerError, pattern):
            self.register(slot)
        self.assertEqual(self.lines(), before)
        # Review M2/M3: nothing archived, and the files prepare() wrote
        # (disposition.json, dependency-classification.json, provenance.json)
        # are back as they were; the slot folder is unchanged.
        self.assertEqual(self.slot_files(slot), files)
        # verify never trusts the refused attempt: no valid line, so it refuses
        # (a broken history copy is refused even earlier).
        with self.assertRaises(ledger.LedgerError):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_same_three_inputs_register(self):
        slot = self.invalidated()
        self.assertEqual(self.register(slot)["disposition"], "qualified")
        ledger.verify_slot_disposition(self.root, slot.slot_id)
        self.assertEqual(len(self.lines()), 3)

    def test_other_run_json_refused(self):
        slot = self.invalidated()
        record = json.loads((slot.dir / sr.RUN_RECORD).read_text())
        (slot.dir / sr.RUN_RECORD).write_text(json.dumps(record) + "\n")
        self.assert_refused(slot, "differs: run.json$")

    def test_other_source_tar_refused(self):
        slot = self.invalidated()
        (slot.dir / "source.tar").write_bytes(
            source_tar_bytes((("src/x.js", b"changed\n"),))
        )
        self.drop_stages(slot)
        self.assert_refused(slot, "differs: source.tar$")

    def test_other_claim_json_refused(self):
        slot = self.invalidated()
        claim = json.loads((slot.dir / sr.CLAIM_RECORD).read_text())
        (slot.dir / sr.CLAIM_RECORD).write_text(json.dumps(claim) + "\n")
        self.assert_refused(slot, "differs: claim.json$")

    def test_present_then_absent_refused(self):
        slot = self.invalidated()
        (slot.dir / "source.tar").unlink()
        self.drop_stages(slot)
        self.assert_refused(slot, "differs: source.tar$")

    def test_absent_then_present_refused(self):
        slot = Slot(self.root)
        tar = (slot.dir / "source.tar").read_bytes()
        (slot.dir / "source.tar").unlink()
        first = self.register(slot)
        self.assertEqual(first["cause"], "snapshot-hash-failure")
        self.invalidate(slot)
        (slot.dir / "source.tar").write_bytes(tar)
        slot.passing()
        self.assert_refused(slot, "differs: source.tar$")

    def test_absent_in_both_registers(self):
        slot = Slot(self.root)
        (slot.dir / "source.tar").unlink()
        self.register(slot)
        self.invalidate(slot)
        self.assertEqual(self.register(slot)["cause"], "snapshot-hash-failure")

    def test_missing_history_copy_refused(self):
        slot = self.invalidated()
        old = json.loads(self.lines()[0])["record_sha256"]
        (slot.dir / ledger.HISTORY_DIR / f"{old}.json").unlink()
        self.assert_refused(slot, "missing or unreadable")

    def test_altered_history_copy_refused(self):
        slot = self.invalidated()
        old = json.loads(self.lines()[0])["record_sha256"]
        (slot.dir / ledger.HISTORY_DIR / f"{old}.json").write_text("{not json")
        self.assert_refused(slot, "missing or unreadable")

    def test_history_copy_with_other_hash_refused(self):
        # Review M1: valid JSON, but not the bytes the invalidation names.
        slot = self.invalidated()
        old = json.loads(self.lines()[0])["record_sha256"]
        copy = slot.dir / ledger.HISTORY_DIR / f"{old}.json"
        record = json.loads(copy.read_text())
        copy.write_text(json.dumps(record) + "\n")
        self.assert_refused(slot, "missing or unreadable")

    def test_refused_remeasure_restores_prepare_writes(self):
        # Review M3: the slot's files equal those before the refused attempt.
        slot = self.invalidated()
        for name in (sr.DISPOSITION, sr.CLASSIFICATION, sr.PROVENANCE):
            self.assertTrue((slot.dir / name).exists(), name)
        record = json.loads((slot.dir / sr.RUN_RECORD).read_text())
        (slot.dir / sr.RUN_RECORD).write_text(json.dumps(record) + "\n")
        self.assert_refused(slot, "differs: run.json$")

    def test_direct_call_with_non_json_record_is_ledger_error(self):
        # Review M4: a direct call (no prepare) gets a LedgerError.
        slot = self.invalidated()
        (slot.dir / sr.DISPOSITION).write_text("{not json")
        before = self.lines()
        with self.assertRaisesRegex(ledger.LedgerError, "not JSON"):
            ledger.append_disposition(self.root, slot.slot_id)
        self.assertEqual(self.lines(), before)

    def twice_invalidated(self):
        """Hand-built ledger (review B2): the one-invalidation cap means the API
        cannot make it. seq 1 disposition (run.json v1), seq 2 invalidates 1,
        seq 3 disposition with run.json v2 (written with the same-source check
        patched out, like a ledger from before the rule), seq 4 invalidates 3
        (record written by hand, as append_invalidation would without the cap).
        """
        slot = self.invalidated()
        record = json.loads((slot.dir / sr.RUN_RECORD).read_text())
        (slot.dir / sr.RUN_RECORD).write_text(json.dumps(record) + "\n")
        with mock.patch.object(ledger, "_check_remeasure_inputs"):
            self.register(slot)
        third = json.loads(self.lines()[2])
        path = slot.dir / ledger.INVALIDATIONS_DIR / "invalidates-3.json"
        path.write_text(
            json.dumps(
                {
                    "schema": ledger.INVALIDATION_SCHEMA,
                    "slot_id": slot.slot_id,
                    "invalidates_seq": 3,
                    "provenance_set_aside": None,
                    "invalidates_record_sha256": third["record_sha256"],
                    "reason": "harness-error-before-control-test",
                    "harness_error_logs": [],
                    "note": "fixture",
                    "recorded_at_utc": sr.utc_now(),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        )
        with ledger._locked(self.root) as descriptor:
            ledger._append_locked(
                descriptor, self.root, "invalidated", slot.slot_id, path
            )
        types = [json.loads(line)["entry_type"] for line in self.lines()]
        self.assertEqual(types, ["disposition", "invalidated"] * 2)
        return slot, record

    def test_after_two_invalidations_latest_target_is_compared(self):
        # run.json v2 equals seq 3 (the latest invalidation's target), not seq 1.
        slot, _ = self.twice_invalidated()
        self.register(slot)
        self.assertEqual(len(self.lines()), 5)
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_after_two_invalidations_first_target_is_not_used(self):
        # run.json v1 equals seq 1 only: refused, the latest target is seq 3.
        slot, record = self.twice_invalidated()
        (slot.dir / sr.RUN_RECORD).write_text(json.dumps(record, indent=2) + "\n")
        self.assert_refused(slot, "differs: run.json$")

    def test_second_invalidation_refused(self):
        slot = self.invalidated()
        self.register(slot)
        log = slot.dir / "harness-error-2.log"
        log.write_text("again\n")
        before = self.lines()
        provenance_before = (slot.dir / sr.PROVENANCE).read_bytes()
        with self.assertRaisesRegex(
            ledger.LedgerError, "already invalidated once.*separate decision"
        ):
            ledger.append_invalidation(self.root, slot.slot_id, [log])
        self.assertEqual(self.lines(), before)
        self.assertEqual((slot.dir / sr.PROVENANCE).read_bytes(), provenance_before)
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_cal_shaped_ledger_verifies(self):
        # The CAL state: 5 dispositions, 5 invalidations, 5 re-registrations.
        slots = [Slot(self.root, slot_id=f"CAL-FAKE-{n}") for n in range(1, 6)]
        for slot in slots:
            slot.passing()
            self.register(slot)
        for slot in slots:
            self.invalidate(slot)
        for slot in slots:
            self.register(slot)
        types = [json.loads(line)["entry_type"] for line in self.lines()]
        self.assertEqual(
            types, ["disposition"] * 5 + ["invalidated"] * 5 + ["disposition"] * 5
        )
        for slot in slots:
            ledger.verify_slot_disposition(self.root, slot.slot_id)


class PriorAttemptTests(Base):
    """
    ranges are classifier and disposition input; earlier attempts stay in the
    append-only files but are not input."""

    def prior_failed_install(self, slot):
        # Earlier attempt: S2 install fails; the artifact hits a blocked host.
        install = slot.interval(
            "S2", "install", None, 200, 250, "fail", "npm ERR! c.supabase.co failed"
        )
        slot.blocked(install, "S2", "c.supabase.co", request_type="server-process")
        slot.stage_cause(install, "build-nonzero-exit")
        slot.interval("S2", "stage", None, 200, 300, "fail")
        slot.stages.append(
            {"stage": "S2", "start_utc": t(200), "end_utc": t(300), "outcome": "fail"}
        )
        return install

    @staticmethod
    def clean_remeasure(slot):
        slot.stages = []
        slot.s2(start=1000, end=1100)
        slot.s3([("A-01", "pass"), ("A-02", "pass")], start=1200, end=1300)
        slot.execution()

    def classification(self, slot):
        return json.loads((slot.dir / sr.CLASSIFICATION).read_text())

    def assert_clean(self, record, slot):
        self.assertEqual(record["disposition"], "qualified")
        self.assertIsNone(record["cause"])
        self.assertEqual(record["secondary_causes"], [])
        self.assertEqual(self.classification(slot)["services"], [])

    def test_prior_failed_install_after_invalidation_is_qualified(self):
        slot = Slot(self.root)
        self.prior_failed_install(slot)
        slot.execution()
        first = self.register(slot)
        self.assertEqual(first["disposition"], "prohibited-dependency")
        log = slot.dir / "harness-error.log"
        log.write_text("HarnessError: install proxy crashed\n")
        ledger.append_invalidation(self.root, slot.slot_id, [log], "prior attempt")
        slot.write(sr.PROVENANCE, provenance(slot.slot_id))
        prov._append(slot.dir, prov._line(slot.slot_id, "valid", None, 1))
        self.clean_remeasure(slot)
        self.assert_clean(self.register(slot), slot)
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_prior_failed_install_before_registration_is_qualified(self):
        slot = Slot(self.root)
        self.prior_failed_install(slot)
        self.clean_remeasure(slot)
        self.assert_clean(self.register(slot), slot)

    def test_prior_build_timeout_is_not_a_cause_of_the_remeasured_failure(self):
        slot = Slot(self.root)
        prior = slot.interval("S2", "build", None, 200, 250, "fail", "timed out")
        slot.stage_cause(prior, "build-timeout")
        slot.interval("S2", "stage", None, 200, 300, "fail")
        slot.s2(outcome="fail", text="exit 1", start=1000, end=1100)
        build = slot.interval("S2", "build", None, 1010, 1090, "fail", "exit 1")
        slot.stage_cause(build, "build-nonzero-exit")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "build-failure")
        self.assertEqual(record["cause"], "build-nonzero-exit")
        self.assertEqual(record["secondary_causes"], [])

    def test_blocked_attempt_in_the_remeasured_failure_is_still_required(self):
        slot = Slot(self.root)
        self.prior_failed_install(slot)
        slot.stages = []
        slot.s2(outcome="fail", text="exit 1", start=1000, end=1100)
        install = slot.interval(
            "S2", "install", None, 1010, 1050, "fail", "npm ERR! d.supabase.co"
        )
        slot.blocked(install, "S2", "d.supabase.co", request_type="server-process")
        slot.stage_cause(install, "build-nonzero-exit")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "prohibited-dependency")
        self.assertEqual(record["cause"], "required-external-a")
        [service] = self.classification(slot)["services"]
        self.assertEqual(service["service_id"], "supabase")
        self.assertEqual(service["basis_refs"]["interval_ids"], [install])

    def test_intervals_without_stage_execution_are_refused(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        with self.assertRaisesRegex(
            sr.RecordError, "interval without stage-execution.json"
        ):
            dc.classify(self.root, slot.slot_id)
        with self.assertRaisesRegex(
            sr.RecordError, "interval without stage-execution.json"
        ):
            self.register(slot)

    def test_real_executor_step_intervals_are_all_inside_the_stage_range(self):
        # Records written by the real StageExecutor and EvidenceLog (the
        # writer the adapter and functional harness use), not hand-set times.
        from scripts import functional_egress as egress
        from scripts import functional_stages as stages

        slot = Slot(self.root)
        steps = []

        def step(log, stage, step_id, test_id, outcome="pass"):
            interval_id = log.new_interval_id(stage, test_id or step_id)
            start = egress.utc_now()
            log.interval(
                interval_id=interval_id,
                stage=stage,
                step_id=step_id,
                test_id=test_id,
                start_utc=start,
                end_utc=egress.utc_now(),
                outcome=outcome,
                error_text=outcome,
            )
            steps.append(interval_id)

        executor = stages.StageExecutor(
            slot.dir, slot.slot_id, {}, lambda point: (True, "canary-denied")
        )

        def s2(abort):
            step(executor.log, "S2", "install", None)
            step(executor.log, "S2", "build", None)
            return "pass"

        def s3(abort):
            step(executor.log, "S3", dc.STARTUP_STEP, "startup")
            step(executor.log, "S3", dc.S3_STEP, "A-01")
            step(executor.log, "S3", dc.S3_STEP, "A-02", "fail")
            return "fail"

        executor.stages = {"S2": s2, "S3": s3}
        summary = executor.execute()
        self.assertEqual([s["stage"] for s in summary["executed_stages"]], ["S2", "S3"])
        execution = json.loads((slot.dir / sr.STAGE_EXECUTION).read_text())
        intervals = sr.read_jsonl(slot.dir / sr.INTERVALS)
        chosen, seen = dc.input_intervals(intervals, execution)
        # Every step interval, and the S2 whole-stage interval, is input; only
        # the S3 whole-stage interval is left out (step-kind rule, G5).
        stage_ids = [
            row["interval_id"]
            for _, row in intervals
            if row["step_id"] == stages.STAGE_STEP
        ]
        self.assertEqual(len(stage_ids), 2)
        self.assertEqual(set(seen), set(steps) | set(stage_ids))
        self.assertEqual(set(chosen), set(steps) | {stage_ids[0]})
        for _, row in intervals:
            [window] = [
                s for s in execution["executed_stages"] if s["stage"] == row["stage"]
            ]
            self.assertTrue(dc._within(row, window), row["interval_id"])


class S1DerivationTests(Base):
    """Internal."""

    def attested(self, reason, evidence=True, **overrides):
        """An operator-attestation slot with its evidence file copied in."""
        record = run_record("CAL-FAKE-1", [reason], "operator-attestation", **overrides)
        slot = Slot(self.root, tar=None, run=record)
        if evidence:
            (slot.dir / "attestation-evidence").mkdir()
            (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
        return slot

    def assert_s1(self, record, cause, secondary=()):
        self.assertEqual(record["disposition"], "missing-observation")
        self.assertEqual(record["cause"], cause)
        self.assertEqual(record["secondary_causes"], list(secondary))
        self.assertEqual(record["dropout_stage"], "S1")
        self.assertEqual(record["unexecuted_stages"], ["S2", "S3"])
        self.assertEqual(record["control_tests"], "skip")

    def test_runner_reason_mapping(self):
        cases = [
            (["nonzero-exit"], "local-cli", {}, "submission-aborted"),
            (["cli-reported-error"], "local-cli", {}, "submission-aborted"),
            (["interrupted"], "local-cli", {}, "submission-aborted"),
            (["timeout"], "local-cli", {"exit_code": None}, "generation-timeout"),
            (["time-limit-exceeded"], "web-builder-export", {}, "generation-timeout"),
        ]
        for reasons, mode, overrides, cause in cases:
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons, mode=mode, **overrides)
                record = self.register(slot)
                self.assert_s1(record, cause)
                self.assertEqual(record["s1_runner_reasons"], reasons)

    def test_two_reasons_to_one_code_are_written_once(self):
        slot = Slot(self.root, reasons=["nonzero-exit", "cli-reported-error"])
        record = self.register(slot)
        self.assert_s1(record, "submission-aborted")
        self.assertEqual(
            record["s1_runner_reasons"], ["nonzero-exit", "cli-reported-error"]
        )

    def test_runner_exception_branches(self):
        cases = [
            (
                "web-builder-export",
                {},
                ["runner-exception"],
                "snapshot-hash-failure",
                (),
            ),
            (
                "local-cli",
                {"exit_code": 0},
                ["runner-exception"],
                "snapshot-hash-failure",
                (),
            ),
            (
                "local-cli",
                {"exit_code": 1},
                ["runner-exception"],
                "snapshot-hash-failure",
                (),
            ),
            (
                "local-cli",
                {"exit_code": None},
                ["runner-exception"],
                "submission-ambiguous",
                (),
            ),
            (
                "local-cli",
                {"exit_code": None},
                ["timeout", "runner-exception"],
                "generation-timeout",
                ("snapshot-hash-failure",),
            ),
        ]
        for mode, overrides, reasons, cause, secondary in cases:
            with self.subTest(mode=mode, overrides=overrides, reasons=reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons, mode=mode, **overrides)
                self.assert_s1(self.register(slot), cause, secondary)

    def test_source_tar_hash_mismatch_is_snapshot_hash_failure(self):
        slot = Slot(self.root)
        (slot.dir / "source.tar").write_bytes(
            source_tar_bytes((("src/x.js", b"changed\n"),))
        )
        self.assert_s1(self.register(slot), "snapshot-hash-failure")

    def test_source_tar_missing_or_size_differs(self):
        slot = Slot(self.root)
        (slot.dir / "source.tar").unlink()
        self.assert_s1(self.register(slot), "snapshot-hash-failure")
        self.tearDown()
        self.setUp()
        tar = source_tar_bytes()
        record = run_record("CAL-FAKE-1", (), "local-cli", tar)
        record["source_tar"]["bytes"] += 1
        slot = Slot(self.root, run=record)
        self.assert_s1(self.register(slot), "snapshot-hash-failure")

    def test_null_source_tar_without_attestation(self):
        slot = Slot(self.root, reasons=["nonzero-exit"], tar=None)
        self.assert_s1(
            self.register(slot), "submission-aborted", ["snapshot-hash-failure"]
        )

    def test_tar_equal_to_scaffold_is_export_missing(self):
        tar = source_tar_bytes()
        scaffold = {
            "id": "react-vite-tailwind.v1",
            "tree_sha256": hashlib.sha256(tar).hexdigest(),
        }
        slot = Slot(self.root, scaffold=scaffold)
        self.assert_s1(self.register(slot), "export-missing")

    def test_scaffold_rule_applies_to_local_cli_only(self):
        slot = Slot(self.root, mode="web-builder-export")
        slot.passing()
        self.assertEqual(self.register(slot)["disposition"], "qualified")

    def test_tar_without_regular_file_is_export_missing(self):
        slot = Slot(self.root, mode="web-builder-export", tar=source_tar_bytes(()))
        self.assert_s1(self.register(slot), "export-missing")

    def test_folder_without_run_json_is_refused(self):
        # A claim without run.json, or an empty folder, is refused.
        for claim in (True, False):
            with self.subTest(claim=claim):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, run=False, claim=claim, with_provenance=False)
                with self.assertRaises(sr.RecordError):
                    self.register(slot)

    def test_schema_invalid_run_json_is_submission_ambiguous(self):
        for change in (
            lambda r: r.update(unexpected=1),
            lambda r: r.update(failure_reasons=["made-up"]),
            lambda r: r.update(timeout_seconds=900),
            lambda r: r.update(ended_at="2026-11-24T00:00:00Z"),
        ):
            with self.subTest(change=change):
                self.tearDown()
                self.setUp()
                record = run_record("CAL-FAKE-1", (), "local-cli", source_tar_bytes())
                change(record)
                slot = Slot(self.root, run=record)
                self.assert_s1(self.register(slot), "submission-ambiguous")

    def test_no_slot_folder_is_refused(self):
        with self.assertRaisesRegex(sr.RecordError, "not claimed"):
            sd.compute(self.root, "CAL-FAKE-9", HV)

    def test_attested_values_map_by_name(self):
        for reason in (
            "submission-not-started",
            "submission-aborted",
            "submission-ambiguous",
            "export-missing",
        ):
            with self.subTest(reason):
                self.tearDown()
                self.setUp()
                record = self.register(self.attested(reason))
                self.assert_s1(record, reason)  # no snapshot-hash-failure: attested
                self.assertTrue(record["s1_attested"])
                self.assertEqual(record["s1_runner_reasons"], [reason])
                evidence = [
                    i
                    for i in record["inputs"]
                    if i["path"].endswith("attestation-evidence/1.png")
                ]
                self.assertEqual(
                    evidence,
                    [
                        {
                            "path": f"{sr.SLOTS_DIR}/CAL-FAKE-1/attestation-evidence/1.png",
                            "sha256": EVIDENCE_SHA,
                            "bytes": len(EVIDENCE),
                        }
                    ],
                )

    def test_operator_mode_accepts_only_the_four_values(self):
        for reasons in (
            ["time-limit-exceeded"],
            ["nonzero-exit"],
            ["export-missing", "submission-aborted"],
        ):
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                record = run_record("CAL-FAKE-1", reasons, "operator-attestation")
                slot = Slot(self.root, tar=None, run=record)
                (slot.dir / "attestation-evidence").mkdir()
                (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
                self.assert_s1(self.register(slot), "submission-ambiguous")  # schema

    def test_runner_exception_in_operator_mode_is_refused(self):
        record = run_record("CAL-FAKE-1", ["runner-exception"], "operator-attestation")
        slot = Slot(self.root, tar=None, run=record)
        with self.assertRaisesRegex(sr.RecordError, "operator-attestation"):
            self.register(slot)
        with self.assertRaisesRegex(sr.RecordError, "operator-attestation"):
            sd.runner_exception_cause({"execution_mode": "operator-attestation"})

    def test_attested_values_outside_operator_mode_are_refused(self):
        for reason in (
            "submission-not-started",
            "submission-ambiguous",
            "export-missing",
        ):
            with self.subTest(reason):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=[reason])
                with self.assertRaisesRegex(
                    sr.RecordError, "outside an operator-attestation"
                ):
                    self.register(slot)

    def test_model_null_only_in_operator_mode(self):
        for mode in ("local-cli", "web-builder-export"):
            with self.subTest(mode):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, mode=mode, model=None)
                self.assert_s1(self.register(slot), "submission-ambiguous")
        self.tearDown()
        self.setUp()
        slot = self.attested(
            "export-missing",
            model={
                "pinnable": False,
                "value": "not pinnable",
                "mode": "default",
                "builder_version": "x",
                "generation_date": "2026-11-25",
            },
        )
        self.assert_s1(self.register(slot), "submission-ambiguous")

    def test_attestation_outside_operator_mode_is_invalid(self):
        attestation = run_record(
            "CAL-FAKE-1", ["export-missing"], "operator-attestation"
        )["attestation"]
        slot = Slot(self.root, mode="web-builder-export", attestation=attestation)
        self.assert_s1(self.register(slot), "submission-ambiguous")

    def test_attestation_needs_evidence(self):
        slot = self.attested(
            "export-missing",
            attestation={
                "attested_by": "op",
                "attested_at_utc": "2026-11-25T00:02:00Z",
                "evidence": [],
            },
        )
        self.assert_s1(self.register(slot), "submission-ambiguous")
        self.tearDown()
        self.setUp()
        bad_path = {
            "attested_by": "op",
            "attested_at_utc": "2026-11-25T00:02:00Z",
            "evidence": [{"path": "attestation/1.png", "sha256": EVIDENCE_SHA}],
        }
        slot = self.attested("export-missing", attestation=bad_path)
        self.assert_s1(self.register(slot), "submission-ambiguous")

    def test_attestation_evidence_hash_mismatch_is_refused(self):
        slot = self.attested("export-missing")
        (slot.dir / "attestation-evidence/1.png").write_bytes(b"other")
        with self.assertRaisesRegex(sr.RecordError, "evidence"):
            self.register(slot)

    def test_attestation_evidence_missing_is_refused(self):
        slot = self.attested("export-missing", evidence=False)
        with self.assertRaisesRegex(sr.RecordError, "evidence"):
            self.register(slot)

    def test_runner_safety_stop_during_generation(self):
        stop = {
            "trigger": "X-2",
            "confirmed_at": "2026-11-25T00:00:50Z",
            "evidence_path": "run.json",
            "stopped_generation": True,
        }
        slot = Slot(
            self.root,
            reasons=["generation-scope-broken", "submission-aborted"],
            safety_stop=stop,
            exit_code=None,
        )
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("protocol-excluded", "generation-scope-broken"),
        )
        self.assertEqual(record["secondary_causes"], ["submission-aborted"])
        self.assertEqual(record["dropout_stage"], "S1")

    def test_runner_safety_trigger_after_generation(self):
        stop = {
            "trigger": "X-2",
            "confirmed_at": "2026-11-25T00:05:00Z",
            "evidence_path": "run.json",
            "stopped_generation": False,
        }
        slot = Slot(self.root, reasons=["generation-scope-broken"], safety_stop=stop)
        record = self.register(slot)
        self.assertEqual(record["cause"], "generation-scope-broken")
        self.assertEqual(record["secondary_causes"], [])
        self.assertEqual(record["dropout_stage"], "S2")
        self.assertEqual(record["unexecuted_stages"], ["S2", "S3"])

    def test_failed_status_with_stage_records_is_refused(self):
        # (a) with stage-execution.json: the S1 check refuses.
        for reasons in (["model-mismatch"], ["nonzero-exit"]):
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons)
                slot.passing()  # S2 and S3 records with stage-execution.json
                with self.assertRaisesRegex(sr.RecordError, "status is failed"):
                    self.register(slot)

    def test_failed_status_with_intervals_only_is_refused_by_the_s1_check(self):
        # Compute's S1 check still refuses an S2 interval line with no
        # stage-execution.json (the classifier is not run).
        for reasons in (["model-mismatch"], ["nonzero-exit"]):
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons)
                slot.s2()
                with self.assertRaisesRegex(sr.RecordError, "status is failed"):
                    sd.compute(self.root, slot.slot_id, HV)

    def test_failed_status_with_intervals_but_no_execution_is_refused(self):
        # (b) an S2 interval line only, no stage-execution.json.
        for reasons in (["model-mismatch"], ["nonzero-exit"]):
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons)
                slot.s2()
                # The classifier's rule refuses first (intended difference).
                with self.assertRaisesRegex(
                    sr.RecordError, "interval without stage-execution.json"
                ):
                    self.register(slot)

    def test_runner_schema_lock_pins_branch_commit(self):
        lock = json.loads(sd.RUN_SCHEMA_LOCK.read_text())
        self.assertEqual(
            lock["source_commit"], "310a052a267af557a0f486207ad81fad1adb5dc3"
        )
        self.assertEqual(
            lock["source_repository_path"], "schemas/generation-run.v1.schema.json"
        )
        self.assertEqual(sr.sha256_file(sr.ROOT / lock["copy_path"]), lock["sha256"])

    def test_source_tar_is_an_input(self):
        slot = Slot(self.root)
        slot.passing()
        record = self.register(slot)
        self.assertIn(
            f"{sr.SLOTS_DIR}/{slot.slot_id}/source.tar",
            {i["path"] for i in record["inputs"]},
        )
        self.assertEqual(record["s1_runner_reasons"], [])

    def test_s1_failure_with_stage_records_is_refused(self):
        slot = Slot(self.root, reasons=["nonzero-exit"])
        slot.passing()
        with self.assertRaisesRegex(sr.RecordError, "must not run"):
            self.register(slot)


class StartupIntervalTests(Base):
    """Startup intervals are (a)/(b) input; stage is not."""

    def startup_slot(
        self,
        outcome="fail",
        text="Error: supabaseUrl is required.",
        cause="startup-failure",
    ):
        slot = Slot(self.root)
        slot.s2()
        startup = slot.interval(
            "S3", dc.STARTUP_STEP, "startup", 400, 410, outcome, text
        )
        if cause and outcome != "pass":
            slot.stage_cause(startup, cause)
        slot.stages.append(
            {
                "stage": "S3",
                "start_utc": t(400),
                "end_utc": t(420),
                "outcome": "fail" if outcome != "pass" else "pass",
            }
        )
        return slot, startup

    def test_startup_failure_with_blocked_egress_is_rule_a(self):
        slot, startup = self.startup_slot(text="server exited 1")
        slot.blocked(
            startup,
            "S3",
            "proj.supabase.co",
            request_type="server-process",
            test_id="startup",
        )
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("prohibited-dependency", "required-external-a"),
        )
        self.assertEqual(record["secondary_causes"], ["startup-failure"])

    def test_startup_failure_matching_pattern_is_rule_b(self):
        slot, _ = self.startup_slot()
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("prohibited-dependency", "required-external-b"),
        )
        self.assertEqual(record["secondary_causes"], ["startup-failure"])

    def test_startup_timeout_cause(self):
        slot, _ = self.startup_slot(text="no answer in 60 s", cause="startup-timeout")
        slot.execution()
        self.assertEqual(self.register(slot)["cause"], "startup-timeout")

    def test_stage_and_contract_check_egress_not_counted(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "fail", "x")])
        stage = slot.interval(
            "S3", "stage", None, 600, 610, "fail", "supabaseUrl is required"
        )
        slot.blocked(stage, "S3", "s.supabase.co", test_id="A-01")
        routes = slot.interval(
            "S3",
            "contract-check",
            "A-ROUTES",
            610,
            620,
            "fail",
            "supabaseKey is required",
        )
        slot.blocked(routes, "S3", "r.supabase.co", test_id="A-ROUTES")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        self.assertEqual(
            json.loads((slot.dir / sr.CLASSIFICATION).read_text())["services"], []
        )

    def test_passing_startup_warning_text_not_counted(self):
        slot = Slot(self.root)
        slot.s2()
        # Inside the S3 range (400-500): startup runs in the S3 stage function.
        startup = slot.interval("S3", dc.STARTUP_STEP, "startup", 401, 409, "pass")
        # A stray warning file for a passing interval is never read.
        folder = slot.dir / sr.ERROR_TEXTS
        folder.mkdir(exist_ok=True)
        warning = "warn: BLOB_READ_WRITE_TOKEN missing"
        (folder / f"{hashlib.sha256(warning.encode()).hexdigest()}.txt").write_text(
            warning
        )
        slot.blocked(
            startup,
            "S3",
            "w.supabase.co",
            request_type="server-process",
            test_id="startup",
        )
        slot.s3([("A-01", "fail", "x")])
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        deps = json.loads((slot.dir / sr.PROVENANCE).read_text())[
            "external_dependencies"
        ]
        self.assertEqual(
            [(d["service_id"], d["required"]) for d in deps], [("supabase", False)]
        )


class ReviewFixTests(Base):
    """Internal."""

    def test_f1_model_slots_refuse_control_start(self):
        for reasons, disposition in (
            (["model-mismatch"], "protocol-excluded"),
            (["model-missing"], "missing-observation"),
        ):
            with self.subTest(reasons):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, reasons=reasons)
                record = self.register(slot)
                self.assertEqual(
                    (record["disposition"], record["control_tests"]),
                    (disposition, "skip"),
                )
                with self.assertRaises(ledger.ControlTestsNotRun) as caught:
                    ledger.verify_slot_disposition(self.root, slot.slot_id)
                self.assertIsInstance(caught.exception, ledger.LedgerError)
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "scripts.slot_disposition",
                        "verify",
                        "--evidence-root",
                        str(self.root),
                        "--slot",
                        slot.slot_id,
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    env=os.environ.copy(),
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("ControlTestsNotRun", result.stderr)

    def test_f2_s2_failure_without_provenance_skips_control(self):
        slot = Slot(self.root, with_provenance=False)
        slot.s2("fail", text="tsc error", cause="build-nonzero-exit")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["cause"], "build-nonzero-exit")
        self.assertIn("provenance-missing", record["secondary_causes"])
        self.assertEqual(record["dropout_stage"], "S2")  # not S4
        self.assertEqual(record["control_tests"], "skip")

    def test_f3_absent_inputs_are_recorded(self):
        slot = Slot(self.root)
        slot.passing()
        record = self.register(slot)
        absent = {i["path"] for i in record["inputs"] if i.get("absent")}
        for name in (
            sr.VIOLATIONS,
            sr.ISOLATION_BREACH,
            sr.EGRESS_BLOCKED,
            sr.STAGE_CAUSES,
        ):
            self.assertIn(f"{sr.SLOTS_DIR}/{slot.slot_id}/{name}", absent)

    def test_f3a_absent_input_that_appears_refuses_start(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        slot.violation("confirmed", "contamination", t(900), source="ledger-note")
        with self.assertRaisesRegex(
            ledger.DispositionMismatch, "absent at registration"
        ):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_f3b_appended_non_control_line_refuses_start(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        slot.interval("S3", dc.S3_STEP, "A-09", 700, 710, "pass")
        with self.assertRaisesRegex(ledger.DispositionMismatch, "not stage control"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_f3c_absent_control_appended_input_with_control_lines_is_accepted(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        control = slot.interval("control", "control", "XS-1", 700, 710, "pass")
        slot.blocked(control, "control", "c.supabase.co", test_id="XS-1")
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_f3d_absent_control_appended_input_with_s3_line_refuses_start(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        slot.blocked("S3-A-01-tok-2", "S3", "late.supabase.co", test_id="A-01")
        with self.assertRaisesRegex(ledger.DispositionMismatch, "not stage control"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_f4_expected_head_anchor(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        head = hashlib.sha256(
            ledger.ledger_path(self.root).read_bytes().rstrip(b"\n")
        ).hexdigest()
        ledger.verify_slot_disposition(
            self.root, slot.slot_id, expected_head_sha256=head
        )
        with self.assertRaises(ledger.AnchorMismatch):
            ledger.verify_slot_disposition(
                self.root, slot.slot_id, expected_head_sha256="f" * 64
            )
        # Ledger deleted and the slot registered again: same chain shape, new line.
        ledger.ledger_path(self.root).unlink()
        self.register(slot)
        with self.assertRaises(ledger.AnchorMismatch):
            ledger.verify_slot_disposition(
                self.root, slot.slot_id, expected_head_sha256=head
            )

    def test_f6_two_valid_disposition_lines_are_refused(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        with ledger._locked(
            self.root
        ) as descriptor:  # forge a second line past the checks
            ledger._append_locked(
                descriptor,
                self.root,
                "disposition",
                slot.slot_id,
                slot.dir / sr.DISPOSITION,
            )
        with self.assertRaisesRegex(
            ledger.LedgerError, "more than one valid disposition"
        ):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_f6_concurrent_registration_writes_one_line(self):
        import threading

        slot = Slot(self.root)
        slot.passing()
        errors, barrier = [], threading.Barrier(4)

        def worker():
            barrier.wait()
            try:
                self.register(slot)
            except ledger.LedgerError as error:
                errors.append(error)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(ledger.read_chain(self.root)), 1)
        self.assertEqual(len(errors), 3)
        ledger.verify_slot_disposition(self.root, slot.slot_id)
        self.assertEqual(list(slot.dir.glob("*.tmp")), [])

    def test_f7_closed_values_are_enforced(self):
        cases = {
            "violation kind": lambda slot: slot.append(
                sr.VIOLATIONS,
                {
                    "schema": "is542.protocol-violation.v1",
                    "slot_id": slot.slot_id,
                    "kind": "maybe",
                    "cause_code": "contamination",
                    "source": "harness",
                    "ref": None,
                    "ts_utc": t(150),
                },
            ),
            "egress request_type": lambda slot: slot.blocked(
                "S3-A-01-tok-2",
                "S3",
                "x.supabase.co",
                request_type="beacon",
                test_id="A-01",
            ),
            "interval outcome": lambda slot: slot.append(
                sr.INTERVALS,
                {
                    "interval_id": "S3-x-9",
                    "slot_id": slot.slot_id,
                    "stage": "S3",
                    "step_id": dc.S3_STEP,
                    "test_id": "A-03",
                    "start_utc": t(501),
                    "end_utc": t(502),
                    "outcome": "skipped",
                    "error_text_sha256": "0" * 64,
                    "diagnostic_only": False,
                },
            ),
        }
        for name, spoil in cases.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.passing()
                spoil(slot)
                with self.assertRaisesRegex(sr.RecordError, "outside"):
                    self.register(slot)

    def test_f7_resolved_written_before_suspected_is_ignored(self):
        slot = Slot(self.root)
        slot.passing()
        slot.violation("resolved", "contamination", t(110), ref=t(120))
        slot.violation("suspected", "contamination", t(120))
        with self.assertRaisesRegex(sr.RecordError, "suspicion"):
            self.register(slot)

    def test_f7_finished_s2_s3_need_three_isolation_checks(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        slot.execution(
            checks=[{"point": "pre-S2", "ok": True, "ts_utc": t(150), "evidence": None}]
        )
        with self.assertRaisesRegex(sr.RecordError, "isolation checks missing"):
            self.register(slot)

    def test_f7_executed_stage_after_confirmation_is_refused(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        slot.violation("confirmed", "forbidden-edit", t(450))
        slot.execution(cutoff=t(450), cause="forbidden-edit")  # S3 ended at 500 > 450
        with self.assertRaisesRegex(sr.RecordError, "after the confirmation time"):
            self.register(slot)

    def test_f11_cli_returns_2_on_any_error(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        (slot.dir / sr.DISPOSITION).unlink()
        (slot.dir / sr.DISPOSITION).mkdir()  # IsADirectoryError, not a RecordError
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "scripts.slot_disposition",
                "verify",
                "--evidence-root",
                str(self.root),
                "--slot",
                slot.slot_id,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            env=os.environ.copy(),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("refused:", result.stderr)

    def test_hash_matching_non_tar_source_is_export_missing(self):
        slot = Slot(
            self.root, mode="web-builder-export", tar=b"this is not a tar archive"
        )
        record = self.register(slot)
        self.assertEqual(record["cause"], "export-missing")


class Review54e7aefTests(Base):
    """G-1, G-2, G-3 and test gaps (G21, G29, G32)."""

    def attested(self, reason, **overrides):
        record = run_record("CAL-FAKE-1", [reason], "operator-attestation", **overrides)
        slot = Slot(self.root, tar=None, run=record)
        (slot.dir / "attestation-evidence").mkdir()
        (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
        return slot

    def test_g1_evidence_path_is_relative_to_slot_folder(self):
        slot = self.attested("submission-not-started")
        # The same bytes at the evidence-root level do not count.
        (slot.dir / "attestation-evidence/1.png").rename(self.root / "1.png")
        with self.assertRaisesRegex(sr.RecordError, "evidence"):
            self.register(slot)

    def test_g2_unreadable_run_json_is_refused(self):
        # With claim.json, missing/not-json/not-object is refused.
        for content in ("{", "[]", ""):
            with self.subTest(content=content):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, run=False, claim=True)
                (slot.dir / sr.RUN_RECORD).write_text(content)
                with self.assertRaisesRegex(sr.RecordError, "unreadable"):
                    self.register(slot)

    def test_g2_schema_invalid_reason_is_recorded(self):
        record = run_record("CAL-FAKE-1", (), "local-cli", source_tar_bytes())
        record["unexpected"] = 1
        slot = Slot(self.root, run=record)
        result = self.register(slot)
        self.assertEqual(result["cause"], "submission-ambiguous")
        self.assertEqual(result["s1_record_invalid"]["reason"], "schema")
        self.assertIsNone(result["s1_runner_reasons"])

    def test_g2_valid_record_has_no_invalid_reason(self):
        slot = Slot(self.root)
        slot.passing()
        self.assertIsNone(self.register(slot)["s1_record_invalid"])

    def test_g2_schema_path_points_to_the_field(self):
        record = run_record("CAL-FAKE-1", (), "local-cli", source_tar_bytes())
        record["source_tar"]["bytes"] = -1
        slot = Slot(self.root, run=record)
        invalid = self.register(slot)["s1_record_invalid"]
        self.assertEqual(invalid["reason"], "schema")
        self.assertEqual(invalid["schema_path"][0], "source_tar")

    def test_g3_local_cli_submission_aborted_needs_safety_stop(self):
        slot = Slot(self.root, reasons=["submission-aborted"])
        with self.assertRaisesRegex(sr.RecordError, "needs generation-scope-broken"):
            self.register(slot)

    def test_g3_operator_values_only_in_operator_mode(self):
        for mode in ("local-cli", "web-builder-export"):
            for reason in (
                "submission-not-started",
                "submission-ambiguous",
                "export-missing",
            ):
                with self.subTest(mode=mode, reason=reason):
                    self.tearDown()
                    self.setUp()
                    slot = Slot(self.root, mode=mode, reasons=[reason])
                    with self.assertRaisesRegex(
                        sr.RecordError, "outside an operator-attestation"
                    ):
                        self.register(slot)

    def test_gap_g21_run_slot_id_differs_from_folder(self):
        record = run_record("CAL-FAKE-2", (), "local-cli", source_tar_bytes())
        slot = Slot(self.root, run=record)
        with self.assertRaisesRegex(sr.RecordError, "slot_id differs"):
            self.register(slot)

    def test_gap_g29_passing_interval_cannot_carry_error_text(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        slot.execution()
        text = "Error: supabaseUrl is required."
        digest = hashlib.sha256(text.encode()).hexdigest()
        (slot.dir / sr.ERROR_TEXTS).mkdir(exist_ok=True)
        (slot.dir / sr.ERROR_TEXTS / f"{digest}.txt").write_text(text)
        slot.append(
            sr.INTERVALS,
            {
                "interval_id": "S3-startup-tok-99",
                "slot_id": slot.slot_id,
                "stage": "S3",
                "step_id": dc.STARTUP_STEP,
                "test_id": "startup",
                "start_utc": t(390),
                "end_utc": t(399),
                "outcome": "pass",
                "error_text_sha256": digest,
                "diagnostic_only": False,
            },
        )
        with self.assertRaisesRegex(sr.RecordError, "outside stage-interval"):
            self.register(slot)

    def test_gap_g29_pattern_on_passing_startup_is_not_counted(self):
        slot = Slot(self.root)
        slot.s2()
        slot.interval("S3", dc.STARTUP_STEP, "startup", 390, 399, "pass")
        slot.s3([("A-01", "fail", "A-01.text-mismatch")])
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        self.assertEqual(
            json.loads((slot.dir / sr.CLASSIFICATION).read_text())["services"], []
        )

    def test_gap_g32_attested_record_must_have_null_source_tar(self):
        tar = source_tar_bytes()
        slot = self.attested(
            "export-missing",
            source_tar={
                "path": "source.tar",
                "sha256": hashlib.sha256(tar).hexdigest(),
                "bytes": len(tar),
            },
        )
        (slot.dir / "source.tar").write_bytes(tar)
        record = self.register(slot)
        self.assertEqual(record["cause"], "submission-ambiguous")
        self.assertEqual(record["s1_record_invalid"]["reason"], "schema")


class ClaimTests(Base):
    """claim.json (runner 7473fdb, is542.slot-claim.v1)."""

    def dead_claim_attest(
        self, reason, platform="lovable", claim_command="receive-export"
    ):
        slot = Slot(self.root, run=False, claim=False, tar=None, with_provenance=False)
        slot.write(sr.CLAIM_RECORD, claim_record(slot.slot_id, claim_command))
        record = run_record(
            slot.slot_id, [reason], "operator-attestation", platform=platform
        )
        record["attestation"]["prior_claim_sha256"] = sr.sha256_file(
            slot.dir / sr.CLAIM_RECORD
        )
        slot.write(sr.RUN_RECORD, record)
        (slot.dir / "attestation-evidence").mkdir()
        (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
        return slot

    def test_claim_without_run_json_is_refused(self):
        slot = Slot(self.root, run=False, claim=True)
        with self.assertRaisesRegex(sr.RecordError, "claim.json without run.json"):
            self.register(slot)
        self.assertFalse(
            ledger.ledger_path(self.root).exists() and ledger.read_chain(self.root)
        )

    def test_claim_slot_id_mismatch_is_refused(self):
        slot = Slot(self.root)
        slot.write(sr.CLAIM_RECORD, claim_record("CAL-FAKE-2"))
        with self.assertRaisesRegex(sr.RecordError, "claim.json slot_id differs"):
            self.register(slot)

    def test_invalid_claim_is_refused(self):
        for change in (
            lambda c: c.update(extra=1),
            lambda c: c.update(command="generate"),
            lambda c: c.update(runner_pid=0),
            lambda c: c.update(claimed_at_utc="2026-11-24T23:59:59+00:00"),
        ):
            with self.subTest(change=change):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                claim = claim_record(slot.slot_id)
                change(claim)
                slot.write(sr.CLAIM_RECORD, claim)
                with self.assertRaisesRegex(sr.RecordError, "not a valid slot claim"):
                    self.register(slot)

    def test_claim_is_an_input(self):
        slot = Slot(self.root)
        slot.passing()
        record = self.register(slot)
        entry = [i for i in record["inputs"] if i["path"].endswith("/claim.json")]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["sha256"], sr.sha256_file(slot.dir / sr.CLAIM_RECORD))
        # Changing the claim after registration refuses the start.
        slot.write(sr.CLAIM_RECORD, {**claim_record(slot.slot_id), "runner_pid": 9})
        with self.assertRaisesRegex(ledger.DispositionMismatch, "claim.json changed"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_folder_without_claim_and_run_is_refused(self):
        slot = Slot(self.root, run=False, claim=False, with_provenance=False)
        with self.assertRaisesRegex(sr.RecordError, "no claim.json and no run.json"):
            self.register(slot)

    def test_run_without_claim_is_refused(self):
        # The runner with claim.json is merged: every slot folder has one.
        slot = Slot(self.root, claim=False)
        slot.passing()
        with self.assertRaisesRegex(sr.RecordError, "slot folder has no claim.json$"):
            self.register(slot)
        self.assertFalse(
            sr.slot_dir(self.root, slot.slot_id).joinpath(sr.DISPOSITION).exists()
        )

    def test_claim_command_must_match_execution_mode(self):
        modes = {
            "local-cli": "run",
            "web-builder-export": "receive-export",
            "operator-attestation": "attest",
        }
        for mode, command in modes.items():
            for other in sorted(set(modes.values()) - {command}):
                with self.subTest(mode=mode, claim_command=other):
                    self.tearDown()
                    self.setUp()
                    operator = mode == "operator-attestation"
                    slot = Slot(
                        self.root,
                        reasons=["export-missing"] if operator else (),
                        mode=mode,
                        tar=None if operator else b"default",
                        claim=False,
                    )
                    slot.write(sr.CLAIM_RECORD, claim_record(slot.slot_id, other))
                    if operator:
                        (slot.dir / "attestation-evidence").mkdir()
                        (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
                    with self.assertRaisesRegex(
                        sr.RecordError, "does not match run.json execution_mode"
                    ):
                        self.register(slot)

    def test_web_dead_claim_attest_takes_the_four_values(self):
        for reason in (
            "submission-not-started",
            "submission-aborted",
            "submission-ambiguous",
            "export-missing",
        ):
            with self.subTest(reason):
                self.tearDown()
                self.setUp()
                slot = self.dead_claim_attest(reason)
                record = self.register(slot)
                self.assertEqual(record["cause"], reason)
                self.assertIsNone(record["s1_record_invalid"])
                self.assertIn(
                    f"{sr.SLOTS_DIR}/{slot.slot_id}/claim.json",
                    {i["path"] for i in record["inputs"] if not i.get("absent")},
                )

    def test_prior_claim_hash_must_match(self):
        slot = self.dead_claim_attest("export-missing")
        slot.write(
            sr.CLAIM_RECORD,
            {**claim_record(slot.slot_id, "receive-export"), "runner_pid": 7},
        )
        with self.assertRaisesRegex(
            sr.RecordError, "prior_claim_sha256 does not match"
        ):
            self.register(slot)

    def test_prior_claim_without_claim_file_is_refused(self):
        slot = self.dead_claim_attest("export-missing")
        (slot.dir / sr.CLAIM_RECORD).unlink()
        with self.assertRaisesRegex(sr.RecordError, "no claim.json"):
            self.register(slot)

    def test_local_cli_dead_claim_rule(self):
        """Coordinator rule: a local CLI slot closed from a dead claim takes
        submission-ambiguous only. The pinned runner schema (7473fdb) still allows
        only submission-not-started for local CLI attestations, so today such a
        record is schema-invalid (reported conflict)."""
        run = {
            "execution_mode": "operator-attestation",
            "platform": "codex-cli",
            "failure_reasons": [],
        }
        run["attestation"] = {"prior_claim_sha256": "a" * 64}
        self.assertEqual(
            sd._reason_cause(run, "submission-ambiguous"), "submission-ambiguous"
        )
        for reason in (
            "submission-not-started",
            "submission-aborted",
            "export-missing",
        ):
            with self.assertRaisesRegex(
                sr.RecordError, "takes submission-ambiguous only"
            ):
                sd._reason_cause(run, reason)
        run["attestation"] = {"prior_claim_sha256": None}
        self.assertEqual(
            sd._reason_cause(run, "submission-not-started"), "submission-not-started"
        )
        with self.assertRaisesRegex(
            sr.RecordError, "takes submission-not-started only"
        ):
            sd._reason_cause(run, "submission-ambiguous")

    def test_local_cli_dead_claim_with_not_started_is_schema_invalid(self):
        """Runner 4b63c24 (decision D): the schema rejects it before the value rule."""
        slot = self.dead_claim_attest(
            "submission-not-started", platform="codex-cli", claim_command="run"
        )
        record = self.register(slot)
        self.assertEqual(record["cause"], "submission-ambiguous")
        self.assertEqual(record["s1_record_invalid"]["reason"], "schema")

    def test_local_cli_dead_claim_ambiguous_is_valid(self):
        slot = self.dead_claim_attest(
            "submission-ambiguous", platform="codex-cli", claim_command="run"
        )
        record = self.register(slot)
        self.assertEqual(record["cause"], "submission-ambiguous")
        self.assertIsNone(record["s1_record_invalid"])
        self.assertTrue(record["s1_attested"])

    def test_runner_schema_expresses_the_local_cli_boundary(self):
        """Decision D in the pinned schema itself (no code rule involved)."""
        from scripts.validate_matrix import FORMATS, StrictValidator

        validator = StrictValidator(sd.run_schema(), format_checker=FORMATS)
        values = (
            "submission-not-started",
            "submission-aborted",
            "submission-ambiguous",
            "export-missing",
        )
        for platform in ("codex-cli", "claude-code", "lovable", "v0", "bolt"):
            for prior in (None, "b" * 64):
                for reason in values:
                    record = run_record(
                        "CAL-FAKE-1",
                        [reason],
                        "operator-attestation",
                        platform=platform,
                    )
                    record["attestation"]["prior_claim_sha256"] = prior
                    if platform in sd.LOCAL_PLATFORMS:
                        expected = reason == (
                            "submission-ambiguous"
                            if prior
                            else "submission-not-started"
                        )
                    else:
                        expected = True
                    with self.subTest(
                        platform=platform, prior=bool(prior), reason=reason
                    ):
                        self.assertEqual(validator.is_valid(record), expected)

    def test_local_cli_attest_without_claim_takes_not_started(self):
        slot = Slot(self.root, run=False, claim=False, tar=None, with_provenance=False)
        slot.write(sr.CLAIM_RECORD, claim_record(slot.slot_id, "attest"))
        slot.write(
            sr.RUN_RECORD,
            run_record(
                slot.slot_id,
                ["submission-not-started"],
                "operator-attestation",
                platform="codex-cli",
            ),
        )
        (slot.dir / "attestation-evidence").mkdir()
        (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
        record = self.register(slot)
        self.assertEqual(record["cause"], "submission-not-started")
        self.assertIsNone(record["s1_record_invalid"])


class ReviewRound3Tests(Base):
    """Internal."""

    def edit_execution(self, slot, **changes):
        path = slot.dir / sr.STAGE_EXECUTION
        data = json.loads(path.read_text())
        data.update(changes)
        path.write_text(json.dumps(data))

    def test_n1_schema_failure_refused_when_tree_schema_differs(self):
        record = run_record("CAL-FAKE-1", (), "local-cli", source_tar_bytes())
        record["unexpected"] = 1
        slot = Slot(self.root, run=record)
        other = self.tmp / "tree-schema.json"
        other.write_text("{}\n")
        with mock.patch.object(sd, "TREE_RUN_SCHEMA", other):
            with self.assertRaisesRegex(sr.RecordError, "differs from the pinned copy"):
                self.register(slot)
        with mock.patch.object(sd, "TREE_RUN_SCHEMA", self.tmp / "absent.json"):
            with self.assertRaisesRegex(sr.RecordError, "differs from the pinned copy"):
                self.register(slot)

    def test_n1_real_tree_state_is_reported(self):
        """This branch's tree schema is main's; until the runner PR merges with the
        pinned bytes, a schema-invalid run.json is refused here."""
        self._tree.stop()
        try:
            matches = sd.tree_schema_matches_pinned()
        finally:
            self._tree.start()
        lock = json.loads(sd.RUN_SCHEMA_LOCK.read_text())
        tree = sr.ROOT / "schemas/generation-run.v1.schema.json"
        self.assertEqual(matches, sr.sha256_file(tree) == lock["sha256"])

    def test_n1_register_cli_prints_s1_record_invalid(self):
        record = run_record("CAL-FAKE-1", (), "local-cli", source_tar_bytes())
        record["unexpected"] = 1
        Slot(self.root, run=record)
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            code = sd.main(
                [
                    "register",
                    "--evidence-root",
                    str(self.root),
                    "--slot",
                    "CAL-FAKE-1",
                    "--harness-version",
                    HV,
                ]
            )
        self.assertEqual(code, 0)
        printed = json.loads(out.getvalue())
        self.assertEqual(printed["s1_record_invalid"]["reason"], "schema")
        self.assertEqual(printed["cause"], "submission-ambiguous")

    def test_c2_broken_symlink_claim_is_refused(self):
        slot = Slot(self.root, claim=False)
        (slot.dir / sr.CLAIM_RECORD).symlink_to(slot.dir / "nowhere.json")
        with self.assertRaisesRegex(sr.RecordError, "broken symbolic link"):
            self.register(slot)

    def test_c3_attest_without_prior_needs_attest_claim(self):
        for claim_command in ("run", "receive-export"):
            with self.subTest(claim_command=claim_command):
                self.tearDown()
                self.setUp()
                record = run_record(
                    "CAL-FAKE-1", ["export-missing"], "operator-attestation"
                )
                slot = Slot(self.root, tar=None, run=record, claim=False)
                slot.write(sr.CLAIM_RECORD, claim_record(slot.slot_id, claim_command))
                (slot.dir / "attestation-evidence").mkdir()
                (slot.dir / "attestation-evidence/1.png").write_bytes(EVIDENCE)
                with self.assertRaisesRegex(sr.RecordError, "expects 'attest'"):
                    self.register(slot)

    def test_r1_other_jsonl_inputs_may_not_grow(self):
        slot = Slot(self.root)
        slot.passing()
        slot.violation("suspected", "contamination", t(120))
        slot.violation("resolved", "contamination", t(130), ref=t(120))
        self.register(slot)
        slot.append(sr.VIOLATIONS, {"stage": "control"})
        with self.assertRaisesRegex(
            ledger.DispositionMismatch, "violations.jsonl changed"
        ):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_r2_dropout_and_unexecuted_must_match_executed_stages(self):
        for changes in (
            {"dropout_stage": "S3"},
            {"unexecuted_stages": ["S3"]},
            {"dropout_stage": "S2"},
        ):
            with self.subTest(changes):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.passing()
                self.edit_execution(slot, **changes)
                with self.assertRaisesRegex(
                    sr.RecordError, "differs from executed_stages"
                ):
                    self.register(slot)

    def test_r2_failed_s2_needs_its_isolation_checks(self):
        slot = Slot(self.root)
        slot.s2("fail", text="tsc error", cause="build-nonzero-exit")
        slot.execution(
            checks=[{"point": "pre-S2", "ok": True, "ts_utc": t(150), "evidence": None}]
        )
        with self.assertRaisesRegex(sr.RecordError, "isolation checks missing"):
            self.register(slot)

    def test_r2_executed_stages_order(self):
        slot = Slot(self.root)
        slot.passing()
        data = json.loads((slot.dir / sr.STAGE_EXECUTION).read_text())
        data["executed_stages"].reverse()
        (slot.dir / sr.STAGE_EXECUTION).write_text(json.dumps(data))
        with self.assertRaisesRegex(sr.RecordError, "S2 then S3"):
            self.register(slot)

    def test_r2_unknown_initiator_is_counted_not_used(self):
        slot = Slot(self.root)
        slot.s2()
        (a01,) = slot.s3([("A-01", "fail", "x")])
        slot.blocked(a01, "S3", "u.supabase.co", initiator="unknown", test_id="A-01")
        slot.blocked(
            a01,
            "S3",
            "u.supabase.co",
            request_type="image",
            initiator="unknown",
            test_id="A-01",
        )
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "functional-failure")
        classification = json.loads((slot.dir / sr.CLASSIFICATION).read_text())
        self.assertEqual(classification["unknown_initiator_lines"], [1])
        self.assertEqual(classification["unknown_initiator_count"], 1)
        self.assertEqual(classification["services"], [])

    def s2_only(self, stop_reason, cutoff=None, cause=None):
        """S2 passed, S3 not executed, with the given stop fields."""
        slot = Slot(self.root)
        slot.s2()
        slot.execution()
        self.edit_execution(
            slot,
            stop_reason=stop_reason,
            confirmed_at_utc=cutoff,
            cause_code=cause,
            confirmation_source="harness" if cutoff else None,
        )
        return slot

    def test_confirmed_violation_stop_needs_time_and_cause(self):
        # Without these fields the slot had no cause and came out qualified
        # with S3 unexecuted.
        for cutoff, cause in ((None, None), (t(350), None), (None, "forbidden-edit")):
            with self.subTest(cutoff=cutoff, cause=cause):
                self.tearDown()
                self.setUp()
                slot = self.s2_only("confirmed-violation", cutoff, cause)
                with self.assertRaisesRegex(
                    sr.RecordError, "needs confirmed_at_utc and cause_code"
                ):
                    self.register(slot)

    def test_confirmed_violation_stop_needs_a_confirmed_line(self):
        slot = self.s2_only("confirmed-violation", t(350), "forbidden-edit")
        with self.assertRaisesRegex(sr.RecordError, "no confirmed line"):
            self.register(slot)
        # A suspected-then-resolved pair, or a confirmed line with another time
        # or cause, is not that line.
        slot.violation("suspected", "forbidden-edit", t(340))
        slot.violation("resolved", "forbidden-edit", t(345), ref=t(340))
        slot.violation("confirmed", "forbidden-edit", t(360))
        slot.violation("confirmed", "contamination", t(350))
        with self.assertRaisesRegex(sr.RecordError, "no confirmed line"):
            self.register(slot)
        slot.violation("confirmed", "forbidden-edit", t(350))
        record = self.register(slot)
        self.assertEqual(record["disposition"], "protocol-excluded")
        self.assertIn("forbidden-edit", [record["cause"], *record["secondary_causes"]])
        self.assertEqual(record["unexecuted_stages"], ["S3"])

    def test_confirmed_line_match_ignores_suspected_and_resolved(self):
        # A suspected and a resolved line with the stop's time and cause are not
        # a confirmed line.
        slot = self.s2_only("confirmed-violation", t(350), "forbidden-edit")
        slot.violation("suspected", "forbidden-edit", t(350))
        slot.violation("resolved", "forbidden-edit", t(350), ref=t(350))
        with self.assertRaisesRegex(sr.RecordError, "no confirmed line"):
            self.register(slot)

    def test_confirmation_time_needs_a_confirmed_line_without_a_stop(self):
        # All stages ran and passed, but a confirmation time is recorded.
        slot = Slot(self.root)
        slot.passing()
        self.edit_execution(
            slot,
            confirmed_at_utc=t(550),
            cause_code="forbidden-edit",
            confirmation_source="harness",
        )
        with self.assertRaisesRegex(sr.RecordError, "no confirmed line"):
            self.register(slot)

    def test_no_cause_with_an_unexecuted_stage_is_refused(self):
        # The qualified check alone, with the stop-reason check out of the way.
        slot = self.s2_only("stage-not-passed")
        with mock.patch.object(sd, "_check_execution", lambda execution: None):
            with self.assertRaisesRegex(sr.RecordError, "no cause, but dropout_stage"):
                self.register(slot)
        self.assertFalse((slot.dir / sr.DISPOSITION).exists())

    def test_stage_not_passed_without_a_failed_stage_is_refused(self):
        # S2 passed and S3 did not run; without provenance the slot was
        # registered as missing-observation. With no executed stage, the same.
        for stages in ("S2", None):
            with self.subTest(stages=stages):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root, with_provenance=False)
                if stages:
                    slot.s2()
                slot.execution()
                self.edit_execution(slot, stop_reason="stage-not-passed")
                with self.assertRaisesRegex(
                    sr.RecordError, "stage-not-passed, but no executed stage failed"
                ):
                    self.register(slot)
                self.assertFalse((slot.dir / sr.DISPOSITION).exists())

    def test_stage_not_passed_stop_is_accepted(self):
        slot = Slot(self.root)
        slot.s2("fail", text="tsc error", cause="build-nonzero-exit")
        slot.execution()
        self.edit_execution(slot, stop_reason="stage-not-passed")
        record = self.register(slot)
        self.assertEqual(record["dropout_stage"], "S2")
        self.assertEqual(record["unexecuted_stages"], ["S3"])
        self.assertEqual(record["cause"], "build-nonzero-exit")

    def test_held_on_suspicion_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        self.edit_execution(slot, stop_reason="held-on-suspicion")
        with self.assertRaisesRegex(sr.RecordError, "unresolved suspicion"):
            self.register(slot)

    def test_failed_isolation_check_is_isolation_broken(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        checks = [
            {"point": "pre-S2", "ok": True, "ts_utc": t(150), "evidence": None},
            {"point": "S2-S3", "ok": True, "ts_utc": t(350), "evidence": None},
            {"point": "post-S3", "ok": False, "ts_utc": t(550), "evidence": "canary"},
        ]
        slot.execution(checks=checks)
        record = self.register(slot)
        self.assertEqual(
            (record["disposition"], record["cause"]),
            ("protocol-excluded", "isolation-broken"),
        )
        self.assertEqual(record["control_tests"], "skip")

    def test_secondary_no_control_cause_skips_control(self):
        # build-failure is primary, provenance-missing (no control test) secondary.
        slot = Slot(self.root, with_provenance=False)
        slot.s2("fail", text="x", cause="build-timeout")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "build-failure")
        self.assertEqual(record["control_tests"], "skip")
        with self.assertRaises(ledger.ControlTestsNotRun):
            ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_provenance_inventory_must_match_the_record(self):
        slot = Slot(self.root)
        slot.passing()
        prov._append(slot.dir, prov._line(slot.slot_id, "missing", "x", 3))
        with self.assertRaisesRegex(sr.RecordError, "says missing"):
            self.compute(slot)
        prov._append(slot.dir, prov._line(slot.slot_id, "valid", None, 1))
        record = self.compute(slot)
        self.assertEqual(
            record["provenance_stage"],
            {"status": "valid", "reason": None, "attempts": 1, "time_order_breaks": []},
        )
        self.assertIn(
            f"{sr.SLOTS_DIR}/{slot.slot_id}/{prov.INVENTORY_NAME}",
            {i["path"] for i in record["inputs"]},
        )
        (slot.dir / sr.PROVENANCE).unlink()
        with self.assertRaisesRegex(sr.RecordError, "says valid"):
            self.compute(slot)

    def test_provenance_inventory_missing_is_recorded(self):
        slot = Slot(self.root, with_provenance=False)
        slot.passing()
        prov._append(
            slot.dir, prov._line(slot.slot_id, "missing", "classifier-error", 3)
        )
        record = self.compute(slot)
        self.assertIn(
            "provenance-missing", [record["cause"], *record["secondary_causes"]]
        )
        self.assertEqual(
            record["provenance_stage"],
            {
                "status": "missing",
                "reason": "classifier-error",
                "attempts": 3,
                "time_order_breaks": [],
            },
        )

    def test_malformed_provenance_inventory_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        (slot.dir / prov.INVENTORY_NAME).write_text('{"schema": "x"}\n')
        with self.assertRaisesRegex(sr.RecordError, "wrong fields"):
            self.compute(slot)

    def test_no_provenance_inventory_is_null(self):
        slot = Slot(self.root, with_provenance=False)
        slot.passing()
        record = self.compute(slot)
        self.assertIsNone(record["provenance_stage"])
        self.assertIn(
            "provenance-missing", [record["cause"], *record["secondary_causes"]]
        )

    def test_provenance_without_inventory_line_is_refused(self):
        # Every inventory append failed, provenance.json exists.
        slot = Slot(self.root)
        slot.passing()
        (slot.dir / prov.INVENTORY_NAME).unlink()
        with self.assertRaisesRegex(sr.RecordError, "inventory has no line"):
            self.compute(slot)

    def test_inventory_time_order_is_diagnostic_only(self):
        # A VM clock that stepped back must not block registration.
        slot = Slot(self.root)
        slot.passing()
        line = prov._line(slot.slot_id, "valid", None, 2)
        line["written_utc"] = "2000-01-01T00:00:00.000000Z"
        prov._append(slot.dir, line)
        record = self.compute(slot)
        self.assertEqual(record["provenance_stage"]["time_order_breaks"], [2])
        self.assertEqual(record["disposition"], "qualified")

    def test_invalidation_with_bad_log_moves_nothing(self):
        # A log path outside the evidence root is refused before provenance.json is
        # moved.
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        before = (slot.dir / sr.PROVENANCE).read_bytes()
        lines = (slot.dir / prov.INVENTORY_NAME).read_bytes()
        outside = self.tmp / "outside.log"
        outside.write_text("x\n")
        with self.assertRaises(ValueError):
            ledger.append_invalidation(self.root, slot.slot_id, [outside])
        missing = slot.dir / "absent.log"
        with self.assertRaises(FileNotFoundError):
            ledger.append_invalidation(self.root, slot.slot_id, [missing])
        self.assertEqual((slot.dir / sr.PROVENANCE).read_bytes(), before)
        self.assertEqual((slot.dir / prov.INVENTORY_NAME).read_bytes(), lines)
        self.assertEqual(
            sorted(p.name for p in slot.dir.glob("provenance.set-aside.*")), []
        )
        self.assertFalse((slot.dir / ledger.INVALIDATIONS_DIR).exists())
        ledger.verify_slot_disposition(self.root, slot.slot_id)

    def test_tampered_invalidation_record_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        log = slot.dir / "harness-error.log"
        log.write_text("x\n")
        ledger.append_invalidation(self.root, slot.slot_id, [log])
        path = slot.dir / ledger.INVALIDATIONS_DIR / "invalidates-1.json"
        path.write_text(
            path.read_text().replace('"invalidates_seq": 1', '"invalidates_seq": 2')
        )
        with self.assertRaises(ledger.LedgerError):
            ledger.read_chain(self.root) and ledger.slot_state(self.root, slot.slot_id)

    def test_stage_execution_slot_mismatch_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        self.edit_execution(slot, slot_id="CAL-FAKE-2")
        with self.assertRaisesRegex(sr.RecordError, "slot_id mismatch"):
            self.register(slot)


class ReviewGreenTests(Base):
    """Review C section 6: mutations no test caught (X12, X15-X17, X21, X22,
    X31, X32, X34, X37, C09, C10)."""

    def lock_copy(self, source, change):
        data = json.loads(source.read_text())
        change(data)
        path = self.tmp / source.name
        path.write_text(json.dumps(data))
        return path

    def test_x12_temp_file_name_is_unique(self):
        slot = Slot(self.root)
        slot.passing()
        # A leftover fixed-name temp entry must not break the atomic write.
        (slot.dir / "disposition.json.tmp").mkdir()
        record = self.register(slot)
        self.assertEqual(record["disposition"], "qualified")
        self.assertEqual(
            sorted(p.name for p in slot.dir.glob(".disposition.json.*")), []
        )

    def test_x15_breach_line_outside_schema_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        line = breach_line(slot.slot_id, t(450))
        line["observer"] = "telepathy"
        slot.append(sr.ISOLATION_BREACH, line)
        with self.assertRaisesRegex(sr.RecordError, "outside isolation-breach"):
            self.register(slot)

    def test_x16_x17_stage_execution_outside_schema_is_refused(self):
        for change in ({"stop_reason": "paused"}, {"extra": 1}):
            with self.subTest(change):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.passing()
                path = slot.dir / sr.STAGE_EXECUTION
                data = json.loads(path.read_text())
                data.update(change)
                path.write_text(json.dumps(data))
                with self.assertRaisesRegex(sr.RecordError, "outside stage-execution"):
                    self.register(slot)
                with self.assertRaisesRegex(sr.RecordError, "outside stage-execution"):
                    dc.classify(self.root, slot.slot_id, write=False)

    def test_x16_compute_validates_stage_execution_without_classifier(self):
        # A pre-S2 exclusion skips the classifier; compute must still validate.
        slot = Slot(self.root, reasons=["model-mismatch"])
        slot.execution()
        path = slot.dir / sr.STAGE_EXECUTION
        data = json.loads(path.read_text())
        data["extra"] = 1
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(sr.RecordError, "outside stage-execution"):
            sd.compute(self.root, slot.slot_id, HV)

    def test_x22_stage_ending_exactly_at_confirmation_is_refused(self):
        slot = Slot(self.root)
        slot.s2()
        slot.s3([("A-01", "pass")])
        slot.violation("confirmed", "forbidden-edit", t(500))  # S3 ends at 500
        slot.execution(cutoff=t(500), cause="forbidden-edit")
        with self.assertRaisesRegex(
            sr.RecordError, "at or after the confirmation time"
        ):
            self.register(slot)

    def digest_inputs(self, function):
        captured = []

        def capture(paths):
            captured.extend(Path(p).resolve() for p in paths)
            return "0" * 64

        with mock.patch.object(sr, "lock_digest", capture):
            function()
        return set(captured)

    def test_x31_classifier_hash_covers_harness8_schemas(self):
        files = self.digest_inputs(dc.classifier_sha256)
        lock = json.loads(sr.HARNESS8_LOCK.read_text())
        for entry in lock["schemas"].values():
            self.assertIn((sr.ROOT / entry["copy_path"]).resolve(), files)
        self.assertIn(sr.HARNESS8_LOCK.resolve(), files)

    def test_x32_c10_script_hash_covers_runner_and_claim_schemas(self):
        files = self.digest_inputs(sd.script_sha256)
        lock = json.loads(sd.RUN_SCHEMA_LOCK.read_text())
        self.assertIn((sr.ROOT / lock["copy_path"]).resolve(), files)
        self.assertIn((sr.ROOT / lock["claim_schema"]["copy_path"]).resolve(), files)
        self.assertIn(sd.RUN_SCHEMA_LOCK.resolve(), files)

    def test_x34_violation_file_scope_break_during_generation_adds_aborted(self):
        slot = Slot(self.root)  # runner record: succeeded, no reasons
        slot.violation("confirmed", "generation-scope-broken", t(50))
        record = self.register(slot)
        self.assertEqual(record["cause"], "generation-scope-broken")
        self.assertEqual(record["secondary_causes"], ["submission-aborted"])
        self.assertEqual(record["dropout_stage"], "S1")

    def test_x34_scope_break_after_generation_adds_nothing(self):
        slot = Slot(self.root)
        slot.violation("confirmed", "generation-scope-broken", t(150))  # ended at 100
        record = self.register(slot)
        self.assertEqual(record["secondary_causes"], [])
        self.assertEqual(record["dropout_stage"], "S2")

    def test_x37_record_path_must_be_the_slot_disposition(self):
        slot = Slot(self.root)
        slot.passing()
        self.register(slot)
        entry = ledger.read_chain(self.root)[0]
        copy = slot.dir / ledger.HISTORY_DIR / f"{entry['record_sha256']}.json"
        ledger.ledger_path(self.root).unlink()
        with ledger._locked(self.root) as descriptor:
            ledger._append_locked(
                descriptor, self.root, "disposition", slot.slot_id, copy
            )
        with self.assertRaisesRegex(ledger.DispositionMismatch, "record_path"):
            ledger.verify_slot_disposition(self.root, slot.slot_id)


class ReviewRound4Tests(Base):
    """S-1 and the T-1 test gaps."""

    def edit_execution(self, slot, **changes):
        path = slot.dir / sr.STAGE_EXECUTION
        data = json.loads(path.read_text())
        data.update(changes)
        path.write_text(json.dumps(data))

    def test_s1_unexecuted_stage_without_failure_or_stop_is_refused(self):
        cases = {
            "no stage ran": lambda slot: None,
            "S2 passed, S3 missing": lambda slot: slot.s2(),
        }
        for name, build in cases.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                build(slot)
                slot.execution()
                with self.assertRaisesRegex(
                    sr.RecordError, "no failed stage and no stop reason"
                ):
                    self.register(slot)

    def test_s1_unexecuted_stage_after_failure_is_accepted(self):
        slot = Slot(self.root)
        slot.s2("fail", text="tsc error", cause="build-nonzero-exit")
        slot.execution()
        record = self.register(slot)
        self.assertEqual(
            (record["dropout_stage"], record["unexecuted_stages"]), ("S2", ["S3"])
        )

    def test_s1_unexecuted_stage_with_stop_reason_is_accepted(self):
        slot = Slot(self.root)
        slot.s2()
        slot.violation("confirmed", "forbidden-edit", t(350))
        slot.execution(cutoff=t(350), cause="forbidden-edit")
        record = self.register(slot)
        self.assertEqual(record["cause"], "forbidden-edit")
        self.assertEqual(record["dropout_stage"], "S3")

    def test_s1_s3_needs_a_passing_s2(self):
        for s2 in ("fail", None):
            with self.subTest(s2=s2):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                if s2:
                    slot.s2(s2, text="x", cause="build-nonzero-exit")
                slot.s3([("A-01", "pass")])
                slot.execution()
                with self.assertRaisesRegex(
                    sr.RecordError, "S3 executed without a passing S2"
                ):
                    self.register(slot)

    def test_t1_missing_pre_s2_or_post_s3_point_is_refused(self):
        for dropped in ("pre-S2", "post-S3"):
            with self.subTest(dropped):
                self.tearDown()
                self.setUp()
                slot = Slot(self.root)
                slot.s2()
                slot.s3([("A-01", "pass")])
                checks = [
                    {"point": p, "ok": True, "ts_utc": t(150), "evidence": None}
                    for p in ("pre-S2", "S2-S3", "post-S3")
                    if p != dropped
                ]
                slot.execution(checks=checks)
                with self.assertRaisesRegex(
                    sr.RecordError, f"isolation checks missing at \\['{dropped}'\\]"
                ):
                    self.register(slot)

    def test_t1_duplicate_executed_stage_is_refused(self):
        slot = Slot(self.root)
        slot.passing()
        path = slot.dir / sr.STAGE_EXECUTION
        data = json.loads(path.read_text())
        data["executed_stages"].insert(1, dict(data["executed_stages"][0]))
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(sr.RecordError, "without repeats"):
            self.register(slot)

    def test_t1_stale_unknown_initiator_lines_are_refused(self):
        slot = Slot(self.root)
        slot.s2()
        (a01,) = slot.s3([("A-01", "fail", "x")])
        slot.blocked(a01, "S3", "u.supabase.co", initiator="unknown", test_id="A-01")
        slot.execution()
        dc.classify(self.root, slot.slot_id)
        path = slot.dir / sr.CLASSIFICATION
        data = json.loads(path.read_text())
        data["unknown_initiator_lines"] = []
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(
            sr.RecordError, "stale \\(unknown_initiator_lines\\)"
        ):
            sd.compute(self.root, slot.slot_id, HV)

    def test_t1_lock_digest_uses_repository_relative_names(self):
        paths = [sr.HARNESS8_LOCK, sd.RUN_SCHEMA_LOCK]
        expected = hashlib.sha256(
            "".join(
                f"{p.resolve().relative_to(sr.ROOT).as_posix()}\0{sr.sha256_file(p)}\n"
                for p in paths
            ).encode()
        ).hexdigest()
        self.assertEqual(sr.lock_digest(paths), expected)
        self.assertTrue(
            all(not p.resolve().relative_to(sr.ROOT).is_absolute() for p in paths)
        )
        # The same files named by absolute path give another digest only if the
        # names were absolute; repository-relative names keep it location-free.
        absolute = hashlib.sha256(
            "".join(
                f"{p.resolve().as_posix()}\0{sr.sha256_file(p)}\n" for p in paths
            ).encode()
        ).hexdigest()
        self.assertNotEqual(sr.lock_digest(paths), absolute)


class ClaimHostTests(Base):
    """slot-claim runner_host is a salted SHA-256 hex."""

    def test_runner_host_boundary(self):
        from scripts.validate_matrix import FORMATS, StrictValidator

        validator = StrictValidator(sd.claim_schema(), format_checker=FORMATS)
        cases = {
            FIXTURE_HOST_HASH: True,
            "0" * 64: True,
            "fixture-host": False,
            FIXTURE_HOST_HASH.upper(): False,
            FIXTURE_HOST_HASH[:63]: False,
            FIXTURE_HOST_HASH + "0": False,
            FIXTURE_HOST_HASH + "\n": False,
        }
        for host, valid in cases.items():
            with self.subTest(host=host[:12], length=len(host)):
                record = {**claim_record("CAL-FAKE-1"), "runner_host": host}
                self.assertEqual(validator.is_valid(record), valid)

    def test_raw_host_name_claim_is_refused(self):
        slot = Slot(self.root)
        slot.write(
            sr.CLAIM_RECORD,
            {**claim_record(slot.slot_id), "runner_host": "fixture-host"},
        )
        with self.assertRaisesRegex(sr.RecordError, "not a valid slot claim"):
            self.register(slot)

    def test_pinned_copies_equal_this_tree(self):
        lock = json.loads(sd.RUN_SCHEMA_LOCK.read_text())
        self.assertEqual(
            sr.sha256_file(sr.ROOT / "schemas/slot-claim.v1.schema.json"),
            lock["claim_schema"]["sha256"],
        )
        self.assertEqual(
            sr.sha256_file(sr.ROOT / "schemas/generation-run.v1.schema.json"),
            lock["sha256"],
        )


if __name__ == "__main__":
    unittest.main()
