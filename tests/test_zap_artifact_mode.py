"""ZAP artifact mode: entry point, argument refusal, ledger and lock refusal.

Container-free. The full path (owned fixture packed as a slot, S2, this tool)
is ``ZapArtifactContainerTests`` and runs only with ``IS542_RUN_ZAP=1``.
"""

import json
import os
import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import jsonschema

from scripts import local_testbed
from scripts import zap_local as zap

ROOT = Path(__file__).resolve().parents[1]
RUN_SCHEMA = ROOT / "experiments/protocol/schemas/zap-run.v1.schema.json"


class EntryPointTests(unittest.TestCase):
    def setUp(self):
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_artifact_scan_forms_call_the_launcher(self):
        report = {"status": "COMPLETED"}
        with mock.patch.object(zap, "run_artifact_scan", return_value=report) as run:
            self.assertEqual(zap._main(["--artifact-scan", "--slot", "CAL-X-1"]), 0)
            run.assert_called_once_with("CAL-X-1", zap.ROOT)
            run.reset_mock()
            argv = ["--artifact-scan", "--slot", "CAL-X-1", "--evidence-root", "/e"]
            self.assertEqual(zap._main(argv), 0)
            run.assert_called_once_with("CAL-X-1", "/e")

    def test_exit_codes_follow_the_status(self):
        for status, code in (
            ("COMPLETED", 0),
            ("SCOPE_ABORTED", 4),
            ("TESTBED_ERROR", 3),
        ):
            with mock.patch.object(
                zap, "run_artifact_scan", return_value={"status": status}
            ):
                self.assertEqual(zap._main(["--artifact-scan", "--slot", "S"]), code)

    def test_other_arguments_are_denied(self):
        for argv in (
            ["--artifact-scan"],
            ["--artifact-scan", "CAL-X-1"],
            ["--artifact-scan", "--slot"],
            ["--artifact-scan", "--slot", "CAL-X-1", "--evidence-root"],
            ["--artifact-scan", "--slot", "CAL-X-1", "--pki", "/p"],
            ["--artifact-scan", "--slot", "CAL-X-1", "--matrix"],
            ["--slot", "CAL-X-1", "--artifact-scan"],
            ["--artifact", "--slot", "CAL-X-1"],
            ["--fixture-only", "--artifact-scan", "--slot", "CAL-X-1"],
        ):
            with (
                self.subTest(argv=argv),
                mock.patch.object(zap, "run_artifact_scan") as run,
                mock.patch("sys.stderr"),
            ):
                self.assertEqual(zap._main(argv), 2)
                run.assert_not_called()

    def test_in_container_artifact_dispatch(self):
        with (
            mock.patch.object(zap.Path, "exists", return_value=True),
            mock.patch.object(zap, "artifact_container_main", return_value=0) as art,
            mock.patch.object(zap, "container_main", return_value=0) as fixture,
        ):
            zap._main(["--in-container", "--artifact", "--spec", "A"])
            art.assert_called_once()
            fixture.assert_not_called()
            zap._main(["--in-container", "--spec", "A", "--mutation", "known-good"])
            fixture.assert_called_once()

    def test_in_container_refused_on_the_host(self):
        with (
            mock.patch.object(zap.Path, "exists", return_value=False),
            mock.patch.object(zap, "artifact_container_main") as art,
            mock.patch("sys.stderr"),
        ):
            self.assertEqual(zap._main(["--in-container", "--artifact"]), 2)
            art.assert_not_called()

    def test_container_rejects_bad_slot_or_spec(self):
        for spec, slot in (("C", "CAL-X-1"), ("A", "../x"), ("A", "cal-x")):
            argv = ["--evidence", "/e", "--pki", "/p", "--spec", spec]
            with self.subTest(spec=spec, slot=slot), self.assertRaises(zap.ScopeError):
                zap.artifact_container_main([*argv, "--slot-id", slot])

    def test_shared_pki_refused_for_artifact_scan(self):
        with mock.patch.dict(os.environ, {"IS542_TESTBED_PKI": "/x"}):
            with self.assertRaises(zap.TestbedError) as caught:
                zap.testbed_pki(zap.ARTIFACT_MODE)
        self.assertEqual(caught.exception.reason, "shared-leaf-key-refused")


class DockerCommandTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def command(self, **kwargs):
        return zap.docker_command(
            self.run_dir, self.run_dir / "ev", "is542-zap-abc", ["--x"], **kwargs
        )

    def network(self, command):
        return command[command.index("--network") + 1]

    def test_fixture_runs_keep_network_none(self):
        self.assertEqual(self.network(self.command()), "none")

    def test_artifact_joins_only_an_adapter_app_container(self):
        command = self.command(
            network="container:is542-adapter-1234-app",
            extra_mounts=[(self.run_dir / "agent-token", "/run/is542/agent-token")],
        )
        self.assertEqual(self.network(command), "container:is542-adapter-1234-app")
        self.assertIn(
            f"{self.run_dir / 'agent-token'}:/run/is542/agent-token:ro", command
        )
        for network in ("bridge", "host", "container:other", "is542-adapter-x"):
            with self.subTest(network=network), self.assertRaises(zap.TestbedError):
                self.command(network=network)


class RealLedgerTests(unittest.TestCase):
    """Refusals before anything starts, with the shared entry and the real
    disposition ledger."""

    def setUp(self):
        from tests import test_slot_disposition as tsd

        self.tsd = tsd
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "evidence"
        self.root.mkdir()
        self.pin = mock.patch.object(tsd.sd, "TREE_RUN_SCHEMA", tsd.PINNED_RUN_SCHEMA)
        self.pin.start()

    def tearDown(self):
        self.pin.stop()
        self.temporary.cleanup()

    def registered(self, slot_id="CAL-FAKE-1", passing=True, **kwargs):
        slot = self.tsd.Slot(self.root, slot_id=slot_id, **kwargs)
        # provenance.json names this slot's source.tar (entry check B5.2).
        path = slot.dir / "provenance.json"
        record = json.loads(path.read_text())
        record["source_snapshot_sha256"] = zap.sha256_file(slot.dir / "source.tar")
        path.write_text(json.dumps(record, indent=2) + "\n")
        if passing:
            slot.passing()
        self.tsd.sd.register(self.root, slot.slot_id, self.tsd.HV)
        return slot

    def refusal(self, slot_id="CAL-FAKE-1"):
        with self.assertRaises(zap.TestbedError) as caught:
            zap.artifact_slot(self.root, slot_id)
        return caught.exception

    def entry_refusal(self, slot_id="CAL-FAKE-1"):
        error = self.refusal(slot_id)
        self.assertEqual(error.reason, "artifact-entry-refused")
        return error.detail

    def test_verified_ledger_passes_to_the_build_tree_checks(self):
        # Past the ledger: the fake slot has no adapter record or S2 tree.
        self.registered()
        self.assertTrue(self.entry_refusal().startswith("adapter-record-missing"))

    def test_ledger_mismatch_refuses(self):
        slot = self.registered()
        path = slot.dir / "disposition.json"
        record = json.loads(path.read_text())
        record["disposition"] = "functional-failure"
        path.write_text(json.dumps(record))
        self.assertEqual(
            self.entry_refusal(), "disposition-ledger-mismatch:DispositionMismatch"
        )

    def test_non_control_line_after_the_ledger_line_refuses(self):
        slot = self.registered()
        with open(slot.dir / "stage-intervals.jsonl", "a") as handle:
            handle.write(json.dumps({"stage": "S3"}) + "\n")
        self.assertTrue(self.entry_refusal().startswith("disposition-ledger-mismatch"))

    def test_source_differs_from_provenance_refuses(self):
        slot = self.registered()
        path = slot.dir / "provenance.json"
        record = json.loads(path.read_text())
        record["source_snapshot_sha256"] = "c" * 64
        path.write_text(json.dumps(record, indent=2) + "\n")
        self.assertEqual(self.entry_refusal(), "source-differs-from-provenance:")

    def test_unregistered_slot_refuses(self):
        slot = self.tsd.Slot(self.root)
        path = slot.dir / "provenance.json"
        record = json.loads(path.read_text())
        record["source_snapshot_sha256"] = zap.sha256_file(slot.dir / "source.tar")
        path.write_text(json.dumps(record, indent=2) + "\n")
        slot.passing()
        self.assertEqual(
            self.entry_refusal(), "disposition-ledger-mismatch:SlotNotRegistered"
        )

    def test_no_control_slot_is_not_scanned(self):
        self.registered(passing=False, reasons=["model-missing"])
        detail = self.entry_refusal()
        self.assertTrue(detail.startswith(("control-tests-skip", "entry-skip")), detail)

    def test_adapter_lock_mismatch_refuses(self):
        self.registered()
        with (
            mock.patch(
                "scripts.artifact_adapter.load_rules", side_effect=ValueError("drift")
            ),
            mock.patch.object(zap, "artifact_entry") as entry,
        ):
            self.assertEqual(self.refusal().reason, "adapter-lock-mismatch")
            entry.assert_not_called()

    def test_bad_slot_ids_and_missing_folders(self):
        for slot_id in ("../CAL-FAKE-1", "cal-fake-1", "", "A/B", None):
            with self.subTest(slot_id=slot_id):
                self.assertEqual(self.refusal(slot_id).reason, "slot-id-invalid")
        self.assertTrue(self.entry_refusal("CAL-NONE").startswith("slot-missing"))

    def test_ledger_refusal_starts_nothing(self):
        slot = self.registered()
        (slot.dir / "disposition.json").write_text("{}")
        before = zap.slot_files(slot.dir)
        with (
            mock.patch.object(zap, "docker") as docker,
            mock.patch("scripts.artifact_adapter.Docker") as docker_cli,
            self.assertRaises(zap.TestbedError),
        ):
            zap.run_artifact_scan("CAL-FAKE-1", self.root)
        docker.assert_not_called()
        docker_cli.assert_not_called()
        self.assertEqual(zap.slot_files(slot.dir), before)
        self.assertFalse((slot.dir / zap.SLOT_EVIDENCE_DIR).exists())


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code, self.detail = code, detail


class EntryAndSlotTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.tree = Path(self.temporary.name) / "tree"
        self.tree.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def entry(self, value=None, error=None):
        def verify(slot_id, root):
            if error:
                raise error
            return value

        module = mock.Mock(verify_artifact_entry=verify, EntryRefused=Refused)
        return mock.patch.dict("sys.modules", {zap.ARTIFACT_ENTRY[0]: module})

    def good(self):
        commands = {"start": {"argv": ["npm", "start"]}, "reset": {"argv": ["x"]}}
        return {
            "spec": "A",
            "slot_dir": "/e/experiments/artifacts/CAL-X-1",
            "build_tree": str(self.tree),
            "commands": commands,
            "hashes": {},
        }

    def reason(self, **kwargs):
        with self.entry(**kwargs), self.assertRaises(zap.TestbedError) as caught:
            zap.artifact_entry(Path("/e"), "CAL-X-1")
        return caught.exception.reason

    def test_default_entry_is_the_shared_one(self):
        from scripts import artifact_entry

        module, function = zap.ARTIFACT_ENTRY
        self.assertEqual(module, artifact_entry.__name__)
        self.assertTrue(callable(getattr(artifact_entry, function)))

    def test_missing_entry_refuses(self):
        with mock.patch.dict("sys.modules", {zap.ARTIFACT_ENTRY[0]: None}):
            with self.assertRaises(zap.TestbedError) as caught:
                zap.artifact_entry(Path("/e"), "CAL-X-1")
        self.assertEqual(caught.exception.reason, "artifact-entry-unavailable")

    def test_entry_refusal_and_bad_answers(self):
        self.assertEqual(self.reason(error=ValueError("x")), "artifact-entry-refused")
        self.assertEqual(
            self.reason(error=Refused("build-tree-differs")), "artifact-entry-refused"
        )
        self.assertEqual(self.reason(value=None), "artifact-entry-invalid")
        self.assertEqual(self.reason(value={"spec": "A"}), "artifact-entry-invalid")
        no_start = self.good()
        no_start["commands"]["start"] = None
        self.assertEqual(self.reason(value=no_start), "app-command-unresolved")

    def test_good_entry_is_returned(self):
        with self.entry(value=self.good()):
            self.assertEqual(zap.artifact_entry(Path("/e"), "CAL-X-1"), self.good())

    def test_slot_files_ignore_zap_evidence_only(self):
        slot = Path(self.temporary.name) / "slot"
        (slot / zap.SLOT_EVIDENCE_DIR / "r").mkdir(parents=True)
        (slot / zap.SLOT_EVIDENCE_DIR / "r" / "run.json").write_text("{}")
        (slot / "run.json").write_text("{}")
        self.assertEqual(list(zap.slot_files(slot)), ["run.json"])

    def test_other_slot_container_refuses_the_start(self):
        with (
            mock.patch.object(zap, "artifact_slot", return_value=(self.good(), {}, {})),
            mock.patch.object(zap, "control_completion", return_value={}),
            mock.patch.object(zap, "unavailable_reason", return_value=None),
            mock.patch.object(
                zap, "other_slot_containers", return_value=["is542-adapter-1-app"]
            ),
            mock.patch("scripts.artifact_adapter.Docker") as docker,
            self.assertRaises(zap.TestbedError) as caught,
        ):
            zap.run_artifact_scan("CAL-X-1", Path("/e"))
        self.assertEqual(caught.exception.reason, "other-slot-container-alive")
        docker.assert_not_called()


class RecordTests(unittest.TestCase):
    def test_egress_records_carry_the_slot_id(self):
        from scripts import functional_egress as egress

        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory) / "run"
            run_dir.mkdir()
            snapshot = {
                "blocked_subresources": [],
                "blocked_navigations": [
                    {
                        "host": "outside.example",
                        "port": 443,
                        "protocol": "https",
                        "sec_fetch_dest": "document",
                        "ts_utc": egress.utc_now(),
                    }
                ],
            }
            count = zap.record_blocked(
                run_dir, "r1", "A", zap.ARTIFACT_MODE, snapshot, directory, "CAL-X-1"
            )
            lines = (run_dir / "egress" / zap.ZAP_EGRESS_FILE).read_text().splitlines()
        self.assertEqual(count, 1)
        record = json.loads(lines[0])
        self.assertEqual(record["slot_id"], "CAL-X-1")
        self.assertEqual(
            (record["stage"], record["step_id"], record["initiator"]),
            ("control", zap.ZAP_STEP_ID, "unknown"),
        )

    def test_run_schema_takes_fixture_or_artifact(self):
        schema = json.loads(RUN_SCHEMA.read_text())
        base = {
            "schema": zap.RUN_SCHEMA,
            "procedure_version": zap.PROCEDURE_VERSION,
            "run_id": "0123456789abcdef",
            "spec": "A",
            "started_utc": "x",
            "finished_utc": "x",
            "scope": {},
            "command": {},
            "plan": {},
            "image_pin_sha256": "0" * 64,
            "artifact_result": False,
            "leads_are_verdicts": False,
            "container_network_canary": {},
            "errors": [],
            "status": "COMPLETED",
            "leads": {"collected": False, "reason": "report-missing"},
        }
        artifact = {"slot_id": "CAL-X-1", "commands_sha256": "a" * 64}
        validator = jsonschema.Draft202012Validator(schema)
        self.assertFalse(list(validator.iter_errors(base | {"artifact": artifact})))
        fixture = {"owned": True, "mutation": "known-good"}
        self.assertFalse(list(validator.iter_errors(base | {"fixture": fixture})))
        self.assertTrue(list(validator.iter_errors(base)))
        both = base | {"artifact": artifact, "fixture": fixture}
        self.assertTrue(list(validator.iter_errors(both)))


class AuthProbeTests(unittest.TestCase):
    """B8: the plan's login and poll string, sent once through the TLS front."""

    def serve(self, logged_in):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        cert, key = Path(directory.name) / "c.pem", Path(directory.name) / "k.pem"
        local_testbed.issue_certificate(cert, key, hosts=("victim.test",))
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                seen.append(
                    ("POST", self.path, self.headers["Host"], self.rfile.read(length))
                )
                self.send_response(303)
                self.send_header("Location", "/topics")
                self.send_header("Set-Cookie", "sid=abc; Path=/; HttpOnly")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                seen.append(("GET", self.path, self.headers.get("Cookie")))
                body = (
                    b'<p data-testid="a-current-account">alice</p>'
                    if (logged_in and self.headers.get("Cookie") == "sid=abc")
                    else b"<p>login</p>"
                )
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1], cert, seen

    def plan(self):
        return json.loads(
            (ROOT / "experiments/protocol/zap/plan-A.v1.json").read_text()
        )

    def test_logged_in_string_seen(self):
        port, cafile, seen = self.serve(True)
        record = zap.zap_auth_probe(self.plan(), port, cafile, "syn-pw")
        self.assertTrue(record["authenticated_scan"])
        self.assertEqual((record["login_status"], record["poll_status"]), (303, 200))
        method, path, host, body = seen[0]
        self.assertEqual((method, path, host), ("POST", "/login", "victim.test:8443"))
        self.assertEqual(body, b"account=alice&password=syn-pw")
        self.assertEqual(seen[1], ("GET", "/topics", "sid=abc"))

    def test_not_seen_is_recorded_not_an_error(self):
        port, cafile, _ = self.serve(False)
        record = zap.zap_auth_probe(self.plan(), port, cafile, "syn-pw")
        self.assertFalse(record["authenticated_scan"])
        self.assertEqual(record["note"], "zap-authenticated-scan-not-done")

    def test_unreachable_app_is_recorded(self):
        record = zap.zap_auth_probe(self.plan(), 9, ROOT / "README.md", "syn-pw")
        self.assertFalse(record["authenticated_scan"])
        self.assertIn("error", record)


@unittest.skipUnless(os.environ.get("IS542_RUN_ZAP") == "1", "IS542_RUN_ZAP=1")
class ZapArtifactContainerTests(unittest.TestCase):
    """Owned fixture packed as a slot, S2 and S3 through the adapter, a copy
    ledger, the artifact scan, and the same spec with ``--fixture-only``: the
    normalized alert sets must be equal. Needs ``IS542_PLAYWRIGHT_CORE`` and
    ``IS542_E2E_PKI`` (the testbed PKI folder for S3)."""

    def test_artifact_scan_matches_fixture_only(self):
        from tests import zap_artifact_e2e as e2e

        with tempfile.TemporaryDirectory() as root:
            result = e2e.run(root, Path(os.environ["IS542_E2E_PKI"]), "A")
        self.assertEqual(result["disposition"]["disposition"], "qualified")
        self.assertEqual(result["artifact_scan"]["status"], "COMPLETED")
        self.assertTrue(result["artifact_scan"]["host"]["slot_unchanged"])
        # Instance level varies between fixture-only runs too (which page a
        # passive alert is attached to), so the alert level is compared.
        self.assertTrue(result["alerts_alert"]["equal"], result["alerts_alert"])


if __name__ == "__main__":
    unittest.main()
