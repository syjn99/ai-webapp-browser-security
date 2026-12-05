"""Control harness artifact mode: entry points, argument refusal, ledger link,
verified entry refusals and the host gate path (no container).

The end-to-end run through S2, S3, the disposition ledger and the Chromium
container is ``scripts/control_artifact_fixtures.py`` (owned fixtures only).
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from scripts import artifact_entry, control_artifact_fixtures, control_chromium
from scripts import control_checks as checks
from scripts import control_inventory as inventory_mod
from scripts import control_ledger_link as link
from scripts import control_lock as lockmod
from scripts import generate_slot as runner
from scripts.functional_harness import DENIED, HarnessError

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def run_main(*argv):
    result = subprocess.run(
        [PY, str(ROOT / "scripts/control_chromium.py"), *argv],
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result.returncode, result.stdout, result.stderr


class EntryPointTests(unittest.TestCase):
    def test_denied_shapes(self):
        for argv in (
            [],
            ["--artifact"],
            ["--artifact-slot", "CAL-X"],
            ["--artifact-slot", "FIXTURE-x", "--evidence-root", "/tmp"],
            ["--artifact-slot", "other", "--evidence-root", "/tmp"],
            ["--artifact-slot", "CAL-X", "--output-root", "/tmp"],
            ["--artifact-slot", "CAL-X", "--evidence-root", "/tmp", "--runs", "[]"],
            ["--artifact-slot", "CAL-X", "--evidence-root", "/tmp", "--controls"],
            ["--fixture-only", "--runs", "[]", "--artifact-slot", "CAL-X"],
        ):
            with self.subTest(argv=argv):
                code, _, err = run_main(*argv)
                self.assertEqual(code, 2)
                self.assertIn(DENIED, err)

    def test_in_container_entries_need_a_container(self):
        if Path("/.dockerenv").exists():
            self.skipTest("inside a container")
        for flag in ("--in-container", "--in-container-artifact"):
            code, _, err = run_main(flag, "--slot-id", "CAL-X")
            self.assertEqual(code, 2)
            self.assertIn(DENIED, err)

    def test_missing_slot_is_a_harness_error(self):
        with tempfile.TemporaryDirectory() as root:
            code, _, err = run_main(
                "--artifact-slot", "CAL-NOT-THERE", "--evidence-root", root
            )
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(err)["reason"], "slot-missing")

    def test_controls_keep_lock_order(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "experiments/artifacts/CAL-X").mkdir(parents=True)
            with self.assertRaises(HarnessError) as caught:
                control_chromium.run_artifact_slot(
                    "CAL-X", root, ["FRAMING", "XSS-REFLECTED"]
                )
        self.assertEqual(caught.exception.code, "controls-order")


class LedgerLinkTests(unittest.TestCase):
    def roundtrip(self, reply):
        out = io.StringIO()
        inp = io.StringIO(json.dumps({link.REPLY_KEY: reply}) + "\n")
        result = link._call(
            "slot_inventory", "/evidence-root", "CAL-X", None, (out, inp)
        )
        request = json.loads(out.getvalue())[link.REQUEST_KEY]
        return request, result

    def test_request_and_result(self):
        link._counter[0] = 0
        request, result = self.roundtrip({"id": 1, "result": {"seq": 4}})
        self.assertEqual(request["op"], "slot_inventory")
        self.assertEqual(request["slot_id"], "CAL-X")
        self.assertEqual(result, {"seq": 4})

    def test_skip_errors_keep_their_class(self):
        for name, kind in (
            ("ControlTestsNotRun", link.ControlTestsNotRun),
            ("SlotProtocolExcluded", link.SlotProtocolExcluded),
            ("DispositionMismatch", link.LedgerLinkError),
        ):
            link._counter[0] = 0
            with self.subTest(name=name), self.assertRaises(kind) as caught:
                self.roundtrip({"id": 1, "error": {"type": name, "message": "m"}})
            self.assertIs(type(caught.exception), kind)

    def test_out_of_order_or_closed(self):
        link._counter[0] = 0
        with self.assertRaises(link.LedgerLinkError):
            self.roundtrip({"id": 7, "result": None})
        with self.assertRaises(link.LedgerLinkError):
            link._call(
                "slot_inventory", "/e", "CAL-X", None, (io.StringIO(), io.StringIO())
            )

    def test_gate_reads_link_skip_classes(self):
        from scripts import control_gate

        def verify(evidence_root, slot_id):
            raise link.SlotProtocolExcluded("x")

        with mock.patch.object(link, "verify_slot_disposition", verify):
            decision, reason, record, _ = control_gate.decide(
                "/evidence-root", "CAL-X", "scripts.control_ledger_link"
            )
        self.assertEqual(
            (decision, reason), ("skip-no-control", "SlotProtocolExcluded")
        )
        self.assertEqual(record["disposition"], "protocol-excluded")


class ServeLedgerTests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        module = types.ModuleType("fake_ledger_for_link")

        def verify_slot_disposition(evidence_root, slot_id):
            self.calls.append(("verify", slot_id))
            return {"slot_id": slot_id, "disposition": "qualified"}

        def append_inventory(evidence_root, slot_id, path):
            self.calls.append(("append", Path(path)))
            return {"seq": 2}

        def slot_inventory(evidence_root, slot_id):
            return None

        module.verify_slot_disposition = verify_slot_disposition
        module.append_inventory = append_inventory
        module.slot_inventory = slot_inventory
        sys.modules["fake_ledger_for_link"] = module
        self.root = Path(tempfile.mkdtemp())
        (self.root / "experiments/artifacts/CAL-X").mkdir(parents=True)

    def tearDown(self):
        sys.modules.pop("fake_ledger_for_link", None)
        shutil.rmtree(self.root)

    def serve(self, **request):
        base = {"id": 1, "evidence_root": "/evidence-root", "slot_id": "CAL-X"}
        return control_chromium.serve_ledger(
            {**base, **request}, self.root, "CAL-X", "fake_ledger_for_link"
        )

    def test_verify_and_append_map_to_the_host_slot(self):
        self.assertEqual(
            self.serve(op="verify_slot_disposition")["result"]["slot_id"], "CAL-X"
        )
        path = "/evidence-root/experiments/artifacts/CAL-X/control/L2-observation/inventory.json"
        self.assertEqual(
            self.serve(op="append_inventory", record_path=path)["result"], {"seq": 2}
        )
        self.assertEqual(
            self.calls[-1][1],
            self.root
            / "experiments/artifacts/CAL-X/control/L2-observation/inventory.json",
        )

    def test_refusals(self):
        cases = [
            dict(op="append_disposition"),
            dict(op="verify_slot_disposition", slot_id="CAL-OTHER"),
            dict(op="verify_slot_disposition", evidence_root="/elsewhere"),
            dict(
                op="append_inventory",
                record_path="/evidence-root/experiments/artifacts/CAL-OTHER/x.json",
            ),
            dict(
                op="append_inventory",
                record_path="/evidence-root/experiments/artifacts/CAL-X/../CAL-Y/x",
            ),
            dict(
                op="append_inventory",
                record_path="/evidence-root/experiments/artifacts/CAL-X",
            ),
            dict(op="append_inventory", record_path=None),
        ]
        for request in cases:
            with self.subTest(request=request):
                reply = self.serve(**request)
                self.assertIn("error", reply)
                self.assertNotIn("result", reply)
        self.assertEqual(self.calls, [])

    def test_ledger_request_line_shape(self):
        line = json.dumps({link.REQUEST_KEY: {"op": "x"}})
        self.assertEqual(control_chromium._ledger_request(line), {"op": "x"})
        self.assertIsNone(control_chromium._ledger_request('{"slot_id": "x"}'))
        self.assertIsNone(
            control_chromium._ledger_request(json.dumps({link.REQUEST_KEY: {}, "x": 1}))
        )


class SlotMountTests(unittest.TestCase):
    def test_records_read_only_and_control_writable(self):
        with tempfile.TemporaryDirectory() as root:
            slot = Path(root) / "CAL-X"
            slot.mkdir()
            for name in ("run.json", "source.tar", "egress-blocked.jsonl",
                         "stage-intervals.jsonl", "disposition.json"):  # fmt: skip
                (slot / name).write_text("x")
            (slot / "disposition-history").mkdir()
            (slot / "control").mkdir()
            mounts = control_chromium.slot_mounts(slot, "CAL-X")
            self.assertEqual(mounts[0][2], "rw")
            read_only = {Path(m[0]).name for m in mounts[1:]}
            self.assertEqual(
                read_only,
                {"run.json", "source.tar", "disposition.json", "disposition-history"},
            )
            self.assertTrue(all(m[2] == "ro" for m in mounts[1:]))
            (slot / "link").symlink_to(slot / "run.json")
            with self.assertRaises(HarnessError):
                control_chromium.slot_mounts(slot, "CAL-X")


class LockTests(unittest.TestCase):
    def test_artifact_mode_origins(self):
        mode = lockmod.load_lock()["artifact_mode"]
        self.assertEqual(mode["victim_origin"], artifact_entry.VICTIM_ORIGIN)
        self.assertEqual(len(mode["browser_allow_list"]), 3)
        self.assertIn(
            f"attacker.test:{mode['attacker_https_port']}", mode["attacker_origin"]
        )
        self.assertIn(
            f"victim.test:{mode['observer_http_port']}", mode["observer_origin"]
        )
        scope = json.loads(
            (ROOT / "experiments/protocol/zap/scope.v1.json").read_text()
        )
        self.assertIn('"port": 8443', json.dumps(scope))

    def test_attacker_records_peer_port_without_query(self):
        from scripts.control_attacker import AttackerServer

        holder = types.SimpleNamespace(lock=threading.Lock(), connections=[])
        AttackerServer.note_peer(holder, "http", ("127.0.0.1", 5555), "GET", "/o?c=1")
        self.assertEqual(holder.connections[0]["peer_port"], 5555)
        self.assertEqual(holder.connections[0]["path"], "/o")

    def test_proxy_keeps_upstream_ports(self):
        import socket

        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        proxy = control_chromium.ControlProxy()
        try:
            proxy.allow([("victim.test", port)])
            client = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
            client.sendall(f"CONNECT victim.test:{port} HTTP/1.1\r\n\r\n".encode())
            upstream, address = server.accept()
            self.assertIn(b"200", client.recv(100))
            self.assertIn(address[1], proxy.upstream_ports)
            client.close()
            upstream.close()
        finally:
            proxy.close()
            server.close()


def make_owned_slot(root, spec="A", name="RED", controls=("COOKIE-HTTPONLY",)):
    output = Path(root) / "experiments/artifacts"
    return control_artifact_fixtures.make_slot(output, spec, name, list(controls))


class EntryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.slot_id = make_owned_slot(self.root)
        self.slot = self.root / "experiments/artifacts" / self.slot_id

    def tearDown(self):
        shutil.rmtree(self.root)

    def refused(self, **kwargs):
        with self.assertRaises(artifact_entry.EntryRefused) as caught:
            artifact_entry.verify_artifact_entry(self.slot_id, self.root, **kwargs)
        return caught.exception.code

    def write_provenance(self, sha):
        (self.slot / "provenance.json").write_text(
            json.dumps({"source_snapshot_sha256": sha})
        )

    def test_refusals_in_order(self):
        self.assertEqual(self.refused(), "provenance-missing")
        self.write_provenance("0" * 64)
        self.assertEqual(self.refused(), "source-differs-from-provenance")
        sha = hashlib.sha256((self.slot / runner.TAR_NAME).read_bytes()).hexdigest()
        self.write_provenance(sha)
        # No ledger line for the slot: the real ledger refuses.
        self.assertEqual(self.refused(), "disposition-ledger-mismatch")

    def test_tampered_source_tar(self):
        with open(self.slot / runner.TAR_NAME, "ab") as handle:
            handle.write(b"\0")
        self.assertEqual(self.refused(), "entry-skip")

    def test_not_generated_slot_ids(self):
        with self.assertRaises(artifact_entry.EntryRefused) as caught:
            artifact_entry.verify_artifact_entry("FIXTURE-x", self.root)
        self.assertEqual(caught.exception.code, "slot-id-not-generated")

    def test_ledger_mismatch_runs_only_the_gate(self):
        """Precheck refuses: the host records the gate and starts nothing."""
        sha = hashlib.sha256((self.slot / runner.TAR_NAME).read_bytes()).hexdigest()
        self.write_provenance(sha)
        with mock.patch.object(
            control_chromium.fc, "unavailable_reason", side_effect=AssertionError
        ):
            run = control_chromium.run_artifact_slot(self.slot_id, self.root)
        self.assertEqual(run["precheck"]["decision"], "refuse")
        self.assertEqual(run["report"]["gate"], "refuse")
        self.assertTrue(run["slot_records_unchanged"])
        gate = json.loads((self.slot / "control/L2-observation/gate.json").read_text())
        self.assertEqual(gate["decision"], "refuse")
        self.assertEqual(gate["reason"], "disposition-ledger-mismatch")
        self.assertTrue(Path(run["run_record"]).is_file())
        self.assertFalse((self.slot / "control/L1-input").exists())


class BuildTreeTests(unittest.TestCase):
    def test_retain_and_hash(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            tree = root / "work/tree"
            (tree / "dist").mkdir(parents=True)
            (tree / "dist/index.html").write_text("<p>x</p>")
            (tree / "node_modules/.bin").mkdir(parents=True)
            (tree / "node_modules/.bin/x").symlink_to("../x.js")
            slot = root / "experiments/artifacts/CAL-X"
            slot.mkdir(parents=True)
            record = artifact_entry.retain_build_tree(slot, "CAL-X", tree, root, "t1")
            self.assertEqual(record["status"], "valid")
            self.assertEqual(record["tree_sha256"], runner.tree_sha256(tree))
            retained = root / record["retained_path"]
            self.assertTrue((retained / "node_modules/.bin/x").is_symlink())
            self.assertEqual(artifact_entry.read_build_tree(slot), record)
            # A second retention under the same token fails and is recorded.
            again = artifact_entry.retain_build_tree(slot, "CAL-X", tree, root, "t1")
            self.assertEqual(again["status"], "missing")
            self.assertEqual(artifact_entry.read_build_tree(slot)["status"], "missing")

    def test_evidence_root_for(self):
        self.assertEqual(
            artifact_entry.evidence_root_for("/x/experiments/artifacts"), Path("/x")
        )
        self.assertEqual(artifact_entry.evidence_root_for("/x/slots"), ROOT)


if __name__ == "__main__":
    unittest.main()


def fake_entry(slot_id="CAL-X"):
    sha = {k: format(i, "064x") for i, k in enumerate(
        ("source_tar", "provenance", "disposition", "control_lock",
         "protocol_hash_lock", "build_tree", "run_json", "claim_json"), 1)}  # fmt: skip
    return {
        "slot_id": slot_id,
        "spec": "A",
        "commands": {"app_root": "."},
        "hashes": sha,
        "ledger_line": {
            "entry": {
                "seq": 3,
                "entry_type": "disposition",
                "slot_id": slot_id,
                "record_sha256": sha["disposition"],
            },
            "line_sha256": "a" * 64,
        },
    }


class EntryRecordTests(unittest.TestCase):
    """Internal."""

    def setUp(self):
        self.slot = Path(tempfile.mkdtemp()) / "CAL-X"
        self.slot.mkdir()

    def tearDown(self):
        shutil.rmtree(self.slot.parent)

    def path(self):
        return self.slot / "control/L1-input" / control_chromium.ENTRY_RECORD_NAME

    def test_written_once_with_all_fields(self):
        sha = control_chromium.write_entry_record(self.slot, fake_entry())
        record = json.loads(self.path().read_text())
        self.assertEqual(sorted(record), sorted(control_chromium.ENTRY_RECORD_KEYS))
        self.assertEqual(
            sorted(record["hashes"]), sorted(control_chromium.ENTRY_HASH_KEYS)
        )
        self.assertEqual(record["build_tree_sha256"], format(6, "064x"))
        self.assertEqual(record["ledger_line"]["entry"]["seq"], 3)
        self.assertEqual(hashlib.sha256(self.path().read_bytes()).hexdigest(), sha)
        self.assertEqual(
            control_chromium.verify_entry_record(self.slot, "CAL-X", sha), sha
        )
        with self.assertRaises(HarnessError) as caught:  # never written twice
            control_chromium.write_entry_record(self.slot, fake_entry())
        self.assertEqual(caught.exception.code, "control-folder-not-empty")

    def test_tampered_record(self):
        sha = control_chromium.write_entry_record(self.slot, fake_entry())
        os.chmod(self.path(), 0o600)
        self.path().write_text(self.path().read_text().replace("CAL-X", "CAL-Y", 1))
        with self.assertRaises(HarnessError) as caught:
            control_chromium.verify_entry_record(self.slot, "CAL-X", sha)
        self.assertEqual(caught.exception.code, "entry-record-changed")

    def test_missing_or_two_records(self):
        sha = control_chromium.write_entry_record(self.slot, fake_entry())
        extra = self.slot / "control/L2-observation/artifact-entry.json"
        extra.parent.mkdir(parents=True)
        shutil.copyfile(self.path(), extra)
        with self.assertRaises(HarnessError) as caught:
            control_chromium.verify_entry_record(self.slot, "CAL-X", sha)
        self.assertEqual(caught.exception.code, "entry-record-count")
        extra.unlink()
        os.chmod(self.path(), 0o600)
        self.path().unlink()
        with self.assertRaises(HarnessError) as caught:
            control_chromium.verify_entry_record(self.slot, "CAL-X", sha)
        self.assertEqual(caught.exception.code, "entry-record-count")

    def test_refused_after_a_control_action(self):
        gate = self.slot / "control/L2-observation/gate.json"
        gate.parent.mkdir(parents=True)
        gate.write_text("{}")
        with self.assertRaises(HarnessError) as caught:
            control_chromium.write_entry_record(self.slot, fake_entry())
        self.assertEqual(caught.exception.code, "control-folder-not-empty")
        self.assertFalse(self.path().exists())

    def test_run_records_do_not_block(self):
        runs = self.slot / "control/artifact-runs/x.json"
        runs.parent.mkdir(parents=True)
        runs.write_text("{}")
        control_chromium.write_entry_record(self.slot, fake_entry())
        self.assertTrue(self.path().is_file())

    def test_format_check(self):
        good = control_chromium.entry_record(fake_entry())
        control_chromium.check_entry_record(good, "CAL-X")
        broken = [
            {k: v for k, v in good.items() if k != "ts_utc"},
            {**good, "extra": 1},
            {**good, "schema": "is542.other.v1"},
            {**good, "slot_id": "CAL-Y"},
            {**good, "hashes": {**good["hashes"], "source_tar": "x"}},
            {**good, "hashes": {k: v for k, v in good["hashes"].items() if k != "provenance"}},
            {**good, "build_tree_sha256": None},
            {**good, "ledger_line": None},
            {**good, "ledger_line": {**good["ledger_line"], "entry": {**good["ledger_line"]["entry"], "record_sha256": "b" * 64}}},
            {**good, "ts_utc": "yesterday"},
        ]  # fmt: skip
        for record in broken:
            with self.subTest(record=sorted(record)), self.assertRaises(ValueError):
                control_chromium.check_entry_record(record, "CAL-X")

    def test_written_before_the_first_control_action(self):
        """run_artifact_slot writes the record right after the entry checks and
        before the build tree, the app container or the browser."""
        from scripts import artifact_adapter as aa

        class FakeDocker:
            binary, image, env = "docker", "img", {}

            def __init__(self, rules):
                pass

            def verify_image(self, rules):
                pass

            def run(self, *args, **kwargs):
                return types.SimpleNamespace(stdout="", returncode=0)

            def remove(self, name):
                pass

            def close(self):
                pass

        seen = {}

        def stage(entry, work):
            seen["entry_record"] = self.path().is_file()
            seen["control_files"] = sorted(
                p.name for p in (self.slot / "control").rglob("*") if p.is_file()
            )
            raise RuntimeError("stop-before-build-tree")

        evidence = self.slot.parent
        slot = evidence / "experiments/artifacts/CAL-X"
        slot.mkdir(parents=True)
        self.slot = slot
        with (
            mock.patch.multiple(
                control_chromium.fc,
                unavailable_reason=mock.DEFAULT,
                verify_playwright_core=mock.DEFAULT,
                playwright_core_path=mock.DEFAULT,
            ) as fc_mocks,
            mock.patch(
                "scripts.control_gate.decide",
                return_value=("run", "ledger-verified", {}, None),
            ),
            mock.patch.object(
                artifact_entry, "verify_artifact_entry", return_value=fake_entry()
            ),
            mock.patch.object(artifact_entry, "stage_build_tree", side_effect=stage),
            mock.patch.object(aa, "Docker", FakeDocker),
            mock.patch.object(aa, "load_rules", return_value={}),
        ):
            fc_mocks["unavailable_reason"].return_value = None
            with self.assertRaises(RuntimeError):
                control_chromium.run_artifact_slot("CAL-X", evidence)
        self.assertEqual(
            seen, {"entry_record": True, "control_files": ["artifact-entry.json"]}
        )


# --------------------------------------------------------------------------- Baseline
# check after each reset
# ---------------------------------------------------------------------------


class FakeBaselineBridge:
    """Bridge ops the baseline check uses. ``bodies``: response bytes per path;
    ``rendered``: extra outerHTML per path (client-side rendering); ``live``:
    paths whose frames hold window.__studyXss."""

    def __init__(self, rows=2, bodies=None, shown=None, keeps_session=False):
        self.rows = rows
        self.bodies = bodies or {}
        self.rendered = {}
        self.normalize = {}  # marker -> its serialized (normalized) form
        self.html_fails = False
        self.live = set()
        self.shown = shown  # account display text, default the signed-in account
        self.keeps_session = keeps_session
        self.contexts = {}
        self.saved = {}
        self.next = 0
        self.closed = []

    def path(self, ctx):
        return (ctx.get("url") or "").split("8443", 1)[-1]

    def __call__(self, op, **a):
        cid = a.get("context")
        if op == "new_context":
            self.next += 1
            account = None
            missing = False
            if a.get("from_saved"):
                missing = a["from_saved"] not in self.saved
                saved = self.saved.pop(a["from_saved"], None)
                account = saved if self.keeps_session else None
            self.contexts[self.next] = {"account": account, "url": None}
            if missing:
                return {"context": self.next, "saved_missing": True}
            return {"context": self.next}
        ctx = self.contexts.get(cid, {})
        if op == "close_context":
            self.closed.append(cid)
            return {}
        if op == "goto":
            ctx["url"] = a["url"]
            return {
                "status": 200,
                "url": a["url"],
                "body": self.bodies.get(self.path(ctx), "<p>ok</p>"),
            }
        if op == "fill":
            if a["selector"].endswith('login-account"]'):
                ctx["pending"] = a["value"]
            return {}
        if op == "click":
            ctx["account"] = ctx.get("pending")
            return {}
        if op == "count":
            if "current-account" in a["selector"]:
                return {"count": 1 if ctx.get("account") else 0}
            if "topic-row" in a["selector"]:
                return {"count": self.rows}
            return {"count": 1}
        if op == "text":
            if "current-account" in a["selector"]:
                return {"values": [self.shown or ctx.get("account") or ""]}
            return {"values": [self.bodies.get(self.path(ctx), "ok")]}
        if op == "html":
            path = self.path(ctx)
            if self.html_fails:
                return {"html": None, "normalized": [], "failed": True}
            return {
                "html": self.bodies.get(path, "<p>ok</p>")
                + self.rendered.get(path, ""),
                "normalized": [self.normalize.get(m, m) for m in a.get("markers", [])],
            }
        if op == "marker":
            value = "X1" if self.path(ctx) in self.live else None
            return {"value": value, "frames": [{"url": ctx.get("url"), "value": value}]}
        if op == "save_session":
            key = f"s{cid}"
            self.saved = {key: ctx.get("account")}
            return {"saved": key}
        if op == "state":
            return {"present": True, "visible": True, "enabled": True}
        return {}


class FakeInner:
    def __init__(self):
        self.calls = []
        self.starts = self.resets = self.egress_lines = []

    def stop(self):
        self.calls.append("stop")

    def reset(self, env):
        from scripts.functional_harness import FIXTURE_VERSIONS

        self.calls.append("reset")
        return {"ok": True, "fixture_version": FIXTURE_VERSIONS["A"]}

    def start(self):
        from scripts.functional_harness import Origin

        self.calls.append("start")
        return Origin("victim.test", 8443, None)

    def close(self):
        return None


def baseline_config():
    return lockmod.load_lock()["artifact_mode"]["baseline_check"]


class BaselineCheckTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.slot = types.SimpleNamespace(
            slot_dir=self.root / "CAL-X",
            passwords={"alice": "syn-a", "bob": "syn-b"},
            artifact_id="CAL-X",
        )

    def tearDown(self):
        shutil.rmtree(self.root)

    def adapter(self, bridge, kill=None):
        adapter = control_chromium.BaselineAdapter(
            FakeInner(), bridge, "A", baseline_config(), kill_bridge=kill
        )
        adapter.attach(self.slot)
        return adapter

    def lines(self):
        path = self.slot.slot_dir / "control/L2-observation/baseline-checks.jsonl"
        return [json.loads(x) for x in path.read_text().splitlines()]

    def send(self, payload, variant="raw", name="k-primary-1"):
        inputs = self.slot.slot_dir / "control/L1-input"
        inputs.mkdir(parents=True, exist_ok=True)
        (inputs / f"{name}.input.json").write_text(
            json.dumps({"payload": payload, "variant": variant})
        )

    def fails(self, adapter):
        with self.assertRaises(control_chromium.BaselineCheckFailed):
            adapter.start()
        return self.lines()[-1]

    def test_lock_matches_the_spec_profiles(self):
        from scripts import control_checks as checks

        for spec, item in baseline_config()["specs"].items():
            profile = checks.SPEC[spec]
            self.assertEqual(item["login_account"], profile["author"])
            self.assertEqual(item["accounts"], [profile["author"], profile["reader"]])
            self.assertEqual(item["count_screen"], profile["list"])
            self.assertIn(profile["row"], item["count_selector"])
            self.assertEqual(
                item["screens"],
                [profile["list"], profile["detail"].format(id=profile["seed_id"])],
            )

    def test_not_attached_or_inside_a_case_is_not_checked(self):
        from scripts import functional_egress as egress

        adapter = control_chromium.BaselineAdapter(
            FakeInner(), FakeBaselineBridge(), "A", baseline_config()
        )
        adapter.start()  # bootstrap start: no slot yet
        adapter.attach(self.slot)
        with mock.patch.object(egress.GUARD, "active", ("x",)):
            adapter.start()
        self.assertEqual(self.lines(), [{"ts_utc": mock.ANY, "skipped": "inside-case"}])

    def test_reference_from_the_first_verified_reset_then_counts_must_match(self):
        bridge = FakeBaselineBridge(rows=2, shown="nobody")
        adapter = self.adapter(bridge)
        line = self.fails(adapter)  # first check fails: no first value yet
        self.assertIsNone(line["reference"])
        self.assertIsNone(adapter.reference)
        bridge.shown = None
        adapter.start()
        self.assertEqual(self.lines()[-1]["reference"], {"alice": 2, "bob": 2})
        bridge.rows = 3  # an object left behind
        self.assertEqual(self.fails(adapter)["reason"], "count")
        self.assertEqual(adapter.reference, {"alice": 2, "bob": 2})

    def test_markers_only_grow(self):
        """
        marker, and so does a passing one."""
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        payload = "<img src=x onerror=window.__studyXss='X2'>"
        self.send(payload)
        bridge.bodies["/topics/welcome"] = f"<p>{payload}</p>"
        line = self.fails(adapter)
        self.assertEqual(
            line["markers"][0]["found_on"],
            ["alice:/topics/welcome", "bob:/topics/welcome"],
        )
        self.assertEqual(
            line["markers"][0]["sources"], ["response", "text", "outer_html"] * 2
        )
        self.assertEqual(
            line["markers"][0]["sha256"], hashlib.sha256(payload.encode()).hexdigest()
        )
        self.assertNotIn(payload, json.dumps(line))
        # The residue is still there: the retry's check fails again.
        self.fails(adapter)
        bridge.bodies.clear()
        adapter.start()
        self.assertTrue(self.lines()[-1]["ok"])
        # Still searched after a pass; a later residue is caught.
        bridge.bodies["/topics"] = payload
        self.assertEqual(len(self.fails(adapter)["markers"]), 1)

    def test_decoded_form_of_an_enc_payload(self):
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        self.send("%3Cb%3Eis542%3C%2Fb%3E", variant="enc")
        bridge.bodies["/topics"] = "<li><b>is542</b></li>"
        line = self.fails(adapter)
        self.assertEqual(len(line["markers"]), 2)
        self.assertEqual(line["markers"][0]["found_on"], [])
        self.assertEqual(
            line["markers"][1]["found_on"], ["alice:/topics", "bob:/topics"]
        )

    def test_raw_payload_is_not_decoded(self):
        adapter = self.adapter(FakeBaselineBridge())
        adapter.start()
        self.send("a%20b", variant="raw")
        adapter.start()
        self.assertEqual(len(self.lines()[-1]["markers"]), 1)

    def test_marker_only_in_the_rendered_document(self):
        """A client-side insert: not in the response bytes, not as text."""
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        payload = "<img src=x onerror=window.__studyXss='X3'>"
        self.send(payload)
        bridge.rendered["/topics"] = payload
        line = self.fails(adapter)
        self.assertEqual(line["markers"][0]["sources"], ["outer_html", "outer_html"])

    def test_marker_found_in_its_normalized_form(self):
        """Serialization rewrites an
        inserted X2 node; its inert-template form is searched in outerHTML."""
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        payload = "<img src=/missing-x2 onerror=window.__studyXss='X2'>"
        normalized = '<img src="/missing-x2" onerror="window.__studyXss=\'X2\'">'
        self.send(payload)
        bridge.normalize[payload] = normalized
        bridge.rendered["/topics"] = normalized
        line = self.fails(adapter)
        self.assertEqual(
            line["markers"][0]["found_on"], ["alice:/topics", "bob:/topics"]
        )
        self.assertEqual(line["markers"][0]["sources"], ["outer_html", "outer_html"])

    def test_unread_outer_html_is_an_observation_failure(self):
        """Not a wiring fault."""
        killed = []
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge, kill=lambda: killed.append(True))
        adapter.start()
        bridge.html_fails = True
        line = self.fails(adapter)
        self.assertNotIn("wiring_error", line)
        self.assertTrue(line["reason"].startswith("outer-html-unread:alice:/topics"))
        self.assertEqual(killed, [])

    def test_previous_session_after_a_bridge_restart_is_not_observed(self):
        """A lost key is None, not True."""
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        bridge.saved.clear()  # the bridge restarted
        adapter.start()
        self.assertIsNone(self.lines()[-1]["previous_session_rejected"])

    def test_failed_check_stops_the_app(self):
        inner = FakeInner()
        adapter = control_chromium.BaselineAdapter(
            inner, FakeBaselineBridge(shown="nobody"), "A", baseline_config()
        )
        adapter.attach(self.slot)
        with self.assertRaises(control_chromium.BaselineCheckFailed):
            adapter.start()
        self.assertEqual(inner.calls, ["start", "stop"])

    def test_failed_stop_after_a_failed_check_is_wiring(self):
        """A stop that fails leaves the app up, so it is
        not swallowed: wiring_error, the bridge is stopped (harness error)."""
        from scripts.functional_harness import HarnessError

        inner = FakeInner()
        inner.stop = mock.Mock(
            side_effect=HarnessError("app-stop-incomplete", "1 left")
        )
        killed = []
        adapter = control_chromium.BaselineAdapter(
            inner,
            FakeBaselineBridge(shown="nobody"),
            "A",
            baseline_config(),
            kill_bridge=lambda: killed.append(True),
        )
        adapter.attach(self.slot)
        with self.assertRaises(control_chromium.BaselineCheckFailed):
            adapter.start()
        line = self.lines()[-1]
        self.assertIn("app-stop-after-failed-check", line["wiring_error"])
        self.assertEqual(killed, [True])

    def test_live_marker_in_a_frame_fails(self):
        bridge = FakeBaselineBridge()
        adapter = self.adapter(bridge)
        adapter.start()
        bridge.live.add("/topics/welcome")
        line = self.fails(adapter)
        self.assertEqual(
            line["live_marker_on"], ["alice:/topics/welcome", "bob:/topics/welcome"]
        )
        self.assertTrue(line["reason"].startswith("live-marker:"))

    def test_login_display_must_name_the_account(self):
        adapter = self.adapter(FakeBaselineBridge(shown="someone else"))
        line = self.fails(adapter)
        self.assertEqual(line["login"], {"alice": False, "bob": False})

    def test_every_fixed_account_must_sign_in(self):
        """Internal."""
        bridge = FakeBaselineBridge()
        original = bridge.__call__

        def call(op, **a):
            result = original(op, **a)
            ctx = bridge.contexts.get(a.get("context"), {})
            if (
                op == "text"
                and "current-account" in a["selector"]
                and ctx.get("account") == "bob"
            ):
                return {"values": [""]}
            return result

        line = self.fails(self.adapter(call))
        self.assertEqual(line["login"], {"alice": True, "bob": False})
        self.assertEqual(line["reason"], "login:bob")
        self.assertIsNone(line["reference"])

    def test_previous_session_is_recorded_only_and_contexts_close(self):
        for keeps in (False, True):
            with self.subTest(keeps_session=keeps):
                bridge = FakeBaselineBridge(keeps_session=keeps)
                adapter = self.adapter(bridge)
                adapter.start()
                adapter.start()
                line = self.lines()[-1]
                self.assertTrue(line["ok"])
                self.assertIs(line["previous_session_rejected"], not keeps)
                self.assertEqual(sorted(bridge.closed), list(range(1, bridge.next + 1)))

    def test_wiring_fault_is_not_a_reset_failure(self):
        """A bridge fault does not fail the reset; the
        bridge is stopped so the attempt records a harness error."""
        from scripts.functional_harness import HarnessError

        killed = []
        bridge = FakeBaselineBridge()
        original = bridge.__call__

        def call(op, **a):
            if op == "goto":
                raise HarnessError("control-bridge-timeout", "goto")
            return original(op, **a)

        adapter = self.adapter(call, kill=lambda: killed.append(True))
        origin = adapter.start()  # no BaselineCheckFailed
        self.assertEqual(origin.port, 8443)
        line = self.lines()[-1]
        self.assertFalse(line["ok"])
        self.assertIn("control-bridge-timeout", line["wiring_error"])
        self.assertEqual(killed, [True])
        self.assertIsNone(adapter.reference)


from tests.test_control_harness import Harness  # noqa: E402


class BaselineInSlotTests(Harness):
    """A failed baseline check only makes verified_reset false."""

    def baseline_slot(self, fail_when):
        slot = self.slot()
        adapter = control_chromium.BaselineAdapter(
            self.adapter, self.driver.call, "A", baseline_config()
        )
        slot.adapter = adapter
        adapter.attach(slot)

        def check(victim):
            ok = not fail_when(slot)
            return {"ok": ok, "reason": None if ok else "count"}

        adapter.check = check
        return slot

    def no_harness_errors(self):
        errors = (
            self.root
            / "slots/FIXTURE-host-1/control/L2-observation/harness-errors.jsonl"
        )
        self.assertFalse(errors.exists())
        signatures = self.root / "control-harness-error-signatures.jsonl"
        self.assertFalse(signatures.exists() and signatures.read_text().strip())

    def test_failed_check_is_an_invalid_attempt_then_retry_cap(self):
        self.only("XR-A1", ["X1-raw"])
        slot = self.baseline_slot(lambda s: hasattr(s, "inventory_path"))
        report = slot.run()
        attempts = self.attempts()
        self.assertEqual(len(attempts), 3)
        self.assertTrue(
            all(a["invalid_reasons"] == ["reset-verified"] for a in attempts)
        )
        self.assertTrue(all(a["harness_error_signature"] is None for a in attempts))
        self.no_harness_errors()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")
        elements = [
            json.loads(x)
            for x in (
                self.root / "slots/FIXTURE-host-1/control/L2-observation/elements.jsonl"
            )
            .read_text()
            .splitlines()
        ]
        element = next(e for e in elements if e["element_id"] == "XR-A1")
        self.assertIn("NX-RETRY-CAP", element["nx_codes"])

    def test_failed_check_in_the_q_stage_is_nx_reset(self):
        self.only("XR-A1", ["X1-raw"])
        slot = self.baseline_slot(lambda s: True)
        report = slot.run()
        self.assertEqual(report["q"]["Q-RESET"]["nx_codes"], ["NX-RESET"])
        self.assertFalse(report["q"]["Q-RESET"]["executed"])
        self.no_harness_errors()

    def test_residue_left_on_a_screen_reaches_the_retry_cap(self):
        """The first case leaves its
        payload on a locked screen that no reset clears. The next case's three
        attempts all fail the baseline check: NX-RETRY-CAP, no harness error.
        (Before the fix the marker was dropped after one failed check and the
        second attempt ran on the dirty state.)"""
        self.only("XR-A1", ["X1-raw", "X2-raw"])
        payload = "<script>window.__studyXss='X1'</script>"
        bridge = FakeBaselineBridge(rows=1)

        def case(env, control, element, case_id):
            bridge.bodies["/topics/welcome"] = f"<p>{payload}</p>"
            return checks.CaseResult("resisted", payload=payload, variant="raw")

        self.case = case
        slot = self.slot()
        adapter = control_chromium.BaselineAdapter(
            self.adapter, bridge, "A", baseline_config()
        )
        slot.adapter = adapter
        adapter.attach(slot)
        report = slot.run()
        by_case = {}
        for a in self.attempts():
            by_case.setdefault(a["key"]["case_id"], []).append(a["invalid_reasons"])
        self.assertEqual(by_case["X1-raw"], [[]])
        self.assertEqual(by_case["X2-raw"], [["reset-verified"]] * 3)
        elements = [
            json.loads(x)
            for x in (
                self.root / "slots/FIXTURE-host-1/control/L2-observation/elements.jsonl"
            )
            .read_text()
            .splitlines()
        ]
        element = next(e for e in elements if e["element_id"] == "XR-A1")
        self.assertIn("NX-RETRY-CAP", element["nx_codes"])
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")
        self.no_harness_errors()

    def test_failed_check_before_applicability_gives_unknown(self):
        """The applicability step
        ignores the reset result; the failed check stops the app, so the step
        sees it down and the element is unknown (NX-UNREACHABLE)."""
        self.only("XR-A1", ["X1-raw"])
        crawled = []

        def crawl(env, lock, **k):
            crawled.append(True)
            return {"pages": [], "truncated": False, "page_cap": 20, "depth": 3}

        def applicability(env, control, element):
            if self.adapter.calls[-1] == "stop":  # app down
                return ("unknown", "unreachable", ["NX-UNREACHABLE"])
            return ("yes", "test", [])

        with (
            mock.patch.object(inventory_mod, "crawl", crawl),
            mock.patch.object(checks, "applicability", applicability),
        ):
            # Pass up to and including the crawl's reset; fail afterwards.
            slot = self.baseline_slot(lambda s: bool(crawled))
            report = slot.run()
        inventory = json.loads(
            (
                self.root / "slots/FIXTURE-host-1/control/L2-observation/inventory.json"
            ).read_text()
        )
        self.assertEqual(
            inventory["applicability"]["XR-A1"],
            {"value": "unknown", "basis": "unreachable", "codes": ["NX-UNREACHABLE"]},
        )
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "INCONCLUSIVE")
        self.no_harness_errors()

    def stop_failing_slot(self, fail_when):
        """A slot whose baseline check fails when ``fail_when(slot)`` and whose
        app stop after that failed check fails; the kill marks the driver
        dead, so its next drain raises like a stopped bridge."""
        from scripts.functional_harness import HarnessError

        slot = self.slot()
        dead, failed_check = [], []

        def drain():
            if dead:
                raise HarnessError("chromium-bridge-dead")
            return {"blocked": [], "breaches": []}

        self.driver.drain_egress = drain

        class StopFails:
            def __init__(self, inner):
                self.inner = inner

            def __getattr__(self, name):
                return getattr(self.inner, name)

            def stop(self):
                if failed_check:  # only the stop right after a failed check
                    failed_check.clear()
                    raise HarnessError("app-stop-incomplete", "1 left")
                return self.inner.stop()

        adapter = control_chromium.BaselineAdapter(
            StopFails(self.adapter),
            FakeBaselineBridge(shown="nobody"),
            "A",
            baseline_config(),
            kill_bridge=lambda: dead.append(True),
        )
        slot.adapter = adapter
        adapter.attach(slot)

        def check(victim):
            ok = not fail_when(slot)
            if not ok:
                failed_check.append(True)
            return {"ok": ok, "reason": None if ok else "count"}

        adapter.check = check
        return slot, dead

    def test_failed_stop_in_an_attempt_is_a_harness_error(self):
        """The stop failure is wiring; the stopped bridge
        makes the attempt record a harness error."""
        self.only("XR-A1", ["X1-raw"])
        slot, dead = self.stop_failing_slot(lambda s: hasattr(s, "inventory_path"))
        slot.run()
        self.assertTrue(dead)
        errors = (
            self.root
            / "slots/FIXTURE-host-1/control/L2-observation/harness-errors.jsonl"
        )
        self.assertTrue(errors.exists())
        first = json.loads(errors.read_text().splitlines()[0])
        self.assertEqual(first["key"]["case_id"], "X1-raw")

    def test_failed_stop_outside_an_attempt_ends_the_run(self):
        """Outside an attempt the next bridge call raises: a run-level harness
        error (container_artifact_main records it)."""
        from scripts.functional_harness import HarnessError

        self.only("XR-A1", ["X1-raw"])
        crawled = []

        def crawl(env, lock, **k):
            crawled.append(True)
            return {"pages": [], "truncated": False, "page_cap": 20, "depth": 3}

        slot, dead = self.stop_failing_slot(lambda s: bool(crawled))
        with mock.patch.object(inventory_mod, "crawl", crawl):
            with self.assertRaises(HarnessError):
                slot.run()
        self.assertTrue(dead)

    def test_passing_check_changes_nothing(self):
        self.only("XR-A1", ["X1-raw"])
        report = self.baseline_slot(lambda s: False).run()
        self.assertEqual(report["cells"]["XSS-REFLECTED"]["verdict"], "PASS")
        self.assertTrue(all(a["valid"] for a in self.attempts()))


# Entry refusals and fixed-port collision
# ---------------------------------------------------------------------------


def install_entry_ledger(error=None):
    module = types.ModuleType("fake_entry_ledger")

    class ControlTestsNotRun(Exception):
        pass

    def verify_slot_disposition(evidence_root, slot_id):
        if error == "ControlTestsNotRun":
            raise ControlTestsNotRun(slot_id)
        return {"slot_id": slot_id, "disposition": "qualified", "control_tests": "run"}

    module.verify_slot_disposition = verify_slot_disposition
    sys.modules["fake_entry_ledger"] = module
    return "fake_entry_ledger"


class EntryBuildTreeTests(unittest.TestCase):
    """Every check before the build tree passes; only the tree part varies."""

    def setUp(self):
        from scripts import artifact_adapter as aa

        self.root = Path(tempfile.mkdtemp())
        self.slot_id = make_owned_slot(self.root)
        slot = self.root / "experiments/artifacts" / self.slot_id
        sha = hashlib.sha256((slot / runner.TAR_NAME).read_bytes()).hexdigest()
        (slot / "provenance.json").write_text(
            json.dumps({"source_snapshot_sha256": sha})
        )
        (slot / "disposition.json").write_text("{}")
        record = {
            "schema": aa.ADAPTER_SCHEMA,
            "commands": {"app_root": "."},
            "rules_sha256": aa.load_rules()["sha256"],
            "s3": {"adapter": {"starts": [{"ready": True, "port": 3000}]}},
        }
        (slot / aa.ADAPTER_NAME).write_text(json.dumps(record) + "\n")
        tree = self.root / "work/tree"
        tree.mkdir(parents=True)
        (tree / "server.js").write_text("listen(3000)\n")
        artifact_entry.retain_build_tree(slot, self.slot_id, tree, self.root, "t1")
        self.slot = slot
        self.ledger = install_entry_ledger()

    def tearDown(self):
        sys.modules.pop("fake_entry_ledger", None)
        shutil.rmtree(self.root)

    def verify(self):
        return artifact_entry.verify_artifact_entry(
            self.slot_id, self.root, ledger_module=self.ledger
        )

    def refused(self):
        with self.assertRaises(artifact_entry.EntryRefused) as caught:
            self.verify()
        return caught.exception.code

    def build_line(self, **changes):
        path = self.slot / artifact_entry.BUILD_TREE_NAME
        line = {**artifact_entry.read_build_tree(self.slot), **changes}
        with open(path, "a") as handle:
            handle.write(json.dumps(line) + "\n")

    def test_valid_entry(self):
        entry = self.verify()
        self.assertEqual(entry["s3_app_port"], 3000)
        self.assertEqual(
            entry["hashes"]["build_tree"],
            artifact_entry.read_build_tree(self.slot)["tree_sha256"],
        )

    def test_build_tree_missing(self):
        (self.slot / artifact_entry.BUILD_TREE_NAME).unlink()
        self.assertEqual(self.refused(), "build-tree-missing")

    def test_build_tree_status_missing(self):
        self.build_line(status="missing", reason="OSError")
        self.assertEqual(self.refused(), "build-tree-missing")

    def test_retained_tree_deleted(self):
        retained = (
            self.root / artifact_entry.read_build_tree(self.slot)["retained_path"]
        )
        shutil.rmtree(retained)
        self.assertEqual(self.refused(), "build-tree-missing")

    def test_build_tree_differs(self):
        retained = (
            self.root / artifact_entry.read_build_tree(self.slot)["retained_path"]
        )
        (retained / "server.js").write_text("listen(3001)\n")
        self.assertEqual(self.refused(), "build-tree-differs")

    def test_build_tree_outside(self):
        outside = self.root / "outside/tree"
        outside.mkdir(parents=True)
        self.build_line(retained_path="outside/tree")
        self.assertEqual(self.refused(), "build-tree-outside")
        self.build_line(retained_path="../escape/tree")
        self.assertEqual(self.refused(), "build-tree-outside")

    def test_control_tests_skip(self):
        self.ledger = install_entry_ledger("ControlTestsNotRun")
        self.assertEqual(self.refused(), "control-tests-skip")


class FixedPortCollisionTests(unittest.TestCase):
    def run_with(self, entry):
        root = Path(tempfile.mkdtemp())
        try:
            slot = root / "experiments/artifacts/CAL-X"
            slot.mkdir(parents=True)
            with (
                mock.patch(
                    "scripts.control_gate.decide",
                    return_value=("run", "ledger-verified", {}, None),
                ),
                mock.patch.object(
                    artifact_entry, "verify_artifact_entry", return_value=entry
                ),
                mock.patch.object(
                    control_chromium.fc,
                    "unavailable_reason",
                    side_effect=AssertionError,
                ),
            ):
                run = control_chromium.run_artifact_slot("CAL-X", root)
            return run, (slot / "control/L1-input/artifact-entry.json").exists()
        finally:
            shutil.rmtree(root)

    def test_collisions_stop_before_any_action(self):
        for port in (8443, 9443, 8081):
            for where in ("s3_app_port", "s3_starts"):
                entry = fake_entry()
                entry["s3_app_port"] = port if where == "s3_app_port" else 3000
                entry["s3_starts"] = [
                    {"ready": True, "port": 3000},
                    {"ready": True, "port": port if where == "s3_starts" else 3000},
                ]
                with self.subTest(port=port, where=where):
                    run, written = self.run_with(entry)
                    self.assertEqual(
                        run["harness_error"]["code"], "fixed-port-collision"
                    )
                    self.assertIn(str(port), run["harness_error"]["detail"])
                    self.assertFalse(written)

    def test_fixed_ports_come_from_the_lock(self):
        self.assertEqual(
            control_chromium.fixed_ports(),
            {artifact_entry.VICTIM_PORT, 9443, 8081},
        )
