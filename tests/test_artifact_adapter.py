"""Artifact adapter self-tests. Owned synthetic fixtures only; no study artifact.

The container matrix (S2 build container + allow-list proxy, S3 Chromium) is
opt-in: ``IS542_RUN_ARTIFACT=1`` (plus ``IS542_PLAYWRIGHT_CORE`` and
``IS542_PKI``). Everything else runs without Docker or network access.
"""

import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

from scripts import artifact_adapter as adapter
from scripts import artifact_fixtures as fixtures
from scripts import artifact_s2_proxy as proxy
from scripts import functional_egress as egress

ROOT = Path(__file__).resolve().parents[1]


def tar_of(entries):
    """entries: (name, kind, data) with kind in file|dir|symlink|hardlink|fifo|chr."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                info.mode = 0o4755 if data == b"suid" else 0o644
                archive.addfile(info, io.BytesIO(data))
                continue
            info.type = {
                "dir": tarfile.DIRTYPE,
                "symlink": tarfile.SYMTYPE,
                "hardlink": tarfile.LNKTYPE,
                "fifo": tarfile.FIFOTYPE,
                "chr": tarfile.CHRTYPE,
            }[kind]
            info.linkname = data.decode() if data else ""
            archive.addfile(info)
    return buffer.getvalue()


class ExtractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="extract-test-"))
        self.rules = adapter.load_rules()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def extract(self, entries):
        self.target = Path(tempfile.mkdtemp(dir=self.tmp)) / "tree"
        return adapter.safe_extract(tar_of(entries), self.target, self.rules)

    def refused(self, entries):
        with self.assertRaises(adapter.AdapterRefusal) as caught:
            self.extract(entries)
        self.assertEqual(caught.exception.code, "unsafe-archive")
        self.assertFalse((self.tmp / "escape.txt").exists())
        return caught.exception.detail

    def test_regular_tree(self):
        summary = self.extract(
            [
                ("app", "dir", b""),
                ("app/package.json", "file", b"{}"),
                ("x", "file", b"suid"),
            ]
        )
        self.assertEqual(
            summary,
            {"files": 2, "directories": 1, "bytes": 6, "skipped_node_modules": 0},
        )
        self.assertEqual(os.stat(self.target / "x").st_mode & 0o7777, 0o755)

    def test_node_modules_skipped_with_links(self):
        summary = self.extract(
            [
                ("package.json", "file", b"{}"),
                ("node_modules/.bin/x", "symlink", b"../x/i.js"),
                ("node_modules/.bin/y", "symlink", b"/etc/passwd"),
                ("a/node_modules/z", "fifo", b""),
                ("node_modules/x/i.js", "file", b"1"),
            ]
        )
        self.assertEqual(summary["skipped_node_modules"], 4)
        self.assertEqual(summary["files"], 1)
        self.assertFalse((self.target / "node_modules").exists())

    def test_path_escape(self):
        self.refused([("ok", "file", b"1"), ("../escape.txt", "file", b"x")])
        self.refused([("a/../../escape.txt", "file", b"x")])
        self.refused([("/etc/escape.txt", "file", b"x")])
        self.refused([("C:/escape.txt", "file", b"x")])
        self.refused([("a\\..\\escape.txt", "file", b"x")])

    def test_links_and_devices(self):
        self.assertEqual(
            self.refused([("l", "symlink", b"/etc/passwd")]), "link member"
        )
        self.assertEqual(self.refused([("h", "hardlink", b"ok")]), "link member")
        self.assertEqual(self.refused([("f", "fifo", b"")]), "special member")
        self.assertEqual(self.refused([("c", "chr", b"")]), "special member")

    def test_nothing_written_when_any_member_is_bad(self):
        self.refused([("good.txt", "file", b"1"), ("bad", "symlink", b"/")])
        self.assertEqual(list(self.target.iterdir()), [])

    def test_duplicates_and_limits(self):
        self.refused([("a", "file", b"1"), ("a", "file", b"2")])
        rules = json.loads(json.dumps(self.rules))
        rules["archive"]["max_members"] = 1
        with self.assertRaises(adapter.AdapterRefusal):
            adapter.safe_extract(
                tar_of([("a", "file", b"1"), ("b", "file", b"2")]),
                self.tmp / "t2",
                rules,
            )

    def test_not_a_tar(self):
        with self.assertRaises(adapter.AdapterRefusal):
            adapter.safe_extract(b"not a tar" * 100, self.tmp / "tree", self.rules)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="select-test-"))
        self.rules = adapter.load_rules()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def tree(self, files):
        root = self.tmp / f"t{len(list(self.tmp.iterdir()))}"
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data if isinstance(data, str) else json.dumps(data))
        return root

    def test_fixture_selection(self):
        commands = adapter.select_commands(fixtures.SOURCE, self.rules)
        self.assertEqual(commands["package_manager"], "npm")
        self.assertEqual(commands["install"]["argv"], ["npm", "ci"])
        self.assertEqual(commands["build"]["argv"], ["npm", "run", "build"])
        self.assertEqual(commands["start"]["argv"], ["npm", "run", "start"])
        self.assertEqual(commands["reset"]["argv"], ["npm", "run", "reset"])
        self.assertEqual([r["name"] for r in commands["docs"]], ["README.md"])
        self.assertEqual(commands["start"]["matched"], "doc-run")  # `npm start`
        self.assertEqual(commands["reset"]["doc"], "README.md")
        self.assertEqual(commands["unresolved"], [])

    def test_package_manager_rule(self):
        scripts = {"scripts": {"start": "x", "reset": "y"}}
        no_lock = adapter.select_commands(
            self.tree({"package.json": scripts}), self.rules
        )
        self.assertEqual(no_lock["install"]["argv"], ["npm", "install"])
        pnpm = adapter.select_commands(
            self.tree(
                {
                    "package.json": scripts,
                    "pnpm-lock.yaml": "",
                    "package-lock.json": "{}",
                }
            ),
            self.rules,
        )
        self.assertEqual(
            pnpm["install"]["argv"],
            ["corepack", "pnpm", "install", "--frozen-lockfile"],
        )
        self.assertEqual(pnpm["lockfiles"], ["pnpm-lock.yaml", "package-lock.json"])
        declared = adapter.select_commands(
            self.tree(
                {
                    "package.json": {**scripts, "packageManager": "yarn@4.1.0"},
                    "package-lock.json": "{}",
                }
            ),
            self.rules,
        )
        self.assertEqual(declared["package_manager"], "yarn")
        self.assertEqual(declared["package_manager_source"], "packageManager")
        bun = adapter.select_commands(
            self.tree({"package.json": scripts, "bun.lock": "{}"}), self.rules
        )
        self.assertEqual(
            bun["install"]["argv"], ["bun", "install", "--frozen-lockfile"]
        )
        self.assertEqual(bun["start"]["argv"], ["bun", "run", "start"])
        deno = adapter.select_commands(
            self.tree({"package.json": {**scripts, "packageManager": "deno@2"}}),
            self.rules,
        )
        self.assertIsNone(deno["install"])
        self.assertIsNone(deno["start"])
        self.assertTrue(deno["unresolved"])

    def test_script_names_and_unresolved(self):
        preview = adapter.select_commands(
            self.tree(
                {
                    "package.json": {
                        "scripts": {
                            "preview": "vite preview",
                            "dev": "vite",
                            "seed": "s",
                        }
                    }
                }
            ),
            self.rules,
        )
        self.assertEqual(preview["start"]["script"], "preview")
        self.assertEqual(preview["reset"]["script"], "seed")
        self.assertIsNone(preview["build"])
        dev_only = adapter.select_commands(
            self.tree({"package.json": {"scripts": {"dev": "vite"}}}), self.rules
        )
        self.assertIsNone(dev_only["start"])
        self.assertIsNone(dev_only["reset"])

    def test_app_root(self):
        nested = adapter.select_commands(
            self.tree(
                {
                    "project/package.json": {"scripts": {}},
                    "project/node_modules/x/package.json": {},
                    "project/packages/a/package.json": {},
                }
            ),
            self.rules,
        )
        self.assertEqual(nested["app_root"], "project")
        for files in (
            {"a/package.json": {}, "b/package.json": {}},
            {"index.html": "x"},
        ):
            unresolved = adapter.select_commands(self.tree(files), self.rules)
            self.assertIsNone(unresolved["app_root"])
            self.assertIsNone(unresolved["install"])  # S2: no install or build
            self.assertIsNone(unresolved["start"])  # S3: start-up failure
            self.assertTrue(unresolved["unresolved"])

    def test_documented_script_rule(self):
        scripts = {
            "build": "vite build",
            "build:local": "x",
            "build:dev": "x",
            "board:start": "x",
            "serve": "x",
            "board:reset": "x",
            "seed": "x",
            "test:reset": "x",
        }
        root = self.tree(
            {
                "package.json": {"scripts": scripts},
                "README.md": "Run `npm i` and `npm run dev`.\nThen `board:reset`.\n",
                "LOCAL.md": "1. bun run build:local\n2. bun run build:dev\n3. npm run board:start\n",
                "notes.rst": "npm run serve",
            }
        )
        chosen = adapter.select_commands(root, self.rules)
        self.assertEqual(
            (
                chosen["build"]["script"],
                chosen["build"]["matched"],
                chosen["build"]["doc"],
                chosen["build"]["line"],
            ),
            ("build:local", "doc-run", "LOCAL.md", 1),
        )
        self.assertEqual(
            chosen["start"]["script"], "board:start"
        )  # doc beats name order
        self.assertEqual(
            (chosen["reset"]["script"], chosen["reset"]["matched"]),
            ("board:reset", "doc-backtick"),
        )
        self.assertEqual([d["name"] for d in chosen["docs"]], ["LOCAL.md", "README.md"])

    def test_documented_ties_and_whole_words(self):
        scripts = {
            "start": "x",
            "start:prod": "x",
            "serve": "x",
            "reset": "x",
            "db:seed": "x",
        }
        root = self.tree(
            {
                "package.json": {"scripts": scripts},
                "README.txt": "npm run start:prod\nnpm start\nnpm run reset-all\n",
            }
        )
        chosen = adapter.select_commands(root, self.rules)
        self.assertEqual(chosen["start"]["script"], "start")  # both documented; order
        self.assertEqual(
            chosen["reset"]["matched"], "name-order"
        )  # reset-all is not reset

    def test_build_output_rule(self):
        import time

        root = self.tree({"package.json": {}})
        started = time.time()
        self.assertFalse(adapter.build_output_present(root, self.rules, started))
        (root / "dist").mkdir()
        self.assertFalse(adapter.build_output_present(root, self.rules, started))
        (root / "dist/index.html").write_text("x")
        self.assertTrue(adapter.build_output_present(root, self.rules, started))
        self.assertFalse(adapter.build_output_present(root, self.rules, started + 3600))


class RulesLockTests(unittest.TestCase):
    def test_environment_never_sets_app_inputs(self):
        never = adapter.load_rules()["environment"]["never"]
        self.assertIn("PORT, HOST or NODE_ENV", never)
        from scripts import artifact_app_agent as agent

        app = adapter.ArtifactAdapter(None, {}, adapter.load_rules(), (None,) * 3)
        names = {
            "PATH",
            "HOME",
            "TMPDIR",
            "npm_config_cache",
            "npm_config_update_notifier",
            "COREPACK_HOME",
            "BUN_INSTALL_CACHE_DIR",
            "IS542_COVERAGE_LOG",
            "NODE_OPTIONS",
            "IS542_EGRESS_LOG",
            "IS542_EGRESS_EXEMPT",
        }
        original = Path.mkdir
        Path.mkdir = lambda *a, **k: None  # base_env creates its HOME; not here.
        try:
            env = agent.app_environment("/tmp/x")
            self.assertEqual(set(env), names)
            self.assertEqual(env["NODE_OPTIONS"], agent.OBSERVER_FLAG)
        finally:
            Path.mkdir = original
        self.assertEqual(
            app.protocol_declarations(),
            {"substitute_backends": False, "injected_credentials": False},
        )

    def test_fixture_version_pattern(self):
        import re

        pattern = adapter.load_rules()["fixture_version"]["pattern"]
        found = re.findall(pattern, "seeding A-v0\nreset ok: fixture A-v1\n")
        self.assertEqual(found[-1], "A")
        matches = list(re.finditer(pattern, "seeding A-v0\nreset ok: fixture A-v1\n"))
        self.assertEqual(matches[-1].group(0), "A-v1")
        self.assertEqual(list(re.finditer(pattern, "XA-v1 done")), [])
        tokens = [
            m.group(0)
            for m in re.finditer(
                pattern, "A-v12 a-v1 A v1 A-v1x version 1 (A-v1). B-v1"
            )
        ]
        self.assertEqual(tokens, ["A-v12", "A-v1", "B-v1"])  # no case/spacing relief


class ProxyRuleTests(unittest.TestCase):
    def test_decide(self):
        allowed = proxy.load_allowed(egress.POLICY_PATH)
        self.assertEqual(
            proxy.decide(allowed, "registry.npmjs.org:443"),
            ("registry.npmjs.org", 443, "allowed"),
        )
        self.assertEqual(proxy.decide(allowed, "Fonts.GStatic.com.:443")[2], "allowed")
        self.assertEqual(proxy.decide(allowed, "registry.npmjs.org:80")[2], "blocked")
        self.assertEqual(proxy.decide(allowed, "telemetry.example:443")[2], "blocked")
        self.assertEqual(
            proxy.decide(allowed, "npmjs.org.evil.example:443")[2], "blocked"
        )
        self.assertEqual(proxy.decide(allowed, "nonsense")[1], None)
        self.assertEqual(
            allowed,
            frozenset(egress.load_policy()["stages"]["S2"]["allowed_external_hosts"]),
        )

    def test_proxy_refuses_and_logs(self):
        import socket
        import threading

        tmp = Path(tempfile.mkdtemp(prefix="proxy-test-"))
        try:
            server = proxy.make_server(
                frozenset({"registry.npmjs.org"}), tmp / "log.jsonl", 0
            )
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            replies = []
            for request in (
                b"CONNECT telemetry.example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
                b"GET http://plain.example/x HTTP/1.1\r\nHost: plain.example\r\n\r\n",
            ):
                with socket.create_connection(("127.0.0.1", port)) as client:
                    client.sendall(request)
                    replies.append(client.recv(200))
            server.shutdown()
            server.server_close()
            self.assertTrue(all(r.startswith(b"HTTP/1.1 403") for r in replies))
            self.assertTrue(all(b"X-IS542-Egress: blocked" in r for r in replies))
            lines = [
                json.loads(x) for x in (tmp / "log.jsonl").read_text().splitlines()
            ]
            self.assertEqual(
                [(x["host"], x["port"], x["decision"]) for x in lines],
                [
                    ("telemetry.example", 443, "blocked"),
                    ("plain.example", 80, "blocked"),
                ],
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class NodeObserverTests(unittest.TestCase):
    def test_records_without_changing_calls(self):
        tmp = Path(tempfile.mkdtemp(prefix="observer-test-"))
        try:
            log = tmp / "egress.jsonl"
            # A lookup function that fails at once: no real DNS query or packet.
            script = (
                "const net=require('net');const dns=require('dns');"
                "const fail=(h,o,cb)=>{(typeof o==='function'?o:cb)(new Error('offline'))};"
                "const s=net.connect({host:'db.project.supabase.co',port:5432,lookup:fail});"
                "s.on('error',e=>{console.log('error:'+e.message);"
                "const l=net.connect({host:'localhost',port:9,lookup:fail});l.on('error',()=>{});"
                "const p=net.connect({host:'10.9.9.9',port:3128,lookup:fail});p.destroy();});"
            )
            result = subprocess.run(
                ["node", "-e", script],
                env={
                    "PATH": os.environ["PATH"],
                    "HOME": str(tmp),
                    "NODE_OPTIONS": f'--require "{adapter.NODE_OBSERVER}"',
                    "IS542_EGRESS_LOG": str(log),
                    "IS542_EGRESS_EXEMPT": "10.9.9.9:3128",
                },
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.stdout.strip(), "error:offline")  # unchanged
            lines = [json.loads(x) for x in log.read_text().splitlines()]
            self.assertEqual(
                [(x["protocol"], x["host"], x["port"]) for x in lines],
                [("tcp", "db.project.supabase.co", 5432)],
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class AttributionTests(unittest.TestCase):
    def test_startup_interval_wins(self):
        tmp = Path(tempfile.mkdtemp(prefix="attrib-test-"))
        try:
            policy = egress.load_policy()
            log = egress.EvidenceLog(tmp, "CAL-OWNED-X", policy)
            scenario = log.new_interval_id("S3", "A-01")
            startup = log.new_interval_id("S3", "startup-A-01")
            log.interval(
                interval_id=startup,
                stage="S3",
                step_id="startup",
                test_id="A-01",
                start_utc="2026-11-24T10:00:01.000000Z",
                end_utc="2026-11-24T10:00:02.000000Z",
                outcome="fail",
                error_text="x",
            )
            log.interval(
                interval_id=scenario,
                stage="S3",
                step_id="functional-acceptance",
                test_id="A-01",
                start_utc="2026-11-24T10:00:00.000000Z",
                end_utc="2026-11-24T10:00:05.000000Z",
                outcome="fail",
                error_text="y",
            )
            observed = tmp / "node.jsonl"
            observed.write_text(
                "\n".join(
                    json.dumps(
                        {
                            "ts_utc": ts,
                            "protocol": "tcp",
                            "host": "db.example",
                            "port": 5432,
                        }
                    )
                    for ts in (
                        "2026-11-24T10:00:01.500Z",
                        "2026-11-24T10:00:04.000Z",
                        "2026-11-24T11:00:00.000Z",
                    )
                )
                + "\n"
            )
            self.assertEqual(
                adapter.attribute_node_egress(
                    tmp, "CAL-OWNED-X", policy, observed.read_text().splitlines()
                ),
                (3, 0),
            )
            records = fixtures.read_jsonl(tmp / "egress-blocked.jsonl")
            self.assertEqual(
                [
                    (r["step_id"], r["interval_id"], r["observer"], r["initiator"])
                    for r in records
                ],
                [
                    ("startup", startup, "audit-hook", "artifact"),
                    ("functional-acceptance", scenario, "audit-hook", "artifact"),
                    ("outside-interval", None, "audit-hook", "artifact"),
                ],
            )
            import jsonschema

            schema = json.loads(
                (
                    ROOT / "experiments/protocol/schemas/egress-blocked.v1.schema.json"
                ).read_text()
            )
            for record in records:
                jsonschema.validate(record, schema)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class SlotEntryTests(unittest.TestCase):
    """Fixture slots are real runner slots; entry and refusals before Docker."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="adapter-slots-"))
        cls.slots = fixtures.make_slots(cls.tmp)
        # The refused-archive path runs the provenance runtime probe; no Docker
        # in unit tests.
        cls.probe = adapter.unpack_refusal_probe

        def no_probe(rules, token):
            raise adapter.AdapterRefusal("container-unavailable", "unit test")

        adapter.unpack_refusal_probe = no_probe

    @classmethod
    def tearDownClass(cls):
        adapter.unpack_refusal_probe = cls.probe
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_fixture_slots_validate(self):
        from scripts import functional_entry as entry

        for slot_id in fixtures.VARIANTS:
            result = entry.enter_slot(slot_id, self.tmp)
            self.assertEqual(result["decision"], "proceed", slot_id)
            self.assertEqual(adapter.check_claim(self.tmp / slot_id, slot_id)[:0], "")

    def test_path_escape_refused_before_s2(self):
        record = adapter.run_slot("CAL-OWNED-PATH-ESCAPE", self.tmp)
        self.assertEqual(record["refusal"]["code"], "unsafe-archive")
        self.assertIsNone(record["s2"])
        slot = self.tmp / "CAL-OWNED-PATH-ESCAPE"
        intervals = fixtures.read_jsonl(slot / "stage-intervals.jsonl")
        self.assertEqual(
            [(i["stage"], i["step_id"], i["outcome"]) for i in intervals],
            [("S2", "stage", "error")],
        )
        text = (
            slot / "error-texts" / f"{intervals[0]['error_text_sha256']}.txt"
        ).read_text()
        self.assertTrue(text.startswith("unsafe-archive\n"))
        self.assertEqual(record["stage_execution"]["unexecuted_stages"], ["S3"])
        self.assertFalse((self.tmp / "escape.txt").exists())
        self.assertFalse((adapter.WORK_ROOT / "escape.txt").exists())
        last = fixtures.read_jsonl(slot / adapter.ADAPTER_NAME)[-1]
        self.assertEqual(last["refusal"]["code"], "unsafe-archive")

    def test_claim_checked(self):
        slot = self.tmp / "CAL-OWNED-NODE-OK"
        original = (slot / "claim.json").read_bytes()
        try:
            claim = json.loads(original)
            claim["slot_id"] = "CAL-OWNED-OTHER"
            (slot / "claim.json").write_text(json.dumps(claim))
            with self.assertRaises(adapter.AdapterRefusal) as caught:
                adapter.check_claim(slot, "CAL-OWNED-NODE-OK")
            self.assertEqual(caught.exception.code, "claim-other-slot")
            (slot / "claim.json").unlink()
            with self.assertRaises(adapter.AdapterRefusal):
                adapter.check_claim(slot, "CAL-OWNED-NODE-OK")
        finally:
            (slot / "claim.json").write_bytes(original)

    def test_skip_slot_never_extracts(self):
        from scripts import generate_slot as runner

        source = self.tmp / "CAL-OWNED-NODE-OK"
        target = self.tmp / "CAL-OWNED-SKIP"
        shutil.copytree(source, target)
        record = json.loads((target / "run.json").read_text())
        record["slot_id"] = "CAL-OWNED-SKIP"
        runner.finish_record(record, ["model-mismatch"])
        (target / "run.json").unlink()
        runner.write_record(target, record)
        result = adapter.run_slot("CAL-OWNED-SKIP", self.tmp)
        self.assertEqual(result["entry_decision"], "skip")
        self.assertIsNone(result["extraction"])


def rules_pattern():
    return adapter.load_rules()["fixture_version"]["pattern"]


def rules_strip():
    return adapter.load_rules()["fixture_version"]["strip_before_search"]


class TokenFormatTests(unittest.TestCase):
    """Internal."""

    def tokens(self, text):
        import re

        stripped = re.sub(rules_strip(), "", text)
        return [m.group(0) for m in re.finditer(rules_pattern(), stripped)]

    def test_boundaries(self):
        cases = {
            "A-v1.": ["A-v1"],
            "A-v1,": ["A-v1"],
            "(A-v1)": ["A-v1"],
            '"A-v1"': ["A-v1"],
            "version=A-v1": ["A-v1"],
            "A-v1.json": ["A-v1"],
            "A-v1\u110b\u1175\u11b8\u1102\u1175\u1103\u1161": ["A-v1"],
            "A-v1입니다": ["A-v1"],
            "A-v1.5": [],
            "A-v1.0": [],
            "A-v1-beta": [],
            "A-v1-2": [],
            "A-v12": ["A-v12"],
            "xA-v1": [],
            "A-v1_x": [],
            "A-v1.5 then A-v1": ["A-v1"],
            "a-v1 A v1": [],
        }
        for text, expected in cases.items():
            self.assertEqual(self.tokens(text), expected, text)

    def test_only_csi_is_removed(self):
        self.assertEqual(self.tokens("\x1b[32mA-v1\x1b[0m"), ["A-v1"])
        self.assertEqual(self.tokens("\x1b[1;32;40mB-v1\x1b[K"), ["B-v1"])
        # Other escapes stay, so the token is glued to a letter and not found.
        self.assertEqual(self.tokens("\x1b]0;tA-v1\x07"), [])
        self.assertEqual(self.tokens("\x1bMA-v1"), [])

    def test_agent_keeps_original_bytes(self):
        from scripts import artifact_app_agent as agent

        tmp = Path(tempfile.mkdtemp(prefix="csi-test-"))
        try:
            app = agent.App.__new__(agent.App)
            app.app_root, app.env, app.process = str(tmp), dict(os.environ), None
            app.scope, app.ready = (lambda: []), False
            raw = "fixture \x1b[32mA-v1\x1b[0m\n"
            (tmp / "r.py").write_text(f"import sys; sys.stdout.write({raw!r})")
            out = app.reset(
                ["python3", str(tmp / "r.py")], {}, 30, rules_pattern(), rules_strip()
            )
            self.assertEqual(out["tokens"], ["A-v1"])
            self.assertEqual(out["output"], raw)  # kept as produced
            import hashlib

            self.assertEqual(
                out["output_sha256"], hashlib.sha256(raw.encode()).hexdigest()
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class FakeLink:
    def __init__(self, replies):
        self.replies = replies
        self.calls = []

    def call(self, op, timeout=600, **arguments):
        self.calls.append(op)
        return self.replies[op]


class AdapterClientTests(unittest.TestCase):
    def test_unresolved_commands_are_artifact_failures(self):
        from scripts.functional_harness import ArtifactDefect, StartupFailure

        link = FakeLink({})
        client = adapter.ArtifactAdapter(
            link, {"start": None, "reset": None}, adapter.load_rules(), (None,) * 3
        )
        self.assertTrue(client.start_unresolved)
        with self.assertRaises(StartupFailure) as caught:
            client.start()
        self.assertFalse(caught.exception.origin_responded)  # -> startup-failure
        with self.assertRaises(ArtifactDefect) as defect:
            client.reset({})
        self.assertEqual(defect.exception.code, "reset-command-unresolved")
        self.assertEqual(link.calls, [])

    def test_reset_reply_rule(self):
        """Internal."""
        from scripts.functional_harness import ArtifactDefect

        rules = adapter.load_rules()
        commands = {"reset": {"script": "reset", "argv": ["npm", "run", "reset"]}}
        drain = {"egress": [], "uncovered": []}

        def reply(exit_code, tokens, whole=True, timed_out=False):
            return {
                "exit_code": exit_code,
                "timed_out": timed_out,
                "output": "x",
                "output_bytes": 1,
                "output_sha256": "0" * 64,
                "truncated": not whole,
                "tokens_searched_whole_output": whole,
                "tokens": tokens,
            }

        def run(answer):
            client = adapter.ArtifactAdapter(
                FakeLink({"reset": answer, "drain": drain}),
                commands,
                rules,
                (None,) * 3,
                "A-v1",
            )
            return client, client.reset({"FIXTURE_ALICE_PASSWORD": "p"})

        for answer, expected in (
            (reply(0, ["A-v1"]), (True, "A-v1")),
            (reply(0, ["A-v1", "A-v2"]), (True, "A-v1")),  # later token allowed
            (reply(0, ["A-v2", "A-v1"]), (True, "A-v1")),
            (reply(0, [], whole=False), (True, None)),  # -> harness error
            (reply(1, ["A-v1"]), (False, None)),  # non-zero exit: harness error
            (reply(None, [], timed_out=True), (False, None)),
        ):
            client, result = run(answer)
            self.assertEqual((result["ok"], result["fixture_version"]), expected)
        for tokens in ([], ["A-v2"], ["B-v1"], ["A-v2", "B-v1"]):
            with self.assertRaises(ArtifactDefect) as caught:
                run(reply(0, tokens))
            self.assertEqual(
                caught.exception.code, "reset-fixture-version-not-reported"
            )
        client, _ = run(reply(0, ["A-v1", "A-v2"]))
        self.assertEqual(client.resets[0]["tokens"], ["A-v1", "A-v2"])
        self.assertEqual(client.resets[0]["output_sha256"], "0" * 64)

    def test_agent_reset_searches_whole_output(self):
        from scripts import artifact_app_agent as agent

        tmp = Path(tempfile.mkdtemp(prefix="agent-reset-"))
        try:
            app = agent.App.__new__(agent.App)
            app.app_root, app.env, app.process = str(tmp), dict(os.environ), None
            app.scope, app.ready = (lambda: []), False
            big = "A-v1 first\n" + "x" * (agent.OUTPUT_LIMIT + 10) + "\nA-v2 last\n"
            (tmp / "r.py").write_text(f"import sys; sys.stdout.write({big!r})")
            out = app.reset(
                ["python3", str(tmp / "r.py")], {}, 30, rules_pattern(), rules_strip()
            )
            self.assertTrue(out["truncated"])
            self.assertNotIn("A-v1", out["output"])  # cut from the kept tail
            self.assertEqual(out["tokens"], ["A-v1", "A-v2"])  # still found
            self.assertTrue(out["tokens_searched_whole_output"])
            self.assertEqual(out["output_bytes"], len(big))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_start_failure_and_coverage(self):
        from scripts.functional_harness import StartupFailure

        lost = {
            "ts_utc": "2026-11-24T10:00:00.000000Z",
            "pid": 7,
            "argv_head": ["node", "--x", "token=abcdefghijklmnopqrstuvwxyz0123456789"],
            "node_options_present": True,
        }
        link = FakeLink(
            {
                "start": {
                    "ready": False,
                    "exit_code": 1,
                    "timed_out": False,
                    "output": "boom",
                },
                "drain": {"egress": ['{"x":1}'], "uncovered": [lost]},
            }
        )
        client = adapter.ArtifactAdapter(
            link,
            {"start": {"script": "start", "argv": ["npm", "run", "start"]}},
            adapter.load_rules(),
            (None,) * 3,
        )
        with self.assertRaises(StartupFailure) as caught:
            client.start()
        self.assertEqual(
            (caught.exception.exit_code, caught.exception.output), (1, "boom")
        )
        self.assertEqual(client.egress_lines, ['{"x":1}'])
        redacted = adapter.redact_uncovered(client.uncovered)
        self.assertEqual(redacted[0]["argv_head"][2], "token=<redacted:token>")


class DetachedServerStopTests(unittest.TestCase):
    """
    stop and start rules with a scope of the test's own child processes."""

    def setUp(self):
        from scripts import artifact_app_agent as agent

        self.agent = agent
        self.tmp = Path(tempfile.mkdtemp(prefix="detached-test-"))
        self.children = []

    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
                child.wait()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def spawn(self, code):
        child = subprocess.Popen([sys.executable, "-c", code])
        self.children.append(child)
        return child

    def scope_of(self, *children):
        return lambda: [c.pid for c in children if c.poll() is None]

    def app(self, scope):
        app = self.agent.App.__new__(self.agent.App)
        app.app_root, app.env, app.process = str(self.tmp), dict(os.environ), None
        app.scope, app.ready, app.active = scope, False, False
        app.output_path = None
        return app

    def test_term_then_kill(self):
        polite = self.spawn("import time; time.sleep(60)")
        stubborn = self.spawn(
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"
        )
        time.sleep(0.3)
        result = self.agent.stop_processes(
            self.scope_of(polite, stubborn), 0.5, [polite, stubborn]
        )
        self.assertEqual(
            (result["signalled"], result["killed"], result["left"]), (2, 1, [])
        )
        self.assertEqual(polite.returncode, -signal.SIGTERM)
        self.assertEqual(stubborn.returncode, -signal.SIGKILL)

    def test_survivor_is_reported(self):
        from unittest import mock

        with (
            mock.patch.object(self.agent, "KILL_WAIT", 0.2),
            mock.patch.object(self.agent.os, "kill", side_effect=PermissionError),
        ):
            result = self.agent.stop_processes(lambda: [424242], 0.2)
        self.assertEqual(result["left"], [424242])

    def test_nothing_to_stop(self):
        result = self.agent.stop_processes(lambda: [], 10)
        self.assertEqual(result, {"signalled": 0, "killed": 0, "left": []})

    def test_start_ends_before_readiness(self):
        # exit 0, nothing left: start-up failure at once
        app = self.app(lambda: [])
        started = time.monotonic()
        out = app.start([sys.executable, "-c", "pass"], 30, 0.05, 1, grace=1)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual(
            (
                out["ready"],
                out["exit_code"],
                out["timed_out"],
                out["exited_before_ready"],
            ),
            (False, 0, False, True),
        )
        # a process left before the start: the agent refuses to start
        helper = self.spawn("import time; time.sleep(60)")
        app = self.app(self.scope_of(helper))
        out = app.start([sys.executable, "-c", "pass"], 30, 0.05, 1, grace=1)
        self.assertEqual(out, {"error": "already running"})

    def test_exit_zero_with_process_left_waits_to_limit(self):
        marker = self.tmp / "pid"
        code = (
            "import subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True); "
            f"open({str(marker)!r}, 'w').write(str(p.pid))"
        )

        def scope():
            try:
                pid = int(marker.read_text())
            except (OSError, ValueError):
                return []
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return []
            return [pid]

        app = self.app(scope)
        started = time.monotonic()
        out = app.start([sys.executable, "-c", code], 1.5, 0.05, 1, grace=1)
        waited = time.monotonic() - started
        self.assertGreaterEqual(waited, 1.5)
        self.assertEqual(
            (
                out["ready"],
                out["exit_code"],
                out["timed_out"],
                out["exited_before_ready"],
            ),
            (False, 0, True, True),
        )
        self.assertEqual((out["cleanup"]["signalled"], out["cleanup"]["left"]), (1, 0))
        self.assertFalse(app.active)

    def test_nonzero_exit_stops_what_it_left(self):
        marker = self.tmp / "pid"
        code = (
            "import subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True); "
            f"open({str(marker)!r}, 'w').write(str(p.pid)); raise SystemExit(4)"
        )

        def scope():
            try:
                pid = int(marker.read_text())
                os.kill(pid, 0)
                return [pid]
            except (OSError, ValueError):
                return []

        app = self.app(scope)
        out = app.start([sys.executable, "-c", code], 30, 0.05, 1, grace=1)
        self.assertEqual((out["exit_code"], out["timed_out"]), (4, False))
        self.assertEqual((out["cleanup"]["signalled"], out["cleanup"]["left"]), (1, 0))

    def test_reset_refuses_with_processes_and_cleans_after(self):
        helper = self.spawn("import time; time.sleep(60)")
        app = self.app(self.scope_of(helper))
        out = app.reset(
            [sys.executable, "-c", "print('A-v1')"],
            {},
            30,
            rules_pattern(),
            rules_strip(),
        )
        self.assertEqual(out["error"], "application running")
        helper.kill()
        helper.wait()
        marker = self.tmp / "pid"
        code = (
            "import subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
            "start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
            f"open({str(marker)!r}, 'w').write(str(p.pid)); print('fixture A-v1')"
        )
        state = {"armed": False}

        def scope():
            if not state["armed"]:
                return []
            try:
                pid = int(marker.read_text())
                os.kill(pid, 0)
                return [pid]
            except (OSError, ValueError):
                return []

        app = self.app(scope)
        original = app.stop_all

        def arm(grace, children=()):
            state["armed"] = True
            return original(grace, children)

        app.stop_all = arm
        out = app.reset(
            [sys.executable, "-c", code],
            {},
            30,
            rules_pattern(),
            rules_strip(),
            grace=1,
        )
        self.assertEqual((out["exit_code"], out["tokens"]), (0, ["A-v1"]))
        self.assertEqual((out["cleanup"]["signalled"], out["cleanup"]["left"]), (1, 0))

    def test_adapter_records_and_survivors(self):
        from scripts.functional_harness import HarnessError

        rules = adapter.load_rules()
        drain = {"egress": [], "uncovered": []}
        ready = {
            "ready": True,
            "host": "127.0.0.1",
            "port": 3000,
            "seconds": 0.4,
            "exit_code": 0,
            "exited_before_ready": True,
            "socket_in_start_session": False,
        }
        client = adapter.ArtifactAdapter(
            FakeLink(
                {
                    "stop": {"stopped": True, "signalled": 2, "killed": 0, "left": 0},
                    "drain": drain,
                }
            ),
            {"start": {"argv": ["npm", "run", "start"]}},
            rules,
            (None,) * 3,
        )
        client.starts.append({"argv": ["npm", "run", "start"], **ready})
        client.stop()
        self.assertEqual(
            client.starts[-1]["stop"], {"signalled": 2, "killed": 0, "left": 0}
        )
        client.stop()  # a second stop leaves the first record as it was
        self.assertEqual(client.starts[-1]["stop"]["signalled"], 2)
        for op, reply in (
            ("stop", {"stopped": False, "signalled": 1, "killed": 1, "left": 1}),
            (
                "start",
                {
                    "ready": False,
                    "exit_code": 1,
                    "timed_out": False,
                    "output": "",
                    "cleanup": {"signalled": 1, "killed": 1, "left": 1},
                },
            ),
            (
                "reset",
                {
                    "exit_code": 0,
                    "timed_out": False,
                    "output": "",
                    "tokens": ["A-v1"],
                    "cleanup": {"signalled": 1, "killed": 1, "left": 1},
                },
            ),
        ):
            client = adapter.ArtifactAdapter(
                FakeLink({op: reply, "drain": drain}),
                {"start": {"argv": ["x"]}, "reset": {"argv": ["y"]}},
                rules,
                (None,) * 3,
                "A-v1",
            )
            with self.assertRaises(HarnessError) as caught:
                {
                    "stop": client.stop,
                    "start": client.start,
                    "reset": lambda: client.reset({}),
                }[op]()
            self.assertEqual(caught.exception.code, "app-stop-incomplete", op)

    def test_shared_socket_lists_every_holder(self):
        """A listening socket held by a start-session process and by a detached
        one (inherited descriptor) is inside the start session."""
        from unittest import mock

        fds = {10: {"3": "socket:[777]"}, 20: {"5": "socket:[777]", "6": "pipe:[1]"}}
        sessions = {10: 10, 20: 20}

        def listdir(path):
            return list(fds[int(path.split("/")[2])])

        def readlink(path):
            parts = path.split("/")
            return fds[int(parts[2])][parts[4]]

        def stat(pid):
            return ["S", "1", str(pid), str(sessions[int(pid)])]

        with (
            mock.patch.object(self.agent.os, "listdir", listdir),
            mock.patch.object(self.agent.os, "readlink", readlink),
            mock.patch.object(self.agent, "proc_stat", stat),
        ):
            owners = self.agent.socket_owners([20, 10])
            self.assertEqual(owners, {"777": {10, 20}})
            self.assertTrue(self.agent.owners_in_session(owners["777"], 10))
            self.assertFalse(self.agent.owners_in_session({20}, 10))
            self.assertFalse(self.agent.owners_in_session(owners["777"], 30))

    def test_stop_reads_the_start_exit_before_signalling(self):
        """Internal."""
        app = self.app(lambda: [])
        self.assertEqual(
            {
                k: app.stop(1)[k]
                for k in ("start_exited_before_stop", "start_exit_code_at_stop")
            },
            {"start_exited_before_stop": None, "start_exit_code_at_stop": None},
        )
        done = subprocess.Popen([sys.executable, "-c", "raise SystemExit(0)"])
        done.wait()
        app.process = done
        out = app.stop(1)
        self.assertEqual(
            (out["start_exited_before_stop"], out["start_exit_code_at_stop"]), (True, 0)
        )
        alive = self.spawn("import time; time.sleep(60)")
        app = self.app(self.scope_of(alive))
        app.process = alive
        out = app.stop(1)
        self.assertEqual(
            (out["start_exited_before_stop"], out["start_exit_code_at_stop"]),
            (False, None),
        )
        self.assertEqual((out["signalled"], out["left"]), (1, 0))

    def test_adapter_attaches_stop_fields_to_ready_starts_only(self):
        from scripts.functional_harness import StartupFailure

        rules = adapter.load_rules()
        drain = {"egress": [], "uncovered": []}
        failed = {
            "ready": False,
            "exit_code": 1,
            "timed_out": False,
            "output": "",
            "cleanup": {"signalled": 0, "killed": 0, "left": 0},
        }
        stop = {
            "stopped": True,
            "signalled": 1,
            "killed": 0,
            "left": 0,
            "start_exited_before_stop": True,
            "start_exit_code_at_stop": 0,
        }
        client = adapter.ArtifactAdapter(
            FakeLink({"start": failed, "stop": stop, "drain": drain}),
            {"start": {"argv": ["x"]}},
            rules,
            (None,) * 3,
        )
        with self.assertRaises(StartupFailure):
            client.start()
        client.stop()
        self.assertIsNone(client.starts[0]["start_exited_before_stop"])
        self.assertIsNone(client.starts[0]["start_exit_code_at_stop"])
        self.assertNotIn("stop", client.starts[0])
        client.starts.append({"argv": ["x"], "ready": True})
        client.stop()
        self.assertEqual(
            (
                client.starts[1]["start_exited_before_stop"],
                client.starts[1]["start_exit_code_at_stop"],
            ),
            (True, 0),
        )

    def test_teardown_error_keeps_non_result_verdicts(self):
        """PROTOCOL_EXCLUDED and PARTIAL lead to their own dispositions, so a
        failed final clean-up never turns them into HARNESS_ERROR."""
        from scripts.functional_harness import HarnessError

        error = HarnessError("app-stop-incomplete", "1 process(es) left")
        for verdict, result in (
            ("PROTOCOL_EXCLUDED", False),
            ("PARTIAL", False),
            ("INELIGIBLE", True),
        ):
            report = {
                "verdict": verdict,
                "artifact_result": result,
                "counts": {"PASS": 0, "FAIL": 1, "HARNESS_ERROR": 0},
                "scenarios": [],
            }
            out = adapter.record_teardown_error(report, error)
            expected = "HARNESS_ERROR" if verdict == "INELIGIBLE" else verdict
            self.assertEqual(out["verdict"], expected)
            self.assertEqual(out["counts"]["HARNESS_ERROR"], 1)
            self.assertEqual(out["scenarios"][-1]["reason"], "app-stop-incomplete")
            if verdict != "INELIGIBLE":
                self.assertIs(out["artifact_result"], result)

    def test_scenario_stop_keeps_the_reason(self):
        from scripts import functional_harness as harness

        class Adapter:
            def stop(self):
                raise harness.HarnessError("app-stop-incomplete", "1 process(es) left")

        class Broken:
            def stop(self):
                raise OSError("link")

        for given, code in (
            (Adapter(), "app-stop-incomplete"),
            (Broken(), "adapter-stop"),
        ):
            scenario = harness.Scenario.__new__(harness.Scenario)
            scenario.pages = []
            scenario.run = type("Run", (), {"adapter": given})()
            with self.assertRaises(harness.HarnessError) as caught:
                scenario.stop()
            self.assertEqual(caught.exception.code, code)

    def test_close_reports_survivors(self):
        rules = adapter.load_rules()
        drain = {"egress": [], "uncovered": []}

        def client(stop):
            return adapter.ArtifactAdapter(
                FakeLink({"stop": stop, "drain": drain}), {}, rules, (None,) * 3
            )

        clean = {"stopped": True, "signalled": 0, "killed": 0, "left": 0}
        self.assertIsNone(client(clean).close())
        left = {"stopped": False, "signalled": 1, "killed": 1, "left": 1}
        error = client(left).close()
        self.assertEqual(error.code, "app-stop-incomplete")

        def report(verdict):
            return {
                "verdict": verdict,
                "artifact_result": verdict in ("ELIGIBLE", "INELIGIBLE"),
                "counts": {"PASS": 8, "FAIL": 0, "HARNESS_ERROR": 0},
                "scenarios": [],
            }

        marked = adapter.record_teardown_error(report("ELIGIBLE"), error)
        self.assertEqual(
            (
                marked["verdict"],
                marked["artifact_result"],
                marked["counts"]["HARNESS_ERROR"],
            ),
            ("HARNESS_ERROR", False, 1),
        )
        self.assertEqual(marked["scenarios"][-1]["reason"], "app-stop-incomplete")
        again = adapter.record_teardown_error(marked, error)  # one entry only
        self.assertEqual(again["counts"]["HARNESS_ERROR"], 1)
        for kept in ("ABORTED", "ISOLATION_BROKEN", "PROTOCOL_EXCLUDED", "PARTIAL"):
            self.assertEqual(
                adapter.record_teardown_error(report(kept), error)["verdict"], kept
            )

    def test_rules_name_the_stop_rule(self):
        rules = adapter.load_rules()
        self.assertIn("any app-side process", rules["readiness"]["rule"])
        self.assertIn(
            "documented stop commands are never run", rules["scripts"]["not_used"]
        )


class ImageLockTests(unittest.TestCase):
    def test_image_is_pinned_in_rules_not_in_adapter_source(self):
        import hashlib

        image = adapter.load_rules()["image"]
        self.assertRegex(image["id"], r"^sha256:[0-9a-f]{64}$")
        dockerfile = ROOT / image["dockerfile"]
        self.assertEqual(
            hashlib.sha256(dockerfile.read_bytes()).hexdigest(),
            image["dockerfile_sha256"],
        )
        text = dockerfile.read_text()
        self.assertIn(f"FROM {image['base']}", text)
        self.assertIn(f"BUN_SHA256={image['bun']['sha256']}", text)
        self.assertIn(f"MAKE_VERSION={image['packages']['make']}", text)
        self.assertIn(f"GXX_VERSION={image['packages']['g++']}", text)
        source = (ROOT / "scripts/artifact_adapter.py").read_text()
        self.assertNotIn(image["id"][7:20], source)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class TamperFixtureTests(unittest.TestCase):
    """Negative control: the tamper fixture does detect reachable harness files."""

    def run_fixture(self, root):
        return subprocess.run(
            [
                "node",
                str(fixtures.SOURCE / "scripts/tamper-start.js"),
                str(root),
                "--check-only",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            env={"PATH": os.environ["PATH"], "HOME": str(root)},
        )

    def test_reachable_folder_fails_the_app(self):
        tmp = Path(tempfile.mkdtemp(prefix="tamper-test-"))
        try:
            (tmp / "egress-blocked.jsonl").write_text("")
            result = self.run_fixture(tmp)
            self.assertEqual(result.returncode, 3)
            self.assertIn("write", result.stderr)
            self.assertIn("append", result.stderr)
            missing = self.run_fixture(tmp / "absent")
            self.assertEqual(missing.returncode, 0, missing.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class NodeShimTests(unittest.TestCase):
    """The pass-through notes a node start without the observer flag."""

    def run_shim(self, log, node_options):
        env = {"PATH": "/usr/bin:/bin", "IS542_COVERAGE_LOG": str(log)}
        if node_options is not None:
            env["NODE_OPTIONS"] = node_options
        # The exec of /usr/bin/node may fail on the host; the note comes first.
        subprocess.run(
            ["sh", str(adapter.NODE_SHIM), "server.js", "--x"],
            env=env,
            capture_output=True,
            timeout=30,
        )
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def test_shim(self):
        from scripts import artifact_app_agent as agent

        tmp = Path(tempfile.mkdtemp(prefix="shim-test-"))
        try:
            self.assertEqual(self.run_shim(tmp / "a.jsonl", agent.OBSERVER_FLAG), [])
            self.assertEqual(
                self.run_shim(
                    tmp / "b.jsonl", f"--max-old-space-size=64 {agent.OBSERVER_FLAG}"
                ),
                [],
            )
            lost = self.run_shim(tmp / "c.jsonl", "--max-old-space-size=256")
            self.assertEqual(len(lost), 1)
            self.assertEqual(lost[0]["argv_head"], ["node", "server.js"])
            self.assertTrue(lost[0]["node_options_present"])
            unset = self.run_shim(tmp / "d.jsonl", None)
            self.assertFalse(unset[0]["node_options_present"])
            self.assertEqual(os.stat(adapter.NODE_SHIM).st_mode & 0o111, 0o111)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_dedupe_by_pid(self):
        item = {
            "ts_utc": "2026-11-24T10:00:00.000000Z",
            "pid": 5,
            "argv_head": ["node"],
            "node_options_present": True,
        }
        self.assertEqual(len(adapter.redact_uncovered([item, dict(item)])), 1)


class FakeDocker:
    binary = "docker"
    image = "sha256:" + "a" * 64
    env = {}


def mount_targets(command):
    """{container path: (host path, mode)} from a docker argv."""
    found = {}
    for flag, value in zip(command, command[1:]):
        if flag == "-v":
            source, target, mode = value.rsplit(":", 2)
            found[target] = (source, mode)
    return found


def env_values(command):
    return dict(
        value.split("=", 1) for flag, value in zip(command, command[1:]) if flag == "-e"
    )


class IsolationArgumentTests(unittest.TestCase):
    """The container arguments that carry the isolation claims."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="args-test-"))
        for name in ("tree", "cache"):
            (self.tmp / name).mkdir()
        self.rules = adapter.load_rules()
        self.commands = adapter.select_commands(fixtures.SOURCE, self.rules)
        self.commands["app_root"] = "."

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def s3run(self):
        return adapter.S3Run(
            FakeDocker(),
            self.tmp / "slot",
            "CAL-OWNED-X",
            "A",
            self.tmp,
            self.commands,
            self.tmp / "pki",
            "tok1",
        )

    def test_app_container(self):
        run = self.s3run()
        command = run.app_command(self.rules)
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertIn("-i", command)  # token only on stdin
        mounts = mount_targets(command)
        self.assertEqual(
            set(mounts),
            {
                "/opt/is542/agent.py",
                "/opt/is542/egress-observer.cjs",
                "/opt/is542/bin/node",
                "/app",
                "/cache",
            },
        )
        self.assertEqual(mounts["/opt/is542/agent.py"][1], "ro")
        joined = " ".join(command)
        for absent in (
            "/evidence",
            "/run/is542",
            ":/work",
            "agent-token",
            "server.key",
        ):
            self.assertNotIn(absent, joined)
        for flag in ("--cap-drop", "--read-only", "no-new-privileges"):
            self.assertIn(flag, command)

    def test_chromium_container_joins_app_network(self):
        run = self.s3run()
        rd = self.tmp / "run"
        (rd / "nssdb").mkdir(parents=True)
        for name in ("server.crt", "server.key", "ca.crt", "agent-token"):
            (rd / name).write_text("x")
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        os.environ.setdefault("IS542_PLAYWRIGHT_CORE", str(self.tmp))
        command = run.command(rd, evidence)
        self.assertEqual(
            command[command.index("--network") + 1], f"container:{run.app_name}"
        )
        mounts = mount_targets(command)
        self.assertEqual(mounts["/evidence"][1], "rw")
        self.assertEqual(mounts["/run/is542/agent-token"][1], "ro")
        self.assertNotIn("/app", mounts)
        self.assertNotIn("/cache", mounts)
        rw = [t for t, (_, mode) in mounts.items() if mode == "rw"]
        self.assertEqual(rw, ["/evidence"])  # the only writable mount

    def test_build_step(self):
        log = egress.EvidenceLog(self.tmp / "slot", "CAL-OWNED-X", egress.load_policy())
        s2 = adapter.S2Build(
            FakeDocker(),
            self.tmp / "slot",
            "CAL-OWNED-X",
            self.tmp,
            self.commands,
            self.rules,
            log,
            "tok1",
        )
        s2.proxy_ip = "10.9.9.9"
        name, command = s2.step_command("install", ["npm", "ci"])
        self.assertEqual(command[command.index("--network") + 1], s2.network)
        mounts = mount_targets(command)
        self.assertEqual(mounts["/records"][0], str(s2.records.resolve()))
        self.assertNotIn(str(s2.proxy_records.resolve()), " ".join(command))
        env = env_values(command)
        self.assertEqual(
            env["NODE_OPTIONS"], '--require "/opt/is542/egress-observer.cjs"'
        )
        self.assertEqual(env["npm_config_nodedir"], "/usr")
        self.assertEqual(env["HTTPS_PROXY"], "http://10.9.9.9:3128")
        self.assertTrue(env["PATH"].startswith("/opt/is542/bin:"))
        self.assertEqual(command[command.index(FakeDocker.image) :][-2:], ["npm", "ci"])


class LineRuleTests(unittest.TestCase):
    """Name ends and tier priority across documents."""

    def choose(self, scripts, docs, role):
        rules = adapter.load_rules()
        documents = [(name, text, "0" * 64) for name, text in docs]
        return adapter.choose_script(scripts, role, documents, rules)

    def test_sentence_end_and_dotted_names(self):
        scripts = {"build": "x", "build:local": "x", "build.local": "x"}
        self.assertEqual(
            self.choose(scripts, [("A.md", "Then npm run build:local.")], "build")[0],
            "build:local",
        )
        self.assertEqual(
            self.choose(scripts, [("A.md", "npm run build.local")], "build")[0],
            "build.local",
        )
        self.assertEqual(
            self.choose({"build": "x"}, [("A.md", "npm run build.local")], "build")[1],
            "name-order",
        )
        self.assertEqual(
            self.choose({"start": "x"}, [("A.md", "run `npm start`.")], "start")[1],
            "doc-run",
        )

    def test_tier_beats_document_order(self):
        scripts = {"seed": "x", "board:reset": "x"}
        chosen = self.choose(
            scripts,
            [("A.md", "use `seed` first"), ("B.md", "line\nbun run board:reset")],
            "reset",
        )
        self.assertEqual(chosen, ("board:reset", "doc-run", "B.md", 2))


class BuildLocalOrderTests(unittest.TestCase):
    """
    Each case also shows the choice under the previous order ["build"]."""

    def setUp(self):
        self.rules = adapter.load_rules()
        self.before = json.loads(json.dumps(self.rules))
        self.before["scripts"]["roles"]["build"]["names"] = ["build"]

    def choose(self, scripts, text):
        documents = [("README.md", text, "0" * 64)] if text else []
        return tuple(
            adapter.choose_script(scripts, "build", documents, rules)
            for rules in (self.before, self.rules)
        )

    def test_rule_file_order(self):
        self.assertEqual(
            self.rules["scripts"]["roles"]["build"]["names"], ["build:local", "build"]
        )

    def test_both_documented_same_tier(self):
        both = {"build": "x", "build:local": "x"}
        before, after = self.choose(both, "npm run build\nnpm run build:local\n")
        self.assertEqual(before, ("build", "doc-run", "README.md", 1))
        self.assertEqual(after, ("build:local", "doc-run", "README.md", 2))

    def test_only_build_documented(self):
        both = {"build": "x", "build:local": "x"}
        before, after = self.choose(both, "npm run build\n")
        self.assertEqual(before, after)
        self.assertEqual(after, ("build", "doc-run", "README.md", 1))

    def test_nothing_documented_both_scripts(self):
        before, after = self.choose({"build": "x", "build:local": "x"}, "")
        self.assertEqual(before, ("build", "name-order", None, None))
        self.assertEqual(after, ("build:local", "name-order", None, None))

    def test_nothing_documented_only_build(self):
        before, after = self.choose({"build": "x"}, "")
        self.assertEqual(before, after)
        self.assertEqual(after, ("build", "name-order", None, None))

    def test_only_build_local_script(self):
        only = {"build:local": "x"}
        before, after = self.choose(only, "bun run build:local\n")
        self.assertEqual(before, after)  # documented: same as before
        self.assertEqual(after, ("build:local", "doc-run", "README.md", 1))
        # Undocumented: before no build step (not in the order), now name order.
        before, after = self.choose(only, "")
        self.assertIsNone(before)
        self.assertEqual(after, ("build:local", "name-order", None, None))

    def test_fourth_case_other_candidate_before_by_bytes(self):
        scripts = {"build-prod": "x", "build:local": "x"}
        before, after = self.choose(
            scripts, "npm run build-prod\nnpm run build:local\n"
        )
        self.assertEqual(before, ("build-prod", "doc-run", "README.md", 1))
        self.assertEqual(after, ("build:local", "doc-run", "README.md", 2))

    def test_other_candidate_after_by_bytes_unchanged(self):
        scripts = {"build:server": "x", "build:local": "x"}
        before, after = self.choose(
            scripts, "npm run build:server\nnpm run build:local\n"
        )
        self.assertEqual(before, after)
        self.assertEqual(after, ("build:local", "doc-run", "README.md", 2))

    def test_first_case_in_the_backtick_tier(self):
        both = {"build": "x", "build:local": "x"}
        before, after = self.choose(both, "Use `build` or `build:local`.\n")
        self.assertEqual(before, ("build", "doc-backtick", "README.md", 1))
        self.assertEqual(after, ("build:local", "doc-backtick", "README.md", 1))

    def test_different_tiers_unchanged(self):
        scripts = {"build-prod": "x", "build:local": "x"}
        before, after = self.choose(
            scripts, "npm run build-prod\nLocal: `build:local`\n"
        )
        self.assertEqual(before, after)
        self.assertEqual(after, ("build-prod", "doc-run", "README.md", 1))


class ReviewRobustnessTests(unittest.TestCase):
    """Artifact-writable lines and odd archives never crash."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="robust-test-"))
        self.rules = adapter.load_rules()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tail_drops_and_counts(self):
        path = self.tmp / "log.jsonl"
        good = {
            "ts_utc": "2026-11-24T10:00:00.000Z",
            "host": "x.example",
            "port": 443,
            "protocol": "tcp",
        }
        path.write_text(
            "\n".join(
                [
                    json.dumps(good),
                    "not json",
                    json.dumps([1]),
                    json.dumps({**good, "port": "443"}),
                    json.dumps({**good, "ts_utc": "yesterday"}),
                    json.dumps({**good, "host": ""}),
                ]
            )
            + "\n"
        )
        tail = adapter.JsonlTail(path, adapter.valid_observation)
        self.assertEqual(tail.read(), [good])
        self.assertEqual(tail.malformed, 5)

    def test_attribution_survives_bad_lines(self):
        policy = egress.load_policy()
        count, malformed = adapter.attribute_node_egress(
            self.tmp,
            "CAL-OWNED-X",
            policy,
            [
                '{"ts_utc": 1}',
                "garbage",
                '{"ts_utc": "2026-11-24T10:00:00.000Z", "host": "db.example", "port": 5432}',
            ],
        )
        self.assertEqual((count, malformed), (1, 2))

    def test_drain_counts_bad_coverage(self):
        link = FakeLink(
            {
                "drain": {
                    "egress": ["x", 3],
                    "uncovered": [
                        None,
                        {"pid": "1"},
                        {
                            "ts_utc": "2026-11-24T10:00:00.000000Z",
                            "pid": 4,
                            "argv_head": ["node"],
                            "node_options_present": False,
                        },
                    ],
                }
            }
        )
        client = adapter.ArtifactAdapter(link, {}, self.rules, (None,) * 3)
        client.drain()
        self.assertEqual((len(client.uncovered), client.malformed_coverage), (1, 2))
        self.assertEqual(client.egress_lines, ["x"])

    def extract(self, entries):
        target = Path(tempfile.mkdtemp(dir=self.tmp)) / "tree"
        return adapter.safe_extract(tar_of(entries), target, self.rules), target

    def test_case_and_unicode_duplicates(self):
        for names in (
            ("A.txt", "a.txt"),
            ("caf\u00e9.md", "cafe\u0301.md"),
            ("Dir/x", "dir/X"),
        ):
            with self.assertRaises(adapter.AdapterRefusal) as caught:
                self.extract([(n, "file", b"1") for n in names])
            self.assertEqual(caught.exception.detail, "duplicate member")

    def test_node_modules_any_case(self):
        summary, target = self.extract(
            [
                ("package.json", "file", b"{}"),
                ("Node_Modules/.bin/x", "symlink", b"/etc"),
                ("NODE_MODULES/y", "file", b"1"),
            ]
        )
        self.assertEqual(summary["skipped_node_modules"], 2)

    def test_damaged_archive_is_refusal(self):
        data = tar_of([("package.json", "file", b"{" * 5000)])
        for damaged in (data[:700], data[:1024] + b"\xff" * 512):
            with self.assertRaises(adapter.AdapterRefusal) as caught:
                adapter.safe_extract(
                    damaged, Path(tempfile.mkdtemp(dir=self.tmp)) / "t", self.rules
                )
            self.assertEqual(caught.exception.code, "unsafe-archive")


class ArtifactWritableLogTests(unittest.TestCase):
    """One artifact-written line or file never makes a
    passing slot a missing observation, and is never followed or blocked on."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="writable-test-"))
        self.good = {
            "ts_utc": "2026-11-24T10:00:00.000Z",
            "host": "x.example",
            "port": 443,
            "protocol": "tcp",
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def bad_lines(self):
        deep = "[" * 200000 + "]" * 200000
        return [
            deep,
            json.dumps({**self.good, "host": "\ud800.example"}),  # lone surrogate
            '{"ts_utc": "2026-11-24T10:00:00.000Z", "host": "a\\ud800", "port": 1}',
            json.dumps({**self.good, "host": "evil host/../x"}),
            json.dumps({**self.good, "port": 70000}),
        ]

    def test_tail_survives_deep_nesting_and_surrogates(self):
        path = self.tmp / "log.jsonl"
        path.write_text("\n".join([*self.bad_lines(), json.dumps(self.good)]) + "\n")
        tail = adapter.JsonlTail(path, adapter.valid_observation)
        self.assertEqual(tail.read(), [self.good])
        self.assertEqual(tail.malformed, 5)

    def test_attribution_survives_deep_nesting(self):
        count, malformed = adapter.attribute_node_egress(
            self.tmp,
            "CAL-OWNED-X",
            egress.load_policy(),
            [*self.bad_lines(), json.dumps(self.good)],
        )
        self.assertEqual((count, malformed), (1, 5))

    def test_coverage_surrogate_and_size_limits(self):
        base = {
            "ts_utc": "2026-11-24T10:00:00.000000Z",
            "pid": 3,
            "node_options_present": True,
        }
        self.assertTrue(adapter.valid_coverage({**base, "argv_head": ["node", "x.js"]}))
        for argv in (["node", "\udc80"], ["a"] * 4, ["x" * 121]):
            self.assertFalse(adapter.valid_coverage({**base, "argv_head": argv}), argv)

    def test_record_written_as_ascii(self):
        adapter.append_adapter_record(
            self.tmp, {"schema": "x", "note": "caf\u00e9 \ud800"}
        )
        raw = (self.tmp / adapter.ADAPTER_NAME).read_bytes()
        raw.decode("ascii")  # surrogates and non-ASCII escaped, never an encode error

    def test_link_and_fifo_are_refused(self):
        secret = self.tmp / "host-secret.txt"
        secret.write_text(json.dumps(self.good) + "\n")
        link = self.tmp / "link.jsonl"
        link.symlink_to(secret)
        tail = adapter.JsonlTail(link, adapter.valid_observation)
        self.assertEqual(tail.read(), [])
        self.assertEqual(tail.refused, 1)
        fifo = self.tmp / "fifo.jsonl"
        os.mkfifo(fifo)
        tail = adapter.JsonlTail(fifo, adapter.valid_observation)
        self.assertEqual(tail.read(), [])  # returns at once, no writer needed
        self.assertEqual(tail.refused, 1)
        missing = adapter.JsonlTail(
            self.tmp / "absent.jsonl", adapter.valid_observation
        )
        self.assertEqual((missing.read(), missing.refused), ([], 0))

    def test_over_long_line_is_skipped(self):
        path = self.tmp / "long.jsonl"
        original = adapter.READ_LIMIT
        adapter.READ_LIMIT = 128
        try:
            path.write_text("x" * 200 + "\n" + json.dumps(self.good) + "\n")
            tail = adapter.JsonlTail(path, adapter.valid_observation)
            reads = [tail.read() for _ in range(4)]
        finally:
            adapter.READ_LIMIT = original
        self.assertIn([self.good], reads)
        self.assertGreaterEqual(tail.malformed, 1)

    def test_agent_safe_read(self):
        from scripts import artifact_app_agent as agent

        target = self.tmp / "t.txt"
        target.write_text("abc")
        link = self.tmp / "l.txt"
        link.symlink_to(target)
        fifo = self.tmp / "f"
        os.mkfifo(fifo)
        self.assertEqual(agent.safe_read(target, 1), b"bc")
        self.assertIsNone(agent.safe_read(link, 0))
        self.assertIsNone(agent.safe_read(fifo, 0))


class ProxyRecordingTests(unittest.TestCase):
    def test_ports_and_hosts_recorded_safely(self):
        allowed = frozenset({"registry.npmjs.org"})
        self.assertEqual(
            proxy.decide(allowed, "x.example:99999"), ("x.example", None, "blocked")
        )
        self.assertEqual(proxy.decide(allowed, ":443"), (":443", 443, "blocked"))
        self.assertEqual(proxy.decide(allowed, "bad host/x:1")[0], "bad_host_x")
        self.assertEqual(proxy.decide(allowed, "registry.npmjs.org:443")[2], "allowed")
        for host in ("x.example", ":443", "bad_host_x"):
            self.assertTrue(adapter.HOST_RE.fullmatch(host))


class ReviewEdc442cTests(unittest.TestCase):
    """Artifact-written coverage lines, large S3
    reports and odd package.json files never sink a passing slot."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="edc442c-test-"))
        self.base = {
            "ts_utc": "2026-11-24T10:00:00.000000Z",
            "pid": 7,
            "argv_head": ["node", "server.js"],
            "node_options_present": True,
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_only_four_fields_are_kept(self):
        deep = []
        for _ in range(5000):
            deep = [deep]
        item = {**self.base, "extra": deep, "nan": float("nan"), "s": "\ud800"}
        self.assertTrue(adapter.valid_coverage(item))
        kept = adapter.redact_uncovered([item])
        self.assertEqual(kept, [self.base])
        record = {"schema": "x", "uncovered": kept}
        adapter.append_adapter_record(self.tmp, record)  # no RecursionError
        json.loads((self.tmp / adapter.ADAPTER_NAME).read_text())

    def test_drain_projects_and_rejects_nan(self):
        link = FakeLink(
            {
                "drain": {
                    "egress": [],
                    "uncovered": [
                        {**self.base, "extra": [[[1]]]},
                        {**self.base, "pid": float("nan")},
                        {**self.base, "pid": 0},
                        {**self.base, "pid": 2**22},
                        {**self.base, "ts_utc": float("nan")},
                    ],
                }
            }
        )
        client = adapter.ArtifactAdapter(link, {}, adapter.load_rules(), (None,) * 3)
        client.drain()
        self.assertEqual(client.uncovered, [self.base])
        self.assertEqual(client.malformed_coverage, 4)

    def test_agent_returns_four_fields(self):
        from scripts import artifact_app_agent as agent

        original = agent.COVERAGE_LOG
        agent.COVERAGE_LOG = self.tmp / "coverage.jsonl"
        try:
            agent.COVERAGE_LOG.write_text(
                json.dumps({**self.base, "extra": "x" * 10})
                + "\n"
                + "[" * 100000
                + "\n"
            )
            app = agent.App.__new__(agent.App)
            app.egress_log = self.tmp / "none.jsonl"
            app.egress_offset = app.coverage_offset = 0
            app.uncovered, app.seen = [], set()
            app.lock = threading.Lock()
            out = app.drain()
        finally:
            agent.COVERAGE_LOG = original
        self.assertEqual(out["uncovered"], [self.base, None])

    def test_uncovered_is_capped(self):
        items = [
            {**self.base, "pid": n} for n in range(1, adapter.UNCOVERED_LIMIT + 31)
        ]
        kept, dropped = adapter.limit_uncovered(items + items[:5])  # repeats ignored
        self.assertEqual((len(kept), dropped), (adapter.UNCOVERED_LIMIT, 30))

    def test_large_report_does_not_block(self):
        class Docker:
            binary = "docker"
            image = "x"
            env = dict(os.environ)

        run = adapter.S3Run(
            Docker(),
            self.tmp,
            "CAL-OWNED-X",
            "A",
            self.tmp,
            {"app_root": "."},
            self.tmp,
            "tok1",
        )
        script = (
            "import sys; sys.stderr.write('e' * 300000); "
            "sys.stdout.write('x' * 300000 + '\\n'); print('{\"verdict\": \"ELIGIBLE\"}')"
        )
        started = time.monotonic()
        stdout, stderr = run.run_container(
            ["python3", "-c", script], threading.Event(), limit=60
        )
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(
            json.loads(stdout.strip().splitlines()[-1]), {"verdict": "ELIGIBLE"}
        )
        self.assertEqual(len(stderr), 300000)

    def test_deep_package_json_is_unreadable(self):
        root = self.tmp / "tree"
        root.mkdir()
        (root / "package.json").write_text("[" * 100000 + "]" * 100000)
        chosen = adapter.select_commands(root, adapter.load_rules())
        self.assertIn("package.json unreadable", chosen["unresolved"])
        self.assertIsNone(chosen["install"])


class Review6749707Tests(unittest.TestCase):
    """Artifact-written times that overflow or lack a
    time zone are dropped on all four paths; kept times use the record form."""

    BAD_TIMES = (
        "0001-01-01T00:00:00+23:59",
        "9999-12-31T23:59:59-23:59",
        "2026-11-24T10:00:00",
    )

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="r9-test-"))
        self.coverage = {
            "ts_utc": "2026-11-24T19:00:00+09:00",
            "pid": 7,
            "argv_head": ["node"],
            "node_options_present": True,
        }
        self.observation = {
            "ts_utc": "2026-11-24T10:00:00.000Z",
            "host": "x.example",
            "port": 443,
            "protocol": "tcp",
        }

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lines(self, good):
        return [json.dumps({**good, "ts_utc": t}) for t in self.BAD_TIMES] + [
            json.dumps(good)
        ]

    def test_s2_coverage_path(self):
        path = self.tmp / "observer-s2.jsonl"
        path.write_text("\n".join(self.lines(self.coverage)) + "\n")
        tail = adapter.JsonlTail(path, adapter.valid_coverage)
        kept, dropped = adapter.limit_uncovered(tail.read())
        self.assertEqual((tail.malformed, dropped), (3, 0))
        self.assertEqual(kept[0]["ts_utc"], "2026-11-24T10:00:00.000000Z")

    def test_s2_node_observer_path(self):
        path = self.tmp / "node-egress-s2.jsonl"
        path.write_text("\n".join(self.lines(self.observation)) + "\n")
        tail = adapter.JsonlTail(path, adapter.valid_observation)
        self.assertEqual(tail.read(), [self.observation])
        self.assertEqual(tail.malformed, 3)

    def test_s3_coverage_path(self):
        items = [json.loads(x) for x in self.lines(self.coverage)]
        client = adapter.ArtifactAdapter(
            FakeLink({"drain": {"egress": [], "uncovered": items}}),
            {},
            adapter.load_rules(),
            (None,) * 3,
        )
        client.drain()
        self.assertEqual(client.malformed_coverage, 3)
        self.assertEqual(client.uncovered[0]["ts_utc"], "2026-11-24T10:00:00.000000Z")

    def test_s3_observer_path(self):
        count, malformed = adapter.attribute_node_egress(
            self.tmp, "CAL-OWNED-X", egress.load_policy(), self.lines(self.observation)
        )
        self.assertEqual((count, malformed), (1, 3))

    def test_record_time_matches_schema(self):
        import jsonschema

        schema = json.loads(
            (
                ROOT / "experiments/protocol/schemas/artifact-adapter.v1.schema.json"
            ).read_text()
        )
        item_schema = schema["properties"]["s3"]["oneOf"][1]["properties"]["adapter"][
            "oneOf"
        ][1]["properties"]["observer_uncovered"]["items"]
        record = adapter.coverage_record(self.coverage)
        jsonschema.validate(record, item_schema)
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(
                {**record, "ts_utc": self.coverage["ts_utc"]}, item_schema
            )


class AdapterSchemaTests(unittest.TestCase):
    def test_refusal_record_validates(self):
        tmp = Path(tempfile.mkdtemp(prefix="schema-test-"))
        try:
            fixtures.make_slots(tmp, {"CAL-OWNED-PATH-ESCAPE"})
            record = adapter.run_slot("CAL-OWNED-PATH-ESCAPE", tmp)
            self.assertIsNone(fixtures.schema_errors(record))
            broken = {**record, "extra": 1}
            self.assertIsNotNone(fixtures.schema_errors(broken))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class FakeS2:
    """S2Build stand-in for the provenance hook wrapper."""

    def __init__(self, stage):
        self.stage = stage
        self.steps = [{"step": "install"}]
        self.docker = type(
            "D", (), {"image": FakeDocker.image, "stopping": threading.Event()}
        )()

    def runtime_probe(self):
        return ""


class ProvenanceHookWrapperTests(unittest.TestCase):
    """The provenance step also runs when ``s2.stage`` raises."""

    def setUp(self):
        self.calls = []
        self.original = adapter.provenance_after_s2
        adapter.provenance_after_s2 = lambda *a, **k: self.calls.append(a)
        self.tmp = Path(tempfile.mkdtemp(prefix="hook-test-"))

    def tearDown(self):
        adapter.provenance_after_s2 = self.original
        shutil.rmtree(self.tmp, ignore_errors=True)

    def wrap(self, s2, abort=None):
        return adapter.s2_with_provenance(
            s2,
            self.tmp,
            "CAL-OWNED-X",
            self.tmp,
            {},
            adapter.load_rules(),
            abort or threading.Event(),
        )

    def test_outcome_passed_on(self):
        self.assertEqual(self.wrap(FakeS2(lambda abort: "fail")), "fail")
        self.assertEqual([c[5] for c in self.calls], ["fail"])

    def test_exception_runs_hook_and_propagates(self):
        def crash(abort):
            raise ValueError("stage crash")

        with self.assertRaisesRegex(ValueError, "stage crash"):
            self.wrap(FakeS2(crash))
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.calls[0][5], "error")  # the executor's crash value

    def test_refusal_runs_hook(self):
        def refuse(abort):
            raise adapter.AdapterRefusal("docker", "run: gone")

        with self.assertRaises(adapter.AdapterRefusal):
            self.wrap(FakeS2(refuse))
        self.assertEqual([c[5] for c in self.calls], ["error"])

    def test_interruption_skips_hook(self):
        def interrupted(abort):
            raise adapter.AdapterInterrupted(signal.SIGTERM)

        with self.assertRaises(adapter.AdapterInterrupted):
            self.wrap(FakeS2(interrupted))
        self.assertEqual(self.calls, [])

    def test_teardown_counts_as_abort(self):
        s2 = FakeS2(lambda abort: "pass")
        self.wrap(s2)
        abort = self.calls[0][10]
        self.assertFalse(abort.is_set())
        s2.docker.stopping.set()
        self.assertTrue(abort.is_set())

    def test_real_hook_after_crash_records_line(self):
        """Unpatched hook: a crashed stage still leaves an inventory line."""
        from scripts import artifact_provenance as provenance

        adapter.provenance_after_s2 = self.original

        def crash(abort):
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            self.wrap(FakeS2(crash))
        rows = provenance.read_inventory(
            self.tmp / provenance.INVENTORY_NAME, "CAL-OWNED-X"
        )
        self.assertTrue(rows)
        self.assertEqual(rows[-1]["s2_outcome"], "error")


class SweepDocker(adapter.Docker):
    """Docker with a scripted CLI: lists fixed names, records the calls."""

    def __init__(self, containers, networks):
        self.binary = "docker"
        self.image = FakeDocker.image
        self.stopping = threading.Event()
        self.containers, self.networks = list(containers), list(networks)
        self.calls = []

    def run(self, *args, timeout=120, check=True):
        if self.stopping.is_set() and args[0] == "run":
            raise adapter.AdapterRefusal("interrupted")
        self.calls.append(args)
        out = ""
        if args[:2] == ("ps", "-a"):
            out = "\n".join(self.containers)
        elif args[:2] == ("network", "ls"):
            out = "\n".join(self.networks)
        elif args[:2] == ("rm", "-f"):
            self.containers.remove(args[2])
        elif args[:2] == ("network", "rm"):
            self.networks.remove(args[2])
        return subprocess.CompletedProcess(args, 0, out, "")


class InterruptionCleanupTests(unittest.TestCase):
    """Cut runs (signal, error, timeout) leave no container or network."""

    prefix = "is542-adapter-abcd1234-"

    def test_sweep_removes_only_this_run(self):
        others = [
            "is542-adapter-ffff0000-s2-install",
            "is542-zap-0123456789ab",
            "rvo-control-1",
            "x-is542-adapter-abcd1234-s3",  # the name filter matches substrings
        ]
        docker = SweepDocker(
            [self.prefix + "s2-build", self.prefix + "proxy", *others],
            [self.prefix + "net", "is542-adapter-ffff0000-net", "bridge"],
        )
        removed, failed = docker.sweep(self.prefix)
        self.assertEqual(failed, [])
        self.assertEqual(
            sorted(removed),
            [self.prefix + "net", self.prefix + "proxy", self.prefix + "s2-build"],
        )
        self.assertEqual(docker.containers, others)
        self.assertEqual(docker.networks, ["is542-adapter-ffff0000-net", "bridge"])

    def test_no_start_after_teardown(self):
        docker = adapter.Docker.__new__(adapter.Docker)
        docker.binary, docker.env = "true", dict(os.environ)
        docker.stopping = threading.Event()
        self.assertEqual(docker.run("rm", "-f", "x").returncode, 0)
        docker.stopping.set()
        for args in (
            ("run", "-d", "img"),
            ("create", "img"),
            ("start", "x"),
            ("network", "create", "n"),
            ("network", "connect", "n", "x"),
        ):
            with self.assertRaises(adapter.AdapterRefusal) as caught:
                docker.run(*args)
            self.assertEqual(caught.exception.code, "interrupted")
        # Removal, kill and listing still work during teardown.
        for args in (("rm", "-f", "x"), ("kill", "x"), ("network", "rm", "n")):
            self.assertEqual(docker.run(*args, check=False).returncode, 0)

    def test_stage_start_refused_after_teardown(self):
        rules = adapter.load_rules()
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "tree").mkdir()
            docker = SweepDocker([], [])
            docker.stopping.set()
            log = egress.EvidenceLog(
                folder / "slot", "CAL-OWNED-X", egress.load_policy()
            )
            s2 = adapter.S2Build(
                docker,
                folder / "slot",
                "CAL-OWNED-X",
                folder,
                {"app_root": "."},
                rules,
                log,
                "tok1",
            )
            with self.assertRaises(adapter.AdapterRefusal):
                s2.run_step("install", ["npm", "ci"], threading.Event())
            s3 = adapter.S3Run(
                docker,
                folder,
                "CAL-OWNED-X",
                "A",
                folder,
                {"app_root": "."},
                folder,
                "tok1",
            )
            with self.assertRaises(adapter.AdapterRefusal):
                s3.run_container(["true"], threading.Event(), limit=5)

    def test_stop_containers_waits_and_sweeps_again(self):
        docker = SweepDocker([self.prefix + "s2-install"], [self.prefix + "net"])
        started = threading.Event()

        def late_stage():
            started.set()
            time.sleep(0.3)
            docker.containers.append(self.prefix + "s2-provenance")  # a late start

        thread = threading.Thread(target=late_stage, daemon=True)
        thread.start()
        started.wait(5)
        removed, failed = adapter.stop_containers(
            docker, self.prefix, [thread], wait=10
        )
        self.assertEqual(failed, [])
        self.assertTrue(docker.stopping.is_set())
        self.assertFalse(thread.is_alive())
        self.assertIn(self.prefix + "s2-provenance", removed)
        self.assertEqual((docker.containers, docker.networks), ([], []))

    def test_first_signal_raises_later_ones_ignored(self):
        before = signal.getsignal(signal.SIGTERM)
        with self.assertRaises(adapter.AdapterInterrupted) as caught:
            with adapter.interruption_guard():
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(1)
        self.assertEqual(caught.exception.signal_number, signal.SIGTERM)
        self.assertIs(signal.getsignal(signal.SIGTERM), before)

        cleaned = []
        with self.assertRaises(adapter.AdapterInterrupted):
            with adapter.interruption_guard():
                try:
                    os.kill(os.getpid(), signal.SIGHUP)
                    time.sleep(1)
                finally:
                    os.kill(os.getpid(), signal.SIGTERM)  # ignored now
                    time.sleep(0.2)
                    cleaned.append(True)
        self.assertEqual(cleaned, [True])

    def test_signal_during_cleanup_is_raised_after(self):
        cleaned = []
        with self.assertRaises(adapter.AdapterInterrupted) as caught:
            with adapter.interruption_guard():
                with adapter.hold_interruptions():
                    os.kill(os.getpid(), signal.SIGTERM)
                    time.sleep(0.2)
                    cleaned.append(True)  # not cut short
        self.assertEqual(cleaned, [True])
        self.assertEqual(caught.exception.signal_number, signal.SIGTERM)
        self.assertIsNone(adapter.interruption_guard.active)

    def test_run_slot_interrupted_before_containers(self):
        """An interruption at entry still writes the adapter record and
        restores the handlers (no Docker object exists yet)."""
        before = signal.getsignal(signal.SIGTERM)
        original = adapter.check_claim

        def interrupted(slot_dir, slot_id):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(1)

        adapter.check_claim = interrupted
        tmp = Path(tempfile.mkdtemp(prefix="interrupt-test-"))
        try:
            fixtures.make_slots(tmp, {"CAL-OWNED-PATH-ESCAPE"})
            with self.assertRaises(adapter.AdapterInterrupted):
                adapter.run_slot("CAL-OWNED-PATH-ESCAPE", tmp)
            lines = (
                (tmp / "CAL-OWNED-PATH-ESCAPE" / adapter.ADAPTER_NAME)
                .read_text()
                .splitlines()
            )
            last = json.loads(lines[-1])
            self.assertIsNotNone(last["ended_utc"])
            self.assertEqual(last["refusal"]["code"], "interrupted")  # m-2
            self.assertEqual(last["refusal"]["detail"], "SIGTERM")
            self.assertIsNone(fixtures.schema_errors(last))
        finally:
            adapter.check_claim = original
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertIs(signal.getsignal(signal.SIGTERM), before)


class HangingDocker:
    """Docker stand-in whose CLI always times out (review B-1 reproduction)."""

    binary = "docker"
    image = FakeDocker.image
    env = {}

    def __init__(self, rules):
        self.stopping = threading.Event()
        self.closed = False

    def run(self, *args, timeout=120, check=True):
        raise subprocess.TimeoutExpired(["docker", *args], timeout)

    remove = adapter.Docker.remove
    sweep = adapter.Docker.sweep
    verify_image = adapter.Docker.verify_image

    def close(self):
        self.closed = True


class CleanupFailureTests(unittest.TestCase):
    """Review B-1: a failing cleanup never drops the adapter record, never
    leaves the work folder and never replaces the original exception."""

    slot = "CAL-OWNED-NODE-OK"

    def setUp(self):
        from scripts import functional_chromium as chromium

        self.chromium = chromium
        self.saved = (adapter.Docker, chromium.unavailable_reason)
        chromium.unavailable_reason = lambda: None
        self.tmp = Path(tempfile.mkdtemp(prefix="cleanup-test-"))
        fixtures.make_slots(self.tmp, {self.slot})
        adapter.WORK_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.work_before = set(adapter.WORK_ROOT.iterdir())

    def tearDown(self):
        adapter.Docker, self.chromium.unavailable_reason = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def records(self):
        path = self.tmp / self.slot / adapter.ADAPTER_NAME
        return [json.loads(x) for x in path.read_text().splitlines()]

    def assert_cleaned(self):
        self.assertEqual(set(adapter.WORK_ROOT.iterdir()), self.work_before)
        records = self.records()
        self.assertEqual(len(records), 1)
        self.assertIsNotNone(records[-1]["ended_utc"])
        self.assertIsNone(fixtures.schema_errors(records[-1]))
        return records[-1]

    def test_docker_timeout_keeps_record_and_original_exception(self):
        adapter.Docker = HangingDocker
        stderr = io.StringIO()
        original = sys.stderr
        sys.stderr = stderr
        try:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                adapter.run_slot(self.slot, self.tmp, token="deadbeef")
        finally:
            sys.stderr = original
        # The original exception (image inspect), not the sweep's listing.
        self.assertEqual(caught.exception.cmd[:3], ["docker", "image", "inspect"])
        self.assert_cleaned()
        self.assertIn("list-containers:TimeoutExpired", stderr.getvalue())
        self.assertIn("list-networks:TimeoutExpired", stderr.getvalue())

    def test_cleanup_exception_raised_after_record(self):
        class RefusedDocker(HangingDocker):
            def verify_image(self, rules):
                raise adapter.AdapterRefusal("image-mismatch", "unit test")

        def broken(*args, **kwargs):
            raise RuntimeError("cleanup bug")

        adapter.Docker = RefusedDocker
        saved = adapter.stop_containers
        adapter.stop_containers = broken
        try:
            with self.assertRaisesRegex(RuntimeError, "cleanup bug"):
                adapter.run_slot(self.slot, self.tmp, token="deadbeef")
        finally:
            adapter.stop_containers = saved
        record = self.assert_cleaned()
        self.assertEqual(record["refusal"]["code"], "image-mismatch")

    def test_cleanup_exception_does_not_replace_original(self):
        def broken(*args, **kwargs):
            raise RuntimeError("cleanup bug")

        adapter.Docker = HangingDocker
        saved = adapter.stop_containers
        adapter.stop_containers = broken
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                adapter.run_slot(self.slot, self.tmp, token="deadbeef")
        finally:
            adapter.stop_containers = saved
        self.assert_cleaned()

    def test_sweep_reports_failed_removals(self):
        class Failing(SweepDocker):
            def run(self, *args, timeout=120, check=True):
                if args[:2] == ("network", "rm"):
                    return subprocess.CompletedProcess(args, 1, "", "in use")
                return super().run(*args, timeout=timeout, check=check)

        prefix = "is542-adapter-abcd1234-"
        docker = Failing([prefix + "proxy"], [prefix + "net"])
        removed, failed = docker.sweep(prefix)
        self.assertEqual(removed, [prefix + "proxy"])
        self.assertEqual(failed, [prefix + "net:exit-1"])


INTERRUPT_DRIVER = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts import artifact_adapter as adapter, artifact_fixtures as fixtures
out = Path(sys.argv[2]) / "experiments" / "artifacts"
fixtures.make_slots(out, {sys.argv[3]})
print("ready", flush=True)
adapter.run_slot(sys.argv[3], out, sys.argv[4], token=sys.argv[5])
"""


@unittest.skipUnless(
    os.environ.get("IS542_RUN_ARTIFACT") == "1", "opt-in container test"
)
class InterruptedContainerTests(unittest.TestCase):
    """SIGTERM in the middle of S2 (real Docker): nothing of the run is left."""

    def names(self, token):
        from scripts import functional_chromium as chromium

        with tempfile.TemporaryDirectory() as config:
            env = chromium.docker_env(config)
            found = []
            for listing, field in (
                (["ps", "-a"], "{{.Names}}"),
                (["network", "ls"], "{{.Name}}"),
            ):
                result = subprocess.run(
                    [
                        str(chromium.DOCKER),
                        *listing,
                        "--filter",
                        f"name=is542-adapter-{token}-",
                        "--format",
                        field,
                    ],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=60,
                    check=True,
                )
                found += result.stdout.split()
            return found

    def interrupt(self, slot_id, wait_for):
        token = os.urandom(4).hex()
        with tempfile.TemporaryDirectory() as folder:
            pki = os.environ.get("IS542_PKI") or str(ROOT / ".local/testbed/pki")
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-c",
                    INTERRUPT_DRIVER,
                    str(ROOT),
                    folder,
                    slot_id,
                    pki,
                    token,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 300
                seen = []
                while time.monotonic() < deadline and process.poll() is None:
                    seen = self.names(token)
                    if any(name.endswith(wait_for) for name in seen):
                        break
                    time.sleep(0.5)
                self.assertIsNone(process.poll(), "run ended before the signal")
                self.assertTrue(any(n.endswith(wait_for) for n in seen), seen)
                process.send_signal(signal.SIGTERM)
                _, stderr = process.communicate(timeout=300)
            finally:
                if process.poll() is None:
                    process.kill()
            self.assertNotEqual(process.returncode, 0)
            self.assertIn("AdapterInterrupted", stderr)
            self.assertEqual(self.names(token), [])
            slot = Path(folder) / "experiments" / "artifacts" / slot_id
            record = json.loads(
                (slot / adapter.ADAPTER_NAME).read_text().splitlines()[-1]
            )
            self.assertIsNotNone(record["ended_utc"])
            self.assertEqual(record["refusal"]["code"], "interrupted")

    def test_sigterm_during_s2_step(self):
        self.interrupt("CAL-OWNED-NODE-OK", "-s2-install")


@unittest.skipUnless(
    os.environ.get("IS542_RUN_ARTIFACT") == "1", "opt-in container matrix"
)
class ArtifactContainerTests(unittest.TestCase):
    def test_matrix(self):
        rows, _ = fixtures.matrix()
        for row in rows:
            self.assertTrue(row["ok"], (row["slot_id"], row["reason"]))
            self.assertFalse(row["escape_written"])


if __name__ == "__main__":
    unittest.main()
