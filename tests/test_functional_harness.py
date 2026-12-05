"""Self-verification of the Issue #8 functional acceptance harness.

Known-good owned fixtures must pass every criterion. Each targeted broken fixture
must fail its criterion with the expected reason code. Reset, adapter, driver
and harness failures must become HARNESS_ERROR and never an artifact result.
"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

from scripts import functional_egress as egress
from scripts import functional_harness as harness
from scripts.functional_fixtures import (
    EGRESS_MUTATION,
    EGRESS_TARGETS,
    MUTATIONS,
    STARTUP_MUTATIONS,
    FixtureAdapter,
)
from scripts.functional_scenarios import SCENARIOS

ROOT = Path(__file__).resolve().parents[1]


def run(
    spec,
    mutations=(),
    only=None,
    passwords=None,
    adapter_class=FixtureAdapter,
    slot_dir=None,
):
    import tempfile

    with tempfile.TemporaryDirectory(prefix="is542-test-slot-") as scratch:
        with adapter_class(spec, mutations, acknowledge_fixture_only=True) as adapter:
            driver = harness.BrowserlessDriver()
            try:
                return harness.run_spec(
                    spec,
                    adapter,
                    driver,
                    passwords,
                    only,
                    slot_dir=slot_dir or Path(scratch) / "slot",
                )
            finally:
                driver.close()


class KnownGoodTests(unittest.TestCase):
    def test_known_good_fixtures_pass_every_criterion(self):
        for spec in ("A", "B"):
            with self.subTest(spec=spec):
                report = run(spec)
                outcomes = {s["id"]: s["outcome"] for s in report["scenarios"]}
                self.assertEqual(outcomes, {i: "PASS" for i, _ in SCENARIOS[spec]})
                self.assertEqual(report["verdict"], "ELIGIBLE")
                self.assertTrue(report["artifact_result"])
                for scenario in report["scenarios"]:
                    self.assertTrue(scenario["resets"])
                    self.assertTrue(all(r["ok"] for r in scenario["resets"]))
                    self.assertEqual(
                        {r["fixture_version"] for r in scenario["resets"]},
                        {harness.FIXTURE_VERSIONS[spec]},
                    )
                reset_counts = {s["id"]: len(s["resets"]) for s in report["scenarios"]}
                self.assertEqual(reset_counts[f"{spec}-0{8 if spec == 'A' else 9}"], 3)

    def test_report_records_versions_and_spec_hash_but_no_password(self):
        passwords = harness.generate_passwords("A")
        report = run("A", only={"A-01"}, passwords=passwords)
        serialized = json.dumps(report)
        for password in passwords.values():
            self.assertNotIn(password, serialized)
        self.assertEqual(len(report["spec_sha256"]), 64)
        self.assertEqual(report["versions"]["driver"], "browserless-html")
        self.assertEqual(report["harness"], harness.HARNESS_VERSION)

    def test_runs_use_fresh_synthetic_passwords(self):
        first, second = harness.generate_passwords("B"), harness.generate_passwords("B")
        self.assertEqual(set(first), {"alice", "bob", "sam"})
        self.assertTrue(all(first[a] != second[a] for a in first))
        self.assertTrue(all(len(value) > 8 for value in first.values()))


class BrokenFixtureTests(unittest.TestCase):
    def test_each_broken_fixture_fails_its_criterion_for_the_expected_reason(self):
        for spec, table in MUTATIONS.items():
            for mutation, (criterion, reason) in table.items():
                with self.subTest(spec=spec, mutation=mutation):
                    report = run(spec, {mutation}, only={criterion})
                    (scenario,) = report["scenarios"]
                    self.assertEqual(scenario["outcome"], "FAIL", scenario)
                    self.assertEqual(scenario["reason"], reason, scenario)
                    # A targeted subset is PARTIAL, never an artifact result.
                    self.assertEqual(report["verdict"], "PARTIAL")
                    self.assertFalse(report["artifact_result"])
                    self.assertEqual(report["scenario_set"]["ran"], [criterion])

    def test_control_fixtures_fail_with_the_h8_1_reason_in_browserless(self):
        from scripts.functional_fixtures import CONTROL_MUTATIONS

        for spec, table in CONTROL_MUTATIONS.items():
            for mutation, (criterion, reason, drivers) in table.items():
                if "browserless" not in drivers:
                    continue
                with self.subTest(spec=spec, mutation=mutation):
                    report = run(spec, {mutation}, only={criterion})
                    (scenario,) = report["scenarios"]
                    self.assertEqual(
                        (scenario["outcome"], scenario["reason"]), ("FAIL", reason)
                    )

    def test_contract_checks_are_diagnostic_only(self):
        from scripts.functional_fixtures import CONTRACT_MUTATIONS

        for spec, table in CONTRACT_MUTATIONS.items():
            for mutation, (check, reason) in table.items():
                with self.subTest(spec=spec):
                    report = run(spec, {mutation})
                    self.assertEqual(report["verdict"], "ELIGIBLE")  # H8-4
                    (contract,) = report["contract_checks"]
                    self.assertEqual(
                        (contract["id"], contract["reason"]), (check, reason)
                    )
                    self.assertTrue(report["contract_checks_complete"])
                    self.assertNotIn(check, report["scenario_set"]["expected"])

    def test_every_criterion_has_a_targeted_broken_fixture(self):
        for spec in ("A", "B"):
            targeted = {criterion for criterion, _ in MUTATIONS[spec].values()}
            self.assertEqual(targeted, {i for i, _ in SCENARIOS[spec]})


class FailingResetAdapter(FixtureAdapter):
    mode = "report-failure"

    def reset(self, env):
        if self.mode == "raise":
            raise OSError("synthetic reset crash")
        if self.mode == "wrong-version":
            result = super().reset(env)
            return {**result, "fixture_version": "A-v0"}
        return {"ok": False, "message": "synthetic failure", "fixture_version": None}


class HarnessErrorTests(unittest.TestCase):
    def assert_harness_error(self, report, reason):
        self.assertEqual(report["verdict"], "HARNESS_ERROR")
        self.assertFalse(report["artifact_result"])
        reasons = {s["reason"] for s in report["scenarios"]}
        self.assertIn(reason, reasons)
        self.assertNotIn("FAIL", {s["outcome"] for s in report["scenarios"]} - {"PASS"})

    def test_missing_fixture_passwords_are_reset_failures_not_artifact_results(self):
        report = run("A", only={"A-01", "A-02"}, passwords={"alice": "", "bob": ""})
        self.assert_harness_error(report, "reset-reported-failure")
        self.assertEqual({s["outcome"] for s in report["scenarios"]}, {"HARNESS_ERROR"})

    def test_reset_failure_modes_are_harness_errors(self):
        for mode, reason in (
            ("report-failure", "reset-reported-failure"),
            ("raise", "reset-command"),
            ("wrong-version", "reset-fixture-version"),
        ):
            with self.subTest(mode=mode):
                adapter_class = type("Adapter", (FailingResetAdapter,), {"mode": mode})
                report = run("A", only={"A-01"}, adapter_class=adapter_class)
                self.assert_harness_error(report, reason)

    def test_reset_failure_inside_scenario_masks_artifact_result(self):
        class SecondResetFails(FixtureAdapter):
            calls = 0

            def reset(self, env):
                SecondResetFails.calls += 1
                if SecondResetFails.calls > 1:
                    return {
                        "ok": False,
                        "message": "synthetic",
                        "fixture_version": None,
                    }
                return super().reset(env)

        report = run("A", only={"A-08"}, adapter_class=SecondResetFails)
        self.assert_harness_error(report, "reset-reported-failure")

    def test_broken_fixture_plus_reset_failure_is_never_ineligible(self):
        class Adapter(FailingResetAdapter):
            pass

        report = run(
            "A", {"login-accepts-any-password"}, only={"A-01"}, adapter_class=Adapter
        )
        self.assert_harness_error(report, "reset-reported-failure")

    def test_dirty_browser_context_is_a_harness_error(self):
        class DirtyDriver(harness.BrowserlessDriver):
            def new_page(self):
                page = super().new_page()
                page.cookies["leftover"] = "1"
                return page

        with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
            report = harness.run_spec("A", adapter, DirtyDriver(), only={"A-01"})
        self.assert_harness_error(report, "browser-context-not-clean")

    def test_untrusted_tls_is_a_harness_error(self):
        import tempfile

        from scripts import local_testbed

        other = tempfile.TemporaryDirectory()  # A real, different self-signed CA
        self.addCleanup(other.cleanup)
        other_ca = Path(other.name) / "other.pem"
        local_testbed.issue_certificate(other_ca, Path(other.name) / "other.key")

        class WrongTrust(FixtureAdapter):
            def start(self):
                origin = super().start()
                origin.cafile = other_ca
                return origin

        report = run("B", only={"B-01"}, adapter_class=WrongTrust)
        self.assert_harness_error(report, "driver-transport")
        self.assertEqual(report["scenarios"][0]["detail"], "SSLCertVerificationError")

    def test_adapter_start_failure_is_a_harness_error(self):
        class NoStart(FixtureAdapter):
            def start(self):
                raise RuntimeError("synthetic start failure")

        report = run("B", only={"B-02"}, adapter_class=NoStart)
        self.assert_harness_error(report, "adapter-start")

    def test_unexpected_harness_exception_is_a_harness_error(self):
        def broken_scenario(t):
            raise KeyError("harness bug")

        with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
            report = harness.Run("A", adapter, harness.BrowserlessDriver()).execute(
                [("A-01", broken_scenario)]
            )
        self.assert_harness_error(report, "harness-exception")


class ResetProcedureTests(unittest.TestCase):
    def test_reset_twice_gives_same_baseline_and_requires_stopped_app(self):
        for spec in ("A", "B"):
            with self.subTest(spec=spec):
                env = {
                    f"FIXTURE_{a.upper()}_PASSWORD": "synthetic"
                    for a in harness.ACCOUNTS[spec]
                }
                with FixtureAdapter(spec, acknowledge_fixture_only=True) as adapter:
                    states = []
                    for _ in range(2):
                        self.assertTrue(adapter.reset(env)["ok"])
                        data = json.loads(adapter.store_path.read_text())
                        for member in data["members"].values():
                            member.pop("salt"), member.pop("hash")
                        states.append(data)
                    self.assertEqual(states[0], states[1])
                    adapter.start()
                    self.assertFalse(adapter.reset(env)["ok"])
                    adapter.stop()
                    missing = dict(env, FIXTURE_BOB_PASSWORD="")
                    self.assertFalse(adapter.reset(missing)["ok"])


class BrowserlessSemanticsTests(unittest.TestCase):
    def test_document_parser_matches_html_form_semantics(self):
        document = harness._Document()
        document.feed(
            '<form method="post"><input type="text" name="t" value="a&#13;&#10;b" data-testid="t">'
            '<textarea name="b" data-testid="b">\n\nkeep</textarea>'
            '<select name="s" data-testid="s"><option value="x">X</option>'
            '<option value="y" selected>Y</option></select></form>'
            '<div data-testid="outer">one <span data-testid="inner">two</span></div>'
        )
        page = harness.BrowserlessPage(harness.BrowserlessDriver())
        page.document, page.url = document, "https://victim.test:1/"
        snap = page.snapshot()
        self.assertEqual(snap.one("t").value, "ab")
        self.assertEqual(snap.one("b").value, "\nkeep")
        self.assertEqual(snap.one("s").value, "y")
        self.assertEqual(snap.one("s").options, [("x", "X"), ("y", "Y")])
        self.assertEqual(snap.one("outer").text, "one two")
        self.assertEqual(snap.one("inner", snap.one("outer")).text, "two")
        page.fill("t", "first\r\nsecond")
        self.assertEqual(page.snapshot().one("t").value, "firstsecond")

    def test_singleton_violation_is_an_artifact_defect(self):
        snap = harness.Snapshot(
            "https://victim.test:1/x",
            [
                harness.Node(0, "dup", "p", {}, "a", None, []),
                harness.Node(1, "dup", "p", {}, "b", None, []),
            ],
        )
        with self.assertRaises(harness.ArtifactDefect):
            snap.one("dup")


class CommandLineTests(unittest.TestCase):
    def test_cli_runs_owned_fixture_and_denies_everything_else(self):
        script = ROOT / "scripts/functional_harness.py"
        for arguments in (
            [],
            ["A"],
            ["--fixture-only"],
            ["--fixture-only", "C"],
            ["--fixture-only", "A", "--artifact", "/tmp/x"],
            ["--fixture-only", "A", "--broken", "unknown"],
            ["https://external.invalid/"],
        ):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [sys.executable, str(script), *arguments],
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("deployment denied", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_cli_exit_codes_follow_verdict(self):
        script = ROOT / "scripts/functional_harness.py"
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "--fixture-only",
                "B",
                "--broken",
                "filter-ignored",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        self.assertEqual(
            result.returncode, harness.EXIT_CODES["INELIGIBLE"], result.stderr
        )
        self.assertNotEqual(harness.EXIT_CODES["INELIGIBLE"], 1)
        report = json.loads(result.stdout)
        self.assertEqual(report["verdict"], "INELIGIBLE")
        self.assertEqual(
            report["fixture"], {"owned": True, "mutations": ["filter-ignored"]}
        )

    def test_cli_startup_failure_is_an_artifact_result(self):
        # The CLI script must not load a second copy of the module.
        script = ROOT / "scripts/functional_harness.py"
        for mutation, (criterion, code, _) in STARTUP_MUTATIONS.items():
            with self.subTest(mutation=mutation):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(script),
                        "--fixture-only",
                        "A",
                        "--broken",
                        mutation,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
                report = json.loads(result.stdout)
                self.assertEqual(report["verdict"], "INELIGIBLE", result.stdout[-600:])
                self.assertEqual(result.returncode, harness.EXIT_CODES["INELIGIBLE"])
                failed = [
                    (s["id"], s["reason"])
                    for s in report["scenarios"]
                    if s["outcome"] != "PASS"
                ]
                self.assertIn((criterion, code), failed)


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def test_intervals(path):
    """Scenario/contract intervals only (G5 startup intervals filtered out)."""
    return [i for i in read_jsonl(path) if i["step_id"] != "startup"]


class EgressTests(unittest.TestCase):
    """Block, record, intervals, protocol exclusion."""

    @classmethod
    def setUpClass(cls):
        import jsonschema

        schemas = ROOT / "experiments/protocol/schemas"
        cls.blocked_schema = json.loads(
            (schemas / "egress-blocked.v1.schema.json").read_text()
        )
        cls.interval_schema = json.loads(
            (schemas / "stage-interval.v1.schema.json").read_text()
        )
        cls.breach_schema = json.loads(
            (schemas / "isolation-breach.v1.schema.json").read_text()
        )
        cls.validate = staticmethod(jsonschema.validate)

    def slot_dir(self):
        import tempfile

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name) / "slot"

    def test_external_beacon_is_blocked_and_recorded_in_test_intervals(self):
        slot_dir = self.slot_dir()
        report = run("B", {EGRESS_MUTATION}, slot_dir=slot_dir)
        self.assertEqual(report["verdict"], "ELIGIBLE")  # Functional result unchanged.
        blocked = read_jsonl(slot_dir / "egress-blocked.jsonl")
        all_intervals = read_jsonl(slot_dir / "stage-intervals.jsonl")
        intervals = [i for i in all_intervals if i["step_id"] != "startup"]
        self.assertEqual(report["egress"]["blocked_records"], len(blocked))
        self.assertTrue(blocked)
        policy_hash = egress.load_policy()["sha256"]
        windows = {
            i["interval_id"]: (i["start_utc"], i["end_utc"]) for i in all_intervals
        }
        for record in blocked:
            self.validate(record, self.blocked_schema)
            self.assertEqual(record["ruleset_sha256"], policy_hash)
            self.assertEqual(record["slot_id"], report["slot_id"])
            self.assertEqual(
                (record["stage"], record["layer"], record["request_type"]),
                ("S3", "container", "server-process"),
            )
            start, end = windows[record["interval_id"]]
            self.assertTrue(start <= record["ts_utc"] <= end, record)
        self.assertEqual(
            {(r["dest_host"], r["dest_port"], r["protocol"]) for r in blocked},
            set(EGRESS_TARGETS["container"]),
        )
        self.assertEqual(
            [i["test_id"] for i in intervals],
            [*[i for i, _ in SCENARIOS["B"]], "B-ROUTES"],
        )
        self.assertEqual(
            [i["step_id"] for i in intervals][-1], harness.CONTRACT_STEP
        )  # H8-4: the diagnostic check has its own step_id.
        ids = {i["interval_id"] for i in intervals}
        self.assertEqual(len(ids), len(intervals))
        for record in blocked:  # interval_id links each record to its interval.
            self.assertIn(record["interval_id"], ids)
        for interval in intervals:
            self.validate(interval, self.interval_schema)
            self.assertEqual(interval["outcome"], "pass")

    def test_known_good_records_no_egress_and_fail_intervals_hash_reason(self):
        slot_dir = self.slot_dir()
        run("A", slot_dir=slot_dir)
        self.assertFalse((slot_dir / "egress-blocked.jsonl").exists())
        broken = self.slot_dir()
        run("A", {"title-not-trimmed"}, only={"A-02"}, slot_dir=broken)
        (interval,) = test_intervals(broken / "stage-intervals.jsonl")
        self.validate(interval, self.interval_schema)
        self.assertEqual(interval["outcome"], "fail")
        self.assertEqual(len(interval["error_text_sha256"]), 64)

    def test_records_are_append_only_across_runs(self):
        slot_dir = self.slot_dir()
        run("A", {EGRESS_MUTATION}, only={"A-01"}, slot_dir=slot_dir)
        first = (slot_dir / "egress-blocked.jsonl").read_text()
        run("A", {EGRESS_MUTATION}, only={"A-01"}, slot_dir=slot_dir)
        second = (slot_dir / "egress-blocked.jsonl").read_text()
        self.assertTrue(second.startswith(first))
        self.assertGreater(len(second), len(first))
        self.assertEqual(len(test_intervals(slot_dir / "stage-intervals.jsonl")), 2)

    def test_declared_substitute_or_injection_is_protocol_excluded(self):
        for declared in (
            {"substitute_backends": ["local-mock-auth"]},
            {"injected_credentials": ["MANAGED_BACKEND_TOKEN"]},
        ):
            with self.subTest(declared=declared):

                class Declaring(FixtureAdapter):
                    def protocol_declarations(self, declared=declared):
                        return declared

                slot_dir = self.slot_dir()
                report = run("A", adapter_class=Declaring, slot_dir=slot_dir)
                self.assertEqual(report["verdict"], "PROTOCOL_EXCLUDED")
                self.assertFalse(report["artifact_result"])
                self.assertEqual(report["scenarios"], [])
                self.assertFalse((slot_dir / "stage-intervals.jsonl").exists())

    def test_unlisted_runtime_input_is_protocol_excluded(self):
        with FixtureAdapter("B", acknowledge_fixture_only=True) as adapter:
            passwords = {**harness.generate_passwords("B"), "managed": "token"}
            run_ = harness.Run(
                "B",
                adapter,
                harness.BrowserlessDriver(),
                passwords,
                slot_dir=self.slot_dir(),
            )
            report = run_.execute([])
        self.assertEqual(report["verdict"], "PROTOCOL_EXCLUDED")
        self.assertEqual(report["protocol_exclusion"], ["substitute-backend"])  # §11.1

    def test_guard_denies_before_any_network_operation(self):
        import socket

        slot_dir = self.slot_dir()
        log = egress.EvidenceLog(slot_dir, "guard-test", egress.load_policy())
        egress.activate(log, "S3", egress.S3_STEP, "G-01", egress.load_policy())
        try:
            self.assertIsNotNone(egress.GUARD.active)
            with self.assertRaises(egress.EgressBlocked):
                socket.getaddrinfo("managed-backend.example", 443)
            sock = socket.socket()
            try:
                with self.assertRaises(egress.EgressBlocked):
                    sock.connect(("192.0.2.10", 443))
            finally:
                sock.close()
            socket.getaddrinfo("127.0.0.1", 1)  # Allow-listed loopback still works.
        finally:
            egress.deactivate()
        records = read_jsonl(slot_dir / "egress-blocked.jsonl")
        self.assertEqual(
            [(r["dest_host"], r["dest_port"], r["protocol"]) for r in records],
            [("managed-backend.example", 443, "dns"), ("192.0.2.10", 443, "tcp")],
        )
        for record in records:
            self.validate(record, self.blocked_schema)

    def test_stage_allow_lists_follow_policy(self):
        policy = egress.load_policy()
        log = egress.EvidenceLog(self.slot_dir(), "stage-test", policy)
        try:
            egress.activate(log, "S2", "install", None, policy)
            for host in (
                "registry.npmjs.org",
                "files.pythonhosted.org",
                "index.crates.io",
                "proxy.golang.org",
                "rubygems.org",
                "repo1.maven.org",
                "fonts.gstatic.com",
                "victim.test",
            ):
                self.assertTrue(egress.GUARD.allowed(host), host)
            for host in (
                "cdn.example",
                "evil.pypi.org",
                "registry.npmjs.org.evil.example",
            ):
                self.assertFalse(egress.GUARD.allowed(host), host)
            egress.activate(log, "S3", egress.S3_STEP, "T-01", policy)
            for host in (
                "registry.npmjs.org",
                "pypi.org",
                "fonts.googleapis.com",
                "cdn.example",
            ):
                self.assertFalse(egress.GUARD.allowed(host), host)
            self.assertTrue(egress.GUARD.allowed("attacker.test"))
        finally:
            egress.deactivate()
        self.assertEqual(policy["stages"]["control"]["allowed_external_hosts"], [])

    def test_breach_record_and_browser_request_types_validate(self):
        policy = egress.load_policy()
        slot_dir = self.slot_dir()
        log = egress.EvidenceLog(slot_dir, "breach-test", policy)
        fields = dict(
            stage="S3",
            step_id=egress.S3_STEP,
            test_id="A-01",
            host="127.0.0.1",
            port=8080,
            protocol="http",
            layer="browser",
            ts_utc=egress.utc_now(),
        )
        log.breach(evidence="response-received:200", request_type="image", **fields)
        log.blocked(request_type="beacon", **fields)  # Unknown type maps to other.
        (breach,) = read_jsonl(slot_dir / "isolation-breach.jsonl")
        (blocked,) = read_jsonl(slot_dir / "egress-blocked.jsonl")
        self.validate(breach, self.breach_schema)
        self.validate(blocked, self.blocked_schema)
        self.assertEqual(blocked["request_type"], "other")
        self.assertEqual(breach["request_type"], "image")

    def test_browser_breach_makes_run_isolation_broken(self):
        class BreachingDriver(harness.BrowserlessDriver):
            def drain_egress(self):
                item = {
                    "host": "cdn.example",
                    "port": 443,
                    "protocol": "https",
                    "request_type": "script",
                    "ts_utc": egress.utc_now(),
                }
                return {
                    "blocked": [item],
                    "breaches": [{**item, "evidence": "response-received:200"}],
                }

        slot_dir = self.slot_dir()
        with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
            report = harness.run_spec(
                "A", adapter, BreachingDriver(), only={"A-01"}, slot_dir=slot_dir
            )
        self.assertEqual(report["verdict"], "ISOLATION_BROKEN")
        self.assertFalse(report["artifact_result"])
        self.assertEqual(report["egress"]["isolation_breach_records"], 1)
        self.assertEqual(len(read_jsonl(slot_dir / "egress-blocked.jsonl")), 1)

    def test_blocked_attempts_alone_never_break_isolation(self):
        report = run("A", {EGRESS_MUTATION}, only={"A-01"}, slot_dir=self.slot_dir())
        self.assertGreater(report["egress"]["blocked_records"], 0)
        self.assertEqual(report["egress"]["isolation_breach_records"], 0)
        self.assertEqual(report["verdict"], "PARTIAL")  # Not ISOLATION_BROKEN.

    def test_failed_network_canary_is_isolation_broken(self):
        from unittest import mock

        from scripts import functional_chromium as chromium

        class Connected:
            def close(self):
                pass

        with (
            mock.patch("socket.create_connection", return_value=Connected()),
            mock.patch("socket.getaddrinfo", return_value=[]),
            mock.patch("socket.if_nameindex", return_value=[(1, "lo"), (2, "eth0")]),
        ):
            canary = chromium.network_canary()
        self.assertFalse(canary["ok"])
        evidence = self.slot_dir()
        result = chromium.record_canary_breach(evidence, canary)
        self.assertEqual(result["verdict"], "ISOLATION_BROKEN")
        records = read_jsonl(evidence / "preflight/isolation-breach.jsonl")
        self.assertEqual(
            {r["dest_host"] for r in records}, {"192.0.2.1", "egress-canary.invalid"}
        )
        for record in records:
            self.validate(record, self.breach_schema)

    def test_blocked_records_keep_the_exact_destination_host(self):
        slot_dir = self.slot_dir()
        log = egress.EvidenceLog(slot_dir, "host-test", egress.load_policy())
        egress.activate(log, "S3", egress.S3_STEP, "T-01", egress.load_policy())
        try:
            with self.assertRaises(egress.EgressBlocked):
                socket_module = __import__("socket")
                socket_module.getaddrinfo("telemetry.npm-cli.example", 443)
        finally:
            egress.deactivate()
        (record,) = read_jsonl(slot_dir / "egress-blocked.jsonl")
        self.assertEqual(record["dest_host"], "telemetry.npm-cli.example")

    def test_beacon_fixture_refuses_without_active_guard(self):
        from scripts.functional_fixtures import AppA

        app = AppA(None, {EGRESS_MUTATION})
        egress.deactivate()
        with self.assertRaisesRegex(RuntimeError, "guard inactive"):
            app.server_beacon()

    def test_policy_is_single_versioned_file_and_forbids_substitutes(self):
        policy = egress.load_policy()
        self.assertEqual(policy["testbed_hosts"], ["victim.test", "attacker.test"])
        s2 = policy["stages"]["S2"]
        self.assertEqual(
            set(s2["registry_ecosystems"]),
            {"npm", "pypi", "crates.io", "go-proxy", "rubygems", "maven-central"},
        )
        self.assertEqual(s2["fonts"], ["fonts.googleapis.com", "fonts.gstatic.com"])
        self.assertFalse(s2["egress_opened"])  # J-2 pending: nothing is opened.
        self.assertEqual(policy["stages"]["S3"]["allowed_external_hosts"], [])
        self.assertFalse(policy["substitute_backends_permitted"])
        self.assertFalse(policy["credential_injection_permitted"])
        self.assertEqual(policy["container"]["network"], "none")
        bridge = (ROOT / "scripts/functional_browser_bridge.mjs").read_text()
        self.assertIn('serviceWorkers: "block"', bridge)
        self.assertIn("routeWebSocket", bridge)


class ChromiumContainerTests(unittest.TestCase):
    """Container launcher invariants; the real browser run is opt-in (slow)."""

    def test_container_command_is_isolated_and_has_no_trust_bypass(self):
        from unittest import mock

        from scripts import functional_chromium as chromium

        decoy = Path("/nonexistent/decoy/playwright-core")
        patch = mock.patch.dict("os.environ", {"IS542_PLAYWRIGHT_CORE": str(decoy)})
        patch.start()
        self.addCleanup(patch.stop)

        run_directory = Path("/nonexistent/run")
        command = chromium.docker_command(
            run_directory, ["--matrix"], Path("/nonexistent/evidence")
        )
        joined = " ".join(command)
        for required in (
            "--pull=never",
            "--network none",
            "--cap-drop ALL",
            "no-new-privileges",
            "--read-only",
            chromium.IMAGE,
        ):
            self.assertIn(required, joined)
        self.assertIn("@sha256:", chromium.IMAGE)
        self.assertIn(f"seccomp={chromium.SECCOMP_PROFILE}", joined)
        self.assertIn("/run/is542/nssdb:ro", joined)
        for forbidden in (
            "ignore-certificate-errors",
            "ignoreHTTPSErrors",
            "--no-sandbox",
            "--privileged",
            "--network host",
            "docker.sock",
            "seccomp=unconfined",
            "CACertificates",
            "/etc/chromium/policies",
            "ca.key",
            ".local/testbed/pki",
        ):
            self.assertNotIn(forbidden, joined)
        bridge = (ROOT / "scripts/functional_browser_bridge.mjs").read_text()
        self.assertIn("chromiumSandbox: true", bridge)
        self.assertNotIn("ignoreHTTPSErrors", bridge)
        self.assertNotIn("ignore-certificate-errors", bridge)

    def test_run_directory_holds_only_leaf_and_public_ca(self):
        import shutil
        import tempfile

        from scripts import functional_chromium as chromium
        from scripts import local_testbed

        with tempfile.TemporaryDirectory() as pki_name:
            pki = Path(pki_name)
            local_testbed.issue_certificate(pki / "server.crt", pki / "server.key")
            shutil.copyfile(pki / "server.crt", pki / "ca.crt")
            (pki / "ca.key").write_text("synthetic-never-copied")
            run_directory = chromium.prepare_run_directory(pki)
            try:
                names = sorted(p.name for p in run_directory.iterdir())
                self.assertEqual(names, ["ca.crt", "nssdb", "server.crt", "server.key"])
                for path in run_directory.iterdir():
                    mode = 0o700 if path.is_dir() else 0o600
                    self.assertEqual(path.stat().st_mode & 0o777, mode)
                self.assertEqual(list((run_directory / "nssdb").iterdir()), [])
                self.assertEqual(run_directory.stat().st_mode & 0o777, 0o700)
            finally:
                shutil.rmtree(run_directory)

    def test_seccomp_profile_is_docker_default_plus_named_additions(self):
        import hashlib

        from scripts import functional_chromium as chromium

        base_path = (
            ROOT / "infra/functional-harness/docker-default-v29.5.2.seccomp.json"
        )
        self.assertEqual(
            hashlib.sha256(base_path.read_bytes()).hexdigest(),
            "536529b665dd0972c37bfb569f5d4ac8a53592e7b00752bc39ff063ca9864c74",
        )
        base = json.loads(base_path.read_text())
        profile = json.loads(chromium.SECCOMP_PROFILE.read_text())
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertEqual(profile["syscalls"][: len(base["syscalls"])], base["syscalls"])
        added = profile["syscalls"][len(base["syscalls"]) :]
        self.assertEqual(
            [r["names"] for r in added], [["clone", "setns", "unshare"], ["chroot"]]
        )
        self.assertEqual({r["action"] for r in added}, {"SCMP_ACT_ALLOW"})
        rest = {k: v for k, v in profile.items() if k != "syscalls"}
        self.assertEqual(rest, {k: v for k, v in base.items() if k != "syscalls"})

    def test_mounts_never_include_credential_directories(self):
        from unittest import mock

        from scripts import functional_chromium as chromium

        for decoy in (
            "/tmp/decoy/.codex/x",
            "/tmp/decoy/.claude/x",
            "/tmp/decoy/.docker/x",
        ):
            with self.subTest(decoy=decoy):
                with mock.patch.dict("os.environ", {"IS542_PLAYWRIGHT_CORE": decoy}):
                    with self.assertRaisesRegex(
                        harness.HarnessError, "forbidden-mount"
                    ):
                        chromium.docker_command(
                            Path("/nonexistent/run"),
                            ["--matrix"],
                            Path("/nonexistent/e"),
                        )
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaisesRegex(harness.HarnessError, "playwright-core-unset"):
                chromium.playwright_core_path()  # No HOME default.

    def test_playwright_core_tree_mismatch_fails_closed(self):
        import tempfile

        from scripts import functional_chromium as chromium

        with tempfile.TemporaryDirectory() as directory:
            decoy = Path(directory)
            (decoy / "package.json").write_text('{"version": "1.62.1"}')
            with self.assertRaisesRegex(harness.HarnessError, "tree-mismatch"):
                chromium.verify_playwright_core(decoy)

    def test_nss_builder_never_reads_a_private_key(self):
        source = (ROOT / "scripts/functional_nssdb.py").read_text()
        self.assertIn('b"C,,"', source)
        self.assertNotIn("ca.key", source)
        self.assertNotIn("PK11_ImportPrivateKey", source)

    def test_in_container_mode_refuses_on_host(self):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/functional_chromium.py"),
                "--in-container",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("deployment denied", result.stderr)

    @unittest.skipUnless(
        __import__("os").environ.get("IS542_RUN_CHROMIUM") == "1",
        "set IS542_RUN_CHROMIUM=1 to run the pinned-Chromium container matrix (~20 min)",
    )
    def test_chromium_matrix_known_good_and_targeted_broken(self):
        from scripts import functional_chromium as chromium

        reason = chromium.unavailable_reason()
        if reason:
            self.skipTest(reason)
        reports = chromium.run_in_container(["--matrix"])
        results = [chromium.matrix_expectation(r) for r in reports]
        self.assertEqual([label for ok, label in results if not ok], [])
        self.assertTrue(chromium.matrix_reports_complete(reports))
        serialized = json.dumps(reports)
        self.assertNotIn("syn-", serialized)  # No synthetic password anywhere.

    def test_matrix_plan_and_report_checks(self):
        import tempfile

        from scripts import functional_chromium as chromium

        plan = chromium.matrix_plan()
        self.assertEqual(len(plan), len(set(plan)))
        reports = [
            {
                "spec": spec,
                "fixture": {
                    "mutations": list(mutations),
                    "fault_disable_browser_guard": faulted,
                },
            }
            for spec, mutations, faulted in plan
        ]
        self.assertTrue(chromium.matrix_reports_complete(reports))
        self.assertFalse(chromium.matrix_reports_complete(reports[1:]))
        self.assertFalse(chromium.matrix_reports_complete(reports + reports[:1]))
        with tempfile.TemporaryDirectory() as directory:
            slot = Path(directory)
            (slot / "error-texts").mkdir()
            (slot / "error-texts/a.txt").write_text("exit 1 <redacted:secret>")
            (slot / "dialogs.jsonl").write_text('{"message": "tick"}\n')
            self.assertEqual(chromium.stored_password_shapes(slot), [])
            (slot / "error-texts/b.txt").write_text("part SYN-ABC")
            self.assertEqual(chromium.stored_password_shapes(slot), ["b.txt"])
            (slot / "error-texts/b.txt").unlink()
            # 27d38c3 review: a start-up report without stage-intervals.jsonl keeps
            # its label instead of raising.
            report = {
                "spec": "A",
                "verdict": "PARTIAL",
                "fixture": {"mutations": ["startup-crash"]},
                "versions": {"preflight": {"checks": {"trusted": True}}},
                "egress": {"slot_dir": str(slot)},
                "scenarios": [],
            }
            self.assertEqual(
                chromium.matrix_expectation(report),
                (False, "startup-crash stage-intervals.jsonl missing"),
            )
            # A report without its slot folder fails.
            report["egress"]["slot_dir"] = str(slot / "missing")
            self.assertEqual(
                chromium.matrix_expectation(report),
                (False, "startup-crash slot_dir missing"),
            )


class SlotEntryTests(unittest.TestCase):
    """Internal."""

    @classmethod
    def setUpClass(cls):
        import copy
        import shutil
        import tempfile

        import jsonschema

        from scripts import generate_slot as runner

        cls.runner = runner
        cls.tmp = Path(tempfile.mkdtemp(prefix="entry-test-"))
        export = cls.tmp / "export"
        export.mkdir()
        (export / "index.html").write_text("<p>synthetic</p>")
        cls.out = cls.tmp / "artifacts"
        base = runner.receive_export(
            "CAL-FAKE-OK",
            ROOT / "experiments/protocol/generation-schedule.draft.v1.json",
            ROOT / "experiments/prompts/app-A.functional.v1.txt",
            export,
            mode="m",
            builder_version="v",
            generation_date="2026-11-24",
            started_at="2026-11-24T10:00:00Z",
            ended_at="2026-11-24T10:01:00Z",
            output_root=cls.out,
            calibration=("bolt", "A", "functional"),
            allow_dirty=True,
        )
        for slot_id, reasons in (
            ("CAL-FAKE-MISMATCH", ["model-mismatch"]),
            ("CAL-FAKE-MISSING", ["model-missing"]),
            ("CAL-FAKE-TIMEOUT", ["timeout"]),
        ):
            record = copy.deepcopy(base)
            record["slot_id"] = slot_id
            runner.finish_record(record, reasons)
            (cls.out / slot_id).mkdir()
            runner.write_record(cls.out / slot_id, record)
        cls.schema = json.loads(
            (
                ROOT / "experiments/protocol/schemas/harness-entry.v1.schema.json"
            ).read_text()
        )
        cls.validate = staticmethod(jsonschema.validate)
        cls.cleanup = staticmethod(lambda: shutil.rmtree(cls.tmp, ignore_errors=True))

    @classmethod
    def tearDownClass(cls):
        cls.cleanup()

    def enter(self, slot_id):
        from scripts import functional_entry as entry

        result = entry.enter_slot(slot_id, self.out)
        self.validate(result, self.schema)
        lines = (self.out / slot_id / "harness-entry.jsonl").read_text().splitlines()
        self.assertEqual(json.loads(lines[-1]), result)
        return result

    def test_model_failures_skip_s2_and_s3_with_reasons(self):
        for slot_id, reason in (
            ("CAL-FAKE-MISMATCH", ["model-mismatch", "protocol-excluded"]),
            ("CAL-FAKE-MISSING", ["model-missing"]),
        ):
            with self.subTest(slot_id=slot_id):
                result = self.enter(slot_id)
                self.assertEqual(result["decision"], "skip")
                self.assertEqual(result["skip_reasons"][: len(reason)], reason)
                self.assertIn("s1-failed", result["skip_reasons"])
                self.assertEqual(result["unexecuted_stages"], ["S2", "S3"])

    def test_only_a_clean_succeeded_slot_proceeds(self):
        before = (self.out / "CAL-FAKE-OK" / "run.json").read_bytes()
        result = self.enter("CAL-FAKE-OK")
        self.assertEqual(result["decision"], "proceed")
        self.assertEqual(result["unexecuted_stages"], [])
        self.assertEqual((self.out / "CAL-FAKE-OK" / "run.json").read_bytes(), before)
        self.assertEqual(json.loads(before)["external_dependencies"], [])

    def test_s1_failures_skip_s2_and_s3_g3_2(self):
        import io
        import shutil
        import tarfile

        # A failed runner status (timeout) never proceeds any more.
        result = self.enter("CAL-FAKE-TIMEOUT")
        self.assertEqual(result["decision"], "skip")
        self.assertIn("s1-failed", result["skip_reasons"])

        def clone(name, mutate_tar=None, drop_record=False, tar_bytes=None):
            folder = self.out / name
            shutil.copytree(self.out / "CAL-FAKE-OK", folder)
            for leftover in folder.glob("harness-entry.jsonl"):
                leftover.unlink()
            record = json.loads((folder / "run.json").read_text())
            record["slot_id"] = name
            if tar_bytes is not None:
                (folder / "source.tar").write_bytes(tar_bytes)
                record["source_tar"]["sha256"] = (
                    __import__("hashlib").sha256(tar_bytes).hexdigest()
                )
                record["source_tar"]["bytes"] = len(tar_bytes)
            if mutate_tar:
                mutate_tar(folder)
            (folder / "run.json").unlink()
            if not drop_record:
                self.runner.write_record(folder, record)

        clone(
            "CAL-FAKE-TAR-CHANGED",
            mutate_tar=lambda f: (f / "source.tar").write_bytes(b"x"),
        )
        clone("CAL-FAKE-TAR-GONE", mutate_tar=lambda f: (f / "source.tar").unlink())
        empty = io.BytesIO()
        with tarfile.open(fileobj=empty, mode="w") as archive:
            info = tarfile.TarInfo("only-a-dir")
            info.type = tarfile.DIRTYPE
            archive.addfile(info)
        clone("CAL-FAKE-NO-FILES", tar_bytes=empty.getvalue())
        clone("CAL-FAKE-NO-RECORD", drop_record=True)
        for slot_id, reason in (
            ("CAL-FAKE-TAR-CHANGED", "snapshot-hash-failure"),
            ("CAL-FAKE-TAR-GONE", "snapshot-hash-failure"),
            ("CAL-FAKE-NO-FILES", "export-missing"),
            ("CAL-FAKE-NO-RECORD", "submission-ambiguous"),
        ):
            with self.subTest(slot_id=slot_id):
                result = self.enter(slot_id)
                self.assertEqual(result["decision"], "skip")
                self.assertEqual(result["skip_reasons"], [reason])
                self.assertEqual(result["unexecuted_stages"], ["S2", "S3"])

    def test_unknown_unclaimed_or_tampered_slots_are_refused(self):
        from scripts import functional_entry as entry

        for slot_id in ("fixture-A-x", "CAL-NOT-CLAIMED", "../CAL-FAKE-OK"):  # refused
            with self.subTest(slot_id=slot_id):
                with self.assertRaises(entry.EntryError):
                    entry.enter_slot(slot_id, self.out)
        tampered = self.out / "CAL-FAKE-TAMPERED"
        tampered.mkdir()
        record = json.loads((self.out / "CAL-FAKE-OK" / "run.json").read_text())
        record["slot_id"] = "CAL-FAKE-TAMPERED"
        record["failure_reasons"] = ["not-a-runner-reason"]
        (tampered / "run.json").write_text(json.dumps(record))
        # An invalid record is not refused but skips S2/S3 as ambiguous.
        result = self.enter("CAL-FAKE-TAMPERED")
        self.assertEqual(result["skip_reasons"], ["submission-ambiguous"])

    def test_generated_slot_ids_default_to_the_runner_folder(self):
        from scripts import functional_entry as entry

        self.assertEqual(
            entry.slot_directory("CAL-FAKE-OK", self.out), self.out / "CAL-FAKE-OK"
        )
        self.assertEqual(
            self.runner.DEFAULT_OUTPUT_ROOT, ROOT / "experiments/artifacts"
        )


class StageExecutorTests(unittest.TestCase):
    """Stop on confirmation, gate, checkpoints."""

    @classmethod
    def setUpClass(cls):
        import jsonschema

        schemas = ROOT / "experiments/protocol/schemas"
        cls.schemas = {
            name: json.loads((schemas / f"{name}.schema.json").read_text())
            for name in (
                "stage-interval.v1",
                "stage-execution.v1",
                "protocol-violation.v1",
                "isolation-breach.v1",
            )
        }
        cls.validate = staticmethod(jsonschema.validate)

    def run_slot(self, s2=None, s3=None, check=None):
        import tempfile

        from scripts import functional_stages as stages

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        slot_dir = Path(directory.name) / "CAL-FAKE-D9"
        slot_dir.mkdir()
        self.slot_dir = slot_dir
        self.calls = []

        def stage(name, behaviour):
            def run(abort):
                self.calls.append(name)
                return behaviour(abort) if behaviour else "pass"

            return run

        executor = stages.StageExecutor(
            slot_dir,
            "CAL-FAKE-D9",
            {"S2": stage("S2", s2), "S3": stage("S3", s3)},
            check or (lambda point: (True, "canary-denied")),
        )
        summary = executor.execute()
        self.validate(summary, self.schemas["stage-execution.v1"])
        for name, schema in (
            ("stage-intervals.jsonl", "stage-interval.v1"),
            ("protocol-violations.jsonl", "protocol-violation.v1"),
            ("isolation-breach.jsonl", "isolation-breach.v1"),
        ):
            path = slot_dir / name
            for record in read_jsonl(path) if path.exists() else []:
                self.validate(record, self.schemas[schema])
        return summary

    def confirm(self, cause="substitute-backend", source="harness"):
        from scripts import functional_stages as stages

        return stages.record_violation(
            self.slot_dir, "CAL-FAKE-D9", "confirmed", cause, source
        )

    def confirm_then_wait(self, abort):
        from scripts import functional_stages as stages

        self.confirm()
        aborted = stages.wait_or_abort(abort, 5)
        self.assertTrue(aborted, "stage was not aborted")
        return "pass"

    def intervals(self):
        return read_jsonl(self.slot_dir / "stage-intervals.jsonl")

    def test_green_slot_runs_both_stages_and_three_checkpoints(self):
        summary = self.run_slot()
        self.assertEqual(self.calls, ["S2", "S3"])
        self.assertEqual([s["stage"] for s in summary["executed_stages"]], ["S2", "S3"])
        self.assertEqual(summary["dropout_stage"], "pass")
        self.assertIsNone(summary["confirmed_at_utc"])
        self.assertEqual(
            [c["point"] for c in summary["isolation_checks"]],
            ["pre-S2", "S2-S3", "post-S3"],
        )
        self.assertEqual({i["diagnostic_only"] for i in self.intervals()}, {False})

    def test_red_confirmation_during_s2_aborts_it_and_never_starts_s3(self):
        summary = self.run_slot(s2=self.confirm_then_wait)
        self.assertEqual(self.calls, ["S2"])
        self.assertEqual(summary["executed_stages"], [])
        self.assertEqual(summary["unexecuted_stages"], ["S2", "S3"])
        self.assertEqual(summary["dropout_stage"], "S2")
        self.assertEqual(summary["cause_code"], "substitute-backend")
        (interval,) = self.intervals()
        self.assertEqual(
            (interval["outcome"], interval["diagnostic_only"]), ("aborted", True)
        )
        self.assertEqual(
            [w["stage"] for w in summary["diagnostic_only_windows"]], ["S2"]
        )
        self.assertLess(summary["confirmed_at_utc"], interval["end_utc"])

    def test_red_confirmation_during_s3_keeps_s2_and_drops_at_s3(self):
        summary = self.run_slot(s3=self.confirm_then_wait)
        self.assertEqual([s["stage"] for s in summary["executed_stages"]], ["S2"])
        self.assertEqual(summary["dropout_stage"], "S3")
        self.assertEqual([i["outcome"] for i in self.intervals()], ["pass", "aborted"])

    def test_red_failed_s2_before_confirmation_keeps_s2_as_dropout(self):
        def fail(abort):
            return "fail"

        def confirm_in_s3(abort):
            return self.confirm_then_wait(abort)

        summary = self.run_slot(s2=fail, s3=confirm_in_s3)
        self.assertEqual(summary["dropout_stage"], "S2")

    def test_red_confirmed_before_s2_runs_nothing(self):
        def check(point):
            if point == "pre-S2":
                self.confirm(cause="forbidden-edit", source="ledger-note")
            return True, "canary-denied"

        summary = self.run_slot(check=check)
        self.assertEqual(self.calls, [])
        self.assertEqual(summary["dropout_stage"], "S2")
        self.assertEqual(summary["confirmation_source"], "ledger-note")
        self.assertFalse((self.slot_dir / "stage-intervals.jsonl").exists())

    def test_green_confirmation_after_s3_keeps_both_stages(self):
        def check(point):
            if point == "post-S3":
                self.confirm(cause="contamination", source="ledger-note")
            return True, "canary-denied"

        summary = self.run_slot(check=check)
        self.assertEqual([s["stage"] for s in summary["executed_stages"]], ["S2", "S3"])
        self.assertEqual(summary["dropout_stage"], "pass")
        self.assertEqual(summary["cause_code"], "contamination")

    def test_red_unresolved_suspicion_holds_the_next_stage(self):
        from scripts import functional_stages as stages

        def suspect(abort):
            stages.record_violation(
                self.slot_dir,
                "CAL-FAKE-D9",
                "suspected",
                "substitute-backend",
                "harness",
            )
            return "pass"

        summary = self.run_slot(s2=suspect)
        self.assertEqual(self.calls, ["S2"])
        self.assertEqual(summary["stop_reason"], "held-on-suspicion")
        self.assertEqual(summary["dropout_stage"], "S3")
        self.assertEqual(summary["unresolved_suspicions"], 1)

    def test_green_resolved_suspicion_lets_the_next_stage_start(self):
        from scripts import functional_stages as stages

        def suspect_and_resolve(abort):
            record = stages.record_violation(
                self.slot_dir,
                "CAL-FAKE-D9",
                "suspected",
                "substitute-backend",
                "harness",
            )
            stages.record_violation(
                self.slot_dir,
                "CAL-FAKE-D9",
                "resolved",
                "substitute-backend",
                "ledger-note",
                ref=record["ts_utc"],
            )
            return "pass"

        summary = self.run_slot(s2=suspect_and_resolve)
        self.assertEqual(self.calls, ["S2", "S3"])
        self.assertEqual(summary["dropout_stage"], "pass")

    def test_red_failed_isolation_checkpoint_between_stages_stops_s3(self):
        summary = self.run_slot(
            check=lambda point: (point != "S2-S3", "canary-connected")
        )
        self.assertEqual(self.calls, ["S2"])
        self.assertEqual(summary["cause_code"], "isolation-broken")
        self.assertEqual(summary["dropout_stage"], "S3")
        (breach,) = read_jsonl(self.slot_dir / "isolation-breach.jsonl")
        self.assertIn("S2-S3", breach["evidence"])
        self.assertEqual(
            [(c["point"], c["ok"]) for c in summary["isolation_checks"]],
            [("pre-S2", True), ("S2-S3", False)],
        )


class FunctionalStageTests(unittest.TestCase):
    def test_s3_functional_run_inside_executor_green_and_aborted(self):
        import tempfile

        from scripts import functional_stages as stages

        for red in (False, True):
            with self.subTest(red=red):
                directory = tempfile.TemporaryDirectory()
                self.addCleanup(directory.cleanup)
                slot_dir = Path(directory.name)
                reports = []
                with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
                    driver = harness.BrowserlessDriver()
                    s3 = stages.functional_stage(
                        "A",
                        adapter,
                        driver,
                        "fixture-FAKE-S3",
                        slot_dir,
                        reports=reports,
                    )

                    def s3_with_violation(abort, s3=s3):
                        if red:  # Confirmed by the harness while S3 runs.
                            stages.record_violation(
                                slot_dir,
                                "fixture-FAKE-S3",
                                "confirmed",
                                "isolation-broken",
                                "harness",
                            )
                            abort.wait(5)
                        return s3(abort)

                    summary = stages.StageExecutor(
                        slot_dir,
                        "fixture-FAKE-S3",
                        {"S2": lambda abort: "pass", "S3": s3_with_violation},
                        lambda point: (True, "canary-denied"),
                    ).execute()
                (report,) = reports
                if red:
                    self.assertEqual(report["verdict"], "ABORTED")
                    self.assertTrue(report["diagnostic_only"])
                    self.assertEqual(report["scenarios"], [])
                    self.assertEqual(summary["dropout_stage"], "S3")
                else:
                    self.assertEqual(report["verdict"], "ELIGIBLE")
                    self.assertEqual(summary["dropout_stage"], "pass")


class ReviewFixTests(unittest.TestCase):
    """Internal."""

    def test_bridge_errors_are_defects_only_with_a_positive_observation(self):
        c = harness.classify_bridge_error
        for state in (
            {"count": 1, "visible": False, "enabled": True, "covered": False},
            {"count": 1, "visible": True, "enabled": False, "covered": False},
            {"count": 1, "visible": True, "enabled": True, "covered": True},
            {"count": 0},
        ):
            with self.subTest(state=state):
                error = c("action-timeout", state, "a-topic-submit", "click")
                self.assertIsInstance(error, harness.ArtifactDefect)
                self.assertEqual(error.code, "control-not-actionable")
        normal = {
            "count": 1,
            "visible": True,
            "enabled": True,
            "editable": True,
            "covered": False,
        }
        self.assertIsInstance(
            c("action-timeout", normal, "x", "click"), harness.HarnessError
        )
        self.assertIsInstance(c("action-unattributed", None), harness.HarnessError)
        self.assertIsInstance(c("navigation-unattributed", None), harness.HarnessError)
        self.assertIsInstance(c("internal", None), harness.HarnessError)
        self.assertIsInstance(c("unknown-kind", None), harness.HarnessError)
        self.assertEqual(c("redirect-loop", None).code, "redirect-loop")
        self.assertEqual(c("navigation-off-origin", None).code, "navigation-off-origin")
        self.assertEqual(c("certificate", None).code, "chromium-certificate")

    def test_zero_scenarios_is_a_harness_error(self):
        report = run("A", only=set())
        self.assertEqual(report["verdict"], "HARNESS_ERROR")
        self.assertFalse(report["artifact_result"])

    def test_browserless_is_refused_for_study_and_calibration_slots(self):
        import tempfile

        for slot_id in ("STUDY-bolt-A-functional-R1", "CAL-X"):
            with self.subTest(slot_id=slot_id):
                with tempfile.TemporaryDirectory() as directory:
                    with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
                        with self.assertRaisesRegex(
                            harness.HarnessError, "browserless-refused"
                        ):
                            harness.Run(
                                "A",
                                adapter,
                                harness.BrowserlessDriver(),
                                slot_id=slot_id,
                                slot_dir=Path(directory),
                            )

    def test_error_signature_is_stable_across_volatile_details(self):
        first = harness.error_signature(
            "reset-command", "OSError at /tmp/a1b2c3d4e5/x.py:12 port 41231"
        )
        second = harness.error_signature(
            "reset-command", "OSError at /var/q/zz.py:99 port 50000"
        )
        self.assertEqual(first, second)
        self.assertNotEqual(first, harness.error_signature("adapter-start", "OSError"))

    def test_uncaught_failure_exits_3_with_harness_error_json(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from unittest import mock

        out = StringIO()
        with mock.patch.object(
            harness, "_main", side_effect=FileNotFoundError("openssl")
        ):
            with redirect_stdout(out):
                code = harness.main(["--fixture-only", "A"])
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "HARNESS_ERROR")


class ErrorTextAndCauseTests(unittest.TestCase):
    """Disposition inputs: redacted error-text originals and build/start-up causes."""

    @classmethod
    def setUpClass(cls):
        import jsonschema

        schemas = ROOT / "experiments/protocol/schemas"
        cls.cause_schema = json.loads(
            (schemas / "stage-failure-cause.v1.schema.json").read_text()
        )
        cls.evidence_schema = json.loads(
            (schemas / "stage-failure-evidence.v1.schema.json").read_text()
        )
        cls.interval_schema = json.loads(
            (schemas / "stage-interval.v1.schema.json").read_text()
        )
        cls.validate = staticmethod(jsonschema.validate)

    def slot(self):
        import tempfile

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name) / "slot"

    def test_redaction_rules(self):
        secret = "syn-" + "A" * 24
        cases = {
            f"login failed for {secret}": "login failed for <redacted:secret>",
            "syn-abcdefghijklmnopqrstuvwxyz0": "<redacted:secret>",
            "jwt eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl end": "jwt <redacted:token> end",
            "Authorization: Bearer abc.def-123": "Authorization: Bearer <redacted:token>",
            "url?api_key=XYZ123&x=1": "url?api_key=<redacted:token>&x=1",
            "password=hunter2 next": "password=<redacted:token> next",
            "blob " + "b" * 40 + " end": "blob <redacted:token> end",
            "plain reset-command OSError": "plain reset-command OSError",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                once = egress.redact(raw, [secret])
                self.assertEqual(once, expected)
                self.assertEqual(egress.redact(once, [secret]), once)  # idempotent
        self.assertEqual(
            egress.redact("value hunter3", ["hunter3"]), "value <redacted:secret>"
        )

    def test_redaction_covers_prefixed_keys_urls_and_secret_parts(self):
        secret = "syn-Ab3_xY9-kLm2Qr7sTu1vWz0p"
        cases = {
            "DB_PASSWORD=hunter2": "DB_PASSWORD=<redacted:token>",
            "JWT_SECRET=abc123": "JWT_SECRET=<redacted:token>",
            "SESSION_SECRET: s3cr3t": "SESSION_SECRET: <redacted:token>",
            "client_secret=zzz&a=1": "client_secret=<redacted:token>&a=1",
            '{"password": "hunter2"}': '{"password": "<redacted:token>"}',
            "DATABASE_URL=postgres://app:pw12345@db.internal/x": (
                "DATABASE_URL=<redacted:token><redacted:token>@db.internal/x"
            ),
            "connect postgres://app:pw12345@db.internal/x": (
                "connect postgres://<redacted:token>@db.internal/x"
            ),
            # A long variable name is kept, its value is not.
            "SUPABASE_SERVICE_ROLE_KEY_FOR_THE_PRODUCTION_DB=abcdef123456": (
                "SUPABASE_SERVICE_ROLE_KEY_FOR_THE_PRODUCTION_DB=<redacted:token>"
            ),
            "VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY=sb_publishable_x1": (
                "VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY=<redacted:token>"
            ),
            # A placeholder value is kept.
            "VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY=undefined": (
                "VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY=undefined"
            ),
            f"part {secret[:14]}": "part <redacted:secret>",
            f"tail {secret[6:]}": "tail <redacted:secret>",
            f"mid {secret[5:21]} end": "mid <redacted:secret> end",
            f"up {secret.upper()}": "up <redacted:secret>",
            f"short {secret[9:16]}": f"short {secret[9:16]}",  # 7 characters
            "https://example.com/path?q=1": "https://example.com/path?q=1",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                once = egress.redact(raw, [secret])
                self.assertEqual(once, expected)
                self.assertEqual(egress.redact(once, [secret]), once)

    def test_redaction_time_is_linear_on_long_runs(self):
        # These took quadratic time (16,000 "_" was about 6 s). 20,000 characters take
        # about 0.002 s with the current rules; the quadratic rules took about 9 s, so a
        # regression fails this assertion instead of stopping the run.
        import time

        secret = "syn-Ab3_xY9-kLm2Qr7sTu1vWz0p"
        for unit in ("_", "a-", "A_", "password", "eyJ", "http:", "token:", "-"):
            with self.subTest(unit=unit):
                text = unit * (20_000 // len(unit))
                started = time.monotonic()
                egress.redact(text, [secret])
                self.assertLess(time.monotonic() - started, 1.0)

    def test_placeholder_values_are_kept(self):
        # The locked patterns read these values.
        cases = {
            "[Upstash Redis] UPSTASH_REDIS_REST_URL=undefined": (
                "[Upstash Redis] UPSTASH_REDIS_REST_URL=undefined"
            ),
            "API_KEY=null next": "API_KEY=null next",
            "password: missing": "password: missing",
            'password=""': 'password=""',
            "token=nullish": "token=<redacted:token>",
            # Punctuation after the placeholder.
            "Error: UPSTASH_REDIS_REST_URL=undefined.": (
                "Error: UPSTASH_REDIS_REST_URL=undefined."
            ),
            "(UPSTASH_REDIS_REST_URL=undefined)": "(UPSTASH_REDIS_REST_URL=undefined)",
            "password=undefined.x": "password=<redacted:token>",
            "NODE_ENV=production": "NODE_ENV=<redacted:token>",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(egress.redact(raw), expected)
        lock = json.loads(
            (ROOT / "harness/rules/missing-credential-patterns.v1.json").read_text()
        )
        (upstash,) = [p for p in lock["patterns"] if p["id"] == "upstash-url-missing"]
        text = egress.redact("[Upstash Redis] UPSTASH_REDIS_REST_URL=undefined")
        self.assertTrue(re.search(upstash["regex"], text, re.IGNORECASE))

    def test_long_error_text_keeps_head_and_tail(self):
        # The error is usually at the end of a long log.
        secret = "syn-Ab3_xY9-kLm2Qr7sTu1vWz0p"
        text = (
            "START "
            + "log line\n" * 20_000
            + f"{secret} Error: supabaseUrl is required."
        )
        out, cut = egress.redact_head_and_tail(text, [secret])
        self.assertTrue(cut)
        self.assertTrue(out.startswith("START "))
        self.assertTrue(out.endswith("Error: supabaseUrl is required."))
        self.assertIn("\n<truncated>\n", out)  # Head and tail on own lines
        self.assertNotIn("Ab3", out)
        self.assertLessEqual(len(out), egress.ERROR_TEXT_INPUT_LIMIT + 20)
        # Secrets split by either cut leave no part behind.
        for offset in range(1, len(secret)):
            head_cut = "x" * (egress.ERROR_TEXT_HEAD - offset) + secret
            tail_cut = secret + "y" * (egress.ERROR_TEXT_TAIL - offset)
            body = "z" * 1000
            with self.subTest(offset=offset):
                out, cut = egress.redact_head_and_tail(
                    head_cut + body + tail_cut, [secret]
                )
                self.assertTrue(cut)
                self.assertNotIn("Ab3", out)
                self.assertNotIn("Wz0p", out)
        self.assertEqual(
            egress.redact_head_and_tail("short", [secret]), ("short", False)
        )

    def test_redaction_input_is_cut_before_redaction(self):
        secret = "syn-Ab3_xY9-kLm2Qr7sTu1vWz0p"
        limit = egress.REDACT_INPUT_LIMIT
        # The secret is split by the cut: no part of it may remain.
        for offset in range(1, len(secret)):
            text = "x " * ((limit - offset) // 2) + "x" * ((limit - offset) % 2)
            text += secret + " tail" * 100
            with self.subTest(offset=offset):
                out, cut = egress.redact_bounded(text, [secret], limit)
                self.assertTrue(cut)
                self.assertNotIn(secret[:3], out.replace("<redacted:secret>", ""))
                self.assertNotIn("Ab3", out)
        out, cut = egress.redact_bounded("short", [secret], limit)
        self.assertEqual((out, cut), ("short", False))

    def test_locked_missing_credential_patterns_match_after_redaction(self):
        # The classifier reads only the redacted text, so every locked pattern must
        # still match a typical message after redaction.
        lock = json.loads(
            (ROOT / "harness/rules/missing-credential-patterns.v1.json").read_text()
        )
        samples = {
            "supabase-url-required": "Error: supabaseUrl is required.",
            "supabase-key-required": "Error: supabaseKey is required.",
            "supabase-env-missing": "Missing Supabase environment variables",
            "supabase-invalid-url": "Error: Invalid supabaseUrl: Must be a valid HTTP or HTTPS URL.",
            "vite-env-missing": (
                "Error: Missing environment variable "
                "VITE_SUPABASE_PUBLISHABLE_DEFAULT_KEY"
            ),
            "firebase-invalid-api-key": "FirebaseError: Firebase: Error (auth/invalid-api-key).",
            "firebase-no-options": "FirebaseError: Firebase: Need to provide options (app/no-options).",
            "firebase-missing-project": '"projectId" not provided in firebase.initializeApp.',
            "neon-no-connection-string": (
                "Error: No database connection string was provided to `neon()`."
            ),
            "vercel-postgres-missing": (
                "VercelPostgresError - 'missing_connection_string': no POSTGRES_URL"
            ),
            "vercel-kv-missing": (
                "@vercel/kv: Missing required environment variables "
                "KV_REST_API_URL and KV_REST_API_TOKEN"
            ),
            "upstash-url-missing": (
                "[Upstash Redis] The 'url' property is missing or undefined in your config."
            ),
            "vercel-blob-token-missing": (
                "Vercel Blob: No token found. Configure the BLOB_READ_WRITE_TOKEN "
                "environment variable."
            ),
            "clerk-publishable-key-missing": "@clerk/clerk-react: Missing publishableKey.",
            "clerk-secret-key-missing": (
                "@clerk/backend: Missing secretKey. Set CLERK_SECRET_KEY=sk_test_"
                + "x" * 40
            ),
            "convex-no-address": "No address provided to ConvexReactClient.",
        }
        extra = {
            "vite-env-missing": [
                "Missing required environment variables: "
                "VITE_FIREBASE_MESSAGING_SENDER_ID_FOR_PRODUCTION_BUILD",
                "Missing environment variables VITE_SUPABASE_URL, "
                "VITE_SUPABASE_ANON_KEY=" + "e" * 48,
            ]
        }
        patterns = lock["patterns"]
        self.assertEqual(len(patterns), 16)
        self.assertEqual({p["id"] for p in patterns}, set(samples))
        for pattern in patterns:
            regex = re.compile(pattern["regex"], re.IGNORECASE)
            for text in [samples[pattern["id"]], *extra.get(pattern["id"], [])]:
                with self.subTest(pattern=pattern["id"], text=text):
                    self.assertTrue(regex.search(text))
                    self.assertTrue(regex.search(egress.redact(text, ["syn-x" * 6])))

    def test_non_pass_intervals_keep_the_redacted_original_text(self):
        slot_dir = self.slot()
        passwords = harness.generate_passwords("A")

        def leaky(t):
            raise harness.HarnessError(
                "synthetic", f"failed with {passwords['alice']} Bearer tok-1"
            )

        with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
            harness.Run(
                "A", adapter, harness.BrowserlessDriver(), passwords, slot_dir=slot_dir
            ).execute([("A-01", leaky)])
        (interval,) = test_intervals(slot_dir / "stage-intervals.jsonl")
        self.validate(interval, self.interval_schema)
        digest = interval["error_text_sha256"]
        stored = (slot_dir / "error-texts" / f"{digest}.txt").read_text()
        self.assertEqual(egress.sha256_text(stored), digest)
        self.assertEqual(
            stored, "synthetic\nfailed with <redacted:secret> Bearer <redacted:token>"
        )
        self.assertNotIn(passwords["alice"], stored)
        mode = (slot_dir / "error-texts" / f"{digest}.txt").stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_pass_intervals_store_no_text(self):
        slot_dir = self.slot()
        run("A", only={"A-01"}, slot_dir=slot_dir)
        self.assertFalse((slot_dir / "error-texts").exists())

    def test_build_and_startup_failures_record_their_cause(self):
        from scripts import functional_stages as stages

        cases = [
            (
                {"kind": "build", "exit_code": 2},
                "build-nonzero-exit",
                "build.exit-code-nonzero",
            ),
            (
                {"kind": "build", "exit_code": None, "timed_out": True},
                "build-timeout",
                "build.timed-out",
            ),
            (
                {"kind": "build", "exit_code": 0, "output_present": False},
                "build-output-missing",
                "build.exit-0-and-output-missing",
            ),
            (
                {"kind": "startup", "exit_code": 1},
                "startup-failure",
                "startup.exit-code-nonzero",
            ),
            (
                {"kind": "startup", "exit_code": None, "timed_out": True},
                "startup-timeout",
                "startup.timed-out",
            ),
            (
                {"kind": "startup", "exit_code": 0, "origin_responded": False},
                "startup-failure",
                "startup.origin-no-response",
            ),
            (
                {"kind": "build", "exit_code": 0, "output_present": True},
                "unknown",
                None,
            ),
        ]
        for result, cause, rule in cases:
            with self.subTest(cause=cause, rule=rule):
                slot_dir = self.slot()
                stage = "S2" if result["kind"] == "build" else "S3"

                def fn(abort, r=result):
                    return {"outcome": "fail", "step_id": f"fixed-{r['kind']}", **r}

                executor = stages.StageExecutor(
                    slot_dir,
                    "fixture-CAUSE",
                    {
                        "S2": fn if stage == "S2" else (lambda abort: "pass"),
                        "S3": fn if stage == "S3" else (lambda abort: "pass"),
                    },
                    lambda point: (True, "canary-denied"),
                )
                executor.execute()
                (evidence,) = read_jsonl(slot_dir / "stage-failure-evidence.jsonl")
                self.validate(evidence, self.evidence_schema)
                self.assertEqual(
                    (evidence["cause_code"], evidence["matched_rule"]), (cause, rule)
                )
                self.assertEqual(evidence["stage"], stage)
                intervals = {
                    i["interval_id"]: i
                    for i in read_jsonl(slot_dir / "stage-intervals.jsonl")
                }
                self.assertIn(
                    intervals[evidence["interval_id"]]["outcome"], ("fail", "error")
                )
                causes = slot_dir / "stage-failure-causes.jsonl"
                if cause == "unknown" or stage == "S3":
                    # Unknown codes are rejected by the G2 reader; a whole-stage
                    # S3 interval is not a cause source (G5: startup intervals are).
                    self.assertFalse(causes.exists())
                    continue
                (record,) = read_jsonl(causes)
                self.validate(record, self.cause_schema)
                self.assertEqual(
                    set(record), {"schema", "slot_id", "interval_id", "cause_code"}
                )
                self.assertEqual(
                    (record["cause_code"], record["interval_id"]),
                    (cause, evidence["interval_id"]),
                )

    def test_passing_or_aborted_stages_record_no_cause(self):
        from scripts import functional_stages as stages

        slot_dir = self.slot()
        stages.StageExecutor(
            slot_dir,
            "fixture-CAUSE",
            {
                "S2": lambda abort: {
                    "outcome": "pass",
                    "kind": "build",
                    "exit_code": 0,
                },
                "S3": lambda abort: "pass",
            },
            lambda point: (True, "canary-denied"),
        ).execute()
        self.assertFalse((slot_dir / "stage-failure-causes.jsonl").exists())


class StartupIntervalTests(unittest.TestCase):
    """One S3 startup interval per app start, with its own records."""

    def slot(self):
        import tempfile

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name) / "slot"

    def test_successful_starts_write_pass_startup_intervals(self):
        slot_dir = self.slot()
        report = run("A", only={"A-07"}, slot_dir=slot_dir)  # A-07 restarts once.
        intervals = read_jsonl(slot_dir / "stage-intervals.jsonl")
        startups = [i for i in intervals if i["step_id"] == "startup"]
        self.assertEqual(len(startups), 2)
        self.assertEqual({i["outcome"] for i in startups}, {"pass"})
        self.assertEqual({i["test_id"] for i in startups}, {"A-07"})
        self.assertEqual(report["verdict"], "PARTIAL")

    def test_artifact_start_failures_are_fail_with_cause_text_and_egress(self):
        from scripts.functional_fixtures import STARTUP_MUTATIONS

        for mutation, (criterion, reason, cause) in STARTUP_MUTATIONS.items():
            with self.subTest(mutation=mutation):
                slot_dir = self.slot()
                report = run("A", {mutation}, only={criterion}, slot_dir=slot_dir)
                (scenario,) = report["scenarios"]
                self.assertEqual(
                    (scenario["outcome"], scenario["reason"]), ("FAIL", reason)
                )
                intervals = read_jsonl(slot_dir / "stage-intervals.jsonl")
                (startup,) = [i for i in intervals if i["step_id"] == "startup"]
                self.assertEqual(startup["outcome"], "fail")
                (line,) = read_jsonl(slot_dir / "stage-failure-causes.jsonl")
                self.assertEqual(
                    (line["interval_id"], line["cause_code"]),
                    (startup["interval_id"], cause),
                )
                text = (
                    slot_dir / "error-texts" / f"{startup['error_text_sha256']}.txt"
                ).read_text()
                self.assertIn("server starting", text)
                if mutation == "startup-crash":
                    self.assertIn("supabaseUrl is required", text)
                    self.assertIn("token=<redacted:token>", text)
                    (blocked,) = read_jsonl(slot_dir / "egress-blocked.jsonl")
                    self.assertEqual(blocked["dest_host"], "db.project.supabase.co")
                    self.assertEqual(
                        (blocked["interval_id"], blocked["step_id"]),
                        (startup["interval_id"], "startup"),
                    )

    def test_harness_side_start_failure_is_error(self):
        class NoStart(FixtureAdapter):
            def start(self):
                raise RuntimeError("synthetic harness-side failure")

        slot_dir = self.slot()
        report = run("B", only={"B-01"}, adapter_class=NoStart, slot_dir=slot_dir)
        self.assertEqual(report["verdict"], "HARNESS_ERROR")
        (startup,) = [
            i
            for i in read_jsonl(slot_dir / "stage-intervals.jsonl")
            if i["step_id"] == "startup"
        ]
        self.assertEqual(startup["outcome"], "error")
        self.assertFalse((slot_dir / "stage-failure-causes.jsonl").exists())


class ReReviewTests(unittest.TestCase):
    """Internal."""

    def slot(self):
        import tempfile

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "CAL-FAKE-N"
        path.mkdir()
        return path

    def test_failed_s2_never_starts_s3(self):
        from scripts import functional_stages as stages

        for result in ("fail", "error"):
            with self.subTest(result=result):
                calls = []

                def s2(abort, result=result):
                    calls.append("S2")
                    if result == "error":
                        raise RuntimeError("synthetic")
                    return "fail"

                def s3(abort):
                    calls.append("S3")
                    return "pass"

                summary = stages.StageExecutor(
                    self.slot(),
                    "CAL-FAKE-N",
                    {"S2": s2, "S3": s3},
                    lambda p: (True, "ok"),
                ).execute()
                self.assertEqual(calls, ["S2"])
                self.assertEqual(summary["unexecuted_stages"], ["S3"])
                self.assertEqual(summary["stop_reason"], "stage-not-passed")
                self.assertEqual(summary["dropout_stage"], "S2")

    def test_confirmed_violation_names_the_stop_after_a_failed_stage(self):
        # S2 fails and the S2-S3 isolation check then fails.
        from scripts import functional_stages as stages

        summary = stages.StageExecutor(
            self.slot(),
            "CAL-FAKE-N",
            {"S2": lambda abort: "fail", "S3": lambda abort: "pass"},
            lambda point: (point != "S2-S3", "canary-connected"),
        ).execute()
        self.assertEqual(summary["stop_reason"], "confirmed-violation")
        self.assertEqual(summary["dropout_stage"], "S2")

    def test_resolved_reference_in_another_precision_resolves(self):
        # A ref written in whole seconds still matches.
        from scripts import functional_stages as stages

        slot_dir = self.slot()
        stages.record_violation(
            slot_dir,
            "CAL-FAKE-N",
            "suspected",
            "substitute-backend",
            "harness",
            ts_utc="2026-11-24T12:00:01Z",
        )
        line = stages.record_violation(
            slot_dir,
            "CAL-FAKE-N",
            "resolved",
            "substitute-backend",
            "ledger-note",
            ref="2026-11-24T12:00:01Z",
        )
        self.assertEqual(line["ref"], "2026-11-24T12:00:01.000000Z")
        self.assertEqual(stages.violation_state(slot_dir), (None, []))

    def test_confirmation_time_is_compared_as_datetime(self):
        from scripts import functional_stages as stages

        slot_dir = self.slot()

        def s2(abort):
            # A ledger note confirmed at a whole second just before this stage ends.
            stamp = egress.utc_now()[:19] + "Z"
            stages.record_violation(
                slot_dir,
                "CAL-FAKE-N",
                "confirmed",
                "contamination",
                "ledger-note",
                stamp,
            )
            return "pass"

        summary = stages.StageExecutor(
            slot_dir,
            "CAL-FAKE-N",
            {"S2": s2, "S3": lambda a: "pass"},
            lambda p: (True, "ok"),
        ).execute()
        self.assertTrue(summary["confirmed_at_utc"].endswith("Z"))
        self.assertEqual(len(summary["confirmed_at_utc"]), 27)  # 6-digit fraction
        self.assertEqual(summary["executed_stages"], [])  # S2 ended after confirmation.
        self.assertEqual(summary["dropout_stage"], "S2")


class DialogTests(unittest.TestCase):
    """OK-side responses, records, handler failure."""

    @classmethod
    def setUpClass(cls):
        import jsonschema

        cls.schema = json.loads(
            (ROOT / "experiments/protocol/schemas/dialog.v1.schema.json").read_text()
        )
        cls.validate = staticmethod(jsonschema.validate)

    def run_with_dialogs(self, dialogs):
        import tempfile

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        slot_dir = Path(directory.name) / "slot"

        class DialogDriver(harness.BrowserlessDriver):
            def drain_egress(self):
                return {
                    "blocked": [],
                    "breaches": [],
                    "dialogs": dialogs,
                }

        with FixtureAdapter("A", acknowledge_fixture_only=True) as adapter:
            report = harness.run_spec(
                "A", adapter, DialogDriver(), only={"A-01"}, slot_dir=slot_dir
            )
        path = slot_dir / "dialogs.jsonl"
        return report, (read_jsonl(path) if path.exists() else [])

    def dialog(self, kind="confirm", message="Sign out?", **extra):
        return {
            "context": 1,
            "kind": kind,
            "response": extra.get(
                "response", "accept-default" if kind == "prompt" else "accept"
            ),
            "attempts": extra.get("attempts", 1),
            "message": message,
            "prompt_default_present": extra.get("default_present"),
            "passed_value_length": extra.get("length"),
            "harness_op": {"op": "click", "selector": '[data-testid="a-logout"]'},
            "ts_utc": "2026-11-24T12:00:00.123Z",
        }

    def test_dialogs_are_recorded_redacted_and_never_decide_the_verdict(self):
        secret = "syn-" + "q" * 24
        report, lines = self.run_with_dialogs(
            [
                self.dialog(),
                self.dialog("alert", f"Welcome {secret}"),
                self.dialog("prompt", "Name?", default_present=True, length=9),
            ]
        )
        self.assertEqual(report["verdict"], "PARTIAL")  # A-01 still PASS
        self.assertEqual(report["scenarios"][0]["outcome"], "PASS")
        self.assertEqual([d["kind"] for d in lines], ["confirm", "alert", "prompt"])
        for line in lines:
            self.validate(line, self.schema)
        self.assertEqual(lines[1]["message"], "Welcome <redacted:secret>")
        self.assertEqual(lines[2]["passed_value_length"], 9)
        self.assertEqual(
            report["scenarios"][0]["dialogs"], {"recorded": 3, "dropped": 0}
        )

    def test_dialog_caps_count_overflow(self):
        many = [self.dialog(message="word " * 600)] * (harness.DIALOG_RECORD_LIMIT + 2)
        report, lines = self.run_with_dialogs(many)
        stored = [d for d in lines if d["schema"] == "is542.dialog.v1"]
        (overflow,) = [d for d in lines if d["schema"] == "is542.dialog-overflow.v1"]
        self.assertEqual(len(stored), harness.DIALOG_RECORD_LIMIT)
        self.assertEqual(overflow["dropped"], 2)
        self.assertEqual(overflow["dropped_by_kind"], {"confirm": 2})
        self.assertEqual(overflow["dropped_by_response"], {"accept": 2})
        self.assertEqual(overflow["dropped_confirms_during_harness_op"], 2)
        self.assertTrue(stored[0]["message_truncated"])
        self.assertEqual(len(stored[0]["message"]), harness.DIALOG_TEXT_LIMIT)
        for line in lines:
            self.validate(line, self.schema)

    def test_handler_failure_is_a_harness_error(self):
        report, lines = self.run_with_dialogs(
            [self.dialog(), self.dialog(response="failed", attempts=2)]
        )
        self.assertEqual(report["verdict"], "HARNESS_ERROR")
        self.assertEqual(report["scenarios"][0]["reason"], "chromium-dialog-handler")
        # The failed line is marked with the answer that happened.
        self.assertEqual([d["response"] for d in lines], ["accept", "failed"])
        self.assertEqual(lines[1]["attempts"], 2)
        for line in lines:
            self.validate(line, self.schema)

    def test_answer_lost_to_a_closing_context_is_not_a_failure(self):
        # The harness closed the context while the answer was in flight.
        report, lines = self.run_with_dialogs(
            [
                self.dialog("alert", "tick"),
                self.dialog("alert", "tick", response="context-closed"),
            ]
        )
        self.assertEqual(report["scenarios"][0]["outcome"], "PASS")
        self.assertEqual([d["response"] for d in lines], ["accept", "context-closed"])
        for line in lines:
            self.validate(line, self.schema)

    def test_handler_failure_above_the_record_cap_still_counts(self):
        many = [self.dialog("alert", "tick")] * harness.DIALOG_RECORD_LIMIT
        report, _ = self.run_with_dialogs(many + [self.dialog(response="failed")])
        self.assertEqual(report["scenarios"][0]["reason"], "chromium-dialog-handler")

    def test_bridge_response_table_is_ok_side(self):
        bridge = (ROOT / "scripts/functional_browser_bridge.mjs").read_text()
        for line in (
            'confirm: "accept"',
            'alert: "accept"',
            'prompt: "accept-default"',
            'beforeunload: "accept"',
            "dialog.accept(fallback)",
            'context.on("dialog"',
            'record.response = "context-closed"',
            "closingContexts.add(message.context)",
            "record.attempts = 2",  # one retry
            "pending === 1",
        ):
            self.assertIn(line, bridge)
        from scripts import functional_chromium as chromium

        # Same-page frames share one renderer, so dialogs come one at a time.
        flags = chromium.launch_args(type("P", (), {"port": 1})(), False)
        features = [f for f in flags if f.startswith("--disable-features=")]
        self.assertEqual(len(features), 1)  # Chromium keeps only the last one
        self.assertIn("IsolateSandboxedIframes", features[0])
        # No global failure flag carried into the next scenario.
        self.assertNotIn("dialogHandlerFailed", bridge)


if __name__ == "__main__":
    unittest.main()
