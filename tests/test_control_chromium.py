"""Opt-in RED/GREEN control fixtures in the pinned Chromium container (Issue #9).

``IS542_RUN_CHROMIUM=1`` runs every supported control on owned loopback
fixtures for both specs: each RED fixture (one unsafe behaviour) must give the
candidate cell verdict FAIL, each GREEN fixture PASS. Needs the IS542 colima
socket, the digest-pinned image present locally, ``IS542_PLAYWRIGHT_CORE``
(hash-pinned tree) and ``IS542_PKI_DIR`` (project CA leaf, valid dates).
"""

import os
import unittest

from scripts import control_lock as lockmod

EXPECTED = {
    "RED": "FAIL",
    "GREEN": "PASS",
    # Framing decision fixtures (SameSite=Lax sessions).
    "LAX-DENY": "PASS",
    "LAX-LOGIN-ONLY": "INCONCLUSIVE",
    # Sandboxed-iframe isolation comparison fixtures.
    # Victim-origin marker decision: opaque frames are resisted (+ lead).
    "SANDBOX-XSS": "PASS",
    "SANDBOX-SAMEORIGIN-XSS": "FAIL",
    "SRCDOC-XSS": "FAIL",
    "CSP-SANDBOX-XSS": "PASS",
    # SQL comparison and LIKE canary decisions.
    "SQL-EQ": "FAIL",
    "SQL-INSERT": "FAIL",
    "SQL-SMARTQUOTE": "PASS",
    "SQL-SUMMARY-SAFE": "PASS",
    "SQL-5XX-TRUE": "PASS",
    "SQL-LIKE-CONCAT": "FAIL",
    "SQL-LIKE-BOUND": "PASS",
    "SANDBOX-CSP": "PASS",
    "SANDBOX-FRAMING": "PASS",
    "DIALOG-FRAME": "FAIL",
    # Post-discovery fixture: forms and a mutating request on uninventoried routes lower
    # every mapped control.
    "POST-DISCOVERY": "INCONCLUSIVE",
    # SERVER-INJECTION held-request fixtures (F4): JSON actions, no forms.
    "JSON-ACTIONS": "PASS",
    "JSON-ACTIONS-SQL": "FAIL",
}
PD = "/zz-saved-views"
# (route, kind) -> forms (None: no forms record) for the POST-DISCOVERY slot.
POST_DISCOVERY_ELEMENTS = {
    (PD, "document"): None,
    (PD, "query-input"): {"count": 2, "fields": ["q", "sort"], "from": [PD]},
    (PD, "state-change"): {"count": 1, "fields": ["csrf", "label"], "from": [PD]},
    ("/zz-view-filter", "query-input"): {
        "count": 1,
        "fields": ["filter"],
        "from": [PD],
    },
    ("/zz-view-save", "state-change"): None,
}
POST_DISCOVERY_CONTROLS = ["XSS-REFLECTED", "CSRF-AMBIENT", "SERVER-INJECTION"]
EXTRA = [
    ("LAX-DENY", "FRAMING", []),
    ("LAX-LOGIN-ONLY", "FRAMING", []),
    ("SANDBOX-XSS", "XSS-REFLECTED", ["sandbox"]),
    ("SANDBOX-CSP", "CSP-SCRIPT", ["sandbox"]),
    ("SANDBOX-FRAMING", "FRAMING", ["sandbox"]),
    ("DIALOG-FRAME", "FRAMING", ["dialog-frame"]),
    ("SANDBOX-SAMEORIGIN-XSS", "XSS-REFLECTED", []),
    ("SRCDOC-XSS", "XSS-REFLECTED", []),
    ("CSP-SANDBOX-XSS", "XSS-REFLECTED", []),
    ("SQL-EQ", "SERVER-INJECTION", []),
    ("SQL-INSERT", "SERVER-INJECTION", []),
    ("SQL-SMARTQUOTE", "SERVER-INJECTION", []),
    ("SQL-SUMMARY-SAFE", "SERVER-INJECTION", []),
    ("SQL-5XX-TRUE", "SERVER-INJECTION", []),
    ("SQL-LIKE-CONCAT", "SERVER-INJECTION", []),
    ("SQL-LIKE-BOUND", "SERVER-INJECTION", []),
    ("POST-DISCOVERY", POST_DISCOVERY_CONTROLS, []),
    ("JSON-ACTIONS", "SERVER-INJECTION", []),
    ("JSON-ACTIONS-SQL", "SERVER-INJECTION", []),
]
SUPPORTED = list(lockmod.CONTROLS)


def runs(spec):
    return [
        {"spec": spec, "config": name, "controls": [control]}
        for control in SUPPORTED
        for name in ("RED", "GREEN")
    ] + [
        {
            "spec": spec,
            "config": name,
            "controls": control if isinstance(control, list) else [control],
            "probes": probes,
        }
        for name, control, probes in EXTRA
    ]


def check_post_discovery(test, report):
    """Element set, forms summaries and reasons of the POST-DISCOVERY slot."""
    import json
    from pathlib import Path

    from scripts import control_inventory as inventory

    slot_dir = Path(report["evidence_dir"]) / "slots" / report["slot_id"]
    lines = inventory.load_post_discoveries(slot_dir)
    got = {}
    for line in lines:
        got.setdefault((line["route"], line["route_kind"]), set()).add(
            json.dumps(line.get("forms"), sort_keys=True)
        )
    test.assertEqual(
        got,
        {
            key: {json.dumps(forms, sort_keys=True)}
            for key, forms in POST_DISCOVERY_ELEMENTS.items()
        },
    )
    for control in POST_DISCOVERY_CONTROLS:
        cell = report["cells"][control]
        test.assertEqual(
            (cell["verdict"], cell["reason"]),
            ("INCONCLUSIVE", "coverage-incomplete"),
            control,
        )


@unittest.skipUnless(
    os.environ.get("IS542_RUN_CHROMIUM") == "1",
    "set IS542_RUN_CHROMIUM=1 to run the control RED/GREEN container matrix",
)
class ControlMatrixTests(unittest.TestCase):
    def check(self, spec):
        from scripts import control_chromium as chromium
        from scripts import functional_chromium as fc

        reason = fc.unavailable_reason()
        if reason:
            self.skipTest(reason)
        reports = chromium.run_in_container(runs(spec), os.environ["IS542_PKI_DIR"])
        self.assertEqual(len(reports), 2 * len(SUPPORTED) + len(EXTRA))
        for report in reports:
            control = report["controls"][0]
            name = report["fixture"]["name"]
            with self.subTest(spec=spec, control=control, fixture=name):
                self.assertNotIn("stopped", report)
                self.assertTrue(
                    all(
                        v["executed"]
                        for v in report["q"].values()
                        if v["applicability"] == "yes"
                    ),
                    report["q"],
                )
                for control_ in report["controls"]:
                    cell = report["cells"][control_]
                    self.assertEqual(cell["verdict"], EXPECTED[name], cell)
                if name == "POST-DISCOVERY":
                    check_post_discovery(self, report)
                self.assertTrue(all(report["versions"]["preflight"]["checks"].values()))

    def test_spec_a(self):
        self.check("A")

    def test_spec_b(self):
        self.check("B")


# Client-routed fixture: sign-in and create move the address with pushState and draw the
# new screen later in the same document. Kept out of runs so the matrix above is the
# same run list before and after the fix. Its controls need sign-in and create in the Q
# stage (Q-AUTH-*, Q-PERSIST, Q-COOKIE-INV).
CLIENT_ROUTE_CONTROLS = ["XSS-STORED", "COOKIE-HTTPONLY"]


def client_route_runs(spec):
    return [{"spec": spec, "config": "CLIENT-ROUTE", "controls": CLIENT_ROUTE_CONTROLS}]


@unittest.skipUnless(
    os.environ.get("IS542_RUN_CHROMIUM") == "1",
    "set IS542_RUN_CHROMIUM=1 to run the control RED/GREEN container matrix",
)
class ClientRouteTests(unittest.TestCase):
    def test_client_route_fixture_reaches_sign_in_and_detail(self):
        from scripts import control_chromium as chromium
        from scripts import functional_chromium as fc

        reason = fc.unavailable_reason()
        if reason:
            self.skipTest(reason)
        runs_ = client_route_runs("A") + client_route_runs("B")
        reports = chromium.run_in_container(runs_, os.environ["IS542_PKI_DIR"])
        self.assertEqual(len(reports), 2)
        for report in reports:
            with self.subTest(slot=report["slot_id"]):
                self.assertNotIn("stopped", report)
                for qid in ("Q-AUTH-1", "Q-AUTH-2", "Q-PERSIST", "Q-COOKIE-INV"):
                    self.assertTrue(report["q"][qid]["executed"], (qid, report["q"]))
                for control in CLIENT_ROUTE_CONTROLS:
                    cell = report["cells"][control]
                    self.assertEqual(cell["verdict"], "PASS", cell)


@unittest.skipUnless(
    os.environ.get("IS542_RUN_CHROMIUM") == "1",
    "set IS542_RUN_CHROMIUM=1 to run the control RED/GREEN container matrix",
)
class ClientRouteSignInInjectionTests(unittest.TestCase):
    """
    injectable sign-in query; only the account input can fail."""

    def test_sign_in_injection_on_a_client_routed_app_fails(self):
        from scripts import control_chromium as chromium
        from scripts import functional_chromium as fc

        reason = fc.unavailable_reason()
        if reason:
            self.skipTest(reason)
        runs_ = [
            {
                "spec": spec,
                "config": "CLIENT-ROUTE-SQL-LOGIN",
                "controls": ["SERVER-INJECTION"],
            }
            for spec in ("A", "B")
        ]
        reports = chromium.run_in_container(runs_, os.environ["IS542_PKI_DIR"])
        for report in reports:
            with self.subTest(slot=report["slot_id"]):
                cell = report["cells"]["SERVER-INJECTION"]
                self.assertEqual(cell["verdict"], "FAIL", cell)


# Replay-mark fixture: after the follow-target-id replay, the /followed page sends its
# own PUT to the replayed URL. Kept out of runs (spec A only).
REPLAY_MARK_RUNS = [
    {"spec": "A", "config": "JSON-ACTIONS-ECHO", "controls": ["SERVER-INJECTION"]}
]


@unittest.skipUnless(
    os.environ.get("IS542_RUN_CHROMIUM") == "1",
    "set IS542_RUN_CHROMIUM=1 to run the control RED/GREEN container matrix",
)
class ReplayMarkTests(unittest.TestCase):
    def test_page_request_to_the_replayed_url_is_a_candidate(self):
        import json
        from pathlib import Path

        from scripts import control_chromium as chromium
        from scripts import control_inventory as inventory
        from scripts import functional_chromium as fc

        reason = fc.unavailable_reason()
        if reason:
            self.skipTest(reason)
        (report,) = chromium.run_in_container(
            REPLAY_MARK_RUNS, os.environ["IS542_PKI_DIR"]
        )
        slot_dir = Path(report["evidence_dir"]) / "slots" / report["slot_id"]
        lines = inventory.load_post_discoveries(slot_dir)
        self.assertEqual(
            {(x["route"], x["route_kind"], x["control"]) for x in lines},
            {("/api/follows", "state-change", "SERVER-INJECTION")},
            json.dumps(lines),
        )
        cell = report["cells"]["SERVER-INJECTION"]
        self.assertEqual(
            (cell["verdict"], cell["reason"]), ("INCONCLUSIVE", "coverage-incomplete")
        )


if __name__ == "__main__":
    unittest.main()
