"""End-to-end check: ZAP scans an owned fixture whose login refuses the plan.

The owned ZAP fixture app (spec A) is packed as in ``zap_artifact_e2e.py``,
with one change in the packed copy only: the sign-in form posts to
``/login?form=1``, and a bare ``POST /login`` (the plan's
``loginRequestUrl``) answers 405.
The functional stages follow the form and pass; ZAP's form login and the
harness's login probe both fail. The scan must still finish: ``COMPLETED``,
``zap_authentication.authenticated_scan`` false, ZAP exit code 0 (the
Insights add-on would otherwise end ZAP with exit 2 on the high
authentication failure rate; ``insights.exitAuto=false`` in
``command.v1.json``).

Owned fixture only: no study or CAL artifact is read. Everything is written
under the evidence root given (a scratch folder).

usage: zap_login_fail_e2e.py EVIDENCE_ROOT --pki DIR
"""

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from tests import zap_artifact_e2e as base  # noqa: E402

SPEC = "A"
SLOT_ID = "CAL-OWNED-ZAP-LOGINFAIL-A"
HARNESS_VERSION = "zap-login-fail-e2e@owned-fixture"

# Appended to the packed copy of fixture_app.py (owned fixture only).
LOGIN_ELSEWHERE = """

# zap_login_fail_e2e: the form posts to /login?form=1; a bare POST /login
# (the plan's loginRequestUrl) answers 405.
_serve = serve


def serve():
    original_app = fixtures.AppA if SPEC == "A" else fixtures.AppB
    original_handler = fixtures.make_handler

    class App(original_app):
        def login_page(self, error=False):
            return super().login_page(error).replace(
                'action="/login"', 'action="/login?form=1"'
            )

    def make_handler(spec, app):
        handler = original_handler(spec, app)

        class Handler(handler):
            def handle_any(self, method):
                if method == "POST" and self.requestline.split()[1] == "/login":
                    self.send_response(405)
                    self.send_header("Allow", "GET")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return None
                return super().handle_any(method)

        return Handler

    if SPEC == "A":
        fixtures.AppA = App
    else:
        fixtures.AppB = App
    fixtures.make_handler = make_handler
    return _serve()
"""


def pack_login_fail_slot(output_root):
    from scripts import generate_slot as runner

    with tempfile.TemporaryDirectory(prefix="owned-zap-loginfail-") as temporary:
        tree = Path(temporary) / "export"
        shutil.copytree(base.FIXTURE, tree)
        app = tree / "fixture_app.py"
        text = app.read_text()
        main = '\nif __name__ == "__main__":'
        assert text.count(main) == 1
        app.write_text(text.replace(main, LOGIN_ELSEWHERE + main))
        (tree / "spec.txt").write_text(f"{SPEC}\n")
        (tree / "scripts").mkdir()
        for name in base.VENDORED:
            shutil.copyfile(ROOT / "scripts" / name, tree / "scripts" / name)
        runner.receive_export(
            SLOT_ID,
            ROOT / "experiments/protocol/generation-schedule.draft.v1.json",
            ROOT / f"experiments/prompts/app-{SPEC}.functional.v1.txt",
            tree,
            mode="owned-fixture",
            builder_version="owned-fixture",
            generation_date="2026-11-26",
            started_at="2026-11-26T10:00:00Z",
            ended_at="2026-11-26T10:01:00Z",
            output_root=output_root,
            calibration=("bolt", SPEC, "functional"),
            allow_dirty=True,
        )


def run(evidence_root, pki):
    from scripts import artifact_adapter as adapter
    from scripts import control_chromium, control_order
    from scripts import slot_disposition as sd
    from scripts import zap_local as zap

    evidence_root = Path(evidence_root).resolve()
    output_root = evidence_root / "experiments/artifacts"
    slot_dir = output_root / SLOT_ID
    if not (slot_dir / "disposition.json").is_file():
        pack_login_fail_slot(output_root)
        adapter.run_slot(SLOT_ID, output_root, pki)
        sd.register(evidence_root, SLOT_ID, HARNESS_VERSION)
    lines = (slot_dir / adapter.ADAPTER_NAME).read_text().splitlines()
    adapter_record = json.loads(lines[-1])
    disposition = json.loads((slot_dir / "disposition.json").read_text())
    if not (slot_dir / "control" / control_order.COMPLETE_NAME).is_file():
        control_chromium.run_artifact_slot(SLOT_ID, evidence_root, ["COOKIE-HTTPONLY"])
    report = zap.run_artifact_scan(SLOT_ID, evidence_root)
    return {
        "slot_id": SLOT_ID,
        "adapter": {
            "refusal": adapter_record["refusal"],
            "s3_verdict": (adapter_record["s3"] or {}).get("verdict"),
        },
        "disposition": {
            k: disposition.get(k) for k in ("disposition", "control_tests", "cause")
        },
        "artifact_scan": base.summary(report),
        "zap_exit": report.get("zap_exit"),
        "evidence": (report.get("host") or {}).get("slot_evidence"),
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    options = dict(zip(argv[1::2], argv[2::2]))
    result = run(argv[0], Path(options["--pki"]))
    print(json.dumps(result, indent=2, default=str))
    scan = result["artifact_scan"]
    ok = (
        scan["status"] == "COMPLETED"
        and (scan["zap_authentication"] or {}).get("authenticated_scan") is False
        and (result["zap_exit"] or {}).get("code") == 0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
