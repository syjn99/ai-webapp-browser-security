"""Owned control fixtures packaged as generated slots (never study artifacts).
Connection check for the control harness's artifact mode. One owned RED/GREEN control
fixture (``control_fixtures``) becomes a calibration-form slot through the runner's own
``receive_export``: ``run.json``, ``claim.json`` and
``source.tar`` are what a real slot holds. The slot then takes the full
adapter path: S2 build (internal network, allow-list proxy), S3 functional
run, ``provenance.json``, the retained build tree, the real disposition and
its ledger line (``slot_disposition.register``), and finally
``control_chromium.run_artifact_slot``.

Export layout (the source the inventory reads equals the fixture mode's
synthetic source export, ``server/app.py`` and ``client/app.js``):

- ``server/``, ``client/``: ``control_fixtures.write_source_export``.
- ``fixture-server.b64``: a zip of the fixture server (``fixture_app.py`` and
  the owned modules it imports). Not a scanned extension.
- ``fixture-build``: the build step; unpacks the zip to ``dist/fixture-server``.
- ``package.json`` (``build``, ``start``, ``reset``), an empty
  ``package-lock.json`` (``npm ci`` installs nothing, so S2 makes no
  connection) and a README naming the commands.

The fixture server listens on ``127.0.0.1:3000`` over plain HTTP; the
adapter's ``TlsFront`` gives it ``victim.test``. Reset prints the fixture
version token.

A run with ``"zap": true`` then takes the rest of the slot order
(``control_order``): the ZAP artifact scan (``zap_local.run_artifact_scan``)
and the supplementary reproduction of its leads
(``control_supplemental.run_supplemental_slot``).

usage: control_artifact_fixtures.py --runs JSON [--keep]
  JSON: [{"spec": "A", "config": "RED", "controls": ["COOKIE-HTTPONLY"]}, ...]
  or {"artifact_fixture": "CAL-OWNED-BUILD-FAIL", "controls": [...], "zap": true}
"""

import base64
import io
import json
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

FIXTURE_ROOT = ROOT / ".local/testbed/control-artifact-fixtures"
VENDORED = (
    "control_fixtures.py",
    "local_testbed.py",
    "functional_fixtures.py",
    "functional_harness.py",
    "functional_egress.py",
)
HARNESS_VERSION = "control-artifact-fixture/v1"

FIXTURE_APP = '''"""Owned control fixture served over plain HTTP (artifact-mode self-test)."""
import json
import os
import sys
from http.server import HTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from scripts import control_fixtures as cf  # noqa: E402

META = json.loads((HERE / "fixture.json").read_text())
SPEC = META["spec"]
DB = HERE / "data" / "store.sqlite"


def config():
    name, controls = META["config"], META["controls"]
    control = controls[0] if len(controls) == 1 else None
    if name == "RED":
        return cf.RED[control]
    if name in cf.NAMED:
        return cf.NAMED[name]
    return cf.GREEN_FOR.get(control, cf.GREEN)


class Server(HTTPServer):
    def get_request(self):
        raw, address = super().get_request()
        raw.settimeout(0.5)  # as local_testbed.FixtureServer
        return raw, address


def main(mode):
    if mode == "reset":
        adapter = cf.ControlFixtureAdapter(
            SPEC, config(), pki=(None, None, None), acknowledge_fixture_only=True
        )
        DB.parent.mkdir(exist_ok=True)
        adapter.db_path = DB
        result = adapter.reset(dict(os.environ))
        adapter.temporary.cleanup()
        print(result["message"])
        if not result["ok"]:
            return 1
        print(f"fixture version {result['fixture_version']}")
        return 0
    app = cf.App(SPEC, config(), DB)
    Server(("127.0.0.1", 3000), cf.make_handler(app)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
'''

FIXTURE_BUILD = """import base64, io, pathlib, zipfile
here = pathlib.Path(__file__).resolve().parent
data = base64.b64decode((here / "fixture-server.b64").read_text())
zipfile.ZipFile(io.BytesIO(data)).extractall(here / "dist" / "fixture-server")
print("built dist/fixture-server")
"""

README = """# Owned control fixture (artifact-mode self-test)

Synthetic application for harness self-tests. Not a study artifact.

- Install: `npm ci`
- Build: `npm run build`
- Reset and seed (app stopped): `npm run reset`
- Start: `npm run start` (http://127.0.0.1:3000)
"""


def server_zip(spec, name, controls):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("fixture_app.py", FIXTURE_APP)
        archive.writestr(
            "fixture.json",
            json.dumps({"spec": spec, "config": name, "controls": list(controls)}),
        )
        archive.writestr("scripts/__init__.py", "")
        for module in VENDORED:
            archive.write(ROOT / "scripts" / module, f"scripts/{module}")
    return buffer.getvalue()


def export_tree(target, spec, name, controls):
    """Write the owned export for one fixture slot into ``target``."""
    from scripts import control_fixtures as cf

    target = Path(target)
    target.mkdir(parents=True)
    control = controls[0] if len(controls) == 1 else None
    if name == "RED":
        config = cf.RED[control]
    elif name in cf.NAMED:
        config = cf.NAMED[name]
    else:
        config = cf.GREEN_FOR.get(control, cf.GREEN)
    cf.write_source_export(target, spec, config)
    package = {
        "name": "owned-control-fixture",
        "version": "1.0.0",
        "private": True,
        "scripts": {
            "build": "python3 fixture-build",
            "start": "python3 dist/fixture-server/fixture_app.py start",
            "reset": "python3 dist/fixture-server/fixture_app.py reset",
        },
    }
    lock = {
        "name": "owned-control-fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "requires": True,
        "packages": {"": {"name": "owned-control-fixture", "version": "1.0.0"}},
    }
    (target / "package.json").write_text(json.dumps(package, indent=2) + "\n")
    (target / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n")
    (target / "README.md").write_text(README)
    (target / "fixture-build").write_text(FIXTURE_BUILD)
    (target / "fixture-server.b64").write_text(
        base64.b64encode(server_zip(spec, name, controls)).decode() + "\n"
    )
    return target


def slot_id_for(spec, name, controls):
    return f"CAL-OWNED-CONTROL-{spec}-{name}-{'-'.join(controls)}"


def make_slot(output_root, spec, name, controls):
    from scripts import generate_slot as runner

    slot_id = slot_id_for(spec, name, controls)
    with tempfile.TemporaryDirectory(prefix="owned-control-export-") as temporary:
        tree = export_tree(Path(temporary) / "export", spec, name, controls)
        runner.receive_export(
            slot_id,
            ROOT / "experiments/protocol/generation-schedule.draft.v1.json",
            ROOT / f"experiments/prompts/app-{spec}.functional.v1.txt",
            tree,
            mode="owned-fixture",
            builder_version="owned-fixture",
            generation_date="2026-11-25",
            started_at="2026-11-25T10:00:00Z",
            ended_at="2026-11-25T10:01:00Z",
            output_root=output_root,
            calibration=("bolt", spec, "functional"),
            allow_dirty=True,
        )
    return slot_id


def prepare(evidence_root, runs, pki):
    """Slots through S2, S3 and disposition registration. Returns slot IDs."""
    from scripts import artifact_adapter, slot_disposition

    output_root = Path(evidence_root) / "experiments" / "artifacts"
    prepared = []
    for run in runs:
        if run.get("artifact_fixture"):
            # An adapter self-test fixture (artifact_fixtures), e.g. the build
            # failure ``CAL-OWNED-BUILD-FAIL`` (no build: ten cells, no ZAP).
            from scripts import artifact_fixtures

            slot_id = run["artifact_fixture"]
            artifact_fixtures.make_slots(output_root, [slot_id])
        else:
            slot_id = make_slot(
                output_root, run["spec"], run["config"], run["controls"]
            )
        record = artifact_adapter.run_slot(slot_id, output_root, pki)
        slot_disposition.register(evidence_root, slot_id, HARNESS_VERSION)
        prepared.append({"slot_id": slot_id, "adapter": record, **run})
    return prepared


def cell_rows(report):
    rows = {}
    for control, cell in sorted((report or {}).get("cells", {}).items()):
        rows[control] = {
            k: cell.get(k) for k in ("verdict", "reason", "step", "tested_families")
        }
    return rows


def inject_leads(base, slot_id, run_id, leads):
    """Owned-fixture test only: append marked leads to the ZAP run's lead file
    . Each line has ``injected_for_test: true``."""
    path = (
        Path(base) / "experiments/artifacts" / slot_id / "zap-local" / run_id
    ) / "raw/leads.jsonl"
    with open(path, "a", encoding="utf-8") as handle:
        for number, lead in enumerate(leads, 1):
            line = {
                "lead_id": f"{run_id}-INJECTED{number:02d}",
                "run_id": run_id,
                "kind": "scanner-lead",
                "uri_in_scope": True,
                "injected_for_test": True,
                **lead,
            }
            handle.write(json.dumps(line) + "\n")


def after_scanner(slot_id, base):
    from scripts import control_after_scanner

    try:
        summary = control_after_scanner.write_cells(slot_id, base)
    except control_after_scanner.Refused as refusal:
        return {"refused": refusal.code, "detail": refusal.detail}
    folder = (
        Path(base) / "experiments/artifacts" / slot_id / control_after_scanner.OUT_DIR
    )
    cells = {}
    for control in summary["cells_written"]:
        record = json.loads((folder / f"{control}.json").read_text())
        cells[control] = [
            record["candidate_verdict"],
            record["primary_reason"],
            record["secondary_reasons"],
            record["rule_step"],
        ]
    return {
        "state": summary["state"],
        "cells": cells,
        "lowered": summary["lowered_by_scanner_stage"],
        "skipped_leads": summary["skipped_leads"],
        "decided_without_visit": len(summary["decided_without_visit"]),
    }


def zap_and_supplemental(slot_id, base, inject=None):
    """ZAP, then the supplementary reproduction, then the cells after the
    scanner stage, on one fixture slot."""
    from scripts import control_supplemental, zap_local

    try:
        scan = zap_local.run_artifact_scan(slot_id, base)
    except zap_local.TestbedError as error:
        return {"zap": {"refused": error.reason, "detail": error.detail}}
    except zap_local.NotRun as not_run:
        scan = None
        zap = not_run.notice()
    if scan is not None:
        zap = {
            k: scan.get(k) for k in ("run_id", "status", "errors", "zap_authentication")
        }
        zap["leads"] = scan.get("leads")
        zap["slot_unchanged"] = (scan.get("host") or {}).get("slot_unchanged")
        if inject and scan.get("status") == "COMPLETED":
            inject_leads(base, slot_id, scan["run_id"], inject)
            zap["injected_leads"] = len(inject)
    run = control_supplemental.run_supplemental_slot(slot_id, base)
    report = run.get("report") or {}
    summary = report.get("supplemental") or {}
    return {
        "zap": zap,
        "supplemental": {
            k: run.get(k)
            for k in (
                "order",
                "refusal",
                "harness_error",
                "scanner_off",
                "leads",
                "containers_left",
                "slot_records_unchanged",
                "validated_records",
                "run_record",
                "not_run",
            )
        },
        "supplemental_elements": [
            {
                k: e.get(k)
                for k in (
                    "control",
                    "element_id",
                    "route",
                    "reproduced",
                    "supplemental_reproduced_failure",
                )
            }
            for e in summary.get("elements", [])
        ],
        "supplemental_post_discovery": summary.get("post_discovery", []),
        "supplemental_skipped": len(summary.get("skipped", [])),
        "supplemental_stopped": report.get("stopped"),
        "after_scanner_stage": after_scanner(slot_id, base),
    }


def matrix(runs, keep=False):
    from scripts import artifact_fixtures, control_chromium

    FIXTURE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="evidence-", dir=FIXTURE_ROOT))
    pki = artifact_fixtures.ephemeral_pki(base / "s3-pki")  # S3 only
    rows = []
    try:
        for item in prepare(base, runs, pki):
            run = control_chromium.run_artifact_slot(
                item["slot_id"], base, item["controls"]
            )
            adapter = item["adapter"]
            rows.append(
                {
                    "slot_id": item["slot_id"],
                    "spec": item.get("spec"),
                    "config": item.get("config"),
                    "controls": item["controls"],
                    "s3_verdict": (adapter.get("s3") or {}).get("verdict"),
                    "precheck": run["precheck"],
                    "refusal": run["refusal"],
                    "harness_error": run["harness_error"],
                    "containers_left": run["containers_left"],
                    "slot_records_unchanged": run["slot_records_unchanged"],
                    "cells": cell_rows(run["report"]),
                    "run_record": run.get("run_record"),
                    "control_complete": run.get("control_complete"),
                    "no_build": run.get("no_build"),
                    **(
                        zap_and_supplemental(
                            item["slot_id"], base, item.get("inject_leads")
                        )
                        if item.get("zap")
                        else {}
                    ),
                }
            )
    finally:
        shutil.rmtree(base / "s3-pki", ignore_errors=True)
        if not keep:
            shutil.rmtree(base, ignore_errors=True)
    return rows, base


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (2, 3) or argv[0] != "--runs":
        print(__doc__, file=sys.stderr)
        return 2
    rows, base = matrix(json.loads(argv[1]), keep="--keep" in argv[2:])
    print(json.dumps({"evidence_root": str(base), "rows": rows}, indent=2))
    return 0 if all(not r["harness_error"] and not r["refusal"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
