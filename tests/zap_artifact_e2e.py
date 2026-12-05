"""End-to-end check of the ZAP artifact mode on an owned fixture (not CAL).

The owned ZAP fixture app (``scripts/functional_fixtures.py``, spec A or B) is
packed as a calibration-form slot with the runner's own ``receive_export``
(``source.tar``, ``run.json``, ``claim.json``), run through the artifact
adapter (S2 build, provenance, retained build tree, S3), registered in a copy
ledger (``slot_disposition.register``), given its control run (slot order:
ZAP needs the completion mark), then scanned with
``zap_local.run_artifact_scan``. The same spec is scanned with the existing
``--fixture-only`` path, and the two normalized alert sets are compared.

Owned fixture only: no study or CAL artifact is read. Everything is written
under the evidence root given (a scratch folder).

usage: zap_artifact_e2e.py EVIDENCE_ROOT --pki DIR [--spec A|B]
"""

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

FIXTURE = ROOT / "tests/fixtures/zap-fixture-slot"
VENDORED = (
    "functional_fixtures.py",
    "functional_harness.py",
    "functional_egress.py",
    "local_testbed.py",
)
HARNESS_VERSION = "zap-artifact-e2e@owned-fixture"


def slot_id_for(spec):
    return f"CAL-OWNED-ZAP-{spec}"


def pack_fixture_slot(output_root, spec):
    """The owned fixture as an export: package.json (start, reset), the
    fixture app and the four fixture modules it imports."""
    from scripts import generate_slot as runner

    slot_id = slot_id_for(spec)
    with tempfile.TemporaryDirectory(prefix="owned-zap-export-") as temporary:
        tree = Path(temporary) / "export"
        shutil.copytree(FIXTURE, tree)
        (tree / "spec.txt").write_text(f"{spec}\n")
        (tree / "scripts").mkdir()
        for name in VENDORED:
            shutil.copyfile(ROOT / "scripts" / name, tree / "scripts" / name)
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


def normalized_alerts(leads_path, level="instance"):
    """Alert set without run-specific values. ``instance``: rule, alert
    reference, name, risk, confidence, method, URI path and parameter;
    ``alert``: rule, alert reference, risk and confidence."""
    from urllib.parse import urlsplit

    items = set()
    for line in Path(leads_path).read_text().splitlines():
        lead = json.loads(line)
        key = (
            lead["rule_id"],
            lead["alert_ref"],
            lead["risk_raw"],
            lead["confidence_raw"],
        )
        if level == "instance":
            parts = urlsplit(lead["uri"] or "")
            key += (
                lead["name"],
                lead["method"],
                f"{parts.scheme}://{parts.netloc}{parts.path}",
                lead["param"],
            )
        items.add(key)
    return items


def leads_file(report, artifact):
    if artifact:
        return Path(report["host"]["slot_evidence"]) / "raw/leads.jsonl"
    return Path(report["host"]["evidence_dir"]) / report["run_id"] / "raw/leads.jsonl"


def summary(report):
    """Harness state only (owned fixture): status, errors, counts."""
    guard = report.get("scope_guard") or {}
    leads = report.get("leads") or {}
    return {
        "status": report.get("status"),
        "errors": report.get("errors"),
        "leads": leads.get("count"),
        "rules": leads.get("rules"),
        "tunnels": guard.get("tunnels"),
        "violations": len(guard.get("violations", [])),
        "blocked_subresources": len(guard.get("blocked_subresources", [])),
        "blocked_navigations": len(guard.get("blocked_navigations", [])),
        "egress_blocked_records": report.get("egress_blocked_records"),
        "zap_authentication": report.get("zap_authentication"),
        "restore_ok": (report.get("restore") or {}).get("ok"),
        "callback_listen": report.get("callback_listen"),
        "host": {
            k: v
            for k, v in (report.get("host") or {}).items()
            if k not in ("fixture_leaf", "slot")
        },
    }


def run(evidence_root, pki, spec="A"):
    from scripts import artifact_adapter as adapter
    from scripts import slot_disposition as sd
    from scripts import zap_local as zap

    evidence_root = Path(evidence_root).resolve()
    output_root = evidence_root / "experiments/artifacts"
    slot_id = slot_id_for(spec)
    slot_dir = output_root / slot_id
    if not (slot_dir / "disposition.json").is_file():
        pack_fixture_slot(output_root, spec)
        adapter.run_slot(slot_id, output_root, pki)
        sd.register(evidence_root, slot_id, HARNESS_VERSION)
    # Re-run on the same packed slot: the adapter record and ledger are reused.
    lines = (slot_dir / adapter.ADAPTER_NAME).read_text().splitlines()
    adapter_record = json.loads(lines[-1])
    disposition = json.loads((slot_dir / "disposition.json").read_text())
    # Slot order (B7): ZAP needs the slot's finished control run first (owned
    # fixtures may run a subset of the controls).
    from scripts import control_chromium, control_order

    if not (slot_dir / "control" / control_order.COMPLETE_NAME).is_file():
        control_chromium.run_artifact_slot(slot_id, evidence_root, ["COOKIE-HTTPONLY"])
    artifact = zap.run_artifact_scan(slot_id, evidence_root)
    fixture = zap.run_in_container(
        ["--spec", spec, "--mutation", "known-good"], mode="fixture-only"
    )
    result = {
        "slot_id": slot_id,
        "adapter": {
            "refusal": adapter_record["refusal"],
            "s3_verdict": (adapter_record["s3"] or {}).get("verdict"),
            "stage_execution": adapter_record["stage_execution"],
        },
        "disposition": {
            k: (disposition if isinstance(disposition, dict) else {}).get(k)
            for k in ("disposition", "control_tests", "cause")
        },
        "artifact_scan": summary(artifact),
        "fixture_only": summary(fixture),
    }
    for level in ("instance", "alert"):
        a = normalized_alerts(leads_file(artifact, True), level)
        f = normalized_alerts(leads_file(fixture, False), level)
        result[f"alerts_{level}"] = {
            "equal": a == f,
            "artifact": len(a),
            "fixture_only": len(f),
            "only_artifact": sorted(map(list, a - f)),
            "only_fixture_only": sorted(map(list, f - a)),
        }
    return result


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    options = dict(zip(argv[1::2], argv[2::2]))
    result = run(argv[0], Path(options["--pki"]), options.get("--spec", "A"))
    print(json.dumps(result, indent=2, default=str))
    ok = (
        result["alerts_alert"]["equal"]
        and result["artifact_scan"]["status"] == "COMPLETED"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
