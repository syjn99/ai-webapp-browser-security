"""Control-test start gate: verified slot disposition before any control action.
Uses ``scripts.disposition_ledger.verify_slot_disposition(evidence_root, slot_id)``. It
recomputes the ledger chain and returns the verified ``disposition.json`` record only
when the slot may start control tests; otherwise it raises.

Decision (no control action is taken unless ``run``):

- ``skip-no-control``: the module raised ``ControlTestsNotRun`` (the verified
  record says ``control_tests: skip``: S1 causes, ``model-missing``,
  ``provenance-missing``, generation-stage violations, ...) or
  ``SlotProtocolExcluded``. Start refused; only the gate record is written and
  all 10 cells are INCONCLUSIVE[disposition] by plan §6.3 step 1.
- ``refuse``: module missing, any other verification failure (ledger mismatch,
  unregistered slot, changed inputs, anchor mismatch), or an unknown code.
- ``run``: verified record with ``control_tests: run``. The harness also
  re-checks the §11.1 "no control test" causes on the record.
"""

import importlib
import json

from scripts import control_lock as lockmod
from scripts import control_records as records

LEDGER_MODULE = "scripts.disposition_ledger"


class GateRefused(RuntimeError):
    def __init__(self, reason, detail=None):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def _verifier(module_name):
    try:
        module = importlib.import_module(module_name)
    except ImportError as error:
        raise GateRefused("disposition-ledger-module-missing", str(error)) from None
    verify = getattr(module, "verify_slot_disposition", None)
    if not callable(verify):
        raise GateRefused("disposition-ledger-interface-missing")
    return verify


def _skip_record(module, evidence_root, slot_id, error):
    """The verified record behind a ControlTestsNotRun / SlotProtocolExcluded."""
    if isinstance(error, getattr(module, "SlotProtocolExcluded", ())):
        return {
            "slot_id": slot_id,
            "disposition": "protocol-excluded",
            "cause": None,
            "secondary_causes": [],
        }
    from scripts import slot_records as sr

    path = sr.slot_dir(evidence_root, slot_id) / sr.DISPOSITION
    return json.loads(path.read_text())


def decide(evidence_root, slot_id, module_name=LEDGER_MODULE):
    """Return (decision, reason, disposition_record, detail). Never raises."""
    try:
        verify = _verifier(module_name)
    except GateRefused as error:
        return "refuse", error.reason, None, error.detail
    module = importlib.import_module(module_name)
    skip_types = tuple(
        t
        for t in (
            getattr(module, "ControlTestsNotRun", None),
            getattr(module, "SlotProtocolExcluded", None),
        )
        if isinstance(t, type)
    )
    try:
        result = verify(evidence_root, slot_id)
    except Exception as error:  # Any verification failure refuses the start.
        if skip_types and isinstance(error, skip_types):
            try:
                record = _skip_record(module, evidence_root, slot_id, error)
            except Exception:
                return "refuse", "disposition-record-unreadable", None, None
            return "skip-no-control", type(error).__name__, record, None
        return "refuse", "disposition-ledger-mismatch", None, type(error).__name__
    if not result or (isinstance(result, dict) and result.get("ok") is False):
        return "refuse", "disposition-ledger-mismatch", None, "falsy result"
    record = result.get("record", result) if isinstance(result, dict) else None
    if not isinstance(record, dict) or record.get("slot_id", slot_id) != slot_id:
        return "refuse", "disposition-record-invalid", None, None
    code = record.get("disposition")
    if code not in lockmod.DISPOSITIONS:
        return "refuse", "disposition-code-unknown", None, str(code)
    causes = [record.get("cause"), *(record.get("secondary_causes") or [])]
    no_control = [c for c in causes if c in lockmod.NO_CONTROL_CAUSES]
    if code == "protocol-excluded" or no_control:
        return "skip-no-control", "no-control-cause", record, ",".join(no_control)
    return "run", "ledger-verified", record, None


def gate(
    slot_dir,
    evidence_root,
    slot_id,
    lock_sha256,
    harness_version,
    ts_utc,
    module_name=LEDGER_MODULE,
):
    """Decide and record the gate. Raises ``GateRefused`` on refuse."""
    decision, reason, record, detail = decide(evidence_root, slot_id, module_name)
    causes = []
    if record:
        causes = [
            c for c in [record.get("cause"), *record.get("secondary_causes", [])] if c
        ]
    gate_record = {
        "schema": records.schema_id("gate"),
        "slot_id": slot_id,
        "lock_sha256": lock_sha256,
        "harness_version": harness_version,
        "ts_utc": ts_utc,
        "decision": decision,
        "reason": reason,
        "disposition": record.get("disposition") if record else None,
        "cause": record.get("cause") if record else None,
        "secondary_causes": list(record.get("secondary_causes", [])) if record else [],
        "no_control_causes": [c for c in causes if c in lockmod.NO_CONTROL_CAUSES],
        "ledger_detail": detail,
    }
    path = records.level_dir(slot_dir, "L2-observation") / "gate.json"
    records.write_record("gate", path, gate_record)
    if decision == "refuse":
        raise GateRefused(reason, detail)
    return decision, record
