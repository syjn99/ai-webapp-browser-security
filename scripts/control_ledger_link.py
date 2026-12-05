"""In-container link to the real disposition ledger (control harness, artifact mode).

The evaluation image has no ``jsonschema``, so ``scripts.disposition_ledger``
cannot be imported in the Chromium container. In artifact mode the slot's
start gate and inventory registration still call the real module: this module
has the same three functions and forwards each call, as one JSON line on the
container's stdout, to the host runner (``control_chromium.serve_ledger``).
The host runs ``scripts.disposition_ledger`` on the real evidence root and
writes the answer as one JSON line on the container's stdin.

The host serves only the run's own slot ID and only record paths inside that
slot folder. A ledger exception comes back by class name; ``ControlTestsNotRun``
and ``SlotProtocolExcluded`` are raised as this module's classes of the same
name, so ``control_gate.decide`` treats them as the real ones. Any other
failure is a ``LedgerLinkError`` (the gate refuses).
"""

import json
import sys

REQUEST_KEY = "is542_ledger_request"
REPLY_KEY = "is542_ledger_reply"
OPS = ("verify_slot_disposition", "append_inventory", "slot_inventory")


class LedgerLinkError(RuntimeError):
    pass


class ControlTestsNotRun(LedgerLinkError):
    pass


class SlotProtocolExcluded(LedgerLinkError):
    pass


RAISED = {
    "ControlTestsNotRun": ControlTestsNotRun,
    "SlotProtocolExcluded": SlotProtocolExcluded,
}

_counter = [0]


def _call(op, evidence_root, slot_id, record_path=None, streams=None):
    out, inp = streams or (sys.stdout, sys.stdin)
    _counter[0] += 1
    request = {
        "id": _counter[0],
        "op": op,
        "evidence_root": str(evidence_root),
        "slot_id": slot_id,
        "record_path": None if record_path is None else str(record_path),
    }
    out.write(json.dumps({REQUEST_KEY: request}) + "\n")
    out.flush()
    line = inp.readline()
    if not line:
        raise LedgerLinkError("ledger link closed")
    try:
        reply = json.loads(line)[REPLY_KEY]
    except (ValueError, KeyError, TypeError):
        raise LedgerLinkError("ledger link reply malformed") from None
    if not isinstance(reply, dict) or reply.get("id") != request["id"]:
        raise LedgerLinkError("ledger link reply out of order")
    error = reply.get("error")
    if error:
        kind = RAISED.get(error.get("type"), LedgerLinkError)
        raise kind(f"{error.get('type')}: {error.get('message')}")
    return reply.get("result")


def verify_slot_disposition(evidence_root, slot_id):
    return _call("verify_slot_disposition", evidence_root, slot_id)


def append_inventory(evidence_root, slot_id, record_path):
    return _call("append_inventory", evidence_root, slot_id, record_path)


def slot_inventory(evidence_root, slot_id):
    return _call("slot_inventory", evidence_root, slot_id)
