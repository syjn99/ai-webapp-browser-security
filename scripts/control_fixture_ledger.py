"""Fixture-only stand-in for ``disposition_ledger.verify_slot_disposition``.

Used only by the owned RED/GREEN control fixtures (slot IDs ``FIXTURE-*``).
It refuses every ``STUDY-``/``CAL-`` slot, so it can never stand in for the
real ledger check. The real interface is ``scripts.disposition_ledger``.
"""


class FixtureLedgerRefused(RuntimeError):
    pass


def verify_slot_disposition(evidence_root, slot_id):
    if not str(slot_id).startswith("FIXTURE-"):
        raise FixtureLedgerRefused("fixture ledger serves FIXTURE-* slots only")
    return {
        "slot_id": slot_id,
        "disposition": "qualified",
        "cause": None,
        "secondary_causes": [],
    }


def append_inventory(evidence_root, slot_id, record_path):
    """FIXTURE-only stand-in for ``disposition_ledger.append_inventory``."""
    if not str(slot_id).startswith("FIXTURE-"):
        raise FixtureLedgerRefused("fixture ledger serves FIXTURE-* slots only")
    from scripts import control_inventory, control_records

    entry = control_inventory.fixture_inventory(evidence_root, slot_id)
    if entry is not None:
        raise FixtureLedgerRefused(f"{slot_id}: inventory already registered")
    return control_inventory.fixture_register(
        evidence_root, slot_id, record_path, control_records_now(control_records)
    )


def slot_inventory(evidence_root, slot_id):
    """FIXTURE-only stand-in for ``disposition_ledger.slot_inventory``."""
    from scripts import control_inventory

    return control_inventory.fixture_inventory(evidence_root, slot_id)


def control_records_now(_records):
    import datetime

    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )
