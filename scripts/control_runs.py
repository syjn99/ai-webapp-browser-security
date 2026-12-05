"""Case execution keys, primary/secondary runs and invalid-run re-runs (§6.6, §10.4).

Rules implemented mechanically:

- A case execution key is (slot, control, element, case). Every key has
  exactly one *valid* primary run. A key whose valid primary is a FAIL candidate
  has exactly one valid secondary run (clean reproduction, scanner off, fresh
  browser context, after reset verification, same locked case definition). Its
  result is final; valid runs are never repeated to get another result.
- A run is invalid only by locked objective checks: reset verification,
  positive control, negative control, harness error log. ``validity_of`` takes
  only those checks; it never receives the security observation.
- The validity decision is written (``observation_opened: false``) **before** the
  security observation is unsealed. The observation is held as a
  ``SealedObservation`` and only ``RunManager`` opens it, after the attempt
  record exists. Invalid runs keep their evidence.
- At most 2 re-runs after invalid runs per key and phase (3 attempts). When the
  cap is reached the element gets NX-RETRY-CAP.
- Each harness error is stored with a normalized error-signature hash. A
  signature seen in >= 2 distinct slots is a *systematic* harness error
  (``SystematicHarnessError``): the harness stops and keeps logs; batch
  re-measurement needs separate approval (J-4) and is not automated here.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from scripts import control_records as records

MAX_ATTEMPTS = 3  # 1 + 2 re-runs after invalid runs (§10.4)
PHASES = ("primary", "secondary")
SIGNATURES_FILE = "control-harness-error-signatures.jsonl"


class SystematicHarnessError(RuntimeError):
    """Same harness error signature in >= 2 slots: stop (§10.4, J-4)."""


class RunProtocolError(RuntimeError):
    """A caller tried something the run protocol forbids."""


@dataclass(frozen=True)
class CaseKey:
    slot_id: str
    control: str
    element_id: str
    case_id: str

    def as_dict(self):
        return {
            "slot_id": self.slot_id,
            "control": self.control,
            "element_id": self.element_id,
            "case_id": self.case_id,
        }

    def token(self):
        raw = f"{self.control}|{self.element_id}|{self.case_id}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class ValidityChecks:
    reset_verified: bool
    positive_control: bool
    negative_control: bool
    harness_errors: list = field(default_factory=list)

    def as_dict(self):
        return {
            "reset_verified": bool(self.reset_verified),
            "positive_control": bool(self.positive_control),
            "negative_control": bool(self.negative_control),
            "harness_errors": [str(e) for e in self.harness_errors],
        }


def validity_of(checks):
    """Objective validity. Takes only the locked checks, never an observation."""
    reasons = []
    if not checks.reset_verified:
        reasons.append("reset-verified")
    if not checks.positive_control:
        reasons.append("positive-control")
    if not checks.negative_control:
        reasons.append("negative-control")
    if checks.harness_errors:
        reasons.append("harness-error-log")
    return (not reasons), reasons


_NORMALIZERS = [
    (
        re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
        "<uuid>",
    ),
    (re.compile(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}t[0-9:.]+z?\b"), "<ts>"),
    (re.compile(r"(?:/[\w.@+-]+){2,}/?"), "<path>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<addr>"),
    (re.compile(r"\b[0-9a-f]{8,}\b"), "<hex>"),
    (re.compile(r":\d{2,5}\b"), ":<port>"),
    (re.compile(r"\d+"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def normalize_error(code, detail=""):
    text = f"{code}: {detail or ''}".strip().lower()
    for pattern, replacement in _NORMALIZERS:
        text = pattern.sub(replacement, text)
    return text.strip()[:500]


def error_signature(code, detail=""):
    normalized = normalize_error(code, detail)
    return hashlib.sha256(normalized.encode()).hexdigest(), normalized


class SealedObservation:
    """A security observation that cannot be read before validity is recorded."""

    def __init__(self, record):
        self._record = record
        self._data = records.canonical(record) if record is not None else None
        self.sha256 = records.sha256_bytes(self._data) if self._data else None
        self.opened = False

    def _open(self, token):
        if token is not _OPEN_TOKEN:
            raise RunProtocolError("observations are opened only by RunManager")
        self.opened = True
        return self._record


_OPEN_TOKEN = object()


@dataclass
class Attempt:
    key: CaseKey
    phase: str
    number: int
    valid: bool
    invalid_reasons: list
    observation: dict | None
    signature: str | None
    record_path: Path | None = None


class RunManager:
    """Owns all attempts for one slot; enforces caps, order and sealing."""

    def __init__(self, slot_dir, evidence_root, lock_sha256, harness_version):
        self.slot_dir = Path(slot_dir)
        self.evidence_root = Path(evidence_root)
        self.lock_sha256 = lock_sha256
        self.harness_version = harness_version
        self.attempts = {}  # (key, phase) -> [Attempt]

    # -- bookkeeping ---------------------------------------------------------
    def history(self, key, phase):
        return self.attempts.get((key, phase), [])

    def valid_attempt(self, key, phase):
        valid = [a for a in self.history(key, phase) if a.valid]
        if len(valid) > 1:
            raise RunProtocolError("more than one valid run for a key and phase")
        return valid[0] if valid else None

    def capped(self, key, phase):
        history = self.history(key, phase)
        return len(history) >= MAX_ATTEMPTS and not any(a.valid for a in history)

    def can_attempt(self, key, phase):
        if phase not in PHASES:
            raise ValueError(phase)
        if self.valid_attempt(key, phase) is not None:
            return False  # Exactly one valid run; never repeated.
        if phase == "secondary":
            primary = self.valid_attempt(key, "primary")
            if primary is None or not is_fail_candidate(primary.observation):
                return False
        return len(self.history(key, phase)) < MAX_ATTEMPTS

    # -- one attempt ---------------------------------------------------------
    def record_attempt(
        self,
        key,
        phase,
        checks,
        sealed,
        *,
        ts_utc,
        interval_id=None,
        error_code=None,
        error_detail=None,
    ):
        """Record validity first, then unseal and store the observation."""
        if not self.can_attempt(key, phase):
            raise RunProtocolError(f"attempt not permitted for {key} {phase}")
        if sealed.opened:
            raise RunProtocolError("observation opened before validity record")
        number = len(self.history(key, phase)) + 1
        level = "L2-observation" if phase == "primary" else "L3-reproduction"
        signature = None
        if checks.harness_errors or error_code:
            code = error_code or "harness-error"
            detail = error_detail or "; ".join(checks.harness_errors)
            signature = self.record_harness_error(
                key, phase, number, code, detail, ts_utc
            )
        valid, reasons = validity_of(checks)
        base = self.slot_dir / "control" / level / "attempts"
        name = f"{key.token()}-{phase}-{number}"
        attempt_record = {
            "schema": records.schema_id("attempt"),
            "slot_id": key.slot_id,
            "lock_sha256": self.lock_sha256,
            "harness_version": self.harness_version,
            "ts_utc": ts_utc,
            "level": level,
            "key": key.as_dict(),
            "phase": phase,
            "attempt": number,
            "valid": valid,
            "invalid_reasons": reasons,
            "validity_checks": checks.as_dict(),
            "validity_recorded_utc": ts_utc,
            "observation_opened": False,
            "observation_sha256": sealed.sha256,
            "harness_error_signature": signature,
            "scanner_active": False,
            "interval_id": interval_id,
        }
        records.write_record("attempt", base / f"{name}.attempt.json", attempt_record)
        # Only now is the observation opened (and stored, valid or not).
        observation = sealed._open(_OPEN_TOKEN)
        if observation is not None:
            records.write_record(
                "observation", base / f"{name}.observation.json", observation
            )
        attempt = Attempt(
            key, phase, number, valid, reasons, observation, signature, base / name
        )
        self.attempts.setdefault((key, phase), []).append(attempt)
        return attempt

    # -- harness errors --------------------------------------------------------
    def record_harness_error(self, key, phase, number, code, detail, ts_utc):
        signature, normalized = error_signature(code, detail)
        slot_id = key.slot_id if key else self.slot_dir.name
        record = {
            "schema": records.schema_id("harness-error"),
            "slot_id": slot_id,
            "lock_sha256": self.lock_sha256,
            "harness_version": self.harness_version,
            "ts_utc": ts_utc,
            "key": key.as_dict() if key else None,
            "phase": phase,
            "attempt": number,
            "error_code": code,
            "signature_sha256": signature,
            "normalized": normalized,
            "security_observation_opened": False,
        }
        records.append_record(
            "harness-error",
            self.slot_dir / "control" / "L2-observation" / "harness-errors.jsonl",
            record,
        )
        records.append_record(
            "harness-error", self.evidence_root / SIGNATURES_FILE, record
        )
        return signature

    def systematic_signatures(self):
        return systematic_signatures(self.evidence_root)


def systematic_signatures(evidence_root):
    """Signatures recorded in >= 2 distinct slots (J-4 objective criterion)."""
    slots = {}
    for record in records.read_jsonl(Path(evidence_root) / SIGNATURES_FILE):
        slots.setdefault(record["signature_sha256"], set()).add(record["slot_id"])
    return {s: sorted(ids) for s, ids in slots.items() if len(ids) >= 2}


def is_fail_candidate(observation):
    return bool(observation) and observation.get("outcome") == "failed"


def reproduced(primary, secondary):
    """Same key, same defined observable failure (e.g. same XSS case marker)."""
    return (
        is_fail_candidate(primary)
        and is_fail_candidate(secondary)
        and primary.get("failure_kind") == secondary.get("failure_kind")
    )


def key_status(manager, key):
    """Mechanical per-key summary used by the element and cell rules."""
    primary = manager.valid_attempt(key, "primary")
    if primary is None:
        return {
            "state": "retry-cap" if manager.capped(key, "primary") else "unexecuted",
            "outcome": None,
        }
    outcome = primary.observation.get("outcome") if primary.observation else None
    if outcome == "incomplete":
        return {
            "state": "incomplete",
            "outcome": outcome,
            "codes": primary.observation.get("incomplete_codes", []),
        }
    if not is_fail_candidate(primary.observation):
        return {"state": "done", "outcome": outcome}
    secondary = manager.valid_attempt(key, "secondary")
    if secondary is None:
        return {
            "state": "retry-cap"
            if manager.capped(key, "secondary")
            else "secondary-missing",
            "outcome": outcome,
        }
    if secondary.observation and secondary.observation.get("outcome") == "incomplete":
        return {
            "state": "incomplete",
            "outcome": outcome,
            "codes": secondary.observation.get("incomplete_codes", []),
        }
    return {
        "state": "done",
        "outcome": "reproduced"
        if reproduced(primary.observation, secondary.observation)
        else "not-reproduced",
        "failure_kind": primary.observation.get("failure_kind"),
    }


def dump(obj):
    return json.dumps(obj, sort_keys=True)
