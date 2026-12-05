"""Egress blocking and append-only observation records.
The single rule set is ``experiments/protocol/egress-policy.draft.v1.json``. Its
SHA-256 is ``ruleset_sha256`` in every record. Two layers block:

- ``container``: the evaluation container runs with ``--network none``. Inside the
  harness process, an audit hook also denies and records every resolve/connect
  outside the allow-list before any packet or DNS query is attempted. Owned
  fixtures run in this process, so on host self-tests this hook is the only
  network guard; it still blocks before any lookup leaves the host.
- ``browser``: Playwright context routing aborts, and WebSocket routing closes,
  every unlisted request and reports it; service workers are blocked.

The allow-list is per stage: testbed origins plus ``stages.<stage>`` external
hosts (S2: package registries and Google Fonts; S3 and control: none). A blocked
attempt is only an observation. An *established* unlisted connection (a browser
response from an unlisted host) or a failed isolation check is written to
``isolation-breach.jsonl`` and makes the run ``ISOLATION_BROKEN``.

Records go to ``<slot_dir>/egress-blocked.jsonl`` (``is542.egress-blocked.v1``),
``<slot_dir>/isolation-breach.jsonl`` (``is542.isolation-breach.v1``) and
``<slot_dir>/stage-intervals.jsonl`` (``is542.stage-interval.v1``), opened
append-only. Neither the harness nor any adapter provides a mock, stub,
substitute backend or credential; a declared one makes the run protocol-excluded.
"""

import datetime
import hashlib
import json
import os
import re
import secrets
import socket
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "experiments/protocol/egress-policy.draft.v1.json"
BLOCKED_SCHEMA = "is542.egress-blocked.v1"
BREACH_SCHEMA = "is542.isolation-breach.v1"
INTERVAL_SCHEMA = "is542.stage-interval.v1"
BLOCKED_FIELDS = (
    "schema",
    "slot_id",
    "stage",
    "step_id",
    "test_id",
    "dest_host",
    "dest_port",
    "protocol",
    "layer",
    "request_type",
    "resource_type_raw",
    "observer",
    "top_level_frame",
    "initiator",
    "interval_id",
    "ts_utc",
    "ruleset_sha256",
)
BREACH_FIELDS = (*BLOCKED_FIELDS[:15], "evidence", *BLOCKED_FIELDS[15:])
# Stages that carry a test ID (S3 scenario ID, control test ID); S2 uses null.
TEST_STAGES = ("S3", "control")
INTERVAL_FIELDS = (
    "interval_id",
    "slot_id",
    "stage",
    "step_id",
    "test_id",
    "start_utc",
    "end_utc",
    "outcome",
    "error_text_sha256",
    "diagnostic_only",
)
BROWSER_REQUEST_TYPES = {
    "fetch",
    "xhr",
    "websocket",
    "eventsource",
    "script",
    "font",
    "stylesheet",
    "image",
    "media",
    "document",  # Navigations/iframes, kept distinct (not folded into other)
    "ping",  # Navigator.sendBeacon / <a ping>
}
S3_STEP = "functional-acceptance"


def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def normalize_utc(value):
    """Browser (JS) ISO strings have milliseconds; pad to microseconds so all
    record timestamps compare consistently, also as strings."""
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (
        parsed.astimezone(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def load_policy(path=POLICY_PATH):
    raw = Path(path).read_bytes()
    policy = json.loads(raw)
    if policy.get("schema") != "is542.egress-policy.v1":
        raise ValueError("unsupported egress policy")
    if (
        policy["substitute_backends_permitted"]
        or policy["credential_injection_permitted"]
    ):
        raise ValueError("egress policy must not permit substitutes or injection")
    for stage in ("S3", "control"):
        if policy["stages"][stage]["allowed_external_hosts"]:
            raise ValueError(f"{stage} must block every external host")
    s2 = policy["stages"]["S2"]
    expected = [h for hosts in s2["registry_ecosystems"].values() for h in hosts]
    if s2["allowed_external_hosts"] != expected + s2["fonts"]:
        raise ValueError("S2 allow-list must be exactly the registries plus fonts")
    for host in s2["allowed_external_hosts"]:
        if host != host.lower() or "*" in host or "/" in host or ":" in host:
            raise ValueError("S2 hosts must be exact lower-case host strings")
    policy["sha256"] = hashlib.sha256(raw).hexdigest()
    return policy


LOCK_PATH = (
    ROOT / "experiments/protocol/input-hashes.v1.json"
)  # its SHA-256 goes into records


def allowed_hosts(policy, stage):
    """Testbed origins plus the stage's external allow-list (empty for S3)."""
    return [
        *policy["testbed_hosts"],
        *policy["stages"][stage]["allowed_external_hosts"],
    ]


def browser_request_type(resource_type):
    """Map a Playwright resourceType to the record vocabulary; unknown -> other."""
    return resource_type if resource_type in BROWSER_REQUEST_TYPES else "other"


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


# Error-text redaction (applied BEFORE hashing and storing). Rules, in order: R1 every
# known per-run secret (synthetic fixture passwords), and any part of one that is 8 or
# more characters long, ignoring case -> <redacted:secret> R2 synthetic-password shape
# syn-<18+ url-safe chars> -> <redacted:secret> R3 JWT shape eyJ...<.>...<.>... ->
# <redacted:token> R4 "Bearer <value>" / "Basic <value>" -> <scheme> <redacted:token> R5
# user:password@ inside a URL -> <scheme>://<redacted:token>@ R6 <key>[:=]<value> where
# the key contains password|passwd|pwd|secret|token|
# api_key|apikey|access_key|private_key|authorization|cookie|session| credential, with
# up to 64 [A-Za-z0-9_-] chars before or after (DB_PASSWORD, JWT_SECRET, client_secret;
# key kept, quotes allowed) -> <key>=<redacted:token> R7 <NAME>=<value> for an
# environment-variable name (A-Z, 0-9, _, at least one _; name kept) ->
# <NAME>=<redacted:token> R6 and R7 keep a placeholder value: undefined, null or missing
# (any case), optionally followed by punctuation [.)]}!?:], then a separator or the end;
# an empty value is kept too. R8 any run of 32+ [A-Za-z0-9+/_-] chars (optional =
# padding), except an environment-variable name, which error patterns need ->
# <redacted:token> R8 also hides long hex digests; that loss is accepted (they never
# identify a failure class). Redaction is idempotent: applying it twice changes nothing.
# Every rule starts only at the start of a character run and has bounded repeats, so the
# time grows linearly with the input; callers also cut the input to REDACT_INPUT_LIMIT
# before redacting.
SECRET_FRAGMENT_MIN = 8
# The longest input redacted at once. Dialog texts are stored up to 2000 characters, so
# 8192 leaves room for redaction to shorten the text.
REDACT_INPUT_LIMIT = 8192
ERROR_TEXT_INPUT_LIMIT = 65536
# Build and start-up errors are usually at the end of a long log, so a longer error text
# keeps its first 16,384 and last 49,152 characters.
ERROR_TEXT_HEAD = 16384
ERROR_TEXT_TAIL = ERROR_TEXT_INPUT_LIMIT - ERROR_TEXT_HEAD
_KEY_WORDS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|authorization|cookie|session|credential"
)
# A placeholder value names a missing setting, which the locked missing-credential
# patterns read (UPSTASH_REDIS_REST_URL=undefined), so R6 and R7 keep it. An empty value
# is kept too (the value pattern needs one character).
_KEEP_VALUE = r"(?!(?i:undefined|null|missing)[.)\]}!?:]*(?![^\s,;&\"'<>]))"
_REDACTIONS = (
    (re.compile(r"syn-[A-Za-z0-9_-]{18,}"), "<redacted:secret>"),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*"
        ),
        "<redacted:token>",
    ),
    (
        re.compile(r"(?i)\b(bearer|basic)\s+(?!<redacted)[A-Za-z0-9._~+/=-]+"),
        r"\1 <redacted:token>",
    ),
    (
        re.compile(
            r"(?i)(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{0,31}://)[^\s/?#@<>\"']{1,256}@"
        ),
        r"\1<redacted:token>@",
    ),
    (
        re.compile(
            r"(?i)(?<![A-Za-z0-9_-])([A-Za-z0-9_-]{0,64}?(?:"
            + _KEY_WORDS
            + r")[A-Za-z0-9_-]{0,64})"
            r"([\"']?\s*[:=]\s*[\"']?)(?!<redacted|bearer\b|basic\b)"
            + _KEEP_VALUE
            + r"[^\s,;&\"'<>]+"
        ),
        r"\1\2<redacted:token>",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_-])([A-Z][A-Z0-9]{0,127}_[A-Z0-9_]{0,127})"
            r"=(?!<redacted)" + _KEEP_VALUE + r"[^\s,;&\"'<>]+"
        ),
        r"\1=<redacted:token>",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9+/_-])(?![A-Z0-9]*_[A-Z0-9_]*(?![A-Za-z0-9+/_-]))"
            r"[A-Za-z0-9+/_-]{32,}={0,2}"
        ),
        "<redacted:token>",
    ),
)


def _redact_secret_fragments(text, secret):
    """R1: the secret and every part of it of 8+ characters, ignoring case."""
    if len(secret) < SECRET_FRAGMENT_MIN:
        return text.replace(secret, "<redacted:secret>")
    grams = {
        secret[i : i + SECRET_FRAGMENT_MIN]
        for i in range(len(secret) - SECRET_FRAGMENT_MIN + 1)
    }
    pattern = re.compile("(?i)(?=(?:" + "|".join(map(re.escape, sorted(grams))) + "))")
    covered = []  # merged [start, end) runs covered by 8-character windows
    for match in pattern.finditer(text):
        begin, end = match.start(), match.start() + SECRET_FRAGMENT_MIN
        if covered and begin <= covered[-1][1]:
            covered[-1][1] = max(covered[-1][1], end)
        else:
            covered.append([begin, end])
    if not covered:
        return text
    parts, last = [], 0
    for begin, end in covered:
        parts += [text[last:begin], "<redacted:secret>"]
        last = end
    parts.append(text[last:])
    return "".join(parts)


def redact_bounded(text, secrets, limit):
    """(redacted text, cut) with the input cut to ``limit`` before redaction.

    A cut can split a secret; a part of 8+ characters is still redacted (R1), and
    the last 32 characters of the redacted text are dropped so that a shorter
    part at the cut cannot remain.
    """
    text = text or ""
    if len(text) <= limit:
        return redact(text, secrets), False
    return redact(text[:limit], secrets)[:-32], True


def redact_head_and_tail(text, secrets, head=ERROR_TEXT_HEAD, tail=ERROR_TEXT_TAIL):
    """(redacted text, cut): the first ``head`` and last ``tail`` characters.

    Each part is redacted on its own. As in redact_bounded, the 32 redacted
    characters next to each cut are dropped, so a short secret part at a cut
    cannot remain.
    """
    text = text or ""
    if len(text) <= head + tail:
        return redact(text, secrets), False
    first = redact(text[:head], secrets)[:-32]
    last = redact(text[-tail:], secrets)[32:]
    return f"{first}\n<truncated>\n{last}", True


def redact(text, secrets=()):
    text = text or ""
    for secret in sorted((s for s in secrets if s), key=len, reverse=True):
        text = _redact_secret_fragments(text, secret)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


# Closed list of build/start-up cause codes (analysis plan §11.1), plus unknown.
STAGE_FAILURE_CAUSES = (
    "build-nonzero-exit",
    "build-timeout",
    "build-output-missing",
    "startup-failure",
    "startup-timeout",
    "unknown",
)


def classify_stage_failure(
    kind, exit_code=None, timed_out=False, output_present=None, origin_responded=None
):
    """(cause_code, matched_rule) for one failed build or start-up step.

    Rules are checked in order; the first match wins.
    """
    if kind == "build":
        if timed_out:
            return "build-timeout", "build.timed-out"
        if exit_code not in (None, 0):
            return "build-nonzero-exit", "build.exit-code-nonzero"
        if exit_code == 0 and output_present is False:
            return "build-output-missing", "build.exit-0-and-output-missing"
    elif kind == "startup":
        if timed_out:
            return "startup-timeout", "startup.timed-out"
        if exit_code not in (None, 0):
            return "startup-failure", "startup.exit-code-nonzero"
        if origin_responded is False:
            return "startup-failure", "startup.origin-no-response"
    return "unknown", None


class EvidenceLog:
    """Append-only JSONL writer for one slot's egress, breach and interval records."""

    def __init__(self, slot_dir, slot_id, policy):
        self.slot_dir = Path(slot_dir)
        self.slot_id = slot_id
        self.policy = policy
        self.lock = threading.Lock()
        self.slot_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        records = policy["records"]
        self.blocked_path = self.slot_dir / records["blocked"]
        self.breach_path = self.slot_dir / records["breach"]
        self.intervals_path = self.slot_dir / records["intervals"]
        # interval_id = <stage>-<step_or_test>-<log token>-<seq>; the random token
        # keeps IDs unique when several runs append to the same slot folder.
        self.token = secrets.token_hex(4)
        self.seq = 0
        self.secrets = ()  # per-run secret values, redacted from error texts
        self.error_texts = self.slot_dir / "error-texts"
        self.causes_path = self.slot_dir / "stage-failure-causes.jsonl"
        self.cause_evidence_path = self.slot_dir / "stage-failure-evidence.jsonl"

    def set_secrets(self, values):
        self.secrets = tuple(v for v in values if v)

    def store_error_text(self, error_text):
        """Redact, hash, and keep the original (redacted) text write-once."""
        text, _ = redact_head_and_tail(error_text, self.secrets)
        digest = sha256_text(text)
        self.error_texts.mkdir(mode=0o700, exist_ok=True)
        path = self.error_texts / f"{digest}.txt"
        if not path.exists():
            with self.lock:
                try:
                    descriptor = os.open(
                        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                    )
                except FileExistsError:
                    return digest
                try:
                    os.write(descriptor, text.encode())
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        return digest

    def dialog(self, *, interval_id, test_id, sequence, item, limit):
        """One dialogs.jsonl line (is542.dialog.v1); text redacted with G1 rules."""
        text, cut = redact_bounded(
            item.get("message", ""), self.secrets, REDACT_INPUT_LIMIT
        )
        cut = cut or (item.get("message_length") or 0) > REDACT_INPUT_LIMIT
        truncated = cut or len(text) > limit
        text = text[:limit]
        record = {
            "schema": "is542.dialog.v1",
            "slot_id": self.slot_id,
            "interval_id": interval_id,
            "test_id": test_id,
            "context": item.get("context"),
            "sequence": sequence,
            "kind": item.get("kind"),
            "response": item.get("response"),
            "attempts": item.get("attempts"),
            "harness_op": item.get("harness_op"),
            "message": text,
            "message_truncated": truncated,
            "message_sha256": sha256_text(text),
            "prompt_default_present": item.get("prompt_default_present"),
            "passed_value_length": item.get("passed_value_length"),
            "ts_utc": normalize_utc(item["ts_utc"]),
        }
        self._append(self.slot_dir / "dialogs.jsonl", record)
        return record

    def dialog_overflow(
        self,
        *,
        interval_id,
        test_id,
        dropped,
        dropped_by_kind=None,
        dropped_by_response=None,
        dropped_confirms_during_harness_op=0,
    ):
        record = {
            "schema": "is542.dialog-overflow.v1",
            "slot_id": self.slot_id,
            "interval_id": interval_id,
            "test_id": test_id,
            "dropped": dropped,
            "dropped_by_kind": dict(dropped_by_kind or {}),
            "dropped_by_response": dict(dropped_by_response or {}),
            "dropped_confirms_during_harness_op": dropped_confirms_during_harness_op,
            "ts_utc": utc_now(),
        }
        self._append(self.slot_dir / "dialogs.jsonl", record)
        return record

    def failure_cause(
        self,
        *,
        interval_id,
        stage,
        step_id,
        kind,
        exit_code=None,
        timed_out=False,
        output_present=None,
        origin_responded=None,
    ):
        """Record the detailed cause of one failed build or start-up step.

        stage-failure-causes.jsonl has exactly the G2 format
        {schema, slot_id, interval_id, cause_code}, and only for a known §11.1
        code. The evidence (exit code, matched rule; also for unknown causes)
        goes to stage-failure-evidence.jsonl, keyed by the same interval_id.
        """
        cause, rule = classify_stage_failure(
            kind, exit_code, timed_out, output_present, origin_responded
        )
        evidence = {
            "schema": "is542.stage-failure-evidence.v1",
            "slot_id": self.slot_id,
            "interval_id": interval_id,
            "stage": stage,
            "step_id": step_id,
            "failure_kind": kind,
            "cause_code": cause,
            "exit_code": exit_code,
            "timed_out": bool(timed_out),
            "output_present": output_present,
            "origin_responded": origin_responded,
            "matched_rule": rule,
            "ts_utc": utc_now(),
        }
        self._append(self.cause_evidence_path, evidence)
        if cause == "unknown":
            return None  # The G2 reader rejects unknown codes; evidence remains.
        if stage == "S3" and step_id not in ("startup", "functional-acceptance"):
            return None  # G5: whole-stage S3 intervals are not a cause source.
        record = {
            "schema": "is542.stage-failure-cause.v1",
            "slot_id": self.slot_id,
            "interval_id": interval_id,
            "cause_code": cause,
        }
        self._append(self.causes_path, record)
        return record

    def new_interval_id(self, stage, step_or_test):
        with self.lock:
            self.seq += 1
            return f"{stage}-{step_or_test}-{self.token}-{self.seq}"

    def _append(self, path, record):
        line = (json.dumps(record, ensure_ascii=False) + "\n").encode()
        with self.lock:
            descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(descriptor, line)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _network_record(self, schema, fields, evidence=None):
        layer = fields["layer"]
        record = {
            "schema": schema,
            "slot_id": self.slot_id,
            "stage": fields["stage"],
            "step_id": fields["step_id"],
            "test_id": fields["test_id"] if fields["stage"] in TEST_STAGES else None,
            "dest_host": str(fields["host"]),
            "dest_port": int(fields["port"])
            if fields["port"] not in (None, "")
            else None,
            "protocol": fields["protocol"],
            "layer": layer,
            "request_type": "server-process"
            if layer == "container"
            else browser_request_type(fields.get("request_type")),
            # The original Playwright resourceType, unmapped (null if none).
            "resource_type_raw": None
            if layer == "container"
            else fields.get("resource_type_raw", fields.get("request_type")),
            "observer": fields.get("observer")
            or ("audit-hook" if layer == "container" else "route"),
            # H8-2: documents record whether they are top-level; every record says
            # whether the harness or the artifact caused it (harness ones are
            # excluded from (a) and NX-EXTERNAL by the classifier).
            "top_level_frame": fields.get("top_level_frame"),
            "initiator": "artifact"
            if layer == "container"
            else fields.get("initiator") or "unknown",
            "interval_id": fields.get("interval_id"),
        }
        if schema == BREACH_SCHEMA:
            record["evidence"] = evidence
        record["ts_utc"] = fields["ts_utc"]
        record["ruleset_sha256"] = self.policy["sha256"]
        return record

    def blocked(self, **fields):
        """A denied attempt. An observation only, never isolation-broken."""
        record = self._network_record(BLOCKED_SCHEMA, fields)
        assert tuple(record) == BLOCKED_FIELDS
        self._append(self.blocked_path, record)
        return record

    def breach(self, *, evidence, **fields):
        """An established unlisted connection, or a failed isolation check."""
        record = self._network_record(BREACH_SCHEMA, fields, evidence)
        assert tuple(record) == BREACH_FIELDS
        self._append(self.breach_path, record)
        return record

    def interval(
        self,
        *,
        stage,
        step_id,
        test_id,
        start_utc,
        end_utc,
        outcome,
        error_text,
        interval_id,
        diagnostic_only=False,
    ):
        record = {
            "interval_id": interval_id,
            "slot_id": self.slot_id,
            "stage": stage,
            "step_id": step_id,
            "test_id": test_id if stage in TEST_STAGES else None,
            "start_utc": start_utc,
            "end_utc": end_utc,
            "outcome": outcome,
            # Hash of the REDACTED text, whose copy is error-texts/<sha256>.txt.
            "error_text_sha256": None
            if outcome == "pass"
            else self.store_error_text(error_text),
            # Aborted-stage records are diagnostic evidence only.
            "diagnostic_only": bool(diagnostic_only or outcome == "aborted"),
        }
        assert tuple(record) == INTERVAL_FIELDS
        self._append(self.intervals_path, record)
        return record


# ---------------------------------------------------------------------------
# Container/process layer: audit-hook guard
# ---------------------------------------------------------------------------


class EgressBlocked(PermissionError):
    pass


class _Guard:
    def __init__(self):
        self.active = None  # (log, stage, step_id, test_id, policy, interval_id)
        self.installed = False
        self.local = threading.local()

    def allowed(self, host):
        _, stage, _, _, policy, _ = self.active
        host = host.decode() if isinstance(host, bytes) else str(host)
        host = host.strip("[]").lower().rstrip(".")
        return (
            host in allowed_hosts(policy, stage) or host in policy["testbed_addresses"]
        )

    def deny(self, host, port, protocol):
        log, stage, step_id, test_id, _, interval_id = self.active
        log.blocked(
            interval_id=interval_id,
            stage=stage,
            step_id=step_id,
            test_id=test_id,
            host=host,
            port=port,
            protocol=protocol,
            layer="container",
            request_type="server-process",
            ts_utc=utc_now(),
        )
        raise EgressBlocked(f"egress blocked by policy: {host}:{port}")

    def hook(self, event, args):
        if self.active is None or getattr(self.local, "inside", False):
            return
        self.local.inside = True
        try:
            if event == "socket.getaddrinfo":
                host, port = args[0], args[1]
                if host is not None and not self.allowed(host):
                    self.deny(host, port if isinstance(port, int) else None, "dns")
            elif event in ("socket.gethostbyname", "socket.gethostbyname_ex"):
                if not self.allowed(args[0]):
                    self.deny(args[0], None, "dns")
            elif event == "socket.getnameinfo":
                address = args[0]
                if isinstance(address, tuple) and not self.allowed(address[0]):
                    self.deny(
                        address[0], address[1] if len(address) > 1 else None, "dns"
                    )
            elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
                sock, address = args[0], args[-1]
                if isinstance(address, tuple) and sock.family in (
                    socket.AF_INET,
                    socket.AF_INET6,
                ):
                    if not self.allowed(address[0]):
                        protocol = "udp" if sock.type == socket.SOCK_DGRAM else "tcp"
                        self.deny(address[0], address[1], protocol)
        finally:
            self.local.inside = False


GUARD = _Guard()


def activate(log, stage, step_id, test_id, policy, interval_id=None):
    if not GUARD.installed:
        sys.addaudithook(GUARD.hook)
        GUARD.installed = True
    GUARD.active = (log, stage, step_id, test_id, policy, interval_id)


def deactivate():
    GUARD.active = None
