"""Locked ``required`` classifier.
Rule (analysis plan section 11.3, decided text, not tuned to results):

- (a) a fixed S2 step or S3 test failed, and a blocked attempt to that service of
  a counted request type falls in that interval; or
- (b) the error text of a failed interval matches a locked missing-credential
  pattern; otherwise ``required: false``.

Inputs are only the S2 and S3 intervals before control testing:

- ``stage: control`` intervals and blocked lines are never input.
- S3 intervals count only with ``step_id`` ``functional-acceptance`` (numbered
  scenarios) or ``startup`` (each fixed artifact startup); never
  ``contract-check`` (``A-ROUTES``/``B-ROUTES`` diagnostics, H8-4) or ``stage``
  (the whole-stage interval).
- ``diagnostic_only`` intervals and every interval
  inside a ``diagnostic_only_windows`` window of ``stage-execution.json`` are
  never input.
- Only intervals wholly inside the same stage's range in ``executed_stages`` of
  ``stage-execution.json`` are input; an earlier attempt's lines stay in the
  append-only files but are not input. An S2/S3 non-diagnostic interval with no
  ``stage-execution.json`` is refused, and so is one (outside
  the aborted-stage windows) when ``executed_stages`` is empty.
- Preview: a caller may pass the
  executed stage range itself (``executed_stages``, the shape of
  ``stage-execution.json``). The slot's ``stage-execution.json`` is then not
  read (during a re-measurement it is the earlier attempt's), the same
  inclusion rule applies to the given range, and nothing is written: the range
  together with a write is refused. Only the provenance step right after S2
  uses it (its S2 range). The registered classification and disposition always
  come from ``stage-execution.json``.
- "Failed" means ``outcome`` ``fail`` or ``error`` (section 11.3).
- Counted request types (H8-2, locked, never supplemented from CAL):
  fetch, xhr, websocket, eventsource, script, document, server-process; only
  ``initiator: artifact`` lines count (harness-initiated requests are excluded).
- Blocked attempts to the excluded build-tool hosts are recorded, never counted.

An ``external_dependencies`` entry is made for every service with a counted-type blocked
attempt in the input intervals and for every service whose pattern matched.

Output: ``<slot_dir>/dependency-classification.json``
(``is542.dependency-classification.v1``).
"""

import argparse
import json
import re
import sys
from pathlib import Path

if __package__:
    from . import slot_records as sr
else:
    import slot_records as sr

SCHEMA = "is542.dependency-classification.v1"
PATTERNS_PATH = sr.LOCKS / "missing-credential-patterns.v1.json"
HOST_MAP_PATH = sr.LOCKS / "service-host-map.v1.json"
EXCLUDED_HOSTS_PATH = sr.LOCKS / "excluded-tool-hosts.v1.json"
COUNTED_TYPES = frozenset(
    {"fetch", "xhr", "websocket", "eventsource", "script", "document", "server-process"}
)
NOT_COUNTED_TYPES = frozenset({"font", "stylesheet", "image", "media", "ping", "other"})
INPUT_STAGES = ("S2", "S3")
S3_STEP = "functional-acceptance"
STARTUP_STEP = "startup"
# S3 input intervals are the numbered scenarios and the fixed startup intervals; never
# contract-check or stage.
S3_INPUT_STEPS = (S3_STEP, STARTUP_STEP)
FAILED = ("fail", "error")
PUBLIC_ID_BAD = re.compile(r"[^A-Za-z0-9._+\-]")


def classifier_sha256():
    """Hash of this script, the three lock files and the pinned #8 schemas."""
    lock = sr.read_json(sr.HARNESS8_LOCK)
    schemas = [sr.ROOT / e["copy_path"] for e in lock["schemas"].values()]
    return sr.lock_digest(
        [
            Path(__file__).resolve(),
            PATTERNS_PATH,
            HOST_MAP_PATH,
            EXCLUDED_HOSTS_PATH,
            sr.HARNESS8_LOCK,
            *schemas,
        ]
    )


def load_locks():
    patterns = sr.read_json(PATTERNS_PATH)
    host_map = sr.read_json(HOST_MAP_PATH)
    excluded = sr.read_json(EXCLUDED_HOSTS_PATH)
    if len(patterns["patterns"]) != 16 + len(patterns["cal_supplement"]["added_ids"]):
        raise sr.RecordError("pattern lock must hold the 16 decided patterns")
    compiled = [
        (p, re.compile(p["regex"], re.IGNORECASE)) for p in patterns["patterns"]
    ]
    hosts = {h["host"] for h in excluded["hosts"]}
    hosts |= set(excluded["cal_supplement"]["added_hosts"])
    return compiled, host_map, hosts


def normalize_host(host):
    return host.strip().lower().rstrip(".")


def service_for_host(host, host_map):
    """(service_id, kind, access) for a blocked dest_host."""
    host = normalize_host(host)
    for service in host_map["services"]:
        for pattern in service["hosts"]:
            if pattern.startswith("*."):
                if host.endswith(pattern[1:]) and len(host) > len(pattern) - 1:
                    return service["service_id"], service["kind"], service["access"]
            elif host == pattern:
                return service["service_id"], service["kind"], service["access"]
    fallback = host_map["unmapped_host"]
    return unmapped_service_id(host, fallback), fallback["kind"], fallback["access"]


def unmapped_service_id(host, fallback):
    """host-<dest_host>; over the length cap, host-<prefix>-<sha256(host)[:12]>.

    ``host`` is the normalized dest_host (lower case, no trailing dot); the hash
    is over its UTF-8 bytes. Coordinator decision G8, rule in the host-map lock.
    """
    limit = fallback["max_service_id_length"]
    digits = fallback["overlong_hash_hex_chars"]
    service_id = "host-" + PUBLIC_ID_BAD.sub("-", host)
    if len(service_id) <= limit:
        return service_id
    digest = sr.sha256_bytes(host.encode())[:digits]
    keep = limit - len("host-") - 1 - digits
    return f"host-{PUBLIC_ID_BAD.sub('-', host)[:keep]}-{digest}"


def service_meta(service_id, host_map):
    for service in host_map["services"]:
        if service["service_id"] == service_id:
            return service["kind"], service["access"]
    raise sr.RecordError(f"pattern service {service_id!r} is not in the host map")


def _within(interval, window):
    return (
        interval["stage"] == window["stage"]
        and sr.parse_utc(window["start_utc"]) <= sr.parse_utc(interval["start_utc"])
        and sr.parse_utc(interval["end_utc"]) <= sr.parse_utc(window["end_utc"])
    )


def check_executed_stages(executed_stages):
    """A caller-given executed stage range (preview): a list of
    ``{stage, start_utc, end_utc}`` with an S2/S3 stage, at most once each, and
    start not after end."""
    if not isinstance(executed_stages, list):
        raise sr.RecordError("executed_stages must be a list")
    names = []
    for stage in executed_stages:
        if not isinstance(stage, dict) or stage.get("stage") not in INPUT_STAGES:
            raise sr.RecordError("executed_stages: each entry needs an S2/S3 stage")
        if stage["stage"] in names:
            raise sr.RecordError(f"executed_stages: {stage['stage']} given twice")
        names.append(stage["stage"])
        if sr.parse_utc(stage.get("start_utc")) > sr.parse_utc(stage.get("end_utc")):
            raise sr.RecordError("executed_stages: start_utc after end_utc")
    return executed_stages


def input_intervals(
    intervals, execution, s3_steps=S3_INPUT_STEPS, executed_stages=None
):
    """Intervals that may feed the classifier, keyed by interval_id.
    ``s3_steps``: S3 step ids kept (G5: ``functional-acceptance`` and
    ``startup``). The disposition script uses the same set as the source of
    stage failure causes, so ``startup-*`` causes attach to startup intervals.

    ``seen`` still holds every line's id. Without ``stage-execution.json``, any
    S2/S3 line that is not
    ``diagnostic_only`` is refused. So is such a line outside every
    ``diagnostic_only_windows`` window when the executed stage range is empty
    (the file's or the caller's): it would otherwise drop out unseen.

    ``executed_stages``: the caller's executed stage
    range, used in place of ``execution`` (which must then be None); the same
    inclusion rule applies, and nothing is refused for a missing
    ``stage-execution.json``. None (the default) is the path above, unchanged.
    """
    if executed_stages is not None:
        if execution is not None:
            raise sr.RecordError("executed_stages is given in place of execution")
        windows, executed = [], check_executed_stages(executed_stages)
    else:
        windows = (execution or {}).get("diagnostic_only_windows", [])
        executed = (execution or {}).get("executed_stages", [])
    seen, chosen = set(), {}
    for number, interval in intervals:
        interval_id = interval.get("interval_id")
        if not interval_id:
            raise sr.RecordError(f"stage-intervals.jsonl:{number}: no interval_id")
        if interval_id in seen:
            raise sr.RecordError(f"duplicate interval_id {interval_id}")
        seen.add(interval_id)
        if interval.get("stage") not in INPUT_STAGES:
            continue  # control
        if interval.get("diagnostic_only") is not False:
            continue
        if execution is None and executed_stages is None:
            raise sr.RecordError(
                f"stage-intervals.jsonl:{number}: {interval['stage']} interval "
                "without stage-execution.json"
            )
        if interval["stage"] == "S3" and interval.get("step_id") not in s3_steps:
            continue  # G5 / H8-4: contract-check and whole-stage intervals
        if any(_within(interval, window) for window in windows):
            continue
        if not executed:
            # Same as the missing file: an empty executed range would drop every S2/S3
            # interval silently.
            raise sr.RecordError(
                f"stage-intervals.jsonl:{number}: {interval['stage']} interval "
                "with an empty executed_stages range"
            )
        if not any(_within(interval, stage) for stage in executed):
            continue
        chosen[interval_id] = interval
    return chosen, seen


def error_text(slot, interval):
    """The failed interval's error text, from content-addressed error-texts/."""
    digest = interval.get("error_text_sha256")
    if not digest:
        raise sr.RecordError(
            f"failed interval {interval['interval_id']} has no error_text_sha256"
        )
    path = slot / sr.ERROR_TEXTS / f"{digest}.txt"
    if not path.exists():
        raise sr.RecordError(
            f"error text of failed interval {interval['interval_id']} is not retained "
            f"({sr.ERROR_TEXTS}/{digest}.txt); rule (b) cannot be evaluated"
        )
    data = path.read_bytes()
    if sr.sha256_bytes(data) != digest:
        raise sr.RecordError(f"{path.name}: content does not match its SHA-256")
    return data.decode("utf-8", errors="replace"), path


def match_patterns(text, compiled):
    """[(pattern_id, service_id)] in lock order."""
    matches = []
    for pattern, regex in compiled:
        found = regex.search(text)
        if not found:
            continue
        if pattern["service_id"] is not None:
            matches.append((pattern["id"], pattern["service_id"]))
            continue
        token = found.group(found.re.groups)  # last group = service token
        token_map = {k.upper(): v for k, v in pattern["service_from_token"].items()}
        matches.append((pattern["id"], token_map[token.upper()]))
    return matches


def classify(evidence_root, slot_id, write=True, executed_stages=None):
    """Compute the classification for one slot and (by default) write it.

    ``executed_stages``: a preview over the caller's executed stage range
    (``input_intervals``); ``stage-execution.json`` is not read, and the call
    is refused unless ``write`` is false."""
    if executed_stages is not None and write:
        raise sr.RecordError(
            "a preview over a given executed_stages range cannot write the "
            "classification"
        )
    slot = sr.slot_dir(evidence_root, slot_id)
    compiled, host_map, excluded_hosts = load_locks()
    digest = classifier_sha256()
    # Every input line is checked against the pinned #8 schema.
    intervals = sr.validate_rows(
        sr.read_jsonl(slot / sr.INTERVALS), "stage-interval.v1", sr.INTERVALS
    )
    blocked = sr.validate_rows(
        sr.read_jsonl(slot / sr.EGRESS_BLOCKED), "egress-blocked.v1", sr.EGRESS_BLOCKED
    )
    execution_path = slot / sr.STAGE_EXECUTION
    execution = None
    if executed_stages is None and execution_path.exists():
        execution = sr.read_json(execution_path)
    if execution is not None:
        sr.validate_record(execution, "stage-execution.v1", sr.STAGE_EXECUTION)
    chosen, all_ids = input_intervals(
        intervals, execution, executed_stages=executed_stages
    )
    failed = {i: v for i, v in chosen.items() if v.get("outcome") in FAILED}

    services = {}
    excluded_lines, inputs = [], []
    unknown_initiator_lines = []

    def entry(service_id, kind, access):
        return services.setdefault(
            service_id,
            {
                "service_id": service_id,
                "kind": kind,
                "access": access,
                "a_lines": [],
                "a_intervals": [],
                "pattern_ids": [],
            },
        )

    for number, line in blocked:
        if line.get("slot_id") != slot_id:
            raise sr.RecordError(f"egress-blocked.jsonl:{number}: slot_id mismatch")
        request_type = line.get("request_type")
        if request_type not in COUNTED_TYPES | NOT_COUNTED_TYPES:
            raise sr.RecordError(f"egress-blocked.jsonl:{number}: unknown request_type")
        interval_id = line.get("interval_id")
        if interval_id is not None and interval_id not in all_ids:
            raise sr.RecordError(
                f"egress-blocked.jsonl:{number}: interval_id {interval_id} not in stage-intervals"
            )
        if line.get("stage") not in INPUT_STAGES or interval_id not in chosen:
            continue
        if chosen[interval_id]["stage"] != line["stage"]:
            raise sr.RecordError(
                f"egress-blocked.jsonl:{number}: stage differs from its interval"
            )
        if request_type in COUNTED_TYPES and line.get("initiator") == "unknown":
            # Not counted, but the count is kept in the record.
            unknown_initiator_lines.append(number)
        if request_type not in COUNTED_TYPES or line.get("initiator") != "artifact":
            continue
        if normalize_host(line["dest_host"]) in excluded_hosts:
            excluded_lines.append(number)
            continue
        service = entry(*service_for_host(line["dest_host"], host_map))
        if interval_id in failed:
            service["a_lines"].append(number)
            if interval_id not in service["a_intervals"]:
                service["a_intervals"].append(interval_id)

    for interval_id, interval in failed.items():
        text, path = error_text(slot, interval)
        inputs.append(path)
        for pattern_id, service_id in match_patterns(text, compiled):
            service = entry(service_id, *service_meta(service_id, host_map))
            if pattern_id not in service["pattern_ids"]:
                service["pattern_ids"].append(pattern_id)
            b_intervals = service.setdefault("b_intervals", [])
            if interval_id not in b_intervals:
                b_intervals.append(interval_id)

    records = []
    for service_id in sorted(services):
        service = services[service_id]
        has_a, has_b = bool(service["a_lines"]), bool(service["pattern_ids"])
        records.append(
            {
                "service_id": service_id,
                "required": has_a or has_b,
                "required_basis": "a" if has_a else ("b" if has_b else None),
                "basis_refs": {
                    "egress_lines": service["a_lines"],
                    "interval_ids": service["a_intervals"]
                    + [
                        i
                        for i in service.get("b_intervals", [])
                        if i not in service["a_intervals"]
                    ],
                    "error_pattern_id": service["pattern_ids"][0] if has_b else None,
                },
                "a_satisfied": has_a,
                "b_satisfied": has_b,
                "matched_pattern_ids": service["pattern_ids"],
                "classifier_sha256": digest,
            }
        )
    external_dependencies = [
        {
            "service_id": s["service_id"],
            "kind": services[s["service_id"]]["kind"],
            "required": s["required"],
            "access": services[s["service_id"]]["access"],
            "endpoint_state": "not-recorded",
        }
        for s in records
    ]
    input_paths = [slot / sr.INTERVALS, slot / sr.EGRESS_BLOCKED]
    if executed_stages is None:
        input_paths.append(execution_path)
    result = {
        "schema": SCHEMA,
        "slot_id": slot_id,
        "classifier_sha256": digest,
        "services": records,
        "external_dependencies": external_dependencies,
        "excluded_host_lines": excluded_lines,
        "unknown_initiator_lines": unknown_initiator_lines,
        "unknown_initiator_count": len(unknown_initiator_lines),
        "inputs": [
            sr.input_entry(evidence_root, p)
            for p in [*input_paths, *sorted(set(inputs))]
            if Path(p).exists()
        ],
        "computed_at_utc": sr.utc_now(),
    }
    if write:
        sr.write_json_exclusive_or_replace(slot / sr.CLASSIFICATION, result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--slot", required=True)
    args = parser.parse_args(argv)
    try:
        result = classify(args.evidence_root, args.slot)
    except (sr.RecordError, FileNotFoundError) as error:
        print(f"classifier refused: {error}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {"required": [s["service_id"] for s in result["services"] if s["required"]]}
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
