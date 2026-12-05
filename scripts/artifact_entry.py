"""Verified artifact entry for the security stages (control tests and ZAP).
Both security tools call:func:`verify_artifact_entry` before any action on a generated
slot and refuse the slot (``EntryRefused`` with a reason code) when a check fails.
Nothing here writes to the slot folder except:func:`retain_build_tree`, which the
artifact adapter calls once at the end of a passing S2 stage.

Checks, in this order:

1. Runner entry rules on ``run.json`` (``functional_entry.decide`` and
   ``snapshot_reasons``, without writing ``harness-entry.jsonl``) and
   ``claim.json`` (``artifact_adapter.check_claim``).
2. SHA-256 of ``source.tar`` equals ``provenance.json``'s
   ``source_snapshot_sha256``.
3. The disposition record matches the slot's latest valid ledger line
   (``disposition_ledger.verify_slot_disposition``); a slot whose disposition
   says no control tests is refused.
4. The S2 build tree: the last line of ``build-tree.jsonl`` names a retained
   copy of the tree as S2 left it (before S3 ran). Its tree hash
   (``generate_slot`` deterministic tar) must equal the recorded one. The tree
   is never rebuilt.
5. The adapter record (last ``artifact-adapter.jsonl`` line with an S3 block)
   gives the commands (start, reset, app root) and the S3 starts; the rules
   hash it names must equal the current command rules.

The victim origin is fixed for both tools: ``https://victim.test:8443``
(ZAP scope file). :func:`run_pki` makes the per-run local CA and the one leaf
for ``victim.test`` and ``attacker.test``; the CA key is deleted right after
signing and never enters a container.
"""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

VICTIM_HOST = "victim.test"
VICTIM_PORT = 8443
VICTIM_ORIGIN = f"https://{VICTIM_HOST}:{VICTIM_PORT}"
BUILD_TREE_NAME = "build-tree.jsonl"
BUILD_TREE_SCHEMA = "is542.build-tree.v1"
BUILDS_DIR = ".local/testbed/artifact-builds"
SLOTS_DIR = "experiments/artifacts"
LEDGER_MODULE = "scripts.disposition_ledger"


class EntryRefused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = str(detail)[:300]


class _HashWriter:
    def __init__(self):
        self.digest = hashlib.sha256()
        self.size = 0

    def write(self, data):
        self.digest.update(data)
        self.size += len(data)
        return len(data)

    def tell(self):
        return self.size


def tree_sha256(root):
    """``generate_slot.tree_sha256`` without holding the tar in memory."""
    from scripts import generate_slot as runner

    writer = _HashWriter()
    runner.write_deterministic_tar(Path(root), writer)
    return writer.digest.hexdigest()


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evidence_root_for(output_root):
    """``<evidence_root>/experiments/artifacts`` -> evidence root (else ROOT)."""
    output_root = Path(output_root).resolve()
    if output_root.name == "artifacts" and output_root.parent.name == "experiments":
        return output_root.parent.parent
    return ROOT


def _utc_now():
    from scripts import functional_egress as egress

    return egress.utc_now()


def _append_line(path, record):
    line = (json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(descriptor, line)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def retain_build_tree(slot_dir, slot_id, tree, evidence_root, token):
    """Keep the S2 build tree as S2 left it and record its tree hash.

    Copies ``tree`` (links kept, never followed) to
    ``<evidence_root>/.local/testbed/artifact-builds/<slot_id>-<token>/tree``
    and appends one line to ``<slot_dir>/build-tree.jsonl``. A failure is
    recorded as ``status: missing`` (the security stages then refuse the slot)
    and never changes the S2 result."""
    evidence_root = Path(evidence_root).resolve()
    target = evidence_root / BUILDS_DIR / f"{slot_id}-{token}" / "tree"
    record = {
        "schema": BUILD_TREE_SCHEMA,
        "slot_id": slot_id,
        "status": "valid",
        "reason": None,
        "retained_path": str(target.relative_to(evidence_root)),
        "tree_sha256": None,
        "ts_utc": _utc_now(),
    }
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=False)
        shutil.copytree(tree, target, symlinks=True)
        record["tree_sha256"] = tree_sha256(target)
        if tree_sha256(tree) != record["tree_sha256"]:
            raise RuntimeError("retained copy differs from the S2 tree")
    except Exception as error:
        record["status"] = "missing"
        record["reason"] = f"{type(error).__name__}: {error}"[:300]
    _append_line(Path(slot_dir) / BUILD_TREE_NAME, record)
    return record


def read_build_tree(slot_dir):
    path = Path(slot_dir) / BUILD_TREE_NAME
    if not path.is_file() or path.is_symlink():
        return None
    lines = [line for line in path.read_text().splitlines() if line.strip()]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except ValueError:
        return None


def _last_adapter_record(slot_dir):
    from scripts.artifact_adapter import ADAPTER_NAME, ADAPTER_SCHEMA

    path = Path(slot_dir) / ADAPTER_NAME
    if not path.is_file() or path.is_symlink():
        return None
    found = None
    for line in path.read_text().splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("schema") == ADAPTER_SCHEMA and record.get("s3"):
            found = record
    return found


def lock_hashes():
    from scripts import control_lock
    from scripts import functional_egress as egress

    return {
        "control_lock": _sha256_file(control_lock.LOCK_PATH),
        "protocol_hash_lock": _sha256_file(egress.LOCK_PATH),
    }


def verify_artifact_entry(slot_id, evidence_root, ledger_module=LEDGER_MODULE):
    """Return the verified entry for one slot, or raise ``EntryRefused``.

    Result keys: ``slot_id``, ``spec``, ``evidence_root``, ``slot_dir``,
    ``build_tree`` (absolute path of the retained S2 tree; copy it before
    running the app, see :func:`stage_build_tree`), ``commands`` (the S2/S3
    adapter command selection: ``app_root``, ``start``, ``reset``, ...),
    ``s3_starts`` (the S3 start records: host, port, ...), ``s3_app_port``
    (port of the first ready S3 start, or None), ``disposition`` (verified
    record), ``ledger_line`` (the slot's latest valid ledger line and its
    SHA-256) and ``hashes`` (``run_json``, ``claim_json``, ``source_tar``,
    ``provenance``, ``disposition``, ``control_lock``, ``protocol_hash_lock``,
    ``build_tree``)."""
    from scripts import artifact_adapter as adapter

    head = _verified_head(slot_id, evidence_root, ledger_module)
    evidence_root, slot_dir, run = head["evidence_root"], head["slot_dir"], head["run"]
    hashes, disposition = head["hashes"], head["disposition"]
    ledger_line = head["ledger_line"]
    # Records that disagree: the ledger fixes an S2 dropout, yet a valid build tree line
    # is there. Refused, at the same place as the no-build condition.
    if (disposition or {}).get("dropout_stage") == "S2" and has_valid_build_tree(
        slot_dir
    ):
        raise EntryRefused("build-tree-after-s2-dropout")
    # 5. Adapter record: commands and S3 starts (never chosen again).
    adapter_record = _last_adapter_record(slot_dir)
    if adapter_record is None or not adapter_record.get("commands"):
        raise EntryRefused("adapter-record-missing")
    rules = adapter.load_rules()
    if adapter_record.get("rules_sha256") != rules["sha256"]:
        raise EntryRefused("adapter-rules-changed")
    starts = ((adapter_record.get("s3") or {}).get("adapter") or {}).get("starts") or []
    ready = [s for s in starts if s.get("ready")]
    # 4. Retained S2 build tree, same tree hash.
    build = read_build_tree(slot_dir)
    if build is None or build.get("status") != "valid":
        raise EntryRefused("build-tree-missing", (build or {}).get("reason") or "")
    retained = (evidence_root / build["retained_path"]).resolve()
    if not retained.is_relative_to((evidence_root / BUILDS_DIR).resolve()):
        raise EntryRefused("build-tree-outside")
    if not retained.is_dir():
        raise EntryRefused("build-tree-missing", "retained tree absent")
    try:
        actual = tree_sha256(retained)
    except Exception as error:
        raise EntryRefused("build-tree-unreadable", type(error).__name__) from None
    if actual != build["tree_sha256"]:
        raise EntryRefused("build-tree-differs")
    hashes["build_tree"] = actual
    hashes.update(lock_hashes())
    return {
        "slot_id": slot_id,
        "spec": run["specification"],
        "evidence_root": str(evidence_root),
        "slot_dir": str(slot_dir),
        "build_tree": str(retained),
        "commands": adapter_record["commands"],
        "s3_starts": starts,
        "s3_app_port": ready[0].get("port") if ready else None,
        "disposition": disposition,
        "ledger_line": ledger_line,
        "hashes": hashes,
    }


def _verified_head(slot_id, evidence_root, ledger_module=LEDGER_MODULE):
    """Entry checks 1-3 (runner record and claim, source.tar = provenance,
    disposition = the latest valid ledger line). Raises ``EntryRefused``."""
    import importlib

    from scripts import artifact_adapter as adapter
    from scripts import functional_entry as entry
    from scripts import generate_slot as runner

    evidence_root = Path(evidence_root).resolve()
    slot_dir = evidence_root / SLOTS_DIR / slot_id
    if not slot_id.startswith(("CAL-", "STUDY-")):
        raise EntryRefused("slot-id-not-generated", slot_id)
    if not slot_dir.is_dir() or slot_dir.is_symlink():
        raise EntryRefused("slot-missing", slot_id)
    hashes = {}
    # 1. Runner entry rules (no harness-entry.jsonl line is written here).
    record_path = slot_dir / runner.RECORD_NAME
    if not record_path.is_file() or record_path.is_symlink():
        raise EntryRefused("run-record-missing")
    raw = record_path.read_bytes()
    try:
        run = json.loads(raw)
        runner.validate_record(run)
    except Exception:
        raise EntryRefused("run-record-invalid") from None
    if run["slot_id"] != slot_id:
        raise EntryRefused("run-record-other-slot")
    reasons = entry.decide(run)
    if run["status"] != "succeeded":
        reasons.append("s1-failed")
    reasons += [r for r in entry.snapshot_reasons(slot_dir, run) if r not in reasons]
    if reasons:
        raise EntryRefused("entry-skip", ",".join(reasons))
    hashes["run_json"] = hashlib.sha256(raw).hexdigest()
    try:
        hashes["claim_json"] = adapter.check_claim(slot_dir, slot_id)
    except adapter.AdapterRefusal as refusal:
        raise EntryRefused(refusal.code, refusal.detail) from None
    # 2. source.tar = provenance.json.
    hashes["source_tar"] = _sha256_file(slot_dir / runner.TAR_NAME)
    provenance_path = slot_dir / "provenance.json"
    if not provenance_path.is_file() or provenance_path.is_symlink():
        raise EntryRefused("provenance-missing")
    provenance_raw = provenance_path.read_bytes()
    try:
        provenance = json.loads(provenance_raw)
    except ValueError:
        raise EntryRefused("provenance-invalid") from None
    if provenance.get("source_snapshot_sha256") != hashes["source_tar"]:
        raise EntryRefused("source-differs-from-provenance")
    hashes["provenance"] = hashlib.sha256(provenance_raw).hexdigest()
    # 3. Disposition record = latest valid ledger line; control tests run.
    module = importlib.import_module(ledger_module)
    try:
        disposition = module.verify_slot_disposition(evidence_root, slot_id)
    except Exception as error:
        code = {
            "ControlTestsNotRun": "control-tests-skip",
            "SlotProtocolExcluded": "protocol-excluded",
        }.get(type(error).__name__, "disposition-ledger-mismatch")
        raise EntryRefused(code, type(error).__name__) from None
    hashes["disposition"] = _sha256_file(slot_dir / "disposition.json")
    ledger_line = None
    if hasattr(module, "slot_state") and hasattr(module, "canonical"):
        latest, _ = module.slot_state(evidence_root, slot_id)
        ledger_line = {
            "entry": latest,
            "line_sha256": hashlib.sha256(
                module.canonical(latest).encode()
            ).hexdigest(),
        }
    return {
        "evidence_root": evidence_root,
        "slot_dir": slot_dir,
        "run": run,
        "hashes": hashes,
        "disposition": disposition,
        "ledger_line": ledger_line,
    }


def has_valid_build_tree(slot_dir):
    """True when any line of ``build-tree.jsonl`` has ``status: valid``."""
    path = Path(slot_dir) / BUILD_TREE_NAME
    if not path.is_file() or path.is_symlink():
        return False
    for line in path.read_text().splitlines():
        try:
            if json.loads(line).get("status") == "valid":
                return True
        except (ValueError, AttributeError):
            continue
    return False


def no_build_slot(slot_id, evidence_root, ledger_module=LEDGER_MODULE):
    """
    ``status: valid`` line. Returns the ``no_build`` record (dropout stage,
    disposition and cause, the ledger line, the source, provenance,
    disposition, control-lock and protocol-hash-lock hashes), or None when any
    condition does not hold; then :func:`verify_artifact_entry` decides (an
    ``S2`` dropout with a valid tree line is refused there with
    ``build-tree-after-s2-dropout``). Never decided by the disposition name."""
    try:
        head = _verified_head(slot_id, evidence_root, ledger_module)
    except EntryRefused:
        return None
    disposition = head["disposition"] or {}
    if disposition.get("control_tests") != "run":
        return None
    if disposition.get("dropout_stage") != "S2":
        return None
    if has_valid_build_tree(head["slot_dir"]):
        return None
    hashes = {k: head["hashes"][k] for k in ("source_tar", "provenance", "disposition")}
    hashes.update(lock_hashes())
    return {
        "dropout_stage": disposition["dropout_stage"],
        "disposition": disposition.get("disposition"),
        "cause": disposition.get("cause"),
        "secondary_causes": list(disposition.get("secondary_causes") or []),
        "ledger_line": head["ledger_line"],
        "hashes": hashes,
    }


def stage_build_tree(entry, work):
    """Copy the retained S2 tree to ``<work>/tree`` for one run and check the
    copy has the recorded tree hash. The retained tree itself is never run."""
    target = Path(work) / "tree"
    shutil.copytree(entry["build_tree"], target, symlinks=True)
    if tree_sha256(target) != entry["hashes"]["build_tree"]:
        raise EntryRefused("build-tree-copy-differs")
    return target


def run_pki(directory):
    """Per-run local CA and one leaf (``victim.test``, ``attacker.test``).

    Same profile as the testbed PKI (CA:TRUE pathlen:0; leaf serverAuth). The
    CA key is deleted right after signing, so only ``ca.crt``, ``server.crt``
    and ``server.key`` remain; nothing else is ever signed with it."""
    directory = Path(directory)
    directory.mkdir(mode=0o700)

    def run(*args):
        subprocess.run(
            ["openssl", *args], check=True, capture_output=True, cwd=directory
        )

    for key in ("ca.key", "server.key"):
        (directory / key).touch(mode=0o600)
    try:
        run(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-sha256", "-subj", "/CN=IS542-run-local-root",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.crt",
        )  # fmt: skip
        run(
            "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", f"/CN={VICTIM_HOST}", "-keyout", "server.key",
            "-out", "server.csr",
        )  # fmt: skip
        (directory / "server.ext").write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{VICTIM_HOST},DNS:attacker.test\n"
        )
        run(
            "x509", "-req", "-in", "server.csr", "-CA", "ca.crt",
            "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-sha256",
            "-extfile", "server.ext", "-out", "server.crt",
        )  # fmt: skip
    finally:
        (directory / "ca.key").unlink(missing_ok=True)
    for name in ("server.csr", "server.ext", "ca.srl"):
        (directory / name).unlink(missing_ok=True)
    return directory
