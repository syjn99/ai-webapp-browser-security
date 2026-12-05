"""No generation, approval, or freeze authority."""

import hashlib
import json
from pathlib import Path

if __package__:
    from .validate_matrix import CONDITIONS, load_document
else:
    from validate_matrix import CONDITIONS, load_document

ROOT = Path(__file__).resolve().parents[1]
SEED = 5420506
SCHEDULE_PATH = "experiments/protocol/generation-schedule.draft.v1.json"
LOCK_PATH = "experiments/protocol/input-hashes.v1.json"
REPAIR_PATH = "experiments/protocol/repair-policy.draft.v1.json"
SCAFFOLD_DIR = "experiments/scaffolds/react-vite-tailwind.v1"
SCAFFOLD_LOCK_PATH = "experiments/scaffolds/react-vite-tailwind.v1.lock.json"


def validate_no_repair_policy(document):
    """Check candidate permission bounds, not runtime behavior or user approval."""
    expected = {
        "direction": "user-directed-no-repair",
        "max_attempts": 0,
        "max_active_seconds_per_attempt": 0,
        "max_total_active_seconds": 0,
        "max_wall_seconds": 0,
        "post_generation_edits_allowed": False,
        "repair_prompts_allowed": False,
        "resubmissions_allowed": False,
        "regeneration_allowed": False,
        "replacements_allowed": False,
    }
    if json.dumps(document, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("study candidate must retain zero-repair bounds")


def validate_scaffold_files(root):
    """Scaffold files must equal the per-file hashes in its locked lock file.

    The runner also checks the deterministic tree hash in that file.
    """
    lock = load_document(root / SCAFFOLD_LOCK_PATH)
    base = root / SCAFFOLD_DIR
    found = {}
    for path in sorted(base.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("scaffold contains a link or special file")
        if path.is_file():
            found[path.relative_to(base).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    if found != lock.get("files_sha256"):
        raise ValueError("scaffold files differ from scaffold lock")


def render_prompt(root, specification, condition):
    if specification not in ("A", "B") or condition not in (
        "functional",
        "security-explicit",
    ):
        raise ValueError("unknown prompt dimension")
    prompt = (root / "experiments/prompts/common-export.v1.txt").read_bytes()
    prompt += (
        root / f"experiments/specs/app-{specification}.functional.v1.md"
    ).read_bytes()
    if condition == "security-explicit":
        prompt += (root / "experiments/prompts/security-clause.v1.txt").read_bytes()
    return prompt


def schedule(seed):
    """SHA-256 ranked blocks, mirrored across replicate rounds; no RNG dependency.

    Blocks enumerate every matrix platform condition in declared order, so hash
    ties keep that order. The algorithm is unchanged from the three-platform draft.
    """
    if type(seed) is not int or not 0 <= seed <= 2**64 - 1:
        raise ValueError("seed must be an unsigned 64-bit integer")
    blocks = [(p, s) for p in CONDITIONS for s in ("A", "B")]
    blocks.sort(
        key=lambda b: hashlib.sha256(f"{seed}|block|{b[0]}|{b[1]}".encode()).digest()
    )
    rows = []
    for replicate in (1, 2):
        for platform, spec in blocks if replicate == 1 else reversed(blocks):
            bit = (
                hashlib.sha256(f"{seed}|condition|{platform}|{spec}".encode()).digest()[
                    0
                ]
                & 1
            )
            conditions = ["functional", "security-explicit"]
            if bit ^ (replicate - 1):
                conditions.reverse()
            for condition in conditions:
                rows.append(
                    {
                        "position": len(rows) + 1,
                        "platform": platform,
                        "specification": spec,
                        "condition": condition,
                        "replicate": replicate,
                        "artifact_id": f"STUDY-{platform}-{spec}-{condition}-R{replicate}",
                    }
                )
    return rows
