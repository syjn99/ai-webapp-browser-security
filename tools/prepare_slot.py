"""Prepare one slot's input folder for the browser harness from this repository.

  uv run python tools/prepare_slot.py --slot STUDY-v0-A-functional-R1 --out <evidence root>

Writes <evidence root>/experiments/artifacts/<slot>/ with:

- source.tar: the app in generated-apps/<slot>/, packed the way the generation
  runner packs an export (sorted names, fixed times and owners);
- run.json: the study's generation record from results/records, with only
  source_tar changed to the new archive's path, size and SHA-256;
- claim.json: a new slot claim, as the generation runner writes one.

The new source.tar is not the study's archive: generated-apps/ leaves out
dependency, build and runtime-data files. A run on this folder is a new
measurement of the generated app, not a repeat of the study's measurement.

Codex CLI and Claude Code slots also need the output path search record
(output-path-search.json), which this repository does not include; for those
slots the script stops.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts import generate_slot as runner  # noqa: E402

RECORDS = ROOT / "results/records/experiments/artifacts"
APPS = ROOT / "generated-apps"


def prepare(slot_id, evidence_root):
    record_path = RECORDS / slot_id / runner.RECORD_NAME
    app = APPS / slot_id
    if not record_path.is_file() or not app.is_dir():
        raise SystemExit(f"unknown slot: {slot_id}")
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("execution_mode") == "local-cli":
        raise SystemExit(
            f"{slot_id}: a Codex CLI or Claude Code slot also needs "
            "output-path-search.json, which is not in this repository"
        )
    slot_dir = Path(evidence_root) / "experiments/artifacts" / slot_id
    slot_dir.mkdir(parents=True, exist_ok=False)
    claim = runner.claim_record(slot_id, "run")
    runner.validate_claim(claim)
    (slot_dir / runner.CLAIM_NAME).write_text(
        json.dumps(claim, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    record["source_tar"] = runner.snapshot(app, slot_dir)
    runner.validate_record(record)
    (slot_dir / runner.RECORD_NAME).write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return slot_dir


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--slot", required=True)
    parser.add_argument("--out", required=True, help="new evidence root")
    args = parser.parse_args(argv)
    print(prepare(args.slot, args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
