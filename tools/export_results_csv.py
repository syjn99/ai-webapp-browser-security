"""Write results/verdicts.csv and results/slots.csv from an aggregation.json.

The CSV files are a flat view of the aggregation output; no value is computed
here. Usage:

    python tools/export_results_csv.py <aggregation.json> <out-dir>
"""

import csv
import json
import sys
from pathlib import Path

SLOT_FIELDS = (
    "slot_id",
    "platform",
    "specification",
    "prompt_condition",
    "replicate",
    "disposition",
    "disposition_cause",
    "secondary_causes",
    "dropout_stage",
)
VERDICT_FIELDS = (
    "slot_id",
    "platform",
    "specification",
    "prompt_condition",
    "replicate",
    "control",
    "verdict",
    "applicability",
    "inconclusive_reason",
    "secondary_reasons",
    "human_reproduced",
)


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ";".join(str(v) for v in value)
    return str(value)


def slot_rows(aggregation):
    rows = []
    for slot_id in sorted(aggregation["slots"]):
        slot = aggregation["slots"][slot_id]
        disposition = slot.get("disposition") or {}
        rows.append(
            {
                "slot_id": slot_id,
                "platform": slot["platform"],
                "specification": slot["specification"],
                "prompt_condition": slot["prompt_condition"],
                "replicate": slot["replicate"],
                "disposition": disposition.get("disposition"),
                "disposition_cause": disposition.get("cause"),
                "secondary_causes": disposition.get("secondary_causes"),
                "dropout_stage": slot.get("dropout_stage"),
            }
        )
    return rows


def verdict_rows(aggregation):
    rows = []
    for cell in aggregation["cells"]:
        slot = aggregation["slots"][cell["slot_id"]]
        rows.append(
            {
                "slot_id": cell["slot_id"],
                "platform": slot["platform"],
                "specification": slot["specification"],
                "prompt_condition": slot["prompt_condition"],
                "replicate": slot["replicate"],
                "control": cell["control"],
                "verdict": cell["verdict"],
                "applicability": cell.get("applicability"),
                "inconclusive_reason": cell.get("primary_reason"),
                "secondary_reasons": cell.get("secondary_reasons"),
                "human_reproduced": cell.get("human_reproduced"),
            }
        )
    rows.sort(key=lambda r: (r["slot_id"], r["control"]))
    return rows


def write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _text(row[k]) for k in fields})


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    aggregation = json.loads(Path(argv[0]).read_text(encoding="utf-8"))
    out = Path(argv[1])
    out.mkdir(parents=True, exist_ok=True)
    write_csv(out / "slots.csv", SLOT_FIELDS, slot_rows(aggregation))
    write_csv(out / "verdicts.csv", VERDICT_FIELDS, verdict_rows(aggregation))
    return 0


if __name__ == "__main__":
    sys.exit(main())
