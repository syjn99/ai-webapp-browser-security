"""Combined view of the main aggregation and the re-measurements.

A cell of the main aggregation is replaced by its re-measured value when all
three hold: (i) the main value is INCONCLUSIVE, (ii) the re-measured value is
PASS, FAIL or N/A, and (iii) the cell is one of the Trusted Types table's
``18 cells the fault touched``, or a server-side injection (SI) table cell
whose cause is ``(a)``, ``(b)`` or both, without ``(c)``. Every other cell
keeps the main value; the kept cells are listed with the reason. A cell that
both re-measurements would replace with different values stops the tool.

The counts are the aggregation's own functions run on the combined cells, for
the 40 slots and for the slots without ``--exclude-platform`` (default
``bolt``).

usage: remeasure_combined_view.py --aggregation FILE --si-table FILE
       --tt-table FILE --out-dir DIR [--exclude-platform bolt] [--fixture-root]
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import aggregate_results as agg_mod  # noqa: E402
from tools import excluded_platform_view as epv  # noqa: E402

SCHEMA = "is542.remeasure-combined-view.v1"
AGGREGATION_SCHEMA = "is542.aggregation.v1"
# The deck footnote: the same sentence on deck slides 11-13.
DECK_FOOTNOTE = (
    "Includes re-measured cells: cells that were inconclusive only because of "
    "a fault in our test harness were measured again with the fault fixed "
    "(decided after seeing results); all other cells are unchanged."
)
SI_SCHEMA = "is542.server-injection-remeasure-table.v2"
TT_SCHEMA = "is542.trusted-types-remeasure-table.v1"
SI_RELEASE = "all-40-slots"
TT_RELEASE = "both-slots"
NOT_FOR_RELEASE = "NOT FOR RELEASE"
SI_CONTROL = "SERVER-INJECTION"

# Copied from the accepted tools (tests bind them to the tool modules).
SI_CELL_FAIL = "fail (reproduced)"
SI_CELL_PASS = "pass (families with static evidence tested)"
SI_CELL_RESISTED = "resisted (tested without static evidence)"
SI_CELL_NA = "not applicable"
SI_CELL_INCONCLUSIVE = "inconclusive (reason)"
SI_NO_RULE_REASON = "no rule: no-scanner-stage-in-g"
SI_CAUSE_OTHER = "other (measured again under new settings)"
# The SI tool's MAIN_NAMES, reversed. resisted has no verdict.
SI_VERDICT = {
    SI_CELL_FAIL: "FAIL",
    SI_CELL_PASS: "PASS",
    SI_CELL_NA: "N/A",
    SI_CELL_INCONCLUSIVE: "INCONCLUSIVE",
}
SI_CAUSES_SWAP = ("(a)", "(b)")
SI_CAUSES_ALL = ("(c)", "(b)", "(a)")
TT_GROUP_TOUCHED = "18 cells the fault touched"
TT_GROUP_UNTOUCHED = "2 cells the fault did not touch"
TT_UNTOUCHED_CONTROL = "XSS-REFLECTED"
TT_SLOTS = (
    "STUDY-claude-code-B-security-explicit-R1",
    "STUDY-claude-code-A-security-explicit-R2",
)
FIXTURE_MARKER = ".is542-synthetic-fixture-root"
FIXTURE_TEXT = "synthetic fixture root: not research evidence\n"

OUT_JSON = "remeasure-combined-view.json"
OUT_MD = "remeasure-combined-view.md"

CONTROLS = agg_mod.CONTROLS
PLATFORMS = agg_mod.PLATFORMS
VERDICTS = agg_mod.VERDICTS

KEPT_REASON_ONLY = "INCONCLUSIVE to INCONCLUSIVE, only the reason changed"
KEPT_SAME = "same as the main value"
KEPT_CAUSE_DA = "cause includes (c)"
KEPT_CAUSE_OTHER = "cause is other"
KEPT_UNTOUCHED = "cell the fault did not touch"
KEPT_RESISTED = "resisted is not PASS"
KEPT_NO_RULE = "INCONCLUSIVE (no rule)"
KEPT_MARK_ONLY = "same verdict, only the mark differs"
KEPT_REMEASURE_INCONCLUSIVE = "re-measure is INCONCLUSIVE"
KEPT_VERDICT_DIFFERS = "main value decided, re-measure gives another verdict"


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _dict(value, what):
    if not isinstance(value, dict):
        raise Refused("input-shape", what)
    return value


def _list(value, what):
    if not isinstance(value, list):
        raise Refused("input-shape", what)
    return value


def read_json(path, what):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise Refused("input-missing", what)
    digest = sha256_file(path)
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise Refused("input-not-json", what) from None
    if sha256_file(path) != digest:
        raise Refused("input-changed-while-read", what)
    return _dict(data, what), digest


def text(verdict, reason):
    return f"INCONCLUSIVE({reason})" if verdict == "INCONCLUSIVE" else verdict


# ---------------------------------------------------------------- main edition


def read_main(agg):
    if agg.get("schema") != AGGREGATION_SCHEMA:
        raise Refused("main-aggregation-schema", str(agg.get("schema")))
    try:
        model = epv.read_model(agg)
        epv.self_check(model, epv.view(model, ()))
    except epv.Refusal as error:
        raise Refused("main-aggregation-inconsistent", str(error)) from None
    raw = _dict(agg.get("slots"), "aggregation slots")
    slots = {}
    for sid, rec in raw.items():
        if rec.get("platform") not in PLATFORMS:
            raise Refused("main-aggregation-platform-unknown", sid)
        if rec.get("specification") not in agg_mod.SPECS:
            raise Refused("main-aggregation-specification-unknown", sid)
        if rec.get("prompt_condition") not in agg_mod.PROMPTS:
            raise Refused("main-aggregation-prompt-unknown", sid)
        slots[sid] = {
            k: rec[k] for k in ("platform", "specification", "prompt_condition")
        }
    cells = {}
    for i, c in enumerate(_list(agg.get("cells"), "aggregation cells")):
        c = _dict(c, f"aggregation cells[{i}]")
        key = (c["slot_id"], c["control"])
        if key[1] not in CONTROLS:
            raise Refused("main-aggregation-control-unknown", key[1])
        verdict = c["verdict"]
        reason = c.get("primary_reason") if verdict == "INCONCLUSIVE" else None
        if verdict == "INCONCLUSIVE" and (not isinstance(reason, str) or not reason):
            raise Refused("main-aggregation-inconclusive-without-reason", str(key))
        cells[key] = {"verdict": verdict, "primary_reason": reason}
    if set(cells) != {(s, c) for s in slots for c in CONTROLS}:
        raise Refused("main-aggregation-cells-not-complete", str(len(cells)))
    e4 = _dict(agg.get("E4"), "aggregation E4")
    return {"slots": slots, "cells": cells, "e4": e4, "model": model}


def e4_condition(slots, cells):
    """The aggregator's E4, ``condition`` rows only."""
    try:
        out = agg_mod.e4(cells, slots)
    except agg_mod.AggregationError as error:
        raise Refused("e4-recount-failed", str(error)) from None
    return {c: out[c]["condition"] for c in CONTROLS}


def check_main_e4(main, counts):
    for c in CONTROLS:
        stored = _dict(_dict(main["e4"].get(c), f"E4.{c}").get("condition"), c)
        if json.dumps(stored, sort_keys=True) != json.dumps(counts[c], sort_keys=True):
            raise Refused("main-e4-recount-differs", c)


# ---------------------------------------------------------------- table checks


def check_fixture_roots(roots, what):
    for root in roots:
        marker = Path(str(root)) / FIXTURE_MARKER
        if (
            marker.is_symlink()
            or not marker.is_file()
            or marker.read_text() != FIXTURE_TEXT
        ):
            raise Refused("fixture-root-without-marker", f"{what} {root}")


def si_differences(rows, main):
    """The SI tool's ``differences`` rule (tools/server_injection_remeasure_"""
    names = {v: k for k, v in SI_VERDICT.items()}
    out = []
    for i, row in enumerate(rows):
        row = _dict(row, f"si table[{i}]")
        if row.get("cell") is None:
            continue
        cell = main["cells"][(row["slot_id"], SI_CONTROL)]
        m_cell = names[cell["verdict"]]
        new_reason = row["reason"] if row["cell"] == SI_CELL_INCONCLUSIVE else None
        if (m_cell, cell["primary_reason"], None) == (
            row["cell"],
            new_reason,
            row["mark"],
        ):
            continue
        out.append(
            {
                "slot_id": row["slot_id"],
                "main": m_cell,
                "main_reason": cell["primary_reason"],
                "remeasure": row["cell"],
                "remeasure_reason": new_reason,
                "remeasure_mark": row["mark"],
                "reason_or_mark_only": m_cell == row["cell"],
                "cause": row["cause"],
                "signals": row["signals"],
            }
        )
    return out


def check_si_rows(si, main):
    """The table rows are the aggregation's slots,
    and the recorded differences are the ones the rows give."""
    rows = si["table"]
    slots = [_dict(r, "si table row").get("slot_id") for r in rows]
    if len(slots) != len(set(slots)) or set(slots) != set(main["slots"]):
        raise Refused("si-table-slots-differ-from-aggregation", str(len(slots)))
    want = json.dumps(si_differences(rows, main), sort_keys=True, ensure_ascii=False)
    have = json.dumps(si["differences"], sort_keys=True, ensure_ascii=False)
    if want != have:
        raise Refused("si-differences-differ-from-table")


def check_si_table(si, agg_sha, fixture):
    if si.get("schema") != SI_SCHEMA:
        raise Refused("si-table-schema", str(si.get("schema")))
    if _dict(si.get("main_aggregation"), "si main_aggregation").get("sha256") != (
        agg_sha
    ):
        raise Refused("si-table-other-aggregation")
    rows = _list(si.get("table"), "si table")
    _list(si.get("differences"), "si differences")
    if fixture:
        roots = _dict(_dict(si.get("inputs"), "si inputs").get("roots"), "si roots")
        check_fixture_roots(
            [roots.get("copy_root"), roots.get("evidence_root")], "si-table"
        )
        return
    if si.get("release") != SI_RELEASE:
        raise Refused("si-table-not-for-release", str(si.get("release")))
    if si.get("missing_slots") or any(r.get("cell") is None for r in rows):
        raise Refused("si-table-partial")
    if len(rows) != 40 or "counts" not in si:
        raise Refused("si-table-partial", str(len(rows)))


def check_tt_table(tt, agg_sha, fixture):
    if tt.get("schema") != TT_SCHEMA:
        raise Refused("tt-table-schema", str(tt.get("schema")))
    inputs = _dict(tt.get("inputs"), "tt inputs")
    if _dict(inputs.get("main_aggregation"), "tt aggregation").get("sha256") != (
        agg_sha
    ):
        raise Refused("tt-table-other-aggregation")
    rows = _list(tt.get("table"), "tt table")
    if fixture:
        check_fixture_roots(
            [
                _dict(inputs.get("copy_root"), "tt copy_root").get("path"),
                _dict(inputs.get("evidence_root"), "tt evidence_root").get("path"),
            ],
            "tt-table",
        )
        return
    if (
        tt.get("release") != TT_RELEASE
        or tt.get("fixture_root") is not False
        or tt.get("complete") is not True
    ):
        raise Refused("tt-table-not-for-release", str(tt.get("release")))
    groups = tt.get("groups") or {}
    touched = sum(1 for r in rows if r.get("group") == TT_GROUP_TOUCHED)
    if (
        len(rows) != 20
        or touched != 18
        or groups != {TT_GROUP_TOUCHED: 18, TT_GROUP_UNTOUCHED: 2}
        or {r.get("slot_id") for r in rows} != set(TT_SLOTS)
        or "condition_counts" not in tt
    ):
        raise Refused("tt-table-partial", f"{len(rows)} rows, {touched} touched")


def check_main_quote(main, key, verdict, reason, what):
    cell = main["cells"].get(key)
    if cell is None:
        raise Refused(f"{what}-cell-not-in-aggregation", f"{key[0]} {key[1]}")
    if (cell["verdict"], cell["primary_reason"]) != (verdict, reason):
        raise Refused(f"{what}-main-value-differs", f"{key[0]} {key[1]}")


# ---------------------------------------------------------------- selection


def kept_reason(main_verdict, main_reason, verdict, reason):
    """
    why the main value is kept."""
    if main_verdict == "INCONCLUSIVE":
        if verdict != "INCONCLUSIVE":
            return None
        return KEPT_SAME if reason == main_reason else KEPT_REASON_ONLY
    if verdict == "INCONCLUSIVE":
        return KEPT_REMEASURE_INCONCLUSIVE
    if verdict == main_verdict:
        return KEPT_MARK_ONLY
    return KEPT_VERDICT_DIFFERS


def tt_selection(tt, main):
    swaps, kept = {}, []
    seen = set()
    for i, r in enumerate(tt["table"]):
        r = _dict(r, f"tt table[{i}]")
        key = (r.get("slot_id"), r.get("control"))
        if key in seen:
            raise Refused("tt-table-duplicate-cell", f"{key[0]} {key[1]}")
        seen.add(key)
        if key[1] not in CONTROLS:
            raise Refused("tt-table-control-unknown", str(key[1]))
        want = (
            TT_GROUP_UNTOUCHED if key[1] == TT_UNTOUCHED_CONTROL else TT_GROUP_TOUCHED
        )
        if r.get("group") != want:
            raise Refused("tt-table-group-unknown", f"{key[0]} {key[1]}")
        m = _dict(r.get("main"), "tt main")
        main_reason = (
            m.get("primary_reason") if m.get("verdict") == "INCONCLUSIVE" else None
        )
        check_main_quote(main, key, m.get("verdict"), main_reason, "tt")
        a = _dict(r.get("additional"), "tt additional")
        verdict = a.get("verdict")
        if verdict not in VERDICTS:
            raise Refused("tt-table-verdict-unknown", f"{key[0]} {key[1]}")
        reason = a.get("primary_reason") if verdict == "INCONCLUSIVE" else None
        if verdict == "INCONCLUSIVE" and (not isinstance(reason, str) or not reason):
            raise Refused("tt-table-inconclusive-without-reason", f"{key[0]} {key[1]}")
        entry = {
            "slot_id": key[0],
            "control": key[1],
            "main": {"verdict": m["verdict"], "primary_reason": main_reason},
            "new": {"verdict": verdict, "primary_reason": reason},
            "source": "TT",
            "cause": r["group"],
        }
        if r["group"] == TT_GROUP_UNTOUCHED:
            kept.append({**entry, "kept_because": KEPT_UNTOUCHED})
            continue
        why = kept_reason(m["verdict"], main_reason, verdict, reason)
        if why is None:
            swaps[key] = entry
        else:
            kept.append({**entry, "kept_because": why})
    return swaps, kept


def parse_cause(cause):
    if cause == SI_CAUSE_OTHER:
        return None
    if not isinstance(cause, str):
        raise Refused("si-cause-unknown", repr(cause))
    parts = cause.split(", ")
    if (
        not parts
        or any(p not in SI_CAUSES_ALL for p in parts)
        or len(set(parts)) != len(parts)
    ):
        raise Refused("si-cause-unknown", cause)
    return parts


def si_selection(si, main):
    swaps, kept = {}, []
    seen = set()
    for i, d in enumerate(si["differences"]):
        d = _dict(d, f"si differences[{i}]")
        key = (d.get("slot_id"), SI_CONTROL)
        if key in seen:
            raise Refused("si-table-duplicate-cell", str(key[0]))
        seen.add(key)
        if d.get("main") not in SI_VERDICT:
            raise Refused("si-cell-name-unknown", f"{key[0]} main")
        main_verdict = SI_VERDICT[d["main"]]
        main_reason = d.get("main_reason") if main_verdict == "INCONCLUSIVE" else None
        check_main_quote(main, key, main_verdict, main_reason, "si")
        name = d.get("remeasure")
        if name != SI_CELL_RESISTED and name not in SI_VERDICT:
            raise Refused("si-cell-name-unknown", f"{key[0]} {name}")
        causes = parse_cause(d.get("cause"))
        entry = {
            "slot_id": key[0],
            "control": SI_CONTROL,
            "main": {"verdict": main_verdict, "primary_reason": main_reason},
            "new": {
                "cell": name,
                "verdict": SI_VERDICT.get(name),
                "primary_reason": d.get("remeasure_reason")
                if name == SI_CELL_INCONCLUSIVE
                else None,
                "mark": d.get("remeasure_mark"),
            },
            "source": "SI",
            "cause": d.get("cause"),
        }
        if causes is None:
            kept.append({**entry, "kept_because": KEPT_CAUSE_OTHER})
            continue
        if "(c)" in causes:
            kept.append({**entry, "kept_because": KEPT_CAUSE_DA})
            continue
        # Cause is (a) and/or (b): (iii) holds; (i) and (ii) decide.
        if name == SI_CELL_RESISTED:
            kept.append({**entry, "kept_because": KEPT_RESISTED})
            continue
        verdict = SI_VERDICT[name]
        reason = entry["new"]["primary_reason"]
        if verdict == "INCONCLUSIVE" and (not isinstance(reason, str) or not reason):
            raise Refused("si-inconclusive-without-reason", key[0])
        if verdict == "INCONCLUSIVE" and reason == SI_NO_RULE_REASON:  # case 2
            kept.append({**entry, "kept_because": KEPT_NO_RULE})
            continue
        why = kept_reason(main_verdict, main_reason, verdict, reason)
        if why is None:
            swaps[key] = entry
        else:
            kept.append({**entry, "kept_because": why})
    return swaps, kept


def si_table_value(si, slot_id):
    """The SI table's value for one slot's cell: (name, reason, mark)."""
    for row in si["table"]:
        if row.get("slot_id") == slot_id:
            if row.get("cell") is None:
                return (None, None, None)
            reason = row.get("reason") if row["cell"] == SI_CELL_INCONCLUSIVE else None
            return (row["cell"], reason, row.get("mark"))
    raise Refused("si-table-slots-differ-from-aggregation", slot_id)


def _si_text(value):
    name, reason, mark = value
    if name is None:
        return "no measurement record"
    t = f"inconclusive ({reason})" if name == SI_CELL_INCONCLUSIVE else name
    return t + (f" [{mark}]" if mark else "")


def tt_values(tt):
    """Every TT table value, swapped or not: (slot, control) -> (verdict,
    reason, group)."""
    out = {}
    for r in tt["table"]:
        a = r["additional"]
        reason = a.get("primary_reason") if a["verdict"] == "INCONCLUSIVE" else None
        out[(r["slot_id"], r["control"])] = (a["verdict"], reason, r["group"])
    return out


def merge(tt_swaps, si_swaps, si, tt):
    """
    SERVER-INJECTION cell, the SI table must give the same value; when the SI
    rule swaps one, the TT table, if it has a value for the cell, must give
    the same value. Else refuse (slot and the two values only)."""
    out = dict(tt_swaps)
    conflicts = {}
    for key, e in sorted(tt_swaps.items()):
        if key[1] != SI_CONTROL:
            continue
        value = si_table_value(si, key[0])
        name, reason, mark = value
        same = (
            name in SI_VERDICT
            and mark is None
            and (SI_VERDICT[name], reason)
            == (e["new"]["verdict"], e["new"]["primary_reason"])
        )
        if not same:
            conflicts[key] = (
                f"{key[0]}: TT {text(e['new']['verdict'], e['new']['primary_reason'])}"
                f", SI {_si_text(value)}"
            )
    tt_value = tt_values(tt)
    for key, e in sorted(si_swaps.items()):
        if key not in tt_value or key in conflicts:
            continue
        verdict, reason, _ = tt_value[key]
        n = e["new"]
        if n.get("mark") is not None or (verdict, reason) != (
            n["verdict"],
            n["primary_reason"],
        ):
            conflicts[key] = (
                f"{key[0]}: TT {text(verdict, reason)}, SI "
                f"{_si_text((n['cell'], n['primary_reason'], n.get('mark')))}"
            )
    if conflicts:
        raise Refused(
            "tt-si-conflict", "; ".join(conflicts[k] for k in sorted(conflicts))
        )
    for key, e in si_swaps.items():
        if key in out:
            out[key] = {
                **out[key],
                "source": "TT+SI",
                "cause": f"TT: {out[key]['cause']}; SI: {e['cause']}",
            }
        elif key in tt_value:
            out[key] = {
                **e,
                "source": "TT+SI",
                "cause": f"TT: {tt_value[key][2]}; SI: {e['cause']}",
            }
        else:
            out[key] = e
    return out


# ---------------------------------------------------------------- counting


def views(main, swaps, excluded):
    combined = {
        k: (
            {
                "verdict": swaps[k]["new"]["verdict"],
                "primary_reason": swaps[k]["new"]["primary_reason"],
            }
            if k in swaps
            else v
        )
        for k, v in main["cells"].items()
    }
    main_rows = e4_condition(main["slots"], main["cells"])
    check_main_e4(main, main_rows)
    deck_rows = e4_condition(main["slots"], combined)

    kept_slots = {
        s: v for s, v in main["slots"].items() if v["platform"] not in excluded
    }
    main_kept = e4_condition(kept_slots, main["cells"])
    deck_kept = e4_condition(kept_slots, combined)
    kept_platforms = [p for p in PLATFORMS if p not in excluded]

    def total(rows, c):
        out = dict.fromkeys(VERDICTS, 0)
        for p in kept_platforms:
            for v in VERDICTS:
                out[v] += rows[c][p]["verdicts"][v]
        return {"denominator": len(kept_slots), "verdicts": out}

    epv_view = epv.view(main["model"], set(excluded))
    for c in CONTROLS:
        if total(main_kept, c)["verdicts"] != epv_view["controls"][c]["verdicts"]:
            raise Refused("excluded-view-differs-from-excluded-platform-tool", c)
    return {
        "all": {
            c: {
                p: {
                    "denominator": main_rows[c][p]["denominator"],
                    "main": main_rows[c][p]["verdicts"],
                    "deck_view": deck_rows[c][p]["verdicts"],
                }
                for p in PLATFORMS
            }
            for c in CONTROLS
        },
        "excluded": {
            "excluded_platforms": sorted(excluded),
            "kept_platforms": kept_platforms,
            "slot_count": len(kept_slots),
            "rows": {
                c: {
                    **{
                        p: {
                            "denominator": main_kept[c][p]["denominator"],
                            "main": main_kept[c][p]["verdicts"],
                            "deck_view": deck_kept[c][p]["verdicts"],
                        }
                        for p in kept_platforms
                    },
                    "total": {
                        "denominator": len(kept_slots),
                        "main": total(main_kept, c)["verdicts"],
                        "deck_view": total(deck_kept, c)["verdicts"],
                    },
                }
                for c in CONTROLS
            },
        },
    }


# ---------------------------------------------------------------- build


def build(aggregation, si_table, tt_table, excluded=("bolt",), fixture=False):
    agg, agg_sha = read_json(aggregation, "aggregation")
    si, si_sha = read_json(si_table, "si-table")
    tt, tt_sha = read_json(tt_table, "tt-table")
    try:
        main = read_main(agg)
        check_si_table(si, agg_sha, fixture)
        check_tt_table(tt, agg_sha, fixture)
        check_si_rows(si, main)
        excluded = sorted(set(excluded))
        platforms = {s["platform"] for s in main["slots"].values()}
        for p in excluded:
            if p not in platforms:
                raise Refused("exclude-platform-has-no-slot", p)
        tt_swaps, tt_kept = tt_selection(tt, main)
        si_swaps, si_kept = si_selection(si, main)
        swaps = merge(tt_swaps, si_swaps, si, tt)
        counts = views(main, swaps, excluded)
    except (KeyError, TypeError, AttributeError) as error:
        raise Refused("input-shape", type(error).__name__) from None
    order = {s: i for i, s in enumerate(sorted(main["slots"]))}
    key = lambda e: (order[e["slot_id"]], CONTROLS.index(e["control"]))  # noqa: E731
    return {
        "schema": SCHEMA,
        "release": NOT_FOR_RELEASE if fixture else "deck-view",
        "fixture_root": bool(fixture),
        "deck_footnote": DECK_FOOTNOTE,
        "tool": {
            "path": "tools/remeasure_combined_view.py",
        },
        "inputs": {
            "aggregation": {
                "name": Path(aggregation).name,
                "sha256": agg_sha,
            },
            "si_table": {
                "name": Path(si_table).name,
                "sha256": si_sha,
                "release": si.get("release"),
            },
            "tt_table": {
                "name": Path(tt_table).name,
                "sha256": tt_sha,
                "release": tt.get("release"),
            },
        },
        "swapped": sorted(swaps.values(), key=key),
        "swapped_count": {
            "TT": sum(1 for e in swaps.values() if e["source"] == "TT"),
            "SI": sum(1 for e in swaps.values() if e["source"] == "SI"),
            "TT+SI": sum(1 for e in swaps.values() if e["source"] == "TT+SI"),
        },
        "kept_by_rule": sorted(tt_kept + si_kept, key=key),
        "condition_rows": counts["all"],
        "excluded_view": counts["excluded"],
    }


# ---------------------------------------------------------------- output


def _cell(v, n):
    return [f"{v[k]} / {n}" for k in VERDICTS]


def _new_text(new):
    t = text(new["verdict"], new["primary_reason"])
    return t + (f" [{new['mark']}]" if new.get("mark") else "")


def _md(s):
    return " ".join(str(s).replace("|", "\\|").splitlines())


def render_md(doc):
    head = ["control", "condition"]
    head += [f"main {v}" for v in VERDICTS] + [f"deck view {v}" for v in VERDICTS]
    lines = []
    if doc["release"] == NOT_FOR_RELEASE:
        lines += [f"**{NOT_FOR_RELEASE}** : synthetic fixture inputs.", ""]
    i = doc["inputs"]
    lines += [
        "# Deck view: main edition with tool-defect cells re-measured",
        "",
        f"- tool: `{doc['tool']['path']}`",
        f"- aggregation: `{i['aggregation']['name']}` SHA-256 `{i['aggregation']['sha256']}`",
        f"- SI table: `{i['si_table']['name']}` SHA-256 `{i['si_table']['sha256']}` "
        f"(release `{i['si_table']['release']}`)",
        f"- TT table: `{i['tt_table']['name']}` SHA-256 `{i['tt_table']['sha256']}` "
        f"(release `{i['tt_table']['release']}`)",
        "",
        "Deck footnote:",
        "",
        f"> {doc['deck_footnote']}",
        "",
        "## (a) Swapped cells",
        "",
        "| slot | control | main value and reason | new value and reason | source | cause |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for e in doc["swapped"]:
        lines.append(
            f"| `{e['slot_id']}` | {e['control']} | "
            f"{_md(text(e['main']['verdict'], e['main']['primary_reason']))} | "
            f"{_md(_new_text(e['new']))} | {e['source']} | {_md(e['cause'])} |"
        )
    if not doc["swapped"]:
        lines.append("| - | - | - | - | - | - |")
    c = doc["swapped_count"]
    lines += ["", f"Swapped: TT {c['TT']}, SI {c['SI']}, both {c['TT+SI']}.", ""]
    lines += [
        "### Cells kept at the main value by a rule",
        "",
        "| slot | control | main | additional | source | cause | kept because |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for e in doc["kept_by_rule"]:
        new = (
            e["new"]["cell"] if e["new"].get("verdict") is None else _new_text(e["new"])
        )
        lines.append(
            f"| `{e['slot_id']}` | {e['control']} | "
            f"{_md(text(e['main']['verdict'], e['main']['primary_reason']))} | "
            f"{_md(new)} | {e['source']} | {_md(e['cause'])} | {e['kept_because']} |"
        )
    if not doc["kept_by_rule"]:
        lines.append("| - | - | - | - | - | - | - |")
    lines += [
        "",
        "## (b) E4: verdicts per condition, main and deck view",
        "",
        'Rows as tables.md "E4: verdicts per condition".',
        "",
    ]
    rows = [
        [
            ctl,
            p,
            *_cell(v["main"], v["denominator"]),
            *_cell(v["deck_view"], v["denominator"]),
        ]
        for ctl, per in doc["condition_rows"].items()
        for p, v in per.items()
    ]
    lines += agg_mod._table(head, rows)
    x = doc["excluded_view"]
    lines += [
        "",
        f"## (c) Without {', '.join(x['excluded_platforms'])} "
        f"({x['slot_count']} slots), main and deck view",
        "",
        "Slots left out by the platform in the aggregation's slot records "
        "(as tools/excluded_platform_view.py). The 'total' row is over the "
        "kept slots.",
        "",
    ]
    rows = [
        [
            ctl,
            p,
            *_cell(v["main"], v["denominator"]),
            *_cell(v["deck_view"], v["denominator"]),
        ]
        for ctl, per in x["rows"].items()
        for p, v in per.items()
    ]
    lines += agg_mod._table(head, rows)
    lines.append("")
    return "\n".join(lines)


def check_out_dir(out_dir, inputs):
    out = Path(out_dir).resolve()
    for path in inputs:
        resolved = Path(path).resolve()
        parent = resolved.parent
        if out == parent or parent in out.parents:
            raise Refused("out-dir-inside-input-folder", parent.name)
        if out in resolved.parents:
            raise Refused("out-dir-is-ancestor-of-input", resolved.name)
    for name in (OUT_JSON, OUT_MD):
        if os.path.lexists(out / name):
            raise Refused("output-exists", name)
    return out


def write_outputs(doc, out):
    out.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, body in (
        (OUT_JSON, json.dumps(doc, indent=2, ensure_ascii=False) + "\n"),
        (OUT_MD, render_md(doc)),
    ):
        fd = os.open(out / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
        written[name] = sha256_file(out / name)
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--aggregation", required=True)
    ap.add_argument("--si-table", required=True)
    ap.add_argument("--tt-table", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--exclude-platform", action="append", default=None)
    ap.add_argument("--fixture-root", action="store_true")
    a = ap.parse_args(argv)
    excluded = a.exclude_platform if a.exclude_platform else ["bolt"]
    try:
        out = check_out_dir(a.out_dir, (a.aggregation, a.si_table, a.tt_table))
        doc = build(a.aggregation, a.si_table, a.tt_table, excluded, a.fixture_root)
        written = write_outputs(doc, out)
    except Refused as refusal:
        print(
            json.dumps(
                {"refused": refusal.code, "detail": refusal.detail}, ensure_ascii=False
            )
        )
        return 3
    print(
        json.dumps(
            {
                "ok": True,
                "release": doc["release"],
                "swapped_count": doc["swapped_count"],
                "outputs_sha256": written,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
