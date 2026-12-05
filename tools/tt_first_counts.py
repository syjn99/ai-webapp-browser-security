"""Counts with only the Trusted Types re-measurement.

Every SERVER-INJECTION cell keeps its main value (the server-side injection
re-measurement is not part of these counts). A cell is replaced when its
main value is INCONCLUSIVE, the Trusted Types re-measured value is PASS, FAIL
or N/A, and the cell is one of the Trusted Types table's ``18 cells the fault
touched`` (``tools/remeasure_combined_view.py``'s ``tt_selection``). On the
study's records this gives 8 cells. A replaced cell takes the re-measured
verdict, reasons and applicability; every other cell is the main
aggregation's record.

The counts are the aggregation's own functions (``e1_e3``, ``e2``, ``e4``,
``pair_tables``, ``verdict_counts``) run on the cells, for the 40 slots and for
the slots without ``--exclude-platform`` (default ``bolt``), each as main and
with the replaced cells. The main cells recounted must give the
aggregation's own tables.

usage: tt_first_counts.py --aggregation FILE --tt-table FILE --out-dir DIR
       [--exclude-platform bolt] [--fixture-root]
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import aggregate_results as agg_mod  # noqa: E402
from tools import excluded_platform_view as epv  # noqa: E402
from tools import remeasure_combined_view as rcv  # noqa: E402

SCHEMA = "is542.tt-first-counts.v1"
EDITION = "Trusted Types re-measure only"
EXPECTED_SUBSTITUTIONS = 8
DECK_FOOTNOTE = (
    rcv.DECK_FOOTNOTE + " (So far: Trusted Types cells only; the server-side "
    "injection re-measure is still running.)"
)
SUBSTITUTED_FIELDS = (
    "verdict",
    "primary_reason",
    "secondary_reasons",
    "applicability",
)
DETERMINATE = ("PASS", "FAIL", "N/A")
DECK_DIRECTIONS = ("FAIL->PASS", "PASS->FAIL")
ORIENTATION = {
    "E7": {
        "field": "prompt_condition",
        "row": agg_mod.PROMPTS[0],
        "column": agg_mod.PROMPTS[1],
    },
    "E8": {
        "field": "replicate",
        "row": agg_mod.REPLICATES[0],
        "column": agg_mod.REPLICATES[1],
    },
}
OUT_JSON = "tt-first-counts.json"
OUT_MD = "tt-first-counts.md"

CONTROLS = agg_mod.CONTROLS
VERDICTS = agg_mod.VERDICTS
Refused = rcv.Refused


# ---------------------------------------------------------------- inputs


def read_cells(agg):
    """The aggregation's own cell records, keyed (slot, control)."""
    return {(c["slot_id"], c["control"]): dict(c) for c in agg["cells"]}


def table_set(tt):
    """Internal."""
    return {
        (r["slot_id"], r["control"])
        for r in tt["table"]
        if r["group"] == rcv.TT_GROUP_TOUCHED
        and r["main"]["verdict"] == "INCONCLUSIVE"
        and r["additional"]["verdict"] in DETERMINATE
    }


def substitutions(tt, main, fixture):
    swaps, kept = rcv.tt_selection(tt, main)
    if set(swaps) != table_set(tt):
        raise Refused("tt-set-differs-from-table")
    si = sorted(k[0] for k in swaps if k[1] == rcv.SI_CONTROL)
    if si:
        raise Refused("tt-swaps-server-injection-before-si", "; ".join(si))
    if not fixture and len(swaps) != EXPECTED_SUBSTITUTIONS:
        raise Refused("tt-substitution-count", str(len(swaps)))
    rows = {(r["slot_id"], r["control"]): r for r in tt["table"]}
    new = {
        k: {f: rows[k]["additional"].get(f) for f in SUBSTITUTED_FIELDS} for k in swaps
    }
    for k, v in new.items():
        if v["applicability"] not in agg_mod.APPLICABILITY or not isinstance(
            v["secondary_reasons"], list
        ):
            raise Refused("tt-additional-shape", f"{k[0]} {k[1]}")
    return swaps, kept, new


# ---------------------------------------------------------------- counting


def _call(fn, *args, **kw):
    try:
        return fn(*args, **kw)
    except agg_mod.AggregationError as error:
        raise Refused("recount-failed", str(error)) from None


def pair_view(cells, slots, name):
    varying, symmetric = ("prompt", False) if name == "E7" else ("replicate", True)
    blocks = _call(agg_mod.pair_tables, cells, slots, varying, symmetric)
    out = {}
    for c in CONTROLS:
        total = blocks[c]["total"]
        s = total["summary"]
        dirs = epv._directions(total["transition"])
        if sum(dirs.values()) != s["disagree"]:
            raise Refused("pair-directions-do-not-add-up", f"{name} {c}")
        out[c] = {
            **total,
            "comparable": s["agree"] + s["disagree"],
            "directions": dirs,
            "deck_directions": {d: dirs.get(d, 0) for d in DECK_DIRECTIONS},
        }
    return blocks, out


def pair_scopes(blocks):
    """The ``pair_tables`` summary of every
    condition and specification scope (no pair counted here)."""
    out = {}
    for c in CONTROLS:
        out[c] = {}
        for group, names in (
            ("condition", agg_mod.PLATFORMS),
            ("specification", agg_mod.SPECS),
        ):
            out[c][group] = {}
            for n in names:
                s = blocks[c][f"{group}:{n}"]["summary"]
                out[c][group][n] = {
                    **s,
                    "comparable": s["agree"] + s["disagree"],
                }
    return out


def dispositions_of(slots):
    """``e5_e12_e13``'s disposition records from the aggregation's slot
    records: the effective disposition; neutral values for the fields that
    feed only E12's not-run / no-build rows, which are not emitted."""
    return {
        s: {
            "effective": v["disposition"],
            "control_tests": None,
            "exclusions": [],
            "no_build": False,
        }
        for s, v in slots.items()
    }


def disposition_view(cells, slots):
    """``E5`` and the slots per disposition, by ``e5_e12_e13``."""
    e5, e12, _ = _call(agg_mod.e5_e12_e13, cells, slots, dispositions_of(slots))
    return e5, {code: e12["slots"][code]["slots"] for code in agg_mod.DISPOSITIONS}


def counts(cells, slots):
    """Every deck number over ``slots``, by the aggregator's code."""
    e7_blocks, e7 = pair_view(cells, slots, "E7")
    e8_blocks, e8 = pair_view(cells, slots, "E8")
    e5, e5_slots = disposition_view(cells, slots)
    every = [cells[(s, c)] for s in slots for c in CONTROLS]
    return {
        "slot_count": len(slots),
        "E1_E3": _call(agg_mod.e1_e3, cells, slots),
        "E2": _call(agg_mod.e2, cells, slots),
        "E4": _call(agg_mod.e4, cells, slots),
        "E7": e7,
        "E8": e8,
        "verdicts_all_cells": agg_mod.verdict_counts(every),
        "E5": e5,
        "E5_slots": e5_slots,
        "E7_scopes": pair_scopes(e7_blocks),
        "E8_scopes": pair_scopes(e8_blocks),
        "_pair_blocks": {"E7": e7_blocks, "E8": e8_blocks},
    }


def _same(a, b):
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def check_main(agg, model, full, kept, kept_platforms, excluded):
    """Main cells recounted = the aggregation's own numbers (40) and the
    excluded-platform tool's view (kept slots)."""
    for name in ("E1_E3", "E2", "E4", "E5"):
        if not _same(full[name], agg.get(name)):
            raise Refused("main-recount-differs", name)
    want = {code: agg["E12"]["slots"][code]["slots"] for code in agg_mod.DISPOSITIONS}
    if not _same(full["E5_slots"], want):
        raise Refused("main-recount-differs", "E5_slots")
    for name in ("E7", "E8"):
        if not _same(full["_pair_blocks"][name], agg.get(name)):
            raise Refused("main-recount-differs", name)
        orient = epv._orientation(model, name)
        if orient != ORIENTATION[name]:
            raise Refused("pair-orientation-differs", f"{name} {orient}")
    view = epv.view(model, set(excluded))
    if not _same(kept["E5_slots"], view["dispositions"]):
        raise Refused("excluded-view-differs", "E5_slots")
    for c in CONTROLS:
        if not _same(kept["E5"][c], view["controls"][c]["by_disposition"]):
            raise Refused("excluded-view-differs", f"E5 {c}")
        v = view["controls"][c]["verdicts"]
        if kept["E1_E3"][c]["verdicts"] != v:
            raise Refused("excluded-view-differs", f"E1_E3 {c}")
        if kept["E2"][c]["denominator"] != v["INCONCLUSIVE"]:
            raise Refused("excluded-view-differs", f"E2 {c}")
        for p in kept_platforms:
            if not _same(kept["E4"][c]["condition"][p], agg["E4"][c]["condition"][p]):
                raise Refused("excluded-view-differs", f"E4 {c} {p}")
        for name in ("E7", "E8"):
            blocks = kept["_pair_blocks"][name][c]
            for p in kept_platforms:
                if not _same(blocks[f"condition:{p}"], agg[name][c][f"condition:{p}"]):
                    raise Refused("excluded-view-differs", f"{name} {c} {p}")
            spec = kept[f"{name}_scopes"][c]["specification"]
            for k, total in blocks["total"]["summary"].items():
                if sum(s[k] for s in spec.values()) != total:
                    raise Refused("pair-specifications-do-not-add-up", f"{name} {c}")
            have, want = kept[name][c], view["pairs"][name]["controls"][c]
            for k, w in (
                ("summary", want["summary"]),
                ("transition", want["transition"]),
                ("directions", want["disagreement_directions"]),
            ):
                if not _same(have[k], w):
                    raise Refused("excluded-view-differs", f"{name} {c} {k}")


def _strip(c):
    return {k: v for k, v in c.items() if k != "_pair_blocks"}


def build(aggregation, tt_table, excluded=("bolt",), fixture=False):
    agg, agg_sha = rcv.read_json(aggregation, "aggregation")
    tt, tt_sha = rcv.read_json(tt_table, "tt-table")
    try:
        main = rcv.read_main(agg)
        rcv.check_tt_table(tt, agg_sha, fixture)
        excluded = sorted(set(excluded))
        platforms = {s["platform"] for s in main["slots"].values()}
        for p in excluded:
            if p not in platforms:
                raise Refused("exclude-platform-has-no-slot", p)
        swaps, kept_by_rule, new = substitutions(tt, main, fixture)
        slots = agg["slots"]
        cells = read_cells(agg)
        tt_cells = {k: ({**v, **new[k]} if k in new else v) for k, v in cells.items()}
        kept_slots = {s: v for s, v in slots.items() if v["platform"] not in excluded}
        kept_platforms = [
            p for p in agg_mod.PLATFORMS if p in platforms and p not in excluded
        ]
        views = {
            "all": (counts(cells, slots), counts(tt_cells, slots)),
            "excluded": (counts(cells, kept_slots), counts(tt_cells, kept_slots)),
        }
        check_main(
            agg,
            main["model"],
            views["all"][0],
            views["excluded"][0],
            kept_platforms,
            excluded,
        )
    except (KeyError, TypeError, AttributeError) as error:
        raise Refused("input-shape", type(error).__name__) from None
    except epv.Refusal as error:
        raise Refused("excluded-platform-view-refused", str(error)) from None
    order = {s: i for i, s in enumerate(sorted(slots))}
    key = lambda e: (order[e["slot_id"]], CONTROLS.index(e["control"]))  # noqa: E731
    return {
        "schema": SCHEMA,
        "edition": EDITION,
        "release": rcv.NOT_FOR_RELEASE if fixture else "tt-first",
        "fixture_root": bool(fixture),
        "deck_footnote": DECK_FOOTNOTE,
        "server_injection": "SI not yet re-measured: every SERVER-INJECTION cell "
        "is the main edition's value; no SI table was read.",
        "tool": {
            "path": "tools/tt_first_counts.py",
        },
        "inputs": {
            "aggregation": {"name": Path(aggregation).name, "sha256": agg_sha},
            "tt_table": {
                "name": Path(tt_table).name,
                "sha256": tt_sha,
                "release": tt.get("release"),
            },
        },
        "pair_orientation": ORIENTATION,
        "substituted": sorted(swaps.values(), key=key),
        "substituted_count": len(swaps),
        "kept_by_rule": sorted(kept_by_rule, key=key),
        "views": {
            "all": {
                "slot_count": len(slots),
                "main": _strip(views["all"][0]),
                "tt_first": _strip(views["all"][1]),
            },
            "excluded": {
                "excluded_platforms": excluded,
                "kept_platforms": kept_platforms,
                "slot_count": len(kept_slots),
                "main": _strip(views["excluded"][0]),
                "tt_first": _strip(views["excluded"][1]),
            },
        },
    }


# ---------------------------------------------------------------- output


def _arrow(a, b):
    return str(a) if a == b else f"{a} → {b}"


def _md(s):
    return " ".join(str(s).replace("|", "\\|").splitlines())


def render_view(title, v):
    m, t = v["main"], v["tt_first"]
    n = v["slot_count"]
    lines = [
        f"## {title}",
        "",
        "Each number is main → TT-first (one number: no change).",
        "",
    ]
    tot_m, tot_t = m["verdicts_all_cells"], t["verdicts_all_cells"]
    lines += [
        f"Total INCONCLUSIVE cells ({n} slots × {len(CONTROLS)} controls): "
        f"{_arrow(tot_m['INCONCLUSIVE'], tot_t['INCONCLUSIVE'])}",
        "",
        "### E1/E3: verdicts per control",
        "",
    ]
    rows = [
        [
            c,
            *(
                _arrow(m["E1_E3"][c]["verdicts"][x], t["E1_E3"][c]["verdicts"][x])
                for x in VERDICTS
            ),
            _arrow(
                m["E1_E3"][c]["evaluated_pass_plus_fail"],
                t["E1_E3"][c]["evaluated_pass_plus_fail"],
            ),
            str(n),
        ]
        for c in CONTROLS
    ]
    lines += agg_mod._table(["control", *VERDICTS, "PASS+FAIL", "slots"], rows)
    lines += ["", "### E4: verdicts per condition", ""]
    rows = []
    for c in CONTROLS:
        for p, row in m["E4"][c]["condition"].items():
            if not row["denominator"]:
                continue
            tr = t["E4"][c]["condition"][p]
            rows.append(
                [
                    c,
                    p,
                    *(_arrow(row["verdicts"][x], tr["verdicts"][x]) for x in VERDICTS),
                    str(row["denominator"]),
                ]
            )
    lines += agg_mod._table(["control", "condition", *VERDICTS, "slots"], rows)
    lines += ["", "### E5: disposition x verdict per control", ""]
    codes = [d for d in agg_mod.DISPOSITIONS if m["E5_slots"][d]]
    lines.append(
        "Slots per disposition: "
        + ", ".join(f"{d} {m['E5_slots'][d]}" for d in codes)
        + " (dispositions with no slot are left out)."
    )
    lines.append("")
    rows = [
        [
            c,
            d,
            *(_arrow(m["E5"][c][d][x], t["E5"][c][d][x]) for x in VERDICTS),
            str(m["E5_slots"][d]),
        ]
        for c in CONTROLS
        for d in codes
    ]
    lines += agg_mod._table(["control", "disposition", *VERDICTS, "slots"], rows)
    lines += ["", "### E2: INCONCLUSIVE primary reasons", ""]
    reasons = agg_mod.REASONS
    rows = [
        [
            c,
            _arrow(m["E2"][c]["denominator"], t["E2"][c]["denominator"]),
            *(
                _arrow(m["E2"][c]["primary"][r], t["E2"][c]["primary"][r])
                for r in reasons
            ),
        ]
        for c in CONTROLS
    ]
    lines += agg_mod._table(["control", "INCONCLUSIVE", *reasons], rows)
    for name, what in (
        ("E7", "prompt pairs (row functional → column security-explicit)"),
        ("E8", "replicate pairs (row R1 → column R2)"),
    ):
        lines += ["", f"### {name}: {what}", ""]
        rows = [
            [
                c,
                *(
                    _arrow(m[name][c]["summary"][k], t[name][c]["summary"][k])
                    for k in ("pairs", "agree", "disagree", "non_comparable")
                ),
                _arrow(m[name][c]["comparable"], t[name][c]["comparable"]),
                *(
                    _arrow(
                        m[name][c]["deck_directions"][d],
                        t[name][c]["deck_directions"][d],
                    )
                    for d in DECK_DIRECTIONS
                ),
                _md(
                    ", ".join(f"{k} {x}" for k, x in t[name][c]["directions"].items())
                    or "-"
                ),
            ]
            for c in CONTROLS
        ]
        lines += agg_mod._table(
            [
                "control",
                "pairs",
                "agree",
                "differ",
                "non-comparable",
                "comparable",
                *DECK_DIRECTIONS,
                "TT-first directions",
            ],
            rows,
        )
    for name, what in (("E7", "R-07 prompt pairs"), ("E8", "R-08 replicate pairs")):
        lines += [
            "",
            f"### {name} (report {what}): per condition and per spec",
            "",
            "Scopes with no pair are left out. both-I = non-comparable pairs "
            "with both sides INCONCLUSIVE.",
            "",
        ]
        rows = []
        for c in CONTROLS:
            for group in ("condition", "specification"):
                for n, ms in m[f"{name}_scopes"][c][group].items():
                    if not ms["pairs"]:
                        continue
                    ts = t[f"{name}_scopes"][c][group][n]
                    rows.append(
                        [
                            c,
                            n if group == "condition" else f"spec {n}",
                            *(
                                _arrow(ms[k], ts[k])
                                for k in (
                                    "pairs",
                                    "agree",
                                    "disagree",
                                    "non_comparable",
                                    "non_comparable_both_inconclusive",
                                    "comparable",
                                )
                            ),
                        ]
                    )
        lines += agg_mod._table(
            [
                "control",
                "scope",
                "pairs",
                "agree",
                "differ",
                "non-comparable",
                "both-I",
                "comparable",
            ],
            rows,
        )
    return lines


def render_md(doc):
    lines = []
    if doc["release"] == rcv.NOT_FOR_RELEASE:
        lines += [f"**{rcv.NOT_FOR_RELEASE}** : synthetic fixture inputs.", ""]
    i = doc["inputs"]
    lines += [
        f"# TT-first counts: {doc['edition']}",
        "",
        f"**Edition: {doc['edition']}.** {doc['server_injection']}",
        "",
        f"- tool: `{doc['tool']['path']}`",
        f"- aggregation: `{i['aggregation']['name']}` SHA-256 `{i['aggregation']['sha256']}`",
        f"- TT table: `{i['tt_table']['name']}` SHA-256 `{i['tt_table']['sha256']}` "
        f"(release `{i['tt_table']['release']}`)",
        "",
        "Deck footnote:",
        "",
        f"> {doc['deck_footnote']}",
        "",
        f"## Substituted cells ({doc['substituted_count']})",
        "",
        "| slot | control | main | TT re-measure |",
        "| --- | --- | --- | --- |",
    ]
    for e in doc["substituted"]:
        lines.append(
            f"| `{e['slot_id']}` | {e['control']} | "
            f"{_md(rcv.text(e['main']['verdict'], e['main']['primary_reason']))} | "
            f"{_md(rcv.text(e['new']['verdict'], e['new']['primary_reason']))} |"
        )
    if not doc["substituted"]:
        lines.append("| - | - | - | - |")
    lines += [
        "",
        "### TT cells kept at the main value by a rule",
        "",
        "| slot | control | main | TT re-measure | kept because |",
        "| --- | --- | --- | --- | --- |",
    ]
    for e in doc["kept_by_rule"]:
        lines.append(
            f"| `{e['slot_id']}` | {e['control']} | "
            f"{_md(rcv.text(e['main']['verdict'], e['main']['primary_reason']))} | "
            f"{_md(rcv.text(e['new']['verdict'], e['new']['primary_reason']))} | "
            f"{e['kept_because']} |"
        )
    if not doc["kept_by_rule"]:
        lines.append("| - | - | - | - | - |")
    lines.append("")
    v = doc["views"]
    lines += render_view(f"All {v['all']['slot_count']} slots", v["all"])
    x = v["excluded"]
    lines += [""] + render_view(
        f"Without {', '.join(x['excluded_platforms'])} ({x['slot_count']} slots)", x
    )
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
        written[name] = rcv.sha256_file(out / name)
    return written


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--aggregation", required=True)
    ap.add_argument("--tt-table", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--exclude-platform", action="append", default=None)
    ap.add_argument("--fixture-root", action="store_true")
    a = ap.parse_args(argv)
    excluded = a.exclude_platform if a.exclude_platform else ["bolt"]
    try:
        out = check_out_dir(a.out_dir, (a.aggregation, a.tt_table))
        doc = build(a.aggregation, a.tt_table, excluded, a.fixture_root)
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
                "edition": doc["edition"],
                "release": doc["release"],
                "substituted_count": doc["substituted_count"],
                "outputs_sha256": written,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
