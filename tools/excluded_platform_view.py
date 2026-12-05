"""Formal aggregation view with the slots of one or more platforms left out.

Reads a formal ``aggregation.json`` (schema ``is542.aggregation.v1``, made by
``scripts/aggregate_results.py``) read only, drops every slot whose own slot
record has ``platform`` in ``--exclude-platform``, and recounts from the
aggregation's own records:

1. ``slots``: slot count, effective disposition counts, and disposition counts
   per ``prompt_condition`` (functional-failure by prompt type is one row).
2. ``cells``: PASS / FAIL / N/A / INCONCLUSIVE per control over the slots
   that remain.
3. ``E7`` (prompt pairs) and ``E8`` (replicate pairs): the aggregation keeps
   one pair record block per ``condition:<platform>`` scope. A pair never
   spans two platforms (checked: the condition blocks add up to the ``total``
   block, and each condition block's transition margins are the cell verdicts
   of exactly that platform's slots). So "pairs where both slots remain" is
   the sum of the condition blocks of the platforms that remain. Disagreement
   direction is read from the stored transition table (row = first slot of the
   pair, column = second); which slot is first is read from the data (the
   row margins must match the verdicts of one prompt condition, or one
   replicate, in every block), never assumed.

The tool applies no verdict, pairing or agreement rule of its own: it filters
and counts stored records. A missing, unknown or ambiguous field makes it
refuse (exit 2) with a message.

Self-check (always run, before the view): with no slot left out, the recount
must give the aggregation's own 40-slot numbers exactly (E1_E3 verdicts, E5
disposition x verdict, E6 flow per prompt condition, E7 / E8 total blocks).
With slots left out, the remaining disposition counts must also equal the sum
of the remaining platforms' E6 flow blocks.

Output (``--out-dir``, which must not be inside the input folder and must not
already hold the output files): ``excluded-platform-view.json`` and
``excluded-platform-view.md``, both recording the input SHA-256.
"""

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SCHEMA = "is542.aggregation.v1"
DEFAULT_AGGREGATION = Path("out/tables/aggregation.json")  # scripts/rebuild_tables.py
OUT_JSON = "excluded-platform-view.json"
OUT_MD = "excluded-platform-view.md"
PAIR_SUMMARY_KEYS = (
    "pairs",
    "agree",
    "disagree",
    "non_comparable",
    "non_comparable_both_inconclusive",
)
INCONCLUSIVE = "INCONCLUSIVE"
SLOT_FIELDS = ("platform", "specification", "prompt_condition", "replicate")
# Markdown column order only; the JSON keeps the aggregation's own names.
DISPLAY_VERDICTS = ("PASS", "FAIL", "N/A", "INCONCLUSIVE")


class Refusal(Exception):
    pass


def refuse(message):
    raise Refusal(message)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _need(mapping, key, where):
    if not isinstance(mapping, dict) or key not in mapping:
        refuse(f"{where}: field {key!r} is missing")
    return mapping[key]


def _int(value, where):
    if type(value) is not int or value < 0:
        refuse(f"{where}: not a non-negative integer: {value!r}")
    return value


# ---------------------------------------------------------------- reading


def read_model(agg):
    """Check the fields the view needs and return a plain model of them."""
    if _need(agg, "schema", "aggregation") != SCHEMA:
        refuse(f"aggregation: schema is {agg.get('schema')!r}, not {SCHEMA!r}")
    e1 = _need(agg, "E1_E3", "aggregation")
    if not isinstance(e1, dict) or not e1:
        refuse("E1_E3: empty or not an object")
    controls = sorted(e1)
    verdicts = None
    for c in controls:
        v = _need(_need(e1, c, "E1_E3"), "verdicts", f"E1_E3.{c}")
        keys = tuple(sorted(v))
        if verdicts is None:
            verdicts = keys
        elif keys != verdicts:
            refuse(f"E1_E3.{c}: verdict names differ between controls")
    if INCONCLUSIVE not in verdicts:
        refuse("E1_E3: no INCONCLUSIVE verdict name")

    e5 = _need(agg, "E5", "aggregation")
    dispositions = None
    for c in controls:
        table = _need(e5, c, "E5")
        keys = tuple(sorted(table))
        if dispositions is None:
            dispositions = keys
        elif keys != dispositions:
            refuse(f"E5.{c}: disposition names differ between controls")
        for code, row in table.items():
            if tuple(sorted(row)) != verdicts:
                refuse(f"E5.{c}.{code}: verdict names differ from E1_E3")
    if set(e5) != set(controls):
        refuse("E5: controls differ from E1_E3")

    raw_slots = _need(agg, "slots", "aggregation")
    if not isinstance(raw_slots, dict) or not raw_slots:
        refuse("slots: empty or not an object")
    slots = {}
    for sid, rec in raw_slots.items():
        where = f"slots.{sid}"
        s = {f: _need(rec, f, where) for f in SLOT_FIELDS}
        for f in ("platform", "specification", "prompt_condition"):
            if not isinstance(s[f], str) or not s[f]:
                refuse(f"{where}.{f}: not a non-empty string: {s[f]!r}")
        _int(s["replicate"], f"{where}.replicate")
        disp = _need(_need(rec, "disposition", where), "disposition", where)
        if disp not in dispositions:
            refuse(f"{where}: disposition {disp!r} is not an E5 disposition")
        s["disposition"] = disp
        slots[sid] = s
    keys = Counter(tuple(s[f] for f in SLOT_FIELDS) for s in slots.values())
    dup = [k for k, n in keys.items() if n > 1]
    if dup:
        refuse(f"slots: two slots share platform/spec/prompt/replicate {dup[0]}")
    prompts = sorted({s["prompt_condition"] for s in slots.values()})
    replicates = sorted({s["replicate"] for s in slots.values()})
    if len(prompts) != 2 or len(replicates) != 2:
        refuse(
            f"slots: need exactly 2 prompt conditions and 2 replicates, have "
            f"{prompts} and {replicates}"
        )

    raw_cells = _need(agg, "cells", "aggregation")
    if not isinstance(raw_cells, list):
        refuse("cells: not a list")
    cells = {}
    for i, rec in enumerate(raw_cells):
        where = f"cells[{i}]"
        sid = _need(rec, "slot_id", where)
        control = _need(rec, "control", where)
        verdict = _need(rec, "verdict", where)
        if sid not in slots:
            refuse(f"{where}: slot {sid!r} is not in slots")
        if control not in controls:
            refuse(f"{where}: control {control!r} is not in E1_E3")
        if verdict not in verdicts:
            refuse(f"{where}: verdict {verdict!r} is not an E1_E3 verdict")
        if _need(rec, "disposition", where) != slots[sid]["disposition"]:
            refuse(f"{where}: disposition differs from the slot record")
        if (sid, control) in cells:
            refuse(f"{where}: second cell for {sid} {control}")
        cells[(sid, control)] = verdict
    if len(cells) != len(slots) * len(controls):
        refuse(f"cells: {len(cells)} cells, not {len(slots)} x {len(controls)}")

    platforms = sorted({s["platform"] for s in slots.values()})
    pairs = {}
    for name in ("E7", "E8"):
        block = _need(agg, name, "aggregation")
        if set(block) != set(controls):
            refuse(f"{name}: controls differ from E1_E3")
        pairs[name] = {}
        for c in controls:
            scopes = block[c]
            pairs[name][c] = {"total": _pair_block(scopes, "total", name, c, verdicts)}
            for p in platforms:
                key = f"condition:{p}"
                pairs[name][c][p] = _pair_block(scopes, key, name, c, verdicts)
            for key in scopes:
                if key.startswith("condition:") and key[10:] not in platforms:
                    extra = _pair_block(scopes, key, name, c, verdicts)
                    if extra["summary"]["pairs"]:
                        refuse(f"{name}.{c}.{key}: pairs for a platform with no slot")
    e6 = _need(_need(agg, "E6", "aggregation"), "flow", "E6")
    return {
        "controls": controls,
        "verdicts": verdicts,
        "dispositions": dispositions,
        "slots": slots,
        "cells": cells,
        "platforms": platforms,
        "prompts": prompts,
        "replicates": replicates,
        "pairs": pairs,
        "e1": e1,
        "e5": e5,
        "e6_flow": e6,
    }


def _pair_block(scopes, key, name, control, verdicts):
    where = f"{name}.{control}.{key}"
    b = _need(scopes, key, f"{name}.{control}")
    summary = _need(b, "summary", where)
    out = {
        "summary": {
            k: _int(_need(summary, k, where), f"{where}.{k}") for k in PAIR_SUMMARY_KEYS
        }
    }
    t = _need(b, "transition", where)
    if tuple(sorted(t)) != verdicts or any(
        tuple(sorted(r)) != verdicts for r in t.values()
    ):
        refuse(f"{where}.transition: verdict names differ from E1_E3")
    out["transition"] = {
        a: {v: _int(t[a][v], f"{where}.transition") for v in verdicts} for a in verdicts
    }
    if name == "E8":
        sym = _need(b, "symmetric", where)
        out["symmetric"] = {k: _int(v, f"{where}.symmetric") for k, v in sym.items()}
    s = out["summary"]
    if s["agree"] + s["disagree"] + s["non_comparable"] != s["pairs"]:
        refuse(f"{where}: agree + disagree + non_comparable != pairs")
    if sum(sum(r.values()) for r in out["transition"].values()) != s["pairs"]:
        refuse(f"{where}: transition does not add up to pairs")
    if _disagree_from_transition(out["transition"]) != s["disagree"]:
        refuse(f"{where}: transition off-diagonal comparable cells != disagree")
    return out


def _disagree_from_transition(t):
    return sum(_directions(t).values())


def _directions(t):
    """Stored transition cells with two different, non-INCONCLUSIVE verdicts."""
    return {
        f"{a}->{b}": n
        for a, row in t.items()
        for b, n in row.items()
        if a != b and INCONCLUSIVE not in (a, b) and n
    }


# ---------------------------------------------------------------- counting


def _add(blocks, verdicts):
    out = {
        "summary": dict.fromkeys(PAIR_SUMMARY_KEYS, 0),
        "transition": {a: dict.fromkeys(verdicts, 0) for a in verdicts},
    }
    sym = None
    for b in blocks:
        for k in PAIR_SUMMARY_KEYS:
            out["summary"][k] += b["summary"][k]
        for a in verdicts:
            for v in verdicts:
                out["transition"][a][v] += b["transition"][a][v]
        if "symmetric" in b:
            sym = sym if sym is not None else Counter()
            sym.update(b["symmetric"])
            for k in b["symmetric"]:
                sym.setdefault(k, 0)
    if sym is not None:
        out["symmetric"] = dict(sorted(sym.items()))
    return out


def _orientation(m, name):
    """Which slot of a pair is the transition row, read from the data."""
    field = "prompt_condition" if name == "E7" else "replicate"
    values = m["prompts"] if name == "E7" else m["replicates"]
    fits = []
    for first, second in (values, values[::-1]):
        ok = True
        for c in m["controls"]:
            for p in m["platforms"]:
                t = m["pairs"][name][c][p]["transition"]
                rows = {a: sum(t[a].values()) for a in m["verdicts"]}
                cols = {b: sum(t[a][b] for a in m["verdicts"]) for b in m["verdicts"]}
                want_r, want_c = (
                    _verdict_counts(
                        m, c, lambda s, v=v: s["platform"] == p and s[field] == v
                    )
                    for v in (first, second)
                )
                if rows != want_r or cols != want_c:
                    ok = False
        if ok:
            fits.append((first, second))
    if not fits:
        refuse(
            f"{name}: no condition block's transition margins match the cell "
            f"verdicts of one {field} (pair members cannot be read)"
        )
    if len(fits) > 1:
        refuse(
            f"{name}: transition row could be either {field}; direction is ambiguous"
        )
    return {"field": field, "row": fits[0][0], "column": fits[0][1]}


def _verdict_counts(m, control, keep):
    counts = dict.fromkeys(m["verdicts"], 0)
    for sid, s in m["slots"].items():
        if keep(s):
            counts[m["cells"][(sid, control)]] += 1
    return counts


def view(m, excluded):
    """Recount over the slots whose platform is not in ``excluded``."""
    kept_platforms = [p for p in m["platforms"] if p not in excluded]
    kept = {sid: s for sid, s in m["slots"].items() if s["platform"] not in excluded}
    by_prompt = {p: dict.fromkeys(m["dispositions"], 0) for p in m["prompts"]}
    disp = dict.fromkeys(m["dispositions"], 0)
    for s in kept.values():
        disp[s["disposition"]] += 1
        by_prompt[s["prompt_condition"]][s["disposition"]] += 1
    controls = {}
    for c in m["controls"]:
        counts = _verdict_counts(m, c, lambda s: s["platform"] not in excluded)
        table = {d: dict.fromkeys(m["verdicts"], 0) for d in m["dispositions"]}
        for sid, s in kept.items():
            table[s["disposition"]][m["cells"][(sid, c)]] += 1
        controls[c] = {"verdicts": counts, "by_disposition": table}
    pairs = {}
    for name in ("E7", "E8"):
        orient = _orientation(m, name)
        pairs[name] = {"orientation": orient, "controls": {}}
        for c in m["controls"]:
            b = _add([m["pairs"][name][c][p] for p in kept_platforms], m["verdicts"])
            b["disagreement_directions"] = _directions(b["transition"])
            if sum(b["disagreement_directions"].values()) != b["summary"]["disagree"]:
                refuse(f"{name}.{c}: directions do not add up to disagree")
            pairs[name]["controls"][c] = b
    return {
        "platforms_kept": kept_platforms,
        "slots_kept": sorted(kept),
        "slot_count": len(kept),
        "dispositions": disp,
        "dispositions_by_prompt_condition": by_prompt,
        "controls": controls,
        "pairs": pairs,
    }


# ---------------------------------------------------------------- checks


def _flow_dispositions(flow, where, dispositions):
    """Sum an E6 stage_x_disposition block over stages.

    E6 splits protocol-excluded into ``protocol-excluded:<how>``; those are
    added back into ``protocol-excluded``. Any other unknown name refuses."""
    sxd = _need(flow, "stage_x_disposition", where)
    out = dict.fromkeys(dispositions, 0)
    for stage, row in sxd.items():
        for code, n in row.items():
            base = code.split(":", 1)[0]
            if base not in out or (":" in code and base != "protocol-excluded"):
                refuse(f"{where}.{stage}: unknown disposition {code!r}")
            out[base] += _int(n, f"{where}.{stage}.{code}")
    return out


def self_check(m, full):
    """The no-exclusion recount must equal the aggregation's own totals."""
    problems = []

    def same(what, have, want):
        if have != want:
            problems.append(f"{what}: recount {have} != aggregation {want}")

    flow = m["e6_flow"]
    total_flow = _need(flow, "total", "E6.flow")
    same(
        "slot count (E6 flow denominator)",
        full["slot_count"],
        _need(total_flow, "denominator", "E6.flow.total"),
    )
    same(
        "dispositions (E6 flow total)",
        full["dispositions"],
        _flow_dispositions(total_flow, "E6.flow.total", m["dispositions"]),
    )
    for p in m["prompts"]:
        f = _need(
            _need(flow, "prompt_condition", "E6.flow"), p, "E6.flow.prompt_condition"
        )
        same(
            f"dispositions {p} (E6 flow)",
            full["dispositions_by_prompt_condition"][p],
            _flow_dispositions(f, f"E6.flow.prompt_condition.{p}", m["dispositions"]),
        )
    for c in m["controls"]:
        e1 = m["e1"][c]
        same(
            f"{c} slot total (E1_E3)",
            full["slot_count"],
            _need(e1, "total", f"E1_E3.{c}"),
        )
        same(f"{c} verdicts (E1_E3)", full["controls"][c]["verdicts"], e1["verdicts"])
        same(
            f"{c} disposition x verdict (E5)",
            full["controls"][c]["by_disposition"],
            m["e5"][c],
        )
        for code, row in m["e5"][c].items():
            same(f"{c} E5 {code} slots", sum(row.values()), full["dispositions"][code])
        for name in ("E7", "E8"):
            have = dict(full["pairs"][name]["controls"][c])
            have.pop("disagreement_directions")
            same(f"{c} {name} total block", have, m["pairs"][name][c]["total"])
    if problems:
        refuse("self-check failed (no exclusion):\n  " + "\n  ".join(problems))
    return {"passed": True, "slot_count": full["slot_count"]}


def retained_check(m, v):
    want = dict.fromkeys(m["dispositions"], 0)
    cond = _need(m["e6_flow"], "condition", "E6.flow")
    for p in v["platforms_kept"]:
        f = _flow_dispositions(
            _need(cond, p, "E6.flow.condition"),
            f"E6.flow.condition.{p}",
            m["dispositions"],
        )
        for k, n in f.items():
            want[k] += n
    if want != v["dispositions"]:
        refuse(
            f"kept dispositions {v['dispositions']} != E6 flow of kept platforms {want}"
        )


# ---------------------------------------------------------------- output


def render_md(doc):
    v = doc["view"]
    verdicts = doc["verdict_names"]
    if sorted(verdicts) == sorted(DISPLAY_VERDICTS):
        verdicts = list(DISPLAY_VERDICTS)
    lines = [
        "# Formal aggregation without " + ", ".join(doc["excluded_platforms"]),
        "",
        f"- input: `{doc['input']['path']}`",
        f"- input sha256: `{doc['input']['sha256']}`",
        f"- tool sha256: `{doc['tool']['sha256']}`",
        f"- excluded platforms (from slot records): {', '.join(doc['excluded_platforms']) or 'none'}",
        f"- excluded slots: {len(doc['excluded_slots'])}; kept slots: {v['slot_count']}",
        f"- self-check (no exclusion reproduces the aggregation's {doc['self_check']['slot_count']}-slot totals): PASS",
        "",
        "## Slots by disposition",
        "",
        "| disposition | all kept | " + " | ".join(doc["prompt_conditions"]) + " |",
        "| --- | --- | " + " | ".join("---" for _ in doc["prompt_conditions"]) + " |",
    ]
    for d, n in v["dispositions"].items():
        per = [
            str(v["dispositions_by_prompt_condition"][p][d])
            for p in doc["prompt_conditions"]
        ]
        lines.append(f"| {d} | {n} | " + " | ".join(per) + " |")
    lines.append(
        f"| total | {v['slot_count']} | "
        + " | ".join(
            str(sum(v["dispositions_by_prompt_condition"][p].values()))
            for p in doc["prompt_conditions"]
        )
        + " |"
    )
    lines += [
        "",
        f"## Verdicts per control (denominator {v['slot_count']})",
        "",
        "| control | " + " | ".join(verdicts) + " |",
        "| --- | " + " | ".join("---" for _ in verdicts) + " |",
    ]
    for c, x in v["controls"].items():
        lines.append(
            f"| {c} | " + " | ".join(str(x["verdicts"][k]) for k in verdicts) + " |"
        )
    for name, title in (("E7", "prompt pairs"), ("E8", "replicate pairs")):
        o = v["pairs"][name]["orientation"]
        lines += [
            "",
            f"## {name}: {title} (both slots kept)",
            "",
            f"Direction is first -> second: {o['field']} {o['row']} -> {o['column']}.",
            "",
            "| control | pairs | agree | disagree | non-comparable | both INC | disagreement directions |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for c, b in v["pairs"][name]["controls"].items():
            s = b["summary"]
            dirs = (
                ", ".join(
                    f"{k.replace('->', '→')} {n}"
                    for k, n in b["disagreement_directions"].items()
                )
                or "-"
            )
            lines.append(
                f"| {c} | {s['pairs']} | {s['agree']} | {s['disagree']} | "
                f"{s['non_comparable']} | {s['non_comparable_both_inconclusive']} | {dirs} |"
            )
    return "\n".join(lines) + "\n"


def run(aggregation, excluded, out_dir, expect_prefix=None):
    aggregation = Path(aggregation).resolve()
    out_dir = Path(out_dir).resolve()
    if out_dir == aggregation.parent or aggregation.parent in out_dir.parents:
        refuse(f"--out-dir {out_dir} is inside the input folder {aggregation.parent}")
    digest = sha256_file(aggregation)
    if expect_prefix and not digest.startswith(expect_prefix.lower()):
        refuse(f"input sha256 {digest} does not start with {expect_prefix}")
    with open(aggregation, encoding="utf-8") as f:
        agg = json.load(f)
    if sha256_file(aggregation) != digest:
        refuse("input changed while it was read")
    m = read_model(agg)
    excluded = sorted(set(excluded))
    for p in excluded:
        if p not in m["platforms"]:
            refuse(f"no slot record has platform {p!r} (have {m['platforms']})")
    check = self_check(m, view(m, ()))
    v = view(m, set(excluded))
    retained_check(m, v)
    doc = {
        "schema": "is542.excluded-platform-view.v1",
        "tool": {
            "path": "tools/excluded_platform_view.py",
            "sha256": sha256_file(__file__),
        },
        "input": {"path": str(aggregation), "sha256": digest, "schema": agg["schema"]},
        "excluded_platforms": excluded,
        "excluded_slots": sorted(
            s for s, r in m["slots"].items() if r["platform"] in excluded
        ),
        "verdict_names": list(m["verdicts"]),
        "prompt_conditions": m["prompts"],
        "self_check": check,
        "view": v,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = [out_dir / OUT_JSON, out_dir / OUT_MD]
    for p in paths:
        if p.exists():
            refuse(f"output already exists: {p}")
    paths[0].write_text(
        json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    paths[1].write_text(render_md(doc), encoding="utf-8")
    return doc, paths


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--aggregation", default=str(DEFAULT_AGGREGATION))
    ap.add_argument(
        "--exclude-platform",
        action="append",
        default=[],
        help="platform name as written in the slot records (repeatable)",
    )
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--expect-sha256-prefix", default=None)
    a = ap.parse_args(argv)
    try:
        doc, paths = run(
            a.aggregation, a.exclude_platform, a.out_dir, a.expect_sha256_prefix
        )
    except Refusal as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    print(f"input sha256 {doc['input']['sha256']}")
    print(f"self-check PASS ({doc['self_check']['slot_count']} slots reproduced)")
    print(f"kept slots {doc['view']['slot_count']}")
    for p in paths:
        print(f"wrote {p} sha256 {sha256_file(p)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
