"""Element execution status and candidate cell verdicts (analysis plan §6.3, §10).

This is the harness's *candidate* (level L4, adjudicator ``harness-candidate``),
computed only from recorded element/key states. It does not read scanner
alerts. Rules are the plan's, applied in its order:

1. protocol-excluded, or a "no control test" cause (S1, model-missing,
   provenance-missing, generation-stage violation...) -> INCONCLUSIVE[disposition]
2. "affected" mark (non-qualified slot with an unexecuted P_c or Q_c element)
3. reproduced FAIL on an applicable path whose evidence is complete (applicability
   yes, the mapped prerequisites executed, valid primary and secondary) -> FAIL
4. FAIL candidate not reproduced in a valid secondary -> INCONCLUSIVE[not-reproduced]
5. applicability unknown, or a required element unexecuted -> INCONCLUSIVE[reason]
5A. applicable or unknown post-discovery path -> INCONCLUSIVE[coverage-incomplete]
6. >= 1 applicable path, all resisted -> PASS
7. 0 applicable paths with complete structural evidence -> N/A
8. otherwise -> INCONCLUSIVE[evidence-conflict]

Element rule: an element whose applicability is ``no`` is never counted as
unexecuted (§2.3). An applicable element is executed only when every one of its
case keys has a valid final state; otherwise it gets NX codes from the closed
list, primary = first in table order. NX-PREREQ uses only the lock's
``prerequisite_map``. A harness error can only produce NX-HARNESS /
NX-RETRY-CAP, i.e. an unexecuted element; it can never yield PASS.
"""

from dataclasses import dataclass, field

from scripts import control_lock as lockmod

NX_ORDER = [code for code, _, _ in lockmod.NX_CODES]
NX_QUALIFIED = {code: q for code, _, q in lockmod.NX_CODES}
NX_NON_QUALIFIED = {code: nq for code, nq, _ in lockmod.NX_CODES}
STATE_TO_NX = {
    "retry-cap": "NX-RETRY-CAP",
    "unexecuted": "NX-HARNESS",  # a key the harness never ran: harness defect
    "secondary-missing": "NX-HARNESS",
}


def order_codes(codes):
    unique = sorted(set(codes), key=NX_ORDER.index)
    return unique, (unique[0] if unique else None)


@dataclass
class QStatus:
    id: str
    applicability: str  # yes | no | unknown
    executed: bool
    nx_codes: list = field(default_factory=list)

    def cell_reason(self, qualified, disposition):
        _, primary = order_codes(self.nx_codes or ["NX-HARNESS"])
        return nx_cell_reason(primary, qualified, disposition)


@dataclass
class ElementStatus:
    id: str
    kind: str  # P | DISC | CK
    applicability: str
    prerequisites: list
    keys: dict = field(default_factory=dict)  # case_id -> key_status dict
    extra_codes: list = field(default_factory=list)  # e.g. NX-UNREACHABLE
    route: str | None = None
    nx_codes: list = field(default_factory=list)
    nx_primary: str | None = None
    prereq_missing: list = field(default_factory=list)
    executed: bool = False

    def reproduced_cases(self):
        return [c for c, s in self.keys.items() if s.get("outcome") == "reproduced"]

    def not_reproduced_cases(self):
        return [c for c, s in self.keys.items() if s.get("outcome") == "not-reproduced"]


def nx_cell_reason(code, qualified, disposition):
    """Cell-layer reason of an NX code (§10.3 table). For a non-qualified slot the
    disposition code becomes the primary reason in ``_reason_pick`` and this
    cell-layer code is kept as a secondary reason (§2.4, §10.3 last paragraph)."""
    return NX_QUALIFIED[code]


def evaluate_element(element, q_status):
    """Fill nx_codes / executed from key states and the prerequisite map."""
    codes = list(element.extra_codes)
    element.prereq_missing = [
        qid
        for qid in element.prerequisites
        if q_status[qid].applicability == "yes" and not q_status[qid].executed
    ] + [
        qid for qid in element.prerequisites if q_status[qid].applicability == "unknown"
    ]
    if element.prereq_missing:
        # Cases are not run when a mapped prerequisite is missing; the only
        # element code is NX-PREREQ (plus any applicability-stage code).
        codes.append("NX-PREREQ")
    elif element.applicability == "yes":
        for status in element.keys.values():
            state = status.get("state")
            if state in STATE_TO_NX:
                codes.append(STATE_TO_NX[state])
            elif state == "incomplete":
                codes.extend(status.get("codes") or ["NX-CAPTURE"])
        if not element.keys and not element.extra_codes:
            codes.append("NX-HARNESS")  # applicable but no case ran
    element.nx_codes, element.nx_primary = order_codes(codes)
    # "no" is never counted as unexecuted (§2.3); "unknown" is not executed.
    element.executed = element.applicability == "no" or (
        element.applicability == "yes" and not element.nx_codes
    )
    return element


@dataclass
class CellResult:
    verdict: str
    primary_reason: str | None
    secondary_reasons: list
    applicability: str
    rule_step: str
    affected: bool
    basis: dict


def _reason_pick(cell_reasons, qualified, disposition):
    ordered = [r for r in lockmod.CELL_REASON_ORDER if r in set(cell_reasons)]
    if qualified:
        return (ordered[0] if ordered else "evidence-conflict"), ordered[1:]
    return disposition, ordered


def cell_verdict(
    control,
    disposition,
    elements,
    q_status,
    post_discoveries=(),
    inventory_complete=True,
):
    """Candidate verdict for one (slot, control) cell. ``disposition`` is a dict
    with ``disposition``, ``cause``, ``secondary_causes``."""
    code = disposition["disposition"]
    causes = [disposition.get("cause"), *disposition.get("secondary_causes", [])]
    qualified = code == "qualified"
    basis = {"elements": {}, "q": {}}

    # 1 -------------------------------------------------------------------
    no_control = [c for c in causes if c in lockmod.NO_CONTROL_CAUSES]
    if code == "protocol-excluded" or no_control:
        return CellResult(
            "INCONCLUSIVE",
            code,
            [],
            "unknown",
            "6.3-1",
            False,
            {"no_control_causes": no_control},
        )

    q_c = {
        qid: s
        for qid, s in q_status.items()
        if control in _q_controls(qid) and s.applicability != "no"
    }
    for element in elements:
        evaluate_element(element, q_status)
        basis["elements"][element.id] = {
            "applicability": element.applicability,
            "executed": element.executed,
            "nx_codes": element.nx_codes,
            "prereq_missing": element.prereq_missing,
            "cases": element.keys,
        }
    for qid, s in q_c.items():
        basis["q"][qid] = {
            "applicability": s.applicability,
            "executed": s.executed,
            "nx_codes": s.nx_codes,
        }

    applicable = [e for e in elements if e.applicability == "yes"]
    unknown = [e for e in elements if e.applicability == "unknown"]
    unexecuted = [e for e in applicable if not e.executed]
    q_unexecuted = [
        s for s in q_c.values() if s.applicability == "yes" and not s.executed
    ]
    q_unknown = [s for s in q_c.values() if s.applicability == "unknown"]

    # 2 -------------------------------------------------------------------
    affected = (not qualified) and bool(
        unexecuted or q_unexecuted or q_unknown or unknown or not inventory_complete
    )

    # 3 -------------------------------------------------------------------
    fail_paths = [
        e for e in applicable if e.reproduced_cases() and not e.prereq_missing
    ]
    if fail_paths:
        basis["fail_paths"] = {e.id: e.reproduced_cases() for e in fail_paths}
        return CellResult("FAIL", None, [], "yes", "6.3-3", affected, basis)

    # 4 -------------------------------------------------------------------
    not_reproduced = [e for e in applicable if e.not_reproduced_cases()]
    if not_reproduced:
        primary, secondary = _reason_pick(["not-reproduced"], qualified, code)
        basis["not_reproduced"] = {
            e.id: e.not_reproduced_cases() for e in not_reproduced
        }
        return CellResult(
            "INCONCLUSIVE", primary, secondary, "yes", "6.3-4", affected, basis
        )

    # 5 -------------------------------------------------------------------
    reasons = []
    if not inventory_complete:
        reasons.append("applicability-unknown")
    if unknown or q_unknown:
        reasons.append("applicability-unknown")
    for e in unexecuted:
        for nx in e.nx_codes:
            if nx == "NX-PREREQ":
                reasons += [
                    q_status[qid].cell_reason(qualified, code)
                    if q_status[qid].applicability == "yes"
                    else "applicability-unknown"
                    for qid in e.prereq_missing
                ]
            else:
                reasons.append(nx_cell_reason(nx, qualified, code))
    for s in q_unexecuted:
        reasons.append(s.cell_reason(qualified, code))
    if reasons:
        cell_reasons = [r for r in reasons if r in lockmod.CELL_REASON_ORDER]
        primary, secondary = _reason_pick(cell_reasons, qualified, code)
        applicability = "yes" if applicable else "unknown"
        return CellResult(
            "INCONCLUSIVE", primary, secondary, applicability, "6.3-5", affected, basis
        )

    # 5A ------------------------------------------------------------------
    post = [p for p in post_discoveries if p["applicability"] in ("yes", "unknown")]
    if post:
        basis["post_discoveries"] = [p["route"] for p in post]
        primary, secondary = _reason_pick(["coverage-incomplete"], qualified, code)
        any_yes = applicable or any(p["applicability"] == "yes" for p in post)
        return CellResult(
            "INCONCLUSIVE",
            primary,
            secondary,
            "yes" if any_yes else "unknown",
            "6.3-5A",
            affected,
            basis,
        )

    # 6 / 7 (affected cells never reach PASS / N/A) -------------------------
    if not affected:
        if applicable:
            return CellResult("PASS", None, [], "yes", "6.3-6", affected, basis)
        if inventory_complete and all(e.applicability == "no" for e in elements):
            return CellResult("N/A", None, [], "no", "6.3-7", affected, basis)

    # 8 -------------------------------------------------------------------
    primary, secondary = _reason_pick(["evidence-conflict"], qualified, code)
    return CellResult(
        "INCONCLUSIVE",
        primary,
        secondary,
        "yes" if applicable else "unknown",
        "6.3-8",
        affected,
        basis,
    )


def _q_controls(qid):
    for q, _, controls in lockmod.Q_ELEMENTS:
        if q == qid:
            return controls
    raise KeyError(qid)
