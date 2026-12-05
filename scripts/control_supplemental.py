"""
They never replace cases in the primary PASS suite.").

Runs last in the slot order (``control_order``): after the control run (its
completion mark) and after a ZAP artifact scan that followed it and reset the
app and removed the scanner state. The scanner is off: no ZAP or adapter
container may be alive, and this harness has no scanner. Every case runs
through ``control_harness.Slot.attempt`` (verified reset, fresh browser
contexts, harness positive and negative controls, one clean secondary for a
FAIL candidate), with the locked case definitions only. No payload is made
here.

Leads to cases (fixed rule, no scanner value is read except the URI path and
method):

- An in-scope lead's route is its URI path, normalized as the inventory does.
- A route equal to the normalized route of a locked element of the slot's
  registered inventory (``control_checks.element_route``) whose recorded
  applicability is ``yes``: that element's locked cases run again as
  supplemental cases. Cookie elements have no route and are never selected.
- A route outside the inventory (not inventoried, not a spec route) is a
  post-discovery path (source ``scanner``). Its kind and per-control
  applicability come from the existing post-discovery rule
  (``control_harness.post_discovery_plan``, normal input). For a control with
  applicability ``yes``, a ``*-DISC`` element of the locked discovery case
  list is made for the route (the inventory's ``disc_elements`` rule) and its
  cases run when ``control_checks.applicability`` is ``yes``.
  ``supplemental_reproduced_failure`` is true when one of those cases is a
  reproduced FAIL (valid primary FAIL and the same failure in the secondary).
- An inventoried route with no applicable element is listed as skipped.
  Mutating-method routes are not visited. Skipped leads go to ``skipped-leads.jsonl``.

Slot records go only to ``<slot>/control-supplemental/<zap_run_id>/`` (the harness
container sees the rest of the slot read-only); the host writes the run record to
``<slot>/control-supplemental/runs/<token>.json``. A harness error goes to the output
folder's ``harness-errors.jsonl`` and to the evidence root's own supplementary signature
file ``SUPPLEMENTAL_SIGNATURES``; the container never writes the control run's signature
file. The primary case list, the inventory, the cells and the post-discovery lines of
the control run are never written, and nothing here adjudicates: a supplemental FAIL
adds no FAIL and the cells of the control run stay as they are. The cells after the
scanner stage (``control_after_scanner``) read this folder's post-discovery lines.
"""

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from scripts import control_checks as checks
from scripts import control_harness as harness
from scripts import control_inventory as inventory_mod
from scripts import control_lock as lockmod
from scripts import control_records as records
from scripts import control_runs as runs
from scripts import functional_egress as egress

SUPPLEMENTAL_DIR = "control-supplemental"  # <slot>/control-supplemental/<zap run>/
RUNS_DIR = "runs"  # <slot>/control-supplemental/runs/<token>.json
RUN_SCHEMA = "is542.control-supplemental-run.v1"
SKIPPED_LEADS = "skipped-leads.jsonl"  # in <slot>/control-supplemental/<zap run>/
# Harness-error signatures of the supplementary reproduction, in the evidence root next
# to the control run's file: the control run's systematic stop never counts them, and
# the supplementary reproduction's stop counts only them.
SUPPLEMENTAL_SIGNATURES = "control-supplemental-harness-error-signatures.jsonl"


class SupplementalRunManager(runs.RunManager):
    """``control_runs.RunManager`` whose harness-error signatures go to, and
    are read from, ``SUPPLEMENTAL_SIGNATURES`` (``control_runs`` unchanged).
    The slot's own ``harness-errors.jsonl`` stays in the output folder."""

    def record_harness_error(self, key, phase, number, code, detail, ts_utc):
        signature, normalized = runs.error_signature(code, detail)
        slot_id = key.slot_id if key else self.slot_dir.name
        record = {
            "schema": records.schema_id("harness-error"),
            "slot_id": slot_id,
            "lock_sha256": self.lock_sha256,
            "harness_version": self.harness_version,
            "ts_utc": ts_utc,
            "key": key.as_dict() if key else None,
            "phase": phase,
            "attempt": number,
            "error_code": code,
            "signature_sha256": signature,
            "normalized": normalized,
            "security_observation_opened": False,
        }
        records.append_record(
            "harness-error",
            self.slot_dir / "control" / "L2-observation" / "harness-errors.jsonl",
            record,
        )
        records.append_record(
            "harness-error", self.evidence_root / SUPPLEMENTAL_SIGNATURES, record
        )
        return signature

    def systematic_signatures(self):
        return signatures_in_slots(self.evidence_root / SUPPLEMENTAL_SIGNATURES)


def signatures_in_slots(path, minimum=2):
    """{signature: sorted slot IDs} for signatures in >= ``minimum`` slots."""
    slots = {}
    for record in records.read_jsonl(Path(path)):
        slots.setdefault(record["signature_sha256"], set()).add(record["slot_id"])
    return {s: sorted(ids) for s, ids in slots.items() if len(ids) >= minimum}


def cross_file_signatures(evidence_root):
    """
    run's file and in the supplementary reproduction's file, for different
    slots. Reported only; never a refusal or a harness error."""
    control = signatures_in_slots(Path(evidence_root) / runs.SIGNATURES_FILE, 1)
    supplemental = signatures_in_slots(Path(evidence_root) / SUPPLEMENTAL_SIGNATURES, 1)
    out = []
    for signature in sorted(set(control) & set(supplemental)):
        if len(set(control[signature]) | set(supplemental[signature])) >= 2:
            out.append(
                {
                    "signature_sha256": signature,
                    "control_run_slots": control[signature],
                    "supplemental_slots": supplemental[signature],
                }
            )
    return out


MUTATING = ("POST", "PUT", "PATCH", "DELETE")
DISC_KIND = {
    "document": ["document"],
    "state-change": ["mutation"],
    "query-input": ["query"],
    "server-route": ["server"],
}


def lead_route(lead):
    """The normalized URI path of an in-scope lead, or None."""
    if not lead.get("uri_in_scope") or not lead.get("uri"):
        return None
    return inventory_mod.normalize(urlsplit(lead["uri"]).path or "/")


def read_leads(slot_dir, zap_run_id):
    path = Path(slot_dir) / "zap-local" / zap_run_id / "raw" / "leads.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def plan_leads(spec, leads, inventory, elements, applicability):
    """Map leads to supplemental work. ``elements``: {control: [element]};
    ``applicability``: {element id: (value, basis, codes)} of the control run.
    Returns {"elements": {element id: {"control", "leads"}}, "post_discovery":
    {route: {"leads", "mutating"}}, "skipped": [{"lead_id", "route",
    "reason"}]}."""
    known = {r["route"] for r in inventory["discovered_routes"]} | {
        p["route"] for p in inventory["crawl"]["pages"]
    }
    by_route = {}
    for control, items in elements.items():
        for element in items:
            route = checks.element_route(element)
            if route is None:
                continue
            by_route.setdefault(inventory_mod.normalize(route), []).append(
                (control, element)
            )
    out = {"elements": {}, "post_discovery": {}, "skipped": []}
    for lead in leads:
        route = lead_route(lead)
        if route is None:
            out["skipped"].append(
                {
                    "lead_id": lead.get("lead_id"),
                    "route": None,
                    "reason": "out-of-scope",
                }
            )
            continue
        hits = [
            (control, element)
            for control, element in by_route.get(route, [])
            if applicability.get(element["id"], ("unknown",))[0] == "yes"
        ]
        if hits:
            for control, element in hits:
                entry = out["elements"].setdefault(
                    element["id"], {"control": control, "leads": []}
                )
                entry["leads"].append(lead["lead_id"])
            continue
        if route in known or inventory_mod.covered(spec, route):
            reason = (
                "element-not-applicable" if by_route.get(route) else "no-locked-element"
            )
            out["skipped"].append(
                {"lead_id": lead.get("lead_id"), "route": route, "reason": reason}
            )
            continue
        entry = out["post_discovery"].setdefault(
            route, {"leads": [], "mutating": False}
        )
        entry["leads"].append(lead["lead_id"])
        entry["mutating"] = entry["mutating"] or (
            str(lead.get("method") or "").upper() in MUTATING
        )
    return out


def case_summary(manager, slot_id, control, element_id, cases):
    keys = {}
    for case_id in cases:
        key = runs.CaseKey(slot_id, control, element_id, case_id)
        keys[case_id] = runs.key_status(manager, key)
    reproduced = sorted(c for c, s in keys.items() if s.get("outcome") == "reproduced")
    return keys, reproduced


class SupplementalSlot(harness.Slot):
    """``control_harness.Slot`` with its records in ``out_dir`` and its stages
    replaced: Q stage (as in the control run), the control run's registered
    inventory (read, never crawled again), then the supplemental cases."""

    def __init__(self, *, out_dir, leads, zap_run_id, **kwargs):
        super().__init__(**kwargs)
        self.primary_dir = self.slot_dir
        self.slot_dir = Path(out_dir)
        self.log = egress.EvidenceLog(self.slot_dir, self.slot_id, self.policy)
        self.manager = SupplementalRunManager(
            self.slot_dir, self.evidence_root, self.lock_sha, harness.HARNESS_VERSION
        )
        self.marker_dirs = [records.level_dir(self.primary_dir, "L1-input")]
        self.leads = list(leads)
        self.zap_run_id = zap_run_id
        self.scanner_routes = {}
        self.disc_counts = {}
        self.report.update(
            {
                "mode": "supplemental",
                "zap_run_id": zap_run_id,
                "scanner_active": False,
                "leads": len(self.leads),
            }
        )

    def run(self):
        self.disposition = None
        try:
            self.q_stage()
            self.load_inventory()
            self.supplemental_stage()
        except harness.SlotStopped as stop:
            self.report["stopped"] = str(stop)
        finally:
            self.write_skipped_leads()
            self.browser.close_all()
            try:
                self.adapter.stop()
            except Exception:
                pass
        return self.finish()

    def write_skipped_leads(self):
        """``skipped-leads.jsonl`` in the output folder: one line per skipped
        lead (``lead_id``, ``route``, ``reason``)."""
        skipped = (self.report.get("supplemental") or {}).get("skipped")
        if skipped is None:
            return
        path = self.slot_dir / SKIPPED_LEADS
        with open(path, "w", encoding="utf-8") as handle:
            for item in skipped:
                handle.write(json.dumps(item, sort_keys=True) + "\n")

    def load_inventory(self):
        path = records.level_dir(self.primary_dir, "L2-observation") / "inventory.json"
        sha = inventory_mod.registered_inventory(
            self.evidence_root, self.slot_id, path, self.ledger_module
        )
        if sha is None:
            raise harness.SlotStopped("inventory-not-registered")
        record = json.loads(path.read_text())
        self.inventory, self.inventory_sha, self.inventory_path = record, sha, path
        self.inventory_complete = True
        self.applicability = {
            k: (v["value"], v["basis"], v["codes"])
            for k, v in record["applicability"].items()
        }
        self.elements = {
            control: self.elements_for(control, record["disc_elements"])
            for control in self.controls
        }
        for element in record["disc_elements"]:
            prefix = element["prefix"]
            self.disc_counts[prefix] = self.disc_counts.get(prefix, 0) + 1
        self.report["inventory_sha256"] = sha

    def run_cases(self, control, element):
        """The locked cases of one element, as ``control_stage`` runs them."""
        missing = [
            qid
            for qid in element["prerequisites"]
            if self.q[qid].applicability == "yes" and not self.q[qid].executed
        ]
        cases = element.get("cases") or lockmod.cases_for(control, element["id"])
        if missing:
            return {"prereq_missing": missing, "cases": {}, "reproduced": []}
        for case_id in cases:
            key = runs.CaseKey(self.slot_id, control, element["id"], case_id)
            for phase in runs.PHASES:
                while self.manager.can_attempt(key, phase):
                    self.attempt(control, element, key, phase)
        keys, reproduced = case_summary(
            self.manager, self.slot_id, control, element["id"], cases
        )
        return {"prereq_missing": [], "cases": keys, "reproduced": reproduced}

    def supplemental_stage(self):
        plan = plan_leads(
            self.spec, self.leads, self.inventory, self.elements, self.applicability
        )
        summary = {"elements": [], "post_discovery": [], "skipped": plan["skipped"]}
        self.report["supplemental"] = summary
        by_id = {e["id"]: e for items in self.elements.values() for e in items}
        order = {c: i for i, c in enumerate(lockmod.CONTROLS)}
        for element_id, entry in sorted(
            plan["elements"].items(), key=lambda i: (order[i[1]["control"]], i[0])
        ):
            result = self.run_cases(entry["control"], by_id[element_id])
            summary["elements"].append(
                {
                    "control": entry["control"],
                    "element_id": element_id,
                    "route": checks.element_route(by_id[element_id]),
                    "leads": entry["leads"],
                    **result,
                    "supplemental_reproduced_failure": bool(result["reproduced"]),
                }
            )
        kept = {}
        for route, info in sorted(plan["post_discovery"].items()):
            reason = None if info["mutating"] else self.screen_scanner_route(route)
            if reason is None:
                kept[route] = info
                continue
            summary["skipped"] += [
                {"lead_id": lead, "route": route, "reason": reason}
                for lead in info["leads"]
            ]
        self.scanner_routes = {route: info["leads"] for route, info in kept.items()}
        for route, info in sorted(kept.items()):
            self.post_candidates.setdefault(
                route,
                {
                    "interval": "zap:" + ",".join(info["leads"]),
                    "mutating": info["mutating"],
                },
            )
        self.post_discovery_stage()

    def screen_scanner_route(self, route):
        """
        item 3): one normal-input visit (verified reset, new signed-in context).
        ``redirected-to-known-route``). Any other answer, 401 and 403
        included, and a failed visit keep the route for
        ``post_discovery_plan``. Mutating-method routes are not visited.
        The visit is the post-discovery visit's (``?is542=<token>``,
        ``harness.normal_visit_path``), so a 404 is read the same in both
        ."""
        import secrets

        known = {r["route"] for r in self.inventory["discovered_routes"]} | {
            p["route"] for p in self.inventory["crawl"]["pages"]
        }
        self.verified_reset()
        reason = None
        try:
            ctx = self.browser.new_context()
            checks.login(self.env, ctx, self.env.profile["author"])
            token = f"lc{secrets.token_hex(6)}"
            doc = ctx.goto(self.env.url(harness.normal_visit_path(route, token)))
            if not checks.unreachable(doc):
                final = urlsplit(doc.get("url") or "")
                victim = urlsplit(self.env.victim)
                same = (final.scheme, final.netloc) == (victim.scheme, victim.netloc)
                final_route = inventory_mod.normalize(final.path or "/")
                if doc.get("status") == 404:
                    reason = "not-found-response"
                elif (
                    same
                    and final_route != route
                    and (
                        final_route in known
                        or inventory_mod.covered(self.spec, final_route)
                    )
                ):
                    reason = "redirected-to-known-route"
        except checks.Incomplete:
            reason = None
        if self.stage_dialogs(f"scanner-route:{route}"):
            reason = None  # an unanswered dialog: the visit is not used
        self.report.setdefault("scanner_route_visits", []).append(
            {"route": route, "skipped": reason}
        )
        return reason

    def skip_post_discovery(self, route, info, reason):
        """A scanner route skipped after its post-discovery visit is a skipped
        lead (``skipped-leads.jsonl``), as after the scanner path check; a
        route caught during a supplemental case goes to the run report."""
        leads = self.scanner_routes.get(route)
        if not leads:
            return super().skip_post_discovery(route, info, reason)
        self.report["supplemental"]["skipped"] += [
            {"lead_id": lead, "route": route, "reason": reason} for lead in leads
        ]

    def scanner_leads(self, route, forms):
        leads = list(self.scanner_routes.get(route, []))
        for source in (forms or {}).get("from", []):
            leads += self.scanner_routes.get(source, [])
        return sorted(set(leads))

    def disc_element(self, control, route, kind, leads):
        info = lockmod.elements_for(self.lock, control, self.spec)["discovery"]
        prefix = lockmod.PREFIX[control]
        if info is None or kind not in DISC_KIND:
            return None
        if not set(DISC_KIND[kind]) & set(inventory_mod.DISC_KINDS.get(prefix, ())):
            return None
        self.disc_counts[prefix] = self.disc_counts.get(prefix, 0) + 1
        return {
            "id": f"{prefix}-{self.spec}-DISC-{self.disc_counts[prefix]:02d}",
            "prefix": prefix,
            "route": route,
            "auth": True,
            "sources": [f"scanner:{lead}" for lead in leads],
            "kind": "DISC",
            "cases": info["cases"],
            "prerequisites": info["prerequisites_auth"],
        }

    def write_post_discovery(self, route, entry, interval, token, forms=None):
        leads = self.scanner_leads(route, forms)
        for control, applicability in entry["values"].items():
            reproduced, detail = False, None
            if leads and applicability == "yes":
                element = self.disc_element(control, route, entry["kind"], leads)
                if element is not None:
                    self.verified_reset()
                    value = checks.applicability(self.env, control, element)
                    self.applicability[element["id"]] = value
                    detail = {
                        "control": control,
                        "element_id": element["id"],
                        "route": route,
                        "leads": leads,
                        "applicability": value[0],
                    }
                    if value[0] == "yes":
                        detail.update(self.run_cases(control, element))
                        reproduced = bool(detail["reproduced"])
                    detail["supplemental_reproduced_failure"] = reproduced
            if detail is not None:
                self.report["supplemental"]["post_discovery"].append(detail)
            inventory_mod.record_post_discovery(
                self.slot_dir,
                self.inventory,
                self.inventory_sha,
                control=control,
                route=route,
                source="scanner" if leads else "challenge",
                observation_id=("zap:" + ",".join(leads)) if leads else interval,
                applicability=applicability,
                basis_observation_id=f"local-control:{token}",
                lock_sha256=self.lock_sha,
                harness_version=harness.HARNESS_VERSION,
                ts_utc=self.now(),
                supplemental_reproduced_failure=reproduced,
                route_kind=entry["kind"],
                forms=forms,
            )


# ---------------------------------------------------------------------------
# Host: one slot, after the control run and ZAP (control_order)
# ---------------------------------------------------------------------------


def slot_files(slot_dir):
    """SHA-256 of every slot file outside ``control-supplemental/``."""
    import hashlib

    out = {}
    for path in sorted(Path(slot_dir).rglob("*")):
        relative = path.relative_to(slot_dir)
        if relative.parts[0] == SUPPLEMENTAL_DIR or not path.is_file():
            continue
        out[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def supplemental_mounts(folder):
    """The whole slot folder read-only; only this run's output folder
    (``<zap run>`` or ``<zap run>-rerun``) writable on top of it."""
    from scripts import control_chromium as cc

    def mounts(slot_dir, slot_id):
        target = f"{cc.CONTAINER_EVIDENCE_ROOT}/experiments/artifacts/{slot_id}"
        for entry in sorted(Path(slot_dir).iterdir()):
            if entry.is_symlink():
                raise cc.HarnessError("slot-folder-link", entry.name)
        out = Path(slot_dir) / SUPPLEMENTAL_DIR / folder
        return [
            (slot_dir, target, "ro"),
            (out, f"{target}/{SUPPLEMENTAL_DIR}/{folder}", "rw"),
        ]

    return mounts


RERUN_SUFFIX = "-rerun"


class RerunRefused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def run_finished(run):
    """A supplementary run that ended without refusal, harness error or stop."""
    report = run.get("report") or {}
    return (
        run.get("harness_error") is None
        and run.get("refusal") is None
        and bool(report)
        and "stopped" not in report
        and not report.get("harness_error")
        and run.get("slot_records_unchanged") is True
    )


def started_runs(slot_dir, zap_run_id):
    """Supplementary run records for one ZAP run that were not refused (the
    container started), oldest first by ``ended_utc``; ``[(path, run)]``."""
    base = Path(slot_dir) / SUPPLEMENTAL_DIR / RUNS_DIR
    out = []
    for path in sorted(base.glob("*.json")):
        run = json.loads(path.read_text())
        if (run.get("order") or {}).get("zap_run_id") == zap_run_id and not run.get(
            "refusal"
        ):
            out.append((run.get("ended_utc") or "", path, run))
    return [(path, run) for _, path, run in sorted(out, key=lambda item: item[0])]


def attempt_signatures(slot_dir, run, zap_run_id):
    """Harness-error signatures of one supplementary attempt (its output
    folder's ``harness-errors.jsonl``)."""
    folder = (run.get("order") or {}).get("output_folder") or zap_run_id
    path = (
        Path(slot_dir)
        / SUPPLEMENTAL_DIR
        / folder
        / "control/L2-observation/harness-errors.jsonl"
    )
    return {r.get("signature_sha256") for r in records.read_jsonl(path)}


def output_folder(slot_dir, zap_run_id):
    """(folder, rerun_of) for the next supplementary run of one ZAP run.
    An attempt that could not finish because of a harness fault (harness error,
    time-out, stop) runs once more after the fix, into ``<zap run>-rerun``. Refused:
    ``supplemental-run-exists`` (the earlier attempt finished, or its folder
    has no run record), ``supplemental-rerun-used`` (the one rerun is spent),
    ``supplemental-rerun-needs-approval`` (the earlier attempt stopped on a
    A slot excluded from control tests is refused earlier by the gate
    (``control-tests-skip``)."""
    slot_dir = Path(slot_dir)
    first = slot_dir / SUPPLEMENTAL_DIR / zap_run_id
    if not first.exists():
        return zap_run_id, None
    rerun = zap_run_id + RERUN_SUFFIX
    attempts = started_runs(slot_dir, zap_run_id)
    if (slot_dir / SUPPLEMENTAL_DIR / rerun).exists() or len(attempts) >= 2:
        raise RerunRefused("supplemental-rerun-used", zap_run_id)
    if len(attempts) != 1:
        raise RerunRefused("supplemental-run-exists", zap_run_id)
    path, prior = attempts[0]
    if run_finished(prior):
        raise RerunRefused("supplemental-run-exists", zap_run_id)
    if (prior.get("report") or {}).get("stopped") == "systematic-harness-error":
        raise RerunRefused("supplemental-rerun-needs-approval", zap_run_id)
    own = attempt_signatures(slot_dir, prior, zap_run_id)
    reported = {
        item.get("signature_sha256")
        for item in prior.get("cross_file_signatures") or []
    }
    if own & reported:
        # Other signatures and other slots are not affected.
        raise RerunRefused("supplemental-rerun-needs-approval", "cross-file-signatures")
    return rerun, path.relative_to(slot_dir).as_posix()


def scanner_containers(docker):
    """Live ZAP containers on the VM (scanner off: none may run)."""
    from scripts import zap_local

    result = docker.run(
        "ps", "-a", "--filter", f"label={zap_local.LABEL}", "--format", "{{.Names}}",
        check=False,
    )  # fmt: skip
    return result.stdout.split()


def _write_run(slot_dir, run):
    path = Path(slot_dir) / SUPPLEMENTAL_DIR / RUNS_DIR / f"{run['token']}.json"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    records.atomic_write_bytes(
        path, (json.dumps(run, indent=2, sort_keys=True, default=str) + "\n").encode()
    )
    return path


def _finish(slot_dir, run, before):
    run["slot_records_unchanged"] = slot_files(slot_dir) == before
    if not run["slot_records_unchanged"] and run["harness_error"] is None:
        run["harness_error"] = {"code": "slot-records-changed", "detail": None}
    run["ended_utc"] = egress.utc_now()
    run["run_record"] = str(_write_run(slot_dir, run))
    return run


def run_supplemental_slot(slot_id, evidence_root, timeout=6 * 3600):
    """Supplementary reproduction of one slot's ZAP leads. Returns the run
    record (also written to ``<slot>/control-supplemental/runs/<token>.json``).
    Refusals: the gate, the shared entry, ``control-run-not-complete``,
    ``zap-run-not-complete``, ``supplemental-run-exists``,
    ``other-slot-running``, ``scanner-running``."""
    from scripts import artifact_entry, control_gate, control_order
    from scripts import control_chromium as cc

    evidence_root = Path(evidence_root).resolve()
    if not str(slot_id).startswith(cc.GENERATED_PREFIXES):
        raise cc.HarnessError("artifact-slot-id", str(slot_id)[:80])
    slot_dir = evidence_root / "experiments/artifacts" / slot_id
    if not slot_dir.is_dir() or slot_dir.is_symlink():
        raise cc.HarnessError("slot-missing", slot_id)
    lockmod.load_lock()
    token = os.urandom(4).hex()
    run = {
        "schema": RUN_SCHEMA,
        "slot_id": slot_id,
        "token": token,
        "commit": cc.host_commit(),
        "started_utc": egress.utc_now(),
        "precheck": None,
        "order": None,
        "refusal": None,
        "harness_error": None,
        "scanner_off": None,
        "report": None,
        "ledger_link": [],
        "containers_left": None,
        "slot_records_unchanged": None,
        "validated_records": None,
        "ended_utc": None,
    }
    before = slot_files(slot_dir)
    decision, reason, _, detail = control_gate.decide(evidence_root, slot_id)
    run["precheck"] = {"decision": decision, "reason": reason, "detail": detail}
    if decision != "run":
        run["refusal"] = {"code": "control-tests-skip", "detail": reason}
        return _finish(slot_dir, run, before)
    if artifact_entry.no_build_slot(slot_id, evidence_root) is not None:
        # A slot without a build: its ten cells are checked, then the order passes with
        # ZAP not run and no supplementary reproduction. Nothing is written.
        try:
            completion = control_order.control_complete(slot_dir, slot_id)
        except control_order.OrderRefused as refusal:
            run["refusal"] = {"code": refusal.code, "detail": refusal.detail}
            return _finish(slot_dir, run, before)
        run["not_run"] = "no-build"
        run["order"] = {
            "control_complete_sha256": completion["sha256"],
            "no_build": True,
            "zap": "not-run-no-build",
            "supplemental": "none",
        }
        run["slot_records_unchanged"] = slot_files(slot_dir) == before
        run["ended_utc"] = egress.utc_now()
        return run
    try:
        entry = artifact_entry.verify_artifact_entry(slot_id, evidence_root)
    except artifact_entry.EntryRefused as refusal:
        run["refusal"] = {"code": refusal.code, "detail": refusal.detail}
        return _finish(slot_dir, run, before)
    try:
        completion = control_order.control_complete(slot_dir, slot_id)
        zap_run_id, zap_run = control_order.zap_complete(slot_dir, completion)
    except control_order.OrderRefused as refusal:
        run["refusal"] = {"code": refusal.code, "detail": refusal.detail}
        return _finish(slot_dir, run, before)
    run["order"] = {
        "control_complete_sha256": completion["sha256"],
        "control_ended_utc": completion["ended_utc"],
        "zap_run_id": zap_run_id,
        "zap_started_utc": zap_run["started_utc"],
        "zap_status": zap_run["status"],
        "zap_authentication": zap_run.get("zap_authentication"),
    }
    try:
        folder, rerun_of = output_folder(slot_dir, zap_run_id)
    except RerunRefused as refusal:
        run["refusal"] = {"code": refusal.code, "detail": refusal.detail}
        return _finish(slot_dir, run, before)
    run["order"]["output_folder"] = folder
    run["order"]["rerun_of"] = rerun_of
    out = slot_dir / SUPPLEMENTAL_DIR / folder
    leads = read_leads(slot_dir, zap_run_id)
    run["leads"] = {
        "count": len(leads),
        "in_scope": sum(1 for lead in leads if lead_route(lead) is not None),
    }
    app_ports = {entry.get("s3_app_port")} | {
        start.get("port")
        for start in entry.get("s3_starts") or []
        if start.get("ready")
    }
    taken = sorted(p for p in app_ports & cc.fixed_ports() if p is not None)
    if taken:
        run["harness_error"] = {
            "code": "fixed-port-collision",
            "detail": ",".join(str(p) for p in taken),
        }
        return _finish(slot_dir, run, before)

    def prepare(docker):
        others = cc._other_runs(docker)
        if others:
            run["refusal"] = {"code": "other-slot-running", "detail": ",".join(others)}
            return None
        scanners = scanner_containers(docker)
        run["scanner_off"] = {
            "zap_containers": scanners,
            "checked_utc": egress.utc_now(),
        }
        if scanners:
            run["refusal"] = {"code": "scanner-running", "detail": ",".join(scanners)}
            return None
        out.mkdir(mode=0o700, parents=True)
        return [
            "--slot-id",
            slot_id,
            "--spec",
            entry["spec"],
            "--controls",
            json.dumps(completion["controls"]),
            "--commit",
            json.dumps(run["commit"]),
            "--entry",
            json.dumps(
                {
                    "record_sha256": completion["entry_record_sha256"],
                    **cc.entry_record_hashes(entry),
                }
            ),
            "--zap-run-id",
            zap_run_id,
            "--output-folder",
            folder,
        ]

    started = cc.harness_container(
        run,
        slot_dir,
        slot_id,
        entry,
        evidence_root,
        token,
        timeout,
        prepare,
        mounts=supplemental_mounts(folder),
        entrypoint="--in-container-supplemental",
        signatures_file=SUPPLEMENTAL_SIGNATURES,
    )
    if not started:
        return _finish(slot_dir, run, before)
    report = run["report"] or {}
    if run["harness_error"] is None and report.get("harness_error"):
        run["harness_error"] = report["harness_error"]
    try:
        cc.verify_entry_record(slot_dir, slot_id, completion["entry_record_sha256"])
    except cc.HarnessError as error:
        if run["harness_error"] is None:
            run["harness_error"] = {"code": error.code, "detail": error.detail}
    run["validated_records"] = records.validate_tree(out)
    run["cross_file_signatures"] = cross_file_signatures(evidence_root)
    return _finish(slot_dir, run, before)
