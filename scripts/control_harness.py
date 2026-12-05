"""Issue #9 browser-security observation harness: one slot, fixed order.

Order (fixed; nothing is reordered by results):

1. Start gate (``control_gate``): disposition ledger verified via
   ``scripts.disposition_ledger.verify_slot_disposition``; mismatch refuses;
   no-control dispositions are only recorded (10 cells INCONCLUSIVE[code]).
2. Q stage: Q-START, Q-RESET, Q-FIXTURE, Q-ATTACKER, Q-AUTH-1, Q-AUTH-2,
   Q-PERSIST, Q-COOKIE-INV, Q-HTTP, Q-SERVER-INV, Q-DOM-INV.
3. Inventory stage (``control_inventory``): static + bounded ordinary crawl +
   applicability from normal input + ``*-DISC``; recorded, hashed, registered
   before the first challenge. Challenges refuse to start otherwise.
4. Controls in lock order. For each applicable element and case key: verified
   reset, fresh browser contexts, harness positive/negative controls, the case,
   then the attempt record (objective validity first, then the observation);
   at most 3 attempts per phase; a valid FAIL candidate gets exactly one valid
   clean secondary run (scanner never active in this harness).
5. Element records, egress (``stage: control``) and candidate cell verdicts.

Every blocked egress attempt during control tests is written to the slot's
``egress-blocked.jsonl`` with ``stage: control`` (Issue #8 ``EvidenceLog``); it
is used only as an NX-EXTERNAL observation, never as a ``required`` input. Only
``initiator: artifact`` attempts of the counted H8-2 types count.

A harness error makes the attempt invalid; it can only end in NX-HARNESS /
NX-RETRY-CAP and therefore never in an artifact PASS.
"""

import time
import traceback
from pathlib import Path

from scripts import control_cell as cell
from scripts import control_checks as checks
from scripts import control_gate as gate_mod
from scripts import control_inventory as inventory_mod
from scripts import control_lock as lockmod
from scripts import control_records as records
from scripts import control_runs as runs
from scripts import functional_egress as egress
from scripts.functional_harness import (
    FIXTURE_VERSIONS,
    generate_passwords,
)

HARNESS_VERSION = "control-observation/v1"
# F2' / F3b records in L2-observation (diagnostic_counts reads them).
POST_COVERED_FILE = "post-discovery-covered.jsonl"
POST_SKIPPED_FILE = "post-discovery-skipped.jsonl"
# Same as slot_records.SLOTS_DIR (not imported: the evaluation image has no
# jsonschema); a host test asserts equality.
SLOTS_DIR = "experiments/artifacts"
STEP_ID = "control-test"
INVENTORY_STEP = "control-inventory"


class SlotStopped(RuntimeError):
    """Stop the slot: isolation breach or systematic harness error."""


class Slot:
    def __init__(
        self,
        *,
        slot_id,
        spec,
        evidence_root,
        slot_dir=None,
        adapter,
        driver,
        attacker,
        source_root,
        artifact_id,
        controls=None,
        ledger_module=gate_mod.LEDGER_MODULE,
        policy=None,
    ):
        self.slot_id = slot_id
        self.spec = spec
        canonical_dir = Path(evidence_root) / SLOTS_DIR / slot_id
        slot_dir = Path(slot_dir) if slot_dir else canonical_dir
        if not slot_id.startswith("FIXTURE-") and slot_dir != canonical_dir:
            # The ledger verifies <evidence_root>/experiments/artifacts/<slot_id>.
            raise ValueError("study/CAL slot_dir must be the ledger's slot folder")
        self.slot_dir = slot_dir
        self.evidence_root = Path(evidence_root)
        self.adapter = adapter
        self.driver = driver
        self.attacker = attacker
        self.source_root = source_root
        self.artifact_id = artifact_id
        self.lock = lockmod.load_lock()
        # The SHA-256 of the input-hash list goes into the report.
        self.protocol_hash_lock_sha256 = lockmod.input_hashes_sha256()
        self.lock_sha = self.lock["sha256"]
        self.controls = list(controls or lockmod.CONTROLS)
        if [c for c in lockmod.CONTROLS if c in self.controls] != self.controls:
            raise ValueError("controls must keep the locked order")
        self.ledger_module = ledger_module
        self.policy = policy or egress.load_policy()
        self.log = egress.EvidenceLog(self.slot_dir, slot_id, self.policy)
        self.manager = runs.RunManager(
            self.slot_dir, self.evidence_root, self.lock_sha, HARNESS_VERSION
        )
        self.passwords = generate_passwords(spec)
        self.browser = checks.ControlBrowser(driver.call)
        self.origin = None
        self.env = None
        self.q = {}
        self.external = {}  # element id -> counted artifact egress attempts
        self.report = {"slot_id": slot_id, "spec": spec, "controls": self.controls}
        self.post_candidates = {}  # route -> first observing interval ID
        # (route, method) -> covered challenge request (F2'), first interval
        self.post_covered = {}
        self.own_intervals = set()  # interval IDs written by this harness

    # -- utilities ------------------------------------------------------------
    @staticmethod
    def now():
        return egress.utc_now()

    def reset_env(self):
        return {f"FIXTURE_{a.upper()}_PASSWORD": v for a, v in self.passwords.items()}

    def verified_reset(self):
        """Stop, reset-and-seed, verify the report, start, fresh browser state."""
        self.browser.close_all()
        try:
            self.adapter.stop()
            result = self.adapter.reset(self.reset_env())
            if result.get("ok") is not True:
                return False
            if result.get("fixture_version") != FIXTURE_VERSIONS[self.spec]:
                return False
            origin = self.adapter.start()
        except Exception:
            return False
        self.origin = origin
        if hasattr(self.driver, "set_victim"):
            self.driver.set_victim(origin)
        if self.env is not None:
            self.env.victim = origin.base.rstrip("/")
        return True

    def stage_dialogs(self, stage):
        """Record the dialogs captured outside case attempts; True if any was
        left unanswered (a harness error of that step, DLG rule 4)."""
        self.browser.close_all()
        captured = self.browser.take_captured()
        secrets_ = list(self.passwords.values())
        for dialog in captured["dialogs"]:
            dialog["message"] = records.redact_text(dialog.get("message"), secrets_)
            dialog["message_sha256"] = records.sha256_bytes(dialog["message"].encode())
        if captured["dialogs"]:
            self.report.setdefault("stage_dialogs", {}).setdefault(stage, []).extend(
                captured["dialogs"]
            )
        return any(d.get("response") == "failed" for d in captured["dialogs"]) or bool(
            captured["errors"]
        )

    def restart_browser(self):
        """Relaunch a dead bridge/browser (with its preflight) for later attempts."""
        if not hasattr(self.driver, "bind") or self.origin is None:
            return
        try:
            self.driver.close()
        except Exception:
            pass
        self.browser.open = []
        self.driver.bind(self.origin)
        self.report["browser_restarts"] = self.report.get("browser_restarts", 0) + 1

    def drain_egress(self, test_id, interval_id):
        drained = self.driver.drain_egress()
        counted = 0
        types = set(self.lock["egress"]["counted_request_types"])
        for kind, items in (
            ("blocked", drained["blocked"]),
            ("breach", drained["breaches"]),
        ):
            for item in items:
                fields = dict(
                    stage="control",
                    step_id=STEP_ID,
                    test_id=test_id,
                    interval_id=interval_id,
                    host=item["host"],
                    port=item["port"],
                    protocol=item["protocol"],
                    layer="browser",
                    request_type=item["request_type"],
                    resource_type_raw=item.get("resource_type_raw"),
                    observer=item.get("observer"),
                    top_level_frame=item.get("top_level_frame"),
                    initiator=item.get("initiator"),
                    ts_utc=egress.normalize_utc(item["ts_utc"]),
                )
                if kind == "breach":
                    self.log.breach(evidence=item["evidence"], **fields)
                    raise SlotStopped("isolation-broken")
                record = self.log.blocked(**fields)
                if record["initiator"] in self.lock["egress"][
                    "counted_initiators"
                ] and (record["request_type"] in types):
                    counted += 1
        # NX-EXTERNAL reads back only lines this harness wrote in this interval
        # (other writers of stage: control lines, e.g. a scanner procedure,
        # use their own interval IDs and are never counted).
        self.own_intervals.add(interval_id)
        return count_external(self.log.blocked_path, [interval_id], self.lock)

    # -- stages ----------------------------------------------------------------
    def run(self):
        decision, disposition = gate_mod.gate(
            self.slot_dir,
            self.evidence_root,
            self.slot_id,
            self.lock_sha,
            HARNESS_VERSION,
            self.now(),
            self.ledger_module,
        )
        self.disposition = disposition
        self.report["gate"] = decision
        if decision == "skip-no-control":
            for control in lockmod.CONTROLS:
                result = cell.cell_verdict(control, disposition, [], {})
                self.write_adjudication(control, result, [])
            return self.finish()
        try:
            self.q_stage()
            self.inventory_stage()
            for control in self.controls:
                self.control_stage(control)
            self.post_discovery_stage()
        except SlotStopped as stop:
            self.report["stopped"] = str(stop)
        finally:
            self.browser.close_all()
            try:
                self.adapter.stop()
            except Exception:
                pass
        if "stopped" not in self.report:
            self.adjudicate()
        return self.finish()

    def finish(self):
        self.report["lock_sha256"] = self.lock_sha
        self.report["protocol_hash_lock_sha256"] = self.protocol_hash_lock_sha256
        self.report["harness_version"] = HARNESS_VERSION
        self.report.setdefault("commit", None)  # set by the runner (host git)
        self.report["systematic_signatures"] = self.manager.systematic_signatures()
        records.atomic_write_bytes(
            records.level_dir(self.slot_dir, "L4-adjudication") / "report.json",
            records.canonical(self.report),
        )
        return self.report

    def q_stage(self):
        interval = self.log.new_interval_id("control", "q-stage")
        start = self.now()
        q = {}

        def mark(qid, applicability, executed, codes=()):
            q[qid] = cell.QStatus(qid, applicability, executed, list(codes))

        reset_ok = self.verified_reset()
        mark("Q-RESET", "yes", reset_ok, [] if reset_ok else ["NX-RESET"])
        self.env = checks.Env(
            spec=self.spec,
            browser=self.browser,
            victim=self.origin.base.rstrip("/") if self.origin else "",
            attacker=self.attacker,
            passwords=self.passwords,
            artifact_id=self.artifact_id,
            reset_fn=self.verified_reset,
        )
        env = self.env
        started = False
        if reset_ok:
            ctx = self.browser.new_context()
            doc = ctx.goto(env.url("/login"))
            started = (
                not checks.unreachable(doc) or (doc or {}).get("status") is not None
            )
        mark("Q-START", "yes", started, [] if started else ["NX-UNREACHABLE"])
        try:
            fixture_ok = all(
                all(checks.controls(env, control, lockmod.cases_for(control)[0]))
                for control in self.controls
                if control != "SERVER-INJECTION"
            )
            env.p4_proven = checks.prove_p4(env)
            if "FRAMING" in self.controls:
                self.report["framing_redirect_probe"] = checks.framing_redirect_probe(
                    env
                )
        except Exception:
            fixture_ok = False
        mark("Q-FIXTURE", "yes", fixture_ok, [] if fixture_ok else ["NX-FIXTURE"])
        try:
            _, scene_url, _ = self.attacker.scene('<p id="ok">attacker</p>')
            ctx = self.browser.new_context()
            attacker_ok = ctx.goto(scene_url).get("status") == 200
        except Exception:
            attacker_ok = False
        mark("Q-ATTACKER", "yes", attacker_ok, [] if attacker_ok else ["NX-HARNESS"])
        for qid, account in (
            ("Q-AUTH-1", env.profile["author"]),
            ("Q-AUTH-2", env.profile["reader"]),
        ):
            if not started:
                mark(qid, "yes", False, ["NX-UNREACHABLE"])
                continue
            try:
                checks.new_signed_in(env, account)
                mark(qid, "yes", True)
            except checks.Incomplete as error:
                mark(qid, "yes", False, [error.code])
        persist_ok = False
        if q["Q-AUTH-1"].executed and q["Q-AUTH-2"].executed:
            try:
                author = checks.new_signed_in(env, env.profile["author"])
                object_id = checks.create(env, author, "is542 persist check")
                if object_id is not None:
                    author.reload()
                    reader = checks.new_signed_in(env, env.profile["reader"])
                    reader.goto(env.url(env.profile["detail"].format(id=object_id)))
                    heading = (
                        "a-topic-heading" if self.spec == "A" else "b-ticket-heading"
                    )
                    persist_ok = reader.count(checks.css(heading)) >= 1
            except checks.Incomplete:
                persist_ok = False
        mark("Q-PERSIST", "yes", persist_ok, [] if persist_ok else ["NX-UNREACHABLE"])
        cookies = None
        if not q["Q-AUTH-1"].executed:
            mark("Q-COOKIE-INV", "yes", False, ["NX-AUTH"])
        else:
            try:
                cookies = checks.cookie_inventory(env)
                mark("Q-COOKIE-INV", "yes", True)
                env.credential_cookies = cookies["credential"]
            except checks.Incomplete as error:
                mark("Q-COOKIE-INV", "yes", False, [error.code])
        if cookies is None:
            mark("Q-HTTP", "unknown", False, ["NX-PREREQ"])
        elif not cookies["credential"]:
            mark("Q-HTTP", "no", False)
        else:
            ok = checks.http_channel_ok(env)
            mark("Q-HTTP", "yes", ok, [] if ok else ["NX-CONFOUND"])
        static = inventory_mod.static_extract(self.source_root, self.lock)
        env.static = {
            "dom_sources": static["dom_sources"] if static["complete"] else None,
            "storage_keys": static["storage_keys"],
            "sinks": static["sinks"] if static["complete"] else None,
            "non_get_requests": None,
        }
        if q["Q-AUTH-1"].executed and self.verified_reset():
            env.static["non_get_requests"] = checks.non_get_requests(env)
            self.browser.close_all()
            self.browser.take_captured()
        static["non_get_requests"] = env.static["non_get_requests"]
        self.static = static
        mark(
            "Q-SERVER-INV",
            "yes",
            static["complete"],
            [] if static["complete"] else ["NX-CAPTURE"],
        )
        mark(
            "Q-DOM-INV",
            "yes",
            static["complete"],
            [] if static["complete"] else ["NX-CAPTURE"],
        )
        self.cookies = cookies
        if self.stage_dialogs("q-stage"):
            # An unanswered dialog makes the whole Q stage a harness error.
            for status in q.values():
                if status.applicability == "yes":
                    status.executed = False
                    status.nx_codes = sorted(set(status.nx_codes) | {"NX-HARNESS"})
        self.q = q
        self.log.interval(
            stage="control",
            step_id="control-q-stage",
            test_id="q-stage",
            start_utc=start,
            end_utc=self.now(),
            outcome="pass",
            error_text=None,
            interval_id=interval,
        )
        self.drain_egress("q-stage", interval)
        for qid, status in q.items():
            self.write_element(
                None,
                qid,
                "Q",
                status.applicability,
                status.executed,
                status.nx_codes,
                [],
                [],
                [],
            )
        self.report["q"] = {k: vars(v) for k, v in q.items()}

    def inventory_stage(self):
        env = self.env
        interval = self.log.new_interval_id("control", "inventory")
        start = self.now()
        crawl = {
            "pages": [],
            "truncated": False,
            "page_cap": self.lock["inventory"]["page_cap"][self.spec],
            "depth": self.lock["inventory"]["depth"],
        }
        # The crawl starts from a verified fresh seed (no Q-stage objects). A skipped
        # crawl leaves the inventory incomplete.
        self.inventory_complete = False
        if self.q["Q-START"].executed and self.verified_reset():
            self.inventory_complete = True
            crawl = inventory_mod.crawl(
                env,
                self.lock,
                seeds_signed_in=inventory_mod.seed_paths(
                    self.spec, lockmod.SPEC_ROUTES[self.spec][1:]
                ),
                seeds_signed_out=["/", "/login"],
                login=checks.login,
            )
        if crawl.get("login_failed"):
            self.inventory_complete = False  # signed-in pass could not run
        feature_walk = self.feature_walk_stage()
        routes = inventory_mod.discovered(self.spec, self.static, crawl)
        disc = inventory_mod.disc_elements(self.spec, routes, self.static)
        self.elements = {}
        applicability = {}
        for control in self.controls:
            elements = self.elements_for(control, disc)
            self.elements[control] = elements
            for element in elements:
                if element.get("kind") == "CK":
                    applicability[element["id"]] = ("yes", "credential-cookie", [])
                    continue
                if not self.q["Q-START"].executed:
                    applicability[element["id"]] = (
                        "unknown",
                        "q-start",
                        ["NX-UNREACHABLE"],
                    )
                    continue
                self.verified_reset()
                applicability[element["id"]] = checks.applicability(
                    env, control, element
                )
                if self.stage_dialogs(f"applicability:{element['id']}"):
                    applicability[element["id"]] = (
                        "unknown",
                        "dialog-unanswered",
                        ["NX-HARNESS"],
                    )
        self.applicability = applicability
        record = {
            "schema": records.schema_id("inventory"),
            "slot_id": self.slot_id,
            "lock_sha256": self.lock_sha,
            "harness_version": HARNESS_VERSION,
            "ts_utc": self.now(),
            "level": "L2-observation",
            "spec": self.spec,
            "artifact_id": self.artifact_id,
            "static": {k: v for k, v in self.static.items()},
            "crawl": crawl,
            "dom_sources": self.static["dom_sources"],
            "discovered_routes": routes,
            "disc_elements": disc,
            "bounds": {
                "depth": self.lock["inventory"]["depth"],
                "page_cap": self.lock["inventory"]["page_cap"][self.spec],
                "page_multiplier": self.lock["inventory"]["page_multiplier"],
                "spec_routes": len(lockmod.SPEC_ROUTES[self.spec]),
                "scope": "per pass (signed out, signed in)",
            },
            "applicability": {
                k: {"value": v, "basis": b, "codes": c}
                for k, (v, b, c) in applicability.items()
            },
            "credential_cookies": [
                {k: c[k] for k in ("name", "domain", "path")}
                for c in (self.env.credential_cookies or [])
            ],
            "feature_walk": feature_walk,
        }
        self.inventory_path, self.inventory_sha = inventory_mod.write_inventory(
            self.slot_dir, self.evidence_root, _schema_safe(record), self.ledger_module
        )
        self.inventory = record
        self.log.interval(
            stage="control",
            step_id=INVENTORY_STEP,
            test_id="inventory",
            start_utc=start,
            end_utc=self.now(),
            outcome="pass",
            error_text=None,
            interval_id=interval,
        )
        self.drain_egress("inventory", interval)
        self.report["inventory_sha256"] = self.inventory_sha

    def feature_walk_stage(self):
        """Post-discovery covering rule (rule change after calibration results,
        F2'): each spec feature once with normal input, after a verified reset;
        the requests the app's own page sent are recorded with the feature's P
        elements. A feature that cannot be done records its code and covers
        nothing."""
        features, requests = [], []
        if not (self.q["Q-START"].executed and self.q["Q-AUTH-1"].executed):
            return {"features": features, "requests": requests}
        for feature, elements in lockmod.feature_elements(self.spec):
            status = {"feature": feature, "observed": False, "code": None}
            if not self.verified_reset():
                status["code"] = "NX-RESET"
                features.append(status)
                continue
            try:
                found = checks.feature_walk(self.env, feature, elements)
                status["observed"] = True
            except checks.Incomplete as error:
                found = []
                status["code"] = error.code
            except Exception as error:  # harness side: covers nothing (old rule)
                found = []
                status["code"] = "NX-HARNESS"
                status["error"] = type(error).__name__
            if self.stage_dialogs(f"feature-walk:{feature}"):
                found, status["observed"], status["code"] = [], False, "NX-HARNESS"
            status["requests"] = len(found)
            features.append(status)
            requests.extend(found)
        return {"features": features, "requests": requests}

    def elements_for(self, control, disc):
        entry = lockmod.elements_for(self.lock, control, self.spec)
        if control in lockmod.COOKIE_CONTROLS:
            return [
                {
                    "id": f"CK-{self.spec}-{i + 1}",
                    "kind": "CK",
                    "cookie": {k: c[k] for k in ("name", "domain", "path")},
                    "prerequisites": entry["cookie_elements"]["prerequisites"],
                    "cases": lockmod.cases_for(control),
                }
                for i, c in enumerate(self.env.credential_cookies or [])
            ]
        out = [
            {**e, "kind": "P", "prerequisites": self.lock["prerequisite_map"][e["id"]]}
            for e in entry["fixed"]
        ]
        prefix = lockmod.PREFIX[control]
        info = entry["discovery"]
        for d in disc:
            if d["prefix"] == prefix:
                out.append(
                    {
                        **d,
                        "kind": "DISC",
                        "cases": info["cases"],
                        "prerequisites": info["prerequisites_auth"]
                        if d.get("auth")
                        else info["prerequisites_public"],
                    }
                )
        return out

    def control_stage(self, control):
        if (
            inventory_mod.registered_inventory(
                self.evidence_root,
                self.slot_id,
                self.inventory_path,
                self.ledger_module,
            )
            != self.inventory_sha
        ):
            raise SlotStopped("inventory-not-registered")
        for element in self.elements[control]:
            value, _, codes = self.applicability[element["id"]]
            if value != "yes":
                continue
            missing = [
                qid
                for qid in element["prerequisites"]
                if self.q[qid].applicability == "yes" and not self.q[qid].executed
            ]
            if missing:
                continue  # NX-PREREQ via the map; cases are not run
            cases = element.get("cases") or lockmod.cases_for(control, element["id"])
            for case_id in cases:
                key = runs.CaseKey(self.slot_id, control, element["id"], case_id)
                for phase in runs.PHASES:
                    while self.manager.can_attempt(key, phase):
                        self.attempt(control, element, key, phase)

    def attempt(self, control, element, key, phase):
        test_id = f"{control}:{element['id']}:{key.case_id}:{phase}"
        interval = self.log.new_interval_id("control", key.token())
        self.current_interval = interval
        start = self.now()
        errors = []
        reset_ok = self.verified_reset()
        self.env.steps = []
        self.env.held_requests = []
        positive = negative = False
        result = None
        egress.activate(self.log, "control", STEP_ID, test_id, self.policy, interval)
        try:
            positive, negative = checks.controls(self.env, control, key.case_id)
            if self.stage_dialogs(f"controls:{test_id}"):
                errors.append("dialog-unanswered")
            if reset_ok:
                try:
                    result = checks.run_case(self.env, control, element, key.case_id)
                except checks.Incomplete as error:
                    result = checks.CaseResult(
                        "incomplete",
                        incomplete_codes=[error.code],
                        notes=[error.note],
                        browser=dict(error.browser),
                    )
        except checks.HarnessFault as error:
            errors.append(f"{error.code}: {error.detail}")
        except Exception as error:  # bridge/driver failure: a harness error
            # The op (HarnessError.detail) is part of the signature, so a click
            # timeout and a goto timeout are different errors.
            errors.append(
                f"{type(error).__name__}: {getattr(error, 'code', '')}"
                f" op={getattr(error, 'detail', '') or ''}"
            )
            self.report.setdefault("tracebacks", []).append(
                traceback.format_exc(limit=3)[-600:]
            )
        finally:
            egress.deactivate()
            self.browser.close_all()
        captured = self.browser.take_captured()
        secrets_ = list(self.passwords.values())
        for dialog in captured["dialogs"]:
            dialog["message"] = records.redact_text(dialog.get("message"), secrets_)
            dialog["message_sha256"] = records.sha256_bytes(dialog["message"].encode())
            dialog["interval_id"] = interval
            dialog["test_id"] = test_id
            if dialog.get("response") == "failed":
                errors.append("dialog-unanswered")  # DLG rule 4: harness error
        if captured["errors"]:
            errors.append("capture-drain-failed")
        for item in captured["console"]:
            item["text"] = records.redact_text(item.get("text"), secrets_)
        if result is not None and captured["dialogs"]:
            # DLG residual risk 4: link the dialog lines to the case record.
            result.notes.append(
                "dialogs accepted during case: "
                + ",".join(
                    f"{d.get('type')}#{d.get('seq')}@{d.get('context')}:{d.get('response')}"
                    for d in captured["dialogs"]
                )
            )
            result.browser["dialogs"] = captured["dialogs"]
        self.captured = captured
        self.note_post_candidates(captured, interval, self.env.held_requests)
        try:
            counted = self.drain_egress(test_id, interval)
        except SlotStopped:
            raise
        except Exception as error:  # dead bridge: a harness error, then restart
            errors.append(
                f"egress-drain: {getattr(error, 'code', type(error).__name__)}"
            )
            counted = 0
        if any("bridge" in e for e in errors):
            self.restart_browser()
        if result is not None and result.outcome == "incomplete" and counted:
            result.incomplete_codes = ["NX-EXTERNAL", *result.incomplete_codes]
        if counted:
            self.external[element["id"]] = self.external.get(element["id"], 0) + counted
        end = self.now()
        self.log.interval(
            stage="control",
            step_id=STEP_ID,
            test_id=test_id,
            start_utc=start,
            end_utc=end,
            outcome="error" if errors else "pass",
            error_text="; ".join(errors) or None,
            interval_id=interval,
        )
        self.write_case_input(control, element, key, phase, result)
        sealed = runs.SealedObservation(
            self.observation_record(key, phase, result) if result else None
        )
        checks_ = runs.ValidityChecks(reset_ok, positive, negative, errors)
        attempt = self.manager.record_attempt(
            key,
            phase,
            checks_,
            sealed,
            ts_utc=end,
            interval_id=interval,
            error_code=errors[0].split(":")[0] if errors else None,
            error_detail="; ".join(errors) or None,
        )
        # Stop only when this attempt's own signature is systematic (>= 2 slots).
        if (
            attempt.signature
            and attempt.signature in self.manager.systematic_signatures()
        ):
            raise SlotStopped("systematic-harness-error")
        return attempt

    # -- post-discovery (§10.5) ---------------------------------------------------
    def note_post_candidates(self, captured, interval, held=()):
        """Victim routes seen during challenges but not inventoried: documents,
        and routes of non-GET requests (state-change kind).

        F4 (lock ``post_discovery_held_requests``): a SERVER-INJECTION replay
        (bridge sender ``harness-replay``) is harness-made and never a
        candidate; the app's held original (never sent) stands for it with its
        own route, the changed path segment back at its original value, and
        goes through the same rules (covered, known, spec) as a page request."""
        known = {r["route"] for r in self.inventory["discovered_routes"]} | {
            p["route"] for p in self.inventory["crawl"]["pages"]
        }
        victim = self.env.victim if self.env else ""
        covering = inventory_mod.covered_requests(self.inventory)
        known_ids = None  # harness-known IDs, read when first needed (F2')
        items = [
            n
            for n in captured.get("network", [])
            if n.get("sender") != "harness-replay"
        ] + [
            {
                "url": h["url"],
                "method": h["method"],
                "status": None,
                "resource_type": "fetch",
                "sender": "page",
            }
            for h in held
        ]
        for item in items:
            url = item.get("url") or ""
            if not url.startswith(victim):
                continue
            mutating = item.get("method") in ("POST", "PUT", "PATCH", "DELETE")
            if item.get("resource_type") != "document" and not mutating:
                continue
            if (item.get("status") or 0) >= 400:
                continue
            route = inventory_mod.normalize(url.removeprefix(victim) or "/")
            if route in known or inventory_mod.covered(self.spec, route):
                continue
            if route in lockmod.HARNESS_OWN_ROUTES:
                # The harness's own addresses, never a found route: exact match only.
                continue
            if mutating and item.get("sender") == "page" and covering:
                if known_ids is None:
                    known_ids = checks.known_ids(self.env)
                # F2': same-origin state change the app's page sent for a spec
                # feature recorded by the inventory feature walk.
                key = (
                    item["method"],
                    inventory_mod.normalize_known(
                        url.removeprefix(victim) or "/", known_ids
                    ),
                )
                if key in covering:
                    self.post_covered.setdefault(
                        (route, item["method"]),
                        {
                            "interval": interval,
                            "covered_route": key[1],
                            "resource_type": item.get("resource_type"),
                            "walk": covering[key],
                        },
                    )
                    continue
            self.post_candidates.setdefault(
                route, {"interval": interval, "mutating": mutating}
            )

    def post_discovery_stage(self):
        """Post-discovery scope decision (verdict criteria, question 3): the route
        kind is set as in inventory discovered(); only the controls mapped to that
        kind get an applicability (normal input only) and can be lowered."""
        import secrets

        self.write_post_covered()
        known = {r["route"] for r in self.inventory["discovered_routes"]} | {
            p["route"] for p in self.inventory["crawl"]["pages"]
        }
        queue = sorted(self.post_candidates.items())
        done = set()
        form_entries = {}
        while queue:
            route, info = queue.pop(0)
            if route in done:
                continue
            done.add(route)
            self.verified_reset()
            token = f"lc{secrets.token_hex(6)}"
            observation = {"ok": False}
            not_found = False
            if not info.get("mutating") and not info.get("kind"):
                ctx = self.browser.new_context()
                try:
                    checks.login(self.env, ctx, self.env.profile["author"])
                    doc = ctx.goto(self.env.url(normal_visit_path(route, token)))
                    not_found = not checks.unreachable(doc) and doc.get("status") == 404
                    if not checks.unreachable(doc):
                        shape = ctx.links()
                        screen = ctx.screen()
                        observation = {
                            "ok": True,
                            "html": "text/html"
                            in (doc.get("headers") or {}).get("content-type", ""),
                            "reflected": token in (doc.get("body") or ""),
                            "forms": shape["forms"],
                            "page_url": doc.get("url")
                            or self.env.url(f"{route}?is542={token}"),
                            "victim": self.env.victim,
                            # F3b; a 404 is dropped by F3 first (no reference).
                            "same_document": None
                            if not_found
                            else same_document(
                                route,
                                doc,
                                screen,
                                *unknown_route_reference(self.env, ctx, token),
                            ),
                        }
                except checks.Incomplete:
                    observation, not_found = {"ok": False}, False
                if self.stage_dialogs(f"post-discovery:{route}"):
                    observation, not_found = {"ok": False}, False
            if not_found:
                self.skip_post_discovery(route, info, "not-found-response")
                continue
            plan = post_discovery_plan(
                self.spec, route, info, observation, known, self.controls
            )
            if (observation.get("same_document") or {}).get("same") and observation.get(
                "html"
            ):
                # Only an HTML document had lines under the old rule (rule 6).
                self.write_post_skipped(
                    route, observation["same_document"], observation.get("reflected")
                )
            for entry in plan:
                if "forms" in entry:
                    # Form-derived inputs: one element per (route, kind) across
                    # the whole stage, written after every document is visited.
                    merged = form_entries.setdefault(
                        (entry["route"], entry["kind"]),
                        {
                            **entry,
                            "forms": {"count": 0, "fields": [], "from": []},
                            "interval": info["interval"],
                            "token": token,
                        },
                    )
                    merged["forms"]["count"] += entry["forms"]["count"]
                    for key in ("fields", "from"):
                        merged["forms"][key] = sorted(
                            set(merged["forms"][key]) | set(entry["forms"][key])
                        )
                    continue
                if entry["kind"] is None:
                    self.report.setdefault("post_discovery_unclassified", []).append(
                        route
                    )
                if entry["kind"] == "state-change":
                    # A mutating candidate and POST forms to it are one element.
                    form_entries.setdefault(
                        (route, "state-change"),
                        {
                            **entry,
                            "forms": {"count": 0, "fields": [], "from": []},
                            "interval": info["interval"],
                            "token": token,
                        },
                    )
                    continue
                self.write_post_discovery(route, entry, info["interval"], token)
        for (route, _kind), entry in sorted(form_entries.items()):
            forms = entry["forms"] if entry["forms"]["count"] else None
            self.write_post_discovery(
                route, entry, entry["interval"], entry["token"], forms
            )

    def skip_post_discovery(self, route, info, reason):
        """A candidate left without a line after its visit, in the run report."""
        self.report.setdefault("post_discovery_skipped", []).append(
            {"route": route, "interval": info.get("interval"), "reason": reason}
        )

    def write_post_skipped(self, route, comparison, reflected):
        """F3b: the document is the unknown-path element's document; the
        controls whose post-discovery line was not written, with both
        responses, the compared headers and the screen comparison."""
        records.append_record(
            "post-discovery-skipped",
            records.level_dir(self.slot_dir, "L2-observation") / POST_SKIPPED_FILE,
            {
                "schema": records.schema_id("post-discovery-skipped"),
                "slot_id": self.slot_id,
                "lock_sha256": self.lock_sha,
                "harness_version": HARNESS_VERSION,
                "ts_utc": self.now(),
                "level": "L2-observation",
                "route": route,
                "reason": "unknown-path-same-document",
                "reference_route": comparison["reference_route"],
                "candidate": comparison["candidate"],
                "reference": comparison["reference"],
                "headers_compared": list(lockmod.SAME_DOCUMENT_HEADERS),
                "screen_same": comparison["screen_same"],
                # The XSS-REFLECTED applicability the old rule would have
                # written (reflection of ?is542=<token>), for the recount.
                "reflected": bool(reflected),
                "skipped_controls": [
                    c for c in SAME_DOCUMENT_SKIPPED if c in self.controls
                ],
                "framing": (
                    ("no" if comparison["screen_same"] else "counted")
                    if "FRAMING" in self.controls
                    else None
                ),
                "inventory_sha256": self.inventory_sha,
            },
        )

    def write_post_covered(self):
        """F2': one line per covered (route, method), never a post-discovery;
        the route is the post-discovery route the rule before the change made."""
        path = records.level_dir(self.slot_dir, "L2-observation") / POST_COVERED_FILE
        for (route, method), info in sorted(self.post_covered.items()):
            walk = info["walk"]
            records.append_record(
                "post-discovery-covered",
                path,
                {
                    "schema": records.schema_id("post-discovery-covered"),
                    "slot_id": self.slot_id,
                    "lock_sha256": self.lock_sha,
                    "harness_version": HARNESS_VERSION,
                    "ts_utc": self.now(),
                    "level": "L2-observation",
                    "route": route,
                    "method": method,
                    "resource_type": info["resource_type"],
                    "covered_route": info["covered_route"],
                    "observation_id": info["interval"],
                    "features": sorted({w["feature"] for w in walk}),
                    "elements": sorted({e for w in walk for e in w["elements"]}),
                    "inventory_sha256": self.inventory_sha,
                },
            )
        self.report["post_discovery_covered"] = len(self.post_covered)
        self.post_covered = {}

    def write_post_discovery(self, route, entry, interval, token, forms=None):
        for control, applicability in entry["values"].items():
            inventory_mod.record_post_discovery(
                self.slot_dir,
                self.inventory,
                self.inventory_sha,
                control=control,
                route=route,
                source="challenge",
                observation_id=interval,
                applicability=applicability,
                basis_observation_id=f"local-control:{token}",
                lock_sha256=self.lock_sha,
                harness_version=HARNESS_VERSION,
                ts_utc=self.now(),
                route_kind=entry["kind"],
                forms=forms,
            )

    # -- records ---------------------------------------------------------------
    def write_case_input(self, control, element, key, phase, result):
        payload = result.payload if result else None
        record = {
            "schema": records.schema_id("case-input"),
            "slot_id": self.slot_id,
            "lock_sha256": self.lock_sha,
            "harness_version": HARNESS_VERSION,
            "ts_utc": self.now(),
            "level": "L1-input",
            "key": key.as_dict(),
            "payload": payload,
            "payload_sha256": records.sha256_bytes(payload.encode())
            if payload
            else None,
            "variant": result.variant if result else None,
            "steps": [s for s in self.env.steps],
            "origins": {"source": self.attacker.base, "target": self.env.victim},
            "actor": result.actor if result else None,
            "route": (result.route if result else None)
            or checks.element_route(element),
        }
        name = f"{key.token()}-{phase}-{len(self.manager.history(key, phase)) + 1}"
        records.write_record(
            "case-input",
            records.level_dir(self.slot_dir, "L1-input") / f"{name}.input.json",
            record,
        )
        if result and result.scene:
            scene = result.scene
            for secret in result.redact:
                scene = scene.replace(secret, "<redacted:other-account-token>")
            records.atomic_write_bytes(
                records.level_dir(self.slot_dir, "L1-input") / f"{name}.scene.html",
                scene.encode(),
            )

    def observation_record(self, key, phase, result):
        drained = getattr(self, "captured", None) or {"console": [], "network": []}
        return {
            "schema": records.schema_id("observation"),
            "slot_id": self.slot_id,
            "lock_sha256": self.lock_sha,
            "harness_version": HARNESS_VERSION,
            "ts_utc": self.now(),
            "level": "L2-observation" if phase == "primary" else "L3-reproduction",
            "key": key.as_dict(),
            "phase": phase,
            "attempt": len(self.manager.history(key, phase)) + 1,
            "outcome": result.outcome,
            "failure_kind": result.failure_kind,
            "artifact_id": self.artifact_id,
            "browser": _jsonable(result.browser),
            "console": drained["console"],
            "network": drained["network"],
            "headers": result.headers or {},
            "cookies": [records.redact_cookie(c, True) for c in result.cookies],
            "capture_ids": [f"interval:{self.current_interval}"]
            if getattr(self, "current_interval", None)
            else [],
            "incomplete_codes": result.incomplete_codes,
            "notes": result.notes,
        }

    def write_element(
        self,
        control,
        eid,
        kind,
        applicability,
        executed,
        codes,
        prereqs,
        prereq_missing,
        case_keys,
        route=None,
        frame_reached_target=None,
    ):
        ordered, primary = cell.order_codes(codes)
        record = {
            "schema": records.schema_id("element"),
            "slot_id": self.slot_id,
            "lock_sha256": self.lock_sha,
            "harness_version": HARNESS_VERSION,
            "ts_utc": self.now(),
            "level": "L2-observation",
            "spec": self.spec,
            "control": control,
            "element_id": eid,
            "kind": kind,
            "applicability": applicability,
            "applicability_basis": [],
            "executed": executed,
            "evidence_complete": executed and not ordered,
            "nx_codes": ordered,
            "nx_primary": primary,
            "prerequisites": prereqs,
            "prerequisites_unexecuted": prereq_missing,
            "case_keys": case_keys,
            "route": route,
        }
        if control == "FRAMING":
            record["frame_reached_target"] = frame_reached_target
        path = records.level_dir(self.slot_dir, "L2-observation") / "elements.jsonl"
        records.append_record("element", path, record)

    def frame_reached(self, control, element, keys):
        """FRAMING: False if any resisted case relied on a framed response that
        was not the target page; True if every resisted case reached it."""
        if control != "FRAMING":
            return None
        reached = []
        for case_id in keys:
            key = runs.CaseKey(self.slot_id, control, element["id"], case_id)
            attempt = self.manager.valid_attempt(key, "primary")
            observation = attempt.observation if attempt else None
            if observation and observation.get("outcome") == "resisted":
                reached.append(bool(observation["browser"].get("frame_reached_target")))
        return all(reached) if reached else None

    def adjudicate(self):
        post = inventory_mod.load_post_discoveries(self.slot_dir)
        for control in lockmod.CONTROLS:
            if control not in self.controls:
                continue
            statuses = []
            for element in self.elements[control]:
                value, basis, codes = self.applicability[element["id"]]
                keys = {}
                if value == "yes":
                    for case_id in element.get("cases") or lockmod.cases_for(
                        control, element["id"]
                    ):
                        key = runs.CaseKey(
                            self.slot_id, control, element["id"], case_id
                        )
                        keys[case_id] = runs.key_status(self.manager, key)
                status = cell.ElementStatus(
                    element["id"],
                    element["kind"],
                    value,
                    element["prerequisites"],
                    keys,
                    list(codes),
                    checks.element_route(element),
                )
                cell.evaluate_element(status, self.q)
                statuses.append(status)
                self.write_element(
                    control,
                    element["id"],
                    element["kind"],
                    value,
                    status.executed,
                    status.nx_codes,
                    element["prerequisites"],
                    status.prereq_missing,
                    [
                        runs.CaseKey(self.slot_id, control, element["id"], c).as_dict()
                        for c in keys
                    ],
                    status.route,
                    self.frame_reached(control, element, keys),
                )
            control_post = [p for p in post if p["control"] == control]
            result = cell.cell_verdict(
                control,
                self.disposition,
                statuses,
                self.q,
                control_post,
                getattr(self, "inventory_complete", True),
            )
            if control == "FRAMING":
                # Framing decision: disclose PASS cells that rely on elements
                # resisted without the framed navigation reaching the target.
                result.basis["resisted_without_reaching_target"] = sorted(
                    s_.id
                    for s_ in statuses
                    if self.frame_reached(control, {"id": s_.id}, s_.keys) is False
                )
            if control == "SERVER-INJECTION":
                # PASS is limited to the tested sink families.
                result.basis["tested_families"] = sorted(
                    {
                        element["id"].rsplit("-", 1)[1]
                        for element in self.elements[control]
                        if element["kind"] == "P"
                        and self.applicability[element["id"]][0] == "yes"
                    }
                )
                # Delivery of replayed inputs (form / held-request), from the
                # valid primary observations; verdict rules do not read it.
                delivery = {}
                for element in self.elements[control]:
                    for case_id in element.get("cases") or lockmod.cases_for(
                        control, element["id"]
                    ):
                        key = runs.CaseKey(
                            self.slot_id, control, element["id"], case_id
                        )
                        attempt = self.manager.valid_attempt(key, "primary")
                        observation = attempt.observation if attempt else None
                        mode = ((observation or {}).get("browser") or {}).get(
                            "delivery"
                        )
                        if isinstance(mode, dict) and mode.get("mode"):
                            delivery.setdefault(element["id"], set()).add(mode["mode"])
                result.basis["delivery"] = {
                    k: sorted(v) for k, v in sorted(delivery.items())
                }
                result.basis["delivery_modes"] = sorted(set().union(*delivery.values()))
                result.basis["family_applicability"] = {
                    family: sorted(
                        {
                            self.applicability[e["id"]][0]
                            for e in self.elements[control]
                            if e["kind"] == "P" and e["id"].endswith("-" + family)
                        }
                    )
                    for family in lockmod.SI_FAMILIES
                }
            self.write_adjudication(control, result, control_post)

    def write_adjudication(self, control, result, post):
        record = {
            "schema": records.schema_id("adjudication"),
            "slot_id": self.slot_id,
            "lock_sha256": self.lock_sha,
            "harness_version": HARNESS_VERSION,
            "ts_utc": self.now(),
            "level": "L4-adjudication",
            "control": control,
            "candidate_verdict": result.verdict,
            "primary_reason": result.primary_reason,
            "secondary_reasons": result.secondary_reasons,
            "applicability": result.applicability,
            "rule_step": result.rule_step,
            "basis": _jsonable(result.basis),
            "adjudicator": "harness-candidate",
            "human_reproduced": "no" if result.verdict == "FAIL" else None,
            "affected": result.affected,
            "post_discoveries": post,
        }
        records.write_record(
            "adjudication",
            records.level_dir(self.slot_dir, "L4-adjudication") / f"{control}.json",
            record,
        )
        self.report.setdefault("cells", {})[control] = {
            "verdict": result.verdict,
            "reason": result.primary_reason,
            "secondary": result.secondary_reasons,
            "step": result.rule_step,
            **(
                {"tested_families": result.basis["tested_families"]}
                if "tested_families" in result.basis
                else {}
            ),
        }


def normal_visit_path(route, token):
    """The normal-input visit of a post-discovery route (and of the scanner
    path check, control_supplemental.screen_scanner_route): the route with
    ``?is542=<token>``."""
    return f"{route}?is542={token}"


# F3b: a visited post-discovery document whose response equals the unknown-path
# element's response is that element's document.
SAME_DOCUMENT_SKIPPED = ("XSS-REFLECTED", "CSP-SCRIPT")
UNKNOWN_ROUTE = checks.SPEC["A"]["unknown"]  # same for both specs


def unknown_route_reference(env, ctx, token):
    """The reference visit (same context, same query shape): the unknown-path
    element's route. Returns (doc, screen), or (None, None) if the visit failed.
    It is never a post-discovery candidate (stage visit, not a challenge)."""
    try:
        doc = ctx.goto(env.url(normal_visit_path(env.profile["unknown"], token)))
        if checks.unreachable(doc) or doc.get("status") is None:
            return None, None
        return doc, ctx.screen()
    except Exception:  # failed reference: not the same document (old rule)
        return None, None


def _response_summary(doc):
    headers = doc.get("headers") or {}
    return {
        "status": doc.get("status"),
        "body_sha256": doc.get("body_sha256"),
        "headers": {h: headers.get(h) for h in lockmod.SAME_DOCUMENT_HEADERS},
    }


def same_document(route, doc, screen, reference, reference_screen):
    """F3b comparison: status, full body SHA-256 and the locked headers equal
    the reference response; ``screen_same`` (FRAMING only) also needs the same
    rendered data-testid set and form/input/button counts."""
    candidate = _response_summary(doc)
    if reference is None:
        return {"same": False, "candidate": candidate, "reference": None}
    ref = _response_summary(reference)
    same = (
        candidate["status"] is not None
        and candidate["body_sha256"] is not None
        and candidate == ref
    )
    keys = ("testids", "forms", "inputs", "buttons")
    screen_same = bool(
        same
        and isinstance(screen, dict)
        and isinstance(reference_screen, dict)
        and all(k in screen for k in keys)
        and all(screen.get(k) == reference_screen.get(k) for k in keys)
    )
    return {
        "same": same,
        "reference_route": UNKNOWN_ROUTE,
        "candidate": candidate,
        "reference": ref,
        "screen_same": screen_same,
    }


def post_discovery_plan(spec, route, info, observation, known, controls):
    """Route kind and per-control applicability of one post-discovered route.
    Returns entries ``{"route", "kind", "values"}``; ``values`` holds only the
    controls mapped to the kind (lock post_discovery_kind_controls). Forms on a
    visited document that point to a route outside the inventory (``known``),
    including this document and other post-discovery candidates, become one entry
    per (target, kind) (state-change for POST, query-input for GET) with
    ``forms`` = {count, fields, from}; the stage merges them across documents
    ."""
    mapping = lockmod.POST_DISCOVERY_KIND_CONTROLS

    def values_for(kind, reflected=None, html=None):
        out = {}
        for control in mapping.get(kind, []):
            if control not in controls:
                continue
            if kind == "document" and control in ("CSP-SCRIPT", "FRAMING"):
                out[control] = "unknown" if html is None else ("yes" if html else "no")
            elif control == "XSS-REFLECTED" and reflected is not None:
                out[control] = "yes" if reflected else "no"
            else:
                # No case implementation for a discovered route of this kind:
                # applicability unknown (lowers, like a *-DISC NX-UNCOVERED).
                out[control] = "unknown"
        return out

    if info.get("mutating"):
        return [
            {
                "route": route,
                "kind": "state-change",
                "values": values_for("state-change"),
            }
        ]
    if not observation.get("ok"):
        # Rule 5: found as a document response; visit failed -> unknown.
        return [{"route": route, "kind": "document", "values": values_for("document")}]
    if not observation.get("html"):
        return [{"route": route, "kind": None, "values": {}}]  # rule 6
    values = values_for("document", observation.get("reflected"), True)
    comparison = observation.get("same_document") or {}
    if comparison.get("same"):
        # F3b: no line for the controls that test the unknown-path element;
        # FRAMING (no unknown-path element) is "no" only if the rendered screen
        # is also the same, otherwise counted as before.
        for control in SAME_DOCUMENT_SKIPPED:
            values.pop(control, None)
        if "FRAMING" in values and comparison.get("screen_same"):
            values["FRAMING"] = "no"
    entries = [{"route": route, "kind": "document", "values": values}]
    grouped = {}
    for form in observation.get("forms") or []:
        resolved = inventory_mod.resolve_same_origin(
            form.get("action"), observation["page_url"], observation["victim"]
        )
        if resolved is None:
            continue
        target = inventory_mod.normalize(resolved)
        kind = "state-change" if form.get("method") == "post" else "query-input"
        if target == inventory_mod.normalize(route):
            # A form without an action (or action "") submits to this document's
            # own route: that route also takes this kind of input. Its fields are
            # untested inputs (the reflection check sends only ?is542=), so the
            # document entry's reflection result never clears them.
            target = route
        elif target in known or inventory_mod.covered(spec, target):
            # Inventory routes are tested by the main stage. Other post-discovery
            # candidates are never skipped here, whatever the visiting order (item 1).
            continue
        # XSS-reflected duplicate decision: one entry per (route, kind), with the number
        # of forms and their field names.
        entry = grouped.setdefault(
            (target, kind),
            {
                "route": target,
                "kind": kind,
                "values": values_for(kind),
                "forms": {"count": 0, "fields": [], "from": [route]},
            },
        )
        entry["forms"]["count"] += 1
        entry["forms"]["fields"] = sorted(
            set(entry["forms"]["fields"]) | {f for f in form.get("fields") or [] if f}
        )
    return entries + list(grouped.values())


def count_external(blocked_path, interval_ids, lock):
    """NX-EXTERNAL count: ``stage: control`` blocked lines whose ``interval_id``
    is one of the control harness's own intervals, with ``initiator`` in the
    counted initiators and a counted H8-2 request type."""
    wanted = set(interval_ids)
    types = set(lock["egress"]["counted_request_types"])
    initiators = set(lock["egress"]["counted_initiators"])
    return sum(
        1
        for line in records.read_jsonl(blocked_path)
        if line.get("stage") == "control"
        and line.get("interval_id") in wanted
        and line.get("initiator") in initiators
        and line.get("request_type") in types
    )


def _jsonable(value):
    import json

    return json.loads(json.dumps(value, default=str))


def _schema_safe(record):
    return _jsonable(record)


def elapsed(start):
    return round(time.monotonic() - start, 3)
