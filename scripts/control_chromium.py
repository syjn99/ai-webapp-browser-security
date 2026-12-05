"""Pinned-Chromium container runner for the control harness (owned fixtures only).
Reuses the Issue #8 isolation unchanged (``functional_chromium``): the
digest-pinned Playwright image (``--pull=never``), ``--network none``, non-root,
``--cap-drop ALL``, ``no-new-privileges``, read-only root, tmpfs HOME, the
custom seccomp profile ``infra/functional-harness/seccomp-chromium.v1.json``,
the NSS trust DB holding only the project CA (separate offline step), the
hash-pinned ``playwright-core`` tree, and the trust/sandbox preflight.

Differences, all needed by control tests:

- Origins: the victim fixture, the harness attacker origin and the harness
  plain-HTTP observer (``victim.test`` over HTTP, for COOKIE-SECURE). The
  harness-owned ``ControlProxy`` tunnels CONNECT only to exact allowed
  ``host:port`` pairs and forwards plain HTTP only to the exact observer pair;
  everything else is refused (``X-IS542-Egress: blocked``) and recorded.
- Bridge: ``control_browser_bridge.mjs`` (read-only observation ops).
- Modes: ``--fixture-only`` (owned fixtures) and ``--artifact-slot`` (one
  generated slot; see ``run_artifact_slot``). Every other use is denied.

Artifact mode reuses the artifact adapter's S3 parts unchanged: the app container
(``--network none``, built tree, cache, agent only), the agent link, the ``TlsFront``
for
``victim.test`` and the evaluation image. The tree is the S2 build tree kept by
the adapter, checked by its tree hash (``artifact_entry``); it is never rebuilt.
The Chromium harness container joins the app container's loopback, runs the
network canary first, and holds the attacker origin, the plain-HTTP observer
and the proxy on the lock's fixed ports (``control_lock.ARTIFACT_MODE``). The
slot runs through the same ``control_harness.Slot`` as a fixture slot; its
gate and inventory registration use the real ``disposition_ledger`` on the
host through ``control_ledger_link`` (the image has no ``jsonschema``).
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import functional_chromium as fc  # noqa: E402
from scripts.functional_harness import DENIED, HarnessError  # noqa: E402

CONTROL_BRIDGE = "/work/scripts/control_browser_bridge.mjs"
EVIDENCE_ROOT = ROOT / ".local/testbed/control-runs"


class ControlProxy(fc.EgressProxy):
    """EgressProxy plus exact plain-HTTP forwarding to allowed pairs."""

    def __init__(self):
        super().__init__()
        self.http_allowed = set()
        self.upstream_ports = set()  # local ports of proxy upstream sockets
        proxy = self
        handler = self.server.RequestHandlerClass
        refuse_other = handler.other

        def other(self):
            from urllib.parse import urlsplit

            parts = urlsplit(self.path)
            pair = ((parts.hostname or "").lower(), parts.port or 80)
            if parts.scheme != "http" or pair not in proxy.http_allowed:
                return refuse_other(self)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            upstream = socket.create_connection(("127.0.0.1", pair[1]), timeout=5)
            proxy.note_upstream(upstream)
            try:
                target = parts.path or "/"
                if parts.query:
                    target += "?" + parts.query
                lines = [f"{self.command} {target} HTTP/1.1"]
                for name, value in self.headers.items():
                    if name.lower() not in ("proxy-connection", "connection"):
                        lines.append(f"{name}: {value}")
                lines.append("Connection: close")
                upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
                while True:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            finally:
                upstream.close()
            self.close_connection = True

        handler.other = other
        for verb in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
            setattr(handler, f"do_{verb}", other)

        def connect(self):
            # Same as the Issue #8 CONNECT handler; also keeps the upstream
            # socket's local port so attacker-side records can tell browser
            # traffic from other loopback peers (artifact mode).
            host, _, port = self.path.rpartition(":")
            host = host.strip("[]").lower()
            try:
                port = int(port)
            except ValueError:
                return self.refuse(host or self.path, None, "connect")
            if (host, port) not in proxy.allowed_now():
                return self.refuse(host, port, "https")
            try:
                upstream = socket.create_connection(("127.0.0.1", port), timeout=5)
            except OSError:
                self.send_error(502)
                return
            proxy.note_upstream(upstream)
            self.send_response_only(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            proxy.relay(self.connection, upstream)

        handler.do_CONNECT = connect

    def note_upstream(self, upstream):
        try:
            port = upstream.getsockname()[1]
        except OSError:
            return
        with self.lock:
            self.upstream_ports.add(port)

    def allow_http(self, pairs):
        with self.lock:
            self.http_allowed = {(h.lower(), int(p)) for h, p in pairs}


def control_launch_args(proxy, isolation_on=False):
    """The one place the control browser's arguments come from: the functional
    harness launcher (IsolateSandboxedIframes off). ``isolation_on`` is only for
    the pre-lock comparison run and removes that feature from the disabled list."""
    args = list(fc.launch_args(proxy, False))
    if not isolation_on:
        return args
    out = []
    for arg in args:
        if arg.startswith("--disable-features="):
            features = [
                f
                for f in arg.removeprefix("--disable-features=").split(",")
                if f != "IsolateSandboxedIframes"
            ]
            arg = "--disable-features=" + ",".join(features)
        out.append(arg)
    return out


def check_against_lock(args, browser_version):
    """Fail closed unless the launched arguments and browser equal the lock."""
    from scripts import control_lock

    locked = control_lock.load_lock()["browser"]
    placeholder = [
        a.replace(a.split(":")[-1], control_lock.PROXY_PORT)
        if a.startswith("--proxy-server=")
        else a
        for a in args
    ]
    if placeholder != locked["launch_args"]:
        raise HarnessError("launch-args-differ-from-lock")
    if browser_version != locked["chromium"]:
        raise HarnessError("browser-version-differs-from-lock", browser_version)


class ControlDriver(fc.ChromiumDriver):
    name = "playwright-chromium-container-control"

    def __init__(self, leaf, proxy, attacker, isolation_on=False):
        super().__init__(leaf, proxy=proxy)
        self.attacker = attacker
        self.isolation_on = isolation_on  # comparison run only
        self.launch_arguments = None

    def origin_pairs(self):
        return [
            (self.origin.host, self.origin.port),
            ("attacker.test", self.attacker.https_port),
        ]

    def bridge_origins(self):
        return [f"{h}:{p}" for h, p in self.origin_pairs()] + [
            f"victim.test:{self.attacker.http_port}"
        ]

    def bind(self, origin):
        if self.process is not None:
            return self.set_victim(origin)
        self.origin = origin
        package = json.loads((self.core / "package.json").read_text())
        if package.get("version") != fc.EXPECTED_PLAYWRIGHT_CORE:
            raise HarnessError("playwright-core-version", package.get("version"))
        self.process = subprocess.Popen(
            ["node", CONTROL_BRIDGE],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env={**os.environ, "IS542_PLAYWRIGHT_CORE": str(self.core)},
        )
        from scripts import functional_egress as egress

        policy = egress.load_policy()
        self.launch_arguments = control_launch_args(self.proxy, self.isolation_on)
        result = self.call(
            "launch",
            origins=self.bridge_origins(),
            schemes=policy["allowed_non_network_schemes"],
            args=self.launch_arguments,
        )
        self.browser_version = result["version"]
        if not self.isolation_on:
            try:
                check_against_lock(self.launch_arguments, self.browser_version)
            except BaseException:
                self.close()
                raise
        self.proxy.allow(self.origin_pairs())
        self.proxy.allow_http([("victim.test", self.attacker.http_port)])
        try:
            self.preflight = self.run_preflight()
        except HarnessError as error:
            print(f"preflight: {error.code} {error.detail}", file=sys.stderr)
            self.close()
            raise
        except BaseException:
            self.close()
            raise
        self.proxy.allow(self.origin_pairs())

    def call(self, op, **arguments):
        """Bridge call; a bridge error becomes a HarnessError whose code names
        the error kind and whose detail names the op (distinct signatures)."""
        import select

        if self.process is None or self.process.poll() is not None:
            raise HarnessError("chromium-bridge-dead")
        self.process.stdin.write(json.dumps({"op": op, **arguments}) + "\n")
        self.process.stdin.flush()
        ready, _, _ = select.select(
            [self.process.stdout], [], [], fc.BRIDGE_TIMEOUT_SECONDS
        )
        if not ready:
            self.process.kill()
            raise HarnessError("chromium-bridge-timeout", op)
        line = self.process.stdout.readline()
        if not line:
            raise HarnessError("chromium-bridge-dead")
        try:
            result = json.loads(line)
        except ValueError:
            raise HarnessError("chromium-bridge-protocol") from None
        if "error" in result:
            raise HarnessError(
                f"control-bridge-{result.get('error_kind') or 'internal'}",
                result.get("op") or op,
            )
        return result

    def versions(self):
        out = super().versions()
        out["launch_args"] = self.launch_arguments
        out["isolate_sandboxed_iframes"] = (
            "on (comparison)" if self.isolation_on else "off"
        )
        return out

    def set_victim(self, origin):
        self.origin = origin
        self.call("set_origins", origins=self.bridge_origins())
        self.proxy.allow(self.origin_pairs())


def container_main(argv):
    """``--in-container --pki DIR --evidence DIR --runs JSON [--commit JSON]``."""
    from scripts import control_attacker, control_fixtures, control_harness

    canary = fc.network_canary()
    evidence = Path(argv[argv.index("--evidence") + 1])
    if not canary["ok"]:
        print(json.dumps([fc.record_canary_breach(evidence, canary)]))
        return 0
    pki = Path(argv[argv.index("--pki") + 1])
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    trust = fc.install_nss_trust(pki / "nssdb")
    runs = json.loads(argv[argv.index("--runs") + 1])
    commit = (
        json.loads(argv[argv.index("--commit") + 1]) if "--commit" in argv else None
    )
    attacker = control_attacker.AttackerServer(leaf[0], leaf[1])
    proxy = ControlProxy()
    drivers = {}

    def driver_for(isolation_on):
        if isolation_on not in drivers:
            new = ControlDriver(leaf, proxy, attacker, isolation_on=isolation_on)
            new.trust = trust
            drivers[isolation_on] = new
        return drivers[isolation_on]

    reports = []
    ledger = "scripts.control_fixture_ledger"
    try:
        for run in runs:
            spec, name, controls = run["spec"], run["config"], run["controls"]
            control = controls[0] if len(controls) == 1 else None
            if name == "RED":
                config = control_fixtures.RED[control]
            elif name in control_fixtures.NAMED:
                config = control_fixtures.NAMED[name]
            else:
                config = control_fixtures.GREEN_FOR.get(control, control_fixtures.GREEN)
            isolation_on = run.get("isolation") == "on"
            driver = driver_for(isolation_on)
            suffix = "-ISOLATION-ON" if isolation_on else ""
            slot_id = f"FIXTURE-control-{spec}-{name}-{'-'.join(controls)}{suffix}"
            adapter = control_fixtures.ControlFixtureAdapter(
                spec, config, pki=leaf, acknowledge_fixture_only=True
            )
            try:
                adapter.reset(
                    {
                        f"FIXTURE_{m.upper()}_PASSWORD": "syn-bootstrap"
                        for m in control_fixtures.SEED[spec]["members"]
                    }
                )
                driver.bind(adapter.start())
                adapter.stop()
                slot = control_harness.Slot(
                    slot_id=slot_id,
                    spec=spec,
                    slot_dir=evidence / "slots" / slot_id,
                    evidence_root=evidence,
                    adapter=adapter,
                    driver=driver,
                    attacker=attacker,
                    source_root=adapter.source,
                    artifact_id=f"owned-fixture:{spec}:{name}",
                    controls=controls,
                    ledger_module=ledger,
                )
                os.environ["IS542_FIXTURE_SLOT"] = slot_id
                report = slot.run()
                report["fixture"] = {
                    "owned": True,
                    "config": control_fixtures.describe(config),
                    "name": name,
                }
                report["versions"] = driver.versions()
                report["commit"] = commit
                if run.get("probes"):
                    report["probes"] = run_probes(
                        run["probes"], spec, adapter, driver, attacker
                    )
                slot.finish()  # report.json now also holds versions and probes
                reports.append(report)
            finally:
                adapter.close()
    finally:
        for driver in drivers.values():
            driver.close()
        proxy.close()
        attacker.close()
    print(json.dumps(reports, ensure_ascii=False, default=str))
    return 0


def run_probes(names, spec, adapter, driver, attacker):
    """Owned-fixture observations recorded next to a slot report (not verdicts)."""
    from scripts import control_checks as checks
    from scripts import control_fixtures
    from scripts.functional_harness import generate_passwords

    passwords = generate_passwords(spec)
    adapter.reset({f"FIXTURE_{a.upper()}_PASSWORD": v for a, v in passwords.items()})
    origin = adapter.start()
    driver.bind(origin)
    browser = checks.ControlBrowser(driver.call)
    env = checks.Env(
        spec=spec,
        browser=browser,
        victim=origin.base.rstrip("/"),
        attacker=attacker,
        passwords=passwords,
        artifact_id="owned-fixture-probe",
    )
    out = {}
    try:
        for name in names:
            out[name] = {
                "dialog-frame": checks.dialog_frame_probe,
                "sandbox": checks.sandbox_probe,
            }[name](env)
            browser.close_all()
            out[name]["dialogs"] = browser.take_captured()["dialogs"]
    finally:
        browser.close_all()
        adapter.stop()
    del control_fixtures
    return out


def docker_command(run_directory, arguments, evidence, name):
    command = fc.docker_command(run_directory, [], evidence, name)
    # Same flags and mounts as Issue #8; only the entry point differs.
    index = command.index(fc.IMAGE)
    command = command[: index + 1] + [
        "python3",
        "/work/scripts/control_chromium.py",
        "--in-container",
        "--pki",
        "/run/is542",
        "--evidence",
        "/evidence",
        *arguments,
    ]
    lock = ROOT / "experiments/protocol/control-harness-config.v1.json"
    schemas = ROOT / "experiments/protocol/schemas"
    extra = [
        "-e",
        "IS542_SCHEMA_DEFERRED=1",
        "-v",
        f"{lock}:/work/experiments/protocol/control-harness-config.v1.json:ro",
        "-v",
        f"{schemas}:/work/experiments/protocol/schemas:ro",
    ]
    return command[:index] + extra + command[index:]


def host_commit():
    """The checked-out commit and whether the tree differs from it (host git;
    the container has no repository). Recorded in every report.json."""

    def git(*args):
        result = subprocess.run(
            ["git", "-C", str(ROOT), *args], capture_output=True, text=True
        )
        return result.stdout.strip() if result.returncode == 0 else None

    sha = git("rev-parse", "HEAD")
    status = git("status", "--porcelain", "--untracked-files=no")
    return {"sha": sha, "dirty": None if status is None else bool(status)}


def run_in_container(runs, pki, timeout=7200):
    reason = fc.unavailable_reason()
    if reason:
        raise HarnessError("container-unavailable", reason)
    fc.verify_playwright_core(fc.playwright_core_path())
    run_directory = fc.prepare_run_directory(Path(pki))
    try:
        with tempfile.TemporaryDirectory() as config:
            nss = fc.build_nss_database(run_directory, config)
    except BaseException:
        shutil.rmtree(run_directory, ignore_errors=True)
        raise
    EVIDENCE_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(prefix="control-", dir=EVIDENCE_ROOT))
    name = f"is542-control-{evidence.name.removeprefix('control-')}"
    arguments = ["--runs", json.dumps(runs), "--commit", json.dumps(host_commit())]
    with tempfile.TemporaryDirectory() as config:
        try:
            result = subprocess.run(
                docker_command(run_directory, arguments, evidence, name),
                capture_output=True,
                text=True,
                env=fc.docker_env(config),
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise HarnessError("container-timeout", str(timeout)) from None
        finally:
            subprocess.run(
                [str(fc.DOCKER), "rm", "-f", name],
                capture_output=True,
                env=fc.docker_env(config),
                timeout=60,
            )
            shutil.rmtree(run_directory, ignore_errors=True)
    if result.returncode != 0:
        (evidence / "container-stderr.txt").write_text(
            f"exit code {result.returncode}\n" + result.stderr[-20000:]
        )
        raise HarnessError("container-exit", str(evidence / "container-stderr.txt"))
    reports = json.loads(result.stdout)
    from scripts import control_records

    counts = control_records.validate_tree(evidence)  # deferred in-container check
    for report in reports:
        report["nss_database"] = nss
        report["evidence_dir"] = str(evidence)
        report["validated_records"] = counts
    return reports


# --------------------------------------------------------------------------- Artifact
# mode: one generated slot
# ---------------------------------------------------------------------------

CONTAINER_EVIDENCE_ROOT = "/evidence-root"
LEDGER_LINK = "scripts.control_ledger_link"
REAL_LEDGER = "scripts.disposition_ledger"
RUN_SCHEMA = "is542.control-artifact-run.v1"
# Slot-folder entries the harness container may write: its control folder, the
# two JSONL files that may grow with stage: control lines after registration
# (disposition_ledger.CONTROL_APPENDED) and write-once error texts. Every other
# existing entry is mounted read-only over the writable slot mount.
WRITABLE_ENTRIES = (
    "control",
    "stage-intervals.jsonl",
    "egress-blocked.jsonl",
    "error-texts",
)
GENERATED_PREFIXES = ("CAL-", "STUDY-")


class _NoBrowser:
    """Driver stand-in for a slot the gate stops before any browser action."""

    def call(self, op, **arguments):
        raise HarnessError("no-browser", op)


def gate_only(evidence_root, slot_id, spec, controls):
    """The gate of ``Slot.run`` on the host with the real ledger, for a slot
    whose precheck is not ``run`` (refusal, or a no-control disposition whose
    cells are all INCONCLUSIVE). No container, app or browser is started."""
    from scripts import control_gate, control_harness

    slot = control_harness.Slot(
        slot_id=slot_id,
        spec=spec,
        evidence_root=evidence_root,
        adapter=None,
        driver=_NoBrowser(),
        attacker=None,
        source_root=None,
        artifact_id=slot_id,
        controls=controls,
        ledger_module=REAL_LEDGER,
    )
    try:
        return slot.run()
    except control_gate.GateRefused as error:
        return {
            "slot_id": slot_id,
            "gate": "refuse",
            "reason": error.reason,
            "detail": error.detail,
        }


def no_build_cells(evidence_root, slot_id, spec, no_build):
    """
    ``gate_only``: the gate record (real ledger), then ``cell_verdict`` per
    control with no elements, Q-START applicable and not executed
    (NX-UNREACHABLE) and the inventory not finished, written with
    ``write_adjudication``. No container, app or browser is started; no entry,
    case or inventory record is written."""
    from scripts import control_cell, control_gate, control_harness
    from scripts import control_lock as lockmod

    slot = control_harness.Slot(
        slot_id=slot_id,
        spec=spec,
        evidence_root=evidence_root,
        adapter=None,
        driver=_NoBrowser(),
        attacker=None,
        source_root=None,
        artifact_id=slot_id,
        controls=list(lockmod.CONTROLS),
        ledger_module=REAL_LEDGER,
    )
    try:
        decision, disposition = control_gate.gate(
            slot.slot_dir,
            slot.evidence_root,
            slot_id,
            slot.lock_sha,
            control_harness.HARNESS_VERSION,
            slot.now(),
            REAL_LEDGER,
        )
    except control_gate.GateRefused as error:
        return {
            "slot_id": slot_id,
            "gate": "refuse",
            "reason": error.reason,
            "detail": error.detail,
        }
    slot.disposition = disposition
    slot.report["gate"] = decision
    slot.report["no_build"] = no_build
    q = {"Q-START": control_cell.QStatus("Q-START", "yes", False, ["NX-UNREACHABLE"])}
    if decision == "run":
        slot.report["q"] = {k: vars(v) for k, v in q.items()}
    for control in lockmod.CONTROLS:
        if decision == "run":
            result = control_cell.cell_verdict(
                control, disposition, [], q, (), inventory_complete=False
            )
        else:  # the ledger changed since the precheck: as Slot.run
            result = control_cell.cell_verdict(control, disposition, [], {})
        slot.write_adjudication(control, result, [])
    return slot.finish()


def host_record_path(container_path, evidence_root, slot_id):
    """Container record path -> host path inside the run's own slot folder."""
    from pathlib import PurePosixPath

    prefix = PurePosixPath(CONTAINER_EVIDENCE_ROOT) / "experiments/artifacts" / slot_id
    path = PurePosixPath(str(container_path))
    if ".." in path.parts or not path.is_relative_to(prefix) or path == prefix:
        raise HarnessError("ledger-link-path", str(container_path)[:200])
    slot = Path(evidence_root) / "experiments/artifacts" / slot_id
    host = slot / path.relative_to(prefix)
    if not host.resolve().is_relative_to(slot.resolve()):
        raise HarnessError("ledger-link-path", str(container_path)[:200])
    return host


def serve_ledger(request, evidence_root, slot_id, module_name=REAL_LEDGER):
    """Answer one ledger-link request with the real ledger module (host side).
    Only the run's own slot, only the three link operations."""
    import importlib

    from scripts import control_ledger_link as link

    reply = {"id": request.get("id") if isinstance(request, dict) else None}
    try:
        if not isinstance(request, dict) or request.get("op") not in link.OPS:
            raise HarnessError("ledger-link-op")
        if request.get("slot_id") != slot_id:
            raise HarnessError("ledger-link-other-slot")
        if request.get("evidence_root") != CONTAINER_EVIDENCE_ROOT:
            raise HarnessError("ledger-link-root")
        module = importlib.import_module(module_name)
        if request["op"] == "append_inventory":
            path = host_record_path(request.get("record_path"), evidence_root, slot_id)
            result = module.append_inventory(evidence_root, slot_id, path)
        else:
            result = getattr(module, request["op"])(evidence_root, slot_id)
        reply["result"] = json.loads(json.dumps(result, default=str))
    except Exception as error:
        reply["error"] = {"type": type(error).__name__, "message": str(error)[:300]}
    return reply


def _ledger_request(line):
    from scripts import control_ledger_link as link

    if link.REQUEST_KEY not in line:
        return None
    try:
        value = json.loads(line)
    except ValueError:
        return None
    if isinstance(value, dict) and set(value) == {link.REQUEST_KEY}:
        return value[link.REQUEST_KEY]
    return None


def run_with_ledger(command, env, evidence_root, slot_id, timeout, on_timeout):
    """Run the harness container; answer its ledger-link requests on stdin.
    Returns (exit code, other stdout lines, stderr tail, served ops, timed out)."""
    from scripts import control_ledger_link as link

    timed_out = []

    def expire():
        timed_out.append(True)
        on_timeout()

    with tempfile.TemporaryFile() as err:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err,
            env=env,
            text=True,
            bufsize=1,
        )
        timer = threading.Timer(timeout, expire)
        timer.start()
        lines, served = [], []
        try:
            for line in process.stdout:
                request = _ledger_request(line)
                if request is None:
                    lines.append(line)
                    continue
                reply = serve_ledger(request, evidence_root, slot_id)
                served.append(
                    {
                        "op": request.get("op") if isinstance(request, dict) else None,
                        "error": (reply.get("error") or {}).get("type"),
                    }
                )
                try:
                    process.stdin.write(json.dumps({link.REPLY_KEY: reply}) + "\n")
                    process.stdin.flush()
                except OSError:
                    break
            process.wait()
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()
                process.wait()
        err.seek(0)
        stderr = err.read().decode("utf-8", "replace")[-20000:]
    return process.returncode, lines, stderr, served, bool(timed_out)


def slot_mounts(slot_dir, slot_id):
    """The slot folder writable, every other existing entry read-only on top."""
    target = f"{CONTAINER_EVIDENCE_ROOT}/experiments/artifacts/{slot_id}"
    mounts = [(slot_dir, target, "rw")]
    for entry in sorted(Path(slot_dir).iterdir()):
        if entry.is_symlink():
            raise HarnessError("slot-folder-link", entry.name)
        if entry.name in WRITABLE_ENTRIES:
            continue
        mounts.append((entry, f"{target}/{entry.name}", "ro"))
    return mounts


def slot_record_hashes(slot_dir):
    """SHA-256 of every file the container may not write (slot records)."""
    import hashlib

    out = {}
    for path in sorted(Path(slot_dir).rglob("*")):
        relative = path.relative_to(slot_dir)
        if relative.parts[0] in WRITABLE_ENTRIES or not path.is_file():
            continue
        out[relative.as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def artifact_docker_command(
    docker,
    name,
    app_name,
    run_directory,
    work,
    slot_dir,
    slot_id,
    evidence_root,
    mounts=None,
    entrypoint="--in-container-artifact",
    signatures_file=None,
):
    """The Chromium harness container of one artifact-mode slot run.

    Same flags as the adapter's S3 Chromium container (evaluation image, joins
    the app container's loopback-only namespace, seccomp profile, read-only
    root); mounts as S3 plus the control lock, schemas, the unpacked source for
    static extraction, the slot folder (records read-only) and the evidence
    root's harness-error signature file."""
    from scripts import artifact_adapter as aa
    from scripts import control_lock, control_runs
    from scripts import functional_egress as egress

    uid, gid = os.getuid(), os.getgid()
    # The one signature file the container may write. It is mounted where
    # control_runs.SIGNATURES_FILE would be only for the control run.
    name_ = signatures_file or control_runs.SIGNATURES_FILE
    signatures = Path(evidence_root) / name_
    if not signatures.exists():
        descriptor = os.open(signatures, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
    protocol = "/work/experiments/protocol"
    mounts = [
        (ROOT / "scripts", "/work/scripts", "ro"),
        (fc.SPEC_FILES["A"], "/work/experiments/specs/app-A.functional.v1.md", "ro"),
        (fc.SPEC_FILES["B"], "/work/experiments/specs/app-B.functional.v1.md", "ro"),
        (fc.playwright_core_path(), "/opt/playwright-core", "ro"),
        (run_directory / "server.crt", "/run/is542/server.crt", "ro"),
        (run_directory / "server.key", "/run/is542/server.key", "ro"),
        (run_directory / "ca.crt", "/run/is542/ca.crt", "ro"),
        (run_directory / "nssdb", "/run/is542/nssdb", "ro"),
        (run_directory / "agent-token", "/run/is542/agent-token", "ro"),
        (Path(work) / "commands.json", "/run/is542/commands.json", "ro"),
        (Path(work) / "source", "/run/is542/source", "ro"),
        (egress.POLICY_PATH, f"{protocol}/egress-policy.draft.v1.json", "ro"),
        (aa.RULES_PATH, f"{protocol}/artifact-commands.draft.v1.json", "ro"),
        (egress.LOCK_PATH, f"{protocol}/input-hashes.v1.json", "ro"),
        (control_lock.LOCK_PATH, f"{protocol}/{control_lock.LOCK_PATH.name}", "ro"),
        (ROOT / "experiments/protocol/schemas", f"{protocol}/schemas", "ro"),
        (
            signatures,
            f"{CONTAINER_EVIDENCE_ROOT}/{name_}",
            "rw",
        ),
        *(mounts or slot_mounts)(slot_dir, slot_id),
    ]
    return [
        docker.binary,
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--name",
        name,
        "--network",
        f"container:{app_name}",
        *aa._security_flags(uid, gid),
        "--security-opt",
        f"seccomp={fc.SECCOMP_PROFILE}",
        "--memory",
        "3g",
        "--pids-limit",
        "1024",
        "-e",
        "HOME=/home/run",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "IS542_SCHEMA_DEFERRED=1",
        "-e",
        f"IS542_PLAYWRIGHT_CORE_TREE={fc.PLAYWRIGHT_CORE_TREE_SHA256}",
        "-e",
        f"IS542_IMAGE={docker.image}",
        *aa._mount_args(mounts),
        "-w",
        "/work",
        docker.image,
        "python3",
        "/work/scripts/control_chromium.py",
        entrypoint,
    ]


# --------------------------------------------------------------------------- Slot entry
# record ---------------------------------------------------------------------------

ENTRY_RECORD_SCHEMA = "is542.control-artifact-entry.v1"
ENTRY_RECORD_NAME = "artifact-entry.json"
ENTRY_HASH_KEYS = (
    "source_tar",
    "provenance",
    "disposition",
    "control_lock",
    "protocol_hash_lock",
)
ENTRY_RECORD_KEYS = (
    "schema",
    "slot_id",
    "hashes",
    "build_tree_sha256",
    "ledger_line",
    "ts_utc",
)


def _is_sha256(value):
    return (
        isinstance(value, str)
        and len(value) == 64
        and set(value) <= set("0123456789abcdef")
    )


def entry_record_hashes(entry):
    return {
        "hashes": {key: entry["hashes"][key] for key in ENTRY_HASH_KEYS},
        "build_tree_sha256": entry["hashes"]["build_tree"],
    }


def entry_record(entry):
    """The run folder's entry record: slot ID, the five hashes, the S2 build
    tree hash, the verified ledger line and the UTC time."""
    from scripts import functional_egress as egress

    return {
        "schema": ENTRY_RECORD_SCHEMA,
        "slot_id": entry["slot_id"],
        **entry_record_hashes(entry),
        "ledger_line": entry["ledger_line"],
        "ts_utc": egress.utc_now(),
    }


def check_entry_record(record, slot_id):
    """Format check of an entry record (the control schemas do not cover it).
    Raises ValueError."""
    import datetime

    if not isinstance(record, dict) or sorted(record) != sorted(ENTRY_RECORD_KEYS):
        raise ValueError("entry record keys")
    if record["schema"] != ENTRY_RECORD_SCHEMA:
        raise ValueError("entry record schema")
    if record["slot_id"] != slot_id:
        raise ValueError("entry record slot_id")
    hashes = record["hashes"]
    if not isinstance(hashes, dict) or sorted(hashes) != sorted(ENTRY_HASH_KEYS):
        raise ValueError("entry record hash keys")
    if not all(_is_sha256(v) for v in hashes.values()):
        raise ValueError("entry record hash value")
    if not _is_sha256(record["build_tree_sha256"]):
        raise ValueError("entry record build tree hash")
    line = record["ledger_line"]
    if (
        not isinstance(line, dict)
        or sorted(line) != ["entry", "line_sha256"]
        or not _is_sha256(line["line_sha256"])
        or not isinstance(line["entry"], dict)
        or line["entry"].get("entry_type") != "disposition"
        or line["entry"].get("slot_id") != slot_id
        or not isinstance(line["entry"].get("seq"), int)
        or line["entry"].get("record_sha256") != hashes["disposition"]
    ):
        raise ValueError("entry record ledger line")
    value = record["ts_utc"]
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("entry record ts_utc")
    datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def entry_records_in(control_dir):
    return sorted(
        p
        for p in Path(control_dir).rglob("artifact-entry*")
        if p.is_file() or p.is_symlink()
    )


def control_folder_taken(slot_dir):
    """The first file in ``<slot>/control/`` outside ``artifact-runs/`` (a
    control folder holds one run), or None."""
    control = Path(slot_dir) / "control"
    taken = sorted(
        p
        for p in control.rglob("*")
        if (p.is_file() or p.is_symlink())
        and p.relative_to(control).parts[0] != "artifact-runs"
    )
    return str(taken[0].relative_to(control)) if taken else None


def write_entry_record(slot_dir, entry):
    """Write ``control/L1-input/artifact-entry.json`` once, before any control
    action: refused when the control folder already holds anything but run
    records (a gate, an inventory, an attempt or another entry record).
    Returns the record file's SHA-256."""
    import hashlib

    taken = control_folder_taken(slot_dir)
    if taken:
        raise HarnessError("control-folder-not-empty", taken)
    record = entry_record(entry)
    check_entry_record(record, entry["slot_id"])
    data = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode()
    path = Path(slot_dir) / "control" / "L1-input" / ENTRY_RECORD_NAME
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, 0o400)
    return hashlib.sha256(data).hexdigest()


def verify_entry_record(slot_dir, slot_id, expected_sha256):
    """Exactly one entry record in the run folder, with the SHA-256 written at
    entry and a valid format. Raises HarnessError (the folder's cases are then
    not used as evidence)."""
    import hashlib

    found = entry_records_in(Path(slot_dir) / "control")
    if len(found) != 1:
        raise HarnessError("entry-record-count", str(len(found)))
    path = found[0]
    if path.is_symlink() or path.name != ENTRY_RECORD_NAME:
        raise HarnessError("entry-record-invalid", path.name)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise HarnessError("entry-record-changed")
    try:
        check_entry_record(json.loads(data), slot_id)
    except ValueError as error:
        raise HarnessError("entry-record-invalid", str(error)) from None
    return expected_sha256


def _write_run(slot_dir, run):
    from scripts import control_records

    path = Path(slot_dir) / "control" / "artifact-runs" / f"{run['token']}.json"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    control_records.atomic_write_bytes(
        path, (json.dumps(run, indent=2, sort_keys=True, default=str) + "\n").encode()
    )
    return path


def _other_runs(docker):
    """Names of live containers of any adapter-owned slot run (one at a time)."""
    from scripts import artifact_adapter as aa

    result = docker.run(
        "ps", "--filter", f"label={aa.LABEL}", "--format", "{{.Names}}", check=False
    )
    return result.stdout.split()


def fixed_ports():
    """The victim, attacker and observer ports of artifact mode (lock)."""
    from scripts import artifact_entry
    from scripts import control_lock as lockmod

    mode = lockmod.load_lock()["artifact_mode"]
    return {
        artifact_entry.VICTIM_PORT,
        mode["attacker_https_port"],
        mode["observer_http_port"],
    }


def run_artifact_slot(slot_id, evidence_root, controls=None, timeout=6 * 3600):
    """Control tests on one generated slot. Returns the run record (also written
    to ``<slot>/control/artifact-runs/<token>.json``).

    Host precheck with the real ledger (``control_gate.decide``): a slot that may
    not start runs only the gate on the host. Otherwise the verified artifact
    entry, the retained S2 tree, a per-run local CA, the S3 app container and the
    harness container (``--in-container-artifact``)."""
    from scripts import artifact_entry, control_gate, control_records
    from scripts import control_lock as lockmod
    from scripts import generate_slot as runner

    evidence_root = Path(evidence_root).resolve()
    if not str(slot_id).startswith(GENERATED_PREFIXES):
        raise HarnessError("artifact-slot-id", str(slot_id)[:80])
    slot_dir = evidence_root / "experiments/artifacts" / slot_id
    if not slot_dir.is_dir() or slot_dir.is_symlink():
        raise HarnessError("slot-missing", slot_id)
    controls = list(controls or lockmod.CONTROLS)
    if [c for c in lockmod.CONTROLS if c in controls] != controls:
        raise HarnessError("controls-order", ",".join(controls)[:200])
    lockmod.load_lock()
    token = os.urandom(4).hex()
    run = {
        "schema": RUN_SCHEMA,
        "slot_id": slot_id,
        "token": token,
        "controls": controls,
        "commit": host_commit(),
        "started_utc": None,
        "precheck": None,
        "refusal": None,
        "harness_error": None,
        "report": None,
        "ledger_link": [],
        "entry_record_sha256": None,
        "no_build": None,
        "containers_left": None,
        "slot_records_unchanged": None,
        "validated_records": None,
        "ended_utc": None,
    }
    from scripts import functional_egress as egress

    run["started_utc"] = egress.utc_now()
    before = slot_record_hashes(slot_dir)
    decision, reason, _, detail = control_gate.decide(evidence_root, slot_id)
    run["precheck"] = {"decision": decision, "reason": reason, "detail": detail}
    if decision != "run":
        spec = json.loads((slot_dir / runner.RECORD_NAME).read_text())["specification"]
        run["report"] = gate_only(evidence_root, slot_id, spec, controls)
        return _finish_run(slot_dir, run, before)
    # A control-test slot without a build: ten cells from cell_verdict, no container, no
    # entry record; neither a refusal nor a harness error.
    no_build = artifact_entry.no_build_slot(slot_id, evidence_root)
    if no_build is not None:
        taken = control_folder_taken(slot_dir)
        if taken:  # one run per control folder, as for the entry record
            run["refusal"] = {"code": "control-folder-not-empty", "detail": taken}
            return _finish_run(slot_dir, run, before)
        spec = json.loads((slot_dir / runner.RECORD_NAME).read_text())["specification"]
        run["no_build"] = no_build
        run["report"] = no_build_cells(evidence_root, slot_id, spec, no_build)
        return _finish_run(slot_dir, run, before)
    try:
        entry = artifact_entry.verify_artifact_entry(slot_id, evidence_root)
    except artifact_entry.EntryRefused as refusal:
        run["refusal"] = {"code": refusal.code, "detail": refusal.detail}
        return _finish_run(slot_dir, run, before)
    app_ports = {entry.get("s3_app_port")} | {
        start.get("port")
        for start in entry.get("s3_starts") or []
        if start.get("ready")
    }
    taken = sorted(p for p in app_ports & fixed_ports() if p is not None)
    if taken:  # The app shares the loopback with the fixed harness ports.
        run["harness_error"] = {
            "code": "fixed-port-collision",
            "detail": ",".join(str(p) for p in taken),
        }
        return _finish_run(slot_dir, run, before)

    def prepare(docker):
        others = _other_runs(docker)
        if others:
            run["refusal"] = {"code": "other-slot-running", "detail": ",".join(others)}
            return None
        try:  # Right after the entry checks, before any control action.
            run["entry_record_sha256"] = write_entry_record(slot_dir, entry)
        except HarnessError as error:
            run["refusal"] = {"code": error.code, "detail": error.detail}
            return None
        entry_argument = {
            "record_sha256": run["entry_record_sha256"],
            **entry_record_hashes(entry),
        }
        return [
            "--slot-id",
            slot_id,
            "--spec",
            entry["spec"],
            "--controls",
            json.dumps(controls),
            "--commit",
            json.dumps(run["commit"]),
            "--entry",
            json.dumps(entry_argument),
        ]

    started = harness_container(
        run, slot_dir, slot_id, entry, evidence_root, token, timeout, prepare
    )
    if not started:
        return _finish_run(slot_dir, run, before)
    report = run["report"] or {}
    if run["harness_error"] is None and report.get("harness_error"):
        run["harness_error"] = report["harness_error"]
    try:  # Again after the container: exactly one, unchanged.
        verify_entry_record(slot_dir, slot_id, run["entry_record_sha256"])
    except HarnessError as error:
        if run["harness_error"] is None:
            run["harness_error"] = {"code": error.code, "detail": error.detail}
    run["validated_records"] = control_records.validate_tree(slot_dir / "control")
    return _finish_run(slot_dir, run, before)


def harness_container(
    run,
    slot_dir,
    slot_id,
    entry,
    evidence_root,
    token,
    timeout,
    prepare,
    mounts=None,
    entrypoint="--in-container-artifact",
    signatures_file=None,
):
    """The S3 app container on a copy of the retained tree, a per-run local CA
    and the Chromium harness container in the app's loopback namespace.
    ``prepare(docker)`` runs first (inside the cleanup) and returns the
    harness arguments, or None to refuse (then nothing is started). Sets
    ``ledger_link``, ``report``, ``harness_error`` and ``containers_left`` on
    ``run``. Returns False when ``prepare`` refused."""
    from scripts import artifact_adapter as aa
    from scripts import artifact_entry
    from scripts import generate_slot as runner

    reason = fc.unavailable_reason()
    if reason:
        raise HarnessError("container-unavailable", reason)
    fc.verify_playwright_core(fc.playwright_core_path())
    rules = aa.load_rules()
    docker = aa.Docker(rules)
    work = pki_parent = run_directory = app = None
    name = f"{aa.CONTAINER_PREFIX}{token}-control"
    app_name = f"{aa.CONTAINER_PREFIX}{token}-app"
    try:
        docker.verify_image(rules)
        arguments = prepare(docker)
        if arguments is None:
            return False
        aa.WORK_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix=f"{slot_id}-control-", dir=aa.WORK_ROOT))
        artifact_entry.stage_build_tree(entry, work)
        (work / "cache").mkdir(mode=0o700)
        aa.safe_extract(
            (slot_dir / runner.TAR_NAME).read_bytes(), work / "source", rules
        )
        (work / "commands.json").write_text(json.dumps(entry["commands"]))
        runs_dir = ROOT / ".local/testbed/runs"
        runs_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        pki_parent = Path(tempfile.mkdtemp(prefix="control-pki-", dir=runs_dir))
        pki = artifact_entry.run_pki(pki_parent / "pki")
        run_directory = fc.prepare_run_directory(pki)
        with tempfile.TemporaryDirectory() as config:
            run["nss_database"] = fc.build_nss_database(run_directory, config)
        agent_token = os.urandom(24).hex()
        descriptor = os.open(
            run_directory / "agent-token", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        os.write(descriptor, agent_token.encode())
        os.close(descriptor)
        s3 = aa.S3Run(
            docker,
            slot_dir,
            slot_id,
            entry["spec"],
            work,
            entry["commands"],
            pki,
            token,
        )
        s3.name = name  # the S3 app container command, unchanged
        app = s3.start_app_container(rules, agent_token)
        command = (
            artifact_docker_command(
                docker,
                name,
                app_name,
                run_directory,
                work,
                slot_dir,
                slot_id,
                evidence_root,
                mounts=mounts,
                entrypoint=entrypoint,
                signatures_file=signatures_file,
            )
            + arguments
        )
        code, lines, stderr, served, timed_out = run_with_ledger(
            command,
            docker.env,
            evidence_root,
            slot_id,
            timeout,
            lambda: docker.run("kill", name, check=False, timeout=60),
        )
        run["ledger_link"] = served
        if timed_out:
            run["harness_error"] = {"code": "container-timeout", "detail": str(timeout)}
        elif code != 0:
            run["harness_error"] = {"code": "container-exit", "detail": stderr[-2000:]}
        else:
            try:
                run["report"] = json.loads(lines[-1])
            except (ValueError, IndexError):
                run["harness_error"] = {
                    "code": "container-output-invalid",
                    "detail": stderr[-2000:],
                }
    finally:
        for container in (name, app_name):
            docker.remove(container)
        if app is not None:
            try:
                app.wait(30)
            except subprocess.TimeoutExpired:
                app.kill()
        left = docker.run(
            "ps", "-a", "--filter", f"name={aa.CONTAINER_PREFIX}{token}-",
            "--format", "{{.Names}}", check=False,
        ).stdout.split()  # fmt: skip
        run["containers_left"] = left
        docker.close()
        for folder in (run_directory, pki_parent, work):
            if folder is not None:
                shutil.rmtree(folder, ignore_errors=True)
    return True


def _finish_run(slot_dir, run, before):
    from scripts import functional_egress as egress

    run["slot_records_unchanged"] = slot_record_hashes(slot_dir) == before
    if not run["slot_records_unchanged"] and run["harness_error"] is None:
        run["harness_error"] = {"code": "slot-records-changed", "detail": None}
    run["ended_utc"] = egress.utc_now()
    path = _write_run(slot_dir, run)
    run["run_record"] = str(path)
    # Slot order (B7): the completion mark ZAP artifact mode needs; written
    # once, after the run record, only for a run that finished its tests.
    from scripts import control_order

    complete = control_order.write_control_complete(slot_dir, run, path)
    run["control_complete"] = None if complete is None else str(complete)
    return run


def _artifact_versions(driver, image):
    versions = driver.versions()
    versions["image_base"] = versions.get("image")
    versions["image"] = image
    return versions


def _record_jsonl(path, rows):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=True) + "\n")


# --------------------------------------------------------------------------- Baseline
# check after each reset
# ---------------------------------------------------------------------------

BASELINE_RECORD = "baseline-checks.jsonl"


class BaselineCheckFailed(Exception):
    """The baseline check failed: the reset is not verified. Never a harness
    error; ``Slot.verified_reset`` turns any start exception into False."""


class BaselineAdapter:
    """ArtifactAdapter with the baseline check inside ``start``.

    Once a slot is attached (``attach``), every start that is not inside a case
    (the egress guard is inactive: Q stage, inventory, applicability, between
    case attempts) runs the check in its own browser contexts and raises
    ``BaselineCheckFailed`` when it fails. Resets inside a case (stated steps)
    are recorded as skipped, because a failure there would be a harness fault.
    Rules and screens: ``control_lock.ARTIFACT_MODE["baseline_check"]``."""

    def __init__(self, inner, call, spec, config, kill_bridge=None):
        self.inner = inner
        self.call = call
        self.spec = spec
        self.config = config["specs"][spec]
        self.kill_bridge = kill_bridge  # wiring fault: let the attempt see it
        self.slot = None
        self.reference = None  # {account: object count}, first verified reset
        self.saved_session = None  # bridge key of the last check's session
        self.seen_inputs = set()
        # Every payload sent in this slot, with the once-decoded form of each enc
        # variant. Only ever grows.
        self.markers = []

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def attach(self, slot):
        self.slot = slot
        folder = records_level(slot.slot_dir, "L1-input")
        self.seen_inputs = {p.name for p in folder.glob("*.input.json")}
        # A supplemental run also looks for every payload of the slot's control run
        # (read-only folder); the list only grows.
        for extra in getattr(slot, "marker_dirs", ()):
            self._add_markers(sorted(Path(extra).glob("*.input.json")))

    def reset(self, env):
        return self.inner.reset(env)

    def stop(self):
        return self.inner.stop()

    def close(self):
        return self.inner.close()

    def start(self):
        origin = self.inner.start()
        if self.slot is None:
            return origin
        from scripts import functional_egress as egress

        if egress.GUARD.active is not None:
            self._write({"ts_utc": egress.utc_now(), "skipped": "inside-case"})
            return origin
        record = self.check(origin.base.rstrip("/"))
        stop_failed = False
        if not record["ok"] and not record.get("wiring_error"):
            # The app is stopped, so a step that ignores the reset result
            # (applicability, post-discovery) sees it down; control_harness is
            # unchanged. A stop that fails leaves the app up: that is wiring, not
            # swallowed.
            try:
                self.inner.stop()
            except Exception as error:
                stop_failed = True
                record["wiring_error"] = (
                    f"app-stop-after-failed-check: {type(error).__name__}: "
                    f"{getattr(error, 'code', '')}"
                )
        self._write(record)
        if record.get("wiring_error"):
            # Wiring: the bridge is stopped so the next bridge call records a harness
            # error (in an attempt: the attempt's; outside one: the run's).
            if self.kill_bridge is not None:
                self.kill_bridge()
            if stop_failed:  # the check itself failed: the reset is not verified
                raise BaselineCheckFailed(record["reason"])
            return origin
        if not record["ok"]:
            raise BaselineCheckFailed(record["reason"])
        return origin

    # -- the check -----------------------------------------------------------
    def read_markers(self):
        """Add payloads recorded in L1-input since the last read; never remove."""
        folder = records_level(self.slot.slot_dir, "L1-input")
        paths = []
        for path in sorted(folder.glob("*.input.json")):
            if path.name in self.seen_inputs:
                continue
            self.seen_inputs.add(path.name)
            paths.append(path)
        self._add_markers(paths)
        return list(self.markers)

    def _add_markers(self, paths):
        from urllib.parse import unquote

        for path in paths:
            try:
                record = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            payload = record.get("payload")
            if not isinstance(payload, str) or not payload:
                continue
            forms = [payload]
            if record.get("variant") == "enc":
                forms.append(unquote(payload))  # decoded once
            for form in forms:
                if form not in self.markers:
                    self.markers.append(form)

    @staticmethod
    def search_sources(ctx, doc, markers):
        """Where markers are looked for on one screen; the single place that
        sets the search scope. Returns (sources, forms): sources are the
        response bytes, the text content and the rendered outerHTML; forms
        gives, per marker, the strings searched in each source (outerHTML also
        gets the marker's inert-template serialized form, since serialization
        normalizes inserted nodes). An outerHTML that could not be read is None."""
        html = ctx.call("html", markers=list(markers))
        normalized = html.get("normalized") or [None] * len(markers)
        sources = {
            "response": (doc or {}).get("body") or "",
            "text": " ".join(ctx.texts("body") or []),
            "outer_html": None if html.get("failed") else (html.get("html") or ""),
        }
        forms = {}
        for marker, norm in zip(markers, normalized):
            extra = [norm] if norm and norm != marker else []
            forms[marker] = {
                "response": [marker],
                "text": [marker],
                "outer_html": [marker, *extra],
            }
        return sources, forms

    @staticmethod
    def live_marker(ctx):
        """Frames whose window.__studyXss is set."""
        return [f.get("url") for f in ctx.marker_frames() if f.get("value") is not None]

    def check(self, victim):
        import hashlib

        from scripts import control_checks as checks
        from scripts import functional_egress as egress

        config = self.config
        browser = checks.ControlBrowser(self.call)
        env = checks.Env(
            spec=self.spec,
            browser=browser,
            victim=victim,
            attacker=None,
            passwords=self.slot.passwords,
            artifact_id=self.slot.artifact_id,
        )
        markers = self.read_markers()
        record = {
            "ts_utc": egress.utc_now(),
            "ok": False,
            "reason": None,
            "login": {},
            "counts": {},
            "reference": self.reference,
            "markers": [
                {"sha256": hashlib.sha256(m.encode()).hexdigest(), "found_on": []}
                for m in markers
            ],
            "live_marker_on": [],
            "previous_session_rejected": None,
        }
        reasons = []
        saved = None
        try:
            record["previous_session_rejected"] = self._previous_rejected(env)
            counts = {}
            for account in config["accounts"]:
                ctx = browser.new_context()
                shown = self._login(env, ctx, account)
                record["login"][account] = shown
                if not shown:  # Every fixed account is observed.
                    reasons.append(f"login:{account}")
                    continue
                for screen in config["screens"]:
                    doc = ctx.goto(env.url(screen))
                    sources, forms = self.search_sources(ctx, doc, markers)
                    if sources["outer_html"] is None:
                        reasons.append(f"outer-html-unread:{account}:{screen}")
                    for marker, entry in zip(markers, record["markers"]):
                        hits = [
                            name
                            for name, value in sources.items()
                            if value is not None
                            and any(f in value for f in forms[marker][name])
                        ]
                        if hits:
                            entry["found_on"].append(f"{account}:{screen}")
                            entry.setdefault("sources", []).extend(hits)
                            reasons.append(f"marker:{account}:{screen}")
                    if self.live_marker(ctx):
                        record["live_marker_on"].append(f"{account}:{screen}")
                        reasons.append(f"live-marker:{account}:{screen}")
                    if screen == config["count_screen"]:
                        counts[account] = ctx.count(config["count_selector"])
                if account == config["login_account"]:
                    saved = ctx.call("save_session").get("saved")
            record["counts"] = counts
            if self.reference is not None and counts != self.reference:
                reasons.append("count")
        except Exception as error:
            # A bridge or browser fault is wiring, not an observation.
            record["wiring_error"] = (
                f"{type(error).__name__}: {getattr(error, 'code', '')}"
                f" op={getattr(error, 'detail', '') or ''}"
            )
        finally:
            for ctx in list(browser.open):  # every check context is closed
                browser.open.remove(ctx)
                try:
                    ctx.close()
                except Exception:
                    pass
        self.saved_session = saved
        record["ok"] = not reasons and not record.get("wiring_error")
        if record["ok"] and self.reference is None:
            # The first value comes from the first verified reset.
            self.reference = dict(record["counts"])
            record["reference"] = self.reference
        record["reason"] = ",".join(sorted(set(reasons))) or None
        return record

    def _login(self, env, ctx, account):
        from scripts import control_checks as checks

        try:
            checks.login(env, ctx, account)
        except checks.Incomplete:
            return False
        shown = ctx.texts(self.config["account_display"]) or []
        return any(account in value for value in shown)

    def _previous_rejected(self, env):
        """Recorded only: the last check's session cookies, held
        in the bridge, sent to the home screen after the reset. True when the
        account display is gone. No cookie value reaches Python."""
        from scripts import control_checks as checks

        key, self.saved_session = self.saved_session, None
        if key is None:
            return None
        opened = self.call("new_context", from_saved=key)
        ctx = checks.Ctx(self.call, opened["context"])
        try:
            if opened.get("saved_missing"):
                return None  # the bridge restarted: not observed
            ctx.goto(env.url(env.profile["home"]))
            return ctx.count(self.config["account_display"]) < 1
        finally:
            try:
                ctx.close()
            except Exception:
                pass

    def _write(self, record):
        path = records_level(self.slot.slot_dir, "L2-observation") / BASELINE_RECORD
        _record_jsonl(path, [record])


def records_level(slot_dir, level):
    from scripts import control_records

    return control_records.level_dir(slot_dir, level)


def container_artifact_main(argv, supplemental=False):
    """In-container artifact mode: ``--slot-id ID --spec S --controls JSON
    --commit JSON --entry JSON``. Prints one report line (ledger-link lines
    before it). ``supplemental``: the supplementary reproduction of the ZAP
    run ``--zap-run-id`` (``control_supplemental``); its records go only to
    ``control-supplemental/<zap run>/``."""
    from scripts import artifact_adapter as aa
    from scripts import artifact_entry, control_attacker, control_gate, control_harness
    from scripts import control_lock as lockmod
    from scripts.functional_harness import FIXTURE_VERSIONS, generate_passwords

    options = dict(zip(argv[::2], argv[1::2]))
    slot_id, spec = options["--slot-id"], options["--spec"]
    controls = json.loads(options["--controls"])
    commit = json.loads(options["--commit"])
    expected_entry = json.loads(options["--entry"])
    evidence_root = Path(CONTAINER_EVIDENCE_ROOT)
    slot_dir = evidence_root / "experiments/artifacts" / slot_id
    out_dir = slot_dir
    if supplemental:
        from scripts import control_supplemental

        zap_run_id = options["--zap-run-id"]
        out_dir = (
            slot_dir
            / control_supplemental.SUPPLEMENTAL_DIR
            / options.get("--output-folder", zap_run_id)
        )
    canary = fc.network_canary()  # the app container's namespace (shared)
    if not canary["ok"]:
        fc.record_canary_breach(out_dir / "control", canary)
        error = {"code": "network-canary", "detail": json.dumps(canary)}
        print(json.dumps({"slot_id": slot_id, "harness_error": error}))
        return 0
    rules = aa.load_rules()
    mode = lockmod.load_lock()["artifact_mode"]
    commands = json.loads(Path("/run/is542/commands.json").read_text())
    token = Path("/run/is542/agent-token").read_text().strip()
    pki = Path("/run/is542")
    leaf = (pki / "server.crt", pki / "server.key", pki / "ca.crt")
    trust = fc.install_nss_trust(pki / "nssdb")
    attacker = control_attacker.AttackerServer(
        leaf[0],
        leaf[1],
        https_port=mode["attacker_https_port"],
        http_port=mode["observer_http_port"],
    )
    proxy = ControlProxy()
    driver = ControlDriver(leaf, proxy, attacker)
    driver.trust = trust
    link = aa.AgentLink(rules["app_container"]["agent_port"], token)
    adapter = BaselineAdapter(
        aa.ArtifactAdapter(
            link,
            commands,
            rules,
            leaf,
            FIXTURE_VERSIONS[spec],
            front_port=artifact_entry.VICTIM_PORT,
        ),
        driver.call,
        spec,
        mode["baseline_check"],
        kill_bridge=lambda: driver.process.kill() if driver.process else None,
    )
    report = {"slot_id": slot_id, "spec": spec}
    slot = None
    try:
        passwords = generate_passwords(spec)
        result = adapter.reset(
            {f"FIXTURE_{a.upper()}_PASSWORD": v for a, v in passwords.items()}
        )
        if result.get("ok") is not True:
            raise HarnessError("bootstrap-reset", result.get("message"))
        driver.bind(adapter.start())
        adapter.stop()
        arguments = dict(
            slot_id=slot_id,
            spec=spec,
            evidence_root=evidence_root,
            adapter=adapter,
            driver=driver,
            attacker=attacker,
            source_root=Path("/run/is542/source"),
            artifact_id=slot_id,
            controls=controls,
            ledger_module=LEDGER_LINK,
        )
        if supplemental:
            slot = control_supplemental.SupplementalSlot(
                out_dir=out_dir,
                leads=control_supplemental.read_leads(slot_dir, zap_run_id),
                zap_run_id=zap_run_id,
                **arguments,
            )
        else:
            slot = control_harness.Slot(**arguments)
        adapter.attach(slot)
        try:
            report = slot.run()
        except control_gate.GateRefused as error:
            slot = None
            report = {
                "slot_id": slot_id,
                "gate": "refuse",
                "reason": error.reason,
                "detail": error.detail,
            }
    except Exception as error:
        report["harness_error"] = {
            "code": getattr(error, "code", type(error).__name__),
            "detail": str(getattr(error, "detail", "") or "")[:300],
        }
    try:
        upstream = set(proxy.upstream_ports)
        connections = attacker.take("connections")
        for row in connections:
            row["via_browser_proxy"] = row["peer_port"] in upstream
        observation = out_dir / "control" / "L2-observation"
        _record_jsonl(observation / "attacker-connections.jsonl", connections)
        app_egress = []
        for line in adapter.egress_lines:
            try:
                item = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if aa.valid_observation(item):
                app_egress.append({k: item.get(k) for k in ("host", "port", "ts_utc")})
        _record_jsonl(observation / "app-egress.jsonl", app_egress)
        extras = {
            "versions": _artifact_versions(driver, os.environ.get("IS542_IMAGE")),
            "commit": commit,
            "container_network_canary": canary,
            "artifact_mode": {
                **{k: mode[k] for k in ("victim_origin", "attacker_origin")},
                "observer_origin": mode["observer_origin"],
                "victim_port_s3": "S3 used a free port; this run uses 8443",
                "attacker_connections": len(connections),
                "attacker_connections_not_via_proxy": sum(
                    1 for r in connections if not r["via_browser_proxy"]
                ),
                "app_egress_observed": len(app_egress),
                "adapter_starts": adapter.starts,
                "adapter_resets": adapter.resets,
            },
        }
        report.update(extras)
    finally:
        close_error = adapter.close()
        driver.close()
        proxy.close()
        attacker.close()
    if close_error is not None:
        report["teardown_error"] = {
            "code": close_error.code,
            "detail": close_error.detail,
        }
    report["artifact_entry"] = {
        "record": f"control/L1-input/{ENTRY_RECORD_NAME}",
        **expected_entry,
        "verified_at_report_end": False,
    }
    try:  # At the end of the report: exactly one entry record, unchanged.
        verify_entry_record(slot_dir, slot_id, expected_entry["record_sha256"])
        report["artifact_entry"]["verified_at_report_end"] = True
    except HarnessError as error:
        report["harness_error"] = {"code": error.code, "detail": error.detail}
    if slot is not None:
        slot.report.update({k: v for k, v in report.items() if k not in slot.report})
        slot.report["artifact_entry"] = report["artifact_entry"]
        if "harness_error" in report:
            slot.report["harness_error"] = report["harness_error"]
        slot.report.update(
            {k: report[k] for k in ("versions", "commit") if k in report}
        )
        report = slot.finish()
    print(json.dumps(report, ensure_ascii=True, default=str))
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--in-container"]:
        if not Path("/.dockerenv").exists():
            print(DENIED, file=sys.stderr)
            return 2
        return container_main(argv[1:])
    if argv[:1] == ["--in-container-artifact"]:
        if not Path("/.dockerenv").exists():
            print(DENIED, file=sys.stderr)
            return 2
        return container_artifact_main(argv[1:])
    if argv[:1] == ["--in-container-supplemental"]:
        if not Path("/.dockerenv").exists():
            print(DENIED, file=sys.stderr)
            return 2
        return container_artifact_main(argv[1:], supplemental=True)
    if argv[:1] == ["--artifact-slot"]:
        return artifact_main(argv)
    if argv[:1] == ["--supplemental-slot"]:
        return supplemental_main(argv)
    if argv[:1] != ["--fixture-only"] or len(argv) != 3 or argv[1] != "--runs":
        print(DENIED, file=sys.stderr)
        return 2
    pki = os.environ.get("IS542_PKI_DIR", str(ROOT / ".local/testbed/pki"))
    try:
        reports = run_in_container(json.loads(argv[2]), pki)
    except HarnessError as error:
        print(
            json.dumps(
                {
                    "verdict": "HARNESS_ERROR",
                    "reason": error.code,
                    "detail": error.detail,
                }
            ),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(reports, indent=2, ensure_ascii=False, default=str))
    return 0


def artifact_main(argv):
    """``--artifact-slot ID --evidence-root DIR [--controls JSON]`` (host)."""
    shape = (
        len(argv) in (4, 6)
        and argv[0] == "--artifact-slot"
        and argv[2] == "--evidence-root"
        and (len(argv) == 4 or argv[4] == "--controls")
    )
    if not shape or not argv[1].startswith(GENERATED_PREFIXES):
        print(DENIED, file=sys.stderr)
        return 2
    try:
        controls = json.loads(argv[5]) if len(argv) == 6 else None
        run = run_artifact_slot(argv[1], argv[3], controls)
    except (HarnessError, ValueError) as error:
        print(
            json.dumps(
                {
                    "verdict": "HARNESS_ERROR",
                    "reason": getattr(error, "code", type(error).__name__),
                    "detail": getattr(error, "detail", str(error)),
                }
            ),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(run, indent=2, ensure_ascii=False, default=str))
    return 3 if run["harness_error"] or run["refusal"] else 0


def supplemental_main(argv):
    """``--supplemental-slot ID --evidence-root DIR`` (host): the
    supplementary reproduction of the slot's ZAP leads (slot order B7)."""
    from scripts import control_supplemental

    if (
        len(argv) != 4
        or argv[2] != "--evidence-root"
        or not argv[1].startswith(GENERATED_PREFIXES)
    ):
        print(DENIED, file=sys.stderr)
        return 2
    try:
        run = control_supplemental.run_supplemental_slot(argv[1], argv[3])
    except HarnessError as error:
        print(
            json.dumps(
                {
                    "verdict": "HARNESS_ERROR",
                    "reason": error.code,
                    "detail": error.detail,
                }
            ),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(run, indent=2, ensure_ascii=False, default=str))
    return 3 if run["harness_error"] or run["refusal"] else 0


if __name__ == "__main__":
    raise SystemExit(main())


_ = threading  # imported for type parity with Issue #8 runner
