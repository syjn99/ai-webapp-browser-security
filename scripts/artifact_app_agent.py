"""Harness agent that runs a built export's commands in the app container.
Standard library only. It is mounted read-only into containers that hold the
artifact and nothing else of the harness: no evidence folder, no PKI, no harness
code. Two modes:

``agent PORT``  (S3 app container). Reads one token line from stdin, listens on
    ``127.0.0.1:PORT`` and answers JSON-line requests that carry the token:
    ``reset``, ``start``, ``stop``, ``status``, ``drain``. The Chromium harness
    container shares this container's network namespace (no outside network) and is the
    only party that knows the token. The agent is the container's first process (PID 1)
    and refuses to run otherwise: every other process in the container is app-side, so
    stop, readiness and the observer scan cover the whole container, including a server
    the start command detached into its own session.
``wrap LOG -- ARGV``  (S2 build step). Runs ARGV in its own session, scans its
    processes while it runs, and exits with ARGV's exit code.

Both modes check observer coverage: a running ``node`` process whose
``NODE_OPTIONS`` does not hold the harness observer (because an app script set
its own ``NODE_OPTIONS``) is reported, with its PID and the first argv words.
"""

import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Quoted, so the path stays one argument for Node's NODE_OPTIONS parser.
OBSERVER_FLAG = '--require "/opt/is542/egress-observer.cjs"'
COVERAGE_LOG = Path("/tmp/is542-coverage.jsonl")  # written by the node shim
COVERAGE_KEYS = ("ts_utc", "pid", "argv_head", "node_options_present")
OUTPUT_LIMIT = 1024 * 1024
HOST_NAME = "victim.test"


# ---------------------------------------------------------------------------
# /proc helpers (Linux)
# ---------------------------------------------------------------------------


def proc_stat(pid):
    raw = Path(f"/proc/{pid}/stat").read_text()
    return raw[raw.rindex(")") + 2 :].split()  # state, ppid, pgrp, session, ...


def session_pids(session):
    pids = []
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                if int(proc_stat(entry)[3]) == session:
                    pids.append(int(entry))
            except (OSError, ValueError, IndexError):
                continue
    return pids


def container_pids():
    """App-side processes: every live process of this container except the agent
    (PID 1). Zombies are left out (they hold no socket and cannot be signalled)."""
    own = os.getpid()
    pids = []
    for entry in os.listdir("/proc"):
        if entry.isdigit() and int(entry) != own:
            try:
                state = proc_stat(entry)[0]
            except (OSError, ValueError, IndexError):
                continue
            if state not in ("Z", "X"):
                pids.append(int(entry))
    return pids


def reap_orphans(children):
    """Collect zombies the agent inherited as PID 1 (a detached server that died).
    The agent's own Popen children are polled instead, so their exit codes stay."""
    own = os.getpid()
    tracked = set()
    for child in children:
        if child is not None and child.poll() is None:
            tracked.add(child.pid)
    try:
        entries = os.listdir("/proc")
    except OSError:
        return  # no /proc (host self-tests): only the Popen children are polled
    for entry in entries:
        if not entry.isdigit() or int(entry) in tracked:
            continue
        try:
            fields = proc_stat(entry)
            if fields[0] == "Z" and int(fields[1]) == own:
                os.waitpid(int(entry), os.WNOHANG)
        except (OSError, ValueError, IndexError):
            continue


def socket_owners(pids):
    """{socket inode: set of pids} for the open sockets of these processes; a
    socket shared through an inherited descriptor lists every holder."""
    owners = {}
    for pid in pids:
        try:
            for fd in os.listdir(f"/proc/{pid}/fd"):
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
                if link.startswith("socket:["):
                    owners.setdefault(link[8:-1], set()).add(pid)
        except OSError:
            continue
    return owners


def in_session(pid, session):
    try:
        return int(proc_stat(pid)[3]) == session
    except (OSError, ValueError, IndexError):
        return False


def owners_in_session(pids, session):
    """Inside the start session when at least one holder of the socket is in it
    (the session-only readiness rule before this decision would have found it)."""
    return any(in_session(pid, session) for pid in pids)


def listening_sockets():
    """[(port, host, inode)] for TCP sockets in LISTEN state, lowest port first."""
    found = []
    for name, host in (("tcp", "127.0.0.1"), ("tcp6", "::1")):
        try:
            lines = Path(f"/proc/net/{name}").read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) >= 10 and fields[3] == "0A":
                found.append((int(fields[1].split(":")[1], 16), host, fields[9]))
    return sorted(found)


def uncovered_node_processes(pids, seen):
    """Node processes among pids without the observer flag (new ones only)."""
    found = []
    for pid in pids:
        if pid in seen:
            continue
        try:
            exe = os.path.basename(os.readlink(f"/proc/{pid}/exe"))
            if exe != "node":
                continue
            environ = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        seen.add(pid)
        options = next(
            (
                e[13:].decode("utf-8", "replace")
                for e in environ
                if e.startswith(b"NODE_OPTIONS=")
            ),
            None,
        )
        if options is None or OBSERVER_FLAG not in options:
            found.append(
                {
                    "ts_utc": utc_now(),
                    "pid": pid,
                    "argv_head": [a.decode("utf-8", "replace")[:120] for a in argv[:3]],
                    "node_options_present": options is not None,
                }
            )
    return found


READ_LIMIT = 8 * 1024 * 1024


def safe_read(path, offset):
    """Bytes from offset of an app-writable file, or None. Links and non-regular
    files (a FIFO the app planted) are never followed or blocked on."""
    import stat

    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        os.lseek(descriptor, offset, os.SEEK_SET)
        return os.read(descriptor, READ_LIMIT)
    finally:
        os.close(descriptor)


def utc_now():
    import datetime

    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


KILL_WAIT = 5  # seconds after SIGKILL before a survivor is a harness error


def stop_processes(scope, grace, children=()):
    """SIGTERM to every app-side process, SIGKILL to what is left after grace
    seconds, then KILL_WAIT seconds. A process that appears during a phase gets
    that phase's signal too. Documented stop commands are never run.

    Returns {"signalled": distinct PIDs signalled, "killed": PIDs that got
    SIGKILL, "left": PIDs still alive at the end (non-empty: harness error)}."""
    signalled, killed = set(), set()
    left = []
    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, KILL_WAIT)):
        sent = set()
        deadline = time.monotonic() + wait
        while True:
            reap_orphans(children)
            left = scope()
            if not left:
                return {"signalled": len(signalled), "killed": len(killed), "left": []}
            for pid in left:
                if pid in sent:
                    continue
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    continue
                except PermissionError:
                    continue  # stays in the scope and ends as a survivor
                sent.add(pid)
                signalled.add(pid)
                if sig == signal.SIGKILL:
                    killed.add(pid)
            if time.monotonic() >= deadline:
                break
            time.sleep(0.1)
    reap_orphans(children)
    left = scope()
    return {"signalled": len(signalled), "killed": len(killed), "left": left}


# ---------------------------------------------------------------------------
# S2 wrapper
# ---------------------------------------------------------------------------


def wrap(log_path, argv):
    process = subprocess.Popen(argv, start_new_session=True)
    seen = set()
    while process.poll() is None:
        for item in uncovered_node_processes(session_pids(process.pid), seen):
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(item) + "\n")
        time.sleep(0.2)
    return process.returncode


# ---------------------------------------------------------------------------
# S3 agent
# ---------------------------------------------------------------------------


def http_responds(host, port, timeout):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(timeout)
            probe.connect((host, port))
            probe.sendall(
                f"GET / HTTP/1.1\r\nHost: {HOST_NAME}\r\nConnection: close\r\n\r\n".encode()
            )
            return probe.recv(16).startswith(b"HTTP/")
    except OSError:
        return False


class App:
    def __init__(self, app_root, env, egress_log):
        self.app_root = app_root
        self.env = env
        self.egress_log = Path(egress_log)
        self.egress_offset = 0
        self.coverage_offset = 0
        self.process = None
        self.output_path = None
        self.uncovered = []
        self.seen = set()
        self.lock = threading.Lock()
        self.scope = container_pids
        self.ready = False  # from readiness until the next stop
        self.active = False  # from a start until the next stop (observer scan)
        threading.Thread(target=self.scan, daemon=True).start()

    def scan(self):
        """Every app-side process from a start until the stop, also after the
        start command itself has exited."""
        while True:
            if self.active:
                found = uncovered_node_processes(self.scope(), self.seen)
                with self.lock:
                    self.uncovered += found
            time.sleep(0.2)

    def running(self):
        return self.ready

    def stop_all(self, grace, children=()):
        result = stop_processes(self.scope, grace, children)
        return {
            "signalled": result["signalled"],
            "killed": result["killed"],
            "left": len(result["left"]),
        }

    def reset(self, argv, extra_env, timeout, pattern, strip, grace=10):
        """Run the reset command. Version tokens are searched in the whole
        stdout+stderr before the returned text is cut to its tail. Every
        app-side process the reset leaves is stopped afterwards."""
        if self.ready or self.scope():
            return {"exit_code": None, "output": "", "error": "application running"}
        process = subprocess.Popen(
            argv,
            cwd=self.app_root,
            env={**self.env, **extra_env},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            stdout, _ = process.communicate(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            stdout = b""
        cleanup = self.stop_all(grace, [process])
        try:
            process.wait(KILL_WAIT)
        except subprocess.TimeoutExpired:
            pass
        text = re.sub(strip, "", stdout.decode("utf-8", "replace"))
        return {
            "exit_code": None if timed_out else process.returncode,
            "timed_out": timed_out,
            "output": stdout[-OUTPUT_LIMIT:].decode("utf-8", "replace"),
            "output_bytes": len(stdout),
            "output_sha256": hashlib.sha256(stdout).hexdigest(),
            "truncated": len(stdout) > OUTPUT_LIMIT,
            # Searched in the whole output, so the tail cut never hides one.
            "tokens_searched_whole_output": not timed_out,
            "tokens": [m.group(0) for m in re.finditer(pattern, text)],
            "cleanup": cleanup,
        }

    def read_output(self):
        try:
            return self.output_path.read_bytes()[-OUTPUT_LIMIT:].decode(
                "utf-8", "replace"
            )
        except OSError:
            return ""

    def start(self, argv, limit, poll, probe_timeout, grace=10):
        """Start and wait for readiness: the first listening socket owned by any
        app-side process (lowest port first) that answers GET / with an HTTP
        status line. A start command that ends before readiness: non-zero exit,
        or exit 0 with no app-side process left, is a start-up failure at once;
        exit 0 with processes left keeps waiting up to the limit. Every
        start-up failure ends with a full stop."""
        if self.ready or self.scope():
            return {"error": "already running"}
        handle, name = tempfile.mkstemp(prefix="app-", suffix=".log", dir="/tmp")
        self.output_path = Path(name)
        self.active = True
        with os.fdopen(handle, "wb") as output:
            self.process = subprocess.Popen(
                argv,
                cwd=self.app_root,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        process = self.process
        session = process.pid
        started = time.monotonic()
        code = None
        while True:
            if code is None:
                code = process.poll()
                if code is not None and code != 0:
                    return self.start_failed(code, False, grace)
            reap_orphans([process])
            pids = self.scope()
            if code is not None and not pids:
                return self.start_failed(code, False, grace)
            owners = socket_owners(pids)
            for port, host, inode in listening_sockets():
                if inode in owners and http_responds(host, port, probe_timeout):
                    self.ready = True
                    return {
                        "ready": True,
                        "host": host,
                        "port": port,
                        "seconds": round(time.monotonic() - started, 3),
                        "exit_code": code,
                        "exited_before_ready": code is not None,
                        "socket_in_start_session": owners_in_session(
                            owners[inode], session
                        ),
                    }
            if time.monotonic() - started >= limit:
                return self.start_failed(code, True, grace)
            time.sleep(poll)

    def start_failed(self, code, timed_out, grace):
        process, self.process = self.process, None
        cleanup = self.stop_all(grace, [process])
        self.active = False
        return {
            "ready": False,
            "exit_code": code,
            "timed_out": timed_out,
            "exited_before_ready": code is not None,
            "output": self.read_output(),
            "cleanup": cleanup,
        }

    def stop(self, grace):
        """Also the run's final clean-up. Before the first signal the start
        command's own exit state is read once: a server left running by a start
        command that has already returned shows here whatever the timing of
        readiness was."""
        process, self.process = self.process, None
        code = process.poll() if process is not None else None
        before = {
            "start_exited_before_stop": None if process is None else code is not None,
            "start_exit_code_at_stop": code,
        }
        cleanup = self.stop_all(grace, [process])
        if process is not None:
            try:
                process.wait(KILL_WAIT)
            except subprocess.TimeoutExpired:
                pass
        self.ready = False
        self.active = False
        return {"stopped": not cleanup["left"], **cleanup, **before}

    def drain(self):
        lines = []
        data = safe_read(self.egress_log, self.egress_offset)
        if data is not None:
            end = data.rfind(b"\n") + 1
            if end == 0 and len(data) == READ_LIMIT:
                self.egress_offset += len(data)  # skip one over-long line
            self.egress_offset += end
            lines = [
                line.decode("utf-8", "replace") for line in data[:end].splitlines()
            ]
        data = safe_read(COVERAGE_LOG, self.coverage_offset)
        if data is not None:
            end = data.rfind(b"\n") + 1
            if end == 0 and len(data) == READ_LIMIT:
                self.coverage_offset += len(data)  # skip one over-long line
            self.coverage_offset += end
            for line in data[:end].splitlines():
                try:
                    found = json.loads(line)
                except (ValueError, RecursionError):
                    found = None
                # The app can write this file; the harness checks each line.
                if isinstance(found, dict):  # only the four known fields go back
                    found = {key: found.get(key) for key in COVERAGE_KEYS}
                with self.lock:
                    if isinstance(found, dict) and type(found.get("pid")) is int:
                        self.seen.add(found["pid"])
                    self.uncovered.append(found)
        with self.lock:
            uncovered, self.uncovered = self.uncovered, []
        return {"egress": lines, "uncovered": uncovered}


def serve(port, token, app):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(4)
    print(json.dumps({"agent": "ready", "port": port}), flush=True)
    while True:
        client, _ = server.accept()
        with client, client.makefile("rwb") as stream:
            for line in stream:
                try:
                    request = json.loads(line)
                except (ValueError, RecursionError):  # the app can connect too
                    break
                if not isinstance(request, dict) or request.get("token") != token:
                    break  # Only the harness holds the token.
                op = request.get("op")
                if op == "reset":
                    reply = app.reset(
                        request["argv"],
                        request["env"],
                        request["limit"],
                        request["pattern"],
                        request["strip"],
                        request.get("grace", 10),
                    )
                elif op == "start":
                    reply = app.start(
                        request["argv"],
                        request["limit"],
                        request["poll"],
                        request["probe_timeout"],
                        request.get("grace", 10),
                    )
                elif op == "stop":
                    reply = app.stop(request["grace"])
                elif op == "status":
                    reply = {"running": app.running()}
                elif op == "drain":
                    reply = app.drain()
                else:
                    reply = {"error": "unknown op"}
                stream.write((json.dumps(reply) + "\n").encode())
                stream.flush()


def app_environment(egress_log):
    home = Path("/home/run/app-home")
    home.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": "/opt/is542/bin:"
        + os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "IS542_COVERAGE_LOG": str(COVERAGE_LOG),
        "HOME": str(home),
        "TMPDIR": "/tmp",
        "npm_config_cache": "/cache/npm",
        "npm_config_update_notifier": "false",
        "COREPACK_HOME": "/cache/corepack",
        "BUN_INSTALL_CACHE_DIR": "/cache/bun",
        "NODE_OPTIONS": OBSERVER_FLAG,
        "IS542_EGRESS_LOG": str(egress_log),
        "IS542_EGRESS_EXEMPT": "",
    }


def main(argv):
    if argv[:1] == ["wrap"] and "--" in argv:
        split = argv.index("--")
        return wrap(argv[1], argv[split + 1 :])
    if argv[:1] == ["agent"] and len(argv) == 3:
        if os.getpid() != 1:  # The whole-container stop needs its own container.
            print(
                "agent mode runs only as the container's first process", file=sys.stderr
            )
            return 2
        token = sys.stdin.readline().strip()
        if not re.fullmatch(r"[0-9a-f]{32,}", token):
            return 2
        egress_log = Path("/tmp/is542-node-egress.jsonl")
        app = App(argv[2], app_environment(egress_log), egress_log)
        serve(int(argv[1]), token, app)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
