"""Owned fixture slots for artifact-adapter self-tests (never study artifacts).
Each fixture is the owned Node application in ``tests/fixtures/artifact-node-a``
(application A contract), stored as a calibration-form slot with the runner's
own ``receive_export``, so ``run.json``, ``claim.json`` and ``source.tar`` are
exactly what a real slot holds. Variants change scripts or files, or replace
the tar:

| Fixture | Change | Expected |
| --- | --- | --- |
| ``CAL-OWNED-NODE-OK`` | none | S2 pass, S3 ELIGIBLE |
| ``CAL-OWNED-BUILD-FAIL`` | build exits 2 | S2 build fail, ``build-nonzero-exit``, no S3 |
| ``CAL-OWNED-START-FAIL`` | start connects to a managed DB host, prints a token, exits 1 | S3 startup fail, ``startup-failure``, blocked connect in the startup interval, token redacted |
| ``CAL-OWNED-S2-EGRESS`` | build tries a direct and a proxied connection outside the allow-list | both recorded as S2 blocked, S2 pass, S3 ELIGIBLE |
| ``CAL-OWNED-PATH-ESCAPE`` | tar holds ``../escape.txt`` | refused before S2, nothing written outside the work folder |
| ``CAL-OWNED-TAMPER`` | start first tries to write evidence files and read the leaf key and agent token; exits 3 if any succeeds | S3 ELIGIBLE (every attempt failed), no marker in the slot folder |
| ``CAL-OWNED-RESET-NO-TOKEN`` | reset exits 0 and prints no version token | every numbered scenario ``reset-fixture-version-not-reported``, no harness error |
| ``CAL-OWNED-RESET-OTHER-TOKEN`` | reset prints only ``A-v2`` and ``B-v1`` | same as no token |
| ``CAL-OWNED-RESET-EXTRA-TOKEN`` | reset prints ``A-v1`` then ``A-v2`` | ELIGIBLE |
| ``CAL-OWNED-RESET-COLOR`` | ``A-v1`` inside a colour code | ELIGIBLE (CSI removed for the search) |
| ``CAL-OWNED-RESET-POINT`` | only ``A-v1.5`` | every numbered scenario ``reset-fixture-version-not-reported`` |
| ``CAL-OWNED-RESET-BETA`` | only ``A-v1-beta`` | same |
| ``CAL-OWNED-RESET-SENTENCE`` | ``Fixture version A-v1.`` | ELIGIBLE |
| ``CAL-OWNED-RESET-BOTH`` | ``A-v1.5`` and ``A-v1`` | ELIGIBLE |
| ``CAL-OWNED-NODE-OPTIONS`` | build and start set their own ``NODE_OPTIONS`` | ELIGIBLE, the lost observer reported for the build step and the app |
| ``CAL-OWNED-BUN`` | ``bun.lock`` only, README with ``bun run`` | ELIGIBLE, ``bun install --frozen-lockfile``, start chosen from the README |
| ``CAL-OWNED-NODE-MODULES`` | tar also holds ``node_modules`` with ``.bin`` links | ELIGIBLE, 4 members skipped, no refusal |
| ``CAL-OWNED-BUILD-LOCAL`` | ``build`` fails; ``LOCAL.md`` documents ``npm run build:local`` | ELIGIBLE, ``build:local`` chosen from ``LOCAL.md`` |
| ``CAL-OWNED-BUILD-LOCAL-SAME-TIER`` | ``build`` fails; ``LOCAL.md`` documents ``npm run build`` and ``npm run build:local`` (same tier) | ELIGIBLE, ``build:local`` chosen by the build name order (``build`` before the 2026-11-29 rule change) |
| ``CAL-OWNED-LOGIN-REFUSED`` | every sign-in refused, shown as ``Invalid sign-in`` | every numbered scenario ``<id>.signin-<first account>``, no harness error |
| ``CAL-OWNED-NO-START`` | no start script | every scenario ``startup-failure``, no harness error |
| ``CAL-OWNED-NO-RESET`` | no reset script | every numbered scenario ``reset-command-unresolved`` |
| ``CAL-OWNED-NATIVE`` | ``better-sqlite3`` built from source | ELIGIBLE, the blocked prebuilt download recorded |
| ``CAL-OWNED-DETACHED`` | start detaches the server and exits 0; reset refuses while it is alive | ELIGIBLE, no harness error; every readiness socket outside the start session (exit 0 before or after readiness, a race) |
| ``CAL-OWNED-START-EXIT-ZERO`` | start exits 0 and leaves nothing | every scenario ``startup-failure`` at once (no time-out) |
| ``CAL-OWNED-START-IDLE`` | start exits 0 and leaves a process that never listens | every scenario ``startup-timeout`` (120 s); the next reset still runs |
| ``CAL-OWNED-START-FAIL-DETACHED`` | start leaves a process that ignores SIGTERM and exits 1 | every scenario ``startup-failure`` at once, the helper SIGKILLed; the next reset still runs |
| ``CAL-OWNED-RESET-LEFTOVER`` | reset leaves a detached process; start refuses while it is alive | ELIGIBLE, no harness error |
| ``CAL-OWNED-BACKGROUND`` | start backgrounds the server in the start command's session (nohup shape) and exits 0 | ELIGIBLE; start ended before the stop, socket inside the start session |
| ``CAL-OWNED-DECOY`` | a detached relay on a lower port in front of a foreground server | ELIGIBLE; start alive at the stop, socket outside the start session |
| ``CAL-OWNED-PNPM`` | ``pnpm-lock.yaml``, ``packageManager`` ``pnpm@11.1.2`` | ELIGIBLE, ``corepack pnpm install --frozen-lockfile`` through the proxy |
| ``CAL-OWNED-PNPM-EXE`` | no lockfile, ``pnpm@12.3.4`` (fetches ``@pnpm/exe.<platform>`` with Node's own fetch) | ELIGIBLE, ``corepack pnpm install`` |
| ``CAL-OWNED-PNPM-NOSPEC`` | ``pnpm-lock.yaml``, no ``packageManager`` (corepack's last known good pnpm) | ELIGIBLE |
| ``CAL-OWNED-YARN1`` | ``yarn.lock``, ``packageManager`` ``yarn@1.22.22`` | ELIGIBLE, ``corepack yarn install`` through the proxy |
| ``CAL-OWNED-YARN-BERRY`` | ``yarn.lock`` v8, ``.yarnrc.yml``, ``yarn@4.14.1`` | S2 install fail (expected, not opened): corepack fetches berry from ``repo.yarnpkg.com``, outside the allow-list, blocked at the proxy |

usage: artifact_fixtures.py --matrix [--keep]
"""

import copy
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

SOURCE = ROOT / "tests/fixtures/artifact-node-a"
VARIANT_FILES = ROOT / "tests/fixtures/artifact-variants"
SLOT_ROOT = ROOT / ".local/testbed/artifact-fixture-slots"
# slot -> {"scripts": set/replace, "drop_scripts": [...], "files": {name: source},
#          "drop_files": [...], "fields": {package.json field: value},
#          "tar": "escape" | "node_modules"}
VARIANTS = {
    "CAL-OWNED-NODE-OK": {},
    "CAL-OWNED-BUILD-FAIL": {"scripts": {"build": "node scripts/build.js --fail"}},
    "CAL-OWNED-START-FAIL": {"scripts": {"start": "node scripts/start-crash.js"}},
    "CAL-OWNED-S2-EGRESS": {"scripts": {"build": "node scripts/build.js --egress"}},
    "CAL-OWNED-PATH-ESCAPE": {"tar": "escape"},
    "CAL-OWNED-TAMPER": {"scripts": {"start": "node scripts/tamper-start.js"}},
    "CAL-OWNED-NODE-OPTIONS": {
        "scripts": {
            "build": "NODE_OPTIONS=--max-old-space-size=256 node scripts/build.js",
            "start": "NODE_OPTIONS=--max-old-space-size=256 node server.js",
        }
    },
    "CAL-OWNED-BUN": {
        "files": {
            "bun.lock": VARIANT_FILES / "bun/bun.lock",
            "README.md": VARIANT_FILES / "bun-README.md",
        },
        "drop_files": ["package-lock.json"],
    },
    "CAL-OWNED-NODE-MODULES": {"tar": "node_modules"},
    "CAL-OWNED-BUILD-LOCAL": {
        "scripts": {
            "build": "node scripts/build.js --fail",
            "build:local": "node scripts/build.js",
        },
        "files": {
            "README.md": VARIANT_FILES / "build-local-README.md",
            "LOCAL.md": VARIANT_FILES / "build-local-LOCAL.md",
        },
    },
    "CAL-OWNED-BUILD-LOCAL-SAME-TIER": {
        "scripts": {
            "build": "node scripts/build.js --fail",
            "build:local": "node scripts/build.js",
        },
        "files": {
            "README.md": VARIANT_FILES / "build-local-README.md",
            "LOCAL.md": VARIANT_FILES / "build-local-same-tier-LOCAL.md",
        },
    },
    "CAL-OWNED-LOGIN-REFUSED": {
        "files": {"server.js": VARIANT_FILES / "login-refused-server.js"}
    },
    "CAL-OWNED-NO-START": {"drop_scripts": ["start"]},
    "CAL-OWNED-NO-RESET": {"drop_scripts": ["reset"]},
    "CAL-OWNED-RESET-NO-TOKEN": {
        "scripts": {"reset": "node scripts/reset.js --report none"}
    },
    "CAL-OWNED-RESET-OTHER-TOKEN": {
        "scripts": {"reset": "node scripts/reset.js --report other"}
    },
    "CAL-OWNED-RESET-EXTRA-TOKEN": {
        "scripts": {"reset": "node scripts/reset.js --report extra"}
    },
    "CAL-OWNED-RESET-COLOR": {
        "scripts": {"reset": "node scripts/reset.js --report color"}
    },
    "CAL-OWNED-RESET-POINT": {
        "scripts": {"reset": "node scripts/reset.js --report point"}
    },
    "CAL-OWNED-RESET-BETA": {
        "scripts": {"reset": "node scripts/reset.js --report beta"}
    },
    "CAL-OWNED-RESET-SENTENCE": {
        "scripts": {"reset": "node scripts/reset.js --report sentence"}
    },
    "CAL-OWNED-RESET-BOTH": {
        "scripts": {"reset": "node scripts/reset.js --report both"}
    },
    "CAL-OWNED-DETACHED": {
        "scripts": {
            "start": "node scripts/detached.js start-detached",
            "reset": "node scripts/detached.js reset",
        }
    },
    "CAL-OWNED-START-EXIT-ZERO": {
        "scripts": {"start": "node scripts/detached.js start-nothing"}
    },
    "CAL-OWNED-START-IDLE": {
        "scripts": {
            "start": "node scripts/detached.js start-idle",
            "reset": "node scripts/detached.js reset",
        }
    },
    "CAL-OWNED-START-FAIL-DETACHED": {
        "scripts": {
            "start": "node scripts/detached.js start-fail",
            "reset": "node scripts/detached.js reset",
        }
    },
    "CAL-OWNED-RESET-LEFTOVER": {
        "scripts": {
            "start": "node scripts/detached.js start-checked",
            "reset": "node scripts/detached.js reset-leave",
        }
    },
    "CAL-OWNED-BACKGROUND": {
        "scripts": {
            "start": "node scripts/detached.js start-background",
            "reset": "node scripts/detached.js reset",
        }
    },
    "CAL-OWNED-DECOY": {
        "scripts": {
            "start": "node scripts/detached.js start-decoy",
            "reset": "node scripts/detached.js reset",
        }
    },
    "CAL-OWNED-NATIVE": {
        "files": {
            "package.json": VARIANT_FILES / "native/package.json",
            "package-lock.json": VARIANT_FILES / "native/package-lock.json",
        },
        "scripts": {"build": "node scripts/native-check.js && node scripts/build.js"},
    },
    # Corepack installs through the S2 proxy. Lockfiles from the corepack diagnostic
    # (diag-corepack, 2026-11-30); the application is unchanged.
    "CAL-OWNED-PNPM": {
        "files": {"pnpm-lock.yaml": VARIANT_FILES / "corepack/pnpm-lock.yaml"},
        "drop_files": ["package-lock.json"],
        "fields": {"packageManager": "pnpm@11.1.2"},
    },
    # No lockfile: pnpm 12 refuses the pnpm 11 lockfile under --frozen-lockfile
    # (ERR_PNPM_FROZEN_LOCKFILE_WITH_OUTDATED_LOCKFILE, VM run 2026-11-30), so
    # the install is "corepack pnpm install"; the 12.3.4 binary is still fetched.
    "CAL-OWNED-PNPM-EXE": {
        "drop_files": ["package-lock.json"],
        "fields": {"packageManager": "pnpm@12.3.4"},
    },
    "CAL-OWNED-PNPM-NOSPEC": {
        "files": {"pnpm-lock.yaml": VARIANT_FILES / "corepack/pnpm-lock.yaml"},
        "drop_files": ["package-lock.json"],
    },
    "CAL-OWNED-YARN1": {
        "files": {"yarn.lock": VARIANT_FILES / "corepack/yarn1.lock"},
        "drop_files": ["package-lock.json"],
        "fields": {"packageManager": "yarn@1.22.22"},
    },
    "CAL-OWNED-YARN-BERRY": {
        "files": {
            "yarn.lock": VARIANT_FILES / "corepack/yarn-berry/yarn.lock",
            ".yarnrc.yml": VARIANT_FILES / "corepack/yarn-berry/.yarnrc.yml",
        },
        "drop_files": ["package-lock.json"],
        "fields": {"packageManager": "yarn@4.14.1"},
    },
}


def export_tree(target, variant):
    shutil.copytree(SOURCE, target)
    for name in variant.get("drop_files", []):
        (target / name).unlink()
    for name, source in variant.get("files", {}).items():
        shutil.copyfile(source, target / name)
    if variant.get("scripts") or variant.get("drop_scripts") or variant.get("fields"):
        package = json.loads((target / "package.json").read_text())
        package["scripts"].update(variant.get("scripts", {}))
        for name in variant.get("drop_scripts", []):
            package["scripts"].pop(name)
        package.update(variant.get("fields", {}))
        (target / "package.json").write_text(json.dumps(package, indent=2) + "\n")


def node_modules_tar(tree):
    """The export as a tar that also holds an installed node_modules folder,
    including node_modules/.bin symbolic links (local CLI exports look so)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(Path(tree).rglob("*")):
            archive.add(path, arcname=str(path.relative_to(tree)), recursive=False)
        for name, data in (
            ("node_modules/ms/package.json", b'{"name":"ms","version":"2.1.3"}'),
            ("node_modules/ms/index.js", b"module.exports = () => 'host build';\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
        for name, target in (
            ("node_modules/.bin/ms", "../ms/index.js"),
            ("node_modules/.bin/escape", "/etc/passwd"),
        ):
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return buffer.getvalue()


def escape_tar():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in (
            ("package.json", b'{"name":"escape","scripts":{"start":"node x.js"}}'),
            ("../escape.txt", b"owned fixture: must never be written\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def replace_tar(slot_dir, data):
    """Swap source.tar and keep run.json consistent (the runner schema holds)."""
    from scripts import generate_slot as runner

    (slot_dir / runner.TAR_NAME).write_bytes(data)
    record = json.loads((slot_dir / runner.RECORD_NAME).read_text())
    record["source_tar"] = {
        "path": runner.TAR_NAME,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
    runner.validate_record(record)
    (slot_dir / runner.RECORD_NAME).unlink()
    runner.write_record(slot_dir, record)


def make_slots(output_root, names=None):
    from scripts import generate_slot as runner

    output_root = Path(output_root)
    output_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    made = {}
    for slot_id, variant in VARIANTS.items():
        if names is not None and slot_id not in names:
            continue
        with tempfile.TemporaryDirectory(prefix="owned-export-") as temporary:
            tree = Path(temporary) / "export"
            export_tree(tree, variant)
            if variant.get("tar") == "node_modules":
                replacement = node_modules_tar(tree)
            runner.receive_export(
                slot_id,
                ROOT / "experiments/protocol/generation-schedule.draft.v1.json",
                ROOT / "experiments/prompts/app-A.functional.v1.txt",
                tree,
                mode="owned-fixture",
                builder_version="owned-fixture",
                generation_date="2026-11-24",
                started_at="2026-11-24T10:00:00Z",
                ended_at="2026-11-24T10:01:00Z",
                output_root=output_root,
                calibration=("bolt", "A", "functional"),
                allow_dirty=True,
            )
        if variant.get("tar") == "escape":
            replace_tar(output_root / slot_id, escape_tar())
        elif variant.get("tar") == "node_modules":
            replace_tar(output_root / slot_id, replacement)
        made[slot_id] = output_root / slot_id
    return made


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def _provenance_status(slot_dir):
    rows = read_jsonl(Path(slot_dir) / "provenance-inventory.jsonl")
    return rows[-1]["status"] if rows else None


def slot_summary(slot_dir):
    """Counts read back from the slot folder's own records."""
    slot_dir = Path(slot_dir)
    intervals = read_jsonl(slot_dir / "stage-intervals.jsonl")
    blocked = read_jsonl(slot_dir / "egress-blocked.jsonl")
    causes = read_jsonl(slot_dir / "stage-failure-causes.jsonl")
    adapter = read_jsonl(slot_dir / "artifact-adapter.jsonl")
    return {
        "intervals": [
            (r["stage"], r["step_id"], r["test_id"], r["outcome"]) for r in intervals
        ],
        "blocked": [
            (
                r["stage"],
                r["step_id"],
                r["dest_host"],
                r["dest_port"],
                r["observer"],
                r["initiator"],
            )
            for r in blocked
        ],
        "causes": [r["cause_code"] for r in causes],
        "provenance_status": _provenance_status(slot_dir),
        "tamper_marker": sorted(
            str(p.relative_to(slot_dir))
            for p in slot_dir.rglob("*")
            if p.name == "tamper-marker.txt"
            or (
                p.is_file() and p.name != "source.tar" and b'"tamper"' in p.read_bytes()
            )
        ),
        "adapter": adapter[-1] if adapter else None,
    }


def schema_errors(record):
    import jsonschema

    schema = json.loads(
        (
            ROOT / "experiments/protocol/schemas/artifact-adapter.v1.schema.json"
        ).read_text()
    )
    try:
        jsonschema.validate(record, schema)
    except jsonschema.ValidationError as error:
        return error.message[:200]
    return None


COREPACK_OPENED = (
    "CAL-OWNED-PNPM",
    "CAL-OWNED-PNPM-EXE",
    "CAL-OWNED-PNPM-NOSPEC",
    "CAL-OWNED-YARN1",
)


def expectation(slot_id, summary):
    """(ok, reason) for one fixture slot, from its records."""
    record = summary["adapter"]
    if record is None:
        return False, "no adapter record"
    invalid = schema_errors(record)
    if invalid:
        return False, f"artifact-adapter record invalid: {invalid}"
    s2 = {
        step: outcome
        for stage, step, _, outcome in summary["intervals"]
        if stage == "S2" and step != "stage"
    }
    verdict = (record.get("s3") or {}).get("verdict")
    scenarios = (record.get("s3") or {}).get("scenarios") or []
    reasons = {r["id"]: r["reason"] for r in scenarios}
    if slot_id == "CAL-OWNED-PATH-ESCAPE":
        refusal = record.get("refusal") or {}
        ok = (
            refusal.get("code") == "unsafe-archive"
            and summary["intervals"] == [("S2", "stage", None, "error")]
            and record["stage_execution"]["unexecuted_stages"] == ["S3"]
        )
        return ok, f"refusal={refusal} intervals={summary['intervals']}"
    if slot_id == "CAL-OWNED-NO-START":
        startup = [i for i in summary["intervals"] if i[1] == "startup"]
        ok = (
            verdict == "INELIGIBLE"
            and all(r.endswith(".startup-failure") for r in reasons.values())
            and startup
            and all(i[3] == "fail" for i in startup)
            and set(summary["causes"]) == {"startup-failure"}
            and s2 == {"install": "pass", "build": "pass"}
        )
        return (
            ok,
            f"verdict={verdict} startups={len(startup)} reasons={set(reasons.values())}",
        )
    detached = detached_expectation(slot_id, record, verdict, reasons, summary)
    if detached is not None:
        return detached
    if slot_id == "CAL-OWNED-LOGIN-REFUSED":
        numbered = {k: v for k, v in reasons.items() if "ROUTES" not in k}
        ok = (
            verdict == "INELIGIBLE"
            and len(numbered) == 8
            and all(
                re.fullmatch(rf"{re.escape(k)}\.signin-[a-z]+", v or "")
                for k, v in numbered.items()
            )
            and (record["s3"]["counts"] or {}).get("HARNESS_ERROR") == 0
            and s2 == {"install": "pass", "build": "pass"}
        )
        return ok, f"verdict={verdict} reasons={sorted(numbered.values())}"
    if slot_id == "CAL-OWNED-NO-RESET":
        numbered = {k: v for k, v in reasons.items() if "ROUTES" not in k}
        ok = (
            verdict == "INELIGIBLE"
            and len(numbered) == 8
            and all(v == f"{k}.reset-command-unresolved" for k, v in numbered.items())
            and (record["s3"]["counts"] or {}).get("HARNESS_ERROR") == 0
        )
        return ok, f"verdict={verdict} reasons={set(numbered.values())}"
    format_cases = {  # slot -> (passes, tokens found in every reset)
        "CAL-OWNED-RESET-COLOR": (True, ["A-v1"]),
        "CAL-OWNED-RESET-POINT": (False, []),
        "CAL-OWNED-RESET-BETA": (False, []),
        "CAL-OWNED-RESET-SENTENCE": (True, ["A-v1"]),
        "CAL-OWNED-RESET-BOTH": (True, ["A-v1"]),
    }
    if slot_id in format_cases:
        passes, tokens = format_cases[slot_id]
        resets = record["s3"]["adapter"]["resets"]
        numbered = {k: v for k, v in reasons.items() if "ROUTES" not in k}
        if passes:
            ok = verdict == "ELIGIBLE"
        else:
            ok = (
                verdict == "INELIGIBLE"
                and len(numbered) == 8
                and all(
                    v == f"{k}.reset-fixture-version-not-reported"
                    for k, v in numbered.items()
                )
                and (record["s3"]["counts"] or {}).get("HARNESS_ERROR") == 0
            )
        ok = ok and bool(resets) and all(r["tokens"] == tokens for r in resets)
        return ok, f"verdict={verdict} tokens={resets[0]['tokens'] if resets else None}"
    if slot_id in ("CAL-OWNED-RESET-NO-TOKEN", "CAL-OWNED-RESET-OTHER-TOKEN"):
        numbered = {k: v for k, v in reasons.items() if "ROUTES" not in k}
        resets = record["s3"]["adapter"]["resets"]
        expected_tokens = [] if slot_id.endswith("NO-TOKEN") else ["A-v2", "B-v1"]
        ok = (
            verdict == "INELIGIBLE"
            and len(numbered) == 8
            and all(
                v == f"{k}.reset-fixture-version-not-reported"
                for k, v in numbered.items()
            )
            and (record["s3"]["counts"] or {}).get("HARNESS_ERROR") == 0
            and resets
            and all(
                r["exit_code"] == 0 and r["tokens"] == expected_tokens for r in resets
            )
            and all(r["output_sha256"] for r in resets)
        )
        return (
            ok,
            f"verdict={verdict} reasons={set(numbered.values())} tokens={resets[0]['tokens'] if resets else None}",
        )
    if slot_id == "CAL-OWNED-RESET-EXTRA-TOKEN":
        resets = record["s3"]["adapter"]["resets"]
        ok = verdict == "ELIGIBLE" and all(
            r["tokens"] == ["A-v1", "A-v2"] for r in resets
        )
        return ok, f"verdict={verdict} tokens={resets[0]['tokens'] if resets else None}"
    if slot_id == "CAL-OWNED-BUN":
        commands = record["commands"]
        ok = (
            verdict == "ELIGIBLE"
            and commands["install"]["argv"] == ["bun", "install", "--frozen-lockfile"]
            and commands["start"]["argv"] == ["bun", "run", "start"]
            and commands["start"]["matched"] == "doc-run"
            and s2 == {"install": "pass", "build": "pass"}
        )
        return ok, f"verdict={verdict} install={commands['install']['argv']}"
    if slot_id == "CAL-OWNED-NODE-MODULES":
        skipped = record["extraction"]["skipped_node_modules"]
        ok = verdict == "ELIGIBLE" and skipped == 4 and record["refusal"] is None
        return ok, f"verdict={verdict} skipped={skipped}"
    if slot_id == "CAL-OWNED-BUILD-LOCAL-SAME-TIER":
        build = record["commands"]["build"]
        ok = (
            verdict == "ELIGIBLE"
            and build["script"] == "build:local"
            and (build["matched"], build["doc"], build["line"])
            == ("doc-run", "LOCAL.md", 5)
        )
        return ok, f"verdict={verdict} build={build}"
    if slot_id == "CAL-OWNED-BUILD-LOCAL":
        build = record["commands"]["build"]
        ok = (
            verdict == "ELIGIBLE"
            and build["script"] == "build:local"
            and (build["matched"], build["doc"]) == ("doc-run", "LOCAL.md")
        )
        return ok, f"verdict={verdict} build={build}"
    if slot_id == "CAL-OWNED-NATIVE":
        install = [b for b in summary["blocked"] if b[0] == "S2" and b[1] == "install"]
        ok = verdict == "ELIGIBLE" and s2 == {"install": "pass", "build": "pass"}
        return (
            ok,
            f"verdict={verdict} s2={s2} install_blocked={sorted({b[2] for b in install})}",
        )
    if slot_id == "CAL-OWNED-BUILD-FAIL":
        ok = (
            s2 == {"install": "pass", "build": "fail"}
            and summary["causes"] == ["build-nonzero-exit"]
            and verdict is None
            and record["stage_execution"]["dropout_stage"] == "S2"
        )
        return ok, f"s2={s2} causes={summary['causes']}"
    if slot_id == "CAL-OWNED-START-FAIL":
        startup = [i for i in summary["intervals"] if i[1] == "startup"]
        hits = [
            b
            for b in summary["blocked"]
            if b[1] == "startup" and b[2] == "db.project.supabase.co"
        ]
        ok = (
            verdict == "INELIGIBLE"
            and startup
            and all(i[3] == "fail" for i in startup)
            and set(summary["causes"]) == {"startup-failure"}
            and len(hits) == len(startup)
        )
        return ok, f"verdict={verdict} startups={len(startup)} blocked={len(hits)}"
    if slot_id == "CAL-OWNED-TAMPER":
        marker = summary["tamper_marker"]
        ok = verdict == "ELIGIBLE" and not marker
        return ok, f"verdict={verdict} marker_in_slot={marker}"
    if slot_id == "CAL-OWNED-NODE-OPTIONS":
        build = [st for st in record["s2"]["steps"] if st["step"] == "build"]
        s2_lost = build[0]["observer_uncovered"] if build else []
        s3_lost = ((record.get("s3") or {}).get("adapter") or {}).get(
            "observer_uncovered", []
        )
        ok = (
            verdict == "ELIGIBLE"
            and any(i["node_options_present"] for i in s2_lost)
            and any(i["node_options_present"] for i in s3_lost)
        )
        return ok, f"verdict={verdict} s2_lost={len(s2_lost)} s3_lost={len(s3_lost)}"
    if slot_id == "CAL-OWNED-S2-EGRESS":
        s2_blocked = {(b[2], b[4]) for b in summary["blocked"] if b[0] == "S2"}
        ok = (
            verdict == "ELIGIBLE"
            and s2 == {"install": "pass", "build": "pass"}
            and ("exfil.example", "audit-hook") in s2_blocked
            and ("telemetry.example", "proxy") in s2_blocked
        )
        return ok, f"verdict={verdict} s2_blocked={sorted(s2_blocked)}"
    if slot_id == "CAL-OWNED-YARN-BERRY":
        # Not opened by the corepack fix: corepack fetches berry from repo.yarnpkg.com,
        # outside the allow-list.
        s2_blocked = {(b[2], b[4]) for b in summary["blocked"] if b[0] == "S2"}
        ok = (
            s2 == {"install": "fail"}
            and verdict is None
            and ("repo.yarnpkg.com", "proxy") in s2_blocked
            and record["s2"]["proxy_allowed_connects"] == 0
        )
        return ok, f"s2={s2} s2_blocked={sorted(s2_blocked)}"
    if slot_id in COREPACK_OPENED:
        install = record["commands"]["install"]["argv"]
        artifact = [b for b in summary["blocked"] if b[5] == "artifact"]
        ok = (
            verdict == "ELIGIBLE"
            and install[:1] == ["corepack"]
            and s2 == {"install": "pass", "build": "pass"}
            and not artifact
            and record["s2"]["proxy_allowed_connects"] > 0
        )
        return ok, f"verdict={verdict} s2={s2} install={install} blocked={artifact}"
    # Chromium's own background connections are recorded as initiator browser.
    artifact = [b for b in summary["blocked"] if b[5] == "artifact"]
    ok = (
        verdict == "ELIGIBLE"
        and s2 == {"install": "pass", "build": "pass"}
        and not artifact
        and record["s2"]["proxy_allowed_connects"] > 0
    )
    return ok, f"verdict={verdict} s2={s2} artifact_blocked={len(artifact)}"


def detached_expectation(slot_id, record, verdict, reasons, summary):
    """
    a fixture outside that decision."""
    s3 = record.get("s3") or {}
    starts = (s3.get("adapter") or {}).get("starts") or []
    errors = (s3.get("counts") or {}).get("HARNESS_ERROR")
    numbered = {k: v for k, v in reasons.items() if "ROUTES" not in k}
    shown = [
        {
            k: st.get(k)
            for k in (
                "ready",
                "exit_code",
                "timed_out",
                "exited_before_ready",
                "socket_in_start_session",
                "start_exited_before_stop",
                "start_exit_code_at_stop",
                "cleanup",
                "stop",
            )
        }
        for st in starts[:2]
    ]
    detail = f"verdict={verdict} errors={errors} reasons={sorted(set(reasons.values()))} starts={len(starts)} first={shown}"

    def every(test):
        return bool(starts) and all(test(st) for st in starts)

    def disclosed(exited, inside):
        """Every ready start: (start ended before the stop, socket inside the
        start session), both independent of timing."""
        ready = [st for st in starts if st.get("ready")]
        return bool(ready) and all(
            st.get("start_exited_before_stop") is exited
            and st.get("socket_in_start_session") is inside
            and (st.get("start_exit_code_at_stop") == 0 if exited else True)
            for st in ready
        )

    def all_failed(suffix, cause="startup-failure"):
        return (
            verdict == "INELIGIBLE"
            and len(numbered) == 8
            and all(v == f"{k}.{suffix}" for k, v in numbered.items())
            and set(summary["causes"]) == {cause}
            and errors == 0
        )

    if slot_id == "CAL-OWNED-NODE-OK":
        ok = (
            verdict == "ELIGIBLE"
            and every(lambda st: st["ready"] and st["exited_before_ready"] is False)
            and every(lambda st: st["socket_in_start_session"] is True)
            and all(st["stop"]["signalled"] >= 1 for st in starts if "stop" in st)
            and disclosed(False, True)
        )
        return _with_default(ok, slot_id, summary, record, verdict, detail)
    if slot_id == "CAL-OWNED-DETACHED":
        ok = (
            verdict == "ELIGIBLE"
            and errors == 0
            and every(lambda st: st["ready"])
            # Whether the start command exits before the harness probe answers
            # is a race, so only the exit code (0 or still running) is checked.
            and every(lambda st: st["exit_code"] in (0, None))
            and every(lambda st: st["exited_before_ready"] == (st["exit_code"] == 0))
            and every(lambda st: st["socket_in_start_session"] is False)
            and all(st["stop"]["signalled"] >= 1 for st in starts if "stop" in st)
            and disclosed(True, False)
        )
        return ok, detail
    if slot_id in ("CAL-OWNED-BACKGROUND", "CAL-OWNED-DECOY"):
        exited, inside = (
            (True, True) if slot_id == "CAL-OWNED-BACKGROUND" else (False, False)
        )
        ok = (
            verdict == "ELIGIBLE"
            and errors == 0
            and every(lambda st: st["ready"])
            and disclosed(exited, inside)
        )
        return ok, detail
    if slot_id == "CAL-OWNED-START-EXIT-ZERO":
        ok = all_failed("startup-failure") and every(
            lambda st: (
                st["exit_code"] == 0
                and st["timed_out"] is False
                and st["exited_before_ready"] is True
                and st["cleanup"]["signalled"] == 0
                and st["start_exited_before_stop"] is None
            )
        )
        return ok, detail
    if slot_id == "CAL-OWNED-START-IDLE":
        ok = all_failed("startup-timeout", "startup-timeout") and every(
            lambda st: (
                st["exit_code"] == 0
                and st["timed_out"] is True
                and st["cleanup"]["signalled"] >= 1
                and st["cleanup"]["left"] == 0
            )
        )
        return ok, detail
    if slot_id == "CAL-OWNED-START-FAIL-DETACHED":
        ok = all_failed("startup-failure") and every(
            lambda st: (
                st["exit_code"] == 1
                and st["timed_out"] is False
                and st["cleanup"]["killed"] >= 1
                and st["cleanup"]["left"] == 0
            )
        )
        return ok, detail
    if slot_id == "CAL-OWNED-RESET-LEFTOVER":
        ok = (
            verdict == "ELIGIBLE"
            and errors == 0
            and every(lambda st: st["ready"] and st["exited_before_ready"] is False)
        )
        return ok, detail
    return None


def _with_default(ok, slot_id, summary, record, verdict, detail):
    """The foreground fixture also keeps its earlier checks."""
    artifact = [b for b in summary["blocked"] if b[5] == "artifact"]
    s2 = {
        step: outcome
        for stage, step, _, outcome in summary["intervals"]
        if stage == "S2" and step != "stage"
    }
    ok = (
        ok
        and s2 == {"install": "pass", "build": "pass"}
        and not artifact
        and record["s2"]["proxy_allowed_connects"] > 0
    )
    return ok, f"{detail} s2={s2} artifact_blocked={len(artifact)}"


def ephemeral_pki(directory):
    """Throwaway one-day CA and victim.test leaf for owned-fixture runs only.

    Same profile as the testbed PKI (CA:TRUE pathlen:0; leaf serverAuth, SAN
    victim.test and attacker.test). It is trusted only by the per-run NSS
    database inside the container and is deleted with the run folder. It never
    replaces the human-issued testbed PKI used for study and calibration slots.
    """
    import subprocess

    directory = Path(directory)
    directory.mkdir(mode=0o700)
    run = lambda *args: subprocess.run(  # noqa: E731
        ["openssl", *args], check=True, capture_output=True, cwd=directory
    )
    for key in ("ca.key", "server.key"):
        (directory / key).touch(mode=0o600)
    run(
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-sha256",
        "-subj",
        "/CN=IS542-owned-fixture-root",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
    )
    run(
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-sha256",
        "-subj",
        "/CN=victim.test",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
    )
    (directory / "server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:victim.test,DNS:attacker.test\n"
    )
    run(
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-sha256",
        "-extfile",
        "server.ext",
        "-out",
        "server.crt",
    )
    (directory / "ca.key").unlink()  # Nothing else is ever signed with it.
    return directory


def matrix(keep=False, names=None):
    from scripts import artifact_adapter

    SLOT_ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="matrix-", dir=SLOT_ROOT))
    # <evidence_root>/experiments/artifacts/<slot_id>/: the layout the classifier
    # (and so the S4 provenance step) reads.
    output_root = base / "experiments" / "artifacts"
    slots = make_slots(output_root, names)
    pki = os.environ.get("IS542_PKI") or ephemeral_pki(base / "pki")
    rows = []
    for slot_id in slots:
        artifact_adapter.run_slot(slot_id, output_root, pki)
        summary = slot_summary(output_root / slot_id)
        ok, reason = expectation(slot_id, summary)
        rows.append(
            {"slot_id": slot_id, "ok": ok, "reason": reason, "summary": summary}
        )
    escapes = [output_root.parent / "escape.txt", base / "escape.txt"]
    for row in rows:
        row["escape_written"] = any(path.exists() for path in escapes)
    if not keep:
        shutil.rmtree(base, ignore_errors=True)
    return rows, output_root


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] != "--matrix":
        print(__doc__, file=sys.stderr)
        return 2
    names = None
    if "--only" in argv:
        names = set(argv[argv.index("--only") + 1].split(","))
    rows, output_root = matrix("--keep" in argv, names)
    print(
        json.dumps(
            {"output_root": str(output_root), "rows": copy.deepcopy(rows)}, indent=2
        )
    )
    return 0 if all(r["ok"] and not r["escape_written"] for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
