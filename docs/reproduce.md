# Reproducing the study

There are three levels. Level 1 takes a minute. Levels 2 and 3 take hours and need Docker or accounts on the tools.

Setup for all levels: Python 3.11, [uv](https://docs.astral.sh/uv/), then `uv sync --locked` in the repository root.

This copy runs without the study's lock and hash checks. During the study, every script first checked its own files and inputs against hash locks and freeze records. Those records and the code that read them stay in the study's private repository (tag `study-snapshot-2026-12-04`). Here the aggregation reads only the records and the study matrix, and the harness checks no file against a stored hash. Two files keep their roles under neutral names: `experiments/protocol/control-harness-config.v1.json` (the control harness configuration, written by `scripts/control_lock.py --write`) and `experiments/protocol/input-hashes.v1.json` (the SHA-256 of the study inputs; new harness records note its own SHA-256).

## Level 1: rebuild the tables from the records

```sh
uv run python scripts/aggregate_results.py --evidence-root results/records --out out/tables
uv run python tools/export_results_csv.py out/tables/aggregation.json out/csv
uv run python tools/excluded_platform_view.py --aggregation out/tables/aggregation.json --exclude-platform bolt --out-dir out/bolt-excluded
```

1. `scripts/aggregate_results.py` reads `results/records/` and writes `out/tables/aggregation.json` (every count and every cell) and `out/tables/tables.md` (the tables).
2. `tools/export_results_csv.py` writes `out/csv/verdicts.csv` (400 rows, one per app and control: verdict, applicability, the reason for `INCONCLUSIVE`) and `out/csv/slots.csv` (40 rows: tool, specification, prompt, run, disposition).
3. `tools/excluded_platform_view.py` writes the 32-app view without Bolt to `out/bolt-excluded/`.

These tables are the main edition. The README table also includes 8 re-measured Trusted Types cells (see [`../results/remeasure/trusted-types/README.md`](../results/remeasure/trusted-types/README.md)). Two more commands give those numbers:

```sh
uv run python tools/trusted_types_remeasure_table.py --copy-root results/remeasure/trusted-types/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/tt-table
uv run python tools/tt_first_counts.py --aggregation out/tables/aggregation.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/tt-first
```

4. `tools/trusted_types_remeasure_table.py` reads the re-measurement records of the two apps and writes their 20 cells with the main and the re-measured value to `out/tt-table/`.
5. `tools/tt_first_counts.py` replaces the 8 cells that were `INCONCLUSIVE` only because of the harness fault and writes the counts to `out/tt-first/` (`tt-first-counts.md`).

`SERVER-INJECTION` was also measured again in all 40 apps (see [`../results/remeasure/server-injection/README.md`](../results/remeasure/server-injection/README.md)). Two more commands give that table and the view that combines both re-measurements:

```sh
uv run python tools/server_injection_remeasure_table.py --copy-root results/remeasure/server-injection/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/si-table
uv run python tools/remeasure_combined_view.py --aggregation out/tables/aggregation.json --si-table out/si-table/server-injection-remeasure-table.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/combined
```

6. `tools/server_injection_remeasure_table.py` writes the 40 re-measured cells, the cells whose value differs from the main table, and the counts (0 fail, 3 pass, 1 resisted, 36 inconclusive) to `out/si-table/`.
7. `tools/remeasure_combined_view.py` replaces a main cell with a re-measured value only where the main value is `INCONCLUSIVE`, the new value is `PASS`, `FAIL` or `N/A`, and the cause is the harness fault. It writes `out/combined/` (8 Trusted Types cells and 0 server-side injection cells replaced; the same counts as `out/tt-first/`).

The study's code wrote its labels and notes in Korean and cited its decision records; in this copy the labels are in English and those citations are left out. No count or verdict differs.

## Level 2: evaluate the generated apps again

Status: the commands below are the study's. In this copy they were checked without Docker only: the entry points start, read their configuration without the lock files, and `tools/prepare_slot.py` builds a slot input that the harness's entry check accepts. A full run of one slot in this copy has not been done yet.

What you need:

- Docker (the study used colima on an Apple silicon Mac, Docker Engine 29.5.2, arm64). The machine needs no public network access during the tests.
- The evaluation image: `docker build -t is542/artifact-eval:v1 infra/artifact-adapter`. The Playwright and ZAP images are pulled by the digests in `experiments/protocol/artifact-commands.draft.v1.json` and `experiments/protocol/zap/image-pin.v1.json`.
- `playwright-core` 1.62.1 unpacked on the host, its folder in `IS542_PLAYWRIGHT_CORE`.
- A local test PKI in `.local/testbed/pki/` (`ca.crt`, `server.crt`, `server.key` for `victim.test` and `attacker.test`; the profile is in `run_pki` in `scripts/artifact_entry.py`).

Steps for one slot, from the repository root. `E` is a new evidence folder.

```sh
uv run python tools/prepare_slot.py --slot STUDY-lovable-A-functional-R1 --out E
uv run python scripts/artifact_adapter.py --slot STUDY-lovable-A-functional-R1 --output-root E/experiments/artifacts --pki .local/testbed/pki
uv run python -m scripts.slot_disposition register --evidence-root E --slot STUDY-lovable-A-functional-R1 --harness-version public
IS542_PKI_DIR=.local/testbed/pki uv run python scripts/control_chromium.py --artifact-slot STUDY-lovable-A-functional-R1 --evidence-root E
uv run python scripts/zap_local.py --artifact-scan --slot STUDY-lovable-A-functional-R1 --evidence-root E
uv run python scripts/control_chromium.py --supplemental-slot STUDY-lovable-A-functional-R1 --evidence-root E
uv run python scripts/control_after_scanner.py --slot STUDY-lovable-A-functional-R1 --evidence-root E
```

The steps are: build and start the app and run the functional checks (S2, S3); record the slot's disposition; run the ten control tests; run ZAP against the running app; re-test ZAP's leads in the browser; write the final cell records. The per-cell verdicts end up in `E/experiments/artifacts/<slot>/control/after-scanner-stage/`. Run one step at a time and only start the next when the previous one ended. The control step can take up to 6 hours and the ZAP step up to 1 hour.

Limits:

- `tools/prepare_slot.py` packs `generated-apps/<slot>/`, which lacks the dependency, build and runtime files of the original export. A run on it is a new measurement of the same app, not a repeat of the study's measurement. Dependencies are installed again and may resolve to newer versions.
- It works for the Lovable, v0 and Bolt slots. Codex CLI and Claude Code slots also need the record of the output path search that the generation runner made (`output-path-search.json`), which is not in this repository.
- `scripts/aggregate_results.py` reads one evidence folder with all 40 slots and the disposition ledger. Aggregating new runs needs a complete new evidence folder.
- Run the apps only on your own machine. Do not scan public hosts or the managed backends some apps call.

## Level 3: generate the apps again

Status: procedure only. See [`generate-apps.md`](generate-apps.md). The study's generation runner (`scripts/generate_slot.py`) is included but was not run from this copy.

## Tests

```sh
uv run python -m unittest discover -s tests -p 'test*.py'
uv run ruff check . && uv run ruff format --check .
```

The tests use synthetic fixtures. Tests that need Docker or a browser are skipped unless their environment variable is set (the skip message names it).
