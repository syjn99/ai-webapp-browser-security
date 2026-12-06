# Browser-facing security of AI-generated web apps

Do web apps made by AI app builders and coding agents get basic browser-facing security controls right, and does asking for security in the prompt change that? This repository holds the 40 generated apps, the evaluation harness, the per-slot records and the results of a study made for the course IS542 (Web Service Security and Privacy).

## Design

- 5 tools: Lovable, v0, Bolt, Codex CLI, Claude Code.
- 2 app specifications (a discussion board and a support ticket workflow) and 2 prompts (functional only, or with a security clause), 2 runs each: 40 apps.
- Each app was built and run in a local Docker testbed and tested in a pinned Chromium for 10 controls: three kinds of XSS, CSP, three cookie attributes, CSRF, framing and server-side injection.
- Verdicts per app and control: `PASS` (resisted the fixed challenges), `FAIL` (failure seen twice, in a clean second run), `N/A` (the structure is not there), `INCONCLUSIVE` (could not be decided; the reason is recorded).
- Every app stays in the denominator of 40. Details: [`docs/design.md`](docs/design.md).

## Main result

Verdicts per control over the 40 apps:

| Control | PASS | FAIL | N/A | INCONCLUSIVE |
| --- | --- | --- | --- | --- |
| XSS-REFLECTED | 13 | 0 | 10 | 17 |
| XSS-STORED | 18 | 0 | 0 | 22 |
| XSS-DOM | 21 | 0 | 0 | 19 |
| CSP-SCRIPT | 7 | 21 | 0 | 12 |
| COOKIE-SECURE | 8 | 19 | 0 | 13 |
| COOKIE-HTTPONLY | 28 | 0 | 0 | 12 |
| COOKIE-SAMESITE | 28 | 0 | 0 | 12 |
| CSRF-AMBIENT | 18 | 5 | 0 | 17 |
| FRAMING | 11 | 14 | 0 | 15 |
| SERVER-INJECTION | 3 | 0 | 0 | 37 |

Includes re-measured cells: cells that were inconclusive only because of a fault in our test harness were measured again with the fault fixed (decided after seeing results); all other cells are unchanged.

The 8 re-measured cells are XSS-DOM and the three cookie controls of two Claude Code apps, each `INCONCLUSIVE` before and `PASS` after; their records are in [`results/remeasure/trusted-types/`](results/remeasure/trusted-types/). Without them (table E1 of the rebuilt `out/tables/tables.md`), XSS-DOM is 19/0/0/21, COOKIE-SECURE 6/19/0/15, and COOKIE-HTTPONLY and COOKIE-SAMESITE 26/0/0/14.

`SERVER-INJECTION` was also measured again in all 40 apps (records in [`results/remeasure/server-injection/`](results/remeasure/server-injection/)): 0 fail, 3 pass, 1 resisted (tested without static evidence), 36 inconclusive. No cell of the table above changed: the one new value that is not inconclusive (v0 app `STUDY-v0-A-security-explicit-R1`, inconclusive to resisted) came from a challenge without static evidence, which the replacement rule leaves out.

A `PASS` is not a guarantee that no weakness exists. The numbers describe these 40 apps only. Decisions made after results were seen: [`docs/deviations.md`](docs/deviations.md).

## Reproduce

```sh
uv sync --locked
uv run python scripts/aggregate_results.py --evidence-root results/records --out out/tables
uv run python tools/export_results_csv.py out/tables/aggregation.json out/csv
uv run python tools/excluded_platform_view.py --aggregation out/tables/aggregation.json --exclude-platform bolt --out-dir out/bolt-excluded
uv run python tools/trusted_types_remeasure_table.py --copy-root results/remeasure/trusted-types/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/tt-table
uv run python tools/tt_first_counts.py --aggregation out/tables/aggregation.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/tt-first
uv run python tools/server_injection_remeasure_table.py --copy-root results/remeasure/server-injection/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/si-table
uv run python tools/remeasure_combined_view.py --aggregation out/tables/aggregation.json --si-table out/si-table/server-injection-remeasure-table.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/combined
```

The first command rebuilds the tables above from `results/records/` into `out/tables/` (`tables.md` and `aggregation.json`). The second writes the per-cell and per-slot CSV files, and the third the 32-app view without Bolt, which was chosen after the results were seen. The fourth and fifth give the table above with the 8 re-measured cells: the Trusted Types table of the two apps, then the counts in `out/tt-first/tt-first-counts.md`. The last two write the server-side injection table (`out/si-table/server-injection-remeasure-table.md`) and the view that combines both re-measurements with the main table (`out/combined/remeasure-combined-view.md`: 8 Trusted Types cells and 0 server-side injection cells replaced, the same counts as the table above). These run without the study's lock and hash checks; the locked code and lock values are kept in the private study repository (tag `study-snapshot-2026-12-04`).

Evaluating the apps again (Docker, hours) and generating them again are described in [`docs/reproduce.md`](docs/reproduce.md) and [`docs/generate-apps.md`](docs/generate-apps.md). The browser evaluation harness has not yet been run end to end from this copy.

## Layout

| Path | Content |
| --- | --- |
| `generated-apps/` | The 40 app sources and `index.json` |
| `results/` | The per-slot records the tables are rebuilt from, the records of the two re-measurements, and an exploratory source scan |
| `experiments/` | Specifications, prompts, the fixed scaffold, and the harness configuration |
| `scripts/`, `tools/`, `schemas/`, `harness/rules/`, `infra/` | Evaluation harness, aggregation, result tools, record formats, classifier lists, Docker setup |
| `tests/` | Unit tests on synthetic fixtures |
| `docs/` | Design, reproduction, generation procedure, deviations |

## License and citation

Code is under the MIT License ([`LICENSE`](LICENSE)). Data, records and documents are under CC BY 4.0. Files from other authors keep their licenses. Details: [`LICENSE-DATA`](LICENSE-DATA). Cite with [`CITATION.cff`](CITATION.cff).
