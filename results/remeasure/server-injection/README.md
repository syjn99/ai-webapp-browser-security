# Server-side injection re-measurement

`SERVER-INJECTION` was `INCONCLUSIVE` in 37 of the 40 apps in the main results. All 40 apps were measured again with a harness whose server-side injection control was changed: it confirms that the test value was delivered, can deliver it through form fields, and also challenges inputs for which the static check found no evidence. Only this control was measured again.

Result: 0 fail, 3 pass, 1 resisted (tested without static evidence), 36 inconclusive. No cell of the main table changed. A re-measured value replaces the main value only where the main value was `INCONCLUSIVE`, the new value is `PASS`, `FAIL` or `N/A`, and the difference comes from the delivery fixes alone (causes (a) and (b) in the table, without (c), the challenge without static evidence). The one new value that is not inconclusive, `STUDY-v0-A-security-explicit-R1` (inconclusive to resisted), has cause (c) and keeps its main value. Three Bolt runs ended in a harness error (`bootstrap-reset`) and are inconclusive.

`records/` holds the re-measurement records the table reads, in the layout of an evidence folder: for each app the run record (`control/artifact-runs/`) and, where the run produced a cell, the candidate cell (`control/L4-adjudication/SERVER-INJECTION.json`), the applicability inventory and gate records, and the attempt observations (`control/L2-observation/`). Their values are as the harness wrote them, including its short notes; the challenge text in `inventory.json` is in Korean ("challenged without static evidence (additional measurement)"). The scanner stage records the table also reads are the main records in [`../../records/`](../../records/).

To rebuild the table and the combined view, after `scripts/aggregate_results.py` and `tools/trusted_types_remeasure_table.py` have run (see the README):

```sh
uv run python tools/server_injection_remeasure_table.py --copy-root results/remeasure/server-injection/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/si-table
uv run python tools/remeasure_combined_view.py --aggregation out/tables/aggregation.json --si-table out/si-table/server-injection-remeasure-table.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/combined
```

`out/si-table/server-injection-remeasure-table.md` lists the 40 cells, the 14 cells whose value differs from the main table with their cause, and the counts. `out/combined/remeasure-combined-view.md` lists the replaced cells (8 Trusted Types, 0 server-side injection), the cells kept by the rule, and the counts, which equal the README table.
