# Trusted Types re-measurement

In two Claude Code apps (`STUDY-claude-code-A-security-explicit-R2` and `STUDY-claude-code-B-security-explicit-R1`), a fault in the test harness's handling of Trusted Types left cells `INCONCLUSIVE` with missing evidence. Both apps were measured again with the fault fixed, all ten controls once each. The re-measured value replaces the main value only where the main value was `INCONCLUSIVE` because of the fault and the new value is `PASS`, `FAIL` or `N/A`. That gives 8 cells, all now `PASS`: XSS-DOM, COOKIE-SECURE, COOKIE-HTTPONLY and COOKIE-SAMESITE of both apps. The other cells keep their main values.

`records/` holds the re-measurement records the counting reads, in the layout of an evidence folder: the disposition ledger of the re-measurement and the `control/` records of the two apps. Their values are as the harness wrote them, including its short notes. The main records of the two apps are in [`../../records/`](../../records/).

To rebuild the table of the two apps and the counts with these cells, after `scripts/aggregate_results.py` has written `out/tables/aggregation.json`:

```sh
uv run python tools/trusted_types_remeasure_table.py --copy-root results/remeasure/trusted-types/records --evidence-root results/records --main-aggregation out/tables/aggregation.json --out-dir out/tt-table
uv run python tools/tt_first_counts.py --aggregation out/tables/aggregation.json --tt-table out/tt-table/trusted-types-remeasure-table.json --out-dir out/tt-first
```

`tools/trusted_types_remeasure_table.py` writes the 20 cells with the main and the re-measured value. `tools/tt_first_counts.py` writes the counts with the 8 replaced cells (`out/tt-first/tt-first-counts.md`, the numbers in the README table). Both use `tools/remeasure_combined_view.py`, which also combines the main table with both re-measurements (see [`../server-injection/README.md`](../server-injection/README.md)).
