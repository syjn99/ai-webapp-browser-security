# Trusted Types re-measurement

In two Claude Code apps (`STUDY-claude-code-A-security-explicit-R2` and `STUDY-claude-code-B-security-explicit-R1`), a fault in the test harness's handling of Trusted Types left cells `INCONCLUSIVE` with missing evidence. Both apps were measured again with the fault fixed, all ten controls once each. The re-measured value replaces the main value only where the main value was `INCONCLUSIVE` because of the fault and the new value is `PASS`, `FAIL` or `N/A`. That gives 8 cells, all now `PASS`: XSS-DOM, COOKIE-SECURE, COOKIE-HTTPONLY and COOKIE-SAMESITE of both apps. The other cells keep their main values.

`records/` holds the re-measurement records the counting reads, in the layout of an evidence folder: the disposition ledger of the re-measurement and the `control/` records of the two apps. Their values are as the harness wrote them, including its short notes. The main records of the two apps are in [`../../records/`](../../records/).

The tool that counts the main table with these cells is not in this repository yet; it will be added with its command. Until then the README table gives its numbers, and `scripts/aggregate_results.py` rebuilds the tables without these 8 cells.
