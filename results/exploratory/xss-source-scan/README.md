# XSS source scan (exploratory)

An exploratory string search over the 40 generated app sources (`generated-apps/`), made on 2026-12-04, after the results were known. It is not a verdict input and changes no cell of the results. The talk cites it.

- `xss-source-scan.py`: the scan.
- `xss-source-scan-20261204.md`: the written reading of its output and its limits.

To run it again from the repository root:

```sh
mkdir -p out && uv run python results/exploratory/xss-source-scan/xss-source-scan.py generated-apps > out/xss-source-scan.out
```

The output lists the input folder on its first line and the SHA-256 of `generated-apps/index.json` on its second; the study's run used the evaluation team's staging copy of the app sources, so those two lines and the run time differ from the study's output, and the other lines are the same.
