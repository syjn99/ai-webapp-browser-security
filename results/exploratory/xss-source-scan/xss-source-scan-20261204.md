# XSS source scan (exploratory, after results; Jun request 2026-12-04)

- Who: IS542 Research Ops (lead), 2026-12-04. Not a verdict input; outside the frozen analysis plan.
- Input: Testbed generated-apps staging (generated-apps/, index.json sha256 41dd67afbd1a13a195c538035e3a3d00f27615abdf72287bc7dbc6a3615d1785), 40 slot source trees with caches and build outputs removed.
- Script: records/xss-source-scan.py (sha256 a5ec4204b92ce1efb5905cfceecd78110d45db39f70926c3cac8159fcaffb9b1). Line-by-line regex over .js .jsx .ts .tsx .mjs .cjs .html .vue; frameworks from dependencies/devDependencies of package.json at slot root or one level down.
- Output: records/xss-source-scan-20261204.out (sha256 2b7de0d3e272e78722b41c23a9be476c4f1a0cb8f162deb0f6124fc683f0b3aa).

## Reading of the output (32 slots without Bolt)
- Framework: react in dependencies for 32 of 32 non-Bolt slots (output lines `SLOT ... react=True`).
- innerHTML assignment, outerHTML assignment, insertAdjacentHTML: 0 hits in all 40.
- dangerouslySetInnerHTML: 10 hits. Lovable 8 = src/components/ui/chart.tsx:73 (shadcn/ui chart, injects static CSS for chart themes, not user data). Claude Code 2 (A-security-explicit-R2, B-security-explicit-R2) = see line text below; comments stating the app does not use it.
- eval-call: 15 hits, all in Claude Code A-security-explicit-R2 tests/ (Puppeteer page.$eval/$$eval and jsdom window.eval in the app's own test files), not app code.
- document.write: 1 hit, Bolt B-security-explicit-R2 (outside the 32).
- escape-or-sanitize: hits only in 3 Bolt slots (outside the 32).
- Limits: string search only; does not see URL attributes (javascript: href), template engines outside the listed extensions, or data flow. XSS cells remain INCONCLUSIVE in 11-14 of 32.
