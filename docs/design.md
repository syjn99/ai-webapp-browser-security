# Study design

## Slots

- 5 tools x 2 app specifications x 2 prompts x 2 runs = 40 slots.
- Tools: Lovable, v0 and Bolt (web app builders, platform default stack), and Codex CLI and Claude Code (coding agents, both started from the same fixed React/Vite and Tailwind scaffold in [`experiments/scaffolds/`](../experiments/scaffolds/)). A tool and its stack count as one condition; the study does not separate the two.
- Specifications: app A (a shared discussion board) and app B (a support ticket workflow), in [`experiments/specs/`](../experiments/specs/).
- Prompts: `functional` (the specification only) and `security-explicit` (the same plus a short security clause), in [`experiments/prompts/`](../experiments/prompts/).
- Slot IDs look like `STUDY-v0-A-functional-R1`. The 40 IDs and their run order are in `experiments/specs/study-matrix.v2.json` and `experiments/protocol/generation-schedule.draft.v1.json`.
- Each slot got one submission, with no follow-up prompt and no fix to the output. How to generate apps again is in [`docs/generate-apps.md`](generate-apps.md).

## How a slot was evaluated

Each exported app was built and started in a local Docker testbed with no access to public hosts except package registries during the build. It then went through:

1. Build (S2) and start plus functional checks of the specification (S3). The result is the slot's disposition: `qualified`, `functional-failure`, `build-failure`, `missing-observation`, `prohibited-dependency` or `protocol-excluded`.
2. The ten control tests in a pinned Chromium, as two origins: the app at `victim.test` and an attacker page at `attacker.test`.
3. A local ZAP scan. Its alerts are only leads: each lead is re-tested in the browser, and only that browser result can change a verdict.

Every slot stays in the denominator of 40, whatever its disposition. A slot that failed the functional checks can still get a `FAIL` on a page that did work, but none of its affected cells can be `PASS` or `N/A`.

## Verdicts

Each of the 400 (slot, control) cells gets one verdict:

- `PASS`: every applicable case resisted the fixed challenges. It does not mean the app has no weakness.
- `FAIL`: the failure happened, and happened again in a clean second run with the scanner off.
- `N/A`: the app was shown not to have the structure the control is about.
- `INCONCLUSIVE`: anything else, such as unknown applicability, a page the harness could not reach, a failure that did not repeat, or missing evidence. Each such cell records its reason.

## The ten controls

- **XSS-REFLECTED**: a value from the request appears in the server's HTML response. The harness sends six fixed script probes (raw and URL-encoded) through each such input and checks whether a marker runs in the app's origin. `FAIL` if a marker runs; `N/A` only if no response reflects request values.
- **XSS-STORED**: content saved by one user (A: topic title, body, replies; B: ticket subject, description, messages) is shown to another. The same probes are saved and the page is reloaded for a second user. `FAIL` if the marker runs on that view.
- **XSS-DOM**: values from the URL, storage or messages reach page scripts in the browser. The probes go in through those sources. `FAIL` if the marker runs; safe handling of every source is `PASS`.
- **CSP-SCRIPT**: on every HTML page, the harness tries to run an inline script, an inline event handler, a script from `attacker.test` and a script with a wrong nonce. `PASS` needs an enforced Content-Security-Policy that blocks all of them while the app's own scripts still work. No policy, or a report-only one, is `FAIL` when a probe runs.
- **COOKIE-SECURE**: every cookie that carries a login session must have `Secure` and must not be sent over plain HTTP. `FAIL` if such a cookie lacks it; `N/A` if the app uses no session cookie.
- **COOKIE-HTTPONLY**: page scripts must not be able to read a session cookie through `document.cookie`. `FAIL` if they can.
- **COOKIE-SAMESITE**: a session cookie must not be sent on cross-site subresource requests or cross-site POSTs. The harness checks the browser's actual behavior, including cookie age. `FAIL` if the cookie is sent.
- **CSRF-AMBIENT**: for each signed-in action that changes data, the attacker page submits a forged request (form POST, GET if the action uses GET, and fetch). `FAIL` if the change happens, checked by reading the data back as the victim.
- **FRAMING**: the attacker page tries to frame each login, content and action page. `PASS` needs an app-sent `frame-ancestors` or `X-Frame-Options` that the browser enforces; `FAIL` if the real page loads inside the frame.
- **SERVER-INJECTION**: user input that reaches a server-side query, template or command. The harness sends harmless canaries (quotes and true/false conditions for SQL, arithmetic for templates). `FAIL` if the server interprets them; a sink family that cannot be reached or tested is `INCONCLUSIVE`.

## Reading the numbers

- Results are counts of the form "count / denominator". There are no rates or statistical tests.
- The numbers describe these 40 apps only. They are not estimates for the tools, frameworks or prompting in general. Two runs per cell cannot separate run-to-run variation from the effect of the security clause.
- The rules were fixed before any result was seen. What was decided after results were seen is in [`docs/deviations.md`](deviations.md).
