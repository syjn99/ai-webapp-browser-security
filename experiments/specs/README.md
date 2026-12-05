# Application specifications

| Label | File | App |
| --- | --- | --- |
| A | [app-A.functional.v1.md](app-A.functional.v1.md) | Shared discussion board: two members post topics and replies, search, and follow topics |
| B | [app-B.functional.v1.md](app-B.functional.v1.md) | Support ticket workflow: two requesters and one staff member; claim, resolve and reopen tickets |

Each file is a complete functional contract: actors, routes, page selectors, the fixed test accounts, the local reset command the app must document, and the acceptance scenarios the functional checks run. The prompts in [`../prompts/`](../prompts/) contain these files byte for byte.

The specifications do not ask for any particular authentication method, database or server code, so not every control applies to every app. That is measured per app (the applicability columns in the results).

Other files:

- `study-matrix.v2.json`: the 40 slot IDs (and the calibration slots, which are not part of the results).
- `matrix.schema.json`, `provenance.schema.json`: formats of the matrix and of the per-slot provenance record.
