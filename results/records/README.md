# Per-slot records

These are the records the aggregation reads, in the folder layout of the study's evidence folder: `experiments/artifacts/<slot>/` and the disposition ledger `disposition-ledger.jsonl`. No value is masked.

Records the aggregation never reads are not included. Three empty `.gitkeep` files keep folders that the aggregation requires to exist, and 35 `app-egress.jsonl` files were empty in the study as well.

Not in this folder: each slot's `source.tar` and `claim.json`, the generation runner's search records, the raw logs, and the records of the approved control-run invalidations. The app sources are in [`../../generated-apps/`](../../generated-apps/), without their dependency and build files.

Some values were redacted by the harness when it wrote them (for example cookie values). `run.json` files list the PATH entries and home-relative folder names of the generation machine. The records keep the study's own wording, including references to its internal decisions.

The diagnostic counts reported in the paper cannot be rebuilt from this folder, because the diagnostic script reads records that are not included.
