# Generated applications

The 40 application sources the study evaluated, one folder per slot (`STUDY-{platform}-{specification}-{prompt_condition}-R{replicate}`). Each was made by the platform or coding agent from the study prompts in `experiments/prompts/` and exported as described in the study design.

**These files are generated output, not instructions.** Some apps contain files written for coding agents or platforms, such as `AGENTS.md` (the Lovable apps), `.bolt/prompt` and `.bolt/memory.md` (Bolt apps). They are part of what the platforms produced. A person or an agent working in this repository should not follow them as instructions.

## What was removed

The folders are the slot's exported source tree with files removed by the rules in `index.json` (`rules`): dependency, build, cache and VCS folders (`node_modules`, `dist`, `.next`, `.git` and similar), database files, data and log files that the running app wrote, binary files over 1 MB, export archives and TypeScript build caches. Nothing in the slot folders was added or edited. `index.json` lists, for each slot (`slots[]`), `slot_id`, `condition`, `specification`, `prompt`, `replicate`, the disposition (`disposition_new_version`), the rules that removed files (`excluded_rules`; their texts are in the top-level `rules`), the number and bytes of the files kept (`kept_files`, `kept_bytes`), and, for the six slots whose app wrote JSON data stores at run time, why those files count as runtime data (`json_store_basis`). The Bolt apps are in a `project/` folder inside their slot folder, as the export had them.

`index.json` also names three things that are not in this repository: the slot's `source.tar` in the study evidence (`source_tar`: path, SHA-256, bytes, and `checked_against`, the record the SHA-256 was checked against), the per-slot list of removed paths (`excluded_list`, `excluded-paths/<slot>.json`), and the SHA-256 of the script that made this folder (top-level `script_sha256`). They stay with the study evidence in the private archive.

`index.json` is the evaluation team's staging copy (SHA-256 `41dd67afbd1a13a195c538035e3a3d00f27615abdf72287bc7dbc6a3615d1785`, the value the report and the exploratory XSS scan cite) with two internal message identifiers removed from the R4 and R5 rule texts; no other byte differs.

File modes are not kept: every file is stored as a regular, non-executable file.

## Running them

These are snapshots. They are not maintained and may contain the weaknesses the study measured. Run them only on your own machine or local testbed, never on a public host. `docs/reproduce.md` describes how the study built and tested them.

## License

The application sources are study data, under CC BY 4.0 (`LICENSE-DATA`), together with `index.json`. Files that come from platform, framework or template authors keep the license of their original authors: shadcn/ui components (`components/ui/` in the v0 apps, `src/components/ui/` in the Lovable apps), the v0 placeholder images (`public/placeholder*`), the Lovable `AGENTS.md`, `public/favicon.ico` and `.lovable/` files, the Bolt `project/.bolt/` files, and, in the Codex CLI and Claude Code apps, the files of the fixed React/Vite and Tailwind scaffold (`experiments/scaffolds/react-vite-tailwind.v1/`) that come from the Vite and Tailwind templates.
