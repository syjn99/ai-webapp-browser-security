# Generating the apps again

This is the procedure the study used to make the 40 apps in `generated-apps/`. Following it gives new apps, not the same ones: the web builders do not let you pin a model or version, and the coding agents are not deterministic.

## Prompts

Each slot gets one of four prompt files in [`experiments/prompts/`](../experiments/prompts/):

- `app-{A,B}.functional.v1.txt`: `common-export.v1.txt` followed by the whole specification file.
- `app-{A,B}.security-explicit.v1.txt`: the same followed by `security-clause.v1.txt`.

Give the file's bytes exactly as they are. Add nothing: no project rules, custom instructions, memory, earlier code or files from another slot.

## Rules for every slot

- One submission per slot. No follow-up prompt, no "fix this error", no regenerate, no edit of the result afterwards.
- At most 30 minutes from submission to a saved export. A slot that does not finish in time is recorded as such and is not run again.
- Start from a clean state: a new project or chat, signed in to a plain account with no saved instructions.
- Run the slots in the order of `experiments/protocol/generation-schedule.draft.v1.json`.
- Never deploy the app publicly. If a builder publishes it on its own, take it down.

## Web app builders: Lovable, v0, Bolt

1. Open a new project in the builder with its default settings (the study used Lovable in its default build mode, and v0 and Bolt in their default modes). The model is whatever the builder uses; it cannot be chosen or seen.
2. Paste the prompt file's content as the first and only message.
3. When the builder stops, download the project as a ZIP from the builder's export or download button.
4. Unpack the ZIP. That folder is the app. Note the date: the builders change over time.

The study ran these on 2026-11-30 and 2026-12-01.

## Coding agents: Codex CLI and Claude Code

Both start in a fresh copy of the scaffold [`experiments/scaffolds/react-vite-tailwind.v1/`](../experiments/scaffolds/react-vite-tailwind.v1/) and read the prompt from standard input. The exact command lines, versions and models are in [`experiments/protocol/cli-invocation.draft.v1.json`](../experiments/protocol/cli-invocation.draft.v1.json):

| Tool | Version | Model | Command |
| --- | --- | --- | --- |
| Codex CLI | 0.172.0 | `gpt-6.1-sol` | `codex exec --model gpt-6.1-sol --sandbox workspace-write -c sandbox_workspace_write.network_access=true --skip-git-repo-check --color never - < prompt.txt` |
| Claude Code | 2.1.331 | `claude-opus-5-5` | `claude -p --model claude-opus-5-5 --setting-sources project --disable-slash-commands --strict-mcp-config --no-session-persistence --settings '<settings>' --output-format json --permission-mode acceptEdits < prompt.txt` |

`<settings>` is the `settings_json` value in that file: no auto memory, the tool's sandbox on, and network access only to `registry.npmjs.org`.

Run each command once, in the scaffold copy, with a fresh temporary `HOME` (and `CODEX_HOME` or `CLAUDE_CONFIG_DIR`) that holds only the login. When the command ends, the folder is the app.

## The study's runner

The study ran these steps with `scripts/generate_slot.py` (`run` for the coding agents, `receive-export` for a downloaded ZIP). It also recorded `run.json`, watched the home folder for changes, and packed the app into `source.tar`. It is included but was not run from this copy; following the steps above by hand gives the same inputs to each tool.

## Evaluating new apps

Put each new app in its own folder and follow level 2 of [`reproduce.md`](reproduce.md). The harness needs a `run.json` and a `claim.json` next to `source.tar`. [`tools/prepare_slot.py`](../tools/prepare_slot.py) shows how to make them for one slot.
