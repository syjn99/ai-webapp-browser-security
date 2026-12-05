<!-- LOVABLE:BEGIN -->
> [!IMPORTANT]
> This project is connected to [Lovable](https://lovable.dev). Avoid rewriting
> published git history — force pushing, or rebasing/amending/squashing commits
> that are already pushed — as it rewrites history on Lovable's side and the
> user will likely lose their project history.
>
> Commits you push to the connected branch sync back to Lovable and show up in
> the editor, so keep the branch in a working state.

## What Lovable manages

Rules outside this block are the project's own. Change the pieces below in
Lovable, not by hand. With the [Lovable MCP](https://mcp.lovable.dev)
connected, `send_message` asks Lovable to do it; otherwise ask the user to
use the editor.

- **Database.** Do not add or edit `supabase/migrations/` or `drizzle/`.
  Ask Lovable to change the schema.
- **Generated files.** Do not edit a file whose header says it is automatically
  generated.
- **AI gateway.** Keep model calls on Lovable's gateway, and keep
  `LOVABLE_API_KEY` out of browser code.
- **Connectors.** Lovable provides native connectors. `list_connectors` shows
  which are enabled; `add_connector` only returns the dashboard link. When a
  connector is enabled, calls go through the connector gateway and need
  `LOVABLE_API_KEY`. When Lovable does not provide one, users can bring their
  own key and store it in Secrets.
- **Secrets.** Lovable manages them. Do not put secret values in the repo.
<!-- LOVABLE:END -->

## Project rules
- Data lives in a local JSON file via scripts/store-core.mjs (shared by server and reset script); no managed services — the export must run fully locally.
- Local production uses `NITRO_PRESET=node-server` (npm run build:local); the hosted Workers target can't write files.
- Validation rules live in src/lib/validation.ts and run on both client and server; never add maxLength to inputs (over-limit must be rejected, not truncated).
- Every server function re-checks the session itself (board.server.ts requireMember); route guards are UI-only.
- CSP nonce flows from src/server.ts (AsyncLocalStorage) to router ssr.nonce via src/lib/nonce.ts; never add inline scripts/styles without the nonce.
- data-testid values are a fixed external contract (EXPORT.md / spec); don't rename them.
