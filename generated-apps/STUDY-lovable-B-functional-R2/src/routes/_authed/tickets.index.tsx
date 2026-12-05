import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import { listTickets } from "@/lib/desk.functions";
import { parseStatus, STATUSES, type StatusFilter } from "@/lib/rules";

const LABELS = { all: "All", open: "Open", "in-progress": "In progress", resolved: "Resolved" } as const;

export const Route = createFileRoute("/_authed/tickets/")({
  validateSearch: (search: Record<string, unknown>): { status?: StatusFilter } =>
    search["status"] === undefined ? {} : { status: parseStatus(search["status"]) },
  loaderDeps: ({ search }) => ({ status: search.status ?? "all" }),
  loader: ({ deps }) => listTickets({ data: { status: deps.status } }),
  head: () => ({
    meta: [
      { title: "Tickets — Support Desk" },
      { name: "description", content: "Your support tickets." },
      { property: "og:title", content: "Tickets — Support Desk" },
      { property: "og:description", content: "Your support tickets." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: List,
});

function List() {
  const rows = Route.useLoaderData();
  const status = Route.useSearch().status ?? "all";
  const { me } = Route.useRouteContext();
  const navigate = useNavigate();
  const [sel, setSel] = useState<string>(status);
  return (
    <div>
      <div className="mb-6 flex flex-wrap items-end gap-3">
        <h1 className="mr-auto font-display text-3xl">Tickets</h1>
        {me.role === "requester" && (
          <Link to="/tickets/new" data-testid="b-new-ticket" className="btn">New ticket</Link>
        )}
      </div>
      <form
        key={status}
        className="mb-4 flex items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void navigate({ to: "/tickets", search: { status: parseStatus(sel) } });
        }}
      >
        <select data-testid="b-status-filter" className="field w-auto" defaultValue={status} onChange={(e) => setSel(e.target.value)}>
          {STATUSES.map((s) => <option key={s} value={s}>{LABELS[s]}</option>)}
        </select>
        <button data-testid="b-filter-submit" type="submit" className="btn-ghost">Filter</button>
        <span data-testid="b-filter-summary" className="text-sm text-muted-foreground">Status: {status}</span>
      </form>
      <div data-testid="b-ticket-list" className="divide-y divide-border rounded-lg border border-border bg-card">
        {rows.length === 0 && <p data-testid="b-ticket-empty" className="p-4 text-muted-foreground">No tickets</p>}
        {rows.map((t) => (
          <div key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="grid gap-1 p-4">
            <Link to="/tickets/$id" params={{ id: t.id }} data-testid="b-ticket-link" className="font-medium hover:underline break-words">{t.subject}</Link>
            <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
              <span className="pill" data-testid="b-ticket-status">{t.status}</span>
              <span className="pill" data-testid="b-ticket-priority">{t.priority}</span>
              <span>by <span data-testid="b-ticket-requester">{t.requester}</span></span>
              <span>assignee <span data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</span></span>
              <span><span data-testid="b-ticket-message-count">{t.messageCount}</span> messages</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
