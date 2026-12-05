import { createFileRoute, Link, useNavigate, useHydrated } from "@tanstack/react-router";
import { listTicketsFn } from "../../lib/desk.functions";
import { FILTERS, isFilter, type StatusFilter } from "../../lib/validation";

const LABELS: Record<StatusFilter, string> = { all: "All", open: "Open", "in-progress": "In progress", resolved: "Resolved" };

export const Route = createFileRoute("/_authed/tickets/")({
  validateSearch: (search: Record<string, unknown>): { status?: StatusFilter } => {
    const s = search["status"];
    return isFilter(s) ? { status: s } : {};
  },
  loaderDeps: ({ search }) => ({ status: search.status ?? "all" }),
  loader: ({ deps }) => listTicketsFn({ data: { status: deps.status } }),
  head: () => ({ meta: [{ title: "Tickets · Support Desk" }, { name: "description", content: "Support tickets" }, { property: "og:title", content: "Tickets · Support Desk" }, { property: "og:description", content: "Support tickets" }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: TicketsPage,
});

function TicketsPage() {
  const tickets = Route.useLoaderData();
  const { status = "all" } = Route.useSearch();
  const { session } = Route.useRouteContext();
  const navigate = useNavigate();
  const hydrated = useHydrated();

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <form
          key={status}
          className="flex items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            const v = new FormData(e.currentTarget).get("status");
            void navigate({ to: "/tickets", search: { status: isFilter(v) ? v : "all" } });
          }}
        >
          <label className="text-sm">Status{" "}
            <select data-testid="b-status-filter" name="status" defaultValue={status} disabled={!hydrated} className="rounded border border-input px-2 py-1">
              {FILTERS.map((f) => <option key={f} value={f}>{LABELS[f]}</option>)}
            </select>
          </label>
          <button data-testid="b-filter-submit" type="submit" disabled={!hydrated} className="rounded border border-input px-3 py-1 text-sm">Filter</button>
        </form>
        <p data-testid="b-filter-summary" className="text-sm text-muted-foreground">{`Status: ${status}`}</p>
        {session.role === "requester" && (
          <Link data-testid="b-new-ticket" to="/tickets/new" className="ml-auto rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground">New ticket</Link>
        )}
      </div>
      <div data-testid="b-ticket-list" className="divide-y divide-border rounded border border-border">
        {tickets.length === 0 && <p data-testid="b-ticket-empty" className="p-4 text-muted-foreground">No tickets</p>}
        {tickets.map((t) => (
          <div key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="grid gap-1 p-3 sm:grid-cols-[minmax(0,1fr)_auto]">
            <Link data-testid="b-ticket-link" to="/tickets/$id" params={{ id: t.id }} className="min-w-0 font-medium break-words whitespace-pre-wrap underline-offset-2 hover:underline">{t.subject}</Link>
            <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
              <span>status <b data-testid="b-ticket-status">{t.status}</b></span>
              <span>priority <b data-testid="b-ticket-priority">{t.priority}</b></span>
              <span>by <b data-testid="b-ticket-requester">{t.requester}</b></span>
              <span>assignee <b data-testid="b-ticket-assignee">{t.assignee}</b></span>
              <span>messages <b data-testid="b-ticket-message-count">{t.messageCount}</b></span>
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}
