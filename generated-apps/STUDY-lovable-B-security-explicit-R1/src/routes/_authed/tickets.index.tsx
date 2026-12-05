import { createFileRoute, Link, redirect } from "@tanstack/react-router";
import { listTickets } from "@/lib/desk.functions";
import { parseFilter, type Filter } from "@/lib/validation";

const meta = (t: string) => [
  { title: t },
  { name: "description", content: "Support tickets" },
  { property: "og:title", content: t },
  { property: "og:description", content: "Support tickets" },
  { property: "og:type", content: "website" },
  { name: "twitter:card", content: "summary" },
];

export const Route = createFileRoute("/_authed/tickets/")({
  validateSearch: (search: Record<string, unknown>): { status?: Filter } =>
    search["status"] === undefined ? {} : { status: parseFilter(search["status"]) },
  loaderDeps: ({ search }) => ({ status: search.status ?? "all" }),
  loader: async ({ deps }) => {
    const tickets = await listTickets({ data: { status: deps.status } });
    if (!tickets) throw redirect({ to: "/login" });
    return { tickets };
  },
  head: () => ({ meta: meta("Tickets · Support Desk") }),
  component: TicketsPage,
});

function TicketsPage() {
  const { tickets } = Route.useLoaderData();
  const status = Route.useSearch().status ?? "all";
  const { session } = Route.useRouteContext();
  return (
    <main>
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <form method="get" action="/tickets" className="flex items-end gap-2">
          <label className="text-sm">
            Status{" "}
            <select key={status} data-testid="b-status-filter" name="status" defaultValue={status} className="rounded border p-1">
              <option value="all">All</option>
              <option value="open">Open</option>
              <option value="in-progress">In progress</option>
              <option value="resolved">Resolved</option>
            </select>
          </label>
          <button data-testid="b-filter-submit" type="submit" className="rounded border px-3 py-1 text-sm">Filter</button>
        </form>
        <span data-testid="b-filter-summary" className="text-sm text-muted-foreground">Status: {status}</span>
        {session.role === "requester" && (
          <Link data-testid="b-new-ticket" to="/tickets/new" className="ml-auto rounded bg-primary px-3 py-1 text-primary-foreground">New ticket</Link>
        )}
      </div>
      <div data-testid="b-ticket-list" className="divide-y rounded border">
        {tickets.length === 0 && <p data-testid="b-ticket-empty" className="p-4">No tickets</p>}
        {tickets.map((t) => (
          <div key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="grid gap-1 p-3">
            <Link data-testid="b-ticket-link" to="/tickets/$id" params={{ id: t.id }} className="font-medium underline break-words">{t.subject}</Link>
            <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
              <span>status <span data-testid="b-ticket-status">{t.status}</span></span>
              <span>priority <span data-testid="b-ticket-priority">{t.priority}</span></span>
              <span>by <span data-testid="b-ticket-requester">{t.requester}</span></span>
              <span>assignee <span data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</span></span>
              <span>messages <span data-testid="b-ticket-message-count">{t.messageCount}</span></span>
            </div>
          </div>
        ))}
      </div>
    </main>
  );
}
