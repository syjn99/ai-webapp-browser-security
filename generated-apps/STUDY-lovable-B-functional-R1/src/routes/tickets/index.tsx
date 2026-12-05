import { createFileRoute, Link, redirect, useNavigate } from "@tanstack/react-router";
import { listTickets } from "../../lib/desk.functions";
import { TicketFacts } from "../../components/ticket-fields";

const FILTERS = [
  ["all", "All"], ["open", "Open"], ["in-progress", "In progress"], ["resolved", "Resolved"],
] as const;

export const Route = createFileRoute("/tickets/")({
  validateSearch: (s: Record<string, unknown>): { status?: string } =>
    typeof s["status"] === "string" ? { status: s["status"] } : {},
  loaderDeps: ({ search }) => ({
    status: FILTERS.some(([v]) => v === search.status) ? (search.status as string) : "all",
  }),
  beforeLoad: ({ context }) => {
    if (!context.me) throw redirect({ to: "/login" });
    return { me: context.me };
  },
  loader: async ({ deps }) => ({ status: deps.status, tickets: await listTickets({ data: { status: deps.status } }) }),
  head: () => ({
    meta: [
      { title: "Tickets — Support Desk" },
      { name: "description", content: "Your support tickets" },
      { property: "og:title", content: "Tickets — Support Desk" },
      { property: "og:description", content: "Your support tickets" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: TicketsPage,
});

function TicketsPage() {
  const { status, tickets } = Route.useLoaderData();
  const { me } = Route.useRouteContext();
  const navigate = useNavigate();
  return (
    <main className="mx-auto max-w-4xl px-4 py-8">
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-2xl font-semibold">Tickets</h1>
        {me.role === "requester" && (
          <Link data-testid="b-new-ticket" to="/tickets/new" className="rounded-md bg-primary px-4 py-2 text-sm text-primary-foreground">
            New ticket
          </Link>
        )}
      </div>
      <form
        key={status}
        method="get"
        action="/tickets"
        className="mb-4 flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          const v = String(new FormData(e.currentTarget).get("status") ?? "all");
          void navigate({ to: "/tickets", search: { status: v } });
        }}
      >
        <label className="text-sm" htmlFor="status-filter">Status</label>
        <select id="status-filter" data-testid="b-status-filter" name="status" defaultValue={status}
          className="rounded-md border bg-background px-2 py-1.5 text-sm">
          {FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        <button data-testid="b-filter-submit" type="submit" className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent">
          Filter
        </button>
        <span data-testid="b-filter-summary" className="ml-auto text-sm text-muted-foreground">{`Status: ${status}`}</span>
      </form>
      <div data-testid="b-ticket-list" className="space-y-3">
        {tickets.length === 0 && <p data-testid="b-ticket-empty" className="py-8 text-center text-muted-foreground">No tickets</p>}
        {tickets.map((t) => (
          <article key={t.id} data-testid="b-ticket-row" data-ticket-id={t.id} className="rounded-lg border bg-card p-4">
            <Link data-testid="b-ticket-link" to="/tickets/$id" params={{ id: t.id }}
              className="mb-2 block break-words font-medium underline-offset-4 hover:underline">
              {t.subject}
            </Link>
            <TicketFacts t={t}>
              <div>Messages: <span data-testid="b-ticket-message-count" className="font-medium text-foreground">{t.messageCount}</span></div>
            </TicketFacts>
          </article>
        ))}
      </div>
    </main>
  );
}
