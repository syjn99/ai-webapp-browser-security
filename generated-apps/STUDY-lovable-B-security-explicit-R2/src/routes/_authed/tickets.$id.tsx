import { createFileRoute, useRouter, useHydrated } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useRef, useState } from "react";
import { Unavailable } from "../../components/Unavailable";
import { addMessageFn, getTicketFn, transitionFn } from "../../lib/desk.functions";
import type { TicketView } from "../../lib/desk.server";
import { bodyError, MESSAGE_MAX } from "../../lib/validation";

export const Route = createFileRoute("/_authed/tickets/$id")({
  loader: ({ params }) => getTicketFn({ data: { id: params.id } }),
  head: () => ({ meta: [{ title: "Ticket · Support Desk" }, { name: "description", content: "Support ticket detail" }, { property: "og:title", content: "Ticket · Support Desk" }, { property: "og:description", content: "Support ticket detail" }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: TicketPage,
});

function TicketPage() {
  const data = Route.useLoaderData();
  if (!data) return <Unavailable text="Ticket unavailable" />;
  return <TicketDetail key={data.ticket.id} data={data} />;
}

type Data = TicketView;

function TicketDetail({ data }: { data: Data }) {
  const { ticket: t, messages, can } = data;
  const router = useRouter();
  const hydrated = useHydrated();
  const move = useServerFn(transitionFn);
  const send = useServerFn(addMessageFn);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function act(action: "claim" | "resolve" | "reopen") {
    setBusy(true);
    try {
      await move({ data: { ticketId: t.id, action } });
      await router.invalidate();
    } finally {
      setBusy(false);
    }
  }

  async function onMessage(e: React.FormEvent) {
    e.preventDefault();
    const body = bodyRef.current?.value ?? "";
    const err = bodyError(body, MESSAGE_MAX, "Message");
    if (err) { setError(err); return; }
    setBusy(true);
    try {
      const r = await send({ data: { ticketId: t.id, body } });
      if (r.ok) { if (bodyRef.current) bodyRef.current.value = ""; setError(null); await router.invalidate(); }
      else setError("Message could not be added");
    } finally {
      setBusy(false);
    }
  }

  const btn = "rounded bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-60";
  return (
    <article data-testid="b-ticket-detail" data-ticket-id={t.id} className="space-y-6">
      <div>
        <h1 data-testid="b-ticket-heading" className="text-2xl font-semibold break-words whitespace-pre-wrap">{t.subject}</h1>
        <dl className="mt-2 flex flex-wrap gap-4 text-sm text-muted-foreground">
          <div>status <b data-testid="b-ticket-status">{t.status}</b></div>
          <div>priority <b data-testid="b-ticket-priority">{t.priority}</b></div>
          <div>requester <b data-testid="b-ticket-requester">{t.requester}</b></div>
          <div>assignee <b data-testid="b-ticket-assignee">{t.assignee}</b></div>
        </dl>
      </div>
      <p data-testid="b-ticket-content" className="break-words whitespace-pre-wrap">{t.description}</p>
      <div className="flex gap-2">
        {can.claim && <button data-testid="b-ticket-claim" type="button" disabled={!hydrated || busy} onClick={() => act("claim")} className={btn}>Claim</button>}
        {can.resolve && <button data-testid="b-ticket-resolve" type="button" disabled={!hydrated || busy} onClick={() => act("resolve")} className={btn}>Resolve</button>}
        {can.reopen && <button data-testid="b-ticket-reopen" type="button" disabled={!hydrated || busy} onClick={() => act("reopen")} className={btn}>Reopen</button>}
      </div>
      <section>
        <h2 className="mb-2 font-semibold">Messages</h2>
        <div data-testid="b-message-list" className="space-y-2">
          {messages.length === 0 && <p data-testid="b-message-empty" className="text-muted-foreground">No messages</p>}
          {messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border border-border p-3">
              <div data-testid="b-message-author" className="text-xs font-semibold">{m.author}</div>
              <div data-testid="b-message-content" className="break-words whitespace-pre-wrap">{m.body}</div>
            </div>
          ))}
        </div>
      </section>
      {can.message && (
        <form onSubmit={onMessage} noValidate className="space-y-2">
          {error && <p data-testid="b-form-error" role="alert" className="text-destructive">Check fields</p>}
          {error && <p className="text-xs text-destructive">{error}</p>}
          <textarea data-testid="b-message-body" name="body" rows={4} disabled={!hydrated} ref={bodyRef} defaultValue="" aria-invalid={!!error} className="w-full rounded border border-input px-3 py-2" />
          <button data-testid="b-message-submit" type="submit" disabled={!hydrated || busy} className={btn}>Send message</button>
        </form>
      )}
    </article>
  );
}
