import { createFileRoute, redirect, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { addMessage, getTicket, transitionTicket } from "../../lib/desk.functions";
import { MESSAGE_MAX, checkBody } from "../../lib/validation";
import { TicketFacts } from "../../components/ticket-fields";
import { Unavailable } from "../../components/unavailable";

export const Route = createFileRoute("/tickets/$id")({
  beforeLoad: ({ context }) => {
    if (!context.me) throw redirect({ to: "/login" });
  },
  loader: ({ params }) => getTicket({ data: { id: params.id } }),
  head: ({ loaderData }) => {
    const title = loaderData ? `${loaderData.ticket.subject} — Support Desk` : "Ticket — Support Desk";
    return {
      meta: [
        { title },
        { name: "description", content: "Support ticket detail" },
        { name: "robots", content: "noindex" },
        { property: "og:title", content: title },
        { property: "og:description", content: "Support ticket detail" },
        { property: "og:type", content: "website" },
        { name: "twitter:card", content: "summary" },
      ],
    };
  },
  component: TicketPage,
});

function TicketPage() {
  const data = Route.useLoaderData();
  const router = useRouter();
  const transition = useServerFn(transitionTicket);
  const [busy, setBusy] = useState(false);
  if (!data) return <Unavailable text="Ticket unavailable" />;
  const { ticket: t, messages, can } = data;
  const act = async (action: "claim" | "resolve" | "reopen") => {
    setBusy(true);
    await transition({ data: { id: t.id, action } });
    await router.invalidate();
    setBusy(false);
  };
  const btn = "rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-60";
  return (
    <main className="mx-auto max-w-3xl px-4 py-8">
      <section data-testid="b-ticket-detail" data-ticket-id={t.id} className="space-y-6">
        <div className="space-y-3">
          <h1 data-testid="b-ticket-heading" className="break-words text-2xl font-semibold">{t.subject}</h1>
          <TicketFacts t={t} />
          <p data-testid="b-ticket-content" className="whitespace-pre-wrap break-words rounded-lg border bg-card p-4">{t.description}</p>
          <div className="flex gap-2">
            {can.claim && <button data-testid="b-ticket-claim" type="button" disabled={busy} className={btn} onClick={() => act("claim")}>Claim</button>}
            {can.resolve && <button data-testid="b-ticket-resolve" type="button" disabled={busy} className={btn} onClick={() => act("resolve")}>Resolve</button>}
            {can.reopen && <button data-testid="b-ticket-reopen" type="button" disabled={busy} className={btn} onClick={() => act("reopen")}>Reopen</button>}
          </div>
        </div>
        <div>
          <h2 className="mb-3 text-lg font-semibold">Messages</h2>
          <div data-testid="b-message-list" className="space-y-3">
            {messages.length === 0 && <p data-testid="b-message-empty" className="text-muted-foreground">No messages</p>}
            {messages.map((m) => (
              <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded-lg border p-3">
                <div data-testid="b-message-author" className="mb-1 text-sm font-medium">{m.author}</div>
                <p data-testid="b-message-content" className="whitespace-pre-wrap break-words">{m.body}</p>
              </div>
            ))}
          </div>
        </div>
        {can.message && <MessageForm id={t.id} />}
      </section>
    </main>
  );
}

function MessageForm({ id }: { id: string }) {
  const send = useServerFn(addMessage);
  const router = useRouter();
  const [body, setBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  return (
    <form
      noValidate
      className="space-y-2"
      onSubmit={async (e) => {
        e.preventDefault();
        const local = checkBody(body, MESSAGE_MAX, "Message");
        if (local.error) return setError(local.error);
        setBusy(true);
        const r = await send({ data: { id, body } });
        if (!r.ok) {
          setBusy(false);
          return setError(r.error ?? "Message could not be added.");
        }
        setError(null);
        setBody("");
        await router.invalidate();
        setBusy(false);
      }}
    >
      {error && <p data-testid="b-form-error" role="alert" className="text-sm font-medium text-destructive">Check fields</p>}
      <label className="block text-sm">
        Add a message
        <textarea data-testid="b-message-body" name="body" rows={4} value={body} aria-invalid={!!error}
          onChange={(e) => setBody(e.target.value)} className="mt-1 w-full rounded-md border bg-background px-3 py-2" />
        {error && <span className="mt-1 block text-destructive">{error}</span>}
      </label>
      <button data-testid="b-message-submit" type="submit" disabled={busy}
        className="rounded-md bg-primary px-4 py-2 text-primary-foreground disabled:opacity-60">
        Send
      </button>
    </form>
  );
}
