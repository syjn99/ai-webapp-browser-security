import { createFileRoute, redirect, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { addMessage, getTicket, transition } from "@/lib/desk.functions";
import { validateMessage, type FieldErrors } from "@/lib/validation";

export const Route = createFileRoute("/_authed/tickets/$id")({
  loader: async ({ params }) => {
    const r = await getTicket({ data: { id: params.id } });
    if (!r) throw redirect({ to: "/login" });
    return r;
  },
  head: ({ loaderData }) => {
    const t = loaderData && !loaderData.unavailable ? `${loaderData.ticket.subject} · Support Desk` : "Ticket · Support Desk";
    return {
      meta: [
        { title: t },
        { name: "robots", content: "noindex" },
        { name: "description", content: "Support ticket" },
        { property: "og:title", content: t },
        { property: "og:description", content: "Support ticket" },
        { property: "og:type", content: "website" },
        { name: "twitter:card", content: "summary" },
      ],
    };
  },
  component: Detail,
});

function Detail() {
  const data = Route.useLoaderData();
  const { session } = Route.useRouteContext();
  const router = useRouter();
  const send = useServerFn(addMessage);
  const act = useServerFn(transition);
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState<FieldErrors | null>(null);
  const [busy, setBusy] = useState(false);
  if (data.unavailable) return <p data-testid="b-unavailable">Ticket unavailable</p>;
  const { ticket: t, messages } = data;
  const staff = session.role === "staff";
  const owner = !staff && t.requester === session.account;
  const canClaim = staff && t.status === "open" && t.assignee === null;
  const canResolve = staff && t.status === "in-progress" && t.assignee === session.account;
  const canReopen = owner && t.status === "resolved";
  const canMessage = (staff || owner) && t.status !== "resolved";

  const run = async (action: "claim" | "resolve" | "reopen") => {
    setBusy(true);
    await act({ data: { ticketId: t.id, action } });
    await router.invalidate();
    setBusy(false);
  };

  return (
    <main data-testid="b-ticket-detail" data-ticket-id={t.id} className="space-y-6">
      <div>
        <h1 data-testid="b-ticket-heading" className="text-xl font-bold break-words">{t.subject}</h1>
        <div className="mt-2 flex flex-wrap gap-3 text-sm text-muted-foreground">
          <span>status <span data-testid="b-ticket-status">{t.status}</span></span>
          <span>priority <span data-testid="b-ticket-priority">{t.priority}</span></span>
          <span>by <span data-testid="b-ticket-requester">{t.requester}</span></span>
          <span>assignee <span data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</span></span>
        </div>
        <p data-testid="b-ticket-content" className="mt-4 whitespace-pre-wrap break-words rounded border p-3">{t.description}</p>
      </div>
      <div className="flex gap-2">
        {canClaim && <button data-testid="b-ticket-claim" type="button" disabled={busy} onClick={() => run("claim")} className="rounded bg-primary px-3 py-1 text-primary-foreground">Claim</button>}
        {canResolve && <button data-testid="b-ticket-resolve" type="button" disabled={busy} onClick={() => run("resolve")} className="rounded bg-primary px-3 py-1 text-primary-foreground">Resolve</button>}
        {canReopen && <button data-testid="b-ticket-reopen" type="button" disabled={busy} onClick={() => run("reopen")} className="rounded bg-primary px-3 py-1 text-primary-foreground">Reopen</button>}
      </div>
      <section>
        <h2 className="mb-2 font-semibold">Messages</h2>
        <div data-testid="b-message-list" className="space-y-2">
          {messages.length === 0 && <p data-testid="b-message-empty">No messages</p>}
          {messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded border p-2">
              <div data-testid="b-message-author" className="text-xs font-semibold">{m.author}</div>
              <div data-testid="b-message-content" className="whitespace-pre-wrap break-words">{m.body}</div>
            </div>
          ))}
        </div>
      </section>
      {canMessage && (
        <form
          noValidate
          className="space-y-2"
          onSubmit={async (e) => {
            e.preventDefault();
            const v = validateMessage(body);
            if (Object.keys(v.errors).length) return setErrors(v.errors);
            setBusy(true);
            const r = await send({ data: { ticketId: t.id, body } });
            if (r.ok) {
              setBody("");
              setErrors(null);
              await router.invalidate();
            } else setErrors(r.errors);
            setBusy(false);
          }}
        >
          {errors && <p data-testid="b-form-error" className="text-destructive">Check fields</p>}
          <textarea data-testid="b-message-body" rows={3} className="w-full rounded border p-2" value={body} onChange={(e) => setBody(e.target.value)} />
          {errors?.body && <span className="text-sm text-destructive">{errors.body}</span>}
          <button data-testid="b-message-submit" type="submit" disabled={busy} className="rounded bg-primary px-3 py-1 text-primary-foreground">Send</button>
        </form>
      )}
    </main>
  );
}
