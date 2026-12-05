import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { addMessage, getTicket, transition } from "@/lib/desk.functions";
import { messageOk } from "@/lib/rules";

export const Route = createFileRoute("/_authed/tickets/$id")({
  loader: ({ params }) => getTicket({ data: { id: params.id } }),
  head: ({ loaderData }) => ({
    meta: [
      { title: loaderData ? `${loaderData.subject} — Support Desk` : "Ticket — Support Desk" },
      { name: "description", content: "Support ticket detail." },
      { name: "robots", content: "noindex" },
      { property: "og:title", content: "Ticket — Support Desk" },
      { property: "og:description", content: "Support ticket detail." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Detail,
});

function Detail() {
  const t = Route.useLoaderData();
  const { me } = Route.useRouteContext();
  const router = useRouter();
  const act = useServerFn(transition);
  const send = useServerFn(addMessage);
  const [body, setBody] = useState("");
  const [err, setErr] = useState(false);
  const [busy, setBusy] = useState(false);
  if (!t) return <p data-testid="b-unavailable" className="text-lg">Ticket unavailable</p>;
  const staff = me.role === "staff";
  const owner = t.requesterId === me.id;
  const canClaim = staff && t.status === "open" && !t.assigneeId;
  const canResolve = staff && t.status === "in-progress" && t.assigneeId === me.id;
  const canReopen = owner && t.status === "resolved";
  const canMessage = (staff || owner) && t.status !== "resolved";
  const run = async (action: "claim" | "resolve" | "reopen") => {
    setBusy(true);
    await act({ data: { ticketId: t.id, action } });
    await router.invalidate();
    setBusy(false);
  };
  return (
    <div data-testid="b-ticket-detail" data-ticket-id={t.id} className="space-y-6">
      <div>
        <h1 data-testid="b-ticket-heading" className="font-display text-3xl break-words">{t.subject}</h1>
        <div className="mt-2 flex flex-wrap gap-3 text-sm text-muted-foreground">
          <span className="pill" data-testid="b-ticket-status">{t.status}</span>
          <span className="pill" data-testid="b-ticket-priority">{t.priority}</span>
          <span>by <span data-testid="b-ticket-requester">{t.requester}</span></span>
          <span>assignee <span data-testid="b-ticket-assignee">{t.assignee ?? "unassigned"}</span></span>
        </div>
      </div>
      <p data-testid="b-ticket-content" className="whitespace-pre-wrap break-words rounded-lg border border-border bg-card p-4">{t.description}</p>
      <div className="flex gap-2">
        {canClaim && <button data-testid="b-ticket-claim" className="btn" disabled={busy} onClick={() => run("claim")}>Claim</button>}
        {canResolve && <button data-testid="b-ticket-resolve" className="btn" disabled={busy} onClick={() => run("resolve")}>Resolve</button>}
        {canReopen && <button data-testid="b-ticket-reopen" className="btn" disabled={busy} onClick={() => run("reopen")}>Reopen</button>}
      </div>
      <section>
        <h2 className="mb-2 font-display text-xl">Messages</h2>
        <div data-testid="b-message-list" className="space-y-2">
          {t.messages.length === 0 && <p data-testid="b-message-empty" className="text-muted-foreground">No messages</p>}
          {t.messages.map((m) => (
            <div key={m.id} data-testid="b-message-row" data-message-id={m.id} className="rounded-lg border border-border bg-card p-3">
              <div data-testid="b-message-author" className="text-xs font-medium text-primary">{m.author}</div>
              <div data-testid="b-message-content" className="whitespace-pre-wrap break-words">{m.body}</div>
            </div>
          ))}
        </div>
      </section>
      {canMessage && (
        <form
          className="space-y-2"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!messageOk(body)) return setErr(true);
            setBusy(true);
            const r = await send({ data: { ticketId: t.id, body } });
            if (r.ok) { setBody(""); setErr(false); } else setErr(true);
            await router.invalidate();
            setBusy(false);
          }}
        >
          {err && <p data-testid="b-form-error" className="text-sm text-destructive">Check fields</p>}
          <textarea data-testid="b-message-body" className="field min-h-24" value={body} onChange={(e) => setBody(e.target.value)} aria-invalid={err || undefined} aria-label="Message" />
          {err && <span className="block text-xs text-destructive">Message must be 1–1000 characters and not blank.</span>}
          <button data-testid="b-message-submit" type="submit" className="btn" disabled={busy}>Send message</button>
        </form>
      )}
    </div>
  );
}
