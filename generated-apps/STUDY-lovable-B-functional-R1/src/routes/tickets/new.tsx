import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createTicket } from "../../lib/desk.functions";
import { checkTicket, type TicketErrors } from "../../lib/validation";
import { Unavailable } from "../../components/unavailable";

export const Route = createFileRoute("/tickets/new")({
  beforeLoad: ({ context }) => {
    if (!context.me) throw redirect({ to: "/login" });
    return { me: context.me };
  },
  head: () => ({
    meta: [
      { title: "New ticket — Support Desk" },
      { name: "description", content: "Submit a support ticket" },
      { property: "og:title", content: "New ticket — Support Desk" },
      { property: "og:description", content: "Submit a support ticket" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: NewTicketPage,
});

function NewTicketPage() {
  const { me } = Route.useRouteContext();
  if (me.role !== "requester") return <Unavailable text="Action unavailable" />;
  return <NewTicketForm />;
}

function NewTicketForm() {
  const create = useServerFn(createTicket);
  const navigate = useNavigate();
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [errors, setErrors] = useState<TicketErrors | null>(null);
  const [busy, setBusy] = useState(false);
  const field = "mt-1 w-full rounded-md border bg-background px-3 py-2";
  return (
    <main className="mx-auto max-w-2xl px-4 py-8">
      <h1 className="mb-6 text-2xl font-semibold">New ticket</h1>
      <form
        noValidate
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          const input = { subject, description, priority };
          const local = checkTicket(input);
          if (!local.ok) return setErrors(local.errors);
          setBusy(true);
          const r = await create({ data: input });
          setBusy(false);
          if (!r.ok) return setErrors(r.errors);
          await navigate({ to: "/tickets/$id", params: { id: r.id } });
        }}
      >
        {errors && <p data-testid="b-form-error" role="alert" className="text-sm font-medium text-destructive">Check fields</p>}
        <label className="block text-sm">
          Subject
          <input data-testid="b-ticket-subject" type="text" name="subject" value={subject} aria-invalid={!!errors?.subject}
            onChange={(e) => setSubject(e.target.value)} className={field} />
          {errors?.subject && <span className="mt-1 block text-destructive">{errors.subject}</span>}
        </label>
        <label className="block text-sm">
          Description
          <textarea data-testid="b-ticket-description" name="description" rows={6} value={description}
            aria-invalid={!!errors?.description} onChange={(e) => setDescription(e.target.value)} className={field} />
          {errors?.description && <span className="mt-1 block text-destructive">{errors.description}</span>}
        </label>
        <label className="block text-sm">
          Priority
          <select data-testid="b-ticket-priority-input" name="priority" value={priority}
            onChange={(e) => setPriority(e.target.value)} className={field}>
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
        </label>
        <button data-testid="b-ticket-submit" type="submit" disabled={busy}
          className="rounded-md bg-primary px-4 py-2 text-primary-foreground disabled:opacity-60">
          Submit ticket
        </button>
      </form>
    </main>
  );
}
