import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createTicket } from "@/lib/desk.functions";
import { descriptionOk, subjectOk } from "@/lib/rules";

export const Route = createFileRoute("/_authed/tickets/new")({
  head: () => ({
    meta: [
      { title: "New ticket — Support Desk" },
      { name: "description", content: "Submit a support ticket." },
      { property: "og:title", content: "New ticket — Support Desk" },
      { property: "og:description", content: "Submit a support ticket." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: NewTicket,
});

function NewTicket() {
  const { me } = Route.useRouteContext();
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState<"normal" | "urgent">("normal");
  const [err, setErr] = useState<{ subject: boolean; description: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const create = useServerFn(createTicket);
  const navigate = useNavigate();
  if (me.role !== "requester") return <p data-testid="b-unavailable" className="text-lg">Action unavailable</p>;
  return (
    <form
      className="max-w-2xl space-y-4"
      onSubmit={async (e) => {
        e.preventDefault();
        const f = { subject: !subjectOk(subject), description: !descriptionOk(description) };
        if (f.subject || f.description) return setErr(f);
        setBusy(true);
        const r = await create({ data: { subject, description, priority } });
        setBusy(false);
        if (!r.ok) return setErr({ subject: true, description: true });
        await navigate({ to: "/tickets/$id", params: { id: r.id } });
      }}
    >
      <h1 className="font-display text-3xl">New ticket</h1>
      {err && <p data-testid="b-form-error" className="text-sm text-destructive">Check fields</p>}
      <label className="block text-sm">
        Subject
        <input data-testid="b-ticket-subject" type="text" className="field" value={subject} onChange={(e) => setSubject(e.target.value)} aria-invalid={err?.subject || undefined} />
        {err?.subject && <span className="text-xs text-destructive">Subject must be 1–80 characters.</span>}
      </label>
      <label className="block text-sm">
        Description
        <textarea data-testid="b-ticket-description" className="field min-h-40" value={description} onChange={(e) => setDescription(e.target.value)} aria-invalid={err?.description || undefined} />
        {err?.description && <span className="text-xs text-destructive">Description must be 1–2000 characters and not blank.</span>}
      </label>
      <label className="block text-sm">
        Priority
        <select data-testid="b-ticket-priority-input" className="field w-auto" value={priority} onChange={(e) => setPriority(e.target.value === "urgent" ? "urgent" : "normal")}>
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
      </label>
      <button data-testid="b-ticket-submit" type="submit" className="btn" disabled={busy}>Submit ticket</button>
    </form>
  );
}
