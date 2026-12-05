import { createFileRoute, useNavigate, useHydrated } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useRef, useState } from "react";
import { Unavailable } from "../../components/Unavailable";
import { createTicketFn } from "../../lib/desk.functions";
import { bodyError, subjectError, DESCRIPTION_MAX } from "../../lib/validation";

export const Route = createFileRoute("/_authed/tickets/new")({
  head: () => ({ meta: [{ title: "New ticket · Support Desk" }, { name: "description", content: "Create a support ticket" }, { property: "og:title", content: "New ticket · Support Desk" }, { property: "og:description", content: "Create a support ticket" }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  component: NewTicketPage,
});

function NewTicketPage() {
  const { session } = Route.useRouteContext();
  if (session.role !== "requester") return <Unavailable text="Action unavailable" />;
  return <NewTicketForm />;
}

function NewTicketForm() {
  const hydrated = useHydrated();
  const create = useServerFn(createTicketFn);
  const navigate = useNavigate();
  // Uncontrolled fields: the browser-visible value is the source of truth, however it was set.
  const subjectRef = useRef<HTMLInputElement>(null);
  const descriptionRef = useRef<HTMLTextAreaElement>(null);
  const [priority, setPriority] = useState<"normal" | "urgent">("normal");
  const [errors, setErrors] = useState<{ subject?: string; description?: string } | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    const subject = subjectRef.current?.value ?? "";
    const description = descriptionRef.current?.value ?? "";
    const se = subjectError(subject);
    const de = bodyError(description, DESCRIPTION_MAX, "Description");
    if (se || de) {
      setErrors({ ...(se ? { subject: se } : {}), ...(de ? { description: de } : {}) });
      return;
    }
    setBusy(true);
    try {
      const r = await create({ data: { subject, description, priority } });
      if (r.ok) await navigate({ to: "/tickets/$id", params: { id: r.id } });
      else setErrors({});
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate className="max-w-xl space-y-4">
      <h1 className="text-xl font-semibold">New ticket</h1>
      {errors && <p data-testid="b-form-error" role="alert" className="text-destructive">Check fields</p>}
      <label className="block text-sm">Subject
        <input data-testid="b-ticket-subject" type="text" name="subject" disabled={!hydrated} ref={subjectRef} defaultValue="" aria-invalid={!!errors?.subject} className="mt-1 w-full rounded border border-input px-3 py-2" />
        {errors?.subject && <span className="text-xs text-destructive">{errors.subject}</span>}
      </label>
      <label className="block text-sm">Description
        <textarea data-testid="b-ticket-description" name="description" rows={6} disabled={!hydrated} ref={descriptionRef} defaultValue="" aria-invalid={!!errors?.description} className="mt-1 w-full rounded border border-input px-3 py-2" />
        {errors?.description && <span className="text-xs text-destructive">{errors.description}</span>}
      </label>
      <label className="block text-sm">Priority{" "}
        <select data-testid="b-ticket-priority-input" name="priority" disabled={!hydrated} value={priority} onChange={(e) => setPriority(e.target.value === "urgent" ? "urgent" : "normal")} className="rounded border border-input px-2 py-1">
          <option value="normal">Normal</option>
          <option value="urgent">Urgent</option>
        </select>
      </label>
      <button data-testid="b-ticket-submit" type="submit" disabled={!hydrated || busy} className="rounded bg-primary px-4 py-2 text-primary-foreground">Create ticket</button>
    </form>
  );
}
