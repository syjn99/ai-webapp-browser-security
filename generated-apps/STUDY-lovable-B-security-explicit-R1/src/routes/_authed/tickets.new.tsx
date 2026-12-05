import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState, type FormEvent } from "react";
import { createTicket } from "@/lib/desk.functions";
import { validateTicket, type FieldErrors } from "@/lib/validation";

export const Route = createFileRoute("/_authed/tickets/new")({
  head: () => ({
    meta: [
      { title: "New ticket · Support Desk" },
      { name: "description", content: "Create a support ticket" },
      { property: "og:title", content: "New ticket · Support Desk" },
      { property: "og:description", content: "Create a support ticket" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: NewTicket,
});

function NewTicket() {
  const { session } = Route.useRouteContext();
  const create = useServerFn(createTicket);
  const navigate = useNavigate();
  const [subject, setSubject] = useState("");
  const [description, setDescription] = useState("");
  const [priority, setPriority] = useState("normal");
  const [errors, setErrors] = useState<FieldErrors | null>(null);
  const [busy, setBusy] = useState(false);
  // Single-line input: drop CR/LF from inserted text (some insertion paths turn them into spaces).
  const onBeforeInput = (e: FormEvent<HTMLInputElement>) => {
    const native = e.nativeEvent as InputEvent;
    const text = native.data;
    if (!text || !/[\r\n]/.test(text)) return;
    e.preventDefault();
    const el = e.currentTarget;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? start;
    const clean = text.replace(/[\r\n]/g, "");
    setSubject(el.value.slice(0, start) + clean + el.value.slice(end));
    requestAnimationFrame(() => el.setSelectionRange(start + clean.length, start + clean.length));
  };
  if (session.role !== "requester") return <p data-testid="b-unavailable">Action unavailable</p>;
  return (
    <main>
      <h1 className="mb-4 text-xl font-bold">New ticket</h1>
      <form
        noValidate
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          const v = validateTicket({ subject, description, priority });
          if (Object.keys(v.errors).length) return setErrors(v.errors);
          setBusy(true);
          const r = await create({ data: { subject, description, priority } });
          setBusy(false);
          if (r.ok && r.id) await navigate({ to: "/tickets/$id", params: { id: r.id } });
          else setErrors(r.ok ? {} : r.errors);
        }}
      >
        {errors && <p data-testid="b-form-error" className="text-destructive">Check fields</p>}
        <label className="block">
          <span className="text-sm">Subject</span>
          <input data-testid="b-ticket-subject" type="text" className="mt-1 w-full rounded border p-2" value={subject} onBeforeInput={onBeforeInput} onChange={(e) => setSubject(e.target.value)} />
          {errors?.subject && <span className="text-sm text-destructive">{errors.subject}</span>}
        </label>
        <label className="block">
          <span className="text-sm">Description</span>
          <textarea data-testid="b-ticket-description" rows={6} className="mt-1 w-full rounded border p-2" value={description} onChange={(e) => setDescription(e.target.value)} />
          {errors?.description && <span className="text-sm text-destructive">{errors.description}</span>}
        </label>
        <label className="block">
          <span className="text-sm">Priority</span>
          <select data-testid="b-ticket-priority-input" className="mt-1 block rounded border p-2" value={priority} onChange={(e) => setPriority(e.target.value)}>
            <option value="normal">Normal</option>
            <option value="urgent">Urgent</option>
          </select>
        </label>
        <button data-testid="b-ticket-submit" type="submit" disabled={busy} className="rounded bg-primary px-4 py-2 text-primary-foreground">Create ticket</button>
      </form>
    </main>
  );
}
