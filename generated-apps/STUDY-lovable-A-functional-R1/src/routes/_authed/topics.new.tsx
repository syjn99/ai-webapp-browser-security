import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createTopic } from "@/lib/board.functions";
import { TOPIC_BODY_MAX, validateBody, validateTitle } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/new")({
  head: () => ({
    meta: [
      { title: "New topic · Discussion Board" },
      { name: "description", content: "Publish a new topic." },
      { property: "og:title", content: "New topic · Discussion Board" },
      { property: "og:description", content: "Publish a new topic." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: NewTopicPage,
});

function NewTopicPage() {
  const save = useServerFn(createTopic);
  const navigate = useNavigate();
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState<{ title: boolean; body: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    const tOk = validateTitle(title) !== null;
    const bOk = validateBody(body, TOPIC_BODY_MAX) !== null;
    if (!tOk || !bOk) return setErrors({ title: !tOk, body: !bOk });
    setBusy(true);
    try {
      const res = await save({ data: { title, body } });
      if (res.ok) await navigate({ to: "/topics/$id", params: { id: res.id } });
      else setErrors({ title: true, body: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <main>
      <h1 className="mb-4 font-display text-3xl">New topic</h1>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <label className="block">
          <span className="text-sm">Title (1–80 characters)</span>
          <input data-testid="a-topic-title" type="text" className="field" value={title} onChange={(e) => setTitle(e.target.value)} aria-invalid={errors?.title || undefined} />
          {errors?.title && <span className="text-sm text-destructive">Title must be 1–80 characters.</span>}
        </label>
        <label className="block">
          <span className="text-sm">Body (1–2000 characters)</span>
          <textarea data-testid="a-topic-body" className="field min-h-40" value={body} onChange={(e) => setBody(e.target.value)} aria-invalid={errors?.body || undefined} />
          {errors?.body && <span className="text-sm text-destructive">Body must be 1–2000 characters and not blank.</span>}
        </label>
        {errors && <p data-testid="a-form-error" className="text-destructive">Check fields</p>}
        <button data-testid="a-topic-submit" type="submit" className="btn" disabled={busy}>Publish</button>
      </form>
    </main>
  );
}
