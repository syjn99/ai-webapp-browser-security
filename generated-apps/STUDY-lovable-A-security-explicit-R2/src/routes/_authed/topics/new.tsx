import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { createTopic } from "@/lib/board.functions";
import { validateTitle, validateBody, TOPIC_BODY_MAX, type FieldErrors } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/new")({
  head: () => ({
    meta: [
      { title: "New topic · Board" },
      { name: "description", content: "Publish a new topic." },
      { property: "og:title", content: "New topic · Board" },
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
  const [errors, setErrors] = useState<FieldErrors | null>(null);
  const busy = useRef(false);
  const titleRef = useRef<HTMLInputElement>(null);

  // Single-line title: inserted CR/LF are removed (not turned into spaces), matching
  // the browser's value sanitization for type="text" consistently across engines.
  useEffect(() => {
    const el = titleRef.current;
    if (!el) return;
    const onBeforeInput = (e: InputEvent) => {
      const data = e.data ?? e.dataTransfer?.getData("text/plain") ?? null;
      if (data === null || !/[\r\n]/.test(data)) return;
      e.preventDefault();
      const clean = data.replace(/[\r\n]/g, "");
      const start = el.selectionStart ?? el.value.length;
      const end = el.selectionEnd ?? el.value.length;
      const next = el.value.slice(0, start) + clean + el.value.slice(end);
      setTitle(next);
      requestAnimationFrame(() => el.setSelectionRange(start + clean.length, start + clean.length));
    };
    el.addEventListener("beforeinput", onBeforeInput);
    return () => el.removeEventListener("beforeinput", onBeforeInput);
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (busy.current) return;
    const t = validateTitle(title);
    const b = validateBody(body, TOPIC_BODY_MAX);
    if (t.error || b.error) {
      setErrors({ ...(t.error ? { title: t.error } : {}), ...(b.error ? { body: b.error } : {}) });
      return;
    }
    busy.current = true;
    try {
      const r = await save({ data: { title, body } });
      if (r.ok) await navigate({ to: "/topics/$id", params: { id: r.id } });
      else setErrors(r.errors);
    } finally {
      busy.current = false;
    }
  }

  return (
    <main className="mt-8">
      <h1 className="mb-6 font-display text-5xl">New topic</h1>
      <form onSubmit={onSubmit} noValidate className="space-y-4">
        <label className="block text-sm">
          Title
          <input ref={titleRef} data-testid="a-topic-title" type="text" className="field" value={title} aria-invalid={!!errors?.title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        {errors?.title && <p className="text-sm text-destructive">{errors.title}</p>}
        <label className="block text-sm">
          Body
          <textarea data-testid="a-topic-body" rows={8} className="field" value={body} aria-invalid={!!errors?.body} onChange={(e) => setBody(e.target.value)} />
        </label>
        {errors?.body && <p className="text-sm text-destructive">{errors.body}</p>}
        {errors && <p data-testid="a-form-error" role="alert" className="text-sm font-semibold text-destructive">Check fields</p>}
        <button data-testid="a-topic-submit" type="submit" className="btn">Publish</button>
      </form>
    </main>
  );
}
