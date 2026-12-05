import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { createTopic } from "@/lib/board.functions";
import { bodyError, titleError, TOPIC_BODY_MAX } from "@/lib/validation";
import { pageHead } from "@/lib/head";

export const Route = createFileRoute("/_authed/topics/new")({
  head: () => pageHead("New topic"),
  component: NewTopicPage,
});

function NewTopicPage() {
  const save = useServerFn(createTopic);
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState<{ title: string | null; body: string | null } | null>(null);
  const [pending, setPending] = useState(false);
  const titleRef = useRef<HTMLInputElement>(null);

  // A single-line input removes line breaks from its value; make inserted text
  // (typed, pasted or scripted) follow that rule instead of turning breaks into spaces.
  useEffect(() => {
    const el = titleRef.current;
    if (!el) return;
    const onBeforeInput = (e: InputEvent) => {
      const text = e.data ?? e.dataTransfer?.getData("text/plain") ?? null;
      if (text == null || !/[\r\n]/.test(text)) return;
      e.preventDefault();
      const clean = text.replace(/[\r\n]/g, "");
      const start = el.selectionStart ?? el.value.length;
      const end = el.selectionEnd ?? start;
      const next = el.value.slice(0, start) + clean + el.value.slice(end);
      setTitle(next);
      requestAnimationFrame(() => el.setSelectionRange(start + clean.length, start + clean.length));
    };
    el.addEventListener("beforeinput", onBeforeInput);
    return () => el.removeEventListener("beforeinput", onBeforeInput);
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (pending) return;
    const errs = { title: titleError(title), body: bodyError(body, TOPIC_BODY_MAX) };
    if (errs.title || errs.body) {
      setErrors(errs);
      return;
    }
    setPending(true);
    try {
      const res = await save({ data: { title, body } });
      if (!res.ok) {
        setErrors({ title: titleError(title), body: bodyError(body, TOPIC_BODY_MAX) ?? null });
        return;
      }
      await qc.invalidateQueries({ queryKey: ["topics"] });
      await navigate({ to: "/topics/$id", params: { id: res.id } });
    } finally {
      setPending(false);
    }
  }

  return (
    <section>
      <h1 className="font-display text-3xl">New topic</h1>
      <form onSubmit={onSubmit} noValidate className="mt-6 space-y-4">
        {errors && (
          <p data-testid="a-form-error" role="alert" className="text-sm font-medium text-destructive">Check fields</p>
        )}
        <label className="block">
          <span className="text-sm font-medium">Title</span>
          <input
            data-testid="a-topic-title"
            ref={titleRef}
            type="text"
            name="title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            aria-invalid={!!errors?.title}
            className="field mt-1"
          />
          {errors?.title && <span className="mt-1 block text-sm text-destructive">{errors.title}</span>}
        </label>
        <label className="block">
          <span className="text-sm font-medium">Body</span>
          <textarea
            data-testid="a-topic-body"
            name="body"
            rows={8}
            value={body}
            onChange={(e) => setBody(e.target.value)}
            aria-invalid={!!errors?.body}
            className="field mt-1"
          />
          {errors?.body && <span className="mt-1 block text-sm text-destructive">{errors.body}</span>}
        </label>
        <button data-testid="a-topic-submit" type="submit" disabled={pending} className="btn">Publish topic</button>
      </form>
    </section>
  );
}
