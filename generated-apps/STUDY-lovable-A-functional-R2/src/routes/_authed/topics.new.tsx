import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { createTopic } from "@/lib/board.functions";
import { TOPIC_BODY_MAX, bodyError, titleError } from "@/lib/validation";

export const Route = createFileRoute("/_authed/topics/new")({
  head: () => ({
    meta: [
      { title: "New topic — Shared Board" },
      { name: "description", content: "Publish a new topic." },
      { property: "og:title", content: "New topic — Shared Board" },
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
  const [errors, setErrors] = useState<{ title: string | null; body: string | null } | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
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
        setErrors({ title: titleError(title), body: bodyError(body, TOPIC_BODY_MAX) });
        return;
      }
      await navigate({ to: "/topics/$id", params: { id: res.id } });
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={onSubmit} noValidate className="space-y-4">
      <h1 className="text-2xl font-bold">New topic</h1>
      {errors && (
        <p data-testid="a-form-error" role="alert" className="text-sm text-destructive">
          Check fields
        </p>
      )}
      <label className="block text-sm font-medium">
        Title
        <input
          data-testid="a-topic-title"
          type="text"
          className="mt-1 w-full rounded-md border border-input bg-background px-3 py-2"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          aria-invalid={!!errors?.title}
        />
        {errors?.title && <span className="mt-1 block text-destructive">{errors.title}</span>}
      </label>
      <label className="block text-sm font-medium">
        Body
        <textarea
          data-testid="a-topic-body"
          rows={8}
          className="mt-1 w-full rounded-md border border-input bg-background px-3 py-2"
          value={body}
          onChange={(e) => setBody(e.target.value)}
          aria-invalid={!!errors?.body}
        />
        {errors?.body && <span className="mt-1 block text-destructive">{errors.body}</span>}
      </label>
      <button
        data-testid="a-topic-submit"
        type="submit"
        disabled={pending}
        className="rounded-md bg-primary px-4 py-2 font-medium text-primary-foreground"
      >
        Publish
      </button>
    </form>
  );
}
