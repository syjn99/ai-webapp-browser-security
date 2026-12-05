import { useRef, useState } from "react";
import { api } from "../api.js";
import { useRouter } from "../router.jsx";
import { LIMITS, validateBody, validateTitle } from "../shared/validation.js";

export default function NewTopicPage() {
  const { navigate } = useRouter();
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [errors, setErrors] = useState(null);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  const submit = async (e) => {
    e.preventDefault();
    if (inFlight.current) return;
    const t = validateTitle(title);
    const b = validateBody(body, LIMITS.topicBody);
    if (!t.ok || !b.ok) {
      setErrors({ ...(t.ok ? {} : { title: t.error }), ...(b.ok ? {} : { body: b.error }) });
      return;
    }
    inFlight.current = true;
    setBusy(true);
    try {
      const r = await api("POST", "/api/topics", { title, body });
      if (r.ok && r.data?.id) {
        navigate(`/topics/${encodeURIComponent(r.data.id)}`);
        return;
      }
      setErrors(r.data?.fields || { form: "Could not create topic." });
    } catch {
      setErrors({ form: "Could not create topic." });
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  return (
    <section>
      <h1 className="mb-4 text-2xl font-semibold">New topic</h1>
      <form onSubmit={submit} noValidate className="flex flex-col gap-3">
        {errors && (
          <p data-testid="a-form-error" role="alert" className="text-red-700">
            Check fields
          </p>
        )}
        <label className="flex flex-col gap-1">
          Title (1–{LIMITS.title} characters)
          <input
            data-testid="a-topic-title"
            type="text"
            name="title"
            value={title}
            aria-invalid={errors?.title ? "true" : undefined}
            aria-describedby={errors?.title ? "title-error" : undefined}
            onChange={(e) => setTitle(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        {errors?.title && (
          <p id="title-error" className="text-sm text-red-700">
            {errors.title}
          </p>
        )}
        <label className="flex flex-col gap-1">
          Body (1–{LIMITS.topicBody} characters)
          <textarea
            data-testid="a-topic-body"
            name="body"
            rows={6}
            value={body}
            aria-invalid={errors?.body ? "true" : undefined}
            aria-describedby={errors?.body ? "body-error" : undefined}
            onChange={(e) => setBody(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        {errors?.body && (
          <p id="body-error" className="text-sm text-red-700">
            {errors.body}
          </p>
        )}
        <button data-testid="a-topic-submit" type="submit" disabled={busy} className="self-start rounded border bg-gray-100 px-3 py-1">
          Publish topic
        </button>
      </form>
    </section>
  );
}
