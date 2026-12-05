import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Link, useRouter } from "../router.jsx";
import { normalizeQuery } from "../shared/validation.js";
import TopicRow from "./TopicRow.jsx";

export default function TopicsPage({ search, navKey }) {
  const { navigate } = useRouter();
  const applied = normalizeQuery(new URLSearchParams(search).get("q") ?? "");
  const [input, setInput] = useState(applied);
  const [topics, setTopics] = useState(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    setInput(applied);
    setTopics(null);
    setError(false);
    let cancelled = false;
    const qs = applied ? `?${new URLSearchParams({ q: applied })}` : "";
    api("GET", `/api/topics${qs}`)
      .then((r) => {
        if (cancelled) return;
        if (r.ok) setTopics(r.data.topics);
        else setError(true);
      })
      .catch(() => !cancelled && setError(true));
    return () => {
      cancelled = true;
    };
  }, [applied, navKey]);

  const submit = (e) => {
    e.preventDefault();
    const q = normalizeQuery(input);
    navigate(q ? `/topics?${new URLSearchParams({ q })}` : "/topics");
  };

  return (
    <section>
      <div className="mb-4 flex items-center justify-between">
        <h1 className="text-2xl font-semibold">Topics</h1>
        <Link to="/topics/new" data-testid="a-new-topic" className="rounded border bg-gray-100 px-3 py-1">
          New topic
        </Link>
      </div>
      <form onSubmit={submit} role="search" className="mb-2 flex gap-2">
        <input
          data-testid="a-search-query"
          type="search"
          name="q"
          aria-label="Search topics"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          className="flex-1 rounded border px-2 py-1"
        />
        <button data-testid="a-search-submit" type="submit" className="rounded border bg-gray-100 px-3 py-1">
          Search
        </button>
      </form>
      <p data-testid="a-search-summary" className="mb-2 whitespace-pre-wrap text-sm text-gray-700">
        {`Search: ${applied}`}
      </p>
      {error && <p role="alert">Could not load topics.</p>}
      <ul data-testid="a-topic-list">
        {topics && topics.map((t) => <TopicRow key={t.id} topic={t} />)}
      </ul>
      {topics && topics.length === 0 && <p data-testid="a-topic-empty">No topics</p>}
    </section>
  );
}
