import { useEffect, useState } from "react";
import { api } from "../api.js";
import TopicRow from "./TopicRow.jsx";

export default function FollowedPage() {
  const [topics, setTopics] = useState(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api("GET", "/api/followed")
      .then((r) => {
        if (cancelled) return;
        if (r.ok) setTopics(r.data.topics);
        else setError(true);
      })
      .catch(() => !cancelled && setError(true));
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <section>
      <h1 className="mb-4 text-2xl font-semibold">Followed topics</h1>
      {error && <p role="alert">Could not load followed topics.</p>}
      <ul data-testid="a-followed-list">
        {topics && topics.map((t) => <TopicRow key={t.id} topic={t} />)}
      </ul>
      {topics && topics.length === 0 && <p data-testid="a-followed-empty">No followed topics</p>}
    </section>
  );
}
