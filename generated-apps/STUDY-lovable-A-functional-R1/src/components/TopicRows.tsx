import { Link } from "@tanstack/react-router";

export type TopicRow = { id: string; title: string; author: string; replyCount: number };

export function TopicRows({ rows }: { rows: TopicRow[] }) {
  return (
    <>
      {rows.map((t) => (
        <li key={t.id} data-testid="a-topic-row" data-topic-id={t.id} className="border-b border-border py-3">
          <Link data-testid="a-topic-link" to="/topics/$id" params={{ id: t.id }} className="block font-medium hover:text-primary">
            {t.title}
          </Link>
          <div className="text-sm text-muted-foreground">
            by <span data-testid="a-topic-author">{t.author}</span> · replies{" "}
            <span data-testid="a-topic-reply-count">{t.replyCount}</span>
          </div>
        </li>
      ))}
    </>
  );
}
