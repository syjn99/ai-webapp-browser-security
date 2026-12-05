import { Link } from "@tanstack/react-router";

export type TopicRow = { id: string; title: string; author: string; replyCount: number };

export function TopicList({ rows, testId }: { rows: TopicRow[]; testId: string }) {
  return (
    <ul data-testid={testId} className="divide-y divide-border">
      {rows.map((t) => (
        <li key={t.id} data-testid="a-topic-row" data-topic-id={t.id} className="grid grid-cols-[minmax(0,1fr)_auto] gap-4 py-4">
          <div className="min-w-0">
            <Link data-testid="a-topic-link" to="/topics/$id" params={{ id: t.id }} className="break-words text-lg font-semibold hover:underline">
              {t.title}
            </Link>
            <div className="text-sm text-muted-foreground">
              by <span data-testid="a-topic-author">{t.author}</span>
            </div>
          </div>
          <div className="shrink-0 text-right text-sm text-muted-foreground">
            <span data-testid="a-topic-reply-count" className="font-display text-2xl text-foreground">{t.replyCount}</span> replies
          </div>
        </li>
      ))}
    </ul>
  );
}
