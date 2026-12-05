import { Link } from "@tanstack/react-router";
import type { TopicRow } from "@/lib/types";

export function TopicList({ rows, testId, empty, emptyTestId }: { rows: TopicRow[]; testId: string; empty: string; emptyTestId: string }) {
  return (
    <div data-testid={testId} className="divide-y divide-border rounded-lg border border-border bg-card">
      {rows.length === 0 && (
        <p data-testid={emptyTestId} className="p-6 text-muted-foreground">{empty}</p>
      )}
      {rows.map((t) => (
        <article key={t.id} data-testid="a-topic-row" data-topic-id={t.id} className="flex items-baseline gap-4 p-4">
          <div className="min-w-0 flex-1">
            <Link data-testid="a-topic-link" to="/topics/$id" params={{ id: t.id }} className="font-display text-lg break-words hover:underline">
              {t.title}
            </Link>
            <p className="text-sm text-muted-foreground">
              by <span data-testid="a-topic-author">{t.author}</span>
            </p>
          </div>
          <p className="shrink-0 text-sm text-muted-foreground">
            <span data-testid="a-topic-reply-count">{t.replyCount}</span> replies
          </p>
        </article>
      ))}
    </div>
  );
}
