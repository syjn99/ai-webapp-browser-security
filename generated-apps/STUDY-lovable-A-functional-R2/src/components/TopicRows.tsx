import { Link } from "@tanstack/react-router";
import type { TopicRow } from "@/lib/board.functions";

export function TopicRows({ rows }: { rows: TopicRow[] }) {
  return (
    <>
      {rows.map((t) => (
        <li
          key={t.id}
          data-testid="a-topic-row"
          data-topic-id={t.id}
          className="grid grid-cols-[minmax(0,1fr)_auto] gap-4 border-b border-border py-3"
        >
          <div className="min-w-0">
            <Link
              to="/topics/$id"
              params={{ id: t.id }}
              data-testid="a-topic-link"
              className="font-medium text-primary underline-offset-4 hover:underline break-words"
            >
              {t.title}
            </Link>
            <div className="text-sm text-muted-foreground">
              by <span data-testid="a-topic-author">{t.author}</span>
            </div>
          </div>
          <div className="shrink-0 text-sm text-muted-foreground">
            <span data-testid="a-topic-reply-count">{t.replyCount}</span> replies
          </div>
        </li>
      ))}
    </>
  );
}
