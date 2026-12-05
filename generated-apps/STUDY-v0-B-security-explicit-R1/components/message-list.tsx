import type { MessageView } from '@/lib/tickets'

export function MessageList({ messages }: { messages: MessageView[] }) {
  return (
    <ol data-testid="b-message-list" className="flex flex-col gap-2">
      {messages.length === 0 ? (
        <li data-testid="b-message-empty" className="rounded-md border bg-card p-4 text-muted-foreground">
          No messages
        </li>
      ) : (
        messages.map((m) => (
          <li key={m.id} data-testid="b-message-row" data-message-id={m.id} className="flex flex-col gap-1 rounded-md border bg-card p-4">
            <span data-testid="b-message-author" className="font-mono text-xs font-semibold text-muted-foreground">
              {m.author}
            </span>
            <p data-testid="b-message-content" className="whitespace-pre-wrap break-words leading-relaxed">
              {m.body}
            </p>
          </li>
        ))
      )}
    </ol>
  )
}
