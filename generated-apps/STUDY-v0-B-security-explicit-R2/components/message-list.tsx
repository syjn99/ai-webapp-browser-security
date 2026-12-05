import type { Message } from '@/lib/tickets'

export function MessageList({ messages }: { messages: Message[] }) {
  return (
    <ol data-testid="b-message-list" className="flex flex-col gap-3">
      {messages.length === 0 ? (
        <li data-testid="b-message-empty" className="rounded-md border border-dashed bg-card p-4 text-sm text-muted-foreground">
          No messages
        </li>
      ) : (
        messages.map((message) => (
          <li
            key={message.id}
            data-testid="b-message-row"
            data-message-id={message.id}
            className="flex flex-col gap-1.5 rounded-md border bg-card p-4"
          >
            <p className="text-xs text-muted-foreground">
              <span className="sr-only">From </span>
              <span data-testid="b-message-author" className="font-mono font-semibold text-foreground">
                {message.author}
              </span>
            </p>
            <p data-testid="b-message-content" className="leading-relaxed break-words whitespace-pre-wrap">
              {message.body}
            </p>
          </li>
        ))
      )}
    </ol>
  )
}
