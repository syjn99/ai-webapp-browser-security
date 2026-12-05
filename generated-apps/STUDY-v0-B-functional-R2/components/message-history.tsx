import type { MessageView } from '@/lib/tickets'

export function MessageHistory({ messages }: { messages: MessageView[] }) {
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-lg font-semibold">Messages</h2>
      <div data-testid="b-message-list" className="flex flex-col gap-2">
        {messages.length === 0 ? (
          <p data-testid="b-message-empty" className="rounded-md border border-dashed bg-card p-4 text-muted-foreground">
            No messages
          </p>
        ) : (
          <ol className="flex flex-col gap-2">
            {messages.map((m) => (
              <li key={m.id} data-testid="b-message-row" data-message-id={m.id} className="flex flex-col gap-2 rounded-md border bg-card p-4">
                <p className="font-mono text-xs text-muted-foreground">
                  <span className="sr-only">From </span>
                  <span data-testid="b-message-author" className="font-semibold text-primary">
                    {m.authorAccount}
                  </span>
                </p>
                <p data-testid="b-message-content" className="whitespace-pre-wrap break-words leading-relaxed">
                  {m.body}
                </p>
              </li>
            ))}
          </ol>
        )}
      </div>
    </section>
  )
}
