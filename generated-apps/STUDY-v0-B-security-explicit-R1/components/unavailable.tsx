import Link from 'next/link'

export function Unavailable({ text }: { text: 'Ticket unavailable' | 'Action unavailable' | 'Page not found' }) {
  return (
    <div className="flex flex-col items-start gap-3 rounded-md border bg-card p-6">
      <h1 data-testid="b-unavailable" className="text-xl font-semibold">{text}</h1>
      <Link href="/tickets" className="text-sm text-primary hover:underline">
        Back to tickets
      </Link>
    </div>
  )
}
