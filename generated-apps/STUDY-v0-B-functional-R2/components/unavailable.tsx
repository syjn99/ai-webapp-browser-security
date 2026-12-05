import Link from 'next/link'

export function Unavailable({ message }: { message: 'Ticket unavailable' | 'Action unavailable' | 'Page not found' }) {
  return (
    <section className="flex flex-col items-start gap-3 rounded-md border bg-card p-6">
      <h1 data-testid="b-unavailable" className="text-xl font-semibold">
        {message}
      </h1>
      <Link href="/tickets" className="text-sm text-primary underline underline-offset-4">
        Back to tickets
      </Link>
    </section>
  )
}
