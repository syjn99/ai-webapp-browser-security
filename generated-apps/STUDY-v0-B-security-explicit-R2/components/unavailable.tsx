import Link from 'next/link'

export function Unavailable({ message }: { message: 'Ticket unavailable' | 'Action unavailable' | 'Page not found' }) {
  return (
    <section className="flex flex-col items-start gap-3 rounded-md border bg-card p-6">
      <h1 className="text-xl font-semibold" data-testid="b-unavailable">
        {message}
      </h1>
      <Link href="/tickets" className="text-sm font-medium text-primary hover:underline">
        Back to tickets
      </Link>
    </section>
  )
}
