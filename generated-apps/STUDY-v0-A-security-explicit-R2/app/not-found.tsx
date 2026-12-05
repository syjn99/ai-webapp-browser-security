import Link from 'next/link'

export default function NotFound() {
  return (
    <main className="mx-auto flex min-h-dvh max-w-md flex-col items-start justify-center gap-4 px-6">
      <h1 data-testid="a-not-found" className="text-2xl font-semibold">
        Page not found
      </h1>
      <Link href="/topics" className="text-sm text-primary underline underline-offset-4">
        Go to topics
      </Link>
    </main>
  )
}
