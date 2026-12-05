import Link from 'next/link'

export default function NotFound() {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center gap-4 px-4">
      <p data-testid="a-not-found" className="text-xl font-semibold">
        Page not found
      </p>
      <Link href="/" className="text-sm text-primary hover:underline">
        Go to the board
      </Link>
    </main>
  )
}
