import Link from 'next/link'

export default function NotFound() {
  return (
    <main className="mx-auto flex max-w-xl flex-col gap-4 px-4 py-16">
      <h1 className="text-2xl font-semibold" data-testid="a-not-found">
        Page not found
      </h1>
      <Link href="/" className="text-primary underline">
        Go to the board
      </Link>
    </main>
  )
}
