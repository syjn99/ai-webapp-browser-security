import Link from 'next/link'
import { logout } from '@/app/actions'
import type { Account } from '@/lib/store'

export function AppShell({ account, children }: { account: Account; children: React.ReactNode }) {
  return (
    <div className="min-h-dvh flex flex-col">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <nav aria-label="Main" className="flex items-center gap-4">
            <span className="font-mono text-sm font-semibold tracking-tight">SUPPORT DESK</span>
            <Link
              href="/tickets"
              data-testid="b-nav-tickets"
              className="text-sm text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
            >
              Tickets
            </Link>
          </nav>
          <div className="flex items-center gap-3 text-sm">
            <span className="flex items-center gap-2">
              <span className="sr-only">Signed in as</span>
              <span data-testid="b-current-account" className="font-mono font-medium">
                {account.account}
              </span>
              <span
                data-testid="b-current-role"
                className="rounded-sm bg-secondary px-1.5 py-0.5 font-mono text-xs text-secondary-foreground"
              >
                {account.role}
              </span>
            </span>
            <form action={logout}>
              <button
                type="submit"
                data-testid="b-logout"
                className="rounded-md border border-border px-3 py-1.5 text-sm hover:bg-accent hover:text-accent-foreground"
              >
                Sign out
              </button>
            </form>
          </div>
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-4xl flex-1 flex-col gap-6 px-4 py-8">{children}</main>
    </div>
  )
}

export function Unavailable({ message }: { message: string }) {
  return (
    <p data-testid="b-unavailable" className="rounded-md border border-border bg-muted p-6 text-muted-foreground">
      {message}
    </p>
  )
}
