import Link from 'next/link'
import { logoutAction } from '@/app/actions'
import type { Member } from '@/lib/board'

export function AppShell({ member, children }: { member: Member; children: React.ReactNode }) {
  return (
    <div className="min-h-dvh">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-4 px-4 py-3">
          <nav aria-label="Main" className="flex items-center gap-5">
            <span className="font-mono text-sm font-semibold tracking-tight text-primary">board</span>
            <Link data-testid="a-nav-topics" href="/topics" className="text-sm font-medium hover:text-primary">
              Topics
            </Link>
            <Link data-testid="a-nav-followed" href="/followed" className="text-sm font-medium hover:text-primary">
              Followed
            </Link>
          </nav>
          <div className="flex items-center gap-3 text-sm">
            <span className="text-muted-foreground">
              Signed in as{' '}
              <span data-testid="a-current-account" className="font-mono font-semibold text-foreground">
                {member.account}
              </span>
            </span>
            <form action={logoutAction}>
              <button
                data-testid="a-logout"
                type="submit"
                className="rounded-md border border-border px-3 py-1.5 text-sm font-medium hover:bg-muted"
              >
                Sign out
              </button>
            </form>
          </div>
        </div>
      </header>
      <main className="mx-auto flex max-w-3xl flex-col gap-6 px-4 py-8">{children}</main>
    </div>
  )
}
