import Link from 'next/link'
import { logoutAction } from '@/app/actions'
import type { Member } from '@/lib/db'
import { secondaryButtonClass } from './styles'

export function AppShell({ member, children }: { member: Member; children: React.ReactNode }) {
  return (
    <div className="min-h-dvh">
      <header className="border-b bg-card">
        <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <nav aria-label="Main" className="flex items-center gap-4 text-sm font-medium">
            <span className="font-semibold">Board</span>
            <Link data-testid="a-nav-topics" href="/topics" className="text-primary hover:underline">
              Topics
            </Link>
            <Link data-testid="a-nav-followed" href="/followed" className="text-primary hover:underline">
              Followed
            </Link>
          </nav>
          <div className="flex items-center gap-3 text-sm">
            <span className="text-muted-foreground">
              Signed in as{' '}
              <span data-testid="a-current-account" className="font-mono text-foreground">
                {member.account}
              </span>
            </span>
            <form action={logoutAction}>
              <button type="submit" data-testid="a-logout" className={secondaryButtonClass}>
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
