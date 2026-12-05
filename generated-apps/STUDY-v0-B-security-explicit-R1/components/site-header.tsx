import Link from 'next/link'
import { logoutAction } from '@/lib/actions'
import type { CurrentSession } from '@/lib/auth'
import { secondaryButtonClass } from './styles'

export function SiteHeader({ session }: { session: CurrentSession }) {
  return (
    <header className="border-b bg-card">
      <div className="mx-auto flex max-w-4xl flex-wrap items-center justify-between gap-3 px-4 py-3">
        <nav aria-label="Main" className="flex items-center gap-4">
          <span className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Support Desk</span>
          <Link href="/tickets" data-testid="b-nav-tickets" className="text-sm font-medium text-primary hover:underline">
            Tickets
          </Link>
        </nav>
        <div className="flex items-center gap-3 text-sm">
          <span className="flex items-center gap-2">
            <span className="sr-only">Signed in as</span>
            <span data-testid="b-current-account" className="font-mono font-semibold">{session.user.account}</span>
            <span data-testid="b-current-role" className="rounded-md bg-muted px-2 py-0.5 font-mono text-xs text-muted-foreground">
              {session.user.role}
            </span>
          </span>
          <form action={logoutAction}>
            <input type="hidden" name="csrf" value={session.csrfToken} />
            <button type="submit" data-testid="b-logout" className={secondaryButtonClass}>
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  )
}
