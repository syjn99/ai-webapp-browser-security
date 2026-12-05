import Link from 'next/link'
import { logout } from '@/app/actions'
import type { User } from '@/lib/session'

export function SiteHeader({ user, csrf }: { user: User; csrf: string }) {
  return (
    <header className="border-b bg-card">
      <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-3 px-4 py-3">
        <nav aria-label="Primary" className="flex items-center gap-6">
          <span className="font-mono text-sm font-semibold uppercase tracking-wider text-primary">Support Desk</span>
          <Link href="/tickets" data-testid="b-nav-tickets" className="text-sm font-medium hover:underline">
            Tickets
          </Link>
        </nav>
        <div className="flex items-center gap-4 text-sm">
          <p className="flex items-center gap-2">
            <span className="sr-only">Signed in as</span>
            <span data-testid="b-current-account" className="font-mono font-semibold">
              {user.account}
            </span>
            <span className="rounded-md border px-2 py-0.5 font-mono text-xs text-muted-foreground">
              <span className="sr-only">Role: </span>
              <span data-testid="b-current-role">{user.role}</span>
            </span>
          </p>
          <form action={logout}>
            <input type="hidden" name="csrf" value={csrf} />
            <button
              type="submit"
              data-testid="b-logout"
              className="rounded-md border px-3 py-1.5 font-medium hover:bg-background"
            >
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  )
}
