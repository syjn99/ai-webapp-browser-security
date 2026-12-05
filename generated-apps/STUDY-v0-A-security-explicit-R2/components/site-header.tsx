import Link from 'next/link'
import { logoutAction } from '@/app/actions'
import { secondaryButtonClass } from '@/components/form-bits'
import type { Member } from '@/lib/auth'

export function SiteHeader({ member, csrfToken }: { member: Member; csrfToken: string }) {
  return (
    <header className="border-b border-border bg-card">
      <div className="mx-auto flex w-full max-w-3xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-6">
          <Link href="/topics" className="font-mono text-sm font-semibold uppercase tracking-widest text-primary">
            Shared Board
          </Link>
          <nav aria-label="Main" className="flex items-center gap-4 text-sm">
            <Link href="/topics" data-testid="a-nav-topics" className="text-foreground hover:text-primary">
              Topics
            </Link>
            <Link href="/followed" data-testid="a-nav-followed" className="text-foreground hover:text-primary">
              Followed
            </Link>
          </nav>
        </div>
        <div className="flex items-center gap-3 text-sm">
          <span className="text-muted-foreground">
            <span className="sr-only">Signed in as </span>
            <span data-testid="a-current-account" className="font-mono text-foreground" title={member.displayName}>
              {member.account}
            </span>
          </span>
          <form action={logoutAction}>
            <input type="hidden" name="csrf" value={csrfToken} />
            <button type="submit" data-testid="a-logout" className={secondaryButtonClass}>
              Sign out
            </button>
          </form>
        </div>
      </div>
    </header>
  )
}
