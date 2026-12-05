import Link from 'next/link'
import { logoutAction } from '@/app/actions'
import type { CurrentUser } from '@/lib/auth'
import { SubmitButton } from './submit-button'

export function SiteHeader({ user }: { user: CurrentUser }) {
  return (
    <header className="border-b bg-card">
      <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-3 px-4 py-3">
        <nav aria-label="Main" className="flex items-center gap-4">
          <span className="font-mono text-sm font-semibold uppercase tracking-widest text-primary">Support Desk</span>
          <Link href="/tickets" data-testid="b-nav-tickets" className="text-sm font-medium underline-offset-4 hover:underline">
            Tickets
          </Link>
        </nav>
        <div className="flex items-center gap-3 text-sm">
          <span className="text-muted-foreground">{user.displayName}</span>
          <span className="flex items-center gap-1 rounded-md bg-muted px-2 py-1 font-mono text-xs">
            <span className="sr-only">Account </span>
            <span data-testid="b-current-account">{user.account}</span>
            <span aria-hidden="true">/</span>
            <span className="sr-only">Role </span>
            <span data-testid="b-current-role">{user.role}</span>
          </span>
          <form action={logoutAction}>
            <SubmitButton testId="b-logout" variant="ghost">
              Sign out
            </SubmitButton>
          </form>
        </div>
      </div>
    </header>
  )
}
