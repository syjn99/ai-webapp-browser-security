import Link from 'next/link'
import { requireCurrent } from '@/lib/auth'
import { logout } from '@/app/actions'

export default async function BoardLayout({ children }: { children: React.ReactNode }) {
  const { member, csrfToken } = await requireCurrent()
  return (
    <div className="min-h-screen">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-3xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <nav aria-label="Main" className="flex items-center gap-4 text-sm font-medium">
            <span className="font-semibold">Board</span>
            <Link href="/topics" className="text-primary hover:underline" data-testid="a-nav-topics">
              Topics
            </Link>
            <Link href="/followed" className="text-primary hover:underline" data-testid="a-nav-followed">
              Followed
            </Link>
          </nav>
          <div className="flex items-center gap-3 text-sm">
            <span className="text-muted-foreground">
              Signed in as{' '}
              <span className="font-mono font-semibold text-foreground" data-testid="a-current-account">
                {member.account}
              </span>
            </span>
            <form action={logout}>
              <input type="hidden" name="csrf" value={csrfToken} />
              <button type="submit" className="btn btn-ghost" data-testid="a-logout">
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
