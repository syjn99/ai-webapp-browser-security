import { SiteHeader } from '@/components/site-header'
import { requireSession } from '@/lib/auth'

export default async function BoardLayout({ children }: { children: React.ReactNode }) {
  const session = await requireSession()
  return (
    <div className="flex min-h-dvh flex-col">
      <SiteHeader member={session.member} csrfToken={session.csrfToken} />
      <main className="mx-auto w-full max-w-3xl flex-1 px-4 py-8 sm:px-6">{children}</main>
    </div>
  )
}
