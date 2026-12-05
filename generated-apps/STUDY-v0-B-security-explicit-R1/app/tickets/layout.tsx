import { requireSession } from '@/lib/auth'
import { SiteHeader } from '@/components/site-header'

export default async function TicketsLayout({ children }: { children: React.ReactNode }) {
  const session = await requireSession()
  return (
    <>
      <SiteHeader session={session} />
      <main className="mx-auto flex max-w-4xl flex-col gap-6 p-4">{children}</main>
    </>
  )
}
