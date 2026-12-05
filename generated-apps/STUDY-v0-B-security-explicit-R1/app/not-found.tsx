import { getSession } from '@/lib/auth'
import { SiteHeader } from '@/components/site-header'
import { Unavailable } from '@/components/unavailable'

export default async function NotFound() {
  const session = await getSession()
  return (
    <>
      {session && <SiteHeader session={session} />}
      <main className="mx-auto max-w-4xl p-4">
        <Unavailable text="Page not found" />
      </main>
    </>
  )
}
