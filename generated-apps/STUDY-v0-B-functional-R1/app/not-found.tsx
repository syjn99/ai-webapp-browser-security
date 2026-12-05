import { AppShell, Unavailable } from '@/components/app-shell'
import { getCurrentAccount } from '@/lib/session'

export default async function NotFound() {
  const account = await getCurrentAccount()
  if (!account) {
    return (
      <main className="mx-auto flex min-h-dvh max-w-4xl flex-col justify-center px-4">
        <Unavailable message="Page not found" />
      </main>
    )
  }
  return (
    <AppShell account={account}>
      <Unavailable message="Page not found" />
    </AppShell>
  )
}
