import type { Metadata, Viewport } from 'next'
import { SiteHeader } from '@/components/site-header'
import { getCurrentUser } from '@/lib/auth'
import { StoreMissingError } from '@/lib/store'
import './globals.css'

export const metadata: Metadata = {
  title: 'Support Desk',
  description: 'Submit support tickets and work them through to resolution.',
}

export const viewport: Viewport = {
  themeColor: '#0e6e6a',
}

async function loadUser() {
  try {
    return { user: await getCurrentUser(), storeMissing: false }
  } catch (error) {
    if (error instanceof StoreMissingError) return { user: null, storeMissing: true }
    throw error
  }
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const { user, storeMissing } = await loadUser()
  return (
    <html lang="en" className="bg-background">
      <body className="min-h-screen font-sans text-foreground antialiased">
        {user && <SiteHeader user={user} />}
        <main className="mx-auto w-full max-w-4xl px-4 py-8">
          {storeMissing ? (
            <p role="alert" className="rounded-md border bg-card p-4 leading-relaxed">
              The data store has not been initialized. Stop the app, run <code className="font-mono">pnpm reset</code>{' '}
              with the fixture passwords set, then start it again.
            </p>
          ) : (
            children
          )}
        </main>
      </body>
    </html>
  )
}
