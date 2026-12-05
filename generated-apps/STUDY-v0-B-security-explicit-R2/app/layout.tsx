import type { Metadata, Viewport } from 'next'
import './globals.css'
import { getSession } from '@/lib/session'
import { SiteHeader } from '@/components/site-header'

export const metadata: Metadata = {
  title: 'Support Desk',
  description: 'Submit support tickets and follow the conversation with staff.',
  icons: { icon: '/icon.svg' },
}

export const viewport: Viewport = {
  themeColor: '#eef1f4',
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const session = await getSession()
  return (
    <html lang="en" className="bg-background">
      <body className="min-h-dvh bg-background font-sans text-foreground antialiased">
        {session && <SiteHeader user={session.user} csrf={session.csrf} />}
        <main className="mx-auto w-full max-w-4xl px-4 py-8">{children}</main>
      </body>
    </html>
  )
}
