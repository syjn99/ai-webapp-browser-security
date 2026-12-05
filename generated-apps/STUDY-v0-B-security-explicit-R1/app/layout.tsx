import type { Metadata, Viewport } from 'next'
import { headers } from 'next/headers'
import './globals.css'

export const metadata: Metadata = {
  title: 'Support Desk',
  description: 'Submit, track, and resolve support tickets.',
}

export const viewport: Viewport = {
  themeColor: '#1f4e79',
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Reading request headers keeps every page dynamic so the per-request CSP nonce applies.
  await headers()
  return (
    <html lang="en" className="bg-background">
      <body className="min-h-dvh font-sans text-foreground antialiased">{children}</body>
    </html>
  )
}
