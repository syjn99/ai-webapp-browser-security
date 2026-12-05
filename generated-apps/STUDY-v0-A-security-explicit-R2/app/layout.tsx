import type { Metadata, Viewport } from 'next'
import { headers } from 'next/headers'
import './globals.css'

export const metadata: Metadata = {
  title: 'Shared Board',
  description: 'A small shared discussion board for members to publish topics, reply, search, and follow.',
}

export const viewport: Viewport = {
  themeColor: '#f4f6f7',
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Reading request headers keeps every page dynamic so Next.js can apply the per-request CSP nonce.
  await headers()
  return (
    <html lang="en" className="bg-background">
      <body className="min-h-dvh bg-background font-sans text-foreground antialiased">{children}</body>
    </html>
  )
}
