import type { Metadata, Viewport } from 'next'
import { headers } from 'next/headers'
import './globals.css'

export const metadata: Metadata = {
  title: 'Shared discussion board',
  description: 'Members publish topics, reply, search, and follow topics.',
}

export const viewport: Viewport = {
  themeColor: '#24557f',
}

export default async function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  // Reading headers keeps every route dynamic so each response carries a fresh CSP nonce.
  await headers()
  return (
    <html lang="en" className="bg-background">
      <body className="font-sans antialiased">{children}</body>
    </html>
  )
}
