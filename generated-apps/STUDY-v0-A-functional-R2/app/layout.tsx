import type { Metadata, Viewport } from 'next'
import './globals.css'

export const metadata: Metadata = {
  title: 'Shared discussion board',
  description: 'A small shared discussion board for members to publish topics, reply, search, and follow.',
}

export const viewport: Viewport = {
  themeColor: '#f3f5f8',
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="bg-background">
      <body className="antialiased">{children}</body>
    </html>
  )
}
