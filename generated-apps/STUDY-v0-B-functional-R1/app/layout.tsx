import type { Metadata, Viewport } from 'next'
import './globals.css'

export const metadata: Metadata = {
  title: 'Support Desk',
  description: 'Submit, claim, and resolve support tickets.',
}

export const viewport: Viewport = {
  themeColor: '#ffffff',
}

// System font stacks are used so production builds need no network access.
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="bg-background">
      <body className="font-sans text-foreground antialiased">{children}</body>
    </html>
  )
}
