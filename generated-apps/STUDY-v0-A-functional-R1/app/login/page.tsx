import type { Metadata } from 'next'
import { redirect } from 'next/navigation'
import { LoginForm } from '@/components/login-form'
import { getCurrentMember } from '@/lib/auth'

export const metadata: Metadata = { title: 'Sign in · Board' }

export default async function LoginPage() {
  if (await getCurrentMember()) redirect('/topics')

  return (
    <main className="flex min-h-dvh items-center justify-center px-4">
      <div className="flex w-full max-w-sm flex-col gap-6 rounded-lg border border-border bg-card p-6">
        <div className="flex flex-col gap-1">
          <span className="font-mono text-sm font-semibold text-primary">board</span>
          <h1 className="text-2xl font-semibold text-balance">Sign in to the discussion board</h1>
        </div>
        <LoginForm />
      </div>
    </main>
  )
}
