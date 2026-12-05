import type { Metadata } from 'next'
import { redirect } from 'next/navigation'
import { LoginForm } from '@/components/login-form'
import { getSession } from '@/lib/auth'

export const metadata: Metadata = { title: 'Sign in · Shared Board' }

export default async function LoginPage() {
  if (await getSession()) redirect('/topics')
  return (
    <main className="mx-auto flex min-h-dvh w-full max-w-sm flex-col justify-center gap-8 px-6 py-12">
      <div className="flex flex-col gap-2">
        <p className="font-mono text-xs uppercase tracking-widest text-primary">Shared Board</p>
        <h1 className="text-balance text-3xl font-semibold tracking-tight">Sign in to the board</h1>
        <p className="text-pretty leading-relaxed text-muted-foreground">Use your member account to read and post.</p>
      </div>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
        <LoginForm />
      </div>
    </main>
  )
}
