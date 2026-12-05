import type { Metadata } from 'next'
import { redirect } from 'next/navigation'
import { LoginForm } from '@/components/login-form'
import { getCurrentUser } from '@/lib/auth'

export const metadata: Metadata = { title: 'Sign in · Support Desk' }

export default async function LoginPage() {
  if (await getCurrentUser()) redirect('/tickets')
  return (
    <section className="mx-auto flex max-w-sm flex-col gap-6 pt-12">
      <header className="flex flex-col gap-1">
        <p className="font-mono text-xs font-semibold uppercase tracking-widest text-primary">Support Desk</p>
        <h1 className="text-2xl font-semibold text-balance">Sign in</h1>
      </header>
      <LoginForm />
    </section>
  )
}
