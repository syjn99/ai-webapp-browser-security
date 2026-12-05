import type { Metadata } from 'next'
import { redirect } from 'next/navigation'
import { getSession } from '@/lib/session'
import { LoginForm } from '@/components/login-form'

export const metadata: Metadata = { title: 'Sign in · Support Desk' }

export default async function LoginPage() {
  if (await getSession()) redirect('/tickets')
  return (
    <div className="mx-auto flex max-w-sm flex-col gap-6 pt-12">
      <div className="flex flex-col gap-1">
        <p className="font-mono text-sm font-semibold uppercase tracking-wider text-primary">Support Desk</p>
        <h1 className="text-2xl font-semibold text-balance">Sign in</h1>
      </div>
      <LoginForm />
    </div>
  )
}
