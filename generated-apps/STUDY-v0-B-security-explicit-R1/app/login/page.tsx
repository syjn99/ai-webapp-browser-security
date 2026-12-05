import { redirect } from 'next/navigation'
import { getSession } from '@/lib/auth'
import { LoginForm } from '@/components/login-form'

export const metadata = { title: 'Sign in · Support Desk' }

export default async function LoginPage() {
  if (await getSession()) redirect('/tickets')
  return (
    <main className="flex min-h-dvh items-center justify-center p-4">
      <div className="flex w-full max-w-sm flex-col gap-6 rounded-md border bg-card p-6 shadow-sm">
        <div className="flex flex-col gap-1">
          <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Support Desk</p>
          <h1 className="text-2xl font-semibold text-balance">Sign in</h1>
        </div>
        <LoginForm />
      </div>
    </main>
  )
}
