import { redirect } from 'next/navigation'
import { LoginForm } from '@/components/login-form'
import { getCurrentAccount } from '@/lib/session'

export default async function LoginPage() {
  if (await getCurrentAccount()) redirect('/tickets')
  return (
    <main className="flex min-h-dvh items-center justify-center px-4">
      <div className="flex w-full max-w-sm flex-col gap-6 rounded-lg border border-border bg-card p-6">
        <div className="flex flex-col gap-1">
          <p className="font-mono text-xs font-semibold tracking-widest text-muted-foreground">SUPPORT DESK</p>
          <h1 className="text-xl font-semibold text-balance">Sign in</h1>
        </div>
        <LoginForm />
      </div>
    </main>
  )
}
