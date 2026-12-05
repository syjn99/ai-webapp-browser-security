import { redirect } from 'next/navigation'
import { getCurrent } from '@/lib/auth'
import { LoginForm } from '@/components/login-form'

export default async function LoginPage() {
  if (await getCurrent()) redirect('/topics')
  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center gap-6 px-4 py-12">
      <div className="flex flex-col gap-1">
        <p className="font-mono text-xs uppercase tracking-widest text-muted-foreground">Members only</p>
        <h1 className="text-3xl font-semibold text-balance">Discussion board</h1>
      </div>
      <LoginForm />
    </main>
  )
}
