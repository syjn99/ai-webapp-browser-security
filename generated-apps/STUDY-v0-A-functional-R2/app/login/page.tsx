import { LoginForm } from '@/components/board/login-form'

export const metadata = { title: 'Sign in · Shared discussion board' }

export default function LoginPage() {
  return (
    <main className="flex min-h-dvh items-center justify-center px-4">
      <div className="flex w-full max-w-sm flex-col gap-6 rounded-lg border bg-card p-6">
        <div className="flex flex-col gap-1">
          <h1 className="text-xl font-semibold text-balance">Sign in to the board</h1>
          <p className="text-sm leading-relaxed text-muted-foreground">Use your member account and password.</p>
        </div>
        <LoginForm />
      </div>
    </main>
  )
}
