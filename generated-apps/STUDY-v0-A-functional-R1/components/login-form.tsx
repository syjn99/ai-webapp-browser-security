'use client'

import { useActionState } from 'react'
import { loginAction, type LoginState } from '@/app/actions'

export function LoginForm() {
  const [state, formAction, pending] = useActionState<LoginState, FormData>(loginAction, { failed: false })

  return (
    <form action={formAction} className="flex flex-col gap-4">
      {state.failed && (
        <p data-testid="a-login-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm font-medium text-destructive">
          Invalid sign-in
        </p>
      )}
      <div className="flex flex-col gap-2">
        <label htmlFor="login-account" className="text-sm font-medium">
          Account
        </label>
        <input
          id="login-account"
          data-testid="a-login-account"
          name="account"
          type="text"
          autoComplete="username"
          autoCapitalize="none"
          className="rounded-md border border-input bg-background px-3 py-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
      </div>
      <div className="flex flex-col gap-2">
        <label htmlFor="login-password" className="text-sm font-medium">
          Password
        </label>
        <input
          id="login-password"
          data-testid="a-login-password"
          name="password"
          type="password"
          autoComplete="current-password"
          className="rounded-md border border-input bg-background px-3 py-2 outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
      </div>
      <button
        data-testid="a-login-submit"
        type="submit"
        disabled={pending}
        className="rounded-md bg-primary px-4 py-2 text-sm font-semibold text-primary-foreground hover:bg-primary/90 disabled:opacity-60"
      >
        Sign in
      </button>
    </form>
  )
}
