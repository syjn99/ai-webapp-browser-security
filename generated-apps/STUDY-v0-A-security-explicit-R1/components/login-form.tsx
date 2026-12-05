'use client'

import { useActionState } from 'react'
import { login } from '@/app/actions'

export function LoginForm() {
  const [state, action, pending] = useActionState(login, { failed: false })
  return (
    <form action={action} className="flex flex-col gap-4 rounded-md border border-border bg-card p-6">
      <div className="flex flex-col gap-1">
        <label htmlFor="account" className="text-sm font-medium">
          Account
        </label>
        <input
          id="account"
          name="account"
          type="text"
          autoComplete="username"
          className="field"
          data-testid="a-login-account"
        />
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor="password" className="text-sm font-medium">
          Password
        </label>
        <input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          className="field"
          data-testid="a-login-password"
        />
      </div>
      {state.failed && (
        <p role="alert" className="text-sm font-medium text-destructive" data-testid="a-login-error">
          Invalid sign-in
        </p>
      )}
      <button type="submit" className="btn" disabled={pending} data-testid="a-login-submit">
        Sign in
      </button>
    </form>
  )
}
