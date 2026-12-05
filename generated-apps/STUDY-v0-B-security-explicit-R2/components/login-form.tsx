'use client'

import { useActionState } from 'react'
import { login, type LoginState } from '@/app/actions'
import { inputClass, primaryButtonClass } from '@/components/styles'

export function LoginForm() {
  const [state, action, pending] = useActionState<LoginState, FormData>(login, { failed: false })
  return (
    <form action={action} className="flex flex-col gap-4 rounded-md border bg-card p-6">
      {state.failed && (
        <p role="alert" data-testid="b-login-error" className="text-sm font-medium text-urgent">
          Invalid sign-in
        </p>
      )}
      <div className="flex flex-col gap-1.5">
        <label htmlFor="account" className="text-sm font-medium">
          Account
        </label>
        <input
          id="account"
          name="account"
          type="text"
          autoComplete="username"
          required
          data-testid="b-login-account"
          className={inputClass}
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="password" className="text-sm font-medium">
          Password
        </label>
        <input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          required
          data-testid="b-login-password"
          className={inputClass}
        />
      </div>
      <button type="submit" disabled={pending} data-testid="b-login-submit" className={primaryButtonClass}>
        {pending ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  )
}
