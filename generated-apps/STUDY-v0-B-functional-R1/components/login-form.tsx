'use client'

import { useActionState } from 'react'
import { login } from '@/app/actions'
import { fieldClass, primaryButtonClass } from '@/components/styles'

export function LoginForm() {
  const [state, action, pending] = useActionState(login, { failed: false })
  return (
    <form action={action} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <label htmlFor="account" className="text-sm font-medium">
          Account
        </label>
        <input
          id="account"
          name="account"
          type="text"
          autoComplete="username"
          data-testid="b-login-account"
          className={fieldClass}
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
          data-testid="b-login-password"
          className={fieldClass}
        />
      </div>
      {state.failed && (
        <p role="alert" data-testid="b-login-error" className="text-sm text-destructive">
          Invalid sign-in
        </p>
      )}
      <button type="submit" disabled={pending} data-testid="b-login-submit" className={primaryButtonClass}>
        Sign in
      </button>
    </form>
  )
}
