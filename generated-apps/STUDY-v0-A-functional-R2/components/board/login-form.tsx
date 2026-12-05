'use client'

import { useActionState } from 'react'
import { loginAction, type LoginState } from '@/app/actions'
import { inputClass, primaryButtonClass } from './styles'

const initial: LoginState = { error: false, account: '', attempt: 0 }

export function LoginForm() {
  const [state, action, pending] = useActionState(loginAction, initial)
  return (
    <form key={state.attempt} action={action} className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <label htmlFor="account" className="text-sm font-medium">
          Account
        </label>
        <input
          id="account"
          name="account"
          type="text"
          autoComplete="username"
          data-testid="a-login-account"
          defaultValue={state.account}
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
          data-testid="a-login-password"
          className={inputClass}
        />
      </div>
      {state.error && (
        <p data-testid="a-login-error" role="alert" className="text-sm text-destructive">
          Invalid sign-in
        </p>
      )}
      <button type="submit" data-testid="a-login-submit" disabled={pending} className={primaryButtonClass}>
        Sign in
      </button>
    </form>
  )
}
