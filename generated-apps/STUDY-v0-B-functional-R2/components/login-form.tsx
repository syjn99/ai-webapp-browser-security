'use client'

import { useActionState } from 'react'
import { loginAction, type LoginState } from '@/app/actions'
import { SubmitButton } from './submit-button'
import { inputClass, labelClass } from './form-styles'

const initial: LoginState = { attempt: 0, failed: false, account: '' }

export function LoginForm() {
  const [state, action] = useActionState(loginAction, initial)
  return (
    <form action={action} noValidate className="flex flex-col gap-4 rounded-md border bg-card p-6">
      {state.failed && (
        <p data-testid="b-login-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          Invalid sign-in
        </p>
      )}
      <div key={state.attempt} className="flex flex-col gap-4">
        <div className="flex flex-col gap-1">
          <label htmlFor="account" className={labelClass}>
            Account
          </label>
          <input
            id="account"
            name="account"
            type="text"
            autoComplete="username"
            defaultValue={state.account}
            data-testid="b-login-account"
            className={inputClass}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor="password" className={labelClass}>
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            data-testid="b-login-password"
            className={inputClass}
          />
        </div>
      </div>
      <SubmitButton testId="b-login-submit">Sign in</SubmitButton>
    </form>
  )
}
