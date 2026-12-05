'use client'

import { useActionState, useState } from 'react'
import { loginAction, type LoginState } from '@/app/actions'
import { Field, inputClass, primaryButtonClass } from '@/components/form-bits'

export function LoginForm() {
  const [account, setAccount] = useState('')
  const [password, setPassword] = useState('')
  const [state, formAction, pending] = useActionState(async (prev: LoginState, formData: FormData) => {
    const result = await loginAction(prev, formData)
    setPassword('')
    return result
  }, { error: false, account: '' })

  return (
    <form action={formAction} className="flex flex-col gap-5" noValidate>
      {state.error && (
        <p data-testid="a-login-error" role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          Invalid sign-in
        </p>
      )}
      <Field label="Account" htmlFor="account">
        <input
          id="account"
          name="account"
          type="text"
          autoComplete="username"
          autoCapitalize="none"
          spellCheck={false}
          data-testid="a-login-account"
          className={inputClass}
          value={account}
          onChange={(e) => setAccount(e.target.value)}
        />
      </Field>
      <Field label="Password" htmlFor="password">
        <input
          id="password"
          name="password"
          type="password"
          autoComplete="current-password"
          data-testid="a-login-password"
          className={inputClass}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <button type="submit" data-testid="a-login-submit" disabled={pending} className={primaryButtonClass}>
        {pending ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  )
}
