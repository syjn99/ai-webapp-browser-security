'use client'

import { useState, useTransition, type FormEvent } from 'react'
import { loginAction } from '@/lib/actions'
import { inputClass, primaryButtonClass } from './styles'

export function LoginForm() {
  const [error, setError] = useState<string | null>(null)
  const [pending, startTransition] = useTransition()

  function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const fd = new FormData(e.currentTarget)
    startTransition(async () => {
      const res = await loginAction(fd)
      if (res) setError(res.message)
    })
  }

  return (
    <form onSubmit={onSubmit} noValidate className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <label htmlFor="account" className="text-sm font-medium">Account</label>
        <input id="account" name="account" type="text" autoComplete="username" data-testid="b-login-account" className={inputClass} />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor="password" className="text-sm font-medium">Password</label>
        <input id="password" name="password" type="password" autoComplete="current-password" data-testid="b-login-password" className={inputClass} />
      </div>
      {error && (
        <p role="alert" data-testid="b-login-error" className="text-sm font-medium text-destructive">
          {error}
        </p>
      )}
      <button type="submit" disabled={pending} data-testid="b-login-submit" className={primaryButtonClass}>
        {pending ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  )
}
