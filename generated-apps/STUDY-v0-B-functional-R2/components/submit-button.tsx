'use client'

import { useFormStatus } from 'react-dom'
import { cn } from '@/lib/utils'

const variants = {
  primary: 'bg-primary text-primary-foreground hover:opacity-90',
  accent: 'bg-accent text-accent-foreground hover:opacity-90',
  outline: 'border border-input bg-card text-foreground hover:bg-muted',
  ghost: 'text-foreground hover:bg-muted',
}

export function SubmitButton({
  testId,
  children,
  variant = 'primary',
}: {
  testId: string
  children: React.ReactNode
  variant?: keyof typeof variants
}) {
  const { pending } = useFormStatus()
  return (
    <button
      type="submit"
      data-testid={testId}
      disabled={pending}
      aria-disabled={pending}
      className={cn(
        'inline-flex h-9 items-center justify-center rounded-md px-4 text-sm font-medium transition-opacity disabled:opacity-60',
        variants[variant],
      )}
    >
      {children}
    </button>
  )
}
