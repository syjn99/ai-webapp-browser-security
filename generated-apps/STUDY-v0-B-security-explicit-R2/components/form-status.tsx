import type { FormResult } from '@/app/actions'

export function FormStatus({ result }: { result: FormResult | null }) {
  if (result?.invalid) {
    return (
      <p role="alert" data-testid="b-form-error" className="text-sm font-medium text-urgent">
        Check fields
      </p>
    )
  }
  if (result?.notice) {
    return (
      <p role="alert" className="text-sm font-medium text-urgent">
        {result.notice}
      </p>
    )
  }
  return null
}
