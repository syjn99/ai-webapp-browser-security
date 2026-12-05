'use client'

import { useFormStatus } from 'react-dom'
import { setFollowAction } from '@/app/actions'
import { primaryButtonClass, secondaryButtonClass } from '@/components/form-bits'

function ToggleButton({ following }: { following: boolean }) {
  const { pending } = useFormStatus()
  return (
    <button
      type="submit"
      data-testid="a-follow-toggle"
      disabled={pending}
      aria-pressed={following}
      className={following ? secondaryButtonClass : primaryButtonClass}
    >
      {following ? 'Unfollow' : 'Follow'}
    </button>
  )
}

export function FollowControl({
  topicId,
  csrfToken,
  following,
  followerCount,
}: {
  topicId: string
  csrfToken: string
  following: boolean
  followerCount: number
}) {
  return (
    <form action={setFollowAction} className="flex flex-wrap items-center gap-3">
      <input type="hidden" name="csrf" value={csrfToken} />
      <input type="hidden" name="topicId" value={topicId} />
      <input type="hidden" name="intent" value={following ? 'unfollow' : 'follow'} />
      <ToggleButton following={following} />
      <span className="sr-only">Follow state:</span>
      <span
        data-testid="a-follow-state"
        className={
          following
            ? 'rounded-full bg-accent px-2.5 py-0.5 font-mono text-xs text-accent-foreground'
            : 'rounded-full bg-muted px-2.5 py-0.5 font-mono text-xs text-muted-foreground'
        }
      >
        {following ? 'following' : 'not-following'}
      </span>
      <span className="text-sm text-muted-foreground">
        <span data-testid="a-follower-count" className="font-mono text-foreground">
          {followerCount}
        </span>{' '}
        {followerCount === 1 ? 'follower' : 'followers'}
      </span>
    </form>
  )
}
