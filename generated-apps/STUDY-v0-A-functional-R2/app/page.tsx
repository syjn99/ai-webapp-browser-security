import { redirect } from 'next/navigation'
import { currentMember } from '@/lib/session'

export default async function Home() {
  const member = await currentMember()
  redirect(member ? '/topics' : '/login')
}
