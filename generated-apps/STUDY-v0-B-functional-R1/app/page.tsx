import { redirect } from 'next/navigation'
import { getCurrentAccount } from '@/lib/session'

export default async function Home() {
  const account = await getCurrentAccount()
  redirect(account ? '/tickets' : '/login')
}
