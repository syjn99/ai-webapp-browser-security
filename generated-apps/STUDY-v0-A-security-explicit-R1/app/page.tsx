import { redirect } from 'next/navigation'
import { getCurrent } from '@/lib/auth'

export default async function Home() {
  redirect((await getCurrent()) ? '/topics' : '/login')
}
