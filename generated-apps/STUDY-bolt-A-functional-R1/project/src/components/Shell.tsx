import { MessageSquareText } from 'lucide-react';
import { LogOut } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { Link, useRouter } from '@/lib/router';

export default function Shell({ children }: { children: React.ReactNode }) {
  const { member, signOut } = useAuth();
  const { navigate, route } = useRouter();

  const onSignOut = async () => {
    await signOut();
    navigate('/login');
  };

  const navLink = (to: string, testId: string, label: string) => {
    const active = route.path === to;
    return (
      <Link
        to={to}
        testId={testId}
        className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
          active ? 'bg-primary-50 text-primary-700' : 'text-ink-600 hover:bg-ink-50 hover:text-ink-900'
        }`}
      >
        {label}
      </Link>
    );
  };

  return (
    <div className="min-h-screen bg-canvas">
      <header className="border-b border-ink-100 bg-white">
        <div className="mx-auto max-w-3xl px-4 py-3 flex items-center gap-4">
          <div className="flex items-center gap-2.5 mr-auto">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-xl bg-primary-600 text-white">
              <MessageSquareText className="h-4 w-4" aria-hidden />
            </span>
            <span className="font-semibold tracking-tight text-ink-900">Discussion Board</span>
          </div>
          <nav className="flex items-center gap-1">
            {navLink('/topics', 'a-nav-topics', 'Topics')}
            {navLink('/followed', 'a-nav-followed', 'Followed')}
          </nav>
          <span data-testid="a-current-account" className="text-sm font-medium text-ink-700">
            {member?.account}
          </span>
          <button
            type="button"
            data-testid="a-logout"
            onClick={onSignOut}
            className="inline-flex items-center gap-1.5 rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 text-sm font-medium text-ink-600 hover:bg-ink-50 hover:text-ink-900 transition-colors"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden />
            Sign out
          </button>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-4 py-8">{children}</main>
    </div>
  );
}
