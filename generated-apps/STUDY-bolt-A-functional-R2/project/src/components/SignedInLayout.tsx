import type { ReactNode } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { LogOut, MessagesSquare } from 'lucide-react';

export default function SignedInLayout({
  account,
  onSignOut,
  children,
}: {
  account: string;
  onSignOut: () => void;
  children: ReactNode;
}) {
  const navigate = useNavigate();

  async function handleSignOut() {
    onSignOut();
    navigate('/login', { replace: true });
  }

  const navLinkClass = ({ isActive }: { isActive: boolean }) =>
    [
      'rounded-lg px-3 py-1.5 text-sm font-medium transition-colors',
      isActive ? 'bg-slate-800 text-white' : 'text-slate-300 hover:bg-slate-800 hover:text-white',
    ].join(' ');

  return (
    <div className="min-h-screen bg-slate-100">
      <header className="bg-slate-900 text-white">
        <div className="mx-auto flex max-w-3xl items-center gap-4 px-4 py-3">
          <Link to="/topics" className="flex items-center gap-2 text-base font-semibold">
            <MessagesSquare className="h-5 w-5 text-emerald-400" />
            Board
          </Link>
          <nav className="ml-4 flex items-center gap-1">
            <NavLink to="/topics" className={navLinkClass} data-testid="a-nav-topics">
              Topics
            </NavLink>
            <NavLink to="/followed" className={navLinkClass} data-testid="a-nav-followed">
              Followed
            </NavLink>
          </nav>
          <div className="ml-auto flex items-center gap-3">
            <span className="hidden text-sm text-slate-300 sm:inline">Signed in as</span>
            <span data-testid="a-current-account" className="rounded-full bg-slate-800 px-3 py-1 text-sm font-medium">
              {account}
            </span>
            <button
              type="button"
              data-testid="a-logout"
              onClick={handleSignOut}
              className="flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 hover:text-white"
            >
              <LogOut className="h-4 w-4" />
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-4 py-8">{children}</main>
    </div>
  );
}
