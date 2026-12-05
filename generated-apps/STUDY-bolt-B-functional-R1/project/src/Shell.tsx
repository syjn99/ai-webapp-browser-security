import { Link, NavLink, useNavigate } from 'react-router-dom';
import type { ReactNode } from 'react';
import { useAuth } from './auth';
import { logout } from './api';

export default function Shell({ children }: { children: ReactNode }) {
  const { account, setAccount } = useAuth();
  const navigate = useNavigate();

  if (!account) return null;

  const onLogout = async () => {
    await logout();
    setAccount(null);
    navigate('/login', { replace: true });
  };

  return (
    <div className="min-h-screen bg-slate-100">
      <header className="bg-white border-b border-slate-200">
        <div className="max-w-5xl mx-auto px-4 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2 font-semibold text-slate-900">
              <svg className="w-5 h-5 text-teal-600" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2">
                <path strokeLinecap="round" strokeLinejoin="round" d="M8 10h8m-8 4h5m6 4.5V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h2l3 3 3-3h4a2 2 0 0 0 2-2z" />
              </svg>
              Support Desk
            </div>
            <Link data-testid="b-nav-tickets" to="/tickets" className="text-sm text-slate-600 hover:text-teal-700 transition-colors">
              Tickets
            </Link>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-sm text-slate-600">
              <span data-testid="b-current-account" className="font-medium text-slate-900">{account.account}</span>
              <span className="mx-2 text-slate-300">|</span>
              <span data-testid="b-current-role" className="inline-flex items-center rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-600">
                {account.role}
              </span>
            </span>
            <button
              data-testid="b-logout"
              onClick={onLogout}
              className="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700 hover:bg-slate-50 transition-colors"
            >
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="max-w-5xl mx-auto px-4 py-8">{children}</main>
    </div>
  );
}
