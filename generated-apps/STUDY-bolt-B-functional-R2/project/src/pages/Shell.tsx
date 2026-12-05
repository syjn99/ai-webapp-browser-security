import { ReactNode } from 'react';
import { Headset, LogOut, Ticket } from 'lucide-react';
import { useAuth } from '../auth';
import { navigate } from '../router';

export default function Shell({ children }: { children: ReactNode }) {
  const { account, signOut } = useAuth();
  if (!account) return null;

  return (
    <div className="min-h-screen bg-slate-100">
      <header className="bg-white border-b border-slate-200">
        <div className="max-w-5xl mx-auto px-4 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="h-9 w-9 rounded-lg bg-teal-600 flex items-center justify-center">
              <Headset className="h-5 w-5 text-white" />
            </div>
            <span className="font-semibold text-slate-900">Support Desk</span>
            <a
              data-testid="b-nav-tickets"
              href="/tickets"
              className="ml-4 flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-teal-700 transition-colors"
            >
              <Ticket className="h-4 w-4" />
              Tickets
            </a>
          </div>
          <div className="flex items-center gap-3">
            <span className="text-sm text-slate-500">
              Signed in as{' '}
              <span data-testid="b-current-account" className="font-semibold text-slate-800">
                {account.account}
              </span>{' '}
              <span
                data-testid="b-current-role"
                className="ml-1 inline-flex items-center rounded-full bg-slate-100 border border-slate-200 px-2 py-0.5 text-xs font-medium text-slate-600"
              >
                {account.role}
              </span>
            </span>
            <button
              data-testid="b-logout"
              onClick={async () => {
                await signOut();
                navigate('/login');
              }}
              className="flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50 hover:border-slate-400 transition-colors"
            >
              <LogOut className="h-4 w-4" />
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="max-w-5xl mx-auto px-4 py-8">{children}</main>
    </div>
  );
}
