import { FormEvent, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { MessagesSquare } from 'lucide-react';
import { api } from '@/lib/api';

export default function LoginPage({
  onSignedIn,
}: {
  onSignedIn: (token: string, account: string) => void;
}) {
  const navigate = useNavigate();
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = 'Sign in — Board';
  }, []);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api.login(account, password);
      onSignedIn(result.token, result.member.account);
      navigate('/topics', { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid sign-in');
      setPassword('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 px-4">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex flex-col items-center gap-3 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-500/15">
            <MessagesSquare className="h-6 w-6 text-emerald-400" />
          </div>
          <h1 className="text-2xl font-semibold text-white">Shared discussion board</h1>
          <p className="text-sm text-slate-400">Sign in with your member account to continue.</p>
        </div>
        <form
          onSubmit={handleSubmit}
          className="space-y-5 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-xl"
        >
          <div className="space-y-1.5">
            <label htmlFor="login-account" className="text-sm font-medium text-slate-200">
              Account
            </label>
            <input
              id="login-account"
              type="text"
              data-testid="a-login-account"
              value={account}
              onChange={(event) => setAccount(event.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-white placeholder-slate-500 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/30"
              placeholder="e.g. alice"
              autoComplete="username"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="login-password" className="text-sm font-medium text-slate-200">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              data-testid="a-login-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950/60 px-3 py-2 text-sm text-white placeholder-slate-500 outline-none transition-colors focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/30"
              placeholder="Your password"
              autoComplete="current-password"
            />
          </div>
          {error && (
            <p data-testid="a-login-error" className="rounded-lg bg-red-500/10 px-3 py-2 text-sm text-red-300">
              {error}
            </p>
          )}
          <button
            type="submit"
            data-testid="a-login-submit"
            disabled={busy}
            className="w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}
