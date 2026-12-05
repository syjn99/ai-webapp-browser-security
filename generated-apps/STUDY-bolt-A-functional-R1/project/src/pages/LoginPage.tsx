import { FormEvent, useState } from 'react';
import { MessageSquareText } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import { useRouter } from '@/lib/router';

export default function LoginPage() {
  const { signIn } = useAuth();
  const { navigate } = useRouter();
  const [account, setAccount] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(false);
    try {
      await signIn(account.trim(), password);
      navigate('/topics');
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-canvas px-4">
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-3 mb-8 justify-center">
          <span className="inline-flex h-11 w-11 items-center justify-center rounded-2xl bg-primary-600 text-white shadow-lg shadow-primary-600/20">
            <MessageSquareText className="h-5 w-5" aria-hidden />
          </span>
          <h1 className="text-2xl font-semibold tracking-tight text-ink-900">Discussion Board</h1>
        </div>
        <form
          onSubmit={onSubmit}
          className="bg-white rounded-2xl border border-ink-100 shadow-sm p-6 space-y-4"
          noValidate
        >
          <div className="space-y-1.5">
            <label htmlFor="account" className="block text-sm font-medium text-ink-700">
              Account
            </label>
            <input
              id="account"
              type="text"
              data-testid="a-login-account"
              autoComplete="username"
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              className="block w-full rounded-lg border border-ink-200 bg-white px-3 py-2.5 text-ink-900 placeholder:text-ink-400 focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500 transition-colors"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="password" className="block text-sm font-medium text-ink-700">
              Password
            </label>
            <input
              id="password"
              type="password"
              data-testid="a-login-password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="block w-full rounded-lg border border-ink-200 bg-white px-3 py-2.5 text-ink-900 placeholder:text-ink-400 focus:outline-none focus:ring-2 focus:ring-primary-500/40 focus:border-primary-500 transition-colors"
            />
          </div>
          {error && (
            <p data-testid="a-login-error" role="alert" className="text-sm font-medium text-danger-600">
              Invalid sign-in
            </p>
          )}
          <button
            type="submit"
            data-testid="a-login-submit"
            disabled={busy}
            className="w-full inline-flex justify-center items-center gap-2 rounded-lg bg-primary-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-primary-700 focus:outline-none focus:ring-2 focus:ring-primary-500/40 disabled:opacity-60 transition-colors"
          >
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>
    </div>
  );
}
