import { Navigate, Link, useNavigate } from 'react-router-dom';
import { useState, type FormEvent } from 'react';
import { useAuth } from './auth';
import { login } from './api';

export default function LoginPage() {
  const { account, loading, setAccount } = useAuth();
  const [accountValue, setAccountValue] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const navigate = useNavigate();

  if (loading) return null;
  if (account) return <Navigate to="/tickets" replace />;

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(false);
    const { ok, data } = await login(accountValue, password);
    setSubmitting(false);
    if (ok && data?.account) {
      setAccount(data.account);
      navigate('/tickets', { replace: true });
    } else {
      setError(true);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-100 px-4">
      <div className="w-full max-w-sm bg-white rounded-2xl shadow-sm border border-slate-200 p-8">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-10 h-10 rounded-xl bg-teal-600 flex items-center justify-center">
            <svg className="w-5 h-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2">
              <path strokeLinecap="round" strokeLinejoin="round" d="M8 10h8m-8 4h5m6 4.5V6a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h2l3 3 3-3h4a2 2 0 0 0 2-2z" />
            </svg>
          </div>
          <div>
            <h1 className="text-xl font-semibold text-slate-900 leading-tight">Support Desk</h1>
            <p className="text-sm text-slate-500">Sign in to your account</p>
          </div>
        </div>
        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label htmlFor="account" className="block text-sm font-medium text-slate-700 mb-1">Account</label>
            <input
              id="account"
              data-testid="b-login-account"
              type="text"
              autoComplete="username"
              value={accountValue}
              onChange={(e) => setAccountValue(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
            />
          </div>
          <div>
            <label htmlFor="password" className="block text-sm font-medium text-slate-700 mb-1">Password</label>
            <input
              id="password"
              data-testid="b-login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500 focus:border-teal-500"
            />
          </div>
          {error && (
            <p data-testid="b-login-error" className="text-sm text-red-600 bg-red-50 border border-red-200 rounded-lg px-3 py-2">
              Invalid sign-in
            </p>
          )}
          <button
            data-testid="b-login-submit"
            type="submit"
            disabled={submitting}
            className="w-full rounded-lg bg-teal-600 px-4 py-2.5 text-white font-medium hover:bg-teal-700 transition-colors disabled:opacity-60"
          >
            Sign in
          </button>
        </form>
      </div>
    </div>
  );
}
