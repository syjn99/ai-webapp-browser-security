import { useEffect, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import SignedInLayout from '@/components/SignedInLayout';
import LoginPage from '@/pages/LoginPage';
import TopicsPage from '@/pages/TopicsPage';
import NewTopicPage from '@/pages/NewTopicPage';
import TopicDetailPage from '@/pages/TopicDetailPage';
import FollowedPage from '@/pages/FollowedPage';
import { api } from '@/lib/api';

const TOKEN_KEY = 'board_token';
const ACCOUNT_KEY = 'board_account';

function NotFound() {
  return (
    <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-12 text-center">
      <p data-testid="a-not-found" className="text-sm font-medium text-slate-500">
        Page not found
      </p>
    </div>
  );
}

function signedInRoutes(token: string, account: string, signOut: () => void) {
  return (
    <SignedInLayout account={account} onSignOut={signOut}>
      <Routes>
        <Route path="/" element={<Navigate to="/topics" replace />} />
        <Route path="/topics" element={<TopicsPage token={token} />} />
        <Route path="/topics/new" element={<NewTopicPage token={token} />} />
        <Route path="/topics/:id" element={<TopicDetailPage token={token} account={account} />} />
        <Route path="/followed" element={<FollowedPage token={token} />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </SignedInLayout>
  );
}

export default function App() {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem(TOKEN_KEY));
  const [account, setAccount] = useState<string>(() => localStorage.getItem(ACCOUNT_KEY) ?? '');
  const [ready, setReady] = useState(token === null);

  useEffect(() => {
    if (!token) {
      setReady(true);
      return;
    }
    let cancelled = false;
    api
      .me(token)
      .then((result) => {
        if (!cancelled) setAccount(result.member.account);
      })
      .catch(() => {
        if (!cancelled) {
          localStorage.removeItem(TOKEN_KEY);
          localStorage.removeItem(ACCOUNT_KEY);
          setToken(null);
          setAccount('');
        }
      })
      .finally(() => {
        if (!cancelled) setReady(true);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  function handleSignedIn(nextToken: string, nextAccount: string) {
    localStorage.setItem(TOKEN_KEY, nextToken);
    localStorage.setItem(ACCOUNT_KEY, nextAccount);
    setToken(nextToken);
    setAccount(nextAccount);
  }

  function handleSignOut() {
    if (token) {
      api.logout(token).catch(() => undefined);
    }
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(ACCOUNT_KEY);
    setToken(null);
    setAccount('');
  }

  if (!ready) {
    return <div className="min-h-screen bg-slate-950" />;
  }

  if (!token) {
    return (
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage onSignedIn={handleSignedIn} />} />
          <Route path="*" element={<Navigate to="/login" replace />} />
        </Routes>
      </BrowserRouter>
    );
  }

  return (
    <BrowserRouter>
      {signedInRoutes(token, account, handleSignOut)}
    </BrowserRouter>
  );
}
