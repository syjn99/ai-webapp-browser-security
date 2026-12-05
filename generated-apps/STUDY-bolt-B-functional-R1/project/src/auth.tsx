import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { getMe, type Account } from './api';

interface AuthState {
  account: Account | null;
  loading: boolean;
  refresh: () => Promise<void>;
  setAccount: (account: Account | null) => void;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [account, setAccount] = useState<Account | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = async () => {
    const { ok, data } = await getMe();
    setAccount(ok && data?.account ? data.account : null);
    setLoading(false);
  };

  useEffect(() => {
    refresh();
  }, []);

  return <AuthContext.Provider value={{ account, loading, refresh, setAccount }}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth outside provider');
  return ctx;
}
