import { createContext, useCallback, useContext, useEffect, useState, ReactNode } from 'react';
import { Account } from '../shared/validation';
import { fetchMe, getToken, logout as apiLogout, setToken } from './api';

interface AuthState {
  account: Account | null;
  loading: boolean;
  signIn: (account: Account, token: string) => void;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthState>({
  account: null,
  loading: true,
  signIn: () => {},
  signOut: async () => {},
});

export function AuthProvider({ children }: { children: ReactNode }) {
  const [account, setAccount] = useState<Account | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      if (!getToken()) {
        setLoading(false);
        return;
      }
      const res = await fetchMe();
      if (cancelled) return;
      if (res.ok && res.data?.account) {
        setAccount(res.data.account);
      } else {
        setToken(null);
      }
      setLoading(false);
    }
    bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  const signIn = useCallback((acc: Account, token: string) => {
    setToken(token);
    setAccount(acc);
  }, []);

  const signOut = useCallback(async () => {
    await apiLogout();
    setToken(null);
    setAccount(null);
  }, []);

  return (
    <AuthContext.Provider value={{ account, loading, signIn, signOut }}>{children}</AuthContext.Provider>
  );
}

export function useAuth(): AuthState {
  return useContext(AuthContext);
}
