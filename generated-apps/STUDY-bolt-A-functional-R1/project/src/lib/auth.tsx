import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import type { Member } from '@shared';
import { fetchMe, login as apiLogin, logout as apiLogout } from './api';

interface AuthContextValue {
  member: Member | null;
  loading: boolean;
  signIn: (account: string, password: string) => Promise<Member>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [member, setMember] = useState<Member | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    fetchMe().then((m) => {
      if (!cancelled) {
        setMember(m);
        setLoading(false);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const signIn = async (account: string, password: string) => {
    const { member: m } = await apiLogin(account, password);
    setMember(m);
    return m;
  };

  const signOut = async () => {
    await apiLogout();
    setMember(null);
  };

  return <AuthContext.Provider value={{ member, loading, signIn, signOut }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
