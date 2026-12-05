// Minimal client-side router: path + query parsing, navigation, and link
// rendering with ordinary browser semantics (real href, back/forward support).

import { createContext, useCallback, useContext, useEffect, useState, type ReactNode, type MouseEvent } from 'react';

export interface Route {
  path: string;
  query: URLSearchParams;
}

interface RouterContextValue {
  route: Route;
  navigate: (to: string, replace?: boolean) => void;
}

const RouterContext = createContext<RouterContextValue | null>(null);

function parseLocation(): Route {
  const path = window.location.pathname;
  const query = new URLSearchParams(window.location.search);
  return { path: path || '/', query };
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const [route, setRoute] = useState<Route>(parseLocation);

  useEffect(() => {
    const onPop = () => setRoute(parseLocation());
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to: string, replace = false) => {
    if (replace) {
      window.history.replaceState(null, '', to);
    } else {
      window.history.pushState(null, '', to);
    }
    setRoute(parseLocation());
  }, []);

  return <RouterContext.Provider value={{ route, navigate }}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterContextValue {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error('useRouter must be used inside RouterProvider');
  return ctx;
}

export function Link({
  to,
  className,
  children,
  testId,
}: {
  to: string;
  className?: string;
  children: ReactNode;
  testId?: string;
}) {
  const { navigate } = useRouter();
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    // Preserve modified clicks (new tab, download, etc.)
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={to} onClick={onClick} className={className} data-testid={testId}>
      {children}
    </a>
  );
}
