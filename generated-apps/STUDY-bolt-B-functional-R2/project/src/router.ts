import { useCallback, useEffect, useState } from 'react';

const ROUTE_EVENT = 'route-change';

export function navigate(path: string): void {
  window.history.pushState({}, '', path);
  window.dispatchEvent(new PopStateEvent(ROUTE_EVENT));
}

export function useRoute(): { path: string; query: URLSearchParams } {
  const parse = useCallback(() => {
    const url = new URL(window.location.href);
    return { path: url.pathname, query: url.searchParams };
  }, []);
  const [route, setRoute] = useState(parse);

  useEffect(() => {
    const update = () => setRoute(parse());
    window.addEventListener('popstate', update);
    window.addEventListener(ROUTE_EVENT, update);
    return () => {
      window.removeEventListener('popstate', update);
      window.removeEventListener(ROUTE_EVENT, update);
    };
  }, [parse]);

  return route;
}
