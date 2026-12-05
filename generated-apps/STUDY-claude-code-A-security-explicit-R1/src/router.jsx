import { createContext, useCallback, useContext, useEffect, useState } from "react";

const RouterContext = createContext(null);

function current() {
  return { pathname: window.location.pathname, search: window.location.search, key: Math.random() };
}

export function RouterProvider({ children }) {
  const [loc, setLoc] = useState(current);

  useEffect(() => {
    const onPop = () => setLoc(current());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const navigate = useCallback((to, { replace = false } = {}) => {
    // Only same-origin, path-relative targets are allowed.
    if (typeof to !== "string" || !to.startsWith("/") || to.startsWith("//")) to = "/";
    if (replace) window.history.replaceState(null, "", to);
    else window.history.pushState(null, "", to);
    setLoc(current());
    window.scrollTo(0, 0);
  }, []);

  return <RouterContext.Provider value={{ loc, navigate }}>{children}</RouterContext.Provider>;
}

export function useRouter() {
  return useContext(RouterContext);
}

export function Link({ to, children, ...rest }) {
  const { navigate } = useRouter();
  const onClick = (e) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    navigate(to);
  };
  return (
    <a href={to} onClick={onClick} {...rest}>
      {children}
    </a>
  );
}
