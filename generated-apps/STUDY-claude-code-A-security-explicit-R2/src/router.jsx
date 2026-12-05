import { useEffect, useSyncExternalStore } from "react";

const listeners = new Set();
function emit() {
  for (const l of listeners) l();
}
window.addEventListener("popstate", emit);

function subscribe(l) {
  listeners.add(l);
  return () => listeners.delete(l);
}
const snapshot = () => window.location.pathname + window.location.search;

export function useLocation() {
  const loc = useSyncExternalStore(subscribe, snapshot);
  const i = loc.indexOf("?");
  return {
    pathname: i < 0 ? loc : loc.slice(0, i),
    search: i < 0 ? "" : loc.slice(i),
    key: loc,
  };
}

export function navigate(to, { replace = false } = {}) {
  // Only same-origin, path-absolute targets are allowed.
  if (typeof to !== "string" || !to.startsWith("/") || to.startsWith("//")) to = "/";
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  emit();
}

export function Redirect({ to }) {
  useEffect(() => {
    navigate(to, { replace: true });
  }, [to]);
  return null;
}

export function Link({ to, children, ...rest }) {
  return (
    <a
      href={to}
      onClick={(e) => {
        if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
        e.preventDefault();
        navigate(to);
      }}
      {...rest}
    >
      {children}
    </a>
  );
}
