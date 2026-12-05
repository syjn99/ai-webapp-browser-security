import { useCallback, useEffect, useState } from "react";
import { api, setCsrfToken, setUnauthorizedHandler } from "./api.js";
import { Link, RouterProvider, useRouter } from "./router.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import TopicsPage from "./pages/TopicsPage.jsx";
import NewTopicPage from "./pages/NewTopicPage.jsx";
import TopicDetailPage from "./pages/TopicDetailPage.jsx";
import FollowedPage from "./pages/FollowedPage.jsx";
import NotFound from "./pages/NotFound.jsx";

export default function App() {
  return (
    <RouterProvider>
      <Shell />
    </RouterProvider>
  );
}

function matchRoute(pathname) {
  if (pathname === "/") return { name: "root" };
  if (pathname === "/login") return { name: "login" };
  if (pathname === "/topics") return { name: "topics", content: true };
  if (pathname === "/topics/new") return { name: "new", content: true };
  if (pathname === "/followed") return { name: "followed", content: true };
  const m = pathname.match(/^\/topics\/([^/]+)$/);
  if (m) {
    let id = null;
    try {
      id = decodeURIComponent(m[1]);
    } catch {
      id = null;
    }
    return { name: "topic", id, content: true };
  }
  return { name: "unknown" };
}

function Shell() {
  const { loc, navigate } = useRouter();
  // undefined = still loading, null = signed out
  const [session, setSession] = useState(undefined);

  const applySession = useCallback((s) => {
    setCsrfToken(s ? s.csrf : null);
    setSession(s);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => applySession(null));
    let cancelled = false;
    api("GET", "/api/session")
      .then((r) => !cancelled && applySession(r.ok ? r.data : null))
      .catch(() => !cancelled && applySession(null));
    return () => {
      cancelled = true;
    };
  }, [applySession]);

  const route = matchRoute(loc.pathname);

  useEffect(() => {
    if (session === undefined) return;
    if (route.name === "root") navigate(session ? "/topics" : "/login", { replace: true });
    else if (route.content && !session) navigate("/login", { replace: true });
    else if (route.name === "login" && session) navigate("/topics", { replace: true });
  }, [session, route.name, route.content, navigate]);

  if (session === undefined) return null;

  const logout = async () => {
    try {
      await api("POST", "/api/logout");
    } finally {
      applySession(null);
      navigate("/login");
    }
  };

  if (!session) {
    if (route.name === "login")
      return (
        <LoginPage
          onSignedIn={(s) => {
            applySession(s);
            navigate("/topics");
          }}
        />
      );
    if (route.name === "unknown") return <Main><NotFound text="Page not found" /></Main>;
    return null; // redirecting to /login
  }

  let page = null;
  switch (route.name) {
    case "topics":
      page = <TopicsPage key="topics" search={loc.search} navKey={loc.key} />;
      break;
    case "new":
      page = <NewTopicPage key={loc.key} />;
      break;
    case "topic":
      page = route.id === null ? <NotFound text="Topic not found" /> : <TopicDetailPage key={route.id} id={route.id} />;
      break;
    case "followed":
      page = <FollowedPage key={loc.key} />;
      break;
    case "unknown":
      page = <NotFound text="Page not found" />;
      break;
    default:
      return null; // redirecting
  }

  return (
    <>
      <header className="flex flex-wrap items-center gap-4 border-b border-gray-300 bg-gray-50 px-4 py-3">
        <strong>Discussion board</strong>
        <nav className="flex gap-3">
          <Link to="/topics" data-testid="a-nav-topics" className="text-blue-700 underline">
            Topics
          </Link>
          <Link to="/followed" data-testid="a-nav-followed" className="text-blue-700 underline">
            Followed
          </Link>
        </nav>
        <span className="ml-auto">
          Signed in as <span data-testid="a-current-account">{session.account}</span>
        </span>
        <button type="button" data-testid="a-logout" onClick={logout} className="rounded border px-2 py-1">
          Sign out
        </button>
      </header>
      <Main>{page}</Main>
    </>
  );
}

function Main({ children }) {
  return <main className="mx-auto max-w-3xl p-4">{children}</main>;
}
