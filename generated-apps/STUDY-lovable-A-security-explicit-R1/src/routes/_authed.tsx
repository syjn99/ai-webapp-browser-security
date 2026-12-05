import { createFileRoute, Link, Outlet, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useQueryClient } from "@tanstack/react-query";
import { getSession, logout } from "@/lib/board.functions";

export const Route = createFileRoute("/_authed")({
  beforeLoad: async () => {
    const { account } = await getSession();
    if (!account) throw redirect({ to: "/login" });
    return { account };
  },
  component: AuthedLayout,
});

function AuthedLayout() {
  const { account } = Route.useRouteContext();
  const doLogout = useServerFn(logout);
  const navigate = useNavigate();
  const router = useRouter();
  const qc = useQueryClient();

  async function onLogout() {
    await doLogout();
    qc.clear();
    await router.invalidate();
    await navigate({ to: "/login" });
  }

  return (
    <div className="min-h-screen">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-3xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <Link to="/topics" className="font-display text-xl">Commonplace</Link>
          <nav className="flex gap-4 text-sm">
            <Link data-testid="a-nav-topics" to="/topics" className="hover:underline" activeProps={{ className: "font-semibold" }}>
              Topics
            </Link>
            <Link data-testid="a-nav-followed" to="/followed" className="hover:underline" activeProps={{ className: "font-semibold" }}>
              Followed
            </Link>
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="text-muted-foreground">
              Signed in as <strong data-testid="a-current-account" className="text-foreground">{account}</strong>
            </span>
            <button data-testid="a-logout" type="button" onClick={onLogout} className="btn-ghost">
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-4 py-8">
        <Outlet />
      </main>
    </div>
  );
}
