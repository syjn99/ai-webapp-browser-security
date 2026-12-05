import { createFileRoute, Link, Outlet, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { getMe, signOut } from "@/lib/desk.functions";

export const Route = createFileRoute("/_authed")({
  beforeLoad: async () => {
    const me = await getMe();
    if (!me) throw redirect({ to: "/login" });
    return { me };
  },
  component: Layout,
});

function Layout() {
  const { me } = Route.useRouteContext();
  const doSignOut = useServerFn(signOut);
  const navigate = useNavigate();
  const router = useRouter();
  return (
    <div className="min-h-screen">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-4xl flex-wrap items-center gap-4 px-4 py-3">
          <Link to="/tickets" data-testid="b-nav-tickets" className="font-display text-xl">Support Desk</Link>
          <span className="ml-auto text-sm text-muted-foreground">
            <span data-testid="b-current-account" className="font-medium text-foreground">{me.account}</span>
            {" · "}
            <span data-testid="b-current-role">{me.role}</span>
          </span>
          <button
            data-testid="b-logout"
            className="btn-ghost"
            onClick={async () => {
              await doSignOut();
              await router.invalidate();
              await navigate({ to: "/login" });
            }}
          >
            Sign out
          </button>
        </div>
      </header>
      <main className="mx-auto max-w-4xl px-4 py-8"><Outlet /></main>
    </div>
  );
}
