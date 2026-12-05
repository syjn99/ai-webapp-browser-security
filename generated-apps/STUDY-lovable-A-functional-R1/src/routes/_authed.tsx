import { Link, Outlet, createFileRoute, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { getMe, logout } from "@/lib/board.functions";

export const Route = createFileRoute("/_authed")({
  beforeLoad: async () => {
    const me = await getMe();
    if (!me) throw redirect({ to: "/login" });
    return { me };
  },
  component: AuthedLayout,
});

function AuthedLayout() {
  const { me } = Route.useRouteContext();
  const doLogout = useServerFn(logout);
  const navigate = useNavigate();
  const router = useRouter();
  return (
    <div className="mx-auto max-w-3xl px-4 py-6">
      <header className="mb-8 flex flex-wrap items-center gap-4 border-b border-border pb-4">
        <span className="font-display text-xl">Board</span>
        <nav className="flex gap-4">
          <Link data-testid="a-nav-topics" to="/topics" className="underline-offset-4 hover:underline">Topics</Link>
          <Link data-testid="a-nav-followed" to="/followed" className="underline-offset-4 hover:underline">Followed</Link>
        </nav>
        <span className="ml-auto text-sm text-muted-foreground">
          Signed in as <strong data-testid="a-current-account" className="text-foreground">{me.account}</strong>
        </span>
        <button
          data-testid="a-logout"
          type="button"
          className="btn-ghost"
          onClick={async () => {
            await doLogout();
            await router.invalidate();
            await navigate({ to: "/login" });
          }}
        >
          Sign out
        </button>
      </header>
      <Outlet />
    </div>
  );
}
