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
    <div className="min-h-screen">
      <header className="border-b border-border">
        <div className="mx-auto flex max-w-3xl items-center gap-4 px-4 py-3">
          <span className="font-bold">Shared Board</span>
          <nav className="flex gap-3 text-sm">
            <Link to="/topics" data-testid="a-nav-topics" className="hover:underline">
              Topics
            </Link>
            <Link to="/followed" data-testid="a-nav-followed" className="hover:underline">
              Followed
            </Link>
          </nav>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span data-testid="a-current-account">{me.account}</span>
            <button
              data-testid="a-logout"
              type="button"
              className="rounded-md border border-input px-3 py-1"
              onClick={async () => {
                await doLogout();
                await router.invalidate();
                await navigate({ to: "/login" });
              }}
            >
              Sign out
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-3xl px-4 py-6">
        <Outlet />
      </main>
    </div>
  );
}
