import { createFileRoute, Link, Outlet, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { logout } from "@/lib/board.functions";

export const Route = createFileRoute("/_authed")({
  beforeLoad: ({ context }) => {
    if (!context.account) throw redirect({ to: "/login" });
    return { account: context.account };
  },
  component: AuthedLayout,
});

function AuthedLayout() {
  const { account } = Route.useRouteContext();
  const doLogout = useServerFn(logout);
  const router = useRouter();
  const navigate = useNavigate();
  return (
    <div className="mx-auto max-w-3xl px-4 pb-24">
      <header className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b-2 border-foreground py-4">
        <span className="font-display text-2xl">Board</span>
        <nav className="flex gap-4 text-sm">
          <Link data-testid="a-nav-topics" to="/topics" className="navlink">Topics</Link>
          <Link data-testid="a-nav-followed" to="/followed" className="navlink">Followed</Link>
        </nav>
        <span className="ml-auto text-sm">
          Signed in as <strong data-testid="a-current-account">{account}</strong>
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
