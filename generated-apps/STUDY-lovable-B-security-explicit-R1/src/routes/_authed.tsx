import { createFileRoute, Link, Outlet, redirect, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { getSession, logout } from "@/lib/desk.functions";

export const Route = createFileRoute("/_authed")({
  beforeLoad: async () => {
    const session = await getSession();
    if (!session) throw redirect({ to: "/login" });
    return { session };
  },
  component: AuthedLayout,
});

function AuthedLayout() {
  const { session } = Route.useRouteContext();
  const doLogout = useServerFn(logout);
  const navigate = useNavigate();
  return (
    <div className="mx-auto max-w-3xl p-6">
      <header className="mb-6 flex flex-wrap items-center gap-4 border-b pb-4">
        <Link data-testid="b-nav-tickets" to="/tickets" className="font-bold">Tickets</Link>
        <span className="ml-auto text-sm">
          <span data-testid="b-current-account">{session.account}</span> (<span data-testid="b-current-role">{session.role}</span>)
        </span>
        <button
          data-testid="b-logout"
          type="button"
          className="rounded border px-3 py-1 text-sm"
          onClick={async () => {
            await doLogout();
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
