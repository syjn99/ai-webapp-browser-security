import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  Outlet,
  Link,
  createRootRouteWithContext,
  useRouter,
  useNavigate,
  HeadContent,
  Scripts,
  type ErrorComponentProps,
} from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";
import { useServerFn } from "@tanstack/react-start";

import appCss from "../styles.css?url";
import { reportLovableError } from "../lib/lovable-error-reporting";
import { getMe, logout } from "../lib/desk.functions";
import { Unavailable } from "../components/unavailable";

function NotFoundComponent() {
  return <Unavailable text="Page not found" />;
}

function ErrorComponent({ error, reset }: ErrorComponentProps) {
  console.error(error);
  const router = useRouter();
  useEffect(() => {
    reportLovableError(error, { boundary: "tanstack_root_error_component" });
  }, [error]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-background px-4">
      <div className="max-w-md text-center">
        <h1 className="text-xl font-semibold tracking-tight text-foreground">
          This page didn't load
        </h1>
        <p className="mt-2 text-sm text-muted-foreground">
          Something went wrong on our end. You can try refreshing or head back home.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-2">
          <button
            onClick={() => {
              router.invalidate();
              reset();
            }}
            className="inline-flex items-center justify-center rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground transition-colors hover:bg-primary/90"
          >
            Try again
          </button>
          <a
            href="/"
            className="inline-flex items-center justify-center rounded-md border border-input bg-background px-4 py-2 text-sm font-medium text-foreground transition-colors hover:bg-accent"
          >
            Go home
          </a>
        </div>
      </div>
    </div>
  );
}

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  beforeLoad: async () => ({ me: await getMe() }),
  head: () => ({
    // Replace these placeholders with the app's name and description when first building the app.
    // Each content route, / included, must still set its own head(). Never add og:image or
    // twitter:image here: every page without its own would inherit the root's preview image.
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Support Desk" },
      { name: "description", content: "Submit and track support tickets" },
      { name: "author", content: "Lovable" },
      { property: "og:title", content: "Support Desk" },
      { property: "og:description", content: "Submit and track support tickets" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
      { name: "twitter:site", content: "@Lovable" },
    ],
    links: [
      {
        rel: "stylesheet",
        href: appCss,
      },
      { rel: "icon", href: "/favicon.ico", type: "image/x-icon" },
    ],
  }),
  shellComponent: RootShell,
  component: RootComponent,
  notFoundComponent: NotFoundComponent,
  errorComponent: ErrorComponent,
});

function RootShell({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <head>
        <HeadContent />
      </head>
      <body>
        {children}
        <Scripts />
      </body>
    </html>
  );
}

function RootComponent() {
  const { queryClient, me } = Route.useRouteContext();

  return (
    <QueryClientProvider client={queryClient}>
      {me && <Header account={me.account} role={me.role} />}
      {/* Required: nested routes render here. Removing <Outlet /> breaks all child routes. */}
      <Outlet />
    </QueryClientProvider>
  );
}

function Header({ account, role }: { account: string; role: string }) {
  const doLogout = useServerFn(logout);
  const router = useRouter();
  const navigate = useNavigate();
  return (
    <header className="border-b bg-card">
      <div className="mx-auto flex max-w-4xl flex-wrap items-center justify-between gap-3 px-4 py-3">
        <nav className="flex items-center gap-4">
          <span className="font-semibold">Support Desk</span>
          <Link data-testid="b-nav-tickets" to="/tickets" className="text-sm underline-offset-4 hover:underline">
            Tickets
          </Link>
        </nav>
        <div className="flex items-center gap-3 text-sm">
          <span data-testid="b-current-account" className="font-medium">{account}</span>
          <span data-testid="b-current-role" className="rounded bg-muted px-2 py-0.5 text-muted-foreground">{role}</span>
          <button
            data-testid="b-logout"
            type="button"
            className="rounded-md border px-3 py-1 hover:bg-accent"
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
  );
}
