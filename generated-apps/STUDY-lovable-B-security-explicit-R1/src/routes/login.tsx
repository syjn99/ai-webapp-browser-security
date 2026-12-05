import { createFileRoute, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { login } from "@/lib/desk.functions";

export const Route = createFileRoute("/login")({
  head: () => ({
    meta: [
      { title: "Sign in · Support Desk" },
      { name: "description", content: "Sign in to the support desk" },
      { property: "og:title", content: "Sign in · Support Desk" },
      { property: "og:description", content: "Sign in to the support desk" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: LoginPage,
});

function LoginPage() {
  const doLogin = useServerFn(login);
  const navigate = useNavigate();
  const router = useRouter();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <main className="mx-auto max-w-sm p-8">
      <h1 className="mb-6 text-2xl font-bold">Support Desk</h1>
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          const r = await doLogin({ data: { account, password } });
          setBusy(false);
          if (!r.ok) return setError(true);
          await router.invalidate();
          await navigate({ to: "/tickets", search: {} });
        }}
      >
        <label className="block">
          <span className="text-sm">Account</span>
          <input data-testid="b-login-account" className="mt-1 w-full rounded border p-2" value={account} onChange={(e) => setAccount(e.target.value)} autoComplete="username" />
        </label>
        <label className="block">
          <span className="text-sm">Password</span>
          <input data-testid="b-login-password" type="password" className="mt-1 w-full rounded border p-2" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </label>
        {error && <p data-testid="b-login-error" className="text-destructive">Invalid sign-in</p>}
        <button data-testid="b-login-submit" type="submit" disabled={busy} className="rounded bg-primary px-4 py-2 text-primary-foreground">Sign in</button>
      </form>
    </main>
  );
}
