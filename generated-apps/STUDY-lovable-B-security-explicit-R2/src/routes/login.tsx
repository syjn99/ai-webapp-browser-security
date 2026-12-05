import { createFileRoute, redirect, useNavigate, useRouter, useHydrated } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { getSession, login } from "../lib/desk.functions";

export const Route = createFileRoute("/login")({
  head: () => ({ meta: [{ title: "Sign in · Support Desk" }, { name: "description", content: "Sign in to the support desk" }, { property: "og:title", content: "Sign in · Support Desk" }, { property: "og:description", content: "Sign in to the support desk" }, { property: "og:type", content: "website" }, { name: "twitter:card", content: "summary" }] }),
  beforeLoad: async () => {
    if (await getSession()) throw redirect({ to: "/tickets" });
  },
  component: LoginPage,
});

function LoginPage() {
  const hydrated = useHydrated();
  const doLogin = useServerFn(login);
  const navigate = useNavigate();
  const router = useRouter();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await doLogin({ data: { account, password } });
      if (r.ok) {
        await router.invalidate();
        await navigate({ to: "/tickets" });
      } else setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto mt-24 max-w-sm px-4">
      <h1 className="mb-6 text-2xl font-semibold">Support Desk</h1>
      <form onSubmit={onSubmit} className="space-y-4">
        <label className="block text-sm">Account
          <input data-testid="b-login-account" name="account" autoComplete="username" disabled={!hydrated} value={account} onChange={(e) => setAccount(e.target.value)} className="mt-1 w-full rounded border border-input px-3 py-2" />
        </label>
        <label className="block text-sm">Password
          <input data-testid="b-login-password" type="password" name="password" autoComplete="current-password" disabled={!hydrated} value={password} onChange={(e) => setPassword(e.target.value)} className="mt-1 w-full rounded border border-input px-3 py-2" />
        </label>
        {failed && <p data-testid="b-login-error" role="alert" className="text-sm text-destructive">Invalid sign-in</p>}
        <button data-testid="b-login-submit" type="submit" disabled={!hydrated || busy} className="w-full rounded bg-primary px-4 py-2 text-primary-foreground disabled:opacity-60">Sign in</button>
      </form>
    </main>
  );
}
