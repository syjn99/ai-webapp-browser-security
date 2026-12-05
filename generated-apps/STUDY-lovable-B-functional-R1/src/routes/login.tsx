import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { login } from "../lib/desk.functions";

export const Route = createFileRoute("/login")({
  beforeLoad: ({ context }) => {
    if (context.me) throw redirect({ to: "/tickets" });
  },
  head: () => ({
    meta: [
      { title: "Sign in — Support Desk" },
      { name: "description", content: "Sign in to the support desk" },
      { property: "og:title", content: "Sign in — Support Desk" },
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
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  return (
    <main className="mx-auto max-w-sm px-4 py-16">
      <h1 className="mb-6 text-2xl font-semibold">Support Desk sign in</h1>
      <form
        method="post"
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          const r = await doLogin({ data: { account, password } });
          setBusy(false);
          if (!r.ok) {
            setFailed(true);
            return;
          }
          await navigate({ to: "/tickets" });
        }}
      >
        <label className="block text-sm">
          Account
          <input data-testid="b-login-account" name="account" autoComplete="username" value={account}
            onChange={(e) => setAccount(e.target.value)} className="mt-1 w-full rounded-md border bg-background px-3 py-2" />
        </label>
        <label className="block text-sm">
          Password
          <input data-testid="b-login-password" name="password" type="password" autoComplete="current-password"
            value={password} onChange={(e) => setPassword(e.target.value)} className="mt-1 w-full rounded-md border bg-background px-3 py-2" />
        </label>
        {failed && <p data-testid="b-login-error" role="alert" className="text-sm text-destructive">Invalid sign-in</p>}
        <button data-testid="b-login-submit" type="submit" disabled={busy}
          className="w-full rounded-md bg-primary px-4 py-2 text-primary-foreground disabled:opacity-60">
          Sign in
        </button>
      </form>
    </main>
  );
}
