import { createFileRoute, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { login } from "@/lib/board.functions";

export const Route = createFileRoute("/login")({
  head: () => ({
    meta: [
      { title: "Sign in · Discussion Board" },
      { name: "description", content: "Sign in to the discussion board." },
      { property: "og:title", content: "Sign in · Discussion Board" },
      { property: "og:description", content: "Sign in to the discussion board." },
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

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    try {
      const res = await doLogin({ data: { account, password } });
      if (res.ok) {
        await router.invalidate();
        await navigate({ to: "/topics" });
      } else setError(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="mx-auto max-w-sm px-4 py-16">
      <h1 className="mb-6 font-display text-3xl">Discussion Board</h1>
      <form onSubmit={onSubmit} className="space-y-4">
        <label className="block">
          <span className="text-sm">Account</span>
          <input data-testid="a-login-account" className="field" value={account} onChange={(e) => setAccount(e.target.value)} autoComplete="username" />
        </label>
        <label className="block">
          <span className="text-sm">Password</span>
          <input data-testid="a-login-password" type="password" className="field" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </label>
        {error && <p data-testid="a-login-error" className="text-destructive">Invalid sign-in</p>}
        <button data-testid="a-login-submit" type="submit" className="btn" disabled={busy}>Sign in</button>
      </form>
    </main>
  );
}
