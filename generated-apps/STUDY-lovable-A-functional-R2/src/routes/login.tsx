import { createFileRoute, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { login } from "@/lib/board.functions";

export const Route = createFileRoute("/login")({
  head: () => ({
    meta: [
      { title: "Sign in — Shared Board" },
      { name: "description", content: "Sign in to the shared discussion board." },
      { property: "og:title", content: "Sign in — Shared Board" },
      { property: "og:description", content: "Sign in to the shared discussion board." },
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
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (pending) return;
    setPending(true);
    try {
      const res = await doLogin({ data: { account: account.trim(), password } });
      if (!res.ok) {
        setFailed(true);
        return;
      }
      await router.invalidate();
      await navigate({ to: "/topics" });
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center px-4">
      <h1 className="mb-6 text-3xl font-bold tracking-tight">Shared Board</h1>
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        <label className="block text-sm font-medium">
          Account
          <input
            data-testid="a-login-account"
            className="mt-1 w-full rounded-md border border-input bg-background px-3 py-2"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            autoComplete="username"
          />
        </label>
        <label className="block text-sm font-medium">
          Password
          <input
            data-testid="a-login-password"
            type="password"
            className="mt-1 w-full rounded-md border border-input bg-background px-3 py-2"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </label>
        {failed && (
          <p data-testid="a-login-error" role="alert" className="text-sm text-destructive">
            Invalid sign-in
          </p>
        )}
        <button
          data-testid="a-login-submit"
          type="submit"
          disabled={pending}
          className="w-full rounded-md bg-primary px-4 py-2 font-medium text-primary-foreground"
        >
          Sign in
        </button>
      </form>
    </main>
  );
}
