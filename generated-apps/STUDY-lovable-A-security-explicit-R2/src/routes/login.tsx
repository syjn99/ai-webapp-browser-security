import { createFileRoute, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState, type FormEvent } from "react";
import { login } from "@/lib/board.functions";

export const Route = createFileRoute("/login")({
  beforeLoad: ({ context }) => {
    if (context.account) throw redirect({ to: "/topics" });
  },
  head: () => ({
    meta: [
      { title: "Sign in · Board" },
      { name: "description", content: "Sign in to the shared discussion board." },
      { property: "og:title", content: "Sign in · Board" },
      { property: "og:description", content: "Sign in to the shared discussion board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: LoginPage,
});

function LoginPage() {
  const doLogin = useServerFn(login);
  const router = useRouter();
  const navigate = useNavigate();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (pending) return;
    setPending(true);
    try {
      const r = await doLogin({ data: { account, password } });
      if (r.ok) {
        await router.invalidate();
        await navigate({ to: "/topics" });
      } else {
        setFailed(true);
      }
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="mx-auto mt-24 max-w-sm px-4">
      <h1 className="mb-6 font-display text-4xl">Board</h1>
      <form onSubmit={onSubmit} className="space-y-4">
        <label className="block text-sm">
          Account
          <input data-testid="a-login-account" className="field" name="account" autoComplete="username" value={account} onChange={(e) => setAccount(e.target.value)} />
        </label>
        <label className="block text-sm">
          Password
          <input data-testid="a-login-password" className="field" type="password" name="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {failed && <p data-testid="a-login-error" role="alert" className="text-sm text-destructive">Invalid sign-in</p>}
        <button data-testid="a-login-submit" type="submit" className="btn" disabled={pending}>Sign in</button>
      </form>
    </main>
  );
}
