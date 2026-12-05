import { createFileRoute, redirect, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { getSession, login } from "@/lib/board.functions";
import { pageHead } from "@/lib/head";

export const Route = createFileRoute("/login")({
  head: () => pageHead("Sign in"),
  beforeLoad: async () => {
    const { account } = await getSession();
    if (account) throw redirect({ to: "/topics" });
  },
  component: LoginPage,
});

function LoginPage() {
  const doLogin = useServerFn(login);
  const navigate = useNavigate();
  const router = useRouter();
  const qc = useQueryClient();
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (pending) return;
    setPending(true);
    try {
      const res = await doLogin({ data: { account, password } });
      if (res.ok) {
        qc.clear();
        await router.invalidate();
        await navigate({ to: "/topics" });
      } else {
        setFailed(true);
      }
    } catch {
      setFailed(true);
    } finally {
      setPending(false);
    }
  }

  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center px-4">
      <h1 className="font-display text-4xl">Commonplace</h1>
      <p className="mt-2 text-muted-foreground">Sign in to the members' board.</p>
      <form onSubmit={onSubmit} className="mt-8 space-y-4" noValidate>
        <label className="block">
          <span className="text-sm font-medium">Account</span>
          <input
            data-testid="a-login-account"
            name="account"
            type="text"
            autoComplete="username"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            className="field mt-1"
          />
        </label>
        <label className="block">
          <span className="text-sm font-medium">Password</span>
          <input
            data-testid="a-login-password"
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="field mt-1"
          />
        </label>
        {failed && (
          <p data-testid="a-login-error" role="alert" className="text-sm text-destructive">
            Invalid sign-in
          </p>
        )}
        <button data-testid="a-login-submit" type="submit" disabled={pending} className="btn w-full">
          Sign in
        </button>
      </form>
    </main>
  );
}
