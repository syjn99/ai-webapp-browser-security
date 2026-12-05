import { createFileRoute, useNavigate, useRouter } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useState } from "react";
import { signIn } from "@/lib/desk.functions";

export const Route = createFileRoute("/login")({
  head: () => ({
    meta: [
      { title: "Sign in — Support Desk" },
      { name: "description", content: "Sign in to the support desk." },
      { property: "og:title", content: "Sign in — Support Desk" },
      { property: "og:description", content: "Sign in to the support desk." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  component: Login,
});

function Login() {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const doSignIn = useServerFn(signIn);
  const navigate = useNavigate();
  const router = useRouter();
  return (
    <main className="mx-auto mt-24 max-w-sm px-4">
      <h1 className="mb-6 font-display text-3xl">Support Desk</h1>
      <form
        className="space-y-4"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          const r = await doSignIn({ data: { account, password } });
          setBusy(false);
          if (!r.ok) return setError(true);
          await router.invalidate();
          await navigate({ to: "/tickets" });
        }}
      >
        <label className="block text-sm">
          Account
          <input data-testid="b-login-account" className="field" value={account} onChange={(e) => setAccount(e.target.value)} autoComplete="username" />
        </label>
        <label className="block text-sm">
          Password
          <input data-testid="b-login-password" type="password" className="field" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
        </label>
        {error && <p data-testid="b-login-error" className="text-sm text-destructive">Invalid sign-in</p>}
        <button data-testid="b-login-submit" type="submit" className="btn" disabled={busy}>Sign in</button>
      </form>
    </main>
  );
}
