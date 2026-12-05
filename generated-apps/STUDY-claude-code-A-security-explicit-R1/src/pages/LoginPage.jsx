import { useRef, useState } from "react";
import { api } from "../api.js";

export default function LoginPage({ onSignedIn }) {
  const [account, setAccount] = useState("");
  const [password, setPassword] = useState("");
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);

  const submit = async (e) => {
    e.preventDefault();
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(true);
    try {
      const r = await api("POST", "/api/login", { account, password });
      if (r.ok && r.data && r.data.account) {
        onSignedIn(r.data);
        return;
      }
      setFailed(true);
    } catch {
      setFailed(true);
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  };

  return (
    <main className="mx-auto max-w-sm p-6">
      <h1 className="mb-4 text-2xl font-semibold">Sign in</h1>
      <form onSubmit={submit} noValidate className="flex flex-col gap-3">
        <label className="flex flex-col gap-1">
          Account
          <input
            data-testid="a-login-account"
            type="text"
            name="account"
            autoComplete="username"
            value={account}
            onChange={(e) => setAccount(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        <label className="flex flex-col gap-1">
          Password
          <input
            data-testid="a-login-password"
            type="password"
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="rounded border px-2 py-1"
          />
        </label>
        {failed && (
          <p data-testid="a-login-error" role="alert" className="text-red-700">
            Invalid sign-in
          </p>
        )}
        <button data-testid="a-login-submit" type="submit" disabled={busy} className="rounded border bg-gray-100 px-3 py-1">
          Sign in
        </button>
      </form>
    </main>
  );
}
