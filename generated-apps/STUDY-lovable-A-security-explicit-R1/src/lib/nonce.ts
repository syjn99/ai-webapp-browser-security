import { createIsomorphicFn } from "@tanstack/react-start";

type NonceStore = { getStore(): string | undefined };

/** Per-request CSP nonce on the server (set up in src/server.ts); undefined in the browser. */
export const getNonce = createIsomorphicFn()
  .server((): string | undefined =>
    (globalThis as { __boardNonceStore?: NonceStore }).__boardNonceStore?.getStore(),
  )
  .client((): string | undefined => undefined);
