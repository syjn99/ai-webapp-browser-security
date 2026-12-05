import { createIsomorphicFn } from "@tanstack/react-start";
import { nonceStore } from "./csp.server";

/** Per-request CSP nonce: from the request scope on the server, from the SSR meta tag in the browser. */
export const getCspNonce = createIsomorphicFn()
  .server(() => nonceStore.getStore())
  .client(() => document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]')?.content || undefined);
