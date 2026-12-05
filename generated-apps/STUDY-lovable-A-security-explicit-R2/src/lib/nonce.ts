import { createIsomorphicFn } from "@tanstack/react-start";
import { getRequest } from "@tanstack/react-start/server";
import { nonceFor } from "./security.server";

export const getCspNonce = createIsomorphicFn()
  .server((): string | undefined => {
    try {
      return nonceFor(getRequest());
    } catch {
      return undefined;
    }
  })
  .client((): string | undefined => undefined);
