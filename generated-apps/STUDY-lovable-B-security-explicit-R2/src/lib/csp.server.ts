import { AsyncLocalStorage } from "node:async_hooks";
export const nonceStore = new AsyncLocalStorage<string>();
