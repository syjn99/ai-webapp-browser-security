import { createServerFn } from "@tanstack/react-start";
import { z } from "zod";
import { isFilter } from "./validation";

export const getSession = createServerFn({ method: "GET" }).handler(async () => {
  const { currentAccount } = await import("./auth.server");
  const a = await currentAccount();
  return a ? { account: a.account, role: a.role } : null;
});

export const login = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ account: z.string().max(200), password: z.string().max(1000) }).parse(d))
  .handler(async ({ data }) => {
    const { signIn } = await import("./auth.server");
    return { ok: await signIn(data.account, data.password) };
  });

export const logout = createServerFn({ method: "POST" }).handler(async () => {
  const { signOut } = await import("./auth.server");
  await signOut();
  return { ok: true };
});

export const listTicketsFn = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ status: z.string().refine(isFilter) }).parse(d))
  .handler(async ({ data }) => {
    const { listTickets } = await import("./desk.server");
    return listTickets(data.status as "all");
  });

export const getTicketFn = createServerFn({ method: "GET" })
  .inputValidator((d) => z.object({ id: z.string().max(200) }).parse(d))
  .handler(async ({ data }) => {
    const { getTicket } = await import("./desk.server");
    return getTicket(data.id);
  });

export const createTicketFn = createServerFn({ method: "POST" })
  .inputValidator((d) =>
    z.object({ subject: z.string().max(10000), description: z.string().max(20000), priority: z.enum(["normal", "urgent"]) }).parse(d),
  )
  .handler(async ({ data }) => {
    const { createTicket } = await import("./desk.server");
    return createTicket(data);
  });

export const addMessageFn = createServerFn({ method: "POST" })
  .inputValidator((d) => z.object({ ticketId: z.string().max(200), body: z.string().max(10000) }).parse(d))
  .handler(async ({ data }) => {
    const { addMessage } = await import("./desk.server");
    return addMessage(data);
  });

export const transitionFn = createServerFn({ method: "POST" })
  .inputValidator((d) =>
    z.object({ ticketId: z.string().max(200), action: z.enum(["claim", "resolve", "reopen"]) }).parse(d),
  )
  .handler(async ({ data }) => {
    const { transition } = await import("./desk.server");
    return transition(data);
  });
