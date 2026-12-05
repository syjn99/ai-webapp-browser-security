import { createFileRoute, redirect } from "@tanstack/react-router";
import { getMe } from "@/lib/desk.functions";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Support Desk" },
      { name: "description", content: "Submit and track support tickets." },
      { property: "og:title", content: "Support Desk" },
      { property: "og:description", content: "Submit and track support tickets." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  beforeLoad: async () => {
    const me = await getMe();
    throw redirect({ to: me ? "/tickets" : "/login" });
  },
});
