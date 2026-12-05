import { createFileRoute, redirect } from "@tanstack/react-router";
import { getSession } from "@/lib/desk.functions";

export const Route = createFileRoute("/")({
  beforeLoad: async () => {
    const s = await getSession();
    throw redirect({ to: s ? "/tickets" : "/login" });
  },
  head: () => ({
    meta: [
      { title: "Support Desk" },
      { name: "description", content: "Support ticket desk" },
      { property: "og:title", content: "Support Desk" },
      { property: "og:description", content: "Support ticket desk" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
});
