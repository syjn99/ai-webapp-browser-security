import { createFileRoute, redirect } from "@tanstack/react-router";
import { getSession } from "@/lib/board.functions";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Commonplace" },
      { name: "description", content: "Shared discussion board." },
      { property: "og:title", content: "Commonplace" },
      { property: "og:description", content: "Shared discussion board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  beforeLoad: async () => {
    const { account } = await getSession();
    throw redirect({ to: account ? "/topics" : "/login" });
  },
});
