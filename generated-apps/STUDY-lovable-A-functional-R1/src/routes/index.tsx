import { createFileRoute, redirect } from "@tanstack/react-router";
import { getMe } from "@/lib/board.functions";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "Discussion Board" },
      { name: "description", content: "A shared discussion board." },
      { property: "og:title", content: "Discussion Board" },
      { property: "og:description", content: "A shared discussion board." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
  beforeLoad: async () => {
    const me = await getMe();
    throw redirect({ to: me ? "/topics" : "/login" });
  },
});
