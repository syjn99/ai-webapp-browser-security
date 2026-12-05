import { createFileRoute, redirect } from "@tanstack/react-router";
import { getMe } from "@/lib/board.functions";

export const Route = createFileRoute("/")({
  beforeLoad: async () => {
    const me = await getMe();
    throw redirect({ to: me ? "/topics" : "/login" });
  },
  head: () => ({
    meta: [
      { title: "Shared Board" },
      { name: "description", content: "A small shared discussion board for members." },
      { property: "og:title", content: "Shared Board" },
      { property: "og:description", content: "A small shared discussion board for members." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
});
