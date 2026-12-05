import { createFileRoute, redirect } from "@tanstack/react-router";

export const Route = createFileRoute("/")({
  beforeLoad: ({ context }) => {
    throw redirect({ to: context.me ? "/tickets" : "/login" });
  },
  head: () => ({
    meta: [
      { title: "Support Desk" },
      { name: "description", content: "Submit and track support tickets" },
      { property: "og:title", content: "Support Desk" },
      { property: "og:description", content: "Submit and track support tickets" },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary" },
    ],
  }),
});
