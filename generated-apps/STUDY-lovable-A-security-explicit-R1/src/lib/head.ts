export const pageHead = (title: string, description = "Shared discussion board.") => ({
  meta: [
    { title: `${title} · Commonplace` },
    { name: "description", content: description },
    { property: "og:title", content: `${title} · Commonplace` },
    { property: "og:description", content: description },
    { property: "og:type", content: "website" },
    { name: "twitter:card", content: "summary" },
    { name: "robots", content: "noindex" },
  ],
});
