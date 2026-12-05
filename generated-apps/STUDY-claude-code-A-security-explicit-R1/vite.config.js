import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // Keep all assets as files so the strict CSP (no inline/data scripts) applies cleanly.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  server: {
    // Development only: proxy API calls to `npm start` running on port 3000.
    proxy: { "/api": "http://127.0.0.1:3000" },
  },
});
