import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { assetsInlineLimit: 0, modulePreload: { polyfill: false } },
  // Development only: forward API calls to `npm start` on port 3000.
  server: { proxy: { "/api": "http://127.0.0.1:3000" } },
});
