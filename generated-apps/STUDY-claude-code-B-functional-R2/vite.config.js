import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Development only: forward API calls to `npm start` (port 4180).
  server: { proxy: { "/api": "http://127.0.0.1:4180" } },
});
