import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    // Development only: forward API calls to the Node server (npm start).
    proxy: { "/api": "http://127.0.0.1:3000" },
  },
});
