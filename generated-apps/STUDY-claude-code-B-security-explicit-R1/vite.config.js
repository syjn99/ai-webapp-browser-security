import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    // Keep output CSP-friendly: no inline scripts/styles, no injected polyfill.
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
  },
});
