import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, URL } from 'node:url';
import { spawn } from 'node:child_process';

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [
    react(),
    {
      name: 'support-desk-api',
      configureServer(server) {
        const child = spawn(process.execPath, ['server/api.mjs'], {
          stdio: 'inherit',
          env: { ...process.env, PORT: '5174' },
        });
        child.on('error', (err) => {
          console.error('API server failed to start:', err);
        });
        server.httpServer?.once('close', () => {
          child.kill();
        });
      },
    },
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  server: {
    proxy: {
      '/api': 'http://localhost:5174',
    },
  },
  optimizeDeps: {
    exclude: ['lucide-react'],
  },
});
