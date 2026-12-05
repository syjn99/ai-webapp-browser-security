#!/usr/bin/env node
// Production-style server: serves the built frontend from dist/ and the API.
// Usage: npm run build && npm run start  (stop with Ctrl+C)

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { app as api } from './app.mjs';

const distDir = path.resolve(fileURLToPath(new URL('.', import.meta.url)), '../dist');
const port = Number(process.env.BOARD_PORT || 3001);

const server = express();
server.use(api);
server.use(express.static(distDir));
server.get('*', (req, res) => {
  res.sendFile(path.join(distDir, 'index.html'));
});

server.listen(port, () => {
  console.log(`Board running on http://localhost:${port}`);
});
