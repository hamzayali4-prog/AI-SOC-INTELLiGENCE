import http from 'node:http';
import path from 'node:path';
import express from 'express';
import dotenv from 'dotenv';
import { WebSocketServer, type WebSocket } from 'ws';
import { initializeDatabase } from './server/db/database.ts';
import { seedInitialData } from './server/db/seed.ts';
import { createApiRouter } from './server/routes/api.ts';
import { verifySessionToken } from './server/security/auth.ts';

dotenv.config();

initializeDatabase();
seedInitialData();

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '4mb' }));

const server = http.createServer(app);

// WebSocket server for real-time alert & workflow updates
const wss = new WebSocketServer({ noServer: true });
const clients = new Map<WebSocket, { orgId: string; userId: string }>();

server.on('upgrade', (request, socket, head) => {
  const url = new URL(request.url || '/', 'http://localhost');
  if (url.pathname !== '/ws') {
    socket.destroy();
    return;
  }
  const token = url.searchParams.get('token') || '';
  const session = verifySessionToken(token);
  if (!session) {
    socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
    socket.destroy();
    return;
  }

  wss.handleUpgrade(request, socket, head, (ws) => {
    const requestedOrg = url.searchParams.get('orgId');
    const activeOrg =
      requestedOrg && session.permissions.includes('orgs:switch') ? requestedOrg : session.orgId;
    clients.set(ws, { orgId: activeOrg, userId: session.userId });
    ws.send(JSON.stringify({ type: 'ws_connected', orgId: activeOrg, timestamp: new Date().toISOString() }));
    ws.on('close', () => clients.delete(ws));
  });
});

function broadcastWs(orgId: string, event: Record<string, unknown>): void {
  const payload = JSON.stringify({ ...event, timestamp: new Date().toISOString() });
  for (const [ws, meta] of clients.entries()) {
    if (meta.orgId === orgId && ws.readyState === ws.OPEN) {
      ws.send(payload);
    }
  }
}

app.use('/api/v1', createApiRouter(broadcastWs));

async function startServer(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const PORT = Number(process.env.PORT || 3000);
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`AI SOC INTELLIGENCE listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start AI SOC INTELLIGENCE server:', err);
  process.exit(1);
});
