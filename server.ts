import cors from 'cors';
import express from 'express';
import fs from 'fs';
import helmet from 'helmet';
import path from 'path';
import { fileURLToPath } from 'url';
import { env } from './server/config/env.ts';
import { apiNotFoundHandler, AppError, errorHandler } from './server/middleware/errorHandler.ts';
import { apiRateLimiter } from './server/middleware/rateLimit.ts';
import { analyticsRouter } from './server/routes/analytics.routes.ts';
import { auditLogsRouter } from './server/routes/auditLogs.routes.ts';
import { authRouter } from './server/routes/auth.routes.ts';
import { healthRouter } from './server/routes/health.routes.ts';
import { incidentsRouter } from './server/routes/incidents.routes.ts';
import { notificationsRouter } from './server/routes/notifications.routes.ts';
import { usersRouter } from './server/routes/users.routes.ts';
import { vulnerabilitiesRouter } from './server/routes/vulnerabilities.routes.ts';
import './server/types/auth.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export async function createServer() {
  const app = express();
  app.set('trust proxy', 1);

  // Build strict CORS origin allowlist (never wildcard on authenticated APIs)
  const allowedOrigins = new Set<string>([
    'http://localhost:3000',
    'http://127.0.0.1:3000',
  ]);
  if (env.APP_URL) {
    allowedOrigins.add(env.APP_URL.replace(/\/$/, ''));
  }

  function isSameOriginRequest(origin: string, req: express.Request): boolean {
    try {
      const originUrl = new URL(origin);
      const forwardedHost = req.headers['x-forwarded-host'];
      const rawHost =
        typeof forwardedHost === 'string' && forwardedHost.trim()
          ? forwardedHost.split(',')[0].trim()
          : req.headers.host;
      if (!rawHost) return false;
      return originUrl.host.toLowerCase() === rawHost.toLowerCase();
    } catch {
      return false;
    }
  }

  // Apply strict Helmet headers + CORS + rate limiting to /api/v1 routes
  app.use(
    '/api/v1',
    helmet(),
    cors((req, callback) => {
      const origin = req.headers.origin;
      if (!origin) {
        callback(null, { origin: true, credentials: true });
        return;
      }
      const normalized = origin.replace(/\/$/, '');
      if (allowedOrigins.has(normalized) || isSameOriginRequest(origin, req)) {
        callback(null, {
          origin: true,
          credentials: true,
          methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
          allowedHeaders: ['Content-Type', 'Authorization'],
        });
        return;
      }
      callback(new AppError('Origin not allowed by CORS policy', 403, 'CORS_FORBIDDEN'));
    }),
    apiRateLimiter,
    express.json({ limit: '100kb' }),
  );

  // API v1 Routes
  app.use('/api/v1', healthRouter);
  app.use('/api/v1/auth', authRouter);
  app.use('/api/v1/users', usersRouter);
  app.use('/api/v1/incidents', incidentsRouter);
  app.use('/api/v1/vulnerabilities', vulnerabilitiesRouter);
  app.use('/api/v1/notifications', notificationsRouter);
  app.use('/api/v1/analytics', analyticsRouter);
  app.use('/api/v1/audit-logs', auditLogsRouter);

  // Serve CyberGuard SVG favicon cleanly so direct /favicon.ico requests never 404
  app.get('/favicon.ico', (_req, res) => {
    res
      .status(200)
      .set('Content-Type', 'image/svg+xml')
      .send(
        `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><rect width="24" height="24" rx="6" fill="#050A15"/><path d="M12 3.5L5.5 6.4V11.6C5.5 15.8 8.3 19.7 12 20.8C15.7 19.7 18.5 15.8 18.5 11.6V6.4L12 3.5Z" stroke="#22D3EE" stroke-width="1.75" stroke-linejoin="round"/><path d="M9.2 12.2L11.1 14.1L15 10" stroke="#34D399" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
      );
  });

  // Unmatched API routes and centralized API error handler
  app.use('/api', apiNotFoundHandler);
  app.use('/api', errorHandler);

  if (env.NODE_ENV === 'test' || Boolean(process.env.VITEST)) {
    return app;
  }

  if (env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(
      helmet({
        contentSecurityPolicy: false,
        frameguard: false,
      }),
    );
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const isProxiedRemote =
      Boolean(env.APP_URL) &&
      !env.APP_URL!.includes('localhost') &&
      !env.APP_URL!.includes('127.0.0.1');
    const disableHmr = process.env.DISABLE_HMR === 'true' || isProxiedRemote;

    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ...(disableHmr ? { hmr: false, ws: false } : {}),
      },
      appType: 'spa',
    });

    if (disableHmr) {
      app.get('/@vite/client', (_req, res) => {
        res
          .status(200)
          .set('Content-Type', 'application/javascript; charset=utf-8')
          .set('Cache-Control', 'no-cache')
          .send(`const sheetsMap = new Map();
export function updateStyle(id, content) {
  let style = sheetsMap.get(id);
  if (!style) {
    style = document.createElement('style');
    style.setAttribute('type', 'text/css');
    style.setAttribute('data-vite-dev-id', id);
    const cspNonce = document.querySelector('meta[property=csp-nonce]')?.getAttribute('nonce');
    if (cspNonce) style.setAttribute('nonce', cspNonce);
    style.textContent = content;
    document.head.appendChild(style);
    sheetsMap.set(id, style);
  } else if (style.textContent !== content) {
    style.textContent = content;
  }
}
export function removeStyle(id) {
  const style = sheetsMap.get(id);
  if (style) {
    style.remove();
    sheetsMap.delete(id);
  }
}
export function createHotContext() {
  const noop = () => {};
  return {
    data: {},
    accept: noop,
    acceptExports: noop,
    dispose: noop,
    prune: noop,
    decline: noop,
    invalidate: noop,
    on: noop,
    off: noop,
    send: noop,
  };
}
export function injectQuery(url, queryToInject) {
  if (url[0] !== '.' && url[0] !== '/') return url;
  const pathname = url.replace(/[?#].*$/, '');
  const { search, hash } = new URL(url, 'http://vite.dev');
  return \`\${pathname}?\${queryToInject}\${search ? '&' + search.slice(1) : ''}\${hash || ''}\`;
}
export class ErrorOverlay extends HTMLElement {}
`);
      });
    }

    app.use(vite.middlewares);

    app.use('*', async (req, res, next) => {
      try {
        const indexPath = path.resolve(__dirname, 'index.html');
        const template = fs.readFileSync(indexPath, 'utf-8');
        const html = await vite.transformIndexHtml(req.originalUrl, template);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
      } catch (err) {
        vite.ssrFixStacktrace(err as Error);
        next(err);
      }
    });
  }

  return app;
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectRun) {
  createServer()
    .then((app) => {
      app.listen(env.PORT, '0.0.0.0', () => {
        console.log(`CyberGuard server listening on http://0.0.0.0:${env.PORT} (${env.NODE_ENV})`);
      });
    })
    .catch((err) => {
      console.error('Failed to start CyberGuard server:', err);
      process.exit(1);
    });
}
