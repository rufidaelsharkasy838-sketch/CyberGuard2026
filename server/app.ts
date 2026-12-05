import cors from 'cors';
import express from 'express';
import helmet from 'helmet';
import { env, resolvedAppUrl, validateHttpUrl } from './config/env.ts';
import { apiNotFoundHandler, AppError, errorHandler } from './middleware/errorHandler.ts';
import { apiRateLimiter } from './middleware/rateLimit.ts';
import { analyticsRouter } from './routes/analytics.routes.ts';
import { auditLogsRouter } from './routes/auditLogs.routes.ts';
import { authRouter } from './routes/auth.routes.ts';
import { healthRouter } from './routes/health.routes.ts';
import { incidentsRouter } from './routes/incidents.routes.ts';
import { notificationsRouter } from './routes/notifications.routes.ts';
import { usersRouter } from './routes/users.routes.ts';
import { vulnerabilitiesRouter } from './routes/vulnerabilities.routes.ts';
import './types/auth.ts';

export function resolveAllowedOrigins(): Set<string> {
  const allowedOrigins = new Set<string>([
    'http://localhost:3000',
    'http://127.0.0.1:3000',
  ]);

  if (resolvedAppUrl) {
    allowedOrigins.add(resolvedAppUrl);
  }

  for (const host of [env.VERCEL_URL, env.VERCEL_PROJECT_PRODUCTION_URL]) {
    if (!host) continue;
    const candidate = /^https?:\/\//i.test(host.trim()) ? host.trim() : `https://${host.trim()}`;
    const check = validateHttpUrl(candidate);
    if (check.valid && check.normalized) {
      allowedOrigins.add(check.normalized);
    }
  }

  if (env.ALLOWED_ORIGINS) {
    for (const rawOrigin of env.ALLOWED_ORIGINS.split(',')) {
      const check = validateHttpUrl(rawOrigin);
      if (check.valid && check.normalized) {
        allowedOrigins.add(check.normalized);
      }
    }
  }

  return allowedOrigins;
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

export function createApiApp(): express.Express {
  const app = express();
  app.set('trust proxy', 1);

  const allowedOrigins = resolveAllowedOrigins();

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

  return app;
}
