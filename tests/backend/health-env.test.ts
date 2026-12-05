import express from 'express';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { validateDatabaseUrl, validateHttpUrl } from '../../server/config/env.ts';
import { sanitizeErrorCode } from '../../server/config/supabase.ts';

describe('Backend DATABASE_URL Validation & Independent Health Checks', () => {
  afterEach(() => {
    vi.doUnmock('../../server/config/supabase.ts');
    vi.doUnmock('../../server/config/env.ts');
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    vi.resetModules();
  });

  it('validates HTTP/HTTPS URLs for Vercel, APP_URL, and SUPABASE_URL normalization', () => {
    expect(validateHttpUrl(undefined)).toEqual({ valid: false, reason: 'UNCONFIGURED' });
    expect(validateHttpUrl('')).toEqual({ valid: false, reason: 'UNCONFIGURED' });
    expect(validateHttpUrl('ftp://example.supabase.co')).toEqual({
      valid: false,
      reason: 'INVALID_URL_SCHEME',
    });
    expect(validateHttpUrl('not-a-valid-url')).toEqual({
      valid: false,
      reason: 'INVALID_URL_FORMAT',
    });
    expect(validateHttpUrl('https://cyber-guard2026.vercel.app/')).toEqual({
      valid: true,
      normalized: 'https://cyber-guard2026.vercel.app',
    });
  });

  it('validates PostgreSQL DATABASE_URL format and rejects invalid schemes or placeholders', () => {
    expect(validateDatabaseUrl(undefined)).toEqual({ valid: false, reason: 'UNCONFIGURED' });
    expect(validateDatabaseUrl('')).toEqual({ valid: false, reason: 'UNCONFIGURED' });
    expect(validateDatabaseUrl('https://example.supabase.co')).toEqual({
      valid: false,
      reason: 'INVALID_DATABASE_URL_SCHEME',
    });
    expect(validateDatabaseUrl('not-a-valid-uri')).toEqual({
      valid: false,
      reason: 'INVALID_DATABASE_URL_FORMAT',
    });
    expect(
      validateDatabaseUrl('postgresql://postgres:[YOUR-PASSWORD]@aws-0-eu-central-1.pooler.supabase.com:6543/postgres'),
    ).toEqual({
      valid: false,
      reason: 'PLACEHOLDER_CREDENTIALS',
    });
    expect(
      validateDatabaseUrl('postgresql://postgres.proj:secret@aws-0-eu-central-1.pooler.supabase.com:6543/postgres'),
    ).toEqual({ valid: true });
  });

  it('sanitizes PostgreSQL error codes without leaking connection strings or raw messages', () => {
    expect(
      sanitizeErrorCode({
        code: 'enetunreach',
        message: 'connect ENETUNREACH postgresql://postgres:supersecret@db.example.supabase.co:5432/postgres',
      }),
    ).toBe('ENETUNREACH');

    expect(
      sanitizeErrorCode({
        code: 'bad code with spaces/secrets',
        message: 'secret failure',
      }),
    ).toBe('CONNECTION_ERROR');

    expect(sanitizeErrorCode({ name: 'TimeoutError' })).toBe('TIMEOUT');
  });

  it('keeps Supabase Auth HTTPS health independent from direct PostgreSQL failures on /api/v1/health', async () => {
    vi.doMock('../../server/config/supabase.ts', () => ({
      supabaseAdmin: null,
      createSupabaseAnonClient: () => null,
      pgPool: null,
      checkSupabaseAuthHealth: async () => ({ status: 'connected' }),
      checkDatabaseHealth: async () => ({ status: 'error', code: 'ENETUNREACH' }),
    }));

    const { healthRouter } = await import('../../server/routes/health.routes.ts');
    const app = express();
    app.use('/api/v1', healthRouter);

    const res = await request(app).get('/api/v1/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('degraded');
    expect(res.body.dependencies).toEqual({
      supabaseAuth: 'connected',
      postgres: 'error',
    });
    expect(res.body.diagnostics).toEqual({
      postgresCode: 'ENETUNREACH',
    });
  });

  it('returns 503 when Supabase Auth HTTPS health fails', async () => {
    vi.doMock('../../server/config/supabase.ts', () => ({
      supabaseAdmin: null,
      createSupabaseAnonClient: () => null,
      pgPool: null,
      checkSupabaseAuthHealth: async () => ({ status: 'error', code: 'HTTP_502' }),
      checkDatabaseHealth: async () => ({ status: 'connected' }),
    }));

    const { healthRouter } = await import('../../server/routes/health.routes.ts');
    const app = express();
    app.use('/api/v1', healthRouter);

    const res = await request(app).get('/api/v1/health');
    expect(res.status).toBe(503);
    expect(res.body.status).toBe('error');
    expect(res.body.dependencies).toEqual({
      supabaseAuth: 'error',
      postgres: 'connected',
    });
    expect(res.body.diagnostics).toEqual({
      supabaseAuthCode: 'HTTP_502',
    });
  });

  it('serves /favicon.ico without 404 and allows same-origin proxy requests while blocking untrusted origins', async () => {
    vi.doMock('../../server/config/supabase.ts', () => ({
      supabaseAdmin: null,
      createSupabaseAnonClient: () => null,
      pgPool: null,
      checkDatabaseHealth: async () => ({ status: 'connected' }),
      checkSupabaseAuthHealth: async () => ({ status: 'connected' }),
      isSupabaseNetworkError: () => false,
    }));

    const { createServer } = await import('../../server.ts');
    const app = await createServer();

    const favRes = await request(app).get('/favicon.ico');
    expect(favRes.status).toBe(200);
    expect(favRes.headers['content-type']).toContain('image/svg+xml');

    const sameOriginRes = await request(app)
      .get('/api/v1/health')
      .set('Host', 'ais-pre-preview.europe-west1.run.app')
      .set('Origin', 'https://ais-pre-preview.europe-west1.run.app');
    expect(sameOriginRes.status).toBe(200);

    const untrustedRes = await request(app)
      .get('/api/v1/health')
      .set('Host', 'ais-pre-preview.europe-west1.run.app')
      .set('Origin', 'https://untrusted-site.example');
    expect(untrustedRes.status).toBe(403);
    expect(untrustedRes.body.error.code).toBe('CORS_FORBIDDEN');
  });

  it('resolves VERCEL_URL, VERCEL_PROJECT_PRODUCTION_URL, and ALLOWED_ORIGINS into CORS allowlist', async () => {
    vi.stubEnv('VERCEL', '1');
    vi.stubEnv('VERCEL_URL', 'cyber-guard2026-git-main.vercel.app');
    vi.stubEnv('VERCEL_PROJECT_PRODUCTION_URL', 'cyber-guard2026.vercel.app');
    vi.stubEnv('ALLOWED_ORIGINS', 'https://custom.cyberguard.example/, javascript:alert(1)');

    const { resolveAllowedOrigins } = await import('../../server/app.ts');
    const origins = resolveAllowedOrigins();

    expect(origins.has('https://cyber-guard2026-git-main.vercel.app')).toBe(true);
    expect(origins.has('https://cyber-guard2026.vercel.app')).toBe(true);
    expect(origins.has('https://custom.cyberguard.example')).toBe(true);
    expect(origins.has('javascript:alert(1)')).toBe(false);
  });

  it('handles /api/v1/health, /favicon.ico, and unknown /api routes through api/index.ts serverless entrypoint', async () => {
    vi.doMock('../../server/config/supabase.ts', () => ({
      supabaseAdmin: null,
      createSupabaseAnonClient: () => null,
      pgPool: null,
      checkDatabaseHealth: async () => ({ status: 'connected' }),
      checkSupabaseAuthHealth: async () => ({ status: 'connected' }),
      isSupabaseNetworkError: () => false,
    }));

    const { default: handler } = await import('../../api/index.ts');

    const healthRes = await request(handler).get('/api/v1/health');
    expect(healthRes.status).toBe(200);
    expect(healthRes.body.status).toBe('ok');

    const favRes = await request(handler).get('/favicon.ico');
    expect(favRes.status).toBe(200);
    expect(favRes.headers['content-type']).toContain('image/svg+xml');

    const notFoundRes = await request(handler).get('/api/v1/does-not-exist');
    expect(notFoundRes.status).toBe(404);
    expect(notFoundRes.body.error.code).toBe('NOT_FOUND');
  });

  it('flags URL-shaped SUPABASE_SERVICE_ROLE_KEY as INVALID_SERVICE_ROLE_KEY in checkSupabaseAuthHealth', async () => {
    vi.doUnmock('../../server/config/supabase.ts');
    vi.doMock('../../server/config/env.ts', () => ({
      env: {
        NODE_ENV: 'test',
        PORT: 3000,
        SUPABASE_URL: 'https://example.supabase.co',
        SUPABASE_ANON_KEY: 'sb_publishable_test',
        SUPABASE_SERVICE_ROLE_KEY: 'https://example.supabase.co',
      },
      isVercelRuntime: false,
      supabaseUrlValidation: { valid: true, normalized: 'https://example.supabase.co' },
      isSupabaseConfigured: true,
      isDatabaseConfigured: false,
      databaseUrlValidation: { valid: false, reason: 'UNCONFIGURED' },
      validateDatabaseUrl: () => ({ valid: false, reason: 'UNCONFIGURED' }),
    }));

    const { checkSupabaseAuthHealth } = await import('../../server/config/supabase.ts');
    const result = await checkSupabaseAuthHealth();
    expect(result).toEqual({
      status: 'error',
      code: 'INVALID_SERVICE_ROLE_KEY',
    });
  });
});
