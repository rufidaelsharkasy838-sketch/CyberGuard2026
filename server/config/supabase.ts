import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { Pool } from 'pg';
import {
  createMockSupabaseAnonClient,
  createMockSupabaseUserClient,
  mockSupabaseAdmin,
} from './mockSupabase.ts';
import {
  databaseUrlValidation,
  env,
  isDatabaseConfigured,
  isSupabaseConfigured,
  isVercelRuntime,
  supabaseUrlValidation,
} from './env.ts';

const vercelRuntime = Boolean(isVercelRuntime);
const resolvedSupabaseUrlValidation =
  supabaseUrlValidation ??
  (env.SUPABASE_URL
    ? {
        valid: /^https?:\/\//i.test(env.SUPABASE_URL.trim()),
        normalized: env.SUPABASE_URL.trim().replace(/\/$/, ''),
      }
    : { valid: false, reason: 'UNCONFIGURED' as const });

const useInMemoryFallback =
  !isSupabaseConfigured && !vercelRuntime && env.NODE_ENV !== 'test' && !process.env.VITEST;

if (useInMemoryFallback) {
  console.warn('[AI Studio] Supabase not configured — in-memory mock active');
}

export type DependencyStatus = 'connected' | 'unconfigured' | 'error';

export interface DependencyHealth {
  status: DependencyStatus;
  code?: string;
}

export function sanitizeErrorCode(err: unknown, fallback = 'CONNECTION_ERROR'): string {
  if (err && typeof err === 'object') {
    const rawCode = (err as { code?: unknown; cause?: { code?: unknown } }).code
      ?? (err as { cause?: { code?: unknown } }).cause?.code;
    if (typeof rawCode === 'string' && /^[A-Z0-9_]{2,48}$/i.test(rawCode.trim())) {
      return rawCode.trim().toUpperCase();
    }
    const name = (err as { name?: unknown }).name;
    if (typeof name === 'string' && name === 'TimeoutError') {
      return 'TIMEOUT';
    }
  }
  return fallback;
}

export function isSupabaseNetworkError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const authErr = err as { name?: unknown; status?: unknown; message?: unknown };
  return (
    authErr.name === 'AuthRetryableFetchError' ||
    authErr.status === 0 ||
    (typeof authErr.message === 'string' && authErr.message.toLowerCase().includes('fetch failed'))
  );
}

function safeCreateSupabaseAdmin(): SupabaseClient | null {
  if (!isSupabaseConfigured || !resolvedSupabaseUrlValidation.normalized || !env.SUPABASE_SERVICE_ROLE_KEY) {
    return useInMemoryFallback ? mockSupabaseAdmin : null;
  }
  try {
    return createClient(resolvedSupabaseUrlValidation.normalized, env.SUPABASE_SERVICE_ROLE_KEY, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });
  } catch {
    return null;
  }
}

export const supabaseAdmin: SupabaseClient | null = safeCreateSupabaseAdmin();

export function createSupabaseAnonClient(): SupabaseClient | null {
  if (!resolvedSupabaseUrlValidation.valid || !resolvedSupabaseUrlValidation.normalized || !env.SUPABASE_ANON_KEY) {
    return useInMemoryFallback ? createMockSupabaseAnonClient() : null;
  }
  try {
    return createClient(resolvedSupabaseUrlValidation.normalized, env.SUPABASE_ANON_KEY, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false,
      },
    });
  } catch {
    return null;
  }
}

export function createSupabaseUserClient(accessToken: string): SupabaseClient | null {
  if (!accessToken) {
    return null;
  }
  if (!resolvedSupabaseUrlValidation.valid || !resolvedSupabaseUrlValidation.normalized || !env.SUPABASE_ANON_KEY) {
    return useInMemoryFallback ? createMockSupabaseUserClient(accessToken) : null;
  }
  try {
    return createClient(resolvedSupabaseUrlValidation.normalized, env.SUPABASE_ANON_KEY, {
      global: {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      },
      auth: {
        autoRefreshToken: false,
        persistSession: false,
        detectSessionInUrl: false,
      },
    });
  } catch {
    return null;
  }
}

let resolvedPgPool: Pool | null = null;
if (isDatabaseConfigured && databaseUrlValidation.valid) {
  try {
    resolvedPgPool = new Pool({
      connectionString: env.DATABASE_URL,
      ssl:
        env.NODE_ENV === 'production' || vercelRuntime || env.DATABASE_URL?.includes('supabase')
          ? { rejectUnauthorized: false }
          : undefined,
      max: vercelRuntime ? 3 : 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 5000,
    });
  } catch {
    console.warn('[AI Studio] DB not connected — mock active');
    resolvedPgPool = null;
  }
}

export const pgPool: Pool | null = resolvedPgPool;

if (pgPool) {
  pgPool.on('error', (err) => {
    if (env.NODE_ENV !== 'test') {
      console.warn(`[CyberGuard Postgres Pool] Unexpected client error (code: ${sanitizeErrorCode(err, 'PG_POOL_ERROR')})`);
    }
  });
}

export async function checkDatabaseHealth(): Promise<DependencyHealth> {
  if (!isDatabaseConfigured) {
    return { status: 'unconfigured' };
  }
  if (!databaseUrlValidation.valid || !pgPool) {
    const code = databaseUrlValidation.reason ?? 'INVALID_DATABASE_URL_FORMAT';
    if (env.NODE_ENV !== 'test') {
      console.warn(`[CyberGuard DB Health] Invalid DATABASE_URL configuration (code: ${code})`);
    }
    return { status: 'error', code };
  }
  try {
    await pgPool.query('SELECT 1');
    return { status: 'connected' };
  } catch (err) {
    const code = sanitizeErrorCode(err, 'PG_CONNECTION_ERROR');
    if (env.NODE_ENV !== 'test') {
      console.warn(`[CyberGuard DB Health] PostgreSQL check failed (code: ${code})`);
    }
    return { status: 'error', code };
  }
}

export async function checkSupabaseAuthHealth(): Promise<DependencyHealth> {
  if (env.SUPABASE_URL && !resolvedSupabaseUrlValidation.valid) {
    const code =
      resolvedSupabaseUrlValidation.reason === 'INVALID_URL_SCHEME'
        ? 'INVALID_SUPABASE_URL_SCHEME'
        : 'INVALID_SUPABASE_URL_FORMAT';
    if (env.NODE_ENV !== 'test') {
      console.warn(`[CyberGuard Auth Health] Invalid SUPABASE_URL configuration (code: ${code})`);
    }
    return { status: 'error', code };
  }

  if (
    !isSupabaseConfigured ||
    !resolvedSupabaseUrlValidation.normalized ||
    !env.SUPABASE_ANON_KEY ||
    !env.SUPABASE_SERVICE_ROLE_KEY
  ) {
    return { status: 'unconfigured' };
  }

  if (/^https?:\/\//i.test(env.SUPABASE_SERVICE_ROLE_KEY.trim())) {
    if (env.NODE_ENV !== 'test') {
      console.warn(
        '[CyberGuard Auth Health] SUPABASE_SERVICE_ROLE_KEY is misconfigured as a URL instead of a Supabase service role/secret key (code: INVALID_SERVICE_ROLE_KEY)',
      );
    }
    return { status: 'error', code: 'INVALID_SERVICE_ROLE_KEY' };
  }

  try {
    const baseUrl = resolvedSupabaseUrlValidation.normalized;
    const authSettingsUrl = `${baseUrl}/auth/v1/settings`;
    const response = await fetch(authSettingsUrl, {
      method: 'GET',
      headers: {
        apikey: env.SUPABASE_ANON_KEY,
      },
      signal: AbortSignal.timeout(4000),
    });
    if (!response.ok) {
      const code = `HTTP_${response.status}`;
      if (env.NODE_ENV !== 'test') {
        console.warn(`[CyberGuard Auth Health] Supabase Auth HTTPS check failed (code: ${code})`);
      }
      return { status: 'error', code };
    }

    if (supabaseAdmin) {
      const { error: adminError } = await supabaseAdmin.from('profiles').select('id').limit(1);
      if (adminError) {
        const msg = adminError.message?.toLowerCase() ?? '';
        const code = msg.includes('invalid api key')
          ? 'INVALID_SERVICE_ROLE_KEY'
          : sanitizeErrorCode(adminError, 'ADMIN_KEY_CHECK_FAILED');
        if (env.NODE_ENV !== 'test') {
          console.warn(
            `[CyberGuard Auth Health] Supabase service_role check failed (code: ${code})`,
          );
        }
        return { status: 'error', code };
      }
    }

    return { status: 'connected' };
  } catch (err) {
    const code = sanitizeErrorCode(err, 'AUTH_HTTPS_ERROR');
    if (env.NODE_ENV !== 'test') {
      console.warn(`[CyberGuard Auth Health] Supabase Auth HTTPS check error (code: ${code})`);
    }
    return { status: 'error', code };
  }
}
