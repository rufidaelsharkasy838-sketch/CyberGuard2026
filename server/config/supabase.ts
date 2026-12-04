import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { Pool } from 'pg';
import {
  databaseUrlValidation,
  env,
  isDatabaseConfigured,
  isSupabaseConfigured,
} from './env.ts';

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

export const supabaseAdmin: SupabaseClient | null = isSupabaseConfigured
  ? createClient(env.SUPABASE_URL!, env.SUPABASE_SERVICE_ROLE_KEY!, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    })
  : null;

export function createSupabaseAnonClient(): SupabaseClient | null {
  if (!env.SUPABASE_URL || !env.SUPABASE_ANON_KEY) {
    return null;
  }
  return createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false,
    },
  });
}

export function createSupabaseUserClient(accessToken: string): SupabaseClient | null {
  if (!env.SUPABASE_URL || !env.SUPABASE_ANON_KEY || !accessToken) {
    return null;
  }
  return createClient(env.SUPABASE_URL, env.SUPABASE_ANON_KEY, {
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
}

export const pgPool: Pool | null =
  isDatabaseConfigured && databaseUrlValidation.valid
    ? new Pool({
        connectionString: env.DATABASE_URL,
        ssl:
          env.NODE_ENV === 'production' || env.DATABASE_URL?.includes('supabase')
            ? { rejectUnauthorized: false }
            : undefined,
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      })
    : null;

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
  if (
    !isSupabaseConfigured ||
    !env.SUPABASE_URL ||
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
    const baseUrl = env.SUPABASE_URL.replace(/\/$/, '');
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
