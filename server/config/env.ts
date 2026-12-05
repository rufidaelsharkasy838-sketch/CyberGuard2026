import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const emptyToUndefined = (val: unknown) => {
  if (typeof val === 'string' && val.trim() === '') return undefined;
  return val;
};

export interface DatabaseUrlValidation {
  valid: boolean;
  reason?:
    | 'UNCONFIGURED'
    | 'INVALID_DATABASE_URL_FORMAT'
    | 'INVALID_DATABASE_URL_SCHEME'
    | 'PLACEHOLDER_CREDENTIALS';
}

export interface HttpUrlValidation {
  valid: boolean;
  normalized?: string;
  reason?: 'UNCONFIGURED' | 'INVALID_URL_FORMAT' | 'INVALID_URL_SCHEME';
}

export function validateHttpUrl(raw?: string): HttpUrlValidation {
  if (!raw || raw.trim() === '') {
    return { valid: false, reason: 'UNCONFIGURED' };
  }
  const trimmed = raw.trim();
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, reason: 'INVALID_URL_SCHEME' };
    }
    return { valid: true, normalized: parsed.toString().replace(/\/$/, '') };
  } catch {
    return { valid: false, reason: 'INVALID_URL_FORMAT' };
  }
}

export function validateDatabaseUrl(raw?: string): DatabaseUrlValidation {
  if (!raw || raw.trim() === '') {
    return { valid: false, reason: 'UNCONFIGURED' };
  }

  const trimmed = raw.trim();
  if (
    trimmed.includes('[YOUR-PASSWORD]') ||
    trimmed.includes('<password>') ||
    trimmed.includes('MY_PASSWORD')
  ) {
    return { valid: false, reason: 'PLACEHOLDER_CREDENTIALS' };
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
      return { valid: false, reason: 'INVALID_DATABASE_URL_SCHEME' };
    }
    if (!parsed.hostname || !parsed.pathname || parsed.pathname === '/') {
      return { valid: false, reason: 'INVALID_DATABASE_URL_FORMAT' };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: 'INVALID_DATABASE_URL_FORMAT' };
  }
}

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  APP_URL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  ALLOWED_ORIGINS: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  VERCEL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  VERCEL_ENV: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  VERCEL_URL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  VERCEL_PROJECT_PRODUCTION_URL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  SUPABASE_URL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  SUPABASE_ANON_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  SUPABASE_SERVICE_ROLE_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  DATABASE_URL: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
  NVD_API_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  const formatted = parsed.error.issues
    .map((issue) => `${issue.path.join('.') || 'env'}: ${issue.message}`)
    .join('; ');
  throw new Error(`Invalid environment configuration: ${formatted}`);
}

export const env = parsed.data;

export const isVercelRuntime = Boolean(env.VERCEL === '1' || env.VERCEL === 'true' || env.VERCEL_ENV);

export const supabaseUrlValidation = validateHttpUrl(env.SUPABASE_URL);
export const appUrlValidation = validateHttpUrl(env.APP_URL);

function normalizeVercelHost(host?: string): string | undefined {
  if (!host || !host.trim()) return undefined;
  const trimmed = host.trim();
  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const check = validateHttpUrl(candidate);
  return check.valid ? check.normalized : undefined;
}

export const resolvedAppUrl =
  (appUrlValidation.valid ? appUrlValidation.normalized : undefined) ??
  normalizeVercelHost(env.VERCEL_PROJECT_PRODUCTION_URL) ??
  normalizeVercelHost(env.VERCEL_URL);

export const isSupabaseConfigured = Boolean(
  supabaseUrlValidation.valid && env.SUPABASE_ANON_KEY && env.SUPABASE_SERVICE_ROLE_KEY,
);

export const isDatabaseConfigured = Boolean(env.DATABASE_URL);
export const databaseUrlValidation = validateDatabaseUrl(env.DATABASE_URL);
