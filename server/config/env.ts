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
  APP_URL: z.preprocess(emptyToUndefined, z.string().url().optional()),
  SUPABASE_URL: z.preprocess(emptyToUndefined, z.string().url().optional()),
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

export const isSupabaseConfigured = Boolean(
  env.SUPABASE_URL && env.SUPABASE_ANON_KEY && env.SUPABASE_SERVICE_ROLE_KEY,
);

export const isDatabaseConfigured = Boolean(env.DATABASE_URL);
export const databaseUrlValidation = validateDatabaseUrl(env.DATABASE_URL);
