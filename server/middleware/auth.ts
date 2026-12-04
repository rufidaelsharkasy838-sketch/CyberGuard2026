import { NextFunction, Request, Response } from 'express';
import * as supabaseConfig from '../config/supabase.ts';
import { UserRole } from '../types/auth.ts';
import { AppError } from './errorHandler.ts';

const PROFILE_SELECT =
  'id, email, full_name, role, department, status, mfa_enabled, last_active_at';

function isInvalidApiKeyError(err: { message?: string } | null | undefined): boolean {
  return Boolean(err?.message?.toLowerCase().includes('invalid api key'));
}

function safeExport<K extends keyof typeof supabaseConfig>(
  key: K,
): (typeof supabaseConfig)[K] | undefined {
  return Object.prototype.hasOwnProperty.call(supabaseConfig, key)
    ? supabaseConfig[key]
    : undefined;
}

export async function authenticate(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  try {
    const adminClient = safeExport('supabaseAdmin') ?? null;
    const anonClientFactory = safeExport('createSupabaseAnonClient');
    const anonClient = anonClientFactory ? anonClientFactory() : null;
    const pgPool = safeExport('pgPool') ?? null;

    if (!adminClient && !anonClient) {
      throw new AppError(
        'Authentication service is not configured yet. Set SUPABASE_URL, SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY in environment variables.',
        503,
        'AUTH_NOT_CONFIGURED',
      );
    }

    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new AppError('Missing or malformed Authorization Bearer token', 401, 'UNAUTHORIZED');
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      throw new AppError('Empty access token', 401, 'UNAUTHORIZED');
    }

    let userData: { user: { id: string } | null } = { user: null };
    let authError: { message?: string } | null = null;

    if (adminClient) {
      const result = await adminClient.auth.getUser(token);
      userData = result.data;
      authError = result.error;
    }

    if ((!adminClient || isInvalidApiKeyError(authError)) && anonClient) {
      const fallbackResult = await anonClient.auth.getUser(token);
      userData = fallbackResult.data;
      authError = fallbackResult.error;
    }

    const isNetworkError = safeExport('isSupabaseNetworkError');
    if (authError && isNetworkError?.(authError)) {
      throw new AppError(
        'Unable to reach authentication service over HTTPS. Verify SUPABASE_URL configuration.',
        503,
        'AUTH_SERVICE_UNREACHABLE',
      );
    }
    if (isInvalidApiKeyError(authError)) {
      throw new AppError(
        'Server SUPABASE_SERVICE_ROLE_KEY is invalid. Configure a valid Supabase service_role or secret key.',
        503,
        'INVALID_SERVICE_ROLE_KEY',
      );
    }
    if (authError || !userData.user) {
      throw new AppError('Invalid or expired authentication token', 401, 'INVALID_TOKEN');
    }

    let profile: Record<string, unknown> | null = null;
    let profileError: { message?: string } | null = null;

    if (adminClient) {
      const result = await adminClient
        .from('profiles')
        .select(PROFILE_SELECT)
        .eq('id', userData.user.id)
        .single();
      profile = result.data as Record<string, unknown> | null;
      profileError = result.error;
    }

    if (!adminClient || isInvalidApiKeyError(profileError)) {
      const userClientFactory = safeExport('createSupabaseUserClient');
      const userClient = userClientFactory ? userClientFactory(token) : null;
      if (userClient) {
        const rlsResult = await userClient
          .from('profiles')
          .select(PROFILE_SELECT)
          .eq('id', userData.user.id)
          .single();
        profile = rlsResult.data as Record<string, unknown> | null;
        profileError = rlsResult.error;
      }

      if ((!profile || profileError) && pgPool) {
        const pgResult = await pgPool.query(
          `SELECT id, email, full_name, role, department, status, mfa_enabled, last_active_at
           FROM public.profiles
           WHERE id = $1
           LIMIT 1`,
          [userData.user.id],
        );
        if (pgResult.rows[0]) {
          profile = pgResult.rows[0] as Record<string, unknown>;
          profileError = null;
        }
      }
    }

    if (isInvalidApiKeyError(profileError)) {
      throw new AppError(
        'Server SUPABASE_SERVICE_ROLE_KEY is invalid. Configure a valid Supabase service_role or secret key.',
        503,
        'INVALID_SERVICE_ROLE_KEY',
      );
    }

    if (profileError || !profile) {
      throw new AppError('User profile not provisioned or inaccessible', 403, 'PROFILE_NOT_FOUND');
    }

    if (profile.status !== 'Active') {
      throw new AppError('Account is suspended. Contact an administrator.', 403, 'ACCOUNT_SUSPENDED');
    }

    req.accessToken = token;
    req.user = {
      id: profile.id as string,
      email: profile.email as string,
      fullName: profile.full_name as string,
      role: profile.role as UserRole,
      department: profile.department as string,
      status: profile.status as 'Active' | 'Suspended',
      mfaEnabled: Boolean(profile.mfa_enabled),
      lastActiveAt: (profile.last_active_at as string | null) ?? null,
    };

    next();
  } catch (error) {
    next(error);
  }
}
