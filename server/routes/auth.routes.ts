import { Router } from 'express';
import { z } from 'zod';
import * as supabaseConfig from '../config/supabase.ts';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { authRateLimiter } from '../middleware/rateLimit.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import { AuthenticatedUser, UserRole } from '../types/auth.ts';

export const authRouter = Router();

const PROFILE_COLS =
  'id, email, full_name, role, department, status, mfa_enabled, last_active_at';

const loginSchema = z.object({
  email: z.string().trim().email('Valid corporate email is required').max(254),
  password: z.string().min(1, 'Password is required').max(256),
});

const registerSchema = z.object({
  email: z.string().trim().email('Valid corporate email is required').max(254),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .max(128, 'Password cannot exceed 128 characters'),
  fullName: z.string().trim().min(2, 'Full name must be at least 2 characters').max(120),
  department: z.string().trim().min(2).max(80).optional(),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(1, 'Refresh token is required'),
});

const updateSelfSchema = z
  .object({
    fullName: z.string().trim().min(2).max(120).optional(),
    department: z.string().trim().min(2).max(80).optional(),
  })
  .strict();

function safeExport<K extends keyof typeof supabaseConfig>(
  key: K,
): (typeof supabaseConfig)[K] | undefined {
  return Object.prototype.hasOwnProperty.call(supabaseConfig, key)
    ? supabaseConfig[key]
    : undefined;
}

function getAuthDeps() {
  const adminClient = safeExport('supabaseAdmin') ?? null;
  const anonClientFactory = safeExport('createSupabaseAnonClient');
  const anonClient = anonClientFactory ? anonClientFactory() : null;
  const userClientFactory = safeExport('createSupabaseUserClient') ?? null;
  const pgPool = safeExport('pgPool') ?? null;
  const isNetworkError = safeExport('isSupabaseNetworkError') ?? (() => false);
  return { adminClient, anonClient, userClientFactory, pgPool, isNetworkError };
}

function isInvalidApiKeyError(err: { message?: string } | null | undefined): boolean {
  return Boolean(err?.message?.toLowerCase().includes('invalid api key'));
}

function formatDbErrorDetail(err: unknown): { code?: string; message: string } {
  if (!err || typeof err !== 'object') {
    return { message: 'Unknown database error' };
  }
  const obj = err as { code?: unknown; message?: unknown; details?: unknown; hint?: unknown };
  const code = typeof obj.code === 'string' && obj.code.trim() ? obj.code.trim() : undefined;
  const rawMessage =
    typeof obj.message === 'string' && obj.message.trim()
      ? obj.message.trim()
      : 'Unknown database error';
  const details =
    typeof obj.details === 'string' && obj.details.trim() ? ` (${obj.details.trim()})` : '';
  return { code, message: `${rawMessage}${details}`.slice(0, 240) };
}

function mapProfile(row: Record<string, unknown>): AuthenticatedUser {
  return {
    id: String(row.id),
    email: String(row.email),
    fullName: String(row.full_name),
    role: row.role as UserRole,
    department: String(row.department ?? 'General'),
    status: (row.status as 'Active' | 'Suspended') ?? 'Active',
    mfaEnabled: Boolean(row.mfa_enabled),
    lastActiveAt: (row.last_active_at as string | null) ?? null,
  };
}

function serializeSession(session: {
  access_token: string;
  refresh_token: string;
  expires_at?: number;
  expires_in: number;
  token_type: string;
}) {
  return {
    access_token: session.access_token,
    refresh_token: session.refresh_token,
    expires_at: session.expires_at ?? null,
    expires_in: session.expires_in,
    token_type: session.token_type,
  };
}

async function fetchProfileById(
  userId: string,
  accessToken?: string,
): Promise<Record<string, unknown>> {
  const { adminClient, userClientFactory, pgPool } = getAuthDeps();
  let lastError: { code?: string; message?: string } | null = null;

  if (adminClient) {
    const { data, error } = await adminClient
      .from('profiles')
      .select(PROFILE_COLS)
      .eq('id', userId)
      .single();
    if (!error && data) {
      return data as Record<string, unknown>;
    }
    if (error && !isInvalidApiKeyError(error)) {
      lastError = error;
    } else if (isInvalidApiKeyError(error)) {
      lastError = error;
    }
  }

  if (!adminClient || isInvalidApiKeyError(lastError)) {
    const userClient = accessToken && userClientFactory ? userClientFactory(accessToken) : null;
    if (userClient) {
      const { data, error } = await userClient
        .from('profiles')
        .select(PROFILE_COLS)
        .eq('id', userId)
        .single();
      if (!error && data) {
        return data as Record<string, unknown>;
      }
      if (error) {
        lastError = error;
      }
    }

    if (pgPool) {
      const pgRes = await pgPool.query(
        `SELECT id, email, full_name, role, department, status, mfa_enabled, last_active_at
         FROM public.profiles
         WHERE id = $1
         LIMIT 1`,
        [userId],
      );
      if (pgRes.rows[0]) {
        return pgRes.rows[0] as Record<string, unknown>;
      }
      throw new AppError('User profile not provisioned or inaccessible', 403, 'PROFILE_NOT_FOUND');
    }
  }

  if (isInvalidApiKeyError(lastError)) {
    throw new AppError(
      'Server SUPABASE_SERVICE_ROLE_KEY is invalid. Configure a valid Supabase service_role or secret key.',
      503,
      'INVALID_SERVICE_ROLE_KEY',
    );
  }

  throw new AppError('User profile not provisioned or inaccessible', 403, 'PROFILE_NOT_FOUND');
}

async function updateOwnSafeProfile(
  userId: string,
  updates: { full_name?: string; department?: string; last_active_at?: string },
  accessToken?: string,
): Promise<Record<string, unknown> | null> {
  const { adminClient, userClientFactory, pgPool } = getAuthDeps();
  let adminInvalidKey = false;

  if (adminClient) {
    const { data, error } = await adminClient
      .from('profiles')
      .update(updates)
      .eq('id', userId)
      .select(PROFILE_COLS)
      .single();
    if (!error && data) {
      return data as Record<string, unknown>;
    }
    adminInvalidKey = isInvalidApiKeyError(error);
    if (error && !adminInvalidKey) {
      if (process.env.NODE_ENV !== 'test') {
        console.warn('[CyberGuard Profile Update] Admin update failed:', error.message);
      }
      return null;
    }
  }

  if (!adminClient || adminInvalidKey) {
    const userClient = accessToken && userClientFactory ? userClientFactory(accessToken) : null;
    if (userClient) {
      const { data, error } = await userClient
        .from('profiles')
        .update(updates)
        .eq('id', userId)
        .select(PROFILE_COLS)
        .single();
      if (!error && data) {
        return data as Record<string, unknown>;
      }
    }

    if (pgPool) {
      const setClauses: string[] = [];
      const values: unknown[] = [];
      let idx = 1;

      if (updates.full_name !== undefined) {
        setClauses.push(`full_name = $${idx++}`);
        values.push(updates.full_name);
      }
      if (updates.department !== undefined) {
        setClauses.push(`department = $${idx++}`);
        values.push(updates.department);
      }
      if (updates.last_active_at !== undefined) {
        setClauses.push(`last_active_at = $${idx++}`);
        values.push(updates.last_active_at);
      }

      if (setClauses.length === 0) {
        return null;
      }

      values.push(userId);
      const pgRes = await pgPool.query(
        `UPDATE public.profiles
         SET ${setClauses.join(', ')}
         WHERE id = $${idx}
         RETURNING id, email, full_name, role, department, status, mfa_enabled, last_active_at`,
        values,
      );
      return (pgRes.rows[0] as Record<string, unknown>) ?? null;
    }
  }

  return null;
}

async function provisionEmployeeProfile(params: {
  userId: string;
  email: string;
  fullName: string;
  department: string;
  accessToken?: string;
}): Promise<Record<string, unknown>> {
  const { adminClient, userClientFactory, pgPool } = getAuthDeps();
  let adminInvalidKey = false;

  if (adminClient) {
    const { data: profileRow, error: profileUpsertError } = await adminClient
      .from('profiles')
      .upsert(
        {
          id: params.userId,
          email: params.email,
          full_name: params.fullName,
          role: 'Employee',
          department: params.department,
          status: 'Active',
          mfa_enabled: false,
        },
        { onConflict: 'id' },
      )
      .select(PROFILE_COLS)
      .single();

    if (!profileUpsertError && profileRow) {
      return profileRow as Record<string, unknown>;
    }

    adminInvalidKey = isInvalidApiKeyError(profileUpsertError);
    if (profileUpsertError && !adminInvalidKey) {
      const detail = formatDbErrorDetail(profileUpsertError);
      if (process.env.NODE_ENV !== 'test') {
        console.error(
          '[CyberGuard Register] Supabase profile provisioning error:',
          detail.code ?? 'SUPABASE_ERROR',
          detail.message,
        );
      }
      if (
        detail.code === '23505' ||
        detail.message.toLowerCase().includes('duplicate') ||
        detail.message.toLowerCase().includes('unique')
      ) {
        throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
      }
      throw new AppError(
        `Failed to provision user profile${detail.code ? ` (${detail.code})` : ''}: ${detail.message}`,
        500,
        'PROFILE_PROVISION_FAILED',
      );
    }
  }

  // Fallback when SUPABASE_SERVICE_ROLE_KEY is absent or invalid:
  // 1) If signUp returned an active session, verify/sync safe fields via RLS-scoped user client
  if (params.accessToken && userClientFactory) {
    const userClient = userClientFactory(params.accessToken);
    if (userClient) {
      const { data: existing, error: selectErr } = await userClient
        .from('profiles')
        .select(PROFILE_COLS)
        .eq('id', params.userId)
        .single();
      if (!selectErr && existing) {
        const row = existing as Record<string, unknown>;
        if (row.full_name !== params.fullName || row.department !== params.department) {
          const { data: synced } = await userClient
            .from('profiles')
            .update({ full_name: params.fullName, department: params.department })
            .eq('id', params.userId)
            .select(PROFILE_COLS)
            .single();
          if (synced) {
            return synced as Record<string, unknown>;
          }
        }
        return row;
      }
    }
  }

  // 2) Server-side parameterized PostgreSQL fallback (enforces Employee role/Active status atomically)
  if (pgPool) {
    try {
      const pgResult = await pgPool.query(
        `INSERT INTO public.profiles (
          id, email, full_name, role, department, status, mfa_enabled
        )
        VALUES ($1, $2, $3, 'Employee', $4, 'Active', FALSE)
        ON CONFLICT (id) DO UPDATE
          SET full_name = COALESCE(NULLIF(EXCLUDED.full_name, ''), public.profiles.full_name),
              department = COALESCE(NULLIF(EXCLUDED.department, ''), public.profiles.department)
        RETURNING id, email, full_name, role, department, status, mfa_enabled, last_active_at`,
        [params.userId, params.email, params.fullName, params.department],
      );

      if (pgResult.rows[0]) {
        return pgResult.rows[0] as Record<string, unknown>;
      }
    } catch (pgErr) {
      const detail = formatDbErrorDetail(pgErr);
      if (process.env.NODE_ENV !== 'test') {
        console.error(
          '[CyberGuard Register] PostgreSQL profile provisioning error:',
          detail.code ?? 'PG_ERROR',
          detail.message,
        );
      }
      if (detail.code === '23505') {
        throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
      }
      throw new AppError(
        `Failed to provision user profile${detail.code ? ` (${detail.code})` : ''}: ${detail.message}`,
        500,
        'PROFILE_PROVISION_FAILED',
      );
    }
  }

  if (adminInvalidKey) {
    throw new AppError(
      'Server SUPABASE_SERVICE_ROLE_KEY is invalid. Configure a valid Supabase service_role or secret key.',
      503,
      'INVALID_SERVICE_ROLE_KEY',
    );
  }

  throw new AppError(
    'Failed to provision user profile: no database provisioning path returned a profile record',
    500,
    'PROFILE_PROVISION_FAILED',
  );
}

async function revokeSessionSafely(accessToken: string): Promise<void> {
  const { adminClient, userClientFactory } = getAuthDeps();
  if (adminClient) {
    await adminClient.auth.admin.signOut(accessToken, 'local').catch(() => {});
  }
  const userClient = userClientFactory ? userClientFactory(accessToken) : null;
  if (userClient) {
    await userClient.auth.signOut().catch(() => {});
  }
}

authRouter.post(
  '/login',
  authRateLimiter,
  validate({ body: loginSchema }),
  async (req, res, next) => {
    try {
      const { adminClient, anonClient, userClientFactory, pgPool, isNetworkError } = getAuthDeps();
      const hasProfileBackend = Boolean(adminClient || userClientFactory || pgPool);
      if (!anonClient || !hasProfileBackend) {
        throw new AppError(
          'Authentication service is not configured. Set SUPABASE_URL, SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY.',
          503,
          'AUTH_NOT_CONFIGURED',
        );
      }

      const { email, password } = req.body as z.infer<typeof loginSchema>;
      const normalizedEmail = email.toLowerCase();
      const ipAddress = getClientIp(req);

      const { data, error } = await anonClient.auth.signInWithPassword({
        email: normalizedEmail,
        password,
      });

      if (error && isNetworkError(error)) {
        throw new AppError(
          'Unable to reach authentication service over HTTPS. Verify SUPABASE_URL configuration.',
          503,
          'AUTH_SERVICE_UNREACHABLE',
        );
      }

      if (isInvalidApiKeyError(error)) {
        throw new AppError(
          'Server SUPABASE_ANON_KEY is invalid. Configure a valid Supabase anon/publishable key.',
          503,
          'INVALID_ANON_KEY',
        );
      }

      if (error?.message?.toLowerCase().includes('email not confirmed')) {
        await recordAuditLog({
          actorId: null,
          actorName: normalizedEmail,
          actorRole: 'Unauthenticated',
          action: 'AUTH_LOGIN_BLOCKED',
          resource: 'auth/session',
          ipAddress,
          outcome: 'Blocked',
          detail: 'Rejected login attempt before email address confirmation.',
          metadata: { email: normalizedEmail },
        });
        throw new AppError(
          'Email address is not confirmed yet. Please confirm your email before signing in.',
          403,
          'EMAIL_NOT_CONFIRMED',
        );
      }

      if (error || !data.user || !data.session) {
        await recordAuditLog({
          actorId: null,
          actorName: normalizedEmail,
          actorRole: 'Unauthenticated',
          action: 'AUTH_LOGIN_FAILED',
          resource: 'auth/session',
          ipAddress,
          outcome: 'Blocked',
          detail: 'Rejected login attempt due to invalid credentials.',
          metadata: { email: normalizedEmail },
        });
        throw new AppError('Invalid email or password', 401, 'INVALID_CREDENTIALS');
      }

      const profile = await fetchProfileById(data.user.id, data.session.access_token);

      if (profile.status !== 'Active') {
        await revokeSessionSafely(data.session.access_token);
        await recordAuditLog({
          actorId: String(profile.id),
          actorName: String(profile.full_name),
          actorRole: String(profile.role),
          action: 'AUTH_LOGIN_BLOCKED',
          resource: `profiles/${profile.id}`,
          ipAddress,
          outcome: 'Blocked',
          detail: 'Blocked login for suspended user account.',
        });
        throw new AppError('Account is suspended. Contact an administrator.', 403, 'ACCOUNT_SUSPENDED');
      }

      const nowIso = new Date().toISOString();
      await updateOwnSafeProfile(
        data.user.id,
        { last_active_at: nowIso },
        data.session.access_token,
      );

      const user = mapProfile({ ...profile, last_active_at: nowIso });

      await recordAuditLog({
        actorId: user.id,
        actorName: user.fullName,
        actorRole: user.role,
        action: 'AUTH_LOGIN',
        resource: 'auth/session',
        ipAddress,
        outcome: 'Success',
        detail: `Authenticated user session established (${user.role}).`,
      });

      res.status(200).json({
        session: serializeSession(data.session),
        user,
      });
    } catch (error) {
      next(error);
    }
  },
);

authRouter.post('/register', authRateLimiter, async (req, res, next) => {
  try {
    const { adminClient, anonClient, userClientFactory, pgPool, isNetworkError } = getAuthDeps();
    const hasProfileBackend = Boolean(adminClient || pgPool || userClientFactory);
    if (!anonClient || !hasProfileBackend) {
      throw new AppError(
        'Authentication service is not configured. Set SUPABASE_URL, SUPABASE_ANON_KEY, and SUPABASE_SERVICE_ROLE_KEY.',
        503,
        'AUTH_NOT_CONFIGURED',
      );
    }

    // Never accept or forward browser-supplied privilege fields on self-registration
    const attemptedEscalation =
      req.body &&
      typeof req.body === 'object' &&
      ('role' in req.body || 'status' in req.body || 'mfaEnabled' in req.body);

    const parsed = registerSchema.parse(req.body);
    const normalizedEmail = parsed.email.toLowerCase();
    const department = parsed.department ?? 'General';
    const ipAddress = getClientIp(req);

    if (attemptedEscalation) {
      const rawRole = String((req.body as Record<string, unknown>).role ?? '');
      if (rawRole && rawRole !== 'Employee') {
        await recordAuditLog({
          actorId: null,
          actorName: normalizedEmail,
          actorRole: 'Public Signup',
          action: 'ROLE_ESCALATION_BLOCKED',
          resource: 'auth/register',
          ipAddress,
          outcome: 'Blocked',
          detail: `Stripped unauthorized self-registration role "${rawRole}" and enforced Employee.`,
          metadata: { requestedRole: rawRole },
        });
      }
    }

    // Pre-check existing profiles so duplicate emails return 409 EMAIL_EXISTS immediately
    // without consuming Supabase confirmation email rate-limit quota.
    if (adminClient) {
      const { data: existingProfiles } = await adminClient
        .from('profiles')
        .select('id')
        .eq('email', normalizedEmail);
      if (Array.isArray(existingProfiles) && existingProfiles.length > 0) {
        throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
      }
    } else if (pgPool) {
      const existingPg = await pgPool.query(
        'SELECT id FROM public.profiles WHERE email = $1 LIMIT 1',
        [normalizedEmail],
      );
      if (existingPg.rows.length > 0) {
        throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
      }
    }

    const { data, error } = await anonClient.auth.signUp({
      email: normalizedEmail,
      password: parsed.password,
      options: {
        data: {
          full_name: parsed.fullName,
          department,
        },
      },
    });

    if (error && isNetworkError(error)) {
      throw new AppError(
        'Unable to reach authentication service over HTTPS. Verify SUPABASE_URL configuration.',
        503,
        'AUTH_SERVICE_UNREACHABLE',
      );
    }

    if (isInvalidApiKeyError(error)) {
      throw new AppError(
        'Server SUPABASE_ANON_KEY is invalid. Configure a valid Supabase anon/publishable key.',
        503,
        'INVALID_ANON_KEY',
      );
    }

    if (error) {
      const authError = error as { message: string; status?: number; code?: string };
      const msgLower = authError.message.toLowerCase();
      const codeLower = (authError.code ?? '').toLowerCase();
      const isDuplicate =
        msgLower.includes('already') ||
        msgLower.includes('exists') ||
        msgLower.includes('registered');
      const isRateLimit =
        authError.status === 429 ||
        codeLower === 'over_email_send_rate_limit' ||
        msgLower.includes('rate limit') ||
        msgLower.includes('too many requests');

      if (isDuplicate) {
        throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
      }

      if (isRateLimit) {
        await recordAuditLog({
          actorId: null,
          actorName: normalizedEmail,
          actorRole: 'Public Signup',
          action: 'AUTH_REGISTER_RATE_LIMITED',
          resource: 'auth/register',
          ipAddress,
          outcome: 'Blocked',
          detail: 'Supabase Auth confirmation email rate limit exceeded during public registration.',
          metadata: {
            email: normalizedEmail,
            providerCode: authError.code ?? 'over_email_send_rate_limit',
          },
        });
        throw new AppError(
          'Confirmation email limit temporarily reached. Please wait a few minutes before retrying, or ask an administrator to provision your account.',
          429,
          'EMAIL_RATE_LIMIT_EXCEEDED',
        );
      }

      throw new AppError(authError.message, 400, 'REGISTRATION_FAILED');
    }

    if (!data.user) {
      throw new AppError('Registration did not return a valid user record', 500, 'REGISTRATION_FAILED');
    }

    // Supabase returns an empty identities array when signUp is called for an already-registered
    // unconfirmed email (to avoid leaking account existence in client-side flows).
    if (Array.isArray(data.user.identities) && data.user.identities.length === 0) {
      throw new AppError('An account with this email already exists', 409, 'EMAIL_EXISTS');
    }

    // Authoritatively provision/verify Employee profile (atomic via trigger + backend sync)
    const profileRow = await provisionEmployeeProfile({
      userId: data.user.id,
      email: normalizedEmail,
      fullName: parsed.fullName,
      department,
      accessToken: data.session?.access_token,
    });

    const user = mapProfile(profileRow);

    await recordAuditLog({
      actorId: user.id,
      actorName: user.fullName,
      actorRole: user.role,
      action: 'AUTH_REGISTER',
      resource: `profiles/${user.id}`,
      ipAddress,
      outcome: 'Success',
      detail: 'Self-registered account provisioned with Employee role.',
    });

    res.status(201).json({
      requiresEmailConfirmation: !data.session,
      session: data.session ? serializeSession(data.session) : null,
      user,
    });
  } catch (error) {
    next(error);
  }
});

authRouter.post(
  '/refresh',
  authRateLimiter,
  validate({ body: refreshSchema }),
  async (req, res, next) => {
    try {
      const { adminClient, anonClient, userClientFactory, pgPool } = getAuthDeps();
      const hasProfileBackend = Boolean(adminClient || userClientFactory || pgPool);
      if (!anonClient || !hasProfileBackend) {
        throw new AppError(
          'Authentication service is not configured.',
          503,
          'AUTH_NOT_CONFIGURED',
        );
      }

      const { refreshToken } = req.body as z.infer<typeof refreshSchema>;
      const { data, error } = await anonClient.auth.refreshSession({
        refresh_token: refreshToken,
      });

      if (error || !data.session || !data.user) {
        throw new AppError('Refresh token is invalid or expired', 401, 'INVALID_REFRESH_TOKEN');
      }

      const profile = await fetchProfileById(data.user.id, data.session.access_token);

      if (profile.status !== 'Active') {
        await revokeSessionSafely(data.session.access_token);
        throw new AppError('Account is suspended. Contact an administrator.', 403, 'ACCOUNT_SUSPENDED');
      }

      res.status(200).json({
        session: serializeSession(data.session),
        user: mapProfile(profile),
      });
    } catch (error) {
      next(error);
    }
  },
);

authRouter.post('/logout', authenticate, async (req, res, next) => {
  try {
    if (req.accessToken) {
      await revokeSessionSafely(req.accessToken);
    }

    if (req.user) {
      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'AUTH_LOGOUT',
        resource: 'auth/session',
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: 'User terminated authenticated session.',
      });
    }

    res.status(200).json({ message: 'Signed out successfully' });
  } catch (error) {
    next(error);
  }
});

authRouter.get('/me', authenticate, async (req, res, next) => {
  try {
    if (!req.user) {
      throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
    }

    const nowIso = new Date().toISOString();
    await updateOwnSafeProfile(req.user.id, { last_active_at: nowIso }, req.accessToken).catch(
      () => null,
    );
    req.user.lastActiveAt = nowIso;

    res.status(200).json({ user: req.user });
  } catch (error) {
    next(error);
  }
});

authRouter.patch('/me', authenticate, async (req, res, next) => {
  try {
    const { adminClient, userClientFactory, pgPool } = getAuthDeps();
    const hasUpdateBackend = Boolean(adminClient || userClientFactory || pgPool);
    if (!req.user || !hasUpdateBackend) {
      throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
    }

    if (
      req.body &&
      typeof req.body === 'object' &&
      ('role' in req.body || 'status' in req.body || 'email' in req.body || 'mfaEnabled' in req.body)
    ) {
      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'ROLE_ESCALATION_BLOCKED',
        resource: `profiles/${req.user.id}`,
        ipAddress: getClientIp(req),
        outcome: 'Blocked',
        detail: 'Blocked unauthorized attempt to modify protected profile fields via self-service endpoint.',
      });
      throw new AppError(
        'Protected profile fields (role, status, email, MFA) can only be modified by an Administrator.',
        403,
        'ROLE_ESCALATION_BLOCKED',
      );
    }

    const parsed = updateSelfSchema.parse(req.body);
    const updates: { full_name?: string; department?: string } = {};
    if (parsed.fullName !== undefined) updates.full_name = parsed.fullName;
    if (parsed.department !== undefined) updates.department = parsed.department;

    if (Object.keys(updates).length === 0) {
      res.status(200).json({ user: req.user });
      return;
    }

    const updated = await updateOwnSafeProfile(req.user.id, updates, req.accessToken);
    if (!updated) {
      throw new AppError('Failed to update profile', 500, 'PROFILE_UPDATE_FAILED');
    }

    res.status(200).json({ user: mapProfile(updated) });
  } catch (error) {
    next(error);
  }
});
