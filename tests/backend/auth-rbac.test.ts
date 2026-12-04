import express from 'express';
import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Express } from 'express';

// Mock server/config/supabase before importing createServer
interface MockProfile {
  id: string;
  email: string;
  full_name: string;
  role: 'Admin' | 'Security Analyst' | 'Employee';
  department: string;
  status: 'Active' | 'Suspended';
  mfa_enabled: boolean;
  last_active_at: string | null;
  created_at: string;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';
const SUSPENDED_ID = '44444444-4444-4444-8444-444444444444';

const mockState = {
  profiles: new Map<string, MockProfile>(),
  auditLogs: [] as Record<string, unknown>[],
  revokedTokens: new Set<string>(),
  bannedUsers: new Set<string>(),
  nextUpsertError: null as { code?: string; message: string } | null,
  tokenUserMap: new Map<string, { id: string; email: string }>([
    ['token-admin', { id: ADMIN_ID, email: 'admin@cyberguard.io' }],
    ['token-analyst', { id: ANALYST_ID, email: 'analyst@cyberguard.io' }],
    ['token-employee', { id: EMPLOYEE_ID, email: 'employee@cyberguard.io' }],
    ['token-suspended', { id: SUSPENDED_ID, email: 'suspended@cyberguard.io' }],
    ['token-suspended-fresh', { id: SUSPENDED_ID, email: 'suspended@cyberguard.io' }],
  ]),
};

function resetMockState() {
  mockState.profiles = new Map<string, MockProfile>([
    [
      ADMIN_ID,
      {
        id: ADMIN_ID,
        email: 'admin@cyberguard.io',
        full_name: 'Sophia Alvarez',
        role: 'Admin',
        department: 'Executive Security',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: '2026-12-03T08:00:00.000Z',
        created_at: '2026-11-01T08:00:00.000Z',
      },
    ],
    [
      ANALYST_ID,
      {
        id: ANALYST_ID,
        email: 'analyst@cyberguard.io',
        full_name: 'Elena Vance',
        role: 'Security Analyst',
        department: 'SOC Operations',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: '2026-12-03T08:00:00.000Z',
        created_at: '2026-11-02T08:00:00.000Z',
      },
    ],
    [
      EMPLOYEE_ID,
      {
        id: EMPLOYEE_ID,
        email: 'employee@cyberguard.io',
        full_name: 'David Kim',
        role: 'Employee',
        department: 'Finance',
        status: 'Active',
        mfa_enabled: false,
        last_active_at: '2026-12-03T08:00:00.000Z',
        created_at: '2026-11-03T08:00:00.000Z',
      },
    ],
    [
      SUSPENDED_ID,
      {
        id: SUSPENDED_ID,
        email: 'suspended@cyberguard.io',
        full_name: 'Locked User',
        role: 'Employee',
        department: 'Operations',
        status: 'Suspended',
        mfa_enabled: false,
        last_active_at: null,
        created_at: '2026-11-04T08:00:00.000Z',
      },
    ],
  ]);
  mockState.auditLogs = [];
  mockState.revokedTokens = new Set<string>();
  mockState.bannedUsers = new Set<string>();
  mockState.nextUpsertError = null;
}

function buildProfilesQuery() {
  const filters: Array<(p: MockProfile) => boolean> = [];
  let rangeStart = 0;
  let rangeEnd = 999;

  const queryObj = {
    select: () => queryObj,
    order: () => queryObj,
    eq: (col: string, val: unknown) => {
      filters.push((p) => (p as unknown as Record<string, unknown>)[col] === val);
      return queryObj;
    },
    in: (col: string, vals: unknown[]) => {
      filters.push((p) => vals.includes((p as unknown as Record<string, unknown>)[col]));
      return queryObj;
    },
    neq: () => queryObj,
    or: (expr: string) => {
      const match = /ilike\.%([^%]+)%/.exec(expr);
      if (match) {
        const q = match[1].toLowerCase();
        filters.push(
          (p) =>
            p.full_name.toLowerCase().includes(q) ||
            p.email.toLowerCase().includes(q) ||
            p.department.toLowerCase().includes(q),
        );
      }
      return queryObj;
    },
    range: async (from: number, to: number) => {
      rangeStart = from;
      rangeEnd = to;
      const matched = Array.from(mockState.profiles.values()).filter((p) =>
        filters.every((fn) => fn(p)),
      );
      return {
        data: matched.slice(rangeStart, rangeEnd + 1),
        error: null,
        count: matched.length,
      };
    },
    single: async () => {
      const matched = Array.from(mockState.profiles.values()).filter((p) =>
        filters.every((fn) => fn(p)),
      );
      if (matched.length === 0) {
        return { data: null, error: { message: 'Not found' } };
      }
      return { data: matched[0], error: null };
    },
    then: (resolve: (value: { data: MockProfile[]; error: null; count: number }) => void) => {
      const matched = Array.from(mockState.profiles.values()).filter((p) =>
        filters.every((fn) => fn(p)),
      );
      resolve({ data: matched, error: null, count: matched.length });
    },
  };

  return queryObj;
}

const mockSupabaseAdmin = {
  auth: {
    getUser: vi.fn(async (token: string) => {
      if (mockState.revokedTokens.has(token)) {
        return { data: { user: null }, error: { message: 'Token revoked' } };
      }
      const user = mockState.tokenUserMap.get(token);
      if (!user) {
        return { data: { user: null }, error: { message: 'Invalid JWT' } };
      }
      return { data: { user }, error: null };
    }),
    admin: {
      signOut: vi.fn(async (token: string) => {
        mockState.revokedTokens.add(token);
        return { error: null };
      }),
      createUser: vi.fn(async (attrs: { email: string; user_metadata?: { full_name?: string } }) => {
        const exists = Array.from(mockState.profiles.values()).some(
          (p) => p.email === attrs.email,
        );
        if (exists) {
          return { data: { user: null }, error: { message: 'User already registered' } };
        }
        const newId = '55555555-5555-4555-8555-555555555555';
        return {
          data: { user: { id: newId, email: attrs.email } },
          error: null,
        };
      }),
      inviteUserByEmail: vi.fn(async (email: string) => {
        const newId = '66666666-6666-4666-8666-666666666666';
        return {
          data: { user: { id: newId, email } },
          error: null,
        };
      }),
      updateUserById: vi.fn(async (uid: string, attrs: { ban_duration?: string }) => {
        if (attrs.ban_duration && attrs.ban_duration !== 'none') {
          mockState.bannedUsers.add(uid);
        } else {
          mockState.bannedUsers.delete(uid);
        }
        return { data: { user: { id: uid } }, error: null };
      }),
    },
  },
  from: vi.fn((table: string) => {
    if (table === 'audit_logs') {
      return {
        insert: vi.fn(async (row: Record<string, unknown>) => {
          mockState.auditLogs.push(row);
          return { error: null };
        }),
      };
    }

    if (table === 'incidents') {
      return {
        select: () => ({
          in: () => ({
            neq: async () => ({ data: [], error: null }),
          }),
        }),
      };
    }

    if (table === 'profiles') {
      return {
        select: () => buildProfilesQuery(),
        update: (updates: Record<string, unknown>) => ({
          eq: (_col: string, id: string) => {
            const existing = mockState.profiles.get(id);
            const updated = existing ? { ...existing, ...updates } : null;
            if (updated) {
              mockState.profiles.set(id, updated);
            }
            return {
              select: () => ({
                single: async () =>
                  updated
                    ? { data: updated, error: null }
                    : { data: null, error: { message: 'Not found' } },
              }),
              then: (resolve: (val: { error: null }) => void) => resolve({ error: null }),
            };
          },
        }),
        upsert: (row: Record<string, unknown>) => {
          if (mockState.nextUpsertError) {
            const err = mockState.nextUpsertError;
            mockState.nextUpsertError = null;
            return {
              select: () => ({
                single: async (): Promise<{
                  data: MockProfile | null;
                  error: { code?: string; message: string } | null;
                }> => ({ data: null, error: err }),
              }),
            };
          }
          const id = String(row.id);
          const profile: MockProfile = {
            id,
            email: String(row.email),
            full_name: String(row.full_name),
            role: (row.role as MockProfile['role']) ?? 'Employee',
            department: String(row.department ?? 'General'),
            status: (row.status as MockProfile['status']) ?? 'Active',
            mfa_enabled: Boolean(row.mfa_enabled),
            last_active_at: null,
            created_at: new Date().toISOString(),
          };
          mockState.profiles.set(id, profile);
          return {
            select: () => ({
              single: async (): Promise<{
                data: MockProfile | null;
                error: { code?: string; message: string } | null;
              }> => ({ data: profile, error: null }),
            }),
          };
        },
      };
    }

    throw new Error(`Unexpected table ${table}`);
  }),
};

const mockAnonClient = {
  auth: {
    signInWithPassword: vi.fn(async ({ email, password }: { email: string; password: string }) => {
      if (password !== 'ValidPass123!') {
        return { data: { user: null, session: null }, error: { message: 'Invalid login credentials' } };
      }
      const profile = Array.from(mockState.profiles.values()).find((p) => p.email === email);
      if (!profile) {
        return { data: { user: null, session: null }, error: { message: 'Invalid login credentials' } };
      }
      const tokenMap: Record<string, string> = {
        [ADMIN_ID]: 'token-admin',
        [ANALYST_ID]: 'token-analyst',
        [EMPLOYEE_ID]: 'token-employee',
        [SUSPENDED_ID]: 'token-suspended',
      };
      return {
        data: {
          user: { id: profile.id, email: profile.email },
          session: {
            access_token: tokenMap[profile.id],
            refresh_token: `refresh-${profile.id}`,
            expires_in: 3600,
            expires_at: Math.floor(Date.now() / 1000) + 3600,
            token_type: 'bearer',
          },
        },
        error: null,
      };
    }),
    signUp: vi.fn(async ({ email, options }: { email: string; options?: { data?: { full_name?: string } } }) => {
      const exists = Array.from(mockState.profiles.values()).some((p) => p.email === email);
      if (exists) {
        return { data: { user: null, session: null }, error: { message: 'User already registered' } };
      }
      const newId = '77777777-7777-4777-8777-777777777777';
      const newToken = 'token-new-employee';
      mockState.tokenUserMap.set(newToken, { id: newId, email });
      // Simulate DB handle_new_user() trigger forcing Employee regardless of client intent
      mockState.profiles.set(newId, {
        id: newId,
        email,
        full_name: options?.data?.full_name ?? 'New User',
        role: 'Employee',
        department: 'General',
        status: 'Active',
        mfa_enabled: false,
        last_active_at: null,
        created_at: new Date().toISOString(),
      });
      return {
        data: {
          user: { id: newId, email } as {
            id: string;
            email: string;
            identities?: Array<{ id: string }>;
          },
          session: {
            access_token: newToken,
            refresh_token: `refresh-${newId}`,
            expires_in: 3600,
            expires_at: Math.floor(Date.now() / 1000) + 3600,
            token_type: 'bearer',
          } as {
            access_token: string;
            refresh_token: string;
            expires_in: number;
            expires_at: number;
            token_type: string;
          } | null,
        },
        error: null,
      };
    }),
    refreshSession: vi.fn(async ({ refresh_token }: { refresh_token: string }) => {
      if (refresh_token === `refresh-${ANALYST_ID}`) {
        return {
          data: {
            user: { id: ANALYST_ID, email: 'analyst@cyberguard.io' },
            session: {
              access_token: 'token-analyst',
              refresh_token: `refresh-${ANALYST_ID}`,
              expires_in: 3600,
              expires_at: Math.floor(Date.now() / 1000) + 3600,
              token_type: 'bearer',
            },
          },
          error: null,
        };
      }
      return { data: { user: null, session: null }, error: { message: 'Invalid refresh token' } };
    }),
  },
};

vi.mock('../../server/config/supabase.ts', () => ({
  supabaseAdmin: mockSupabaseAdmin,
  createSupabaseAnonClient: () => mockAnonClient,
  pgPool: null,
  checkDatabaseHealth: async () => ({ status: 'unconfigured' }),
  checkSupabaseAuthHealth: async () => ({ status: 'unconfigured' }),
  isSupabaseNetworkError: () => false,
}));

describe('CyberGuard Backend Auth & RBAC API Tests', () => {
  let app: Express;
  let probeApp: Express;

  beforeAll(async () => {
    const { createServer } = await import('../../server.ts');
    const { authenticate } = await import('../../server/middleware/auth.ts');
    const { requireRole } = await import('../../server/middleware/rbac.ts');
    const { errorHandler } = await import('../../server/middleware/errorHandler.ts');

    app = await createServer();

    probeApp = express();
    probeApp.get(
      '/api/v1/test-probe/analyst-triage-probe',
      authenticate,
      requireRole('Admin', 'Security Analyst'),
      (req, res) => {
        res.status(200).json({ ok: true, role: req.user?.role });
      },
    );
    probeApp.use(errorHandler);
  });

  beforeEach(() => {
    resetMockState();
  });

  it('logs in successfully and returns authoritative profile role from public.profiles', async () => {
    const res = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'analyst@cyberguard.io', password: 'ValidPass123!' });

    expect(res.status).toBe(200);
    expect(res.body.session.access_token).toBe('token-analyst');
    expect(res.body.user.role).toBe('Security Analyst');
    expect(res.body.user.email).toBe('analyst@cyberguard.io');
    expect(mockState.auditLogs.some((l) => l.action === 'AUTH_LOGIN' && l.outcome === 'Success')).toBe(
      true,
    );
  });

  it('rejects invalid credentials with 401 and logs blocked attempt', async () => {
    const res = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'admin@cyberguard.io', password: 'WrongPassword!' });

    expect(res.status).toBe(401);
    expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
    expect(
      mockState.auditLogs.some((l) => l.action === 'AUTH_LOGIN_FAILED' && l.outcome === 'Blocked'),
    ).toBe(true);
  });

  it('blocks suspended accounts from logging in or calling authenticated endpoints', async () => {
    const loginRes = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'suspended@cyberguard.io', password: 'ValidPass123!' });

    expect(loginRes.status).toBe(403);
    expect(loginRes.body.error.code).toBe('ACCOUNT_SUSPENDED');

    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer token-suspended-fresh');

    expect(meRes.status).toBe(403);
    expect(meRes.body.error.code).toBe('ACCOUNT_SUSPENDED');
  });

  it('hydrates current session via GET /api/v1/auth/me and refreshes valid tokens', async () => {
    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer token-admin');

    expect(meRes.status).toBe(200);
    expect(meRes.body.user.role).toBe('Admin');
    expect(meRes.body.user.fullName).toBe('Sophia Alvarez');

    const refreshRes = await request(app)
      .post('/api/v1/auth/refresh')
      .send({ refreshToken: `refresh-${ANALYST_ID}` });

    expect(refreshRes.status).toBe(200);
    expect(refreshRes.body.session.access_token).toBe('token-analyst');
    expect(refreshRes.body.user.role).toBe('Security Analyst');
  });

  it('logs out, revokes access token, and blocks subsequent reuse', async () => {
    const logoutRes = await request(app)
      .post('/api/v1/auth/logout')
      .set('Authorization', 'Bearer token-employee');

    expect(logoutRes.status).toBe(200);
    expect(mockState.revokedTokens.has('token-employee')).toBe(true);
    expect(mockState.auditLogs.some((l) => l.action === 'AUTH_LOGOUT')).toBe(true);

    const retryMe = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', 'Bearer token-employee');

    expect(retryMe.status).toBe(401);
    expect(retryMe.body.error.code).toBe('INVALID_TOKEN');
  });

  it('rejects unauthenticated access to protected routes with 401', async () => {
    const meRes = await request(app).get('/api/v1/auth/me');
    const usersRes = await request(app).get('/api/v1/users');
    const logoutRes = await request(app).post('/api/v1/auth/logout');

    expect(meRes.status).toBe(401);
    expect(usersRes.status).toBe(401);
    expect(logoutRes.status).toBe(401);
  });

  it('enforces Admin-only authorization on /api/v1/users routes', async () => {
    const employeeListRes = await request(app)
      .get('/api/v1/users')
      .set('Authorization', 'Bearer token-employee');
    expect(employeeListRes.status).toBe(403);

    const analystListRes = await request(app)
      .get('/api/v1/users')
      .set('Authorization', 'Bearer token-analyst');
    expect(analystListRes.status).toBe(403);

    const analystCreateRes = await request(app)
      .post('/api/v1/users')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        email: 'new.user@cyberguard.io',
        fullName: 'Unauthorized Create',
        role: 'Admin',
      });
    expect(analystCreateRes.status).toBe(403);

    const adminListRes = await request(app)
      .get('/api/v1/users')
      .set('Authorization', 'Bearer token-admin');
    expect(adminListRes.status).toBe(200);
    expect(adminListRes.body.users.length).toBeGreaterThanOrEqual(4);
  });

  it('allows Admins to create users, assign roles, and suspend/restore accounts', async () => {
    const createRes = await request(app)
      .post('/api/v1/users')
      .set('Authorization', 'Bearer token-admin')
      .send({
        email: 'tier2@cyberguard.io',
        fullName: 'Jordan Patel',
        role: 'Security Analyst',
        department: 'Threat Hunting',
        mfaEnabled: true,
        password: 'StrongPassword123!',
      });

    expect(createRes.status).toBe(201);
    expect(createRes.body.user.role).toBe('Security Analyst');
    expect(createRes.body.inviteSent).toBe(false);

    const patchRes = await request(app)
      .patch(`/api/v1/users/${EMPLOYEE_ID}`)
      .set('Authorization', 'Bearer token-admin')
      .send({ role: 'Security Analyst', status: 'Suspended' });

    expect(patchRes.status).toBe(200);
    expect(patchRes.body.user.role).toBe('Security Analyst');
    expect(patchRes.body.user.status).toBe('Suspended');
    expect(mockState.bannedUsers.has(EMPLOYEE_ID)).toBe(true);
  });

  it('permits Security Analysts on analyst routes while denying Employees', async () => {
    const analystRes = await request(probeApp)
      .get('/api/v1/test-probe/analyst-triage-probe')
      .set('Authorization', 'Bearer token-analyst');
    expect(analystRes.status).toBe(200);
    expect(analystRes.body.role).toBe('Security Analyst');

    const employeeRes = await request(probeApp)
      .get('/api/v1/test-probe/analyst-triage-probe')
      .set('Authorization', 'Bearer token-employee');
    expect(employeeRes.status).toBe(403);
    expect(employeeRes.body.error.code).toBe('FORBIDDEN');
  });

  it('prevents role escalation via registration, self-update, and non-admin user patches', async () => {
    // 1. Public registration sending role='Admin' must strictly provision 'Employee'
    const registerRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'attacker@cyberguard.io',
        password: 'Password123!',
        fullName: 'Escalation Attempt',
        role: 'Admin',
      });

    expect(registerRes.status).toBe(201);
    expect(registerRes.body.user.role).toBe('Employee');
    expect(
      mockState.auditLogs.some((l) => l.action === 'ROLE_ESCALATION_BLOCKED'),
    ).toBe(true);

    // 2. Self-update trying to escalate role must return 403
    const selfEscalateRes = await request(app)
      .patch('/api/v1/auth/me')
      .set('Authorization', 'Bearer token-employee')
      .send({ role: 'Admin' });

    expect(selfEscalateRes.status).toBe(403);
    expect(selfEscalateRes.body.error.code).toBe('ROLE_ESCALATION_BLOCKED');

    // 3. Employee trying to promote self via /api/v1/users/:id must return 403
    const userPatchRes = await request(app)
      .patch(`/api/v1/users/${EMPLOYEE_ID}`)
      .set('Authorization', 'Bearer token-employee')
      .send({ role: 'Admin' });

    expect(userPatchRes.status).toBe(403);

    // 4. Admin cannot demote or suspend their own active account
    const selfLockoutRes = await request(app)
      .patch(`/api/v1/users/${ADMIN_ID}`)
      .set('Authorization', 'Bearer token-admin')
      .send({ status: 'Suspended' });

    expect(selfLockoutRes.status).toBe(400);
    expect(selfLockoutRes.body.error.code).toBe('SELF_LOCKOUT_FORBIDDEN');
  });

  it('surfaces actual database errors instead of generic provisioning messages and maps duplicate emails cleanly', async () => {
    // 1. Custom department is forwarded & persisted on Employee registration
    const validRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'finance.new@cyberguard.io',
        password: 'Password123!',
        fullName: 'Maya Chen',
        department: 'Finance',
      });

    expect(validRes.status).toBe(201);
    expect(validRes.body.user.role).toBe('Employee');
    expect(validRes.body.user.department).toBe('Finance');

    // 2. Supabase unconfirmed-duplicate signup (empty identities array) returns 409 EMAIL_EXISTS
    mockAnonClient.auth.signUp.mockResolvedValueOnce({
      data: {
        user: { id: '88888888-8888-4888-8888-888888888888', email: 'dup@cyberguard.io', identities: [] },
        session: null,
      },
      error: null,
    });

    const dupIdentitiesRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'dup@cyberguard.io',
        password: 'Password123!',
        fullName: 'Duplicate User',
      });

    expect(dupIdentitiesRes.status).toBe(409);
    expect(dupIdentitiesRes.body.error.code).toBe('EMAIL_EXISTS');

    // 3. Real PostgreSQL/PostgREST error during profile upsert is surfaced cleanly
    mockState.nextUpsertError = {
      code: '42501',
      message: 'permission denied for table profiles',
    };

    const dbErrRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'rls.fail@cyberguard.io',
        password: 'Password123!',
        fullName: 'RLS Fail',
      });

    expect(dbErrRes.status).toBe(500);
    expect(dbErrRes.body.error.code).toBe('PROFILE_PROVISION_FAILED');
    expect(dbErrRes.body.error.message).toContain('42501');
    expect(dbErrRes.body.error.message).toContain('permission denied for table profiles');

    // 4. Unconfirmed email login returns 403 EMAIL_NOT_CONFIRMED instead of generic 401
    mockAnonClient.auth.signInWithPassword.mockResolvedValueOnce({
      data: { user: null, session: null },
      error: { message: 'Email not confirmed' },
    });

    const unconfirmedLoginRes = await request(app)
      .post('/api/v1/auth/login')
      .send({
        email: 'finance.new@cyberguard.io',
        password: 'Password123!',
      });

    expect(unconfirmedLoginRes.status).toBe(403);
    expect(unconfirmedLoginRes.body.error.code).toBe('EMAIL_NOT_CONFIRMED');

    // 5. Existing profile email returns 409 EMAIL_EXISTS before calling signUp (saves email quota)
    const signUpCallsBeforeDup = mockAnonClient.auth.signUp.mock.calls.length;
    const precheckedDupRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'employee@cyberguard.io',
        password: 'Password123!',
        fullName: 'Existing Employee',
      });

    expect(precheckedDupRes.status).toBe(409);
    expect(precheckedDupRes.body.error.code).toBe('EMAIL_EXISTS');
    expect(mockAnonClient.auth.signUp.mock.calls.length).toBe(signUpCallsBeforeDup);

    // 6. Supabase email rate limit returns 429 EMAIL_RATE_LIMIT_EXCEEDED and writes audit log
    mockAnonClient.auth.signUp.mockResolvedValueOnce({
      data: { user: null, session: null },
      error: { message: 'email rate limit exceeded', status: 429, code: 'over_email_send_rate_limit' },
    } as never);

    const rateLimitedRes = await request(app)
      .post('/api/v1/auth/register')
      .send({
        email: 'brand.new.user@cyberguard.io',
        password: 'Password123!',
        fullName: 'Brand New User',
      });

    expect(rateLimitedRes.status).toBe(429);
    expect(rateLimitedRes.body.error.code).toBe('EMAIL_RATE_LIMIT_EXCEEDED');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'AUTH_REGISTER_RATE_LIMITED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);
  });
});
