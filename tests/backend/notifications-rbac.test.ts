import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Express } from 'express';

interface MockProfile {
  id: string;
  email: string;
  full_name: string;
  role: 'Admin' | 'Security Analyst' | 'Employee';
  department: string;
  status: 'Active' | 'Suspended';
  mfa_enabled: boolean;
  last_active_at: string | null;
}

interface MockAsset {
  id: string;
  hostname: string;
  environment: 'Production' | 'Staging' | 'Corporate' | 'Development';
  criticality: string;
}

interface MockNotification {
  id: string;
  user_id: string;
  title: string;
  description: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  category: 'Threat Alert' | 'Vulnerability' | 'Access Control' | 'SLA Escalation' | 'System';
  is_read: boolean;
  target_resource: string | null;
  created_at: string;
}

interface MockIncident {
  id: string;
  incident_code: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Open' | 'Investigating' | 'Contained' | 'Resolved';
  vector: string;
  mitre_tactic: string | null;
  source_ip: string | null;
  summary: string;
  evidence_path: string | null;
  asset_id: string | null;
  reporter_id: string;
  assignee_id: string | null;
  sla_due_at: string;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';
const SUSPENDED_ANALYST_ID = '44444444-4444-4444-8444-444444444444';

const CORP_ASSET_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

const NOTIF_ADMIN_1 = '70000000-0000-4000-8000-000000000001';
const NOTIF_ADMIN_2 = '70000000-0000-4000-8000-000000000002';
const NOTIF_ANALYST_1 = '70000000-0000-4000-8000-000000000003';
const NOTIF_EMPLOYEE_1 = '70000000-0000-4000-8000-000000000004';
const NOTIF_EMPLOYEE_2 = '70000000-0000-4000-8000-000000000005';

const mockState = {
  profiles: new Map<string, MockProfile>(),
  assets: new Map<string, MockAsset>(),
  notifications: new Map<string, MockNotification>(),
  incidents: new Map<string, MockIncident>(),
  auditLogs: [] as Record<string, unknown>[],
  tokenUserMap: new Map<string, { id: string; email: string }>([
    ['token-admin', { id: ADMIN_ID, email: 'admin@cyberguard.io' }],
    ['token-analyst', { id: ANALYST_ID, email: 'analyst@cyberguard.io' }],
    ['token-employee', { id: EMPLOYEE_ID, email: 'employee@cyberguard.io' }],
  ]),
  nextIdCounter: 20,
};

function makeUuid(seq: number): string {
  return `77777777-7777-4777-8777-${String(seq).padStart(12, '0')}`;
}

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
      },
    ],
    [
      SUSPENDED_ANALYST_ID,
      {
        id: SUSPENDED_ANALYST_ID,
        email: 'former@cyberguard.io',
        full_name: 'Former Analyst',
        role: 'Security Analyst',
        department: 'SOC Operations',
        status: 'Suspended',
        mfa_enabled: true,
        last_active_at: null,
      },
    ],
  ]);

  mockState.assets = new Map<string, MockAsset>([
    [
      CORP_ASSET_ID,
      {
        id: CORP_ASSET_ID,
        hostname: 'mail-relay-02.corp',
        environment: 'Corporate',
        criticality: 'High',
      },
    ],
  ]);

  mockState.notifications = new Map<string, MockNotification>([
    [
      NOTIF_ADMIN_1,
      {
        id: NOTIF_ADMIN_1,
        user_id: ADMIN_ID,
        title: 'INC-4821 SLA Warning',
        description: 'Critical incident SLA expires within 30 minutes.',
        severity: 'Critical',
        category: 'SLA Escalation',
        is_read: false,
        target_resource: 'incidents/10000000-0000-4000-8000-000000000001',
        created_at: '2026-12-03T09:30:00.000Z',
      },
    ],
    [
      NOTIF_ADMIN_2,
      {
        id: NOTIF_ADMIN_2,
        user_id: ADMIN_ID,
        title: 'CVE-2026-21488 Published',
        description: 'OpenSSL advisory requires ingress gateway remediation.',
        severity: 'High',
        category: 'Vulnerability',
        is_read: true,
        target_resource: 'vulnerabilities',
        created_at: '2026-12-03T08:15:00.000Z',
      },
    ],
    [
      NOTIF_ANALYST_1,
      {
        id: NOTIF_ANALYST_1,
        user_id: ANALYST_ID,
        title: 'Token Replay Alert',
        description: 'Repeated OAuth token refresh detected from anomalous ASN.',
        severity: 'Critical',
        category: 'Threat Alert',
        is_read: false,
        target_resource: 'incidents',
        created_at: '2026-12-03T09:10:00.000Z',
      },
    ],
    [
      NOTIF_EMPLOYEE_1,
      {
        id: NOTIF_EMPLOYEE_1,
        user_id: EMPLOYEE_ID,
        title: 'MFA Enrollment Reminder',
        description: 'Enable hardware or authenticator MFA within 48 hours.',
        severity: 'Medium',
        category: 'Access Control',
        is_read: false,
        target_resource: 'notifications',
        created_at: '2026-12-03T09:00:00.000Z',
      },
    ],
    [
      NOTIF_EMPLOYEE_2,
      {
        id: NOTIF_EMPLOYEE_2,
        user_id: EMPLOYEE_ID,
        title: 'INC-4819 Status Update',
        description: 'Your phishing report is under active SOC triage.',
        severity: 'High',
        category: 'Threat Alert',
        is_read: false,
        target_resource: 'incidents',
        created_at: '2026-12-03T08:45:00.000Z',
      },
    ],
  ]);

  mockState.incidents = new Map<string, MockIncident>();
  mockState.auditLogs = [];
  mockState.nextIdCounter = 20;
}

function applyRowFilters<T extends Record<string, unknown>>(
  rows: T[],
  filters: Array<(row: T) => boolean>,
): T[] {
  return rows.filter((row) => filters.every((fn) => fn(row)));
}

function buildTableClient(table: string, viewerId: string | null) {
  const viewerProfile = viewerId ? mockState.profiles.get(viewerId) : null;
  const isRlsScoped = Boolean(viewerProfile);

  if (table === 'audit_logs') {
    return {
      insert: async (row: Record<string, unknown>) => {
        mockState.auditLogs.push(row);
        return { error: null };
      },
    };
  }

  if (table === 'profiles') {
    const filters: Array<(p: MockProfile) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((p) => (p as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      in: (col: string, vals: unknown[]) => {
        filters.push((p) => vals.includes((p as unknown as Record<string, unknown>)[col]));
        return queryObj;
      },
      order: () => queryObj,
      single: async () => {
        const matched = applyRowFilters(
          Array.from(mockState.profiles.values()) as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Not found' } };
      },
      then: (resolve: (val: { data: MockProfile[]; error: null }) => void) => {
        const matched = applyRowFilters(
          Array.from(mockState.profiles.values()) as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockProfile[], error: null });
      },
    };
    return {
      select: () => queryObj,
    };
  }

  if (table === 'assets') {
    const filters: Array<(a: MockAsset) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((a) => (a as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      in: (col: string, vals: unknown[]) => {
        filters.push((a) => vals.includes((a as unknown as Record<string, unknown>)[col]));
        return queryObj;
      },
      order: () => queryObj,
      single: async () => {
        const matched = applyRowFilters(
          Array.from(mockState.assets.values()) as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Not found' } };
      },
      then: (resolve: (val: { data: MockAsset[]; error: null }) => void) => {
        const matched = applyRowFilters(
          Array.from(mockState.assets.values()) as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockAsset[], error: null });
      },
    };
    return {
      select: () => queryObj,
    };
  }

  if (table === 'incident_comments') {
    const queryObj = {
      select: () => queryObj,
      eq: () => queryObj,
      in: () => queryObj,
      then: (resolve: (val: { data: never[]; error: null }) => void) =>
        resolve({ data: [], error: null }),
    };
    return { select: () => queryObj };
  }

  if (table === 'incidents') {
    const filters: Array<(inc: MockIncident) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((inc) => (inc as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      order: () => queryObj,
      limit: () => queryObj,
      then: (resolve: (val: { data: MockIncident[]; error: null }) => void) => {
        const matched = applyRowFilters(
          Array.from(mockState.incidents.values()) as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockIncident[], error: null });
      },
    };
    return {
      select: () => queryObj,
      insert: (payload: Record<string, unknown>) => ({
        select: () => ({
          single: async () => {
            mockState.nextIdCounter += 1;
            const nowIso = new Date().toISOString();
            const created: MockIncident = {
              id: makeUuid(mockState.nextIdCounter),
              incident_code: String(payload.incident_code),
              title: String(payload.title),
              severity: payload.severity as MockIncident['severity'],
              status: payload.status as MockIncident['status'],
              vector: String(payload.vector),
              mitre_tactic: (payload.mitre_tactic as string | null) ?? null,
              source_ip: (payload.source_ip as string | null) ?? null,
              summary: String(payload.summary),
              evidence_path: (payload.evidence_path as string | null) ?? null,
              asset_id: (payload.asset_id as string | null) ?? null,
              reporter_id: String(payload.reporter_id),
              assignee_id: (payload.assignee_id as string | null) ?? null,
              sla_due_at: String(payload.sla_due_at),
              resolved_at: (payload.resolved_at as string | null) ?? null,
              created_at: nowIso,
              updated_at: nowIso,
            };
            mockState.incidents.set(created.id, created);
            return { data: created, error: null };
          },
        }),
      }),
    };
  }

  if (table === 'notifications') {
    const filters: Array<(n: MockNotification) => boolean> = [];
    let sortCol = 'created_at';
    let sortAsc = false;

    const getVisibleNotifications = () => {
      const all = Array.from(mockState.notifications.values());
      // Enforce RLS: notifications_select_own (user_id = auth.uid())
      if (isRlsScoped) {
        return all.filter((n) => n.user_id === viewerId);
      }
      return all;
    };

    const getMatched = () => {
      const matched = applyRowFilters(
        getVisibleNotifications() as unknown as Record<string, unknown>[],
        filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
      );
      matched.sort((a, b) => {
        const av = String(a[sortCol] ?? '');
        const bv = String(b[sortCol] ?? '');
        return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      return matched;
    };

    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((n) => (n as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      or: (expr: string) => {
        const needleMatch = /ilike\.%([^%]+)%/.exec(expr);
        const needle = needleMatch ? needleMatch[1].toLowerCase() : '';
        if (needle) {
          filters.push((n) =>
            [n.title, n.description, n.category].some((f) => f.toLowerCase().includes(needle)),
          );
        }
        return queryObj;
      },
      order: (col: string, opts?: { ascending?: boolean }) => {
        sortCol = col;
        sortAsc = Boolean(opts?.ascending);
        return queryObj;
      },
      range: async (from: number, to: number) => {
        const matched = getMatched();
        return {
          data: matched.slice(from, to + 1),
          error: null,
          count: matched.length,
        };
      },
      single: async () => {
        const matched = getMatched();
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Not found' } };
      },
      then: (resolve: (val: { data: Record<string, unknown>[]; error: null }) => void) => {
        resolve({ data: getMatched(), error: null });
      },
    };

    return {
      select: () => queryObj,
      insert: (payload: Record<string, unknown> | Record<string, unknown>[]) => {
        const rows = Array.isArray(payload) ? payload : [payload];
        return {
          select: () => {
            if (isRlsScoped) {
              // Simulate 004_security_hardening: INSERT revoked from authenticated
              return Promise.resolve({
                data: null,
                error: { message: 'permission denied for table notifications' },
              });
            }
            const inserted: MockNotification[] = [];
            for (const item of rows) {
              mockState.nextIdCounter += 1;
              const created: MockNotification = {
                id: makeUuid(mockState.nextIdCounter),
                user_id: String(item.user_id),
                title: String(item.title),
                description: String(item.description),
                severity: item.severity as MockNotification['severity'],
                category: item.category as MockNotification['category'],
                is_read: Boolean(item.is_read ?? false),
                target_resource: (item.target_resource as string | null) ?? null,
                created_at: new Date().toISOString(),
              };
              mockState.notifications.set(created.id, created);
              inserted.push(created);
            }
            return Promise.resolve({ data: inserted, error: null });
          },
        };
      },
      update: (updates: Record<string, unknown>) => {
        const updateFilters: Array<(n: MockNotification) => boolean> = [];
        const buildUpdateChain = () => ({
          eq: (col: string, val: unknown) => {
            updateFilters.push((n) => (n as unknown as Record<string, unknown>)[col] === val);
            return buildUpdateChain();
          },
          select: () => ({
            single: async () => {
              // Simulate 004_security_hardening column-level update + guard_notification_update trigger
              if (isRlsScoped) {
                const disallowedKeys = Object.keys(updates).filter((k) => k !== 'is_read');
                if (disallowedKeys.length > 0) {
                  return {
                    data: null,
                    error: { message: 'Notification content fields are immutable' },
                  };
                }
              }
              const candidates = applyRowFilters(
                getVisibleNotifications() as unknown as Record<string, unknown>[],
                updateFilters as unknown as Array<(row: Record<string, unknown>) => boolean>,
              );
              if (candidates.length === 0) {
                return { data: null, error: { message: 'Not found' } };
              }
              const target = candidates[0] as unknown as MockNotification;
              const updated: MockNotification = {
                ...target,
                is_read: Boolean(updates.is_read),
              };
              mockState.notifications.set(updated.id, updated);
              return { data: updated, error: null };
            },
            then: (
              resolve: (val: { data: MockNotification[]; error: { message: string } | null }) => void,
            ) => {
              if (isRlsScoped) {
                const disallowedKeys = Object.keys(updates).filter((k) => k !== 'is_read');
                if (disallowedKeys.length > 0) {
                  resolve({
                    data: [],
                    error: { message: 'Notification content fields are immutable' },
                  });
                  return;
                }
              }
              const candidates = applyRowFilters(
                getVisibleNotifications() as unknown as Record<string, unknown>[],
                updateFilters as unknown as Array<(row: Record<string, unknown>) => boolean>,
              ) as unknown as MockNotification[];
              const updatedRows: MockNotification[] = [];
              for (const row of candidates) {
                const updated: MockNotification = {
                  ...row,
                  is_read: Boolean(updates.is_read),
                };
                mockState.notifications.set(updated.id, updated);
                updatedRows.push(updated);
              }
              resolve({ data: updatedRows, error: null });
            },
          }),
        });
        return buildUpdateChain();
      },
    };
  }

  throw new Error(`Unexpected mock table: ${table}`);
}

function createMockSupabaseClient(viewerId: string | null) {
  return {
    auth: {
      getUser: async (token: string) => {
        const mapped = mockState.tokenUserMap.get(token);
        if (!mapped) {
          return { data: { user: null }, error: { message: 'Invalid token' } };
        }
        return { data: { user: mapped }, error: null };
      },
    },
    rpc: async (fnName: string) => {
      if (fnName === 'list_employee_reportable_assets') {
        const corpAssets = Array.from(mockState.assets.values()).filter(
          (a) => a.environment === 'Corporate',
        );
        return { data: corpAssets, error: null };
      }
      return { data: [], error: null };
    },
    from: (table: string) => buildTableClient(table, viewerId),
  };
}

vi.mock('../../server/config/supabase.ts', () => {
  return {
    isSupabaseAdminConfigured: true,
    supabaseAuthVerifier: {
      auth: {
        getUser: async (token: string) => {
          const mapped = mockState.tokenUserMap.get(token);
          if (!mapped) {
            return { data: { user: null }, error: { message: 'Invalid token' } };
          }
          return { data: { user: mapped }, error: null };
        },
      },
    },
    supabaseAdmin: createMockSupabaseClient(null),
    createSupabaseUserClient: (token: string) => {
      const mapped = mockState.tokenUserMap.get(token);
      return createMockSupabaseClient(mapped?.id ?? null);
    },
  };
});

let app: Express;

beforeAll(async () => {
  const { createServer } = await import('../../server.ts');
  app = await createServer();
});

beforeEach(() => {
  resetMockState();
});

describe('CyberGuard Phase 5: Notifications RBAC, RLS & System Events Tests', () => {
  it('blocks unauthenticated access to all notification endpoints', async () => {
    const listRes = await request(app).get('/api/v1/notifications');
    const metaRes = await request(app).get('/api/v1/notifications/meta');
    const readAllRes = await request(app).patch('/api/v1/notifications/read-all');
    const createRes = await request(app).post('/api/v1/notifications').send({});

    expect(listRes.status).toBe(401);
    expect(metaRes.status).toBe(401);
    expect(readAllRes.status).toBe(401);
    expect(createRes.status).toBe(401);
  });

  it('enforces strict user isolation, filtering, search, pagination, and unread summary counts', async () => {
    const employeeAll = await request(app)
      .get('/api/v1/notifications?page=1&limit=1')
      .set('Authorization', 'Bearer token-employee');

    expect(employeeAll.status).toBe(200);
    expect(employeeAll.body.notifications).toHaveLength(1);
    expect(employeeAll.body.notifications[0].userId).toBe(EMPLOYEE_ID);
    expect(employeeAll.body.pagination).toEqual({
      page: 1,
      limit: 1,
      total: 2,
      totalPages: 2,
    });
    expect(employeeAll.body.summary).toEqual({
      total: 2,
      unreadCount: 2,
      readCount: 0,
      criticalUnreadCount: 0,
    });

    const adminFiltered = await request(app)
      .get('/api/v1/notifications?filter=unread&category=SLA%20Escalation&search=INC-4821')
      .set('Authorization', 'Bearer token-admin');

    expect(adminFiltered.status).toBe(200);
    expect(adminFiltered.body.notifications).toHaveLength(1);
    expect(adminFiltered.body.notifications[0].id).toBe(NOTIF_ADMIN_1);
    expect(adminFiltered.body.notifications[0].targetPage).toBe('incidents');
    expect(adminFiltered.body.summary).toEqual({
      total: 2,
      unreadCount: 1,
      readCount: 1,
      criticalUnreadCount: 1,
    });
  });

  it('allows marking own notifications as read, blocks cross-user modifications with 403 + audit log, and isolates mark-all-read', async () => {
    const markOwnRes = await request(app)
      .patch(`/api/v1/notifications/${NOTIF_EMPLOYEE_1}/read`)
      .set('Authorization', 'Bearer token-employee')
      .send({ isRead: true });

    expect(markOwnRes.status).toBe(200);
    expect(markOwnRes.body.notification.read).toBe(true);
    expect(markOwnRes.body.summary.unreadCount).toBe(1);
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'NOTIFICATION_MARK_READ' &&
          a.actor_id === EMPLOYEE_ID &&
          a.outcome === 'Success',
      ),
    ).toBe(true);

    // Employee attempts to mark Admin's notification as read -> blocked with 403 + audit log
    const crossUserRes = await request(app)
      .patch(`/api/v1/notifications/${NOTIF_ADMIN_1}/read`)
      .set('Authorization', 'Bearer token-employee')
      .send({ isRead: true });

    expect(crossUserRes.status).toBe(403);
    expect(crossUserRes.body.error.code).toBe('FORBIDDEN');
    expect(mockState.notifications.get(NOTIF_ADMIN_1)?.is_read).toBe(false);
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'NOTIFICATION_ACCESS_BLOCKED' &&
          a.actor_id === EMPLOYEE_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);

    // Unknown UUID returns 404; invalid UUID returns 400
    const missingRes = await request(app)
      .patch('/api/v1/notifications/70000000-0000-4000-8000-000000009999/read')
      .set('Authorization', 'Bearer token-employee')
      .send({});
    expect(missingRes.status).toBe(404);

    const invalidIdRes = await request(app)
      .patch('/api/v1/notifications/not-a-uuid/read')
      .set('Authorization', 'Bearer token-employee')
      .send({});
    expect(invalidIdRes.status).toBe(400);

    // Mark-all-read marks only Employee's remaining unread notifications and leaves Analyst/Admin untouched
    const markAllRes = await request(app)
      .patch('/api/v1/notifications/read-all')
      .set('Authorization', 'Bearer token-employee');

    expect(markAllRes.status).toBe(200);
    expect(markAllRes.body.updatedCount).toBe(1);
    expect(markAllRes.body.summary.unreadCount).toBe(0);
    expect(mockState.notifications.get(NOTIF_ANALYST_1)?.is_read).toBe(false);
    expect(mockState.notifications.get(NOTIF_ADMIN_1)?.is_read).toBe(false);
    expect(
      mockState.auditLogs.some(
        (a) => a.action === 'NOTIFICATIONS_MARKED_ALL_READ' && a.actor_id === EMPLOYEE_ID,
      ),
    ).toBe(true);
  });

  it('returns role-scoped capabilities in GET /api/v1/notifications/meta', async () => {
    const empMeta = await request(app)
      .get('/api/v1/notifications/meta')
      .set('Authorization', 'Bearer token-employee');
    expect(empMeta.status).toBe(200);
    expect(empMeta.body.canDispatch).toBe(false);
    expect(empMeta.body.recipients).toEqual([]);
    expect(empMeta.body.allowedRoles).toEqual([]);

    const analystMeta = await request(app)
      .get('/api/v1/notifications/meta')
      .set('Authorization', 'Bearer token-analyst');
    expect(analystMeta.status).toBe(200);
    expect(analystMeta.body.canDispatch).toBe(true);
    expect(analystMeta.body.allowedRoles).toEqual(['Admin', 'Security Analyst']);
    expect(analystMeta.body.allowedCategories).toEqual([
      'Threat Alert',
      'Vulnerability',
      'SLA Escalation',
    ]);
    // Suspended analyst & Employees must not appear
    expect(analystMeta.body.recipients.map((r: { id: string }) => r.id).sort()).toEqual(
      [ADMIN_ID, ANALYST_ID].sort(),
    );

    const adminMeta = await request(app)
      .get('/api/v1/notifications/meta')
      .set('Authorization', 'Bearer token-admin');
    expect(adminMeta.status).toBe(200);
    expect(adminMeta.body.canDispatch).toBe(true);
    expect(adminMeta.body.allowedRoles).toEqual(['Admin', 'Security Analyst', 'Employee']);
    expect(adminMeta.body.allowedCategories).toHaveLength(5);
  });

  it('enforces strict RBAC and Zod validation on POST /api/v1/notifications', async () => {
    // Employee is completely blocked from creating notifications
    const empCreate = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Spoofed Security Alert',
        description: 'Unauthorized broadcast attempt.',
        severity: 'Critical',
        category: 'Threat Alert',
        recipientRoles: ['Admin'],
      });
    expect(empCreate.status).toBe(403);
    expect(
      mockState.auditLogs.some(
        (a) => a.action === 'NOTIFICATION_CREATE_BLOCKED' && a.actor_id === EMPLOYEE_ID,
      ),
    ).toBe(true);

    // Security Analyst cannot send Access Control or System alerts, nor target Employees
    const analystRestrictedCategory = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        title: 'Policy Change Notice',
        description: 'Attempting restricted Access Control category.',
        severity: 'Medium',
        category: 'Access Control',
        recipientRoles: ['Admin'],
      });
    expect(analystRestrictedCategory.status).toBe(403);
    expect(analystRestrictedCategory.body.error.code).toBe('NOTIFICATION_PRIVILEGE_FORBIDDEN');

    const analystTargetEmployee = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        title: 'Operational Alert',
        description: 'Attempting to broadcast directly to Employees.',
        severity: 'High',
        category: 'Threat Alert',
        recipientRoles: ['Employee'],
      });
    expect(analystTargetEmployee.status).toBe(403);
    expect(analystTargetEmployee.body.error.code).toBe('NOTIFICATION_PRIVILEGE_FORBIDDEN');

    // Validation rejects missing recipients and short title
    const invalidPayload = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-admin')
      .send({
        title: 'Hi',
        description: 'Short',
        severity: 'High',
        category: 'System',
        recipientRoles: [],
        recipientIds: [],
      });
    expect(invalidPayload.status).toBe(400);
    expect(invalidPayload.body.error.code).toBe('VALIDATION_ERROR');

    // Security Analyst can send SLA Escalation to Admin + Security Analyst (skips suspended user)
    const analystValid = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        title: 'Critical SLA Breach Risk',
        description: 'INC-4821 requires immediate executive containment approval.',
        severity: 'Critical',
        category: 'SLA Escalation',
        targetResource: 'incidents',
        recipientRoles: ['Admin', 'Security Analyst'],
      });
    expect(analystValid.status).toBe(201);
    expect(analystValid.body.createdCount).toBe(2);
    expect(
      mockState.auditLogs.some(
        (a) => a.action === 'NOTIFICATION_DISPATCHED' && a.actor_id === ANALYST_ID,
      ),
    ).toBe(true);

    // Admin can dispatch Access Control notification to Employee and Employee immediately receives it
    const adminValid = await request(app)
      .post('/api/v1/notifications')
      .set('Authorization', 'Bearer token-admin')
      .send({
        title: 'Mandatory Hardware Key Rollout',
        description: 'Finance users must enroll FIDO2 keys before Friday.',
        severity: 'High',
        category: 'Access Control',
        targetResource: 'notifications',
        recipientIds: [EMPLOYEE_ID],
      });
    expect(adminValid.status).toBe(201);
    expect(adminValid.body.createdCount).toBe(1);

    const employeeList = await request(app)
      .get('/api/v1/notifications?filter=unread')
      .set('Authorization', 'Bearer token-employee');
    expect(employeeList.status).toBe(200);
    expect(
      employeeList.body.notifications.some(
        (n: { title: string }) => n.title === 'Mandatory Hardware Key Rollout',
      ),
    ).toBe(true);
  });

  it('automatically emits notifications to SOC personnel when a Critical incident is reported', async () => {
    const createIncidentRes = await request(app)
      .post('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Suspected Credential Stuffing Against Payroll Portal',
        severity: 'Critical',
        vector: 'Identity & Access',
        assetId: CORP_ASSET_ID,
        summary: 'Multiple failed SSO prompts followed by impossible travel login.',
      });

    expect(createIncidentRes.status).toBe(201);

    // Admin and Security Analyst should receive a new Threat Alert notification; Employee should not
    const adminInbox = await request(app)
      .get('/api/v1/notifications?category=Threat%20Alert')
      .set('Authorization', 'Bearer token-admin');
    expect(
      adminInbox.body.notifications.some((n: { title: string }) =>
        n.title.includes('Suspected Credential Stuffing Against Payroll Portal'),
      ),
    ).toBe(true);

    const analystInbox = await request(app)
      .get('/api/v1/notifications?category=Threat%20Alert')
      .set('Authorization', 'Bearer token-analyst');
    expect(
      analystInbox.body.notifications.some((n: { title: string }) =>
        n.title.includes('Suspected Credential Stuffing Against Payroll Portal'),
      ),
    ).toBe(true);
  });
});
