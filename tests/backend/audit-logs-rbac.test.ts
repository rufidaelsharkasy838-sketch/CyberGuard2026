import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Express } from 'express';
import { resetAuditAccessCooldownForTests } from '../../server/services/auditLogs.service.ts';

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

interface MockAuditLogRow {
  id: string;
  actor_id: string | null;
  actor_name: string;
  actor_role: string;
  action: string;
  resource: string;
  ip_address: string | null;
  outcome: 'Success' | 'Blocked' | 'Warning';
  detail: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';

function daysAgoIso(daysAgo: number, extraMinutes = 0): string {
  const ms = Date.now() - daysAgo * 86_400_000 + extraMinutes * 60_000;
  return new Date(ms).toISOString();
}

const mockState = {
  profiles: new Map<string, MockProfile>(),
  auditLogs: [] as MockAuditLogRow[],
  tokenUserMap: new Map<string, { id: string; email: string }>([
    ['token-admin', { id: ADMIN_ID, email: 'admin@cyberguard.io' }],
    ['token-analyst', { id: ANALYST_ID, email: 'analyst@cyberguard.io' }],
    ['token-employee', { id: EMPLOYEE_ID, email: 'employee@cyberguard.io' }],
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
        last_active_at: daysAgoIso(0),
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
        last_active_at: daysAgoIso(0),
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
        last_active_at: daysAgoIso(0),
      },
    ],
  ]);

  mockState.auditLogs = [];

  for (let i = 1; i <= 18; i++) {
    const idHex = i.toString(16).padStart(12, '0');
    const isBlocked = i === 2 || i === 5;
    const isWarning = i === 3;
    const isAnalyst = i % 3 === 0;
    const isEmployee = i === 2 || i === 7;
    const actorId = isEmployee ? EMPLOYEE_ID : isAnalyst ? ANALYST_ID : ADMIN_ID;
    const actorProfile = mockState.profiles.get(actorId)!;

    let action = 'USER_ROLE_UPDATED';
    let resource = `users/USR-${i}`;
    let detail = `Updated security posture record #${i}`;
    let ipAddress = `10.12.0.${10 + i}`;

    if (i === 1) {
      action = 'INCIDENT_STATUS_UPDATED';
      resource = 'incidents/INC-401';
      detail = 'Escalated INC-401 to Contained';
      ipAddress = '198.51.100.42';
    } else if (i === 2) {
      action = 'VULNERABILITY_ACCESS_BLOCKED';
      resource = 'vulnerabilities';
      detail = 'Denied Employee request to view CVE backlog';
      ipAddress = '203.0.113.88';
    } else if (i === 3) {
      action = 'LOGIN_FAILED';
      resource = 'auth/login';
      detail = 'Invalid password retry warning triggered';
      ipAddress = '192.0.2.99';
    } else if (i === 4) {
      action = 'CVE_PATCH_STATUS_UPDATED';
      resource = 'vulnerabilities/CVE-2024-3094';
      detail = '=cmd|"/C calc"!A0 verified in remediation note';
      ipAddress = '10.20.30.40';
    }

    mockState.auditLogs.push({
      id: `aaaaaaaa-aaaa-4aaa-8aaa-${idHex}`,
      actor_id: actorId,
      actor_name: actorProfile.full_name,
      actor_role: actorProfile.role,
      action,
      resource,
      ip_address: ipAddress,
      outcome: isBlocked ? 'Blocked' : isWarning ? 'Warning' : 'Success',
      detail,
      metadata: { seq: i },
      created_at: daysAgoIso(i <= 4 ? 0 : 12, 30 - i),
    });
  }
}

function buildTableClient(table: string, viewerId: string | null) {
  const viewerProfile = viewerId ? mockState.profiles.get(viewerId) : null;
  const isRlsScoped = Boolean(viewerProfile);

  if (table === 'profiles') {
    const filters: Array<(p: MockProfile) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((p) => (p as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      single: async () => {
        const all = Array.from(mockState.profiles.values());
        const matched = all.filter((row) =>
          filters.every((fn) => fn(row)),
        );
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Not found' } };
      },
    };
    return { select: () => queryObj };
  }

  if (table === 'audit_logs') {
    const filters: Array<(row: MockAuditLogRow) => boolean> = [];
    let ascending = false;
    let maxRows = 2000;

    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((row) => (row as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      order: (_col: string, opts?: { ascending?: boolean }) => {
        ascending = Boolean(opts?.ascending);
        return queryObj;
      },
      limit: (n: number) => {
        maxRows = n;
        return queryObj;
      },
      single: async () => {
        if (isRlsScoped && viewerProfile?.role !== 'Admin') {
          return { data: null, error: { message: 'permission denied for table audit_logs' } };
        }
        const matched = mockState.auditLogs.filter((row) => filters.every((fn) => fn(row)));
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Row not found' } };
      },
      then: (
        resolve: (val: { data: MockAuditLogRow[]; error: { message: string } | null }) => void,
      ) => {
        if (isRlsScoped && viewerProfile?.role !== 'Admin') {
          resolve({ data: [], error: { message: 'permission denied for table audit_logs' } });
          return;
        }
        const sorted = [...mockState.auditLogs]
          .filter((row) => filters.every((fn) => fn(row)))
          .sort((a, b) =>
            ascending
              ? a.created_at.localeCompare(b.created_at)
              : b.created_at.localeCompare(a.created_at),
          )
          .slice(0, maxRows);
        resolve({ data: sorted, error: null });
      },
    };

    return {
      select: () => queryObj,
      insert: async (row: Partial<MockAuditLogRow>) => {
        const nextId = `bbbbbbbb-bbbb-4bbb-8bbb-${(mockState.auditLogs.length + 1)
          .toString(16)
          .padStart(12, '0')}`;
        mockState.auditLogs.unshift({
          id: nextId,
          actor_id: row.actor_id ?? null,
          actor_name: row.actor_name ?? 'System',
          actor_role: row.actor_role ?? 'System',
          action: row.action ?? 'SYSTEM_EVENT',
          resource: row.resource ?? 'system',
          ip_address: row.ip_address ?? null,
          outcome: (row.outcome as MockAuditLogRow['outcome']) ?? 'Success',
          detail: row.detail ?? '',
          metadata: row.metadata ?? {},
          created_at: new Date().toISOString(),
        });
        return { error: null };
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
  resetAuditAccessCooldownForTests();
});

describe('CyberGuard Phase 7: Audit Logs API, RBAC, Immutability & Anti-Recursion Tests', () => {
  it('blocks unauthenticated requests across audit-log read, export, and mutation endpoints', async () => {
    const [listRes, metaRes, exportRes, detailRes, postRes, deleteRes] = await Promise.all([
      request(app).get('/api/v1/audit-logs'),
      request(app).get('/api/v1/audit-logs/meta'),
      request(app).get('/api/v1/audit-logs/export'),
      request(app).get('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001'),
      request(app).post('/api/v1/audit-logs').send({ action: 'FAKE' }),
      request(app).delete('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001'),
    ]);

    expect(listRes.status).toBe(401);
    expect(metaRes.status).toBe(401);
    expect(exportRes.status).toBe(401);
    expect(detailRes.status).toBe(401);
    expect(postRes.status).toBe(401);
    expect(deleteRes.status).toBe(401);
  });

  it('allows Admin paginated, searchable, filterable read-only access without recursive AUDIT_LOG_ACCESSED loops', async () => {
    const page1Res = await request(app)
      .get('/api/v1/audit-logs?page=1&limit=10&source=page')
      .set('Authorization', 'Bearer token-admin');

    expect(page1Res.status).toBe(200);
    expect(page1Res.body.logs).toHaveLength(10);
    expect(page1Res.body.pagination).toEqual({
      page: 1,
      limit: 10,
      total: 18,
      totalPages: 2,
    });
    expect(page1Res.body.summary).toEqual({
      total: 18,
      successCount: 15,
      blockedCount: 2,
      warningCount: 1,
    });

    // Exactly one AUDIT_LOG_ACCESSED should have been written after initial page=1 unfiltered load
    const accessEventsAfterFirst = mockState.auditLogs.filter(
      (a) => a.action === 'AUDIT_LOG_ACCESSED',
    );
    expect(accessEventsAfterFirst).toHaveLength(1);

    // Pagination (page=2), filtering, and dashboard timeline polling must NOT create additional AUDIT_LOG_ACCESSED rows
    const [page2Res, dashRes, searchIpRes] = await Promise.all([
      request(app)
        .get('/api/v1/audit-logs?page=2&limit=10&source=page')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get('/api/v1/audit-logs?page=1&limit=5&source=dashboard')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get('/api/v1/audit-logs?search=198.51.100.42')
        .set('Authorization', 'Bearer token-admin'),
    ]);

    expect(page2Res.status).toBe(200);
    expect(page2Res.body.logs).toHaveLength(9); // 18 seeded + 1 AUDIT_LOG_ACCESSED = 19 total -> 9 on page 2
    expect(dashRes.status).toBe(200);
    expect(dashRes.body.logs).toHaveLength(5);
    expect(searchIpRes.status).toBe(200);
    expect(searchIpRes.body.logs).toHaveLength(1);
    expect(searchIpRes.body.logs[0].action).toBe('INCIDENT_STATUS_UPDATED');

    expect(
      mockState.auditLogs.filter((a) => a.action === 'AUDIT_LOG_ACCESSED'),
    ).toHaveLength(1);
  });

  it('supports filtering by category, actor, resourceType, outcome, and date range, and validates invalid bounds', async () => {
    const today = daysAgoIso(0).slice(0, 10);

    const [catRes, actorRes, resTypeRes, failureRes, dateRes, badDateRes] = await Promise.all([
      request(app)
        .get('/api/v1/audit-logs?category=Incidents')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get(`/api/v1/audit-logs?actor=${EMPLOYEE_ID}`)
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get('/api/v1/audit-logs?resourceType=vulnerabilities')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get('/api/v1/audit-logs?outcome=Failure')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get(`/api/v1/audit-logs?startDate=${today}&endDate=${today}`)
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .get('/api/v1/audit-logs?startDate=2026-12-10&endDate=2026-12-01')
        .set('Authorization', 'Bearer token-admin'),
    ]);

    expect(catRes.status).toBe(200);
    expect(catRes.body.logs.every((l: { category: string }) => l.category === 'Incidents')).toBe(true);
    expect(catRes.body.logs).toHaveLength(1);

    expect(actorRes.status).toBe(200);
    expect(actorRes.body.logs.every((l: { actorId: string }) => l.actorId === EMPLOYEE_ID)).toBe(true);
    expect(actorRes.body.logs).toHaveLength(2);

    expect(resTypeRes.status).toBe(200);
    expect(resTypeRes.body.logs).toHaveLength(2);

    expect(failureRes.status).toBe(200);
    expect(failureRes.body.logs).toHaveLength(3); // 2 Blocked + 1 Warning

    expect(dateRes.status).toBe(200);
    expect(dateRes.body.logs).toHaveLength(4); // i = 1..4 are today, i = 5..18 are 12 days ago

    expect(badDateRes.status).toBe(400);
    expect(badDateRes.body.error.code).toBe('INVALID_DATE_RANGE');

    const metaRes = await request(app)
      .get('/api/v1/audit-logs/meta')
      .set('Authorization', 'Bearer token-admin');
    expect(metaRes.status).toBe(200);
    expect(metaRes.body.categories).toContain('Incidents');
    expect(metaRes.body.resourceTypes).toContain('audit-logs');
  });

  it('allows Admin single-record inspection and formula-safe CSV export logged to audit_logs', async () => {
    const detailRes = await request(app)
      .get('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')
      .set('Authorization', 'Bearer token-admin');

    expect(detailRes.status).toBe(200);
    expect(detailRes.body.log.action).toBe('INCIDENT_STATUS_UPDATED');

    const exportRes = await request(app)
      .get('/api/v1/audit-logs/export?resourceType=vulnerabilities')
      .set('Authorization', 'Bearer token-admin');

    expect(exportRes.status).toBe(200);
    expect(exportRes.body.exportedCount).toBe(2);
    expect(exportRes.body.filename).toMatch(/^cyberguard-audit-logs-\d{4}-\d{2}-\d{2}\.csv$/);
    // Formula neutralization: leading '=' in detail cell must be prefixed with single quote
    expect(exportRes.body.csv).toContain("\"'=cmd");
    expect(
      mockState.auditLogs.some(
        (a) => a.action === 'AUDIT_LOG_EXPORTED' && a.actor_id === ADMIN_ID,
      ),
    ).toBe(true);
  });

  it('denies Security Analyst and Employee from reading or exporting audit logs and records blocked attempts', async () => {
    const [analystList, analystExport, employeeList, employeeDetail] = await Promise.all([
      request(app).get('/api/v1/audit-logs').set('Authorization', 'Bearer token-analyst'),
      request(app).get('/api/v1/audit-logs/export').set('Authorization', 'Bearer token-analyst'),
      request(app).get('/api/v1/audit-logs').set('Authorization', 'Bearer token-employee'),
      request(app)
        .get('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')
        .set('Authorization', 'Bearer token-employee'),
    ]);

    expect(analystList.status).toBe(403);
    expect(analystList.body.error.code).toBe('FORBIDDEN');
    expect(analystExport.status).toBe(403);
    expect(employeeList.status).toBe(403);
    expect(employeeDetail.status).toBe(403);

    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'AUDIT_LOG_ACCESS_BLOCKED' &&
          a.actor_id === ANALYST_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'AUDIT_LOG_EXPORT_BLOCKED' &&
          a.actor_id === ANALYST_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'AUDIT_LOG_ACCESS_BLOCKED' &&
          a.actor_id === EMPLOYEE_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);
  });

  it('strictly blocks client POST, PUT, PATCH, and DELETE mutations on audit logs to enforce immutability', async () => {
    const initialIds = new Set(mockState.auditLogs.map((l) => l.id));

    const [postAdmin, putAdmin, patchAdmin, deleteAdmin, postAnalyst] = await Promise.all([
      request(app)
        .post('/api/v1/audit-logs')
        .set('Authorization', 'Bearer token-admin')
        .send({ action: 'FORGED_EVENT' }),
      request(app)
        .put('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')
        .set('Authorization', 'Bearer token-admin')
        .send({ outcome: 'Success' }),
      request(app)
        .patch('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')
        .set('Authorization', 'Bearer token-admin')
        .send({ detail: 'tampered' }),
      request(app)
        .delete('/api/v1/audit-logs/aaaaaaaa-aaaa-4aaa-8aaa-000000000001')
        .set('Authorization', 'Bearer token-admin'),
      request(app)
        .post('/api/v1/audit-logs')
        .set('Authorization', 'Bearer token-analyst')
        .send({ action: 'FORGED_EVENT' }),
    ]);

    expect(postAdmin.status).toBe(405);
    expect(postAdmin.body.error.code).toBe('AUDIT_LOGS_IMMUTABLE');
    expect(putAdmin.status).toBe(405);
    expect(patchAdmin.status).toBe(405);
    expect(deleteAdmin.status).toBe(405);
    expect(postAnalyst.status).toBe(403);
    expect(postAnalyst.body.error.code).toBe('FORBIDDEN');

    // Original record remained untouched and every blocked mutation was audited
    const originalRecord = mockState.auditLogs.find(
      (l) => l.id === 'aaaaaaaa-aaaa-4aaa-8aaa-000000000001',
    );
    expect(originalRecord?.detail).toBe('Escalated INC-401 to Contained');
    expect(initialIds.has('aaaaaaaa-aaaa-4aaa-8aaa-000000000001')).toBe(true);
    expect(
      mockState.auditLogs.filter((l) => l.action === 'AUDIT_LOG_MUTATION_BLOCKED').length,
    ).toBe(5);
  });
});
