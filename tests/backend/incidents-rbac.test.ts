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

interface MockComment {
  id: string;
  incident_id: string;
  author_id: string;
  body: string;
  is_internal: boolean;
  created_at: string;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';
const OTHER_EMPLOYEE_ID = '44444444-4444-4444-8444-444444444444';

const CORP_ASSET_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const PROD_ASSET_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

const INC_1_ID = '10000000-0000-4000-8000-000000000001';
const INC_2_ID = '10000000-0000-4000-8000-000000000002';
const INC_3_ID = '10000000-0000-4000-8000-000000000003';

const mockState = {
  profiles: new Map<string, MockProfile>(),
  assets: new Map<string, MockAsset>(),
  incidents: new Map<string, MockIncident>(),
  comments: [] as MockComment[],
  auditLogs: [] as Record<string, unknown>[],
  tokenUserMap: new Map<string, { id: string; email: string }>([
    ['token-admin', { id: ADMIN_ID, email: 'admin@cyberguard.io' }],
    ['token-analyst', { id: ANALYST_ID, email: 'analyst@cyberguard.io' }],
    ['token-employee', { id: EMPLOYEE_ID, email: 'employee@cyberguard.io' }],
    ['token-other-employee', { id: OTHER_EMPLOYEE_ID, email: 'other@cyberguard.io' }],
  ]),
  nextIdCounter: 10,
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
      OTHER_EMPLOYEE_ID,
      {
        id: OTHER_EMPLOYEE_ID,
        email: 'other@cyberguard.io',
        full_name: 'Hannah Brooks',
        role: 'Employee',
        department: 'Engineering',
        status: 'Active',
        mfa_enabled: true,
        last_active_at: '2026-12-03T08:00:00.000Z',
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
    [
      PROD_ASSET_ID,
      {
        id: PROD_ASSET_ID,
        hostname: 'sso-gateway-eu-01.prod',
        environment: 'Production',
        criticality: 'Critical',
      },
    ],
  ]);

  mockState.incidents = new Map<string, MockIncident>([
    [
      INC_1_ID,
      {
        id: INC_1_ID,
        incident_code: 'INC-4821',
        title: 'Suspicious OAuth Token Replay on SSO Gateway',
        severity: 'Critical',
        status: 'Investigating',
        vector: 'Identity & Access',
        mitre_tactic: 'TA0006 · Credential Access',
        source_ip: '185.220.101.44',
        summary: 'Repeated refresh token exchanges detected from anomalous ASN.',
        evidence_path: null,
        asset_id: PROD_ASSET_ID,
        reporter_id: ANALYST_ID,
        assignee_id: ANALYST_ID,
        sla_due_at: '2026-12-03T12:00:00.000Z',
        resolved_at: null,
        created_at: '2026-12-03T06:42:00.000Z',
        updated_at: '2026-12-03T06:42:00.000Z',
      },
    ],
    [
      INC_2_ID,
      {
        id: INC_2_ID,
        incident_code: 'INC-4819',
        title: 'Spear-Phishing Campaign Targeting Finance Payroll',
        severity: 'High',
        status: 'Open',
        vector: 'Email & Phishing',
        mitre_tactic: 'TA0001 · Initial Access',
        source_ip: '91.199.212.52',
        summary: 'Finance staff received lookalike invoice PDF links.',
        evidence_path: null,
        asset_id: CORP_ASSET_ID,
        reporter_id: EMPLOYEE_ID,
        assignee_id: ANALYST_ID,
        sla_due_at: '2026-12-03T14:00:00.000Z',
        resolved_at: null,
        created_at: '2026-12-03T03:54:00.000Z',
        updated_at: '2026-12-03T03:54:00.000Z',
      },
    ],
    [
      INC_3_ID,
      {
        id: INC_3_ID,
        incident_code: 'INC-4818',
        title: 'Suspicious USB Mount on Engineering Laptop',
        severity: 'Low',
        status: 'Open',
        vector: 'Endpoint & Host',
        mitre_tactic: 'TA0001 · Initial Access',
        source_ip: '10.14.90.4',
        summary: 'Unrecognized hardware device blocked by endpoint policy.',
        evidence_path: null,
        asset_id: CORP_ASSET_ID,
        reporter_id: OTHER_EMPLOYEE_ID,
        assignee_id: null,
        sla_due_at: '2026-12-05T10:00:00.000Z',
        resolved_at: null,
        created_at: '2026-12-02T18:00:00.000Z',
        updated_at: '2026-12-02T18:00:00.000Z',
      },
    ],
  ]);

  mockState.comments = [
    {
      id: 'c0000000-0000-4000-8000-000000000001',
      incident_id: INC_2_ID,
      author_id: EMPLOYEE_ID,
      body: 'Forwarded original .eml attachment to SOC mailbox.',
      is_internal: false,
      created_at: '2026-12-03T04:05:00.000Z',
    },
    {
      id: 'c0000000-0000-4000-8000-000000000002',
      incident_id: INC_2_ID,
      author_id: ANALYST_ID,
      body: 'Internal IOC note: C2 registrar matches known APT phishing cluster.',
      is_internal: true,
      created_at: '2026-12-03T04:15:00.000Z',
    },
  ];
  mockState.auditLogs = [];
  mockState.nextIdCounter = 10;
}

function makeUuid(seq: number): string {
  return `99999999-9999-4999-8999-${String(seq).padStart(12, '0')}`;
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
  const viewerRole = viewerProfile?.role ?? 'Admin';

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
    let sortField = 'full_name';
    let sortAsc = true;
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
      ilike: (col: string, pattern: string) => {
        const needle = pattern.replace(/%/g, '').toLowerCase();
        filters.push((p) =>
          String((p as unknown as Record<string, unknown>)[col] ?? '')
            .toLowerCase()
            .includes(needle),
        );
        return queryObj;
      },
      order: (col: string, opts?: { ascending?: boolean }) => {
        sortField = col;
        sortAsc = opts?.ascending !== false;
        return queryObj;
      },
      limit: () => queryObj,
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
        ).sort((a, b) => {
          const av = String(a[sortField] ?? '');
          const bv = String(b[sortField] ?? '');
          return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
        });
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
      ilike: (col: string, pattern: string) => {
        const needle = pattern.replace(/%/g, '').toLowerCase();
        filters.push((a) =>
          String((a as unknown as Record<string, unknown>)[col] ?? '')
            .toLowerCase()
            .includes(needle),
        );
        return queryObj;
      },
      order: () => queryObj,
      limit: () => queryObj,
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
        let base = Array.from(mockState.assets.values());
        if (isRlsScoped && viewerRole === 'Employee') {
          base = []; // Simulate 004_security_hardening assets_select_admin_analyst
        }
        const matched = applyRowFilters(
          base as unknown as Record<string, unknown>[],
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
    const filters: Array<(c: MockComment) => boolean> = [];
    const getVisibleComments = () => {
      let rows = [...mockState.comments];
      if (isRlsScoped && viewerRole === 'Employee') {
        rows = rows.filter((c) => {
          const parent = mockState.incidents.get(c.incident_id);
          return !c.is_internal && parent?.reporter_id === viewerId;
        });
      }
      return rows;
    };

    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((c) => (c as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      in: (col: string, vals: unknown[]) => {
        filters.push((c) => vals.includes((c as unknown as Record<string, unknown>)[col]));
        return queryObj;
      },
      order: () => queryObj,
      then: (resolve: (val: { data: MockComment[]; error: null }) => void) => {
        const matched = applyRowFilters(
          getVisibleComments() as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockComment[], error: null });
      },
    };

    return {
      select: () => queryObj,
      insert: (payload: Record<string, unknown>) => ({
        select: () => ({
          single: async () => {
            if (isRlsScoped && viewerRole === 'Employee') {
              const parent = mockState.incidents.get(String(payload.incident_id));
              if (
                payload.author_id !== viewerId ||
                Boolean(payload.is_internal) ||
                parent?.reporter_id !== viewerId
              ) {
                return { data: null, error: { message: 'RLS policy violation' } };
              }
            }
            mockState.nextIdCounter += 1;
            const created: MockComment = {
              id: makeUuid(mockState.nextIdCounter),
              incident_id: String(payload.incident_id),
              author_id: String(payload.author_id),
              body: String(payload.body),
              is_internal: Boolean(payload.is_internal),
              created_at: new Date().toISOString(),
            };
            mockState.comments.push(created);
            return { data: created, error: null };
          },
        }),
      }),
    };
  }

  if (table === 'incidents') {
    const filters: Array<(inc: MockIncident) => boolean> = [];
    let sortCol = 'created_at';
    let sortAsc = false;
    let limitNum: number | null = null;

    const getVisibleIncidents = () => {
      const all = Array.from(mockState.incidents.values());
      if (isRlsScoped && viewerRole === 'Employee') {
        return all.filter((inc) => inc.reporter_id === viewerId);
      }
      return all;
    };

    const getMatched = () => {
      const matched = applyRowFilters(
        getVisibleIncidents() as unknown as Record<string, unknown>[],
        filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
      );
      matched.sort((a, b) => {
        const av = String(a[sortCol] ?? '');
        const bv = String(b[sortCol] ?? '');
        return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      return limitNum !== null ? matched.slice(0, limitNum) : matched;
    };

    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((inc) => (inc as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      or: (expr: string) => {
        const parts = expr.split(/,(?=[a-z_]+\.)/i);
        filters.push((inc) =>
          parts.some((part) => {
            const ilikeMatch = /^([a-z_]+)\.ilike\.%(.+)%$/i.exec(part.trim());
            if (ilikeMatch) {
              const [, col, needle] = ilikeMatch;
              return String((inc as unknown as Record<string, unknown>)[col] ?? '')
                .toLowerCase()
                .includes(needle.toLowerCase());
            }
            const inMatch = /^([a-z_]+)\.in\.\(([^)]+)\)$/i.exec(part.trim());
            if (inMatch) {
              const [, col, list] = inMatch;
              const vals = list.split(',').map((v) => v.trim());
              return vals.includes(String((inc as unknown as Record<string, unknown>)[col] ?? ''));
            }
            return false;
          }),
        );
        return queryObj;
      },
      order: (col: string, opts?: { ascending?: boolean }) => {
        sortCol = col;
        sortAsc = opts?.ascending !== false;
        return queryObj;
      },
      limit: (n: number) => {
        limitNum = n;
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
      insert: (payload: Record<string, unknown>) => ({
        select: () => ({
          single: async () => {
            if (isRlsScoped && viewerRole === 'Employee') {
              if (
                payload.reporter_id !== viewerId ||
                payload.status !== 'Open' ||
                payload.assignee_id !== null ||
                payload.resolved_at !== null
              ) {
                return { data: null, error: { message: 'RLS policy violation on incidents insert' } };
              }
            }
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
      update: (updates: Record<string, unknown>) => ({
        eq: (_col: string, id: string) => ({
          select: () => ({
            single: async () => {
              if (isRlsScoped && viewerRole === 'Employee') {
                return { data: null, error: { message: 'RLS policy violation on incidents update' } };
              }
              const existing = mockState.incidents.get(id);
              if (!existing) return { data: null, error: { message: 'Not found' } };
              const updated: MockIncident = {
                ...existing,
                ...(updates as Partial<MockIncident>),
                updated_at: new Date().toISOString(),
              };
              mockState.incidents.set(id, updated);
              return { data: updated, error: null };
            },
          }),
        }),
      }),
      delete: () => ({
        eq: async (_col: string, id: string) => {
          if (isRlsScoped && viewerRole !== 'Admin') {
            return { error: { message: 'RLS policy violation on incidents delete' } };
          }
          mockState.incidents.delete(id);
          mockState.comments = mockState.comments.filter((c) => c.incident_id !== id);
          return { error: null };
        },
      }),
    };
  }

  throw new Error(`Unexpected mock table: ${table}`);
}

const mockSupabaseAdmin = {
  auth: {
    getUser: vi.fn(async (token: string) => {
      const user = mockState.tokenUserMap.get(token);
      if (!user) {
        return { data: { user: null }, error: { message: 'Invalid JWT' } };
      }
      return { data: { user }, error: null };
    }),
  },
  from: vi.fn((table: string) => buildTableClient(table, null)),
};

function mockCreateSupabaseUserClient(token: string) {
  const user = mockState.tokenUserMap.get(token);
  if (!user) return null;
  return {
    from: (table: string) => buildTableClient(table, user.id),
    rpc: async (fnName: string) => {
      if (fnName === 'list_employee_reportable_assets') {
        const corp = Array.from(mockState.assets.values())
          .filter((a) => a.environment === 'Corporate')
          .map((a) => ({ id: a.id, hostname: a.hostname }));
        return { data: corp, error: null };
      }
      return { data: null, error: { message: 'Unknown RPC' } };
    },
  };
}

vi.mock('../../server/config/supabase.ts', () => ({
  supabaseAdmin: mockSupabaseAdmin,
  createSupabaseAnonClient: () => null,
  createSupabaseUserClient: mockCreateSupabaseUserClient,
  pgPool: null,
  checkDatabaseHealth: async () => ({ status: 'unconfigured' }),
  checkSupabaseAuthHealth: async () => ({ status: 'unconfigured' }),
  isSupabaseNetworkError: () => false,
}));

describe('CyberGuard Phase 3: Incidents & Comments RBAC/RLS API Tests', () => {
  let app: Express;

  beforeAll(async () => {
    const { createServer } = await import('../../server.ts');
    app = await createServer();
  });

  beforeEach(() => {
    resetMockState();
  });

  it('rejects unauthenticated access to all incident endpoints with 401', async () => {
    const listRes = await request(app).get('/api/v1/incidents');
    const detailRes = await request(app).get(`/api/v1/incidents/${INC_1_ID}`);
    const createRes = await request(app).post('/api/v1/incidents').send({});
    const patchRes = await request(app).patch(`/api/v1/incidents/${INC_1_ID}`).send({});
    const delRes = await request(app).delete(`/api/v1/incidents/${INC_1_ID}`);
    const commentsRes = await request(app).get(`/api/v1/incidents/${INC_1_ID}/comments`);

    expect(listRes.status).toBe(401);
    expect(detailRes.status).toBe(401);
    expect(createRes.status).toBe(401);
    expect(patchRes.status).toBe(401);
    expect(delRes.status).toBe(401);
    expect(commentsRes.status).toBe(401);
  });

  it('enforces RLS isolation: Employees only list own incidents, Analysts/Admins list all', async () => {
    const empRes = await request(app)
      .get('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee');

    expect(empRes.status).toBe(200);
    expect(empRes.body.incidents).toHaveLength(1);
    expect(empRes.body.incidents[0].id).toBe(INC_2_ID);
    expect(empRes.body.summary.total).toBe(1);

    const analystRes = await request(app)
      .get('/api/v1/incidents')
      .set('Authorization', 'Bearer token-analyst');

    expect(analystRes.status).toBe(200);
    expect(analystRes.body.incidents).toHaveLength(3);

    const adminRes = await request(app)
      .get('/api/v1/incidents')
      .set('Authorization', 'Bearer token-admin');

    expect(adminRes.status).toBe(200);
    expect(adminRes.body.incidents).toHaveLength(3);
  });

  it('blocks Employees from viewing another user incident and hides internal assets/analysts in /meta', async () => {
    const crossRes = await request(app)
      .get(`/api/v1/incidents/${INC_1_ID}`)
      .set('Authorization', 'Bearer token-employee');

    expect(crossRes.status).toBe(403);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_ACCESS_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    const empMeta = await request(app)
      .get('/api/v1/incidents/meta')
      .set('Authorization', 'Bearer token-employee');

    expect(empMeta.status).toBe(200);
    expect(empMeta.body.assignableAnalysts).toEqual([]);
    expect(empMeta.body.reportableAssets).toEqual([
      { id: CORP_ASSET_ID, hostname: 'mail-relay-02.corp' },
    ]);

    const analystMeta = await request(app)
      .get('/api/v1/incidents/meta')
      .set('Authorization', 'Bearer token-analyst');

    expect(analystMeta.status).toBe(200);
    expect(analystMeta.body.reportableAssets).toHaveLength(2);
    expect(analystMeta.body.assignableAnalysts.length).toBeGreaterThanOrEqual(2);
  });

  it('supports filtering, searching, sorting by severity, and pagination', async () => {
    const filterRes = await request(app)
      .get('/api/v1/incidents?severity=Critical&status=Investigating&search=OAuth')
      .set('Authorization', 'Bearer token-admin');

    expect(filterRes.status).toBe(200);
    expect(filterRes.body.incidents).toHaveLength(1);
    expect(filterRes.body.incidents[0].incidentCode).toBe('INC-4821');

    const sortRes = await request(app)
      .get('/api/v1/incidents?sortBy=severity&sortOrder=desc&page=1&limit=2')
      .set('Authorization', 'Bearer token-analyst');

    expect(sortRes.status).toBe(200);
    expect(sortRes.body.incidents).toHaveLength(2);
    expect(sortRes.body.incidents[0].severity).toBe('Critical');
    expect(sortRes.body.incidents[1].severity).toBe('High');
    expect(sortRes.body.pagination).toEqual({
      page: 1,
      limit: 2,
      total: 3,
      totalPages: 2,
    });
  });

  it('validates Zod payloads and enforces Employee Open/unassigned creation restrictions', async () => {
    const invalidRes = await request(app)
      .post('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Hi',
        severity: 'Extreme',
        vector: 'Phishing',
        summary: 'Bad',
      });

    expect(invalidRes.status).toBe(400);
    expect(invalidRes.body.error.code).toBe('VALIDATION_ERROR');

    // Employee trying to bypass Open/unassigned rule
    const escalationRes = await request(app)
      .post('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Escalation attempt',
        severity: 'High',
        vector: 'Email & Phishing',
        summary: 'Trying to pre-mark incident as Contained.',
        status: 'Contained',
        assigneeId: ANALYST_ID,
      });

    expect(escalationRes.status).toBe(403);
    expect(escalationRes.body.error.code).toBe('INCIDENT_PRIVILEGE_FORBIDDEN');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_PRIVILEGE_ESCALATION_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    // Employee trying to reference Production asset
    const prodAssetRes = await request(app)
      .post('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Corporate phishing email reported',
        severity: 'Medium',
        vector: 'Email & Phishing',
        assetId: PROD_ASSET_ID,
        summary: 'Received suspicious payroll attachment this morning.',
      });

    expect(prodAssetRes.status).toBe(403);
    expect(prodAssetRes.body.error.code).toBe('ASSET_ACCESS_FORBIDDEN');

    // Valid Employee incident creation
    const createRes = await request(app)
      .post('/api/v1/incidents')
      .set('Authorization', 'Bearer token-employee')
      .send({
        title: 'Suspicious invoice email from external domain',
        severity: 'High',
        vector: 'Email & Phishing',
        assetId: CORP_ASSET_ID,
        summary: 'External sender spoofed finance director display name.',
      });

    expect(createRes.status).toBe(201);
    expect(createRes.body.incident.status).toBe('Open');
    expect(createRes.body.incident.assignee).toBe('Unassigned');
    expect(createRes.body.incident.reporterId).toBe(EMPLOYEE_ID);
    expect(
      mockState.auditLogs.some((l) => l.action === 'INCIDENT_CREATED' && l.outcome === 'Success'),
    ).toBe(true);
  });

  it('permits Analysts and Admins to update/triage incidents while blocking Employees', async () => {
    const empPatch = await request(app)
      .patch(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-employee')
      .send({ status: 'Resolved' });

    expect(empPatch.status).toBe(403);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_UPDATE_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    const analystPatch = await request(app)
      .patch(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-analyst')
      .send({ status: 'Resolved', assigneeId: ADMIN_ID });

    expect(analystPatch.status).toBe(200);
    expect(analystPatch.body.incident.status).toBe('Resolved');
    expect(analystPatch.body.incident.resolvedAt).toBeTruthy();
    expect(analystPatch.body.incident.assignee).toBe('Sophia Alvarez');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_STATUS_CHANGED' && l.outcome === 'Success',
      ),
    ).toBe(true);
  });

  it('restricts DELETE /api/v1/incidents/:id strictly to Admin', async () => {
    const empDel = await request(app)
      .delete(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-employee');
    expect(empDel.status).toBe(403);

    const analystDel = await request(app)
      .delete(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-analyst');
    expect(analystDel.status).toBe(403);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_DELETE_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    const adminDel = await request(app)
      .delete(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-admin');
    expect(adminDel.status).toBe(200);
    expect(mockState.incidents.has(INC_2_ID)).toBe(false);
    expect(
      mockState.auditLogs.some((l) => l.action === 'INCIDENT_DELETED' && l.outcome === 'Success'),
    ).toBe(true);
  });

  it('filters internal comments from Employees and blocks Employee internal note creation', async () => {
    // Employee GET own incident hides internal SOC comment
    const empDetail = await request(app)
      .get(`/api/v1/incidents/${INC_2_ID}`)
      .set('Authorization', 'Bearer token-employee');

    expect(empDetail.status).toBe(200);
    expect(empDetail.body.comments).toHaveLength(1);
    expect(empDetail.body.comments[0].isInternal).toBe(false);

    // Analyst GET sees both public and internal comments
    const analystComments = await request(app)
      .get(`/api/v1/incidents/${INC_2_ID}/comments`)
      .set('Authorization', 'Bearer token-analyst');

    expect(analystComments.status).toBe(200);
    expect(analystComments.body.comments).toHaveLength(2);
    expect(analystComments.body.comments.some((c: { isInternal: boolean }) => c.isInternal)).toBe(
      true,
    );

    // Employee blocked from posting internal note
    const empInternalPost = await request(app)
      .post(`/api/v1/incidents/${INC_2_ID}/comments`)
      .set('Authorization', 'Bearer token-employee')
      .send({ body: 'Attempt internal flag', isInternal: true });

    expect(empInternalPost.status).toBe(403);
    expect(empInternalPost.body.error.code).toBe('INTERNAL_COMMENT_FORBIDDEN');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INTERNAL_COMMENT_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    // Employee blocked from commenting on another user's incident
    const crossComment = await request(app)
      .post(`/api/v1/incidents/${INC_3_ID}/comments`)
      .set('Authorization', 'Bearer token-employee')
      .send({ body: 'Cross user probe' });
    expect(crossComment.status).toBe(403);

    // Analyst posts internal comment & Employee posts public comment
    const analystPost = await request(app)
      .post(`/api/v1/incidents/${INC_2_ID}/comments`)
      .set('Authorization', 'Bearer token-analyst')
      .send({ body: 'Blocked sender domain on mail relay.', isInternal: true });
    expect(analystPost.status).toBe(201);
    expect(analystPost.body.comment.isInternal).toBe(true);

    const empPublicPost = await request(app)
      .post(`/api/v1/incidents/${INC_2_ID}/comments`)
      .set('Authorization', 'Bearer token-employee')
      .send({ body: 'Confirmed no credentials were entered.', isInternal: false });
    expect(empPublicPost.status).toBe(201);
    expect(empPublicPost.body.comment.isInternal).toBe(false);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'INCIDENT_COMMENT_ADDED' && l.outcome === 'Success',
      ),
    ).toBe(true);
  });
});
