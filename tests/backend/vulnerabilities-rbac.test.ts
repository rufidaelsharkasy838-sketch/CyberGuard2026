import request from 'supertest';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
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
  asset_type: string;
  owner_team: string;
  criticality: string;
  ip_address: string | null;
}

interface MockVulnerability {
  id: string;
  cve: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  cvss: number;
  status: 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';
  affected_package: string;
  owner_team: string;
  recommendation: string;
  source: 'NVD' | 'OSV' | 'Scanner' | 'Manual';
  discovered_at: string;
  due_date: string;
  created_at: string;
  updated_at: string;
}

interface MockAssetVuln {
  id: string;
  asset_id: string;
  vulnerability_id: string;
  patch_status: 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';
  detected_at: string;
  patched_at: string | null;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';

const ASSET_1_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const ASSET_2_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const ASSET_3_ID = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

const VULN_1_ID = '50000000-0000-4000-8000-000000000001';
const VULN_2_ID = '50000000-0000-4000-8000-000000000002';
const VULN_3_ID = '50000000-0000-4000-8000-000000000003';

const mockState = {
  profiles: new Map<string, MockProfile>(),
  assets: new Map<string, MockAsset>(),
  vulnerabilities: new Map<string, MockVulnerability>(),
  assetVulnerabilities: [] as MockAssetVuln[],
  auditLogs: [] as Record<string, unknown>[],
  tokenUserMap: new Map<string, { id: string; email: string }>([
    ['token-admin', { id: ADMIN_ID, email: 'admin@cyberguard.io' }],
    ['token-analyst', { id: ANALYST_ID, email: 'analyst@cyberguard.io' }],
    ['token-employee', { id: EMPLOYEE_ID, email: 'employee@cyberguard.io' }],
  ]),
  nextIdCounter: 20,
};

function makeUuid(seq: number): string {
  return `88888888-8888-4888-8888-${String(seq).padStart(12, '0')}`;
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
  ]);

  mockState.assets = new Map<string, MockAsset>([
    [
      ASSET_1_ID,
      {
        id: ASSET_1_ID,
        hostname: 'sso-gateway-eu-01.prod',
        environment: 'Production',
        asset_type: 'Gateway',
        owner_team: 'Identity Infrastructure',
        criticality: 'Critical',
        ip_address: '10.24.1.10',
      },
    ],
    [
      ASSET_2_ID,
      {
        id: ASSET_2_ID,
        hostname: 'pg-primary-eu-01.prod',
        environment: 'Production',
        asset_type: 'Database',
        owner_team: 'Data Engineering',
        criticality: 'Critical',
        ip_address: '10.40.2.8',
      },
    ],
    [
      ASSET_3_ID,
      {
        id: ASSET_3_ID,
        hostname: 'k8s-stg-worker-07',
        environment: 'Staging',
        asset_type: 'Container Cluster',
        owner_team: 'Kubernetes Ops',
        criticality: 'Medium',
        ip_address: '10.104.9.211',
      },
    ],
  ]);

  mockState.vulnerabilities = new Map<string, MockVulnerability>([
    [
      VULN_1_ID,
      {
        id: VULN_1_ID,
        cve: 'CVE-2026-21488',
        title: 'OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read',
        severity: 'Critical',
        cvss: 9.8,
        status: 'In Remediation',
        affected_package: 'openssl 3.2.1 -> 3.2.4',
        owner_team: 'Platform Infrastructure',
        recommendation: 'Upgrade OpenSSL to 3.2.4 across ingress gateways.',
        source: 'NVD',
        discovered_at: '2026-12-02T10:00:00.000Z',
        due_date: '2026-12-04T10:00:00.000Z',
        created_at: '2026-12-02T10:00:00.000Z',
        updated_at: '2026-12-02T10:00:00.000Z',
      },
    ],
    [
      VULN_2_ID,
      {
        id: VULN_2_ID,
        cve: 'CVE-2026-18410',
        title: 'Nginx HTTP/2 Stream Reset Resource Exhaustion',
        severity: 'High',
        cvss: 8.2,
        status: 'Unpatched',
        affected_package: 'nginx-ingress 1.11.0',
        owner_team: 'Edge Networking',
        recommendation: 'Cap max concurrent streams and deploy ingress 1.11.3.',
        source: 'OSV',
        discovered_at: '2026-11-29T10:00:00.000Z',
        due_date: '2026-12-08T10:00:00.000Z',
        created_at: '2026-11-29T10:00:00.000Z',
        updated_at: '2026-11-29T10:00:00.000Z',
      },
    ],
    [
      VULN_3_ID,
      {
        id: VULN_3_ID,
        cve: 'CVE-2026-16031',
        title: 'Containerd Shim Directory Traversal on Image Unpack',
        severity: 'Medium',
        cvss: 6.4,
        status: 'Patched',
        affected_package: 'containerd 1.7.21',
        owner_team: 'Kubernetes Ops',
        recommendation: 'Rotate worker node AMIs with patched containerd runtime.',
        source: 'Scanner',
        discovered_at: '2026-11-22T10:00:00.000Z',
        due_date: '2026-12-01T10:00:00.000Z',
        created_at: '2026-11-22T10:00:00.000Z',
        updated_at: '2026-11-22T10:00:00.000Z',
      },
    ],
  ]);

  mockState.assetVulnerabilities = [
    {
      id: 'av-1',
      asset_id: ASSET_1_ID,
      vulnerability_id: VULN_1_ID,
      patch_status: 'In Remediation',
      detected_at: '2026-12-02T10:05:00.000Z',
      patched_at: null,
    },
    {
      id: 'av-2',
      asset_id: ASSET_2_ID,
      vulnerability_id: VULN_2_ID,
      patch_status: 'Unpatched',
      detected_at: '2026-11-29T10:05:00.000Z',
      patched_at: null,
    },
    {
      id: 'av-3',
      asset_id: ASSET_3_ID,
      vulnerability_id: VULN_3_ID,
      patch_status: 'Patched',
      detected_at: '2026-11-22T10:05:00.000Z',
      patched_at: '2026-11-25T10:05:00.000Z',
    },
  ];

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
        );
        resolve({ data: matched as unknown as MockProfile[], error: null });
      },
    };
    return { select: () => queryObj };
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
      then: (resolve: (val: { data: MockAsset[]; error: null }) => void) => {
        let base = Array.from(mockState.assets.values());
        if (isRlsScoped && viewerRole === 'Employee') {
          base = [];
        }
        const matched = applyRowFilters(
          base as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockAsset[], error: null });
      },
    };
    return { select: () => queryObj };
  }

  if (table === 'asset_vulnerabilities') {
    const filters: Array<(l: MockAssetVuln) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((l) => (l as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      in: (col: string, vals: unknown[]) => {
        filters.push((l) => vals.includes((l as unknown as Record<string, unknown>)[col]));
        return queryObj;
      },
      limit: () => queryObj,
      single: async () => {
        let base = [...mockState.assetVulnerabilities];
        if (isRlsScoped && viewerRole === 'Employee') base = [];
        const matched = applyRowFilters(
          base as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        return matched.length > 0
          ? { data: matched[0], error: null }
          : { data: null, error: { message: 'Not found' } };
      },
      then: (resolve: (val: { data: MockAssetVuln[]; error: null }) => void) => {
        let base = [...mockState.assetVulnerabilities];
        if (isRlsScoped && viewerRole === 'Employee') base = [];
        const matched = applyRowFilters(
          base as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockAssetVuln[], error: null });
      },
    };

    return {
      select: () => queryObj,
      insert: async (payload: Record<string, unknown> | Array<Record<string, unknown>>) => {
        if (isRlsScoped && viewerRole === 'Employee') {
          return { error: { message: 'RLS policy violation on asset_vulnerabilities insert' } };
        }
        const items = Array.isArray(payload) ? payload : [payload];
        for (const item of items) {
          mockState.nextIdCounter += 1;
          mockState.assetVulnerabilities.push({
            id: makeUuid(mockState.nextIdCounter),
            asset_id: String(item.asset_id),
            vulnerability_id: String(item.vulnerability_id),
            patch_status: (item.patch_status as MockAssetVuln['patch_status']) ?? 'Unpatched',
            detected_at: new Date().toISOString(),
            patched_at: (item.patched_at as string | null) ?? null,
          });
        }
        return { error: null };
      },
      update: (updates: Record<string, unknown>) => ({
        eq: async (_col: string, id: string) => {
          if (isRlsScoped && viewerRole === 'Employee') {
            return { error: { message: 'RLS policy violation' } };
          }
          mockState.assetVulnerabilities = mockState.assetVulnerabilities.map((l) =>
            l.id === id ? { ...l, ...(updates as Partial<MockAssetVuln>) } : l,
          );
          return { error: null };
        },
      }),
      delete: () => ({
        in: async (_col: string, ids: string[]) => {
          if (isRlsScoped && viewerRole !== 'Admin') {
            return { error: { message: 'RLS policy violation: Admin only delete' } };
          }
          mockState.assetVulnerabilities = mockState.assetVulnerabilities.filter(
            (l) => !ids.includes(l.id),
          );
          return { error: null };
        },
      }),
    };
  }

  if (table === 'vulnerabilities') {
    const filters: Array<(v: MockVulnerability) => boolean> = [];
    let sortCol = 'cvss';
    let sortAsc = false;

    const getVisible = () => {
      if (isRlsScoped && viewerRole === 'Employee') return [];
      return Array.from(mockState.vulnerabilities.values());
    };

    const getMatched = () => {
      const matched = applyRowFilters(
        getVisible() as unknown as Record<string, unknown>[],
        filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
      );
      matched.sort((a, b) => {
        const av = a[sortCol];
        const bv = b[sortCol];
        if (typeof av === 'number' && typeof bv === 'number') {
          return sortAsc ? av - bv : bv - av;
        }
        const sa = String(av ?? '');
        const sb = String(bv ?? '');
        return sortAsc ? sa.localeCompare(sb) : sb.localeCompare(sa);
      });
      return matched;
    };

    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((v) => (v as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      or: (expr: string) => {
        const parts = expr.split(/,(?=[a-z_]+\.)/i);
        filters.push((v) =>
          parts.some((part) => {
            const ilikeMatch = /^([a-z_]+)\.ilike\.%(.+)%$/i.exec(part.trim());
            if (ilikeMatch) {
              const [, col, needle] = ilikeMatch;
              return String((v as unknown as Record<string, unknown>)[col] ?? '')
                .toLowerCase()
                .includes(needle.toLowerCase());
            }
            const inMatch = /^([a-z_]+)\.in\.\(([^)]+)\)$/i.exec(part.trim());
            if (inMatch) {
              const [, col, list] = inMatch;
              const vals = list.split(',').map((item) => item.trim());
              return vals.includes(String((v as unknown as Record<string, unknown>)[col] ?? ''));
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
              return { data: null, error: { message: 'RLS policy violation' } };
            }
            mockState.nextIdCounter += 1;
            const nowIso = new Date().toISOString();
            const created: MockVulnerability = {
              id: makeUuid(mockState.nextIdCounter),
              cve: String(payload.cve),
              title: String(payload.title),
              severity: payload.severity as MockVulnerability['severity'],
              cvss: Number(payload.cvss),
              status: payload.status as MockVulnerability['status'],
              affected_package: String(payload.affected_package),
              owner_team: String(payload.owner_team),
              recommendation: String(payload.recommendation),
              source: (payload.source as MockVulnerability['source']) ?? 'Manual',
              discovered_at: nowIso,
              due_date: String(payload.due_date),
              created_at: nowIso,
              updated_at: nowIso,
            };
            mockState.vulnerabilities.set(created.id, created);
            return { data: created, error: null };
          },
        }),
      }),
      update: (updates: Record<string, unknown>) => ({
        eq: (_col: string, id: string) => ({
          select: () => ({
            single: async () => {
              if (isRlsScoped && viewerRole === 'Employee') {
                return { data: null, error: { message: 'RLS policy violation' } };
              }
              const existing = mockState.vulnerabilities.get(id);
              if (!existing) return { data: null, error: { message: 'Not found' } };
              const updated: MockVulnerability = {
                ...existing,
                ...(updates as Partial<MockVulnerability>),
                updated_at: new Date().toISOString(),
              };
              mockState.vulnerabilities.set(id, updated);
              return { data: updated, error: null };
            },
          }),
        }),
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

describe('CyberGuard Phase 4: Vulnerabilities, Asset Links & NVD/OSV Intel API Tests', () => {
  let app: Express;

  beforeAll(async () => {
    const { createServer } = await import('../../server.ts');
    app = await createServer();
  });

  beforeEach(async () => {
    resetMockState();
    const { clearCveIntelCache } = await import('../../server/services/cveIntel.service.ts');
    clearCveIntelCache();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects unauthenticated requests to all vulnerability endpoints with 401', async () => {
    const listRes = await request(app).get('/api/v1/vulnerabilities');
    const metaRes = await request(app).get('/api/v1/vulnerabilities/meta');
    const intelRes = await request(app).get('/api/v1/vulnerabilities/intel?cve=CVE-2026-21488');
    const detailRes = await request(app).get(`/api/v1/vulnerabilities/${VULN_1_ID}`);
    const postRes = await request(app).post('/api/v1/vulnerabilities').send({});
    const patchRes = await request(app).patch(`/api/v1/vulnerabilities/${VULN_1_ID}`).send({});

    expect(listRes.status).toBe(401);
    expect(metaRes.status).toBe(401);
    expect(intelRes.status).toBe(401);
    expect(detailRes.status).toBe(401);
    expect(postRes.status).toBe(401);
    expect(patchRes.status).toBe(401);
  });

  it('blocks Employees across all vulnerability endpoints and records audit logs', async () => {
    const listRes = await request(app)
      .get('/api/v1/vulnerabilities')
      .set('Authorization', 'Bearer token-employee');
    const metaRes = await request(app)
      .get('/api/v1/vulnerabilities/meta')
      .set('Authorization', 'Bearer token-employee');
    const intelRes = await request(app)
      .get('/api/v1/vulnerabilities/intel?cve=CVE-2026-21488')
      .set('Authorization', 'Bearer token-employee');
    const detailRes = await request(app)
      .get(`/api/v1/vulnerabilities/${VULN_1_ID}`)
      .set('Authorization', 'Bearer token-employee');
    const postRes = await request(app)
      .post('/api/v1/vulnerabilities')
      .set('Authorization', 'Bearer token-employee')
      .send({
        cve: 'CVE-2026-99999',
        title: 'Probe vulnerability',
        severity: 'High',
        cvss: 8.1,
        affectedPackage: 'openssl',
        ownerTeam: 'Platform Infrastructure',
        recommendation: 'Patch package immediately.',
        dueDate: '2026-12-20',
      });
    const patchRes = await request(app)
      .patch(`/api/v1/vulnerabilities/${VULN_1_ID}`)
      .set('Authorization', 'Bearer token-employee')
      .send({ status: 'Patched' });

    expect(listRes.status).toBe(403);
    expect(metaRes.status).toBe(403);
    expect(intelRes.status).toBe(403);
    expect(detailRes.status).toBe(403);
    expect(postRes.status).toBe(403);
    expect(patchRes.status).toBe(403);

    const blockedLogs = mockState.auditLogs.filter(
      (l) => l.action === 'VULNERABILITY_ACCESS_BLOCKED' && l.outcome === 'Blocked',
    );
    expect(blockedLogs.length).toBeGreaterThanOrEqual(6);
  });

  it('supports Admin & Analyst listing, search by linked asset hostname, filtering, sorting, pagination & stats', async () => {
    const searchByHost = await request(app)
      .get('/api/v1/vulnerabilities?search=sso-gateway')
      .set('Authorization', 'Bearer token-analyst');

    expect(searchByHost.status).toBe(200);
    expect(searchByHost.body.vulnerabilities).toHaveLength(1);
    expect(searchByHost.body.vulnerabilities[0].cve).toBe('CVE-2026-21488');
    expect(searchByHost.body.vulnerabilities[0].linkedAssets[0].hostname).toBe(
      'sso-gateway-eu-01.prod',
    );

    const pagedRes = await request(app)
      .get('/api/v1/vulnerabilities?sortBy=severity&sortOrder=desc&page=1&limit=2')
      .set('Authorization', 'Bearer token-admin');

    expect(pagedRes.status).toBe(200);
    expect(pagedRes.body.vulnerabilities).toHaveLength(2);
    expect(pagedRes.body.vulnerabilities[0].severity).toBe('Critical');
    expect(pagedRes.body.vulnerabilities[1].severity).toBe('High');
    expect(pagedRes.body.pagination).toEqual({
      page: 1,
      limit: 2,
      total: 3,
      totalPages: 2,
    });
    expect(pagedRes.body.summary).toMatchObject({
      total: 3,
      unpatchedCount: 2,
      strictlyUnpatchedCount: 1,
      inRemediationCount: 1,
      patchedCount: 1,
      criticalCount: 1,
      highCount: 1,
      mediumCount: 1,
      lowCount: 0,
      impactedAssetsCount: 2,
    });
  });

  it('validates Zod payloads, prevents duplicate CVEs, and connects vulnerabilities to asset_vulnerabilities', async () => {
    const invalidRes = await request(app)
      .post('/api/v1/vulnerabilities')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        cve: 'NOT-A-CVE',
        title: 'Hi',
        severity: 'Severe',
        cvss: 15,
      });

    expect(invalidRes.status).toBe(400);
    expect(invalidRes.body.error.code).toBe('VALIDATION_ERROR');

    const dupRes = await request(app)
      .post('/api/v1/vulnerabilities')
      .set('Authorization', 'Bearer token-admin')
      .send({
        cve: 'cve-2026-21488',
        title: 'Duplicate OpenSSL Entry',
        severity: 'Critical',
        cvss: 9.8,
        affectedPackage: 'openssl',
        ownerTeam: 'Platform Infrastructure',
        recommendation: 'Upgrade OpenSSL package immediately.',
        dueDate: '2026-12-20',
      });

    expect(dupRes.status).toBe(409);
    expect(dupRes.body.error.code).toBe('CVE_EXISTS');

    const createRes = await request(app)
      .post('/api/v1/vulnerabilities')
      .set('Authorization', 'Bearer token-analyst')
      .send({
        cve: 'CVE-2024-3094',
        title: 'XZ Utils Backdoor Compromise',
        severity: 'Critical',
        cvss: 10,
        status: 'Unpatched',
        source: 'NVD',
        affectedPackage: 'xz-utils 5.6.0',
        ownerTeam: 'Platform Infrastructure',
        recommendation: 'Downgrade xz-utils to 5.4.x or upgrade to verified distribution build.',
        dueDate: '2026-12-10',
        assetIds: [ASSET_1_ID, ASSET_2_ID],
      });

    expect(createRes.status).toBe(201);
    expect(createRes.body.vulnerability.cve).toBe('CVE-2024-3094');
    expect(createRes.body.vulnerability.assetCount).toBe(2);
    expect(createRes.body.vulnerability.linkedAssets).toHaveLength(2);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'VULNERABILITY_CREATED' && l.outcome === 'Success',
      ),
    ).toBe(true);
  });

  it('tracks per-asset remediation updates, team assignment, and Admin-only asset unlinking', async () => {
    // Analyst updates per-asset patch status and assigns owner team
    const analystPatch = await request(app)
      .patch(`/api/v1/vulnerabilities/${VULN_1_ID}`)
      .set('Authorization', 'Bearer token-analyst')
      .send({
        ownerTeam: 'Edge Networking',
        assetPatchUpdates: [{ assetId: ASSET_1_ID, patchStatus: 'Patched' }],
      });

    expect(analystPatch.status).toBe(200);
    expect(analystPatch.body.vulnerability.ownerTeam).toBe('Edge Networking');
    expect(analystPatch.body.vulnerability.linkedAssets[0].patchStatus).toBe('Patched');
    expect(analystPatch.body.vulnerability.linkedAssets[0].patchedAt).toBeTruthy();

    // Security Analyst blocked from unlinking an existing asset (matches asset_vuln_delete_admin_only RLS)
    const analystUnlink = await request(app)
      .patch(`/api/v1/vulnerabilities/${VULN_1_ID}`)
      .set('Authorization', 'Bearer token-analyst')
      .send({ assetIds: [] });

    expect(analystUnlink.status).toBe(403);
    expect(analystUnlink.body.error.code).toBe('ASSET_UNLINK_ADMIN_ONLY');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'VULNERABILITY_ASSET_UNLINK_BLOCKED' && l.outcome === 'Blocked',
      ),
    ).toBe(true);

    // Admin can unlink and update status cleanly
    const adminUpdate = await request(app)
      .patch(`/api/v1/vulnerabilities/${VULN_1_ID}`)
      .set('Authorization', 'Bearer token-admin')
      .send({
        status: 'Patched',
        assetIds: [],
      });

    expect(adminUpdate.status).toBe(200);
    expect(adminUpdate.body.vulnerability.status).toBe('Patched');
    expect(adminUpdate.body.vulnerability.assetCount).toBe(0);
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'VULNERABILITY_STATUS_CHANGED' && l.outcome === 'Success',
      ),
    ).toBe(true);
  });

  it('integrates NVD v2 & OSV v1 intelligence and handles partial/total upstream failures gracefully', async () => {
    // 1. Both NVD and OSV respond with rich data + unsafe javascript: link sanitized out
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith('https://services.nvd.nist.gov/rest/json/cves/2.0')) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              {
                cve: {
                  id: 'CVE-2024-3094',
                  published: '2024-03-29T17:15:00.000Z',
                  lastModified: '2024-04-02T12:00:00.000Z',
                  descriptions: [
                    {
                      lang: 'en',
                      value: 'Malicious code was discovered in the upstream tarballs of xz.',
                    },
                  ],
                  metrics: {
                    cvssMetricV31: [
                      {
                        cvssData: {
                          baseScore: 10.0,
                          baseSeverity: 'CRITICAL',
                          vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                        },
                      },
                    ],
                  },
                  configurations: [
                    {
                      nodes: [
                        {
                          cpeMatch: [
                            {
                              vulnerable: true,
                              criteria: 'cpe:2.3:a:tukaani:xz:5.6.0:*:*:*:*:*:*:*',
                            },
                          ],
                        },
                      ],
                    },
                  ],
                  references: [
                    { url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', source: 'NVD' },
                    { url: 'javascript:alert(1)', source: 'Untrusted' },
                  ],
                },
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
        return new Response(
          JSON.stringify({
            id: 'CVE-2024-3094',
            summary: 'XZ Utils backdoor in liblzma',
            affected: [
              {
                package: { ecosystem: 'Debian', name: 'xz-utils' },
                ranges: [{ events: [{ introduced: '5.6.0' }, { fixed: '5.6.1-1' }] }],
              },
            ],
            references: [{ url: 'https://osv.dev/vulnerability/CVE-2024-3094', type: 'ADVISORY' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      throw new Error(`Unexpected upstream URL: ${url}`);
    });

    const intelOk = await request(app)
      .get('/api/v1/vulnerabilities/intel?cve=CVE-2024-3094')
      .set('Authorization', 'Bearer token-analyst');

    expect(intelOk.status).toBe(200);
    expect(intelOk.body.intelligence.cvss).toBe(10);
    expect(intelOk.body.intelligence.severity).toBe('Critical');
    expect(intelOk.body.intelligence.cvssVector).toContain('CVSS:3.1/');
    expect(intelOk.body.intelligence.affectedProducts.length).toBeGreaterThanOrEqual(2);
    expect(
      intelOk.body.intelligence.references.some((r: { url: string }) =>
        r.url.startsWith('javascript:'),
      ),
    ).toBe(false);
    expect(intelOk.body.intelligence.sources.nvd.status).toBe('ok');
    expect(intelOk.body.intelligence.sources.osv.status).toBe('ok');

    // 2. NVD returns 503 while OSV returns data -> graceful degradation
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.startsWith('https://services.nvd.nist.gov')) {
        return new Response('Rate limited', { status: 503 });
      }
      return new Response(
        JSON.stringify({
          id: 'GHSA-abcd-1234-efgh',
          summary: 'Partial OSV Fallback Advisory',
          database_specific: { severity: 'HIGH' },
          affected: [{ package: { ecosystem: 'npm', name: 'undici' }, versions: ['6.19.2'] }],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const partialRes = await request(app)
      .get('/api/v1/vulnerabilities/intel?cve=CVE-2026-17205&bypassCache=true')
      .set('Authorization', 'Bearer token-admin');

    expect(partialRes.status).toBe(200);
    expect(partialRes.body.intelligence.sources.nvd.status).toBe('unavailable');
    expect(partialRes.body.intelligence.sources.osv.status).toBe('ok');
    expect(partialRes.body.intelligence.recommendedSource).toBe('OSV');

    // 3. Complete upstream failure -> graceful response + Warning audit log
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Network offline'));

    const offlineRes = await request(app)
      .get('/api/v1/vulnerabilities/intel?cve=CVE-2026-99901&bypassCache=true')
      .set('Authorization', 'Bearer token-admin');

    expect(offlineRes.status).toBe(200);
    expect(offlineRes.body.intelligence.sources.nvd.status).toBe('unavailable');
    expect(offlineRes.body.intelligence.sources.osv.status).toBe('unavailable');
    expect(
      mockState.auditLogs.some(
        (l) => l.action === 'CVE_INTEL_LOOKUP' && l.outcome === 'Warning',
      ),
    ).toBe(true);

    // 4. Invalid CVE identifier rejected with 400
    const badCve = await request(app)
      .get('/api/v1/vulnerabilities/intel?cve=../../etc/passwd')
      .set('Authorization', 'Bearer token-admin');
    expect(badCve.status).toBe(400);
  });

  it('sends NVD_API_KEY only in server-side NVD headers without leaking it and falls back to OSV cleanly', async () => {
    const { env } = await import('../../server/config/env.ts');
    const originalNvdKey = env.NVD_API_KEY;
    const testSecret = 'test-nvd-secret-value-do-not-leak';
    env.NVD_API_KEY = testSecret;

    try {
      const capturedHeaders: Array<{ url: string; headers: Record<string, string> }> = [];
      vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
        const url = String(input);
        const rawHeaders = (init?.headers ?? {}) as Record<string, string>;
        capturedHeaders.push({ url, headers: rawHeaders });
        if (url.startsWith('https://services.nvd.nist.gov')) {
          return new Response('Rate limited', { status: 503 });
        }
        return new Response(
          JSON.stringify({
            id: 'CVE-2024-3094',
            summary: 'XZ Utils backdoor via OSV fallback',
            database_specific: { severity: 'CRITICAL' },
            affected: [
              {
                package: { ecosystem: 'Debian', name: 'xz-utils' },
                ranges: [{ events: [{ introduced: '5.6.0' }, { fixed: '5.6.1-1' }] }],
              },
            ],
            references: [{ url: 'https://osv.dev/vulnerability/CVE-2024-3094', type: 'ADVISORY' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      });

      const res = await request(app)
        .get('/api/v1/vulnerabilities/intel?cve=CVE-2024-3094&bypassCache=true')
        .set('Authorization', 'Bearer token-admin');

      expect(res.status).toBe(200);
      expect(res.body.intelligence.sources.nvd.status).toBe('unavailable');
      expect(res.body.intelligence.sources.osv.status).toBe('ok');
      expect(res.body.intelligence.recommendedSource).toBe('OSV');

      const nvdCall = capturedHeaders.find((c) => c.url.includes('services.nvd.nist.gov'));
      const osvCall = capturedHeaders.find((c) => c.url.includes('api.osv.dev'));
      expect(nvdCall?.headers.apiKey).toBe(testSecret);
      expect(osvCall?.headers.apiKey).toBeUndefined();

      expect(JSON.stringify(res.body)).not.toContain(testSecret);
      expect(JSON.stringify(mockState.auditLogs)).not.toContain(testSecret);
    } finally {
      env.NVD_API_KEY = originalNvdKey;
    }
  });
});
