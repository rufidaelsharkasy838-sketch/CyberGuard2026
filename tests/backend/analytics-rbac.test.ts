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
  asset_type: string;
  owner_team: string;
  criticality: string;
}

interface MockIncident {
  id: string;
  incident_code: string;
  title: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  status: 'Open' | 'Investigating' | 'Contained' | 'Resolved';
  vector: string;
  sla_due_at: string;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
  reporter_id: string;
}

interface MockVulnerability {
  id: string;
  cve: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  cvss: number;
  status: 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';
  owner_team: string;
  source: string;
  discovered_at: string;
  due_date: string;
  created_at: string;
  updated_at: string;
}

interface MockAssetVulnerability {
  id: string;
  asset_id: string;
  vulnerability_id: string;
  patch_status: 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';
  detected_at: string;
  patched_at: string | null;
}

interface MockNotification {
  id: string;
  user_id: string;
  is_read: boolean;
}

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const ANALYST_ID = '22222222-2222-4222-8222-222222222222';
const EMPLOYEE_ID = '33333333-3333-4333-8333-333333333333';
const OTHER_EMPLOYEE_ID = '44444444-4444-4444-8444-444444444444';

const ASSET_PROD_1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1';
const ASSET_CORP_1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
const ASSET_STG_1 = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3';

const VULN_CRIT = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
const VULN_HIGH_PATCHED = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
const VULN_MED = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3';

function daysAgoIso(daysAgo: number, extraHours = 0): string {
  const ms = Date.now() - daysAgo * 86_400_000 + extraHours * 3_600_000;
  return new Date(ms).toISOString();
}

function hoursFromNowIso(hours: number): string {
  return new Date(Date.now() + hours * 3_600_000).toISOString();
}

const mockState = {
  profiles: new Map<string, MockProfile>(),
  assets: new Map<string, MockAsset>(),
  incidents: new Map<string, MockIncident>(),
  vulnerabilities: new Map<string, MockVulnerability>(),
  assetVulnerabilities: new Map<string, MockAssetVulnerability>(),
  notifications: new Map<string, MockNotification>(),
  auditLogs: [] as Record<string, unknown>[],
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
    [
      OTHER_EMPLOYEE_ID,
      {
        id: OTHER_EMPLOYEE_ID,
        email: 'other@cyberguard.io',
        full_name: 'Jordan Lee',
        role: 'Employee',
        department: 'HR',
        status: 'Suspended',
        mfa_enabled: true,
        last_active_at: daysAgoIso(15),
      },
    ],
  ]);

  mockState.assets = new Map<string, MockAsset>([
    [
      ASSET_PROD_1,
      {
        id: ASSET_PROD_1,
        hostname: 'edge-gw-01.prod',
        environment: 'Production',
        asset_type: 'Gateway',
        owner_team: 'Platform Edge',
        criticality: 'Critical',
      },
    ],
    [
      ASSET_CORP_1,
      {
        id: ASSET_CORP_1,
        hostname: 'mail-relay-02.corp',
        environment: 'Corporate',
        asset_type: 'Mail Server',
        owner_team: 'Corporate IT',
        criticality: 'High',
      },
    ],
    [
      ASSET_STG_1,
      {
        id: ASSET_STG_1,
        hostname: 'api-node-03.stg',
        environment: 'Staging',
        asset_type: 'API Host',
        owner_team: 'Core API',
        criticality: 'Medium',
      },
    ],
  ]);

  mockState.incidents = new Map<string, MockIncident>([
    [
      '10000000-0000-4000-8000-000000000001',
      {
        id: '10000000-0000-4000-8000-000000000001',
        incident_code: 'INC-101',
        title: 'Credential Replay on Edge Gateway',
        severity: 'Critical',
        status: 'Resolved',
        vector: 'Identity & Access',
        sla_due_at: daysAgoIso(2, 4),
        resolved_at: daysAgoIso(2, 1),
        created_at: daysAgoIso(2),
        updated_at: daysAgoIso(2, 1),
        reporter_id: ANALYST_ID,
      },
    ],
    [
      '10000000-0000-4000-8000-000000000002',
      {
        id: '10000000-0000-4000-8000-000000000002',
        incident_code: 'INC-102',
        title: 'Spear-Phishing Attachment Reported',
        severity: 'High',
        status: 'Resolved',
        vector: 'Phishing & Social',
        sla_due_at: daysAgoIso(1, 6),
        resolved_at: daysAgoIso(1, 2),
        created_at: daysAgoIso(1),
        updated_at: daysAgoIso(1, 2),
        reporter_id: EMPLOYEE_ID,
      },
    ],
    [
      '10000000-0000-4000-8000-000000000003',
      {
        id: '10000000-0000-4000-8000-000000000003',
        incident_code: 'INC-103',
        title: 'Suspicious OAuth Consent Prompt',
        severity: 'Medium',
        status: 'Open',
        vector: 'Phishing & Social',
        sla_due_at: hoursFromNowIso(12),
        resolved_at: null,
        created_at: daysAgoIso(0),
        updated_at: daysAgoIso(0),
        reporter_id: EMPLOYEE_ID,
      },
    ],
    [
      '10000000-0000-4000-8000-000000000004',
      {
        id: '10000000-0000-4000-8000-000000000004',
        incident_code: 'INC-104',
        title: 'Legacy Malware Beacon Cleanup',
        severity: 'Low',
        status: 'Contained',
        vector: 'Endpoint & EDR',
        sla_due_at: daysAgoIso(19),
        resolved_at: null,
        created_at: daysAgoIso(20),
        updated_at: daysAgoIso(18),
        reporter_id: OTHER_EMPLOYEE_ID,
      },
    ],
  ]);

  mockState.vulnerabilities = new Map<string, MockVulnerability>([
    [
      VULN_CRIT,
      {
        id: VULN_CRIT,
        cve: 'CVE-2024-3094',
        severity: 'Critical',
        cvss: 10.0,
        status: 'Unpatched',
        owner_team: 'Platform Edge',
        source: 'NVD',
        discovered_at: daysAgoIso(3),
        due_date: hoursFromNowIso(24),
        created_at: daysAgoIso(3),
        updated_at: daysAgoIso(3),
      },
    ],
    [
      VULN_HIGH_PATCHED,
      {
        id: VULN_HIGH_PATCHED,
        cve: 'CVE-2026-21488',
        severity: 'High',
        cvss: 8.2,
        status: 'Patched',
        owner_team: 'Corporate IT',
        source: 'OSV',
        discovered_at: daysAgoIso(5),
        due_date: daysAgoIso(1),
        created_at: daysAgoIso(5),
        updated_at: daysAgoIso(1),
      },
    ],
    [
      VULN_MED,
      {
        id: VULN_MED,
        cve: 'CVE-2026-10912',
        severity: 'Medium',
        cvss: 5.4,
        status: 'In Remediation',
        owner_team: 'Core API',
        source: 'Scanner',
        discovered_at: daysAgoIso(22),
        due_date: hoursFromNowIso(96),
        created_at: daysAgoIso(22),
        updated_at: daysAgoIso(2),
      },
    ],
  ]);

  mockState.assetVulnerabilities = new Map<string, MockAssetVulnerability>([
    [
      'cccccccc-cccc-4ccc-8ccc-ccccccccccc1',
      {
        id: 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1',
        asset_id: ASSET_PROD_1,
        vulnerability_id: VULN_CRIT,
        patch_status: 'Unpatched',
        detected_at: daysAgoIso(3),
        patched_at: null,
      },
    ],
    [
      'cccccccc-cccc-4ccc-8ccc-ccccccccccc2',
      {
        id: 'cccccccc-cccc-4ccc-8ccc-ccccccccccc2',
        asset_id: ASSET_CORP_1,
        vulnerability_id: VULN_HIGH_PATCHED,
        patch_status: 'Patched',
        detected_at: daysAgoIso(5),
        patched_at: daysAgoIso(1),
      },
    ],
    [
      'cccccccc-cccc-4ccc-8ccc-ccccccccccc3',
      {
        id: 'cccccccc-cccc-4ccc-8ccc-ccccccccccc3',
        asset_id: ASSET_STG_1,
        vulnerability_id: VULN_MED,
        patch_status: 'In Remediation',
        detected_at: daysAgoIso(22),
        patched_at: null,
      },
    ],
  ]);

  mockState.notifications = new Map<string, MockNotification>([
    [
      'dddddddd-dddd-4ddd-8ddd-ddddddddddd1',
      { id: 'dddddddd-dddd-4ddd-8ddd-ddddddddddd1', user_id: EMPLOYEE_ID, is_read: false },
    ],
    [
      'dddddddd-dddd-4ddd-8ddd-ddddddddddd2',
      { id: 'dddddddd-dddd-4ddd-8ddd-ddddddddddd2', user_id: EMPLOYEE_ID, is_read: true },
    ],
    [
      'dddddddd-dddd-4ddd-8ddd-ddddddddddd3',
      { id: 'dddddddd-dddd-4ddd-8ddd-ddddddddddd3', user_id: ADMIN_ID, is_read: false },
    ],
  ]);

  mockState.auditLogs = [
    {
      id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1',
      actor_id: EMPLOYEE_ID,
      action: 'VULNERABILITY_ACCESS_BLOCKED',
      outcome: 'Blocked',
      created_at: daysAgoIso(1),
    },
    {
      id: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2',
      actor_id: ADMIN_ID,
      action: 'LOGIN_SUCCESS',
      outcome: 'Success',
      created_at: daysAgoIso(0),
    },
  ];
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
    const filters: Array<(row: Record<string, unknown>) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      gte: (col: string, val: string) => {
        filters.push((r) => String(r[col] ?? '') >= val);
        return queryObj;
      },
      lte: (col: string, val: string) => {
        filters.push((r) => String(r[col] ?? '') <= val);
        return queryObj;
      },
      then: (
        resolve: (val: { data: Record<string, unknown>[]; error: { message: string } | null }) => void,
      ) => {
        if (isRlsScoped && viewerProfile?.role !== 'Admin') {
          resolve({ data: [], error: { message: 'permission denied for table audit_logs' } });
          return;
        }
        resolve({ data: applyRowFilters(mockState.auditLogs, filters), error: null });
      },
    };
    return {
      select: () => queryObj,
      insert: async (row: Record<string, unknown>) => {
        mockState.auditLogs.push({
          ...row,
          created_at: new Date().toISOString(),
        });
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
        const all = Array.from(mockState.profiles.values());
        // Simulate profiles_select_own_or_admin
        const rlsVisible =
          isRlsScoped && viewerProfile?.role !== 'Admin'
            ? all.filter((p) => p.id === viewerId)
            : all;
        const matched = applyRowFilters(
          rlsVisible as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockProfile[], error: null });
      },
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
      then: (resolve: (val: { data: MockIncident[]; error: null }) => void) => {
        const all = Array.from(mockState.incidents.values());
        // Enforce RLS: incidents_select_by_role
        const visible =
          isRlsScoped && viewerProfile?.role === 'Employee'
            ? all.filter((inc) => inc.reporter_id === viewerId)
            : all;
        const matched = applyRowFilters(
          visible as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockIncident[], error: null });
      },
    };
    return { select: () => queryObj };
  }

  if (table === 'vulnerabilities' || table === 'asset_vulnerabilities' || table === 'assets') {
    const sourceRows = () => {
      if (table === 'vulnerabilities') return Array.from(mockState.vulnerabilities.values());
      if (table === 'asset_vulnerabilities') return Array.from(mockState.assetVulnerabilities.values());
      return Array.from(mockState.assets.values());
    };
    const queryObj = {
      select: () => queryObj,
      then: (
        resolve: (val: { data: unknown[]; error: { message: string } | null }) => void,
      ) => {
        // Enforce RLS: Admin and Security Analyst ONLY
        if (isRlsScoped && viewerProfile?.role === 'Employee') {
          resolve({ data: [], error: { message: `permission denied for table ${table}` } });
          return;
        }
        resolve({ data: sourceRows(), error: null });
      },
    };
    return { select: () => queryObj };
  }

  if (table === 'notifications') {
    const filters: Array<(n: MockNotification) => boolean> = [];
    const queryObj = {
      select: () => queryObj,
      eq: (col: string, val: unknown) => {
        filters.push((n) => (n as unknown as Record<string, unknown>)[col] === val);
        return queryObj;
      },
      then: (resolve: (val: { data: MockNotification[]; error: null }) => void) => {
        const all = Array.from(mockState.notifications.values());
        const visible = isRlsScoped ? all.filter((n) => n.user_id === viewerId) : all;
        const matched = applyRowFilters(
          visible as unknown as Record<string, unknown>[],
          filters as unknown as Array<(row: Record<string, unknown>) => boolean>,
        );
        resolve({ data: matched as unknown as MockNotification[], error: null });
      },
    };
    return { select: () => queryObj };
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
});

describe('CyberGuard Phase 6: Analytics API, RBAC, RLS & Date Filtering Tests', () => {
  it('blocks unauthenticated requests across all analytics endpoints', async () => {
    const [rootRes, incRes, vulnRes, expRes] = await Promise.all([
      request(app).get('/api/v1/analytics'),
      request(app).get('/api/v1/analytics/incidents'),
      request(app).get('/api/v1/analytics/vulnerabilities'),
      request(app).get('/api/v1/analytics/export'),
    ]);

    expect(rootRes.status).toBe(401);
    expect(incRes.status).toBe(401);
    expect(vulnRes.status).toBe(401);
    expect(expRes.status).toBe(401);
  });

  it('returns organization-wide incident, vulnerability, asset exposure, and governance analytics for Admin', async () => {
    const res30d = await request(app)
      .get('/api/v1/analytics?range=30d')
      .set('Authorization', 'Bearer token-admin');

    expect(res30d.status).toBe(200);
    expect(res30d.body.scope).toBe('organization');
    expect(res30d.body.permissions).toEqual({
      canViewOrganizationGovernance: true,
      canViewVulnerabilities: true,
      canExport: true,
    });

    // All 4 incidents fall within 30 days
    expect(res30d.body.incidents.totalInRange).toBe(4);
    expect(res30d.body.incidents.allTimeTotal).toBe(4);
    expect(res30d.body.incidents.bySeverity).toEqual({
      Critical: 1,
      High: 1,
      Medium: 1,
      Low: 1,
    });
    expect(res30d.body.incidents.byStatus).toEqual({
      Open: 1,
      Investigating: 0,
      Contained: 1,
      Resolved: 2,
    });
    expect(res30d.body.incidents.byCategory[0]).toEqual({
      label: 'Phishing & Social',
      count: 2,
      share: 50,
    });
    expect(res30d.body.incidents.slaCompliancePct).toBe(75);
    expect(res30d.body.incidents.mttrMinutes).toBeGreaterThan(0);

    // Vulnerabilities & affected assets exposure
    expect(res30d.body.vulnerabilities).not.toBeNull();
    expect(res30d.body.vulnerabilities.total).toBe(3);
    expect(res30d.body.vulnerabilities.discoveredInRange).toBe(3);
    expect(res30d.body.vulnerabilities.patchingProgressPct).toBe(33.3);
    expect(res30d.body.vulnerabilities.dueWithin48hCount).toBe(1);
    expect(res30d.body.vulnerabilities.affectedAssets.totalAssets).toBe(3);
    expect(res30d.body.vulnerabilities.affectedAssets.impactedAssetsCount).toBe(2);
    expect(res30d.body.vulnerabilities.affectedAssets.topImpactedAssets[0].hostname).toBe(
      'edge-gw-01.prod',
    );

    // Admin governance metrics
    expect(res30d.body.governance).not.toBeNull();
    expect(res30d.body.governance.totalUsers).toBe(4);
    expect(res30d.body.governance.activeUsers).toBe(3);
    expect(res30d.body.governance.mfaAdoptionPct).toBe(75);
    expect(res30d.body.governance.auditEventsInRange).toBe(2);
    expect(res30d.body.governance.blockedActionsInRange).toBe(1);
    expect(res30d.body.personalAlerts).toBeNull();
  });

  it('supports 7d, 90d, and custom date ranges and rejects invalid date windows', async () => {
    const res7d = await request(app)
      .get('/api/v1/analytics?range=7d')
      .set('Authorization', 'Bearer token-admin');

    expect(res7d.status).toBe(200);
    // INC-104 (20d ago) is excluded in 7d window; allTimeTotal stays 4
    expect(res7d.body.incidents.totalInRange).toBe(3);
    expect(res7d.body.incidents.allTimeTotal).toBe(4);
    expect(res7d.body.vulnerabilities.discoveredInRange).toBe(2);

    const startDay = daysAgoIso(25).slice(0, 10);
    const endDay = daysAgoIso(18).slice(0, 10);
    const resCustom = await request(app)
      .get(`/api/v1/analytics?range=custom&startDate=${startDay}&endDate=${endDay}`)
      .set('Authorization', 'Bearer token-admin');

    expect(resCustom.status).toBe(200);
    expect(resCustom.body.window.range).toBe('custom');
    // Only INC-104 (20d ago) & VULN_MED (22d ago) are in this historical slice
    expect(resCustom.body.incidents.totalInRange).toBe(1);
    expect(resCustom.body.vulnerabilities.discoveredInRange).toBe(1);

    const badOrder = await request(app)
      .get(`/api/v1/analytics?range=custom&startDate=${endDay}&endDate=${startDay}`)
      .set('Authorization', 'Bearer token-admin');
    expect(badOrder.status).toBe(400);
    expect(badOrder.body.error.code).toBe('INVALID_DATE_RANGE');

    const tooWide = await request(app)
      .get('/api/v1/analytics?range=custom&startDate=2024-01-01&endDate=2026-12-01')
      .set('Authorization', 'Bearer token-admin');
    expect(tooWide.status).toBe(400);
    expect(tooWide.body.error.code).toBe('DATE_RANGE_TOO_LARGE');
  });

  it('allows Security Analyst authorized security analytics without Admin governance data', async () => {
    const res = await request(app)
      .get('/api/v1/analytics?range=30d')
      .set('Authorization', 'Bearer token-analyst');

    expect(res.status).toBe(200);
    expect(res.body.scope).toBe('security');
    expect(res.body.permissions).toEqual({
      canViewOrganizationGovernance: false,
      canViewVulnerabilities: true,
      canExport: true,
    });
    expect(res.body.incidents.totalInRange).toBe(4);
    expect(res.body.vulnerabilities).not.toBeNull();
    expect(res.body.vulnerabilities.total).toBe(3);
    expect(res.body.governance).toBeNull();

    const vulnOnly = await request(app)
      .get('/api/v1/analytics/vulnerabilities?range=30d')
      .set('Authorization', 'Bearer token-analyst');
    expect(vulnOnly.status).toBe(200);
    expect(vulnOnly.body.vulnerabilities.affectedAssets.impactedAssetsCount).toBe(2);
  });

  it('scopes Employee analytics strictly to personal reported incidents & alerts and blocks privileged scopes', async () => {
    const empRes = await request(app)
      .get('/api/v1/analytics?range=30d')
      .set('Authorization', 'Bearer token-employee');

    expect(empRes.status).toBe(200);
    expect(empRes.body.scope).toBe('personal');
    expect(empRes.body.permissions).toEqual({
      canViewOrganizationGovernance: false,
      canViewVulnerabilities: false,
      canExport: true,
    });
    // Employee reported ONLY INC-102 and INC-103 (must NOT see INC-101 or INC-104)
    expect(empRes.body.incidents.totalInRange).toBe(2);
    expect(empRes.body.incidents.allTimeTotal).toBe(2);
    expect(empRes.body.incidents.bySeverity).toEqual({
      Critical: 0,
      High: 1,
      Medium: 1,
      Low: 0,
    });
    expect(empRes.body.vulnerabilities).toBeNull();
    expect(empRes.body.governance).toBeNull();
    expect(empRes.body.personalAlerts).toEqual({ total: 2, unreadCount: 1 });

    // Employee blocked from /api/v1/analytics/vulnerabilities -> 403 + audit log
    const blockedVuln = await request(app)
      .get('/api/v1/analytics/vulnerabilities')
      .set('Authorization', 'Bearer token-employee');
    expect(blockedVuln.status).toBe(403);
    expect(blockedVuln.body.error.code).toBe('FORBIDDEN');
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'ANALYTICS_VULNERABILITY_BLOCKED' &&
          a.actor_id === EMPLOYEE_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);

    // Employee blocked from requesting ?scope=organization -> 403 + audit log
    const blockedOrg = await request(app)
      .get('/api/v1/analytics?scope=organization')
      .set('Authorization', 'Bearer token-employee');
    expect(blockedOrg.status).toBe(403);
    expect(
      mockState.auditLogs.some(
        (a) =>
          a.action === 'ANALYTICS_SCOPE_BLOCKED' &&
          a.actor_id === EMPLOYEE_ID &&
          a.outcome === 'Blocked',
      ),
    ).toBe(true);
  });

  it('exports role-scoped CSV analytics summary and logs audit event', async () => {
    const adminExport = await request(app)
      .get('/api/v1/analytics/export?range=30d')
      .set('Authorization', 'Bearer token-admin');

    expect(adminExport.status).toBe(200);
    expect(adminExport.body.filename).toContain('organization');
    expect(adminExport.body.csv).toContain('Incidents,Total in Range,4');
    expect(adminExport.body.csv).toContain('Vulnerabilities,Total Tracked,3');
    expect(adminExport.body.csv).toContain('Governance,Active Users,3');
    expect(
      mockState.auditLogs.some(
        (a) => a.action === 'ANALYTICS_SUMMARY_EXPORTED' && a.actor_id === ADMIN_ID,
      ),
    ).toBe(true);

    const empExport = await request(app)
      .get('/api/v1/analytics/export?range=30d')
      .set('Authorization', 'Bearer token-employee');

    expect(empExport.status).toBe(200);
    expect(empExport.body.filename).toContain('personal');
    expect(empExport.body.csv).toContain('Incidents,Total in Range,2');
    expect(empExport.body.csv).not.toContain('Vulnerabilities,Total Tracked');
    expect(empExport.body.csv).not.toContain('Governance,Active Users');
  });
});
