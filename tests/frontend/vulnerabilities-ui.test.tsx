// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthUser, CveIntelligence, Vulnerability } from '../../src/types/cyberguard';

const ADMIN_USER: AuthUser = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'admin@cyberguard.io',
  fullName: 'Sophia Alvarez',
  role: 'Admin',
  department: 'Executive Security',
  status: 'Active',
  mfaEnabled: true,
  lastActiveAt: '2026-12-03T08:00:00.000Z',
};

const EMPLOYEE_USER: AuthUser = {
  id: '33333333-3333-4333-8333-333333333333',
  email: 'employee@cyberguard.io',
  fullName: 'David Kim',
  role: 'Employee',
  department: 'Finance',
  status: 'Active',
  mfaEnabled: false,
  lastActiveAt: '2026-12-03T08:00:00.000Z',
};

const ASSET_1_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const ASSET_2_ID = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

const VULN_1: Vulnerability = {
  id: '50000000-0000-4000-8000-000000000001',
  cve: 'CVE-2026-21488',
  title: 'OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read',
  severity: 'Critical',
  cvss: 9.8,
  status: 'In Remediation',
  affectedPackage: 'openssl 3.2.1 -> 3.2.4',
  assetCount: 1,
  linkedAssets: [
    {
      id: 'av-1',
      assetId: ASSET_1_ID,
      hostname: 'sso-gateway-eu-01.prod',
      environment: 'Production',
      assetType: 'Gateway',
      ownerTeam: 'Identity Infrastructure',
      criticality: 'Critical',
      ipAddress: '10.24.1.10',
      patchStatus: 'In Remediation',
      detectedAt: '2026-12-02T10:00:00.000Z',
      patchedAt: null,
    },
  ],
  ownerTeam: 'Platform Infrastructure',
  discoveredAt: 'Dec 02, 2026',
  dueDate: 'Dec 04, 2026',
  dueDateRaw: '2026-12-04T10:00:00.000Z',
  remediationNote: 'Upgrade OpenSSL to 3.2.4 across EU and US ingress gateways.',
  source: 'NVD',
};

const INTEL_MOCK: CveIntelligence = {
  cve: 'CVE-2024-3094',
  title: 'XZ Utils Supply-Chain Backdoor',
  description: 'Malicious code discovered in upstream XZ Utils 5.6.0/5.6.1 releases.',
  cvss: 10.0,
  cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
  severity: 'Critical',
  publishedAt: '2024-03-29T17:15:00.000Z',
  lastModifiedAt: '2024-04-02T12:00:00.000Z',
  affectedProducts: [{ ecosystem: 'Debian', product: 'xz-utils', versions: ['5.6.0', '5.6.1'] }],
  references: [{ url: 'https://nvd.nist.gov/vuln/detail/CVE-2024-3094', source: 'NVD' }],
  recommendedSource: 'NVD',
  suggestedPackage: 'xz-utils (5.6.0)',
  suggestedRecommendation: 'Downgrade xz-utils to 5.4.x or apply verified vendor patch.',
  cached: false,
  sources: {
    nvd: { status: 'ok', fetchedAt: '2026-12-03T10:00:00.000Z' },
    osv: { status: 'ok', fetchedAt: '2026-12-03T10:00:00.000Z' },
  },
};

const mockSupabaseState = {
  persistedSession: null as { access_token: string; refresh_token: string } | null,
};

vi.mock('../../src/lib/supabase', () => ({
  isSupabaseFrontendConfigured: true,
  supabaseConfigError: null,
  supabase: {
    auth: {
      getSession: vi.fn(async () => ({
        data: { session: mockSupabaseState.persistedSession },
        error: null,
      })),
      setSession: vi.fn(async (session: { access_token: string; refresh_token: string }) => ({
        data: { session },
        error: null,
      })),
      refreshSession: vi.fn(async () => ({
        data: { session: null },
        error: { message: 'Not available' },
      })),
      signOut: vi.fn(async () => ({ error: null })),
      onAuthStateChange: vi.fn(() => ({
        data: { subscription: { unsubscribe: vi.fn() } },
      })),
    },
  },
}));

function makeJsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function renderApp(initialEntries: string[]) {
  const { default: App } = await import('../../src/App');
  const { AuthProvider } = await import('../../src/context/AuthContext');

  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}

describe('CyberGuard Phase 4: Vulnerabilities UI, NVD/OSV Intel & RBAC Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = {
      access_token: 'active-token',
      refresh_token: 'active-refresh',
    };
    vi.restoreAllMocks();
  });

  it('blocks Employees from /vulnerabilities route and hides Vulnerabilities nav item', async () => {
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: EMPLOYEE_USER });
      }
      if (url.startsWith('/api/v1/incidents?')) {
        return makeJsonResponse(200, {
          incidents: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 1 },
          summary: {
            total: 0,
            openCount: 0,
            investigatingCount: 0,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 0,
          },
          vectors: [],
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/vulnerabilities']);

    expect(await screen.findByText(/Access Restricted/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Vulnerabilities$/i })).not.toBeInTheDocument();
    expect(requestedUrls.some((u) => u.includes('/api/v1/vulnerabilities'))).toBe(false);
  });

  it('supports error retry, NVD/OSV lookup, asset linking, per-asset patching, search/sort & empty state', async () => {
    let pageCalls = 0;
    let currentVulns: Vulnerability[] = [VULN_1];
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      requestedUrls.push(`${method} ${url}`);

      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ADMIN_USER });
      }
      if (url.startsWith('/api/v1/incidents')) {
        return makeJsonResponse(200, {
          incidents: [],
          pagination: { page: 1, limit: 25, total: 0, totalPages: 1 },
          summary: {
            total: 0,
            openCount: 0,
            investigatingCount: 0,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 0,
          },
          vectors: [],
          reportableAssets: [],
          assignableAnalysts: [],
        });
      }
      if (url.startsWith('/api/v1/vulnerabilities/meta')) {
        return makeJsonResponse(200, {
          assets: [
            {
              id: ASSET_1_ID,
              hostname: 'sso-gateway-eu-01.prod',
              environment: 'Production',
              assetType: 'Gateway',
              ownerTeam: 'Identity Infrastructure',
              criticality: 'Critical',
              ipAddress: '10.24.1.10',
            },
            {
              id: ASSET_2_ID,
              hostname: 'pg-primary-eu-01.prod',
              environment: 'Production',
              assetType: 'Database',
              ownerTeam: 'Data Engineering',
              criticality: 'Critical',
              ipAddress: '10.40.2.8',
            },
          ],
          teams: ['Platform Infrastructure', 'Data Engineering'],
          assignableAnalysts: [],
          sources: ['NVD', 'OSV', 'Scanner', 'Manual'],
          statuses: ['Unpatched', 'In Remediation', 'Mitigated', 'Patched'],
        });
      }
      if (url.startsWith('/api/v1/vulnerabilities/intel')) {
        return makeJsonResponse(200, { intelligence: INTEL_MOCK });
      }
      if (url.startsWith(`/api/v1/vulnerabilities/${VULN_1.id}`) && method === 'GET') {
        return makeJsonResponse(200, {
          vulnerability: currentVulns[0],
          intelligence: {
            ...INTEL_MOCK,
            cve: VULN_1.cve,
            description: 'OpenSSL TLS 1.3 handshake heap buffer over-read verified via NVD.',
          },
        });
      }
      if (url === `/api/v1/vulnerabilities/${VULN_1.id}` && method === 'PATCH') {
        const body = JSON.parse(String(init?.body ?? '{}'));
        const updatedAssetStatus = body.assetPatchUpdates?.[0]?.patchStatus;
        const updated: Vulnerability = {
          ...currentVulns[0],
          status: body.status ?? currentVulns[0].status,
          linkedAssets: currentVulns[0].linkedAssets?.map((a) =>
            updatedAssetStatus ? { ...a, patchStatus: updatedAssetStatus } : a,
          ),
        };
        currentVulns = currentVulns.map((v) => (v.id === VULN_1.id ? updated : v));
        return makeJsonResponse(200, { vulnerability: updated });
      }
      if (url === '/api/v1/vulnerabilities' && method === 'POST') {
        const created: Vulnerability = {
          id: '50000000-0000-4000-8000-000000000099',
          cve: 'CVE-2024-3094',
          title: 'XZ Utils Supply-Chain Backdoor',
          severity: 'Critical',
          cvss: 10,
          status: 'Unpatched',
          affectedPackage: 'xz-utils (5.6.0)',
          assetCount: 1,
          linkedAssets: [],
          ownerTeam: 'Platform Infrastructure',
          discoveredAt: 'Dec 03, 2026',
          dueDate: 'Dec 10, 2026',
          remediationNote: 'Downgrade xz-utils to 5.4.x or apply verified vendor patch.',
          source: 'NVD',
        };
        currentVulns = [created, ...currentVulns];
        return makeJsonResponse(201, { vulnerability: created });
      }
      if (url.startsWith('/api/v1/vulnerabilities?')) {
        if (url.includes('page=1&limit=5')) {
          pageCalls += 1;
          if (pageCalls === 1) {
            return makeJsonResponse(500, {
              error: {
                code: 'VULNERABILITIES_QUERY_FAILED',
                message: 'Vulnerability feed temporarily unavailable',
              },
            });
          }
        }
        const matched = url.includes('search=missing-cve') ? [] : currentVulns;
        return makeJsonResponse(200, {
          vulnerabilities: matched,
          pagination: {
            page: 1,
            limit: 5,
            total: matched.length,
            totalPages: 1,
          },
          summary: {
            total: currentVulns.length,
            unpatchedCount: currentVulns.filter((v) => v.status !== 'Patched').length,
            strictlyUnpatchedCount: currentVulns.filter((v) => v.status === 'Unpatched').length,
            inRemediationCount: currentVulns.filter((v) => v.status === 'In Remediation').length,
            mitigatedCount: 0,
            patchedCount: currentVulns.filter((v) => v.status === 'Patched').length,
            criticalCount: currentVulns.length,
            criticalOpenCount: currentVulns.filter((v) => v.status !== 'Patched').length,
            highCount: 0,
            mediumCount: 0,
            lowCount: 0,
            impactedAssetsCount: 1,
            dueWithin48hCount: 1,
          },
          teams: ['Platform Infrastructure', 'Data Engineering'],
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/vulnerabilities']);

    // 1. Error banner + retry recovery
    expect(
      await screen.findByText(/Vulnerability feed temporarily unavailable/i),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    expect(
      await screen.findByText(/OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read/i),
    ).toBeInTheDocument();
    expect(screen.getByText('CVE-2026-21488')).toBeInTheDocument();

    // 2. Empty state + Reset Filters
    const searchInput = screen.getByPlaceholderText(
      /Search CVE ID, advisory, package, asset, or team/i,
    );
    fireEvent.change(searchInput, { target: { value: 'missing-cve' } });
    expect(await screen.findByText(/No matching vulnerabilities/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Reset Filters/i }));
    expect(
      await screen.findByText(/OpenSSL TLS 1.3 Handshake Buffer Heap Over-Read/i),
    ).toBeInTheDocument();

    // 3. View CVE details drawer: NVD/OSV intelligence + per-asset patch update
    fireEvent.click(screen.getByRole('button', { name: /View CVE-2026-21488/i }));
    expect(
      await screen.findByText(/OpenSSL TLS 1.3 handshake heap buffer over-read verified via NVD/i),
    ).toBeInTheDocument();
    expect(screen.getByText(/sso-gateway-eu-01\.prod/i)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Patch status for sso-gateway-eu-01\.prod/i), {
      target: { value: 'Patched' },
    });
    expect(
      await screen.findByText(/Updated sso-gateway-eu-01\.prod patch state for CVE-2026-21488/i),
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Close panel/i }));

    // 4. Create new vulnerability with NVD/OSV fetch + asset checkbox linking
    const logButtons = screen.getAllByRole('button', { name: /Log Vulnerability/i });
    fireEvent.click(logButtons[0]);

    fireEvent.change(screen.getByLabelText(/CVE \/ Advisory Identifier/i), {
      target: { value: 'CVE-2024-3094' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Fetch NVD \/ OSV/i }));

    await waitFor(() => {
      expect(screen.getByLabelText(/Advisory Title/i)).toHaveValue(
        'XZ Utils Supply-Chain Backdoor',
      );
    });

    const assetCheckbox = screen.getByLabelText(/pg-primary-eu-01\.prod/i);
    fireEvent.click(assetCheckbox);

    const submitButtons = screen.getAllByRole('button', { name: /Log Vulnerability/i });
    fireEvent.click(submitButtons[submitButtons.length - 1]);

    expect(await screen.findByText(/Logged CVE-2024-3094/i)).toBeInTheDocument();
    expect(requestedUrls.some((u) => u.startsWith('POST /api/v1/vulnerabilities'))).toBe(true);
  });
});
