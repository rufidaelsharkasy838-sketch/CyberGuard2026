// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AnalyticsResponseDto, AuthUser } from '../../src/types/cyberguard';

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

const ANALYST_USER: AuthUser = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'analyst@cyberguard.io',
  fullName: 'Elena Vance',
  role: 'Security Analyst',
  department: 'SOC Operations',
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

function makeAnalyticsReport(
  role: AuthUser['role'],
  range: '7d' | '30d' | '90d' | 'custom',
): AnalyticsResponseDto {
  const isAdmin = role === 'Admin';
  const isAnalyst = role === 'Security Analyst';
  const isEmployee = role === 'Employee';

  return {
    scope: isAdmin ? 'organization' : isAnalyst ? 'security' : 'personal',
    window: {
      range,
      startDate: '2026-11-04',
      endDate: '2026-12-03',
      days: range === '7d' ? 7 : range === '90d' ? 90 : 30,
    },
    permissions: {
      canViewOrganizationGovernance: isAdmin,
      canViewVulnerabilities: isAdmin || isAnalyst,
      canExport: true,
    },
    incidents: {
      totalInRange: isEmployee ? 2 : range === '7d' ? 3 : 6,
      allTimeTotal: isEmployee ? 2 : 8,
      activeCount: isEmployee ? 1 : 2,
      openCount: 1,
      investigatingCount: isEmployee ? 0 : 1,
      containedCount: 0,
      resolvedCount: isEmployee ? 1 : 4,
      criticalActiveCount: isEmployee ? 0 : 1,
      bySeverity: isEmployee
        ? { Critical: 0, High: 1, Medium: 1, Low: 0 }
        : { Critical: 2, High: 2, Medium: 1, Low: 1 },
      byStatus: isEmployee
        ? { Open: 1, Investigating: 0, Contained: 0, Resolved: 1 }
        : { Open: 1, Investigating: 1, Contained: 0, Resolved: 4 },
      byCategory: isEmployee
        ? [{ label: 'Phishing & Social', count: 2, share: 100 }]
        : [
            { label: 'Identity & Access', count: 3, share: 50 },
            { label: 'Phishing & Social', count: 3, share: 50 },
          ],
      slaCompliancePct: isEmployee ? 100 : 88.5,
      containmentRatePct: isEmployee ? 50 : 66.7,
      mttrMinutes: isEmployee ? 25 : 42,
      mttrDisplay: isEmployee ? '25m' : '42m',
      trend: [
        {
          label: 'Dec 01',
          startDate: '2026-12-01',
          endDate: '2026-12-01',
          incidents: isEmployee ? 1 : 2,
          resolved: 1,
          critical: isEmployee ? 0 : 1,
        },
        {
          label: 'Dec 03',
          startDate: '2026-12-03',
          endDate: '2026-12-03',
          incidents: isEmployee ? 1 : 4,
          resolved: isEmployee ? 0 : 3,
          critical: isEmployee ? 0 : 1,
        },
      ],
    },
    vulnerabilities:
      isAdmin || isAnalyst
        ? {
            total: 4,
            discoveredInRange: 3,
            bySeverity: { Critical: 1, High: 2, Medium: 1, Low: 0 },
            byStatus: { Unpatched: 1, 'In Remediation': 1, Mitigated: 1, Patched: 1 },
            patchingProgressPct: 50,
            strictlyPatchedPct: 25,
            averageCvss: 8.1,
            dueWithin48hCount: 1,
            affectedAssets: {
              totalAssets: 5,
              impactedAssetsCount: 2,
              totalLinksCount: 4,
              patchedLinksCount: 2,
              unpatchedLinksCount: 2,
              assetPatchCoveragePct: 50,
              byEnvironment: [
                { environment: 'Production', assetCount: 3, impactedCount: 2 },
                { environment: 'Corporate', assetCount: 2, impactedCount: 0 },
              ],
              topImpactedAssets: [
                {
                  assetId: 'asset-1',
                  hostname: 'edge-gw-01.prod',
                  environment: 'Production',
                  criticality: 'Critical',
                  ownerTeam: 'Platform Edge',
                  unpatchedCount: 2,
                  totalLinkedCount: 3,
                  criticalCount: 1,
                },
              ],
            },
            trend: [
              {
                label: 'Dec 01',
                startDate: '2026-12-01',
                endDate: '2026-12-01',
                discovered: 2,
                patched: 1,
                criticalHigh: 2,
              },
              {
                label: 'Dec 03',
                startDate: '2026-12-03',
                endDate: '2026-12-03',
                discovered: 1,
                patched: 0,
                criticalHigh: 1,
              },
            ],
          }
        : null,
    governance: isAdmin
      ? {
          totalUsers: 12,
          activeUsers: 11,
          mfaAdoptionPct: 91.7,
          auditEventsInRange: 48,
          blockedActionsInRange: 3,
        }
      : null,
    personalAlerts: isEmployee ? { total: 4, unreadCount: 1 } : null,
    generatedAt: '2026-12-03T12:00:00.000Z',
  };
}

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

describe('CyberGuard Phase 6: AnalyticsPage & Live Dashboard Chart Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = {
      access_token: 'active-token',
      refresh_token: 'active-refresh',
    };
    vi.restoreAllMocks();
    if (!window.URL.createObjectURL) {
      window.URL.createObjectURL = vi.fn(() => 'blob:mock-url');
    }
    if (!window.URL.revokeObjectURL) {
      window.URL.revokeObjectURL = vi.fn();
    }
  });

  it('handles analytics API failure with Retry, date-range filtering, custom ranges, and CSV export for Admin', async () => {
    let pageAnalyticsCalls = 0;
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);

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
        });
      }
      if (url.startsWith('/api/v1/notifications')) {
        return makeJsonResponse(200, {
          notifications: [],
          pagination: { page: 1, limit: 1, total: 0, totalPages: 1 },
          summary: { total: 0, unreadCount: 0, readCount: 0, criticalUnreadCount: 0 },
        });
      }
      if (url.startsWith('/api/v1/vulnerabilities')) {
        return makeJsonResponse(200, {
          vulnerabilities: [],
          pagination: { page: 1, limit: 5, total: 0, totalPages: 1 },
        });
      }
      if (url.startsWith('/api/v1/analytics/export')) {
        return makeJsonResponse(200, {
          filename: 'cyberguard-analytics-organization-30d.csv',
          csv: 'Section,Metric,Value\nMetadata,Scope,organization',
          generatedAt: '2026-12-03T12:00:00.000Z',
        });
      }
      if (url.startsWith('/api/v1/analytics?')) {
        if (url.includes('range=30d')) {
          pageAnalyticsCalls += 1;
          if (pageAnalyticsCalls === 1) {
            return makeJsonResponse(500, {
              error: { code: 'ANALYTICS_QUERY_FAILED', message: 'Analytics service unavailable' },
            });
          }
        }
        const parsed = new URL(url, 'http://localhost');
        const range = (parsed.searchParams.get('range') ?? '30d') as
          | '7d'
          | '30d'
          | '90d'
          | 'custom';
        return makeJsonResponse(200, makeAnalyticsReport('Admin', range));
      }

      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/analytics']);

    // Error state + Retry recovery
    expect(await screen.findByText('Analytics service unavailable')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Retry$/i }));

    expect(
      await screen.findByRole('heading', { name: /Organization-Wide Security Analytics/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('edge-gw-01.prod')).toBeInTheDocument();
    expect(screen.getByText('Organization Governance & Audit Telemetry')).toBeInTheDocument();
    expect(screen.getByText('91.7%')).toBeInTheDocument();

    // Switch preset to 7 Days
    fireEvent.click(screen.getByRole('button', { name: '7 Days' }));
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes('/api/v1/analytics?range=7d'))).toBe(true);
    });

    // Switch to Custom range and apply dates
    fireEvent.click(screen.getByRole('button', { name: 'Custom' }));
    fireEvent.change(screen.getByLabelText('Start Date'), {
      target: { value: '2026-11-10' },
    });
    fireEvent.change(screen.getByLabelText('End Date'), {
      target: { value: '2026-11-25' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Range' }));

    await waitFor(() => {
      expect(
        requestedUrls.some((u) =>
          u.includes('range=custom&startDate=2026-11-10&endDate=2026-11-25'),
        ),
      ).toBe(true);
    });

    // Export CSV summary
    fireEvent.click(screen.getByRole('button', { name: /Export Summary/i }));
    await waitFor(() => {
      expect(
        screen.getByText(/Exported analytics summary \(cyberguard-analytics-organization-30d\.csv\)\./i),
      ).toBeInTheDocument();
    });
  });

  it('enforces role-scoped AnalyticsPage sections for Security Analyst vs Employee', async () => {
    let activeUser: AuthUser = ANALYST_USER;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: activeUser });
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
        });
      }
      if (url.startsWith('/api/v1/notifications')) {
        return makeJsonResponse(200, {
          notifications: [],
          pagination: { page: 1, limit: 1, total: 0, totalPages: 1 },
          summary: { total: 0, unreadCount: 0, readCount: 0, criticalUnreadCount: 0 },
        });
      }
      if (url.startsWith('/api/v1/vulnerabilities')) {
        return makeJsonResponse(200, {
          vulnerabilities: [],
          pagination: { page: 1, limit: 5, total: 0, totalPages: 1 },
        });
      }
      if (url.startsWith('/api/v1/analytics?')) {
        return makeJsonResponse(200, makeAnalyticsReport(activeUser.role, '30d'));
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    const analystRender = await renderApp(['/analytics']);

    expect(
      await screen.findByRole('heading', { name: /SOC Security Intelligence & Remediation/i }),
    ).toBeInTheDocument();
    // Analyst sees Vulnerabilities + Assets, NOT Admin Governance
    expect(
      await screen.findByText('Vulnerability & Asset Exposure Analytics'),
    ).toBeInTheDocument();
    expect(screen.getByText('edge-gw-01.prod')).toBeInTheDocument();
    expect(screen.queryByText('Organization Governance & Audit Telemetry')).toBeNull();

    analystRender.unmount();

    // Employee sees ONLY personal analytics and unread alerts, never Vulnerability or Governance
    activeUser = EMPLOYEE_USER;
    await renderApp(['/analytics']);

    expect(
      await screen.findByRole('heading', { name: /Personal Security Reporting Analytics/i }),
    ).toBeInTheDocument();
    expect(await screen.findByText('My Unread Alerts')).toBeInTheDocument();
    expect(screen.queryByText('Vulnerability & Asset Exposure Analytics')).toBeNull();
    expect(screen.queryByText('Organization Governance & Audit Telemetry')).toBeNull();
  });

  it('wires AdminDashboard and AnalystDashboard charts to live /api/v1/analytics data and range controls', async () => {
    let activeUser: AuthUser = ADMIN_USER;
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);

      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: activeUser });
      }
      if (url.startsWith('/api/v1/incidents')) {
        return makeJsonResponse(200, {
          incidents: [
            {
              id: 'inc-1',
              incidentCode: 'INC-900',
              title: 'Live Token Replay Detection',
              severity: 'Critical',
              status: 'Open',
              vector: 'Identity & Access',
              affectedAsset: 'edge-gw-01.prod',
              assignee: 'Elena Vance',
              reportedBy: 'SOC',
              detectedAt: '5m ago',
              slaRemaining: '25m',
              mitreTactic: 'Credential Access',
              summary: 'Token replay detected',
              sourceIp: '198.51.100.77',
            },
          ],
          pagination: { page: 1, limit: 25, total: 1, totalPages: 1 },
          summary: {
            total: 1,
            openCount: 1,
            investigatingCount: 0,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 1,
          },
          vectors: ['Identity & Access'],
        });
      }
      if (url.startsWith('/api/v1/notifications')) {
        return makeJsonResponse(200, {
          notifications: [],
          pagination: { page: 1, limit: 1, total: 0, totalPages: 1 },
          summary: { total: 0, unreadCount: 0, readCount: 0, criticalUnreadCount: 0 },
        });
      }
      if (url.startsWith('/api/v1/vulnerabilities')) {
        return makeJsonResponse(200, {
          vulnerabilities: [],
          pagination: { page: 1, limit: 5, total: 0, totalPages: 1 },
          summary: {
            total: 4,
            unpatchedCount: 2,
            strictlyUnpatchedCount: 1,
            inRemediationCount: 1,
            mitigatedCount: 1,
            patchedCount: 1,
            criticalCount: 1,
            criticalOpenCount: 1,
            highCount: 2,
            mediumCount: 1,
            lowCount: 0,
            impactedAssetsCount: 2,
            dueWithin48hCount: 1,
          },
        });
      }
      if (url.startsWith('/api/v1/analytics?')) {
        const parsed = new URL(url, 'http://localhost');
        const range = (parsed.searchParams.get('range') ?? '7d') as '7d' | '30d';
        return makeJsonResponse(200, makeAnalyticsReport(activeUser.role, range));
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    const adminRender = await renderApp(['/dashboard']);
    expect(await screen.findByText(/Welcome back, Sophia Alvarez/i)).toBeInTheDocument();
    expect(await screen.findByText('66.7% contained')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Last 30 Days' }));
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes('/api/v1/analytics?range=30d'))).toBe(true);
    });

    adminRender.unmount();

    activeUser = ANALYST_USER;
    await renderApp(['/analyst']);
    expect(await screen.findByText(/Security Analyst Workspace/i)).toBeInTheDocument();
    expect(await screen.findByText('198.51.100.77')).toBeInTheDocument();
    expect(screen.getByText('42m')).toBeInTheDocument();
  });
});
