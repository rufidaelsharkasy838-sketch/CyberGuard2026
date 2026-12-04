// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  AuditLogEntry,
  AuditLogsListResponse,
  AuthUser,
} from '../../src/types/cyberguard';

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

const LIVE_LOGS: AuditLogEntry[] = [
  {
    id: 'audit-uuid-1',
    timestamp: '2026-12-03 11:30:00 UTC',
    createdAt: '2026-12-03T11:30:00.000Z',
    actorId: '22222222-2222-4222-8222-222222222222',
    actor: 'Elena Vance',
    actorRole: 'Security Analyst',
    action: 'INCIDENT_STATUS_UPDATED',
    category: 'Incidents',
    resource: 'incidents/INC-901',
    resourceType: 'incidents',
    ipAddress: '198.51.100.77',
    outcome: 'Success',
    detail: 'Transitioned INC-901 to Contained after gateway token revocation.',
    metadata: { status: 'Contained' },
  },
  {
    id: 'audit-uuid-2',
    timestamp: '2026-12-03 10:15:00 UTC',
    createdAt: '2026-12-03T10:15:00.000Z',
    actorId: '33333333-3333-4333-8333-333333333333',
    actor: 'David Kim',
    actorRole: 'Employee',
    action: 'VULNERABILITY_ACCESS_BLOCKED',
    category: 'Vulnerabilities',
    resource: 'vulnerabilities',
    resourceType: 'vulnerabilities',
    ipAddress: '203.0.113.55',
    outcome: 'Blocked',
    detail: 'Blocked Employee attempt to access CVE remediation queue.',
    metadata: { route: '/api/v1/vulnerabilities' },
  },
  {
    id: 'audit-uuid-3',
    timestamp: '2026-12-03 09:05:00 UTC',
    createdAt: '2026-12-03T09:05:00.000Z',
    actorId: '11111111-1111-4111-8111-111111111111',
    actor: 'Sophia Alvarez',
    actorRole: 'Admin',
    action: 'USER_MFA_REQUIRED',
    category: 'Users & Access',
    resource: 'users/USR-12',
    resourceType: 'users',
    ipAddress: '10.10.2.15',
    outcome: 'Warning',
    detail: 'Triggered MFA re-verification policy for privileged account.',
    metadata: {},
  },
];

function makeAuditResponse(
  logs: AuditLogEntry[],
  page = 1,
  limit = 15,
  total = logs.length,
): AuditLogsListResponse {
  return {
    logs,
    pagination: {
      page,
      limit,
      total,
      totalPages: Math.max(1, Math.ceil(total / limit)),
    },
    summary: {
      total: 18,
      successCount: 15,
      blockedCount: 2,
      warningCount: 1,
    },
    actors: [
      { key: '33333333-3333-4333-8333-333333333333', label: 'David Kim', role: 'Employee' },
      { key: '22222222-2222-4222-8222-222222222222', label: 'Elena Vance', role: 'Security Analyst' },
      { key: '11111111-1111-4111-8111-111111111111', label: 'Sophia Alvarez', role: 'Admin' },
    ],
    categories: [
      'Authentication',
      'Incidents',
      'Vulnerabilities',
      'Users & Access',
      'Notifications',
      'Analytics & Audit',
      'System',
    ],
    resourceTypes: [
      'auth',
      'incidents',
      'vulnerabilities',
      'users',
      'notifications',
      'analytics',
      'audit-logs',
      'system',
    ],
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

describe('CyberGuard Phase 7: AuditLogsPage & Live Admin Timeline UI Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = {
      access_token: 'admin-token',
      refresh_token: 'admin-refresh',
    };
    vi.restoreAllMocks();
    if (!window.URL.createObjectURL) {
      window.URL.createObjectURL = vi.fn(() => 'blob:mock-audit-csv');
    }
    if (!window.URL.revokeObjectURL) {
      window.URL.revokeObjectURL = vi.fn();
    }
  });

  it('loads live audit logs with error/retry recovery, filtering, pagination, read-only drawer, and CSV export', async () => {
    let firstAuditListCall = true;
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
      if (url.startsWith('/api/v1/analytics')) {
        return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not needed' } });
      }
      if (url.startsWith('/api/v1/audit-logs/export')) {
        return makeJsonResponse(200, {
          filename: 'cyberguard-audit-logs-2026-12-03.csv',
          csv: 'ID,Action\naudit-uuid-1,INCIDENT_STATUS_UPDATED',
          exportedCount: 1,
          generatedAt: '2026-12-03T12:00:00.000Z',
        });
      }
      if (url.startsWith('/api/v1/audit-logs?')) {
        if (firstAuditListCall) {
          firstAuditListCall = false;
          return makeJsonResponse(500, {
            error: { code: 'AUDIT_LOGS_QUERY_FAILED', message: 'Audit ledger temporarily unreachable' },
          });
        }
        const parsed = new URL(url, 'http://localhost');
        const page = Number(parsed.searchParams.get('page') ?? '1');
        const search = parsed.searchParams.get('search') ?? '';
        const outcome = parsed.searchParams.get('outcome') ?? 'All';
        const category = parsed.searchParams.get('category') ?? 'All';
        const actor = parsed.searchParams.get('actor') ?? 'All';
        const resourceType = parsed.searchParams.get('resourceType') ?? 'All';

        if (search === 'no-such-ip-address') {
          return makeJsonResponse(200, makeAuditResponse([], 1, 15, 0));
        }

        const filtered = LIVE_LOGS.filter((item) => {
          if (outcome !== 'All' && item.outcome !== outcome) return false;
          if (category !== 'All' && item.category !== category) return false;
          if (actor !== 'All' && item.actorId !== actor) return false;
          if (resourceType !== 'All' && item.resourceType !== resourceType) return false;
          return true;
        });

        return makeJsonResponse(200, makeAuditResponse(filtered, page, 15, 18));
      }

      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/audit-logs']);

    // Error banner & Retry recovery
    expect(await screen.findByText('Audit ledger temporarily unreachable')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /^Retry$/i }));

    expect(await screen.findByText('INCIDENT_STATUS_UPDATED')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.77')).toBeInTheDocument();
    expect(screen.getByText('VULNERABILITY_ACCESS_BLOCKED')).toBeInTheDocument();

    // Pagination Next button triggers page=2 query
    fireEvent.click(screen.getByRole('button', { name: /Next/i }));
    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes('/api/v1/audit-logs?page=2'))).toBe(true);
    });

    // Filter by Outcome = Blocked & Category = Vulnerabilities & Actor = David Kim
    fireEvent.click(screen.getByRole('button', { name: /^Blocked$/i }));
    fireEvent.change(screen.getByLabelText('Action Category'), {
      target: { value: 'Vulnerabilities' },
    });
    fireEvent.change(screen.getByLabelText('Actor'), {
      target: { value: '33333333-3333-4333-8333-333333333333' },
    });
    fireEvent.change(screen.getByLabelText('Resource Type'), {
      target: { value: 'vulnerabilities' },
    });

    await waitFor(() => {
      expect(
        requestedUrls.some(
          (u) =>
            u.includes('outcome=Blocked') &&
            u.includes('category=Vulnerabilities') &&
            u.includes('resourceType=vulnerabilities'),
        ),
      ).toBe(true);
    });

    // Empty state + Reset Filters
    fireEvent.change(screen.getByLabelText('Search audit logs'), {
      target: { value: 'no-such-ip-address' },
    });
    expect(await screen.findByText('No matching audit log records')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Reset Filters/i }));

    expect(await screen.findByText('INCIDENT_STATUS_UPDATED')).toBeInTheDocument();

    // Open read-only forensic inspection drawer and verify no mutation controls exist
    fireEvent.click(screen.getByRole('button', { name: /Inspect INCIDENT_STATUS_UPDATED/i }));
    expect(
      await screen.findByText(/Read-only forensic record\. Modifications and deletions are blocked/i),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Edit/i })).not.toBeInTheDocument();

    // Export CSV
    fireEvent.click(screen.getByRole('button', { name: /Export CSV/i }));
    expect(
      await screen.findByText(
        /Exported 1 audit log record\(s\) \(cyberguard-audit-logs-2026-12-03\.csv\)\./i,
      ),
    ).toBeInTheDocument();
  });

  it('wires AdminDashboard Recent Activity Timeline to live /api/v1/audit-logs without mock data', async () => {
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);

      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ADMIN_USER });
      }
      if (url.startsWith('/api/v1/audit-logs?')) {
        return makeJsonResponse(200, makeAuditResponse(LIVE_LOGS.slice(0, 2), 1, 5, 2));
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
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/dashboard']);

    expect(await screen.findByText(/Recent Activity Timeline/i)).toBeInTheDocument();
    expect(await screen.findByText('incidents/INC-901')).toBeInTheDocument();
    expect(screen.getByText('incident status updated')).toBeInTheDocument();
    // Ensure old mockData entries are completely absent
    expect(screen.queryByText('Moved INC-2026-0412 to Investigating')).not.toBeInTheDocument();
    expect(
      requestedUrls.some((u) => u.includes('/api/v1/audit-logs?limit=5&page=1&source=dashboard')),
    ).toBe(true);
  });

  it('prevents Security Analyst from accessing /audit-logs route', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ANALYST_USER });
      }
      return makeJsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Access denied' } });
    });

    await renderApp(['/audit-logs']);

    expect(await screen.findByRole('heading', { name: /Access Restricted/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Audit Logs/i })).not.toBeInTheDocument();
  });
});
