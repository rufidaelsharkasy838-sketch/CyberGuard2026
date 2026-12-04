// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthUser, NotificationItem } from '../../src/types/cyberguard';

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

const NOTIF_1: NotificationItem = {
  id: '70000000-0000-4000-8000-000000000001',
  userId: ANALYST_USER.id,
  title: 'INC-4821 SLA Escalation',
  description: 'Critical SSO incident approaching 1h containment SLA.',
  severity: 'Critical',
  category: 'SLA Escalation',
  timestamp: '12m ago',
  read: false,
  targetResource: 'incidents',
  targetPage: 'incidents',
};

const NOTIF_2: NotificationItem = {
  id: '70000000-0000-4000-8000-000000000002',
  userId: ANALYST_USER.id,
  title: 'CVE-2026-21488 OpenSSL Advisory',
  description: 'CVSS 9.8 vulnerability linked to 2 production gateways.',
  severity: 'High',
  category: 'Vulnerability',
  timestamp: '1h ago',
  read: false,
  targetResource: 'vulnerabilities',
  targetPage: 'vulnerabilities',
};

const NOTIF_EMP_INCIDENT: NotificationItem = {
  id: '70000000-0000-4000-8000-000000000003',
  userId: EMPLOYEE_USER.id,
  title: 'INC-4819 Investigation Update',
  description: 'Your phishing report is being investigated by SOC.',
  severity: 'High',
  category: 'Threat Alert',
  timestamp: '20m ago',
  read: false,
  targetResource: 'incidents',
  targetPage: 'incidents',
};

const NOTIF_EMP_RESTRICTED_TARGET: NotificationItem = {
  id: '70000000-0000-4000-8000-000000000004',
  userId: EMPLOYEE_USER.id,
  title: 'Access Governance Notice',
  description: 'Quarterly MFA review schedule published.',
  severity: 'Low',
  category: 'Access Control',
  timestamp: '2h ago',
  read: true,
  targetResource: 'users',
  targetPage: 'users',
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

describe('CyberGuard Phase 5: Notifications UI & Badge Sync Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = {
      access_token: 'active-token',
      refresh_token: 'active-refresh',
    };
    vi.restoreAllMocks();
  });

  it('handles API error with retry, filters/searches notifications, marks single and all notifications read, and syncs badges', async () => {
    let inboxItems: NotificationItem[] = [NOTIF_1, NOTIF_2];
    let pageCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ANALYST_USER });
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
      if (url.startsWith('/api/v1/vulnerabilities')) {
        return makeJsonResponse(200, {
          vulnerabilities: [],
          pagination: { page: 1, limit: 5, total: 0, totalPages: 1 },
        });
      }
      if (url.startsWith('/api/v1/notifications/meta')) {
        return makeJsonResponse(200, {
          canDispatch: true,
          allowedCategories: ['Threat Alert', 'Vulnerability', 'SLA Escalation'],
          allowedRoles: ['Admin', 'Security Analyst'],
          severities: ['Critical', 'High', 'Medium', 'Low'],
          recipients: [
            {
              id: ADMIN_USER.id,
              fullName: ADMIN_USER.fullName,
              role: 'Admin',
              department: 'Executive Security',
            },
          ],
        });
      }
      if (url === `/api/v1/notifications/${NOTIF_1.id}/read` && method === 'PATCH') {
        inboxItems = inboxItems.map((n) => (n.id === NOTIF_1.id ? { ...n, read: true } : n));
        const unreadCount = inboxItems.filter((n) => !n.read).length;
        return makeJsonResponse(200, {
          notification: { ...NOTIF_1, read: true },
          summary: {
            total: inboxItems.length,
            unreadCount,
            readCount: inboxItems.length - unreadCount,
            criticalUnreadCount: 0,
          },
        });
      }
      if (url === '/api/v1/notifications/read-all' && method === 'PATCH') {
        const prevUnread = inboxItems.filter((n) => !n.read).length;
        inboxItems = inboxItems.map((n) => ({ ...n, read: true }));
        return makeJsonResponse(200, {
          updatedCount: prevUnread,
          summary: {
            total: inboxItems.length,
            unreadCount: 0,
            readCount: inboxItems.length,
            criticalUnreadCount: 0,
          },
        });
      }
      if (url.startsWith('/api/v1/notifications?')) {
        if (url.includes('limit=6')) {
          pageCalls += 1;
          if (pageCalls === 1) {
            return makeJsonResponse(500, {
              error: { code: 'NOTIFICATIONS_QUERY_FAILED', message: 'Notifications query failed' },
            });
          }
        }
        const parsed = new URL(url, 'http://localhost');
        const filter = parsed.searchParams.get('filter') ?? 'all';
        const category = parsed.searchParams.get('category') ?? 'All';
        const search = (parsed.searchParams.get('search') ?? '').toLowerCase();

        const filtered = inboxItems.filter((n) => {
          if (filter === 'unread' && n.read) return false;
          if (filter === 'read' && !n.read) return false;
          if (category !== 'All' && n.category !== category) return false;
          if (search && !`${n.title} ${n.description}`.toLowerCase().includes(search)) return false;
          return true;
        });

        const unreadCount = inboxItems.filter((n) => !n.read).length;
        const criticalUnreadCount = inboxItems.filter(
          (n) => !n.read && n.severity === 'Critical',
        ).length;

        return makeJsonResponse(200, {
          notifications: filtered,
          pagination: {
            page: 1,
            limit: 6,
            total: filtered.length,
            totalPages: 1,
          },
          summary: {
            total: inboxItems.length,
            unreadCount,
            readCount: inboxItems.length - unreadCount,
            criticalUnreadCount,
          },
        });
      }

      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/notifications']);

    // Error banner & Retry recovery
    await waitFor(() => {
      expect(screen.getByText('Notifications query failed')).toBeTruthy();
    });
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    await waitFor(() => {
      expect(screen.getByText('INC-4821 SLA Escalation')).toBeTruthy();
      expect(screen.getByText('CVE-2026-21488 OpenSSL Advisory')).toBeTruthy();
    });

    // Mark first notification read -> shows success banner & decrements unread count
    const markReadButtons = screen.getAllByRole('button', { name: /Mark Read/i });
    fireEvent.click(markReadButtons[0]);

    await waitFor(() => {
      expect(screen.getByText(/Marked "INC-4821 SLA Escalation" as read\./i)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Unread (1)' })).toBeTruthy();
    });

    // Search triggers empty state + Reset Filters
    const searchInput = screen.getByLabelText('Search notifications');
    fireEvent.change(searchInput, { target: { value: 'unmatched-term' } });

    await waitFor(() => {
      expect(screen.getByText('No matching notifications')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Reset Filters/i }));
    await waitFor(() => {
      expect(screen.getByText('CVE-2026-21488 OpenSSL Advisory')).toBeTruthy();
    });

    // Mark all read -> clears remaining unread count
    fireEvent.click(screen.getByRole('button', { name: /Mark All Read/i }));

    await waitFor(() => {
      expect(screen.getByText(/Marked 1 unread notification\(s\) as read\./i)).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Unread (0)' })).toBeTruthy();
    });
  });

  it('restricts Employee UI controls and lets Security Analyst dispatch role-scoped alerts via drawer', async () => {
    let activeUser: AuthUser = EMPLOYEE_USER;
    let postedBody: Record<string, unknown> | null = null;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';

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
          reportableAssets: [],
          assignableAnalysts: [],
        });
      }
      if (url.startsWith('/api/v1/notifications/meta')) {
        return makeJsonResponse(200, {
          canDispatch: activeUser.role !== 'Employee',
          allowedCategories: ['Threat Alert', 'Vulnerability', 'SLA Escalation'],
          allowedRoles: ['Admin', 'Security Analyst'],
          severities: ['Critical', 'High', 'Medium', 'Low'],
          recipients: [
            {
              id: ADMIN_USER.id,
              fullName: ADMIN_USER.fullName,
              role: 'Admin',
              department: 'Executive Security',
            },
          ],
        });
      }
      if (url === '/api/v1/notifications' && method === 'POST') {
        postedBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
        return makeJsonResponse(201, {
          createdCount: 1,
          notifications: [NOTIF_1],
        });
      }
      if (url.startsWith('/api/v1/notifications?')) {
        const items =
          activeUser.role === 'Employee'
            ? [NOTIF_EMP_INCIDENT, NOTIF_EMP_RESTRICTED_TARGET]
            : [NOTIF_1];
        return makeJsonResponse(200, {
          notifications: items,
          pagination: { page: 1, limit: 6, total: items.length, totalPages: 1 },
          summary: {
            total: items.length,
            unreadCount: items.filter((i) => !i.read).length,
            readCount: items.filter((i) => i.read).length,
            criticalUnreadCount: 0,
          },
        });
      }

      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    const empRender = await renderApp(['/notifications']);

    await waitFor(() => {
      expect(screen.getByText('INC-4819 Investigation Update')).toBeTruthy();
      expect(screen.getByText('Access Governance Notice')).toBeTruthy();
    });

    // Employee must NOT see Dispatch Alert button and sees Restricted Target for /users target
    expect(screen.queryByRole('button', { name: /Dispatch Alert/i })).toBeNull();
    expect(screen.getByText('Restricted Target')).toBeTruthy();
    expect(screen.getAllByRole('button', { name: /View Target/i })).toHaveLength(1);

    empRender.unmount();

    // Re-render as Security Analyst to verify Dispatch Alert drawer scoping and submission
    activeUser = ANALYST_USER;
    await renderApp(['/notifications']);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Dispatch Alert/i })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Dispatch Alert/i }));

    const dialog = await screen.findByRole('dialog');
    // Analyst should NOT see Employee target role option or Access Control category
    expect(within(dialog).queryByRole('button', { name: 'Employee' })).toBeNull();
    expect(within(dialog).queryByRole('option', { name: 'Access Control' })).toBeNull();

    fireEvent.change(within(dialog).getByLabelText('Notification Title'), {
      target: { value: 'Urgent IOC Sweep Required' },
    });
    fireEvent.change(within(dialog).getByLabelText('Description & Action Guidance'), {
      target: { value: 'Check auth gateway logs for suspicious refresh tokens.' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: /Send Notification/i }));

    await waitFor(() => {
      expect(postedBody).not.toBeNull();
      expect(postedBody?.title).toBe('Urgent IOC Sweep Required');
      expect(screen.getByText(/Dispatched "Urgent IOC Sweep Required" to 1 recipient\(s\)\./i)).toBeTruthy();
    });
  });
});
