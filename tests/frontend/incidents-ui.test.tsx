// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthUser, Incident, IncidentComment } from '../../src/types/cyberguard';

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

const INC_1: Incident = {
  id: '10000000-0000-4000-8000-000000000001',
  incidentCode: 'INC-4821',
  title: 'Suspicious OAuth Token Replay on SSO Gateway',
  severity: 'Critical',
  status: 'Investigating',
  vector: 'Identity & Access',
  affectedAsset: 'sso-gateway-eu-01.prod',
  assetId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  assignee: 'Elena Vance',
  assigneeId: ANALYST_USER.id,
  reportedBy: 'Elena Vance (Security Analyst)',
  reporterId: ANALYST_USER.id,
  detectedAt: 'Dec 03, 06:42 UTC',
  slaRemaining: '28m remaining',
  mitreTactic: 'TA0006 · Credential Access',
  summary: 'Repeated refresh token exchanges detected from anomalous ASN.',
  sourceIp: '185.220.101.44',
  commentCount: 2,
};

const INC_2: Incident = {
  id: '10000000-0000-4000-8000-000000000002',
  incidentCode: 'INC-4819',
  title: 'Spear-Phishing Campaign Targeting Finance Payroll',
  severity: 'High',
  status: 'Open',
  vector: 'Email & Phishing',
  affectedAsset: 'mail-relay-02.corp',
  assetId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  assignee: 'Elena Vance',
  assigneeId: ANALYST_USER.id,
  reportedBy: 'David Kim (Employee)',
  reporterId: EMPLOYEE_USER.id,
  detectedAt: 'Dec 03, 03:54 UTC',
  slaRemaining: '1h 45m remaining',
  mitreTactic: 'TA0001 · Initial Access',
  summary: 'Six finance team members received lookalike invoice PDF links.',
  sourceIp: '91.199.212.52',
  commentCount: 1,
};

const PUBLIC_COMMENT: IncidentComment = {
  id: 'c1',
  incidentId: INC_2.id,
  authorId: EMPLOYEE_USER.id,
  authorName: 'David Kim',
  authorRole: 'Employee',
  body: 'Forwarded suspicious email headers to SOC.',
  isInternal: false,
  createdAt: '2026-12-03T04:05:00.000Z',
};

const INTERNAL_COMMENT: IncidentComment = {
  id: 'c2',
  incidentId: INC_2.id,
  authorId: ANALYST_USER.id,
  authorName: 'Elena Vance',
  authorRole: 'Security Analyst',
  body: 'Internal SOC threat intel match on registrar.',
  isInternal: true,
  createdAt: '2026-12-03T04:15:00.000Z',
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

describe('CyberGuard Phase 3: Incidents UI, Comments & RBAC Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = {
      access_token: 'active-token',
      refresh_token: 'active-refresh',
    };
    vi.restoreAllMocks();
  });

  it('handles error state with retry and renders live Supabase incidents with search, filter, sort, and pagination', async () => {
    let pageListCalls = 0;
    const requestedUrls: string[] = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ANALYST_USER });
      }
      if (url.startsWith('/api/v1/incidents/meta')) {
        return makeJsonResponse(200, {
          reportableAssets: [{ id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', hostname: 'mail-relay-02.corp' }],
          assignableAnalysts: [
            { id: ANALYST_USER.id, fullName: ANALYST_USER.fullName, role: 'Security Analyst', department: 'SOC' },
          ],
          vectors: ['Identity & Access', 'Email & Phishing'],
        });
      }
      if (url.startsWith('/api/v1/incidents?')) {
        if (url.includes('limit=5')) {
          pageListCalls += 1;
          if (pageListCalls === 1) {
            return makeJsonResponse(500, {
              error: { code: 'INCIDENTS_QUERY_FAILED', message: 'Database temporarily unavailable' },
            });
          }
        }
        return makeJsonResponse(200, {
          incidents: url.includes('search=nonexistent') ? [] : [INC_1, INC_2],
          pagination: {
            page: 1,
            limit: 5,
            total: url.includes('search=nonexistent') ? 0 : 2,
            totalPages: 1,
          },
          summary: {
            total: 2,
            openCount: 1,
            investigatingCount: 1,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 1,
          },
          vectors: ['Identity & Access', 'Email & Phishing'],
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/incidents']);

    expect(await screen.findByText(/Database temporarily unavailable/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Edit INC-4821/i })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }));

    expect(
      await screen.findByText(/Suspicious OAuth Token Replay on SSO Gateway/i),
    ).toBeInTheDocument();
    expect(screen.getByText('INC-4821')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Edit INC-4821/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete INC-4821/i })).not.toBeInTheDocument();

    // Test search -> empty state + Reset Filters
    const searchInput = screen.getByPlaceholderText(/Search code, title, asset, or analyst/i);
    fireEvent.change(searchInput, { target: { value: 'nonexistent' } });

    expect(await screen.findByText(/No matching incidents found/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /Reset Filters/i }));

    expect(
      await screen.findByText(/Suspicious OAuth Token Replay on SSO Gateway/i),
    ).toBeInTheDocument();

    // Test sort selector triggers API call with sortBy=severity
    fireEvent.change(screen.getByLabelText(/Sort incidents/i), {
      target: { value: 'severity:desc' },
    });

    await waitFor(() => {
      expect(requestedUrls.some((u) => u.includes('sortBy=severity&sortOrder=desc'))).toBe(true);
    });
  });

  it('enforces Admin vs Analyst vs Employee UI controls and comment visibility', async () => {
    // 1. Employee view: no Edit/Delete buttons, no Internal SOC note checkbox, internal comments hidden
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: EMPLOYEE_USER });
      }
      if (url.startsWith('/api/v1/incidents/meta')) {
        return makeJsonResponse(200, {
          reportableAssets: [{ id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', hostname: 'mail-relay-02.corp' }],
          assignableAnalysts: [],
          vectors: ['Email & Phishing'],
        });
      }
      if (url === `/api/v1/incidents/${INC_2.id}` && method === 'GET') {
        return makeJsonResponse(200, {
          incident: INC_2,
          comments: [PUBLIC_COMMENT],
        });
      }
      if (url === `/api/v1/incidents/${INC_2.id}/comments` && method === 'POST') {
        return makeJsonResponse(201, {
          comment: {
            id: 'c3',
            incidentId: INC_2.id,
            authorId: EMPLOYEE_USER.id,
            authorName: EMPLOYEE_USER.fullName,
            authorRole: 'Employee',
            body: 'Additional header log uploaded.',
            isInternal: false,
            createdAt: '2026-12-03T05:00:00.000Z',
          },
        });
      }
      if (url.startsWith('/api/v1/incidents?')) {
        return makeJsonResponse(200, {
          incidents: [INC_2],
          pagination: { page: 1, limit: 5, total: 1, totalPages: 1 },
          summary: {
            total: 1,
            openCount: 1,
            investigatingCount: 0,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 0,
          },
          vectors: ['Email & Phishing'],
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    const empView = await renderApp(['/incidents']);
    expect(await screen.findByText('INC-4819')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Edit INC-4819/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete INC-4819/i })).not.toBeInTheDocument();

    // Open detail drawer as Employee
    fireEvent.click(screen.getByRole('button', { name: /View INC-4819/i }));
    expect(await screen.findByText(/Forwarded suspicious email headers to SOC/i)).toBeInTheDocument();
    expect(screen.queryByText(/Internal SOC note/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Update Response Status/i)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete Incident/i })).not.toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/Add additional context/i), {
      target: { value: 'Additional header log uploaded.' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Post Comment/i }));
    expect(await screen.findByText(/Additional header log uploaded/i)).toBeInTheDocument();

    empView.unmount();

    // 2. Admin view: sees Edit + Delete, creates incident, updates status, posts internal comment, and deletes incident
    let currentIncidents = [INC_1, INC_2];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ADMIN_USER });
      }
      if (url.startsWith('/api/v1/incidents/meta')) {
        return makeJsonResponse(200, {
          reportableAssets: [
            { id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', hostname: 'mail-relay-02.corp', environment: 'Corporate' },
          ],
          assignableAnalysts: [
            { id: ANALYST_USER.id, fullName: ANALYST_USER.fullName, role: 'Security Analyst', department: 'SOC' },
          ],
          vectors: ['Identity & Access', 'Email & Phishing'],
        });
      }
      if (url === '/api/v1/incidents' && method === 'POST') {
        const created: Incident = {
          ...INC_2,
          id: '10000000-0000-4000-8000-000000000099',
          incidentCode: 'INC-4822',
          title: 'Unauthorized S3 Policy Drift',
          severity: 'Critical',
          status: 'Open',
        };
        currentIncidents = [created, ...currentIncidents];
        return makeJsonResponse(201, { incident: created });
      }
      if (url === `/api/v1/incidents/${INC_2.id}` && method === 'GET') {
        return makeJsonResponse(200, {
          incident: INC_2,
          comments: [PUBLIC_COMMENT, INTERNAL_COMMENT],
        });
      }
      if (url === `/api/v1/incidents/${INC_2.id}` && method === 'PATCH') {
        const updated = { ...INC_2, status: 'Contained' as const };
        currentIncidents = currentIncidents.map((i) => (i.id === INC_2.id ? updated : i));
        return makeJsonResponse(200, { incident: updated });
      }
      if (url === `/api/v1/incidents/${INC_2.id}` && method === 'DELETE') {
        currentIncidents = currentIncidents.filter((i) => i.id !== INC_2.id);
        return makeJsonResponse(200, { message: 'Incident deleted successfully', id: INC_2.id });
      }
      if (url.startsWith('/api/v1/incidents?')) {
        return makeJsonResponse(200, {
          incidents: currentIncidents,
          pagination: { page: 1, limit: 5, total: currentIncidents.length, totalPages: 1 },
          summary: {
            total: currentIncidents.length,
            openCount: 1,
            investigatingCount: 1,
            containedCount: 0,
            resolvedCount: 0,
            criticalActiveCount: 1,
          },
          vectors: ['Identity & Access', 'Email & Phishing'],
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/incidents']);

    expect(await screen.findByRole('button', { name: /Edit INC-4819/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Delete INC-4819/i })).toBeInTheDocument();

    // Open detail drawer as Admin -> see internal comment & status controls
    fireEvent.click(screen.getByRole('button', { name: /View INC-4819/i }));
    expect(await screen.findByText(/Internal SOC threat intel match/i)).toBeInTheDocument();
    expect(screen.getByText(/Internal SOC note \(hidden from employees\)/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Contained$/i }));
    expect(await screen.findByText(/Status updated to Contained/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Close panel/i }));

    // Delete INC-4819 via inline confirmation
    fireEvent.click(screen.getByRole('button', { name: /Delete INC-4819/i }));
    fireEvent.click(screen.getByRole('button', { name: /^Confirm$/i }));
    expect(await screen.findByText(/Deleted incident INC-4819/i)).toBeInTheDocument();

    // Create a new incident via ReportIncidentDrawer
    fireEvent.click(screen.getByRole('button', { name: /Create Incident/i }));
    fireEvent.change(screen.getByLabelText(/Incident Title/i), {
      target: { value: 'Unauthorized S3 Policy Drift' },
    });
    fireEvent.change(screen.getByLabelText(/Observation Details/i), {
      target: { value: 'Bucket ACL opened outside Terraform CI workflow.' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Submit Report/i }));

    expect(await screen.findByText(/Submitted INC-4822/i)).toBeInTheDocument();
  });
});
