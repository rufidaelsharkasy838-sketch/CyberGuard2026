// @vitest-environment jsdom
import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthUser } from '../../src/types/cyberguard';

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

const mockSupabaseState = {
  persistedSession: null as { access_token: string; refresh_token: string } | null,
  signOutCalls: 0,
  setSessionCalls: 0,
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
      setSession: vi.fn(async (session: { access_token: string; refresh_token: string }) => {
        mockSupabaseState.setSessionCalls += 1;
        mockSupabaseState.persistedSession = session;
        return { data: { session }, error: null };
      }),
      refreshSession: vi.fn(async () => ({
        data: { session: null },
        error: { message: 'Not available' },
      })),
      signOut: vi.fn(async () => {
        mockSupabaseState.signOutCalls += 1;
        mockSupabaseState.persistedSession = null;
        return { error: null };
      }),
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

describe('CyberGuard Frontend Auth, Session & RBAC UI Tests', () => {
  beforeEach(() => {
    mockSupabaseState.persistedSession = null;
    mockSupabaseState.signOutCalls = 0;
    mockSupabaseState.setSessionCalls = 0;
    vi.restoreAllMocks();
  });

  it('redirects unauthenticated visitors from protected routes to /login', async () => {
    await renderApp(['/users']);

    expect(await screen.findByRole('heading', { name: /Sign in to CyberGuard/i })).toBeInTheDocument();
  });

  it('logs in through /api/v1/auth/login and navigates to role dashboard', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/login')) {
        return makeJsonResponse(200, {
          session: {
            access_token: 'tok-analyst',
            refresh_token: 'ref-analyst',
            expires_at: 9999999999,
            expires_in: 3600,
            token_type: 'bearer',
          },
          user: ANALYST_USER,
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/login']);

    fireEvent.change(screen.getByLabelText(/Corporate Email/i), {
      target: { value: 'analyst@cyberguard.io' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'ValidPass123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Sign In$/i }));

    expect(await screen.findByText(/Security Analyst Workspace/i)).toBeInTheDocument();
    expect(mockSupabaseState.setSessionCalls).toBe(1);
    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/v1/auth/login',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('displays clear error feedback on invalid login credentials', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      makeJsonResponse(401, {
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password' },
      }),
    );

    await renderApp(['/login']);

    fireEvent.change(screen.getByLabelText(/Corporate Email/i), {
      target: { value: 'analyst@cyberguard.io' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'wrong-pass' },
    });
    fireEvent.click(screen.getByRole('button', { name: /^Sign In$/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password');
  });

  it('restores persisted Supabase session via /api/v1/auth/me and signs out cleanly', async () => {
    mockSupabaseState.persistedSession = {
      access_token: 'persisted-admin-token',
      refresh_token: 'persisted-admin-refresh',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ADMIN_USER });
      }
      if (url.startsWith('/api/v1/users')) {
        return makeJsonResponse(200, {
          users: [],
          pagination: { page: 1, limit: 10, total: 0, totalPages: 1 },
          summary: { totalUsers: 1, activeUsers: 1, mfaEnabledCount: 1, analystCount: 0 },
        });
      }
      if (url.endsWith('/api/v1/auth/logout')) {
        return makeJsonResponse(200, { message: 'Signed out successfully' });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/dashboard']);

    expect(await screen.findByText(/Welcome back, Sophia Alvarez/i)).toBeInTheDocument();

    const signOutButtons = screen.getAllByRole('button', { name: /Sign Out/i });
    fireEvent.click(signOutButtons[0]);

    await waitFor(() => {
      expect(screen.getByRole('heading', { name: /Sign in to CyberGuard/i })).toBeInTheDocument();
    });
    expect(mockSupabaseState.signOutCalls).toBeGreaterThanOrEqual(1);
  });

  it('automatically refreshes expired session token on 401 and hydrates user', async () => {
    mockSupabaseState.persistedSession = {
      access_token: 'expired-token',
      refresh_token: 'valid-refresh',
    };

    const { supabase } = await import('../../src/lib/supabase');
    vi.mocked(supabase!.auth.refreshSession).mockResolvedValueOnce({
      data: {
        session: {
          access_token: 'fresh-token',
          refresh_token: 'fresh-refresh',
        } as never,
        user: null,
      },
      error: null,
    });

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (_input, init) => {
      const authHeader = (init?.headers as Record<string, string> | undefined)?.Authorization;
      if (authHeader === 'Bearer expired-token') {
        return makeJsonResponse(401, {
          error: { code: 'INVALID_TOKEN', message: 'Invalid or expired authentication token' },
        });
      }
      return makeJsonResponse(200, { user: EMPLOYEE_USER });
    });

    await renderApp(['/employee']);

    expect(await screen.findByText(/Hello, David Kim/i)).toBeInTheDocument();
  });

  it('allows Admin to access User Management and view directory records from /api/v1/users', async () => {
    mockSupabaseState.persistedSession = {
      access_token: 'persisted-admin-token',
      refresh_token: 'persisted-admin-refresh',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ADMIN_USER });
      }
      if (url.startsWith('/api/v1/users')) {
        return makeJsonResponse(200, {
          users: [
            {
              id: ANALYST_USER.id,
              email: ANALYST_USER.email,
              fullName: ANALYST_USER.fullName,
              role: ANALYST_USER.role,
              department: ANALYST_USER.department,
              status: ANALYST_USER.status,
              mfaEnabled: ANALYST_USER.mfaEnabled,
              lastActiveAt: ANALYST_USER.lastActiveAt,
              createdAt: '2026-11-01T00:00:00.000Z',
              assignedCount: 3,
            },
          ],
          pagination: { page: 1, limit: 10, total: 1, totalPages: 1 },
          summary: { totalUsers: 1, activeUsers: 1, mfaEnabledCount: 1, analystCount: 1 },
        });
      }
      return makeJsonResponse(404, { error: { code: 'NOT_FOUND', message: 'Not found' } });
    });

    await renderApp(['/users']);

    expect(await screen.findByRole('heading', { name: /User Management/i })).toBeInTheDocument();
    expect(await screen.findByText('Elena Vance')).toBeInTheDocument();
    expect(screen.getByText('analyst@cyberguard.io')).toBeInTheDocument();
  });

  it('blocks Employee from Admin/Analyst routes and hides privileged sidebar items', async () => {
    mockSupabaseState.persistedSession = {
      access_token: 'persisted-emp-token',
      refresh_token: 'persisted-emp-refresh',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: EMPLOYEE_USER });
      }
      return makeJsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Access denied' } });
    });

    await renderApp(['/users']);

    expect(await screen.findByRole('heading', { name: /Access Restricted/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /User Management/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Audit Logs/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Vulnerabilities/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Employee Portal/i })).toBeInTheDocument();
  });

  it('prevents Security Analyst from accessing Admin-only User Management route', async () => {
    mockSupabaseState.persistedSession = {
      access_token: 'persisted-analyst-token',
      refresh_token: 'persisted-analyst-refresh',
    };

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith('/api/v1/auth/me')) {
        return makeJsonResponse(200, { user: ANALYST_USER });
      }
      return makeJsonResponse(403, { error: { code: 'FORBIDDEN', message: 'Access denied' } });
    });

    await renderApp(['/users']);

    expect(await screen.findByRole('heading', { name: /Access Restricted/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /User Management/i })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Audit Logs/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Vulnerabilities/i })).toBeInTheDocument();
  });

  it('displays clear guidance and cooldown when registration hits email rate limit (429)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      makeJsonResponse(429, {
        error: {
          code: 'EMAIL_RATE_LIMIT_EXCEEDED',
          message:
            'Confirmation email limit temporarily reached. Please wait a few minutes before retrying, or ask an administrator to provision your account.',
        },
      }),
    );

    await renderApp(['/register']);

    fireEvent.change(screen.getByLabelText(/Full Name/i), {
      target: { value: 'New Employee' },
    });
    fireEvent.change(screen.getByLabelText(/Corporate Email/i), {
      target: { value: 'new.employee@cyberguard.io' },
    });
    fireEvent.change(screen.getByLabelText(/^Password$/i), {
      target: { value: 'StrongPass123!' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create Employee Account/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Confirmation email limit temporarily reached/i);
    expect(alert).toHaveTextContent(/sign in with an existing account/i);
    expect(screen.getByRole('button', { name: /Please wait \(30s\)/i })).toBeDisabled();
  });
});
