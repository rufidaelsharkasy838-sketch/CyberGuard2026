import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  Lock,
  Pencil,
  RefreshCw,
  Search,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../lib/api';
import { UserRole } from '../types/cyberguard';
import { GlassCard, KpiCard } from '../components/ui/GlassCard';
import { PageHeader } from '../components/ui/PageHeader';
import { Pagination } from '../components/ui/Pagination';
import { SlideOverDrawer } from '../components/ui/SlideOverDrawer';

interface ManagedUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  department: string;
  status: 'Active' | 'Suspended';
  mfaEnabled: boolean;
  lastActiveAt: string | null;
  createdAt: string;
  assignedCount: number;
}

interface UsersSummary {
  totalUsers: number;
  activeUsers: number;
  mfaEnabledCount: number;
  analystCount: number;
}

interface UsersListResponse {
  users: ManagedUser[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
  summary: UsersSummary;
}

const PAGE_SIZE = 10;

function formatLastActive(iso: string | null): string {
  if (!iso) return 'Never signed in';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Recently';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export const UsersPage: React.FC = () => {
  const { user: currentUser, authorizedFetch } = useAuth();

  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [summary, setSummary] = useState<UsersSummary>({
    totalUsers: 0,
    activeUsers: 0,
    mfaEnabledCount: 0,
    analystCount: 0,
  });
  const [totalItems, setTotalItems] = useState(0);
  const [page, setPage] = useState(1);

  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState<'All' | UserRole>('All');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [inviteOpen, setInviteOpen] = useState(false);
  const [viewingUser, setViewingUser] = useState<ManagedUser | null>(null);
  const [editingUser, setEditingUser] = useState<ManagedUser | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [togglingId, setTogglingId] = useState<string | null>(null);

  const [formName, setFormName] = useState('');
  const [formEmail, setFormEmail] = useState('');
  const [formDept, setFormDept] = useState('Security Operations');
  const [formRole, setFormRole] = useState<UserRole>('Security Analyst');
  const [formStatus, setFormStatus] = useState<'Active' | 'Suspended'>('Active');
  const [formMfa, setFormMfa] = useState(true);
  const [formPassword, setFormPassword] = useState('');

  const fetchUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        page: String(page),
        limit: String(PAGE_SIZE),
        role: roleFilter,
      });
      if (search.trim()) {
        params.set('search', search.trim());
      }

      const data = await authorizedFetch<UsersListResponse>(`/users?${params.toString()}`);
      setUsers(data.users);
      setSummary(data.summary);
      setTotalItems(data.pagination.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load user directory.');
    } finally {
      setLoading(false);
    }
  }, [authorizedFetch, page, roleFilter, search]);

  useEffect(() => {
    void fetchUsers();
  }, [fetchUsers]);

  const openCreateDrawer = () => {
    setEditingUser(null);
    setDrawerError(null);
    setFormName('');
    setFormEmail('');
    setFormDept('Security Operations');
    setFormRole('Security Analyst');
    setFormStatus('Active');
    setFormMfa(true);
    setFormPassword('');
    setInviteOpen(true);
  };

  const openEditDrawer = (u: ManagedUser) => {
    setInviteOpen(false);
    setDrawerError(null);
    setEditingUser(u);
    setFormName(u.fullName);
    setFormEmail(u.email);
    setFormDept(u.department);
    setFormRole(u.role);
    setFormStatus(u.status);
    setFormMfa(u.mfaEnabled);
    setFormPassword('');
  };

  const handleInviteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!formName.trim() || !formEmail.trim()) return;
    setSubmitting(true);
    setDrawerError(null);

    try {
      const payload: Record<string, unknown> = {
        fullName: formName.trim(),
        email: formEmail.trim(),
        department: formDept.trim() || 'Security Operations',
        role: formRole,
        mfaEnabled: formMfa,
      };
      if (formPassword.trim()) {
        payload.password = formPassword.trim();
      }

      const res = await authorizedFetch<{ user: ManagedUser; inviteSent: boolean }>('/users', {
        method: 'POST',
        body: payload,
      });

      setInviteOpen(false);
      setFeedback(
        res.inviteSent
          ? `Invitation sent to ${res.user.email} (${res.user.role}).`
          : `Created account for ${res.user.email} with role ${res.user.role}.`,
      );
      setPage(1);
      await fetchUsers();
    } catch (err) {
      setDrawerError(err instanceof ApiError ? err.message : 'Failed to create user.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingUser || !formName.trim()) return;
    setSubmitting(true);
    setDrawerError(null);

    try {
      const res = await authorizedFetch<{ user: ManagedUser }>(`/users/${editingUser.id}`, {
        method: 'PATCH',
        body: {
          fullName: formName.trim(),
          department: formDept.trim() || editingUser.department,
          role: formRole,
          status: formStatus,
          mfaEnabled: formMfa,
        },
      });

      setEditingUser(null);
      setFeedback(`Updated ${res.user.fullName} (${res.user.role} · ${res.user.status}).`);
      await fetchUsers();
    } catch (err) {
      setDrawerError(err instanceof ApiError ? err.message : 'Failed to update user.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleStatus = async (target: ManagedUser) => {
    const nextStatus = target.status === 'Active' ? 'Suspended' : 'Active';
    setTogglingId(target.id);
    setError(null);
    try {
      const res = await authorizedFetch<{ user: ManagedUser }>(`/users/${target.id}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      setFeedback(`${res.user.fullName} is now ${res.user.status}.`);
      await fetchUsers();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update account status.');
    } finally {
      setTogglingId(null);
    }
  };

  const mfaRate =
    summary.totalUsers > 0
      ? Math.round((summary.mfaEnabledCount / summary.totalUsers) * 100)
      : 0;

  return (
    <div className="space-y-6">
      <PageHeader
        kicker="Identity & Access Governance"
        title="User Management"
        description="Manage platform roles, hardware MFA enforcement, and account access states across the security organization."
        actions={
          <button
            type="button"
            onClick={openCreateDrawer}
            className="inline-flex h-10 items-center gap-2 rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 text-xs font-semibold text-white shadow-[0_0_20px_-4px_rgba(34,211,238,0.45)] hover:from-blue-500 hover:to-cyan-400 transition-all whitespace-nowrap"
          >
            <UserPlus className="h-4 w-4" aria-hidden="true" />
            Add Team Member
          </button>
        }
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <KpiCard
          title="Provisioned Accounts"
          value={summary.totalUsers}
          delta={`${summary.activeUsers} active`}
          trend="up-good"
          context="corporate directory"
          icon={Users}
          accent="blue"
        />
        <KpiCard
          title="MFA Adoption"
          value={`${mfaRate}%`}
          delta="FIDO2 / WebAuthn"
          trend="up-good"
          context="hardware passkey policy"
          icon={Lock}
          accent="emerald"
        />
        <KpiCard
          title="SOC Analysts"
          value={summary.analystCount}
          delta="24/7 coverage"
          trend="neutral"
          context="Tier 1–3 rotation"
          icon={ShieldCheck}
          accent="violet"
        />
      </div>

      {feedback && (
        <div
          role="status"
          className="flex items-center justify-between gap-3 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200"
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" aria-hidden="true" />
            {feedback}
          </span>
          <button
            type="button"
            onClick={() => setFeedback(null)}
            className="text-emerald-300 hover:text-white font-medium"
          >
            Dismiss
          </button>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          <span className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 text-rose-400 shrink-0" aria-hidden="true" />
            {error}
          </span>
          <button
            type="button"
            onClick={() => void fetchUsers()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/30 px-2.5 py-1 text-xs font-medium text-rose-100 hover:bg-rose-500/20"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Retry
          </button>
        </div>
      )}

      <GlassCard className="p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search
              className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search name, email, or department..."
              className="w-full rounded-xl border border-slate-700/70 bg-slate-950/60 py-2 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-1 rounded-xl border border-slate-800 bg-slate-900/70 p-1">
            {(['All', 'Admin', 'Security Analyst', 'Employee'] as const).map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => {
                  setRoleFilter(r);
                  setPage(1);
                }}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  roleFilter === r
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/30'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {r === 'Security Analyst' ? 'Analyst' : r}
              </button>
            ))}
          </div>
        </div>
      </GlassCard>

      <GlassCard className="overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] font-medium text-slate-400">
                <th className="py-3.5 pl-6 pr-3">Member</th>
                <th className="py-3.5 px-3">Department</th>
                <th className="py-3.5 px-3">Role</th>
                <th className="py-3.5 px-3">MFA</th>
                <th className="py-3.5 px-3">Status</th>
                <th className="py-3.5 px-3">Last Active</th>
                <th className="py-3.5 pl-3 pr-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-sm">
              {loading &&
                Array.from({ length: 4 }).map((_, idx) => (
                  <tr key={`skeleton-${idx}`} className="animate-pulse">
                    <td className="py-4 pl-6 pr-3">
                      <div className="h-3.5 w-36 rounded bg-slate-800" />
                      <div className="mt-1.5 h-3 w-44 rounded bg-slate-800/70" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-20 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-16 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-14 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 px-3">
                      <div className="h-3 w-24 rounded bg-slate-800" />
                    </td>
                    <td className="py-4 pl-3 pr-6 text-right">
                      <div className="ml-auto h-7 w-40 rounded bg-slate-800" />
                    </td>
                  </tr>
                ))}

              {!loading && users.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-6 py-12 text-center">
                    <p className="text-sm font-medium text-slate-200">
                      No matching team members found
                    </p>
                    <p className="mt-1 text-xs text-slate-400">
                      Adjust your search query or role filter, or add a new account to the directory.
                    </p>
                    {(search || roleFilter !== 'All') && (
                      <button
                        type="button"
                        onClick={() => {
                          setSearch('');
                          setRoleFilter('All');
                          setPage(1);
                        }}
                        className="mt-4 rounded-xl border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-400/40"
                      >
                        Clear Filters
                      </button>
                    )}
                  </td>
                </tr>
              )}

              {!loading &&
                users.map((user) => {
                  const isSelf = currentUser?.id === user.id;
                  return (
                    <tr key={user.id} className="hover:bg-slate-800/35 transition-colors">
                      <td className="py-3.5 pl-6 pr-3">
                        <p className="font-medium text-slate-100">
                          {user.fullName}{' '}
                          {isSelf && (
                            <span className="ml-1 text-[11px] font-mono text-cyan-400">(You)</span>
                          )}
                        </p>
                        <p className="font-mono text-xs text-slate-500">{user.email}</p>
                      </td>
                      <td className="py-3.5 px-3 text-xs text-slate-300 whitespace-nowrap">
                        {user.department}
                      </td>
                      <td className="py-3.5 px-3 text-xs text-slate-200 whitespace-nowrap">
                        {user.role}
                      </td>
                      <td className="py-3.5 px-3 text-xs whitespace-nowrap">
                        <span className={user.mfaEnabled ? 'text-emerald-400' : 'text-amber-400'}>
                          {user.mfaEnabled ? 'Enforced' : 'Pending'}
                        </span>
                      </td>
                      <td className="py-3.5 px-3 text-xs whitespace-nowrap">
                        <span
                          className={
                            user.status === 'Active'
                              ? 'text-emerald-400 font-medium'
                              : 'text-rose-400 font-medium'
                          }
                        >
                          {user.status}
                        </span>
                      </td>
                      <td className="py-3.5 px-3 font-mono text-xs text-slate-400 whitespace-nowrap">
                        {formatLastActive(user.lastActiveAt)}
                      </td>
                      <td className="py-3.5 pl-3 pr-6 text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => setViewingUser(user)}
                            aria-label={`View ${user.fullName}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-400/40 hover:text-cyan-200 transition-colors"
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            View
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditDrawer(user)}
                            aria-label={`Edit ${user.fullName}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-blue-500/30 bg-blue-500/10 px-2.5 py-1.5 text-xs font-medium text-blue-200 hover:bg-blue-500/20 transition-colors"
                          >
                            <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            Edit
                          </button>
                          <button
                            type="button"
                            disabled={isSelf || togglingId === user.id}
                            onClick={() => void handleToggleStatus(user)}
                            title={isSelf ? 'You cannot suspend your own active Admin account' : undefined}
                            className={`rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors disabled:opacity-40 disabled:pointer-events-none ${
                              user.status === 'Active'
                                ? 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                                : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20'
                            }`}
                          >
                            {togglingId === user.id
                              ? 'Updating...'
                              : user.status === 'Active'
                                ? 'Suspend'
                                : 'Restore'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>

        <Pagination
          currentPage={page}
          totalItems={totalItems}
          pageSize={PAGE_SIZE}
          onPageChange={setPage}
        />
      </GlassCard>

      {/* View Member Drawer */}
      <SlideOverDrawer
        open={Boolean(viewingUser)}
        onClose={() => setViewingUser(null)}
        title={viewingUser?.fullName ?? ''}
        subtitle={viewingUser ? `${viewingUser.email} · ${viewingUser.role}` : ''}
      >
        {viewingUser && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-4 border-b border-slate-800 pb-5 text-xs">
              <div>
                <p className="text-slate-400">Email</p>
                <p className="mt-1 font-mono text-slate-200">{viewingUser.email}</p>
              </div>
              <div>
                <p className="text-slate-400">Department</p>
                <p className="mt-1 text-slate-200">{viewingUser.department}</p>
              </div>
              <div>
                <p className="text-slate-400">Account Status</p>
                <p
                  className={`mt-1 font-medium ${
                    viewingUser.status === 'Active' ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {viewingUser.status}
                </p>
              </div>
              <div>
                <p className="text-slate-400">Hardware MFA</p>
                <p
                  className={`mt-1 font-medium ${
                    viewingUser.mfaEnabled ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {viewingUser.mfaEnabled ? 'Enforced (FIDO2)' : 'Pending Enrollment'}
                </p>
              </div>
              <div>
                <p className="text-slate-400">Assigned Cases</p>
                <p className="mt-1 font-mono text-slate-200">{viewingUser.assignedCount}</p>
              </div>
              <div>
                <p className="text-slate-400">Last Activity</p>
                <p className="mt-1 font-mono text-slate-200">
                  {formatLastActive(viewingUser.lastActiveAt)}
                </p>
              </div>
            </div>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  const target = viewingUser;
                  setViewingUser(null);
                  openEditDrawer(target);
                }}
                className="rounded-xl border border-cyan-400/35 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25"
              >
                Edit Member
              </button>
            </div>
          </div>
        )}
      </SlideOverDrawer>

      {/* Add or Edit Member Drawer */}
      <SlideOverDrawer
        open={inviteOpen || Boolean(editingUser)}
        onClose={() => {
          setInviteOpen(false);
          setEditingUser(null);
          setDrawerError(null);
        }}
        title={editingUser ? `Edit ${editingUser.fullName}` : 'Add Team Member'}
        subtitle="Supabase Admin Directory · Authoritative Role Assignment"
      >
        <form onSubmit={editingUser ? handleEditSubmit : handleInviteSubmit} className="space-y-4">
          {drawerError && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2.5 text-xs text-rose-200"
            >
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-400 mt-0.5" aria-hidden="true" />
              <span>{drawerError}</span>
            </div>
          )}

          <div>
            <label htmlFor="usr-name" className="block text-xs font-medium text-slate-300 mb-1.5">
              Full Name
            </label>
            <input
              id="usr-name"
              type="text"
              value={formName}
              onChange={(e) => setFormName(e.target.value)}
              placeholder="e.g. Jordan Patel"
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
              required
              minLength={2}
            />
          </div>

          <div>
            <label htmlFor="usr-email" className="block text-xs font-medium text-slate-300 mb-1.5">
              Corporate Email
            </label>
            <input
              id="usr-email"
              type="email"
              value={formEmail}
              onChange={(e) => setFormEmail(e.target.value)}
              placeholder="j.patel@cyberguard.io"
              disabled={Boolean(editingUser)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white disabled:opacity-60 focus:border-cyan-400 focus:outline-none"
              required
            />
          </div>

          {!editingUser && (
            <div>
              <label htmlFor="usr-password" className="block text-xs font-medium text-slate-300 mb-1.5">
                Initial Password (Optional)
              </label>
              <input
                id="usr-password"
                type="password"
                value={formPassword}
                onChange={(e) => setFormPassword(e.target.value)}
                placeholder="Min 10 chars (leave blank to send email invite)"
                minLength={formPassword ? 10 : undefined}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-none"
              />
            </div>
          )}

          <div>
            <label htmlFor="usr-dept" className="block text-xs font-medium text-slate-300 mb-1.5">
              Department
            </label>
            <input
              id="usr-dept"
              type="text"
              value={formDept}
              onChange={(e) => setFormDept(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="usr-role" className="block text-xs font-medium text-slate-300 mb-1.5">
              Assigned Role
            </label>
            <select
              id="usr-role"
              value={formRole}
              onChange={(e) => setFormRole(e.target.value as UserRole)}
              disabled={editingUser?.id === currentUser?.id}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white disabled:opacity-60 focus:border-cyan-400 focus:outline-none"
            >
              <option value="Admin">Admin</option>
              <option value="Security Analyst">Security Analyst</option>
              <option value="Employee">Employee</option>
            </select>
          </div>

          {editingUser && (
            <div>
              <label htmlFor="usr-status" className="block text-xs font-medium text-slate-300 mb-1.5">
                Account Status
              </label>
              <select
                id="usr-status"
                value={formStatus}
                onChange={(e) => setFormStatus(e.target.value as 'Active' | 'Suspended')}
                disabled={editingUser.id === currentUser?.id}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm text-white disabled:opacity-60 focus:border-cyan-400 focus:outline-none"
              >
                <option value="Active">Active</option>
                <option value="Suspended">Suspended</option>
              </select>
            </div>
          )}

          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={formMfa}
              onChange={(e) => setFormMfa(e.target.checked)}
              className="h-4 w-4 rounded border-slate-700 bg-slate-900 accent-cyan-400"
            />
            Require Hardware MFA (FIDO2 / WebAuthn)
          </label>

          <div className="pt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setInviteOpen(false);
                setEditingUser(null);
                setDrawerError(null);
              }}
              className="rounded-xl border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="rounded-xl bg-gradient-to-r from-blue-600 to-cyan-500 px-4 py-2 text-xs font-semibold text-white hover:from-blue-500 hover:to-cyan-400 disabled:opacity-60"
            >
              {submitting
                ? 'Saving...'
                : editingUser
                  ? 'Save Changes'
                  : 'Add to Directory'}
            </button>
          </div>
        </form>
      </SlideOverDrawer>
    </div>
  );
};
