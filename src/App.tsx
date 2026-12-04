/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useState } from 'react';
import { Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom';
import { MotionConfig, motion } from 'motion/react';
import {
  ActivityEvent,
  AnalyticsResponseDto,
  AssignableAnalystOption,
  AuditLogEntry,
  AuditLogsListResponse,
  Incident,
  IncidentMetaResponse,
  IncidentsListResponse,
  IncidentStatus,
  IncidentSummary,
  NotificationsListResponse,
  PageId,
  VulnerabilitiesListResponse,
  VulnerabilitySummary,
} from './types/cyberguard';
import { useAuth } from './context/AuthContext';
import {
  getDefaultPathForRole,
  getPageFromPath,
  PAGE_PATHS,
} from './lib/rbac';
import { ProtectedRoute } from './components/auth/ProtectedRoute';
import { IncidentDetailDrawer } from './components/incidents/IncidentDetailDrawer';
import { ReportIncidentDrawer } from './components/incidents/ReportIncidentDrawer';
import { Sidebar } from './components/layout/Sidebar';
import { TopBar } from './components/layout/TopBar';
import { AdminDashboard } from './pages/AdminDashboard';
import { AnalystDashboard } from './pages/AnalystDashboard';
import { EmployeeDashboard } from './pages/EmployeeDashboard';
import { IncidentsPage } from './pages/IncidentsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';
import { NotificationsPage } from './pages/NotificationsPage';
import { UsersPage } from './pages/UsersPage';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { AuthPage } from './pages/AuthPages';

const PAGE_META: Record<PageId, { title: string; section: string }> = {
  login: { title: 'Login', section: 'Authentication' },
  register: { title: 'Register', section: 'Authentication' },
  'admin-dashboard': { title: 'Dashboard', section: 'Dashboards' },
  'analyst-dashboard': { title: 'Security Analyst', section: 'Role Dashboards' },
  'employee-dashboard': { title: 'Employee Portal', section: 'Role Dashboards' },
  incidents: { title: 'Incident Management', section: 'Security Operations' },
  vulnerabilities: { title: 'Vulnerability Management', section: 'Security Operations' },
  analytics: { title: 'Analytics', section: 'Security Operations' },
  notifications: { title: 'Notifications', section: 'Governance & Alerts' },
  users: { title: 'User Management', section: 'Governance & Alerts' },
  'audit-logs': { title: 'Audit Logs', section: 'Governance & Alerts' },
};

function formatActivityTimestamp(raw?: string, fallback?: string): string {
  if (!raw) return fallback ?? 'Just now';
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return fallback ?? raw;
  const diffMs = Date.now() - parsed.getTime();
  if (diffMs < 60_000) return 'Just now';
  const diffMin = Math.floor(diffMs / 60_000);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHours = Math.floor(diffMin / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  return parsed.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

function mapAuditLogToActivity(entry: AuditLogEntry): ActivityEvent {
  const category: ActivityEvent['category'] =
    entry.category === 'Incidents'
      ? 'incident'
      : entry.category === 'Vulnerabilities'
        ? 'vulnerability'
        : entry.category === 'Users & Access' || entry.category === 'Authentication'
          ? 'access'
          : 'policy';

  const normalizedAction = entry.action.toLowerCase().replace(/_/g, ' ');

  return {
    id: entry.id,
    actor: entry.actor,
    actorRole: entry.actorRole,
    action: normalizedAction,
    target: entry.resource,
    timestamp: formatActivityTimestamp(entry.createdAt, entry.timestamp),
    category,
  };
}

const RootRedirect: React.FC = () => {
  const { user, isLoading } = useAuth();
  if (isLoading) {
    return (
      <ProtectedRoute>
        <div />
      </ProtectedRoute>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return <Navigate to={getDefaultPathForRole(user.role)} replace />;
};

export default function App() {
  const { user, accessToken, authorizedFetch, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentSummary, setIncidentSummary] = useState<IncidentSummary | undefined>(undefined);
  const [assignableAnalysts, setAssignableAnalysts] = useState<AssignableAnalystOption[]>([]);
  const [incidentRefreshTick, setIncidentRefreshTick] = useState(0);
  const [incidentNotice, setIncidentNotice] = useState<string | null>(null);

  const [vulnSummary, setVulnSummary] = useState<VulnerabilitySummary | undefined>(undefined);
  const [vulnRefreshTick, setVulnRefreshTick] = useState(0);
  const [dashboardAnalytics, setDashboardAnalytics] = useState<AnalyticsResponseDto | null>(null);
  const [analyticsRange, setAnalyticsRange] = useState<'7d' | '30d'>('7d');
  const [analyticsLoading, setAnalyticsLoading] = useState(false);
  const [analyticsError, setAnalyticsError] = useState<string | null>(null);
  const [analyticsRefreshTick, setAnalyticsRefreshTick] = useState(0);
  const [activities, setActivities] = useState<ActivityEvent[]>([]);
  const [activitiesLoading, setActivitiesLoading] = useState(false);
  const [activitiesError, setActivitiesError] = useState<string | null>(null);
  const [auditRefreshTick, setAuditRefreshTick] = useState(0);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [notificationsRefreshTick, setNotificationsRefreshTick] = useState(0);

  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [reportDrawerOpen, setReportDrawerOpen] = useState(false);

  const activePage = getPageFromPath(location.pathname);
  const openVulnCount = vulnSummary?.unpatchedCount ?? 0;

  const refreshLiveIncidents = useCallback(() => {
    setIncidentRefreshTick((tick) => tick + 1);
  }, []);

  const refreshLiveVulnerabilities = useCallback(() => {
    setVulnRefreshTick((tick) => tick + 1);
  }, []);

  const refreshLiveNotifications = useCallback(() => {
    setNotificationsRefreshTick((tick) => tick + 1);
  }, []);

  const refreshLiveAnalytics = useCallback(() => {
    setAnalyticsRefreshTick((tick) => tick + 1);
  }, []);

  const refreshLiveAuditLogs = useCallback(() => {
    setAuditRefreshTick((tick) => tick + 1);
  }, []);

  useEffect(() => {
    if (!user || !accessToken) {
      setIncidents([]);
      setIncidentSummary(undefined);
      setAssignableAnalysts([]);
      setVulnSummary(undefined);
      setDashboardAnalytics(null);
      setAnalyticsError(null);
      setAnalyticsLoading(false);
      setUnreadNotifications(0);
      return;
    }

    let active = true;

    authorizedFetch<IncidentsListResponse>('/incidents?limit=25&sortBy=created_at&sortOrder=desc')
      .then((data) => {
        if (!active) return;
        setIncidents(Array.isArray(data?.incidents) ? data.incidents : []);
        if (data?.summary) {
          setIncidentSummary(data.summary);
        }
      })
      .catch(() => {
        // Keep page operational; IncidentsPage renders explicit error + retry UI
      });

    authorizedFetch<NotificationsListResponse>('/notifications?limit=1')
      .then((data) => {
        if (!active) return;
        if (typeof data?.summary?.unreadCount === 'number') {
          setUnreadNotifications(data.summary.unreadCount);
        }
      })
      .catch(() => {
        // Keep page operational; NotificationsPage renders explicit error + retry UI
      });

    setAnalyticsLoading(true);
    setAnalyticsError(null);
    authorizedFetch<AnalyticsResponseDto>(`/analytics?range=${analyticsRange}`)
      .then((data) => {
        if (!active) return;
        setDashboardAnalytics(data);
      })
      .catch((err) => {
        if (!active) return;
        setAnalyticsError(err instanceof Error ? err.message : 'Unable to load analytics');
      })
      .finally(() => {
        if (active) setAnalyticsLoading(false);
      });

    if (user.role === 'Admin' || user.role === 'Security Analyst') {
      authorizedFetch<IncidentMetaResponse>('/incidents/meta')
        .then((meta) => {
          if (!active) return;
          setAssignableAnalysts(
            Array.isArray(meta?.assignableAnalysts) ? meta.assignableAnalysts : [],
          );
        })
        .catch(() => {});

      authorizedFetch<VulnerabilitiesListResponse>(
        '/vulnerabilities?limit=5&sortBy=cvss&sortOrder=desc',
      )
        .then((data) => {
          if (!active) return;
          if (data?.summary) {
            setVulnSummary(data.summary);
          }
        })
        .catch(() => {});
    } else {
      setVulnSummary(undefined);
    }

    return () => {
      active = false;
    };
  }, [
    accessToken,
    analyticsRange,
    analyticsRefreshTick,
    authorizedFetch,
    incidentRefreshTick,
    notificationsRefreshTick,
    user,
    vulnRefreshTick,
  ]);

  useEffect(() => {
    if (!user || !accessToken || user.role !== 'Admin') {
      setActivities([]);
      setActivitiesError(null);
      setActivitiesLoading(false);
      return;
    }

    let active = true;
    setActivitiesLoading(true);
    setActivitiesError(null);

    authorizedFetch<AuditLogsListResponse>('/audit-logs?limit=5&page=1&source=dashboard')
      .then((res) => {
        if (!active) return;
        const rows = Array.isArray(res?.logs) ? res.logs : [];
        setActivities(rows.map(mapAuditLogToActivity));
      })
      .catch((err) => {
        if (!active) return;
        setActivitiesError(
          err instanceof Error ? err.message : 'Unable to load recent audit timeline.',
        );
      })
      .finally(() => {
        if (active) setActivitiesLoading(false);
      });

    return () => {
      active = false;
    };
  }, [
    accessToken,
    auditRefreshTick,
    authorizedFetch,
    incidentRefreshTick,
    notificationsRefreshTick,
    user,
    vulnRefreshTick,
  ]);

  const handleNavigate = (page: PageId) => {
    navigate(PAGE_PATHS[page]);
  };

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      navigate('/login', { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  const handleUpdateIncidentStatus = async (id: string, status: IncidentStatus) => {
    if (!user || user.role === 'Employee') return;
    try {
      const res = await authorizedFetch<{ incident: Incident }>(`/incidents/${id}`, {
        method: 'PATCH',
        body: { status },
      });
      const updated = res.incident;
      setIncidents((prev) => prev.map((inc) => (inc.id === id ? updated : inc)));
      if (selectedIncident?.id === id) {
        setSelectedIncident(updated);
      }
      refreshLiveIncidents();
      refreshLiveNotifications();
      refreshLiveAuditLogs();
    } catch {
      // Handled gracefully if request fails
    }
  };

  const handleIncidentUpdatedFromDrawer = (updated: Incident) => {
    setIncidents((prev) => prev.map((inc) => (inc.id === updated.id ? updated : inc)));
    if (selectedIncident?.id === updated.id) {
      setSelectedIncident(updated);
    }
    refreshLiveIncidents();
    refreshLiveNotifications();
    refreshLiveAuditLogs();
  };

  const handleIncidentDeletedFromDrawer = (deletedId: string, label: string) => {
    setIncidents((prev) => prev.filter((inc) => inc.id !== deletedId));
    setSelectedIncident(null);
    setIncidentNotice(`Deleted incident ${label}.`);
    refreshLiveIncidents();
    refreshLiveAuditLogs();
  };

  const handleIncidentCreated = (created: Incident) => {
    setReportDrawerOpen(false);
    setIncidents((prev) => [created, ...prev]);
    setIncidentNotice(
      `Submitted ${created.incidentCode ?? created.id} (${created.severity}) to CyberGuard SOC.`,
    );
    refreshLiveIncidents();
    refreshLiveNotifications();
    refreshLiveAuditLogs();
    handleNavigate('incidents');
  };

  const handleVulnerabilityActivity = useCallback(
    (_action: string, _target: string) => {
      refreshLiveVulnerabilities();
      refreshLiveNotifications();
      refreshLiveAuditLogs();
    },
    [refreshLiveAuditLogs, refreshLiveNotifications, refreshLiveVulnerabilities],
  );

  const isAuthScreen = location.pathname === '/login' || location.pathname === '/register';

  if (isAuthScreen) {
    return (
      <MotionConfig reducedMotion="user">
        <Routes>
          <Route path="/login" element={<AuthPage mode="login" />} />
          <Route path="/register" element={<AuthPage mode="register" />} />
        </Routes>
      </MotionConfig>
    );
  }

  const meta = PAGE_META[activePage] ?? PAGE_META['admin-dashboard'];

  return (
    <MotionConfig reducedMotion="user">
      <Routes>
        <Route path="/" element={<RootRedirect />} />
        <Route path="/login" element={<AuthPage mode="login" />} />
        <Route path="/register" element={<AuthPage mode="register" />} />

        <Route
          path="*"
          element={
            <ProtectedRoute>
              {user && (
                <div className="min-h-screen cyber-grid-bg flex text-slate-100">
                  <Sidebar
                    currentUser={user}
                    activePage={activePage}
                    onNavigate={handleNavigate}
                    onLogout={handleLogout}
                    loggingOut={loggingOut}
                    unreadNotifications={unreadNotifications}
                    mobileOpen={mobileMenuOpen}
                    onCloseMobile={() => setMobileMenuOpen(false)}
                  />

                  <div className="flex-1 flex flex-col min-w-0">
                    <TopBar
                      currentUser={user}
                      activePage={activePage}
                      pageTitle={meta.title}
                      sectionLabel={meta.section}
                      unreadNotifications={unreadNotifications}
                      loggingOut={loggingOut}
                      onOpenMobileMenu={() => setMobileMenuOpen(true)}
                      onNavigate={handleNavigate}
                      onOpenReportModal={() => setReportDrawerOpen(true)}
                      onLogout={handleLogout}
                    />

                    <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8 max-w-[1440px] w-full mx-auto">
                      <motion.div
                        key={location.pathname}
                        initial={{ opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
                      >
                        <Routes>
                          <Route
                            path="/dashboard"
                            element={
                              <ProtectedRoute allowedRoles={['Admin']}>
                                <AdminDashboard
                                  currentUserName={user.fullName}
                                  incidents={incidents}
                                  incidentSummary={incidentSummary}
                                  activities={activities}
                                  activitiesLoading={activitiesLoading}
                                  activitiesError={activitiesError}
                                  onRetryActivities={refreshLiveAuditLogs}
                                  openVulnCount={openVulnCount}
                                  vulnSummary={vulnSummary}
                                  analytics={dashboardAnalytics}
                                  analyticsLoading={analyticsLoading}
                                  analyticsError={analyticsError}
                                  analyticsRange={analyticsRange}
                                  onAnalyticsRangeChange={setAnalyticsRange}
                                  onRetryAnalytics={refreshLiveAnalytics}
                                  onSelectIncident={setSelectedIncident}
                                  onNavigate={handleNavigate}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/analyst"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Security Analyst']}>
                                <AnalystDashboard
                                  currentUserName={user.fullName}
                                  incidents={incidents}
                                  vulnSummary={vulnSummary}
                                  analytics={dashboardAnalytics}
                                  analyticsLoading={analyticsLoading}
                                  analyticsError={analyticsError}
                                  onRetryAnalytics={refreshLiveAnalytics}
                                  onSelectIncident={setSelectedIncident}
                                  onUpdateIncidentStatus={(id, status) =>
                                    void handleUpdateIncidentStatus(id, status)
                                  }
                                  onNavigate={handleNavigate}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/employee"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Employee']}>
                                <EmployeeDashboard
                                  currentUserId={user.id}
                                  currentUserName={user.fullName}
                                  incidents={incidents}
                                  analytics={dashboardAnalytics}
                                  onOpenReportModal={() => setReportDrawerOpen(true)}
                                  onSelectIncident={setSelectedIncident}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/incidents"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Security Analyst', 'Employee']}>
                                <IncidentsPage
                                  onSelectIncident={setSelectedIncident}
                                  onOpenReportModal={() => setReportDrawerOpen(true)}
                                  refreshTrigger={incidentRefreshTick}
                                  onIncidentsChanged={refreshLiveIncidents}
                                  externalNotice={incidentNotice}
                                  onDismissExternalNotice={() => setIncidentNotice(null)}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/vulnerabilities"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Security Analyst']}>
                                <VulnerabilitiesPage
                                  onVulnerabilitiesChanged={handleVulnerabilityActivity}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/notifications"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Security Analyst', 'Employee']}>
                                <NotificationsPage
                                  onNavigate={handleNavigate}
                                  refreshTrigger={notificationsRefreshTick}
                                  onUnreadCountChange={setUnreadNotifications}
                                  onNotificationsChanged={refreshLiveNotifications}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/users"
                            element={
                              <ProtectedRoute allowedRoles={['Admin']}>
                                <UsersPage />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/analytics"
                            element={
                              <ProtectedRoute allowedRoles={['Admin', 'Security Analyst', 'Employee']}>
                                <AnalyticsPage
                                  refreshTrigger={
                                    incidentRefreshTick + vulnRefreshTick + analyticsRefreshTick
                                  }
                                  onNavigate={handleNavigate}
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="/audit-logs"
                            element={
                              <ProtectedRoute allowedRoles={['Admin']}>
                                <AuditLogsPage
                                  refreshTrigger={
                                    incidentRefreshTick +
                                    vulnRefreshTick +
                                    notificationsRefreshTick +
                                    auditRefreshTick
                                  }
                                />
                              </ProtectedRoute>
                            }
                          />

                          <Route
                            path="*"
                            element={<Navigate to={getDefaultPathForRole(user.role)} replace />}
                          />
                        </Routes>
                      </motion.div>
                    </main>
                  </div>

                  {/* Incident Investigation & Comments Slide-Over Drawer */}
                  <IncidentDetailDrawer
                    incident={selectedIncident}
                    onClose={() => setSelectedIncident(null)}
                    onIncidentUpdated={handleIncidentUpdatedFromDrawer}
                    onIncidentDeleted={handleIncidentDeletedFromDrawer}
                    assignableAnalysts={assignableAnalysts}
                  />

                  {/* Report Incident Slide-Over Drawer */}
                  <ReportIncidentDrawer
                    open={reportDrawerOpen}
                    onClose={() => setReportDrawerOpen(false)}
                    onCreated={handleIncidentCreated}
                  />
                </div>
              )}
            </ProtectedRoute>
          }
        />
      </Routes>
    </MotionConfig>
  );
}
