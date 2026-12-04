import { createSupabaseUserClient, supabaseAdmin } from '../config/supabase.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { AuthenticatedUser } from '../types/auth.ts';

export type AnalyticsRange = '7d' | '30d' | '90d' | 'custom';
export type AnalyticsScope = 'organization' | 'security' | 'personal';

export interface AnalyticsQueryWindow {
  range: AnalyticsRange;
  startDate: string;
  endDate: string;
  days: number;
}

export interface IncidentTrendPoint {
  label: string;
  startDate: string;
  endDate: string;
  incidents: number;
  resolved: number;
  critical: number;
}

export interface VulnerabilityTrendPoint {
  label: string;
  startDate: string;
  endDate: string;
  discovered: number;
  patched: number;
  criticalHigh: number;
}

export interface CategoryBreakdownItem {
  label: string;
  count: number;
  share: number;
}

export interface EnvironmentExposureItem {
  environment: string;
  assetCount: number;
  impactedCount: number;
}

export interface ImpactedAssetItem {
  assetId: string;
  hostname: string;
  environment: string;
  criticality: string;
  ownerTeam: string;
  unpatchedCount: number;
  totalLinkedCount: number;
  criticalCount: number;
}

export interface IncidentAnalyticsDto {
  totalInRange: number;
  allTimeTotal: number;
  activeCount: number;
  openCount: number;
  investigatingCount: number;
  containedCount: number;
  resolvedCount: number;
  criticalActiveCount: number;
  bySeverity: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  byStatus: {
    Open: number;
    Investigating: number;
    Contained: number;
    Resolved: number;
  };
  byCategory: CategoryBreakdownItem[];
  slaCompliancePct: number | null;
  containmentRatePct: number | null;
  mttrMinutes: number | null;
  mttrDisplay: string;
  trend: IncidentTrendPoint[];
}

export interface VulnerabilityAnalyticsDto {
  total: number;
  discoveredInRange: number;
  bySeverity: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  byStatus: {
    Unpatched: number;
    'In Remediation': number;
    Mitigated: number;
    Patched: number;
  };
  patchingProgressPct: number | null;
  strictlyPatchedPct: number | null;
  averageCvss: number | null;
  dueWithin48hCount: number;
  affectedAssets: {
    totalAssets: number;
    impactedAssetsCount: number;
    totalLinksCount: number;
    patchedLinksCount: number;
    unpatchedLinksCount: number;
    assetPatchCoveragePct: number | null;
    byEnvironment: EnvironmentExposureItem[];
    topImpactedAssets: ImpactedAssetItem[];
  };
  trend: VulnerabilityTrendPoint[];
}

export interface GovernanceAnalyticsDto {
  totalUsers: number;
  activeUsers: number;
  mfaAdoptionPct: number | null;
  auditEventsInRange: number;
  blockedActionsInRange: number;
}

export interface PersonalAlertSummaryDto {
  total: number;
  unreadCount: number;
}

export interface AnalyticsResponseDto {
  scope: AnalyticsScope;
  window: AnalyticsQueryWindow;
  permissions: {
    canViewOrganizationGovernance: boolean;
    canViewVulnerabilities: boolean;
    canExport: boolean;
  };
  incidents: IncidentAnalyticsDto;
  vulnerabilities: VulnerabilityAnalyticsDto | null;
  governance: GovernanceAnalyticsDto | null;
  personalAlerts: PersonalAlertSummaryDto | null;
  generatedAt: string;
}

interface BucketInterval {
  label: string;
  startMs: number;
  endMs: number;
  startDate: string;
  endDate: string;
}

function getRlsClient(accessToken?: string) {
  if (accessToken && typeof createSupabaseUserClient === 'function') {
    const client = createSupabaseUserClient(accessToken);
    if (client) return client;
  }
  return supabaseAdmin;
}

function startOfUtcDay(date: Date): Date {
  return new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate(), 0, 0, 0, 0));
}

function endOfUtcDay(date: Date): Date {
  return new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate(), 23, 59, 59, 999),
  );
}

function formatShortUtcDate(ms: number): string {
  return new Date(ms).toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    timeZone: 'UTC',
  });
}

function formatIsoDay(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

export function resolveAnalyticsWindow(input: {
  range: AnalyticsRange;
  startDate?: string;
  endDate?: string;
  now?: Date;
}): AnalyticsQueryWindow {
  const now = input.now ?? new Date();
  let start: Date;
  let end: Date;

  if (input.range === 'custom' || (input.startDate && input.endDate)) {
    if (!input.startDate || !input.endDate) {
      throw new AppError(
        'Custom date range requires both startDate and endDate.',
        400,
        'INVALID_DATE_RANGE',
      );
    }
    const parsedStart = new Date(input.startDate);
    const parsedEnd = new Date(input.endDate);
    if (Number.isNaN(parsedStart.getTime()) || Number.isNaN(parsedEnd.getTime())) {
      throw new AppError('Invalid startDate or endDate value.', 400, 'INVALID_DATE_RANGE');
    }
    start = startOfUtcDay(parsedStart);
    end = endOfUtcDay(parsedEnd);

    if (start.getTime() > end.getTime()) {
      throw new AppError('startDate must be earlier than or equal to endDate.', 400, 'INVALID_DATE_RANGE');
    }
    const spanDays = Math.round((end.getTime() - start.getTime()) / 86_400_000) + 1;
    if (spanDays > 366) {
      throw new AppError('Date range cannot exceed 366 days.', 400, 'DATE_RANGE_TOO_LARGE');
    }

    return {
      range: 'custom',
      startDate: formatIsoDay(start.getTime()),
      endDate: formatIsoDay(end.getTime()),
      days: spanDays,
    };
  }

  const presetDays = input.range === '7d' ? 7 : input.range === '90d' ? 90 : 30;
  end = endOfUtcDay(now);
  start = startOfUtcDay(new Date(end.getTime() - (presetDays - 1) * 86_400_000));

  return {
    range: input.range,
    startDate: formatIsoDay(start.getTime()),
    endDate: formatIsoDay(end.getTime()),
    days: presetDays,
  };
}

function buildTimeBuckets(window: AnalyticsQueryWindow): BucketInterval[] {
  const startMs = new Date(`${window.startDate}T00:00:00.000Z`).getTime();
  const endMs = new Date(`${window.endDate}T23:59:59.999Z`).getTime();
  const totalDays = Math.max(1, Math.round((endMs - startMs) / 86_400_000) + 1);

  const stepDays = totalDays <= 14 ? 1 : totalDays <= 45 ? 5 : 10;
  const buckets: BucketInterval[] = [];

  for (let offset = 0; offset < totalDays; offset += stepDays) {
    const bStartMs = startMs + offset * 86_400_000;
    const bEndDayOffset = Math.min(totalDays - 1, offset + stepDays - 1);
    const bEndMs = Math.min(endMs, startMs + (bEndDayOffset + 1) * 86_400_000 - 1);
    buckets.push({
      label: formatShortUtcDate(bStartMs),
      startMs: bStartMs,
      endMs: bEndMs,
      startDate: formatIsoDay(bStartMs),
      endDate: formatIsoDay(bEndMs),
    });
  }

  return buckets;
}

function formatDurationMinutes(minutes: number | null): string {
  if (minutes === null || !Number.isFinite(minutes)) return '—';
  const rounded = Math.max(1, Math.round(minutes));
  if (rounded < 60) return `${rounded}m`;
  const hours = Math.floor(rounded / 60);
  const mins = rounded % 60;
  if (hours >= 24) {
    const days = Math.floor(hours / 24);
    const remHours = hours % 24;
    return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
  }
  return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
}

function computeIncidentAnalytics(
  allRows: Record<string, unknown>[],
  window: AnalyticsQueryWindow,
  buckets: BucketInterval[],
): IncidentAnalyticsDto {
  const startMs = new Date(`${window.startDate}T00:00:00.000Z`).getTime();
  const endMs = new Date(`${window.endDate}T23:59:59.999Z`).getTime();
  const nowMs = Date.now();

  const inRangeRows = allRows.filter((row) => {
    const createdMs = new Date(String(row.created_at ?? '')).getTime();
    return Number.isFinite(createdMs) && createdMs >= startMs && createdMs <= endMs;
  });

  const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const byStatus = { Open: 0, Investigating: 0, Contained: 0, Resolved: 0 };
  const vectorCounts = new Map<string, number>();

  let slaCompliantCount = 0;
  let slaTrackedCount = 0;
  let totalResolutionMinutes = 0;
  let resolvedWithDurationCount = 0;

  for (const row of inRangeRows) {
    const sev = String(row.severity ?? '');
    if (sev in bySeverity) {
      bySeverity[sev as keyof typeof bySeverity] += 1;
    }

    const st = String(row.status ?? '');
    if (st in byStatus) {
      byStatus[st as keyof typeof byStatus] += 1;
    }

    const vec = typeof row.vector === 'string' && row.vector.trim() ? row.vector.trim() : 'Other';
    vectorCounts.set(vec, (vectorCounts.get(vec) ?? 0) + 1);

    const createdMs = new Date(String(row.created_at ?? '')).getTime();
    const slaDueMs = new Date(String(row.sla_due_at ?? '')).getTime();
    const resolvedMs = row.resolved_at ? new Date(String(row.resolved_at)).getTime() : NaN;
    const updatedMs = row.updated_at ? new Date(String(row.updated_at)).getTime() : NaN;

    if (Number.isFinite(slaDueMs)) {
      slaTrackedCount += 1;
      if (st === 'Resolved' && Number.isFinite(resolvedMs)) {
        if (resolvedMs <= slaDueMs) slaCompliantCount += 1;
      } else if (st === 'Contained' && Number.isFinite(updatedMs)) {
        if (updatedMs <= slaDueMs) slaCompliantCount += 1;
      } else if (nowMs <= slaDueMs) {
        slaCompliantCount += 1;
      }
    }

    if (st === 'Resolved' && Number.isFinite(createdMs) && Number.isFinite(resolvedMs) && resolvedMs >= createdMs) {
      totalResolutionMinutes += (resolvedMs - createdMs) / 60_000;
      resolvedWithDurationCount += 1;
    }
  }

  const totalInRange = inRangeRows.length;
  const byCategory: CategoryBreakdownItem[] = Array.from(vectorCounts.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([label, count]) => ({
      label,
      count,
      share: totalInRange > 0 ? Math.round((count / totalInRange) * 100) : 0,
    }));

  const mttrMinutes =
    resolvedWithDurationCount > 0
      ? Math.round((totalResolutionMinutes / resolvedWithDurationCount) * 10) / 10
      : null;

  const trend: IncidentTrendPoint[] = buckets.map((bucket) => {
    let incidents = 0;
    let resolved = 0;
    let critical = 0;

    for (const row of allRows) {
      const createdMs = new Date(String(row.created_at ?? '')).getTime();
      if (Number.isFinite(createdMs) && createdMs >= bucket.startMs && createdMs <= bucket.endMs) {
        incidents += 1;
        if (row.severity === 'Critical') {
          critical += 1;
        }
      }

      if (row.status === 'Resolved') {
        const resMs = row.resolved_at
          ? new Date(String(row.resolved_at)).getTime()
          : new Date(String(row.updated_at ?? row.created_at ?? '')).getTime();
        if (Number.isFinite(resMs) && resMs >= bucket.startMs && resMs <= bucket.endMs) {
          resolved += 1;
        }
      }
    }

    return {
      label: bucket.label,
      startDate: bucket.startDate,
      endDate: bucket.endDate,
      incidents,
      resolved,
      critical,
    };
  });

  const activeCount = byStatus.Open + byStatus.Investigating + byStatus.Contained;
  const criticalActiveCount = inRangeRows.filter(
    (r) => r.severity === 'Critical' && r.status !== 'Resolved',
  ).length;

  return {
    totalInRange,
    allTimeTotal: allRows.length,
    activeCount,
    openCount: byStatus.Open,
    investigatingCount: byStatus.Investigating,
    containedCount: byStatus.Contained,
    resolvedCount: byStatus.Resolved,
    criticalActiveCount,
    bySeverity,
    byStatus,
    byCategory,
    slaCompliancePct:
      slaTrackedCount > 0 ? Math.round((slaCompliantCount / slaTrackedCount) * 1000) / 10 : null,
    containmentRatePct:
      totalInRange > 0
        ? Math.round(((byStatus.Contained + byStatus.Resolved) / totalInRange) * 1000) / 10
        : null,
    mttrMinutes,
    mttrDisplay: formatDurationMinutes(mttrMinutes),
    trend,
  };
}

function computeVulnerabilityAnalytics(
  vulnRows: Record<string, unknown>[],
  linkRows: Record<string, unknown>[],
  assetRows: Record<string, unknown>[],
  window: AnalyticsQueryWindow,
  buckets: BucketInterval[],
): VulnerabilityAnalyticsDto {
  const startMs = new Date(`${window.startDate}T00:00:00.000Z`).getTime();
  const endMs = new Date(`${window.endDate}T23:59:59.999Z`).getTime();
  const in48hMs = Date.now() + 48 * 60 * 60 * 1000;

  const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const byStatus = {
    Unpatched: 0,
    'In Remediation': 0,
    Mitigated: 0,
    Patched: 0,
  };

  let discoveredInRange = 0;
  let cvssSum = 0;
  let cvssCount = 0;
  let dueWithin48hCount = 0;

  const vulnSeverityMap = new Map<string, string>();

  for (const v of vulnRows) {
    const vid = String(v.id);
    const sev = String(v.severity ?? '');
    vulnSeverityMap.set(vid, sev);

    if (sev in bySeverity) {
      bySeverity[sev as keyof typeof bySeverity] += 1;
    }

    const st = String(v.status ?? '');
    if (st in byStatus) {
      byStatus[st as keyof typeof byStatus] += 1;
    }

    const discMs = new Date(String(v.discovered_at ?? v.created_at ?? '')).getTime();
    if (Number.isFinite(discMs) && discMs >= startMs && discMs <= endMs) {
      discoveredInRange += 1;
    }

    const cvss = Number(v.cvss);
    if (Number.isFinite(cvss)) {
      cvssSum += cvss;
      cvssCount += 1;
    }

    if (st !== 'Patched' && v.due_date) {
      const dueMs = new Date(String(v.due_date)).getTime();
      if (Number.isFinite(dueMs) && dueMs <= in48hMs) {
        dueWithin48hCount += 1;
      }
    }
  }

  const assetMap = new Map<string, Record<string, unknown>>();
  const envTotals = new Map<string, { assetCount: number; impactedSet: Set<string> }>();

  for (const a of assetRows) {
    const aid = String(a.id);
    assetMap.set(aid, a);
    const env = String(a.environment ?? 'Production');
    if (!envTotals.has(env)) {
      envTotals.set(env, { assetCount: 0, impactedSet: new Set() });
    }
    envTotals.get(env)!.assetCount += 1;
  }

  const impactedAssetIds = new Set<string>();
  const perAssetStats = new Map<
    string,
    { unpatchedCount: number; totalLinkedCount: number; criticalCount: number }
  >();
  let patchedLinksCount = 0;

  for (const link of linkRows) {
    const aid = String(link.asset_id ?? '');
    const vid = String(link.vulnerability_id ?? '');
    if (!aid) continue;

    const patchStatus = String(link.patch_status ?? 'Unpatched');
    const isPatched = patchStatus === 'Patched';
    if (isPatched) {
      patchedLinksCount += 1;
    } else {
      impactedAssetIds.add(aid);
      const asset = assetMap.get(aid);
      const env = String(asset?.environment ?? 'Production');
      if (!envTotals.has(env)) {
        envTotals.set(env, { assetCount: 0, impactedSet: new Set() });
      }
      envTotals.get(env)!.impactedSet.add(aid);
    }

    if (!perAssetStats.has(aid)) {
      perAssetStats.set(aid, { unpatchedCount: 0, totalLinkedCount: 0, criticalCount: 0 });
    }
    const stat = perAssetStats.get(aid)!;
    stat.totalLinkedCount += 1;
    if (!isPatched) {
      stat.unpatchedCount += 1;
      if (vulnSeverityMap.get(vid) === 'Critical') {
        stat.criticalCount += 1;
      }
    }
  }

  const topImpactedAssets: ImpactedAssetItem[] = Array.from(perAssetStats.entries())
    .map(([assetId, stat]) => {
      const asset = assetMap.get(assetId);
      return {
        assetId,
        hostname: asset ? String(asset.hostname) : 'Unknown Asset',
        environment: asset ? String(asset.environment ?? 'Production') : 'Production',
        criticality: asset ? String(asset.criticality ?? 'High') : 'High',
        ownerTeam: asset ? String(asset.owner_team ?? 'Platform Infrastructure') : 'Platform Infrastructure',
        unpatchedCount: stat.unpatchedCount,
        totalLinkedCount: stat.totalLinkedCount,
        criticalCount: stat.criticalCount,
      };
    })
    .filter((a) => a.unpatchedCount > 0 || a.totalLinkedCount > 0)
    .sort(
      (a, b) =>
        b.unpatchedCount - a.unpatchedCount ||
        b.criticalCount - a.criticalCount ||
        a.hostname.localeCompare(b.hostname),
    )
    .slice(0, 6);

  const byEnvironment: EnvironmentExposureItem[] = Array.from(envTotals.entries())
    .map(([environment, entry]) => ({
      environment,
      assetCount: entry.assetCount,
      impactedCount: entry.impactedSet.size,
    }))
    .sort((a, b) => b.impactedCount - a.impactedCount || b.assetCount - a.assetCount);

  const totalVulns = vulnRows.length;
  const mitigatedOrPatched = byStatus.Patched + byStatus.Mitigated;
  const totalLinksCount = linkRows.length;

  const trend: VulnerabilityTrendPoint[] = buckets.map((bucket) => {
    let discovered = 0;
    let patched = 0;
    let criticalHigh = 0;

    for (const v of vulnRows) {
      const discMs = new Date(String(v.discovered_at ?? v.created_at ?? '')).getTime();
      if (Number.isFinite(discMs) && discMs >= bucket.startMs && discMs <= bucket.endMs) {
        discovered += 1;
        if (v.severity === 'Critical' || v.severity === 'High') {
          criticalHigh += 1;
        }
      }

      if (v.status === 'Patched') {
        const patchedMs = new Date(String(v.updated_at ?? v.created_at ?? '')).getTime();
        if (Number.isFinite(patchedMs) && patchedMs >= bucket.startMs && patchedMs <= bucket.endMs) {
          patched += 1;
        }
      }
    }

    return {
      label: bucket.label,
      startDate: bucket.startDate,
      endDate: bucket.endDate,
      discovered,
      patched,
      criticalHigh,
    };
  });

  return {
    total: totalVulns,
    discoveredInRange,
    bySeverity,
    byStatus,
    patchingProgressPct:
      totalVulns > 0 ? Math.round((mitigatedOrPatched / totalVulns) * 1000) / 10 : null,
    strictlyPatchedPct:
      totalVulns > 0 ? Math.round((byStatus.Patched / totalVulns) * 1000) / 10 : null,
    averageCvss: cvssCount > 0 ? Math.round((cvssSum / cvssCount) * 10) / 10 : null,
    dueWithin48hCount,
    affectedAssets: {
      totalAssets: assetRows.length,
      impactedAssetsCount: impactedAssetIds.size,
      totalLinksCount,
      patchedLinksCount,
      unpatchedLinksCount: totalLinksCount - patchedLinksCount,
      assetPatchCoveragePct:
        totalLinksCount > 0 ? Math.round((patchedLinksCount / totalLinksCount) * 1000) / 10 : null,
      byEnvironment,
      topImpactedAssets,
    },
    trend,
  };
}

export async function generateAnalyticsReport(params: {
  viewer: AuthenticatedUser;
  accessToken?: string;
  range: AnalyticsRange;
  startDate?: string;
  endDate?: string;
}): Promise<AnalyticsResponseDto> {
  const rlsClient = getRlsClient(params.accessToken);
  if (!rlsClient) {
    throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
  }

  const window = resolveAnalyticsWindow({
    range: params.range,
    startDate: params.startDate,
    endDate: params.endDate,
  });
  const buckets = buildTimeBuckets(window);

  const isAdmin = params.viewer.role === 'Admin';
  const isAnalyst = params.viewer.role === 'Security Analyst';
  const isEmployee = params.viewer.role === 'Employee';

  // 1. Incidents query — strictly RLS-scoped (and explicit reporter_id filter for Employee defense-in-depth)
  let incidentsQuery = rlsClient
    .from('incidents')
    .select('id, severity, status, vector, sla_due_at, resolved_at, created_at, updated_at, reporter_id');

  if (isEmployee) {
    incidentsQuery = incidentsQuery.eq('reporter_id', params.viewer.id);
  }

  const { data: incidentRows, error: incidentError } = await incidentsQuery;
  if (incidentError) {
    throw new AppError('Failed to query incident analytics', 500, 'ANALYTICS_QUERY_FAILED');
  }

  const incidents = computeIncidentAnalytics(
    (incidentRows ?? []) as Record<string, unknown>[],
    window,
    buckets,
  );

  // 2. Vulnerabilities + Asset Exposure — strictly Admin & Security Analyst only
  let vulnerabilities: VulnerabilityAnalyticsDto | null = null;
  if (isAdmin || isAnalyst) {
    const [vulnRes, linkRes, assetRes] = await Promise.all([
      rlsClient
        .from('vulnerabilities')
        .select('id, cve, severity, cvss, status, owner_team, source, discovered_at, due_date, created_at, updated_at'),
      rlsClient
        .from('asset_vulnerabilities')
        .select('id, asset_id, vulnerability_id, patch_status, detected_at, patched_at'),
      rlsClient
        .from('assets')
        .select('id, hostname, environment, asset_type, owner_team, criticality'),
    ]);

    if (vulnRes.error || linkRes.error || assetRes.error) {
      throw new AppError('Failed to query vulnerability analytics', 500, 'ANALYTICS_QUERY_FAILED');
    }

    vulnerabilities = computeVulnerabilityAnalytics(
      (vulnRes.data ?? []) as Record<string, unknown>[],
      (linkRes.data ?? []) as Record<string, unknown>[],
      (assetRes.data ?? []) as Record<string, unknown>[],
      window,
      buckets,
    );
  }

  // 3. Governance Metrics — Admin only (profiles + audit_logs)
  let governance: GovernanceAnalyticsDto | null = null;
  if (isAdmin) {
    const startIso = `${window.startDate}T00:00:00.000Z`;
    const endIso = `${window.endDate}T23:59:59.999Z`;

    const [profilesRes, auditRes] = await Promise.all([
      rlsClient.from('profiles').select('id, status, mfa_enabled'),
      rlsClient
        .from('audit_logs')
        .select('id, outcome, created_at')
        .gte('created_at', startIso)
        .lte('created_at', endIso),
    ]);

    const profileRows = (profilesRes.data ?? []) as Record<string, unknown>[];
    const activeUsers = profileRows.filter((p) => p.status === 'Active').length;
    const mfaEnabledUsers = profileRows.filter((p) => Boolean(p.mfa_enabled)).length;
    const auditRows = (auditRes.data ?? []) as Record<string, unknown>[];

    governance = {
      totalUsers: profileRows.length,
      activeUsers,
      mfaAdoptionPct:
        profileRows.length > 0
          ? Math.round((mfaEnabledUsers / profileRows.length) * 1000) / 10
          : null,
      auditEventsInRange: auditRows.length,
      blockedActionsInRange: auditRows.filter((a) => a.outcome === 'Blocked').length,
    };
  }

  // 4. Personal notification summary — Employee scope (own rows only via RLS)
  let personalAlerts: PersonalAlertSummaryDto | null = null;
  if (isEmployee) {
    const { data: notifRows } = await rlsClient
      .from('notifications')
      .select('id, is_read')
      .eq('user_id', params.viewer.id);
    const list = notifRows ?? [];
    personalAlerts = {
      total: list.length,
      unreadCount: list.filter((n) => !Boolean(n.is_read)).length,
    };
  }

  const scope: AnalyticsScope = isAdmin
    ? 'organization'
    : isAnalyst
      ? 'security'
      : 'personal';

  return {
    scope,
    window,
    permissions: {
      canViewOrganizationGovernance: isAdmin,
      canViewVulnerabilities: isAdmin || isAnalyst,
      canExport: true,
    },
    incidents,
    vulnerabilities,
    governance,
    personalAlerts,
    generatedAt: new Date().toISOString(),
  };
}

export function buildAnalyticsCsv(report: AnalyticsResponseDto): string {
  const lines: string[] = [
    'Section,Metric,Value',
    `Metadata,Scope,${report.scope}`,
    `Metadata,Date Range,"${report.window.startDate} to ${report.window.endDate} (${report.window.days} days)"`,
    `Incidents,Total in Range,${report.incidents.totalInRange}`,
    `Incidents,All-Time Visible,${report.incidents.allTimeTotal}`,
    `Incidents,Open,${report.incidents.byStatus.Open}`,
    `Incidents,Investigating,${report.incidents.byStatus.Investigating}`,
    `Incidents,Contained,${report.incidents.byStatus.Contained}`,
    `Incidents,Resolved,${report.incidents.byStatus.Resolved}`,
    `Incidents,Critical Severity,${report.incidents.bySeverity.Critical}`,
    `Incidents,High Severity,${report.incidents.bySeverity.High}`,
    `Incidents,Medium Severity,${report.incidents.bySeverity.Medium}`,
    `Incidents,Low Severity,${report.incidents.bySeverity.Low}`,
    `Incidents,SLA Compliance Pct,${report.incidents.slaCompliancePct ?? 'N/A'}`,
    `Incidents,MTTR,${report.incidents.mttrDisplay}`,
  ];

  for (const cat of report.incidents.byCategory) {
    lines.push(`Incident Category,"${cat.label.replace(/"/g, '""')}",${cat.count}`);
  }

  if (report.vulnerabilities) {
    const v = report.vulnerabilities;
    lines.push(`Vulnerabilities,Total Tracked,${v.total}`);
    lines.push(`Vulnerabilities,Discovered in Range,${v.discoveredInRange}`);
    lines.push(`Vulnerabilities,Patching Progress Pct,${v.patchingProgressPct ?? 'N/A'}`);
    lines.push(`Vulnerabilities,Average CVSS,${v.averageCvss ?? 'N/A'}`);
    lines.push(`Vulnerabilities,Impacted Assets,${v.affectedAssets.impactedAssetsCount}`);
    lines.push(`Vulnerabilities,Unpatched,${v.byStatus.Unpatched}`);
    lines.push(`Vulnerabilities,In Remediation,${v.byStatus['In Remediation']}`);
    lines.push(`Vulnerabilities,Mitigated,${v.byStatus.Mitigated}`);
    lines.push(`Vulnerabilities,Patched,${v.byStatus.Patched}`);
  }

  if (report.governance) {
    lines.push(`Governance,Active Users,${report.governance.activeUsers}`);
    lines.push(`Governance,MFA Adoption Pct,${report.governance.mfaAdoptionPct ?? 'N/A'}`);
    lines.push(`Governance,Audit Events in Range,${report.governance.auditEventsInRange}`);
    lines.push(`Governance,Blocked Actions in Range,${report.governance.blockedActionsInRange}`);
  }

  lines.push('');
  lines.push('Trend Interval,Incidents Total,Incidents Resolved,Incidents Critical');
  for (const pt of report.incidents.trend) {
    lines.push(`"${pt.label} (${pt.startDate}..${pt.endDate})",${pt.incidents},${pt.resolved},${pt.critical}`);
  }

  if (report.vulnerabilities) {
    lines.push('');
    lines.push('Vulnerability Interval,Discovered,Patched,Critical or High');
    for (const pt of report.vulnerabilities.trend) {
      lines.push(`"${pt.label} (${pt.startDate}..${pt.endDate})",${pt.discovered},${pt.patched},${pt.criticalHigh}`);
    }
  }

  return lines.join('\n');
}
