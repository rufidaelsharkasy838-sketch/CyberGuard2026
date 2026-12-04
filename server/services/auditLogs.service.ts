import { createSupabaseUserClient, supabaseAdmin } from '../config/supabase.ts';
import { AppError } from '../middleware/errorHandler.ts';

export type AuditOutcome = 'Success' | 'Blocked' | 'Warning';

export type AuditActionCategory =
  | 'Authentication'
  | 'Incidents'
  | 'Vulnerabilities'
  | 'Users & Access'
  | 'Notifications'
  | 'Analytics & Audit'
  | 'System';

export type AuditResourceType =
  | 'auth'
  | 'incidents'
  | 'vulnerabilities'
  | 'users'
  | 'notifications'
  | 'analytics'
  | 'audit-logs'
  | 'system';

export interface AuditLogDto {
  id: string;
  timestamp: string;
  createdAt: string;
  actorId: string | null;
  actor: string;
  actorRole: string;
  action: string;
  category: AuditActionCategory;
  resource: string;
  resourceType: AuditResourceType;
  ipAddress: string;
  outcome: AuditOutcome;
  detail: string;
  metadata: Record<string, unknown>;
}

export interface AuditActorOption {
  key: string;
  label: string;
  role: string;
}

export interface AuditLogsSummary {
  total: number;
  successCount: number;
  blockedCount: number;
  warningCount: number;
}

export interface AuditLogsListResult {
  logs: AuditLogDto[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
  summary: AuditLogsSummary;
  actors: AuditActorOption[];
  categories: AuditActionCategory[];
  resourceTypes: AuditResourceType[];
}

export interface AuditLogsQueryInput {
  page: number;
  limit: number;
  search?: string;
  category?: string;
  actor?: string;
  resourceType?: string;
  outcome?: string;
  startDate?: string;
  endDate?: string;
}

export const ALL_AUDIT_CATEGORIES: AuditActionCategory[] = [
  'Authentication',
  'Incidents',
  'Vulnerabilities',
  'Users & Access',
  'Notifications',
  'Analytics & Audit',
  'System',
];

export const ALL_RESOURCE_TYPES: AuditResourceType[] = [
  'auth',
  'incidents',
  'vulnerabilities',
  'users',
  'notifications',
  'analytics',
  'audit-logs',
  'system',
];

const AUDIT_ACCESS_COOLDOWN_MS = 60_000;
const recentAccessLogMap = new Map<string, number>();

export function shouldRecordAuditAccess(actorId: string, nowMs = Date.now()): boolean {
  const last = recentAccessLogMap.get(actorId);
  if (last !== undefined && nowMs - last < AUDIT_ACCESS_COOLDOWN_MS) {
    return false;
  }
  recentAccessLogMap.set(actorId, nowMs);
  return true;
}

export function resetAuditAccessCooldownForTests(): void {
  recentAccessLogMap.clear();
}

function getRlsClient(accessToken?: string) {
  if (accessToken && typeof createSupabaseUserClient === 'function') {
    const client = createSupabaseUserClient(accessToken);
    if (client) return client;
  }
  return supabaseAdmin;
}

export function classifyAuditCategory(action: string, resource: string): AuditActionCategory {
  const act = action.toUpperCase();
  const res = resource.toLowerCase();

  if (
    act.startsWith('AUTH_') ||
    act.includes('LOGIN') ||
    act.includes('LOGOUT') ||
    act.includes('OAUTH') ||
    act.startsWith('ROLE_ESCALATION')
  ) {
    return 'Authentication';
  }
  if (act.startsWith('INCIDENT_') || act.includes('COMMENT') || res.startsWith('incidents') || res.startsWith('inc-')) {
    return 'Incidents';
  }
  if (act.startsWith('VULNERABILITY_') || act.startsWith('CVE_') || res.startsWith('vulnerabilities') || res.startsWith('cve-')) {
    return 'Vulnerabilities';
  }
  if (
    act.startsWith('USER_') ||
    act.startsWith('MFA_') ||
    act.startsWith('PROFILE_') ||
    act.startsWith('IAM_') ||
    res.startsWith('users') ||
    res.startsWith('profiles')
  ) {
    return 'Users & Access';
  }
  if (act.startsWith('NOTIFICATION') || res.startsWith('notifications')) {
    return 'Notifications';
  }
  if (act.startsWith('ANALYTICS_') || act.startsWith('AUDIT_LOG') || res.startsWith('analytics') || res.startsWith('audit')) {
    return 'Analytics & Audit';
  }
  return 'System';
}

export function classifyResourceType(resource: string, action: string): AuditResourceType {
  const res = resource.toLowerCase();
  const act = action.toUpperCase();

  if (res.startsWith('auth') || act.startsWith('AUTH_') || act.includes('LOGIN') || act.includes('LOGOUT')) {
    return 'auth';
  }
  if (res.startsWith('incidents') || res.startsWith('inc-') || act.startsWith('INCIDENT_') || act.includes('COMMENT')) {
    return 'incidents';
  }
  if (res.startsWith('vulnerabilities') || res.startsWith('cve-') || act.startsWith('VULNERABILITY_') || act.startsWith('CVE_')) {
    return 'vulnerabilities';
  }
  if (res.startsWith('users') || res.startsWith('profiles') || act.startsWith('USER_') || act.startsWith('MFA_')) {
    return 'users';
  }
  if (res.startsWith('notifications') || act.startsWith('NOTIFICATION')) {
    return 'notifications';
  }
  if (res.startsWith('analytics') || act.startsWith('ANALYTICS_')) {
    return 'analytics';
  }
  if (res.startsWith('audit') || act.startsWith('AUDIT_LOG')) {
    return 'audit-logs';
  }
  return 'system';
}

function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

function mapAuditRow(row: Record<string, unknown>): AuditLogDto {
  const createdAt = String(row.created_at ?? new Date().toISOString());
  const action = String(row.action ?? 'SYSTEM_EVENT');
  const resource = String(row.resource ?? 'system');
  const rawOutcome = String(row.outcome ?? 'Success');
  const outcome: AuditOutcome =
    rawOutcome === 'Blocked' || rawOutcome === 'Warning' ? rawOutcome : 'Success';

  return {
    id: String(row.id ?? ''),
    timestamp: formatUtcTimestamp(createdAt),
    createdAt,
    actorId: row.actor_id ? String(row.actor_id) : null,
    actor: String(row.actor_name ?? 'System'),
    actorRole: String(row.actor_role ?? 'System'),
    action,
    category: classifyAuditCategory(action, resource),
    resource,
    resourceType: classifyResourceType(resource, action),
    ipAddress: row.ip_address ? String(row.ip_address) : 'internal',
    outcome,
    detail: String(row.detail ?? ''),
    metadata:
      row.metadata && typeof row.metadata === 'object' && !Array.isArray(row.metadata)
        ? (row.metadata as Record<string, unknown>)
        : {},
  };
}

export function resolveAuditDateBounds(startDate?: string, endDate?: string): {
  startMs: number | null;
  endMs: number | null;
} {
  if (!startDate && !endDate) {
    return { startMs: null, endMs: null };
  }

  let startMs: number | null = null;
  let endMs: number | null = null;

  if (startDate) {
    const parsed = new Date(`${startDate}T00:00:00.000Z`);
    if (Number.isNaN(parsed.getTime())) {
      throw new AppError('Invalid startDate parameter.', 400, 'INVALID_DATE_RANGE');
    }
    startMs = parsed.getTime();
  }

  if (endDate) {
    const parsed = new Date(`${endDate}T23:59:59.999Z`);
    if (Number.isNaN(parsed.getTime())) {
      throw new AppError('Invalid endDate parameter.', 400, 'INVALID_DATE_RANGE');
    }
    endMs = parsed.getTime();
  }

  if (startMs !== null && endMs !== null) {
    if (startMs > endMs) {
      throw new AppError('startDate must be on or before endDate.', 400, 'INVALID_DATE_RANGE');
    }
    const spanDays = Math.round((endMs - startMs) / 86_400_000) + 1;
    if (spanDays > 366) {
      throw new AppError('Date range cannot exceed 366 days.', 400, 'DATE_RANGE_TOO_LARGE');
    }
  }

  return { startMs, endMs };
}

export async function listAuditLogs(params: {
  accessToken?: string;
  query: AuditLogsQueryInput;
}): Promise<AuditLogsListResult> {
  const rlsClient = getRlsClient(params.accessToken);
  if (!rlsClient) {
    throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
  }

  const { startMs, endMs } = resolveAuditDateBounds(
    params.query.startDate,
    params.query.endDate,
  );

  const { data, error } = await rlsClient
    .from('audit_logs')
    .select(
      'id, actor_id, actor_name, actor_role, action, resource, ip_address, outcome, detail, metadata, created_at',
    )
    .order('created_at', { ascending: false })
    .limit(2000);

  if (error) {
    throw new AppError('Failed to retrieve audit logs', 500, 'AUDIT_LOGS_QUERY_FAILED');
  }

  const allMapped = ((data ?? []) as Record<string, unknown>[]).map(mapAuditRow);

  // Build unique actor options from live records
  const actorMap = new Map<string, AuditActorOption>();
  for (const item of allMapped) {
    const key = item.actorId ?? `name:${item.actor}`;
    if (!actorMap.has(key)) {
      actorMap.set(key, {
        key,
        label: item.actor,
        role: item.actorRole,
      });
    }
  }
  const actors = Array.from(actorMap.values()).sort((a, b) => a.label.localeCompare(b.label));

  const searchLower = params.query.search?.trim().toLowerCase() ?? '';
  const categoryFilter = params.query.category?.trim();
  const actorFilter = params.query.actor?.trim();
  const resourceTypeFilter = params.query.resourceType?.trim();
  const outcomeFilter = params.query.outcome?.trim();

  const filtered = allMapped.filter((entry) => {
    if (outcomeFilter && outcomeFilter !== 'All') {
      if (outcomeFilter === 'Failure') {
        if (entry.outcome !== 'Blocked' && entry.outcome !== 'Warning') return false;
      } else if (entry.outcome !== outcomeFilter) {
        return false;
      }
    }

    if (categoryFilter && categoryFilter !== 'All' && entry.category !== categoryFilter) {
      return false;
    }

    if (
      resourceTypeFilter &&
      resourceTypeFilter !== 'All' &&
      entry.resourceType !== resourceTypeFilter
    ) {
      return false;
    }

    if (actorFilter && actorFilter !== 'All') {
      const normalizedFilter = actorFilter.toLowerCase();
      const matchesActorId = entry.actorId?.toLowerCase() === normalizedFilter;
      const matchesKey = `name:${entry.actor}`.toLowerCase() === normalizedFilter;
      const matchesName = entry.actor.toLowerCase().includes(normalizedFilter);
      if (!matchesActorId && !matchesKey && !matchesName) {
        return false;
      }
    }

    if (startMs !== null || endMs !== null) {
      const createdMs = new Date(entry.createdAt).getTime();
      if (!Number.isFinite(createdMs)) return false;
      if (startMs !== null && createdMs < startMs) return false;
      if (endMs !== null && createdMs > endMs) return false;
    }

    if (searchLower) {
      const haystack = [entry.actor, entry.action, entry.resource, entry.ipAddress, entry.detail]
        .join(' ')
        .toLowerCase();
      if (!haystack.includes(searchLower)) {
        return false;
      }
    }

    return true;
  });

  const summary: AuditLogsSummary = {
    total: allMapped.length,
    successCount: allMapped.filter((l) => l.outcome === 'Success').length,
    blockedCount: allMapped.filter((l) => l.outcome === 'Blocked').length,
    warningCount: allMapped.filter((l) => l.outcome === 'Warning').length,
  };

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / params.query.limit));
  const safePage = Math.min(params.query.page, totalPages);
  const startIdx = (safePage - 1) * params.query.limit;
  const pagedLogs = filtered.slice(startIdx, startIdx + params.query.limit);

  return {
    logs: pagedLogs,
    pagination: {
      page: safePage,
      limit: params.query.limit,
      total,
      totalPages,
    },
    summary,
    actors,
    categories: ALL_AUDIT_CATEGORIES,
    resourceTypes: ALL_RESOURCE_TYPES,
  };
}

export async function getAuditLogById(params: {
  accessToken?: string;
  id: string;
}): Promise<AuditLogDto> {
  const rlsClient = getRlsClient(params.accessToken);
  if (!rlsClient) {
    throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
  }

  const { data, error } = await rlsClient
    .from('audit_logs')
    .select(
      'id, actor_id, actor_name, actor_role, action, resource, ip_address, outcome, detail, metadata, created_at',
    )
    .eq('id', params.id)
    .single();

  if (error || !data) {
    throw new AppError('Audit log entry not found', 404, 'AUDIT_LOG_NOT_FOUND');
  }

  return mapAuditRow(data as Record<string, unknown>);
}

function sanitizeCsvCell(raw: string): string {
  const value = String(raw ?? '');
  const formulaSafe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

export function buildAuditLogsCsv(logs: AuditLogDto[]): string {
  const header = [
    'ID',
    'Timestamp',
    'Actor',
    'Actor Role',
    'Action',
    'Category',
    'Resource Type',
    'Resource',
    'Source IP',
    'Outcome',
    'Detail',
  ].join(',');

  const rows = logs.map((entry) =>
    [
      sanitizeCsvCell(entry.id),
      sanitizeCsvCell(entry.timestamp),
      sanitizeCsvCell(entry.actor),
      sanitizeCsvCell(entry.actorRole),
      sanitizeCsvCell(entry.action),
      sanitizeCsvCell(entry.category),
      sanitizeCsvCell(entry.resourceType),
      sanitizeCsvCell(entry.resource),
      sanitizeCsvCell(entry.ipAddress),
      sanitizeCsvCell(entry.outcome),
      sanitizeCsvCell(entry.detail),
    ].join(','),
  );

  return [header, ...rows].join('\n');
}
