import { Router } from 'express';
import { z } from 'zod';
import { createSupabaseUserClient, supabaseAdmin } from '../config/supabase.ts';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import { createSystemNotifications } from '../services/notifications.service.ts';
import { AuthenticatedUser, UserRole } from '../types/auth.ts';

export const incidentsRouter = Router();

// Every incident route requires an active authenticated session
incidentsRouter.use(authenticate);

const severityEnum = z.enum(['Critical', 'High', 'Medium', 'Low']);
const statusEnum = z.enum(['Open', 'Investigating', 'Contained', 'Resolved']);

const DEFAULT_VECTORS = [
  'Email & Phishing',
  'Identity & Access',
  'Cloud Storage',
  'Endpoint & Host',
  'Network Perimeter',
  'Container Runtime',
];

const SEVERITY_RANK: Record<z.infer<typeof severityEnum>, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const SLA_HOURS_BY_SEVERITY: Record<z.infer<typeof severityEnum>, number> = {
  Critical: 1,
  High: 4,
  Medium: 24,
  Low: 72,
};

const incidentIdParamsSchema = z.object({
  id: z.string().uuid('Valid incident UUID is required'),
});

const listIncidentsQuerySchema = z.object({
  search: z.string().max(120).optional().default(''),
  severity: z.enum(['All', 'Critical', 'High', 'Medium', 'Low']).optional().default('All'),
  status: z.enum(['All', 'Open', 'Investigating', 'Contained', 'Resolved']).optional().default('All'),
  vector: z.string().max(80).optional().default('All'),
  sortBy: z
    .enum(['created_at', 'updated_at', 'sla_due_at', 'severity', 'status', 'incident_code'])
    .optional()
    .default('created_at'),
  sortOrder: z.enum(['asc', 'desc']).optional().default('desc'),
  page: z.coerce.number().int().min(1).max(1000).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(10),
});

const sourceIpSchema = z
  .string()
  .trim()
  .max(64)
  .regex(/^[a-fA-F0-9:./-]+$/, 'Source IP must be a valid IPv4, IPv6, or CIDR address');

const createIncidentSchema = z
  .object({
    title: z.string().trim().min(3, 'Incident title must be at least 3 characters').max(200),
    severity: severityEnum,
    vector: z.string().trim().min(2, 'Threat vector is required').max(80),
    summary: z.string().trim().min(5, 'Incident summary must be at least 5 characters').max(4000),
    assetId: z.string().uuid('Valid asset UUID is required').nullable().optional(),
    affectedAsset: z.string().trim().max(120).optional(),
    sourceIp: sourceIpSchema.nullable().optional().or(z.literal('')),
    mitreTactic: z.string().trim().max(120).nullable().optional(),
    evidencePath: z.string().trim().max(255).nullable().optional(),
    status: statusEnum.optional(),
    assigneeId: z.string().uuid('Valid assignee UUID is required').nullable().optional(),
  })
  .strict();

const updateIncidentSchema = z
  .object({
    title: z.string().trim().min(3, 'Incident title must be at least 3 characters').max(200).optional(),
    severity: severityEnum.optional(),
    status: statusEnum.optional(),
    vector: z.string().trim().min(2, 'Threat vector is required').max(80).optional(),
    summary: z.string().trim().min(5, 'Incident summary must be at least 5 characters').max(4000).optional(),
    assetId: z.string().uuid('Valid asset UUID is required').nullable().optional(),
    affectedAsset: z.string().trim().max(120).optional(),
    assigneeId: z.string().uuid('Valid assignee UUID is required').nullable().optional(),
    sourceIp: sourceIpSchema.nullable().optional().or(z.literal('')),
    mitreTactic: z.string().trim().max(120).nullable().optional(),
    evidencePath: z.string().trim().max(255).nullable().optional(),
  })
  .strict();

const createCommentSchema = z
  .object({
    body: z.string().trim().min(1, 'Comment cannot be empty').max(2000),
    isInternal: z.boolean().optional().default(false),
  })
  .strict();

function getRlsClient(accessToken?: string) {
  if (accessToken && typeof createSupabaseUserClient === 'function') {
    const client = createSupabaseUserClient(accessToken);
    if (client) return client;
  }
  return supabaseAdmin;
}

function sanitizeSearchTerm(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9\s@._:-]/g, '').trim();
}

function computeSlaDueAt(severity: z.infer<typeof severityEnum>, baseDate = new Date()): string {
  const hours = SLA_HOURS_BY_SEVERITY[severity] ?? 24;
  return new Date(baseDate.getTime() + hours * 60 * 60 * 1000).toISOString();
}

function formatDetectedAt(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Recently';
  return d.toLocaleString('en-US', {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }) + ' UTC';
}

function formatSlaRemaining(slaDueAt: string, status: string, resolvedAt: string | null): string {
  if (status === 'Resolved') {
    if (resolvedAt) {
      return `Resolved ${formatDetectedAt(resolvedAt)}`;
    }
    return 'Resolved';
  }
  if (status === 'Contained') {
    return 'Contained';
  }
  const dueMs = new Date(slaDueAt).getTime();
  if (Number.isNaN(dueMs)) return 'SLA tracked';
  const diffMin = Math.round((dueMs - Date.now()) / 60_000);
  if (diffMin <= 0) {
    const overdueMin = Math.abs(diffMin);
    if (overdueMin >= 60) {
      return `Overdue ${Math.floor(overdueMin / 60)}h ${overdueMin % 60}m`;
    }
    return `Overdue ${Math.max(1, overdueMin)}m`;
  }
  if (diffMin >= 1440) {
    const days = Math.floor(diffMin / 1440);
    const hours = Math.floor((diffMin % 1440) / 60);
    return `${days}d ${hours}h remaining`;
  }
  if (diffMin >= 60) {
    const hours = Math.floor(diffMin / 60);
    const mins = diffMin % 60;
    return `${hours}h ${mins}m remaining`;
  }
  return `${diffMin}m remaining`;
}

interface ProfileLookup {
  fullName: string;
  role: UserRole;
}

async function hydrateIncidentRows(
  rows: Record<string, unknown>[],
  viewer: AuthenticatedUser,
) {
  if (!supabaseAdmin || rows.length === 0) {
    return [];
  }

  const profileIds = new Set<string>();
  const assetIds = new Set<string>();
  const incidentIds: string[] = [];

  for (const row of rows) {
    incidentIds.push(String(row.id));
    if (typeof row.reporter_id === 'string' && row.reporter_id) {
      profileIds.add(row.reporter_id);
    }
    if (typeof row.assignee_id === 'string' && row.assignee_id) {
      profileIds.add(row.assignee_id);
    }
    if (typeof row.asset_id === 'string' && row.asset_id) {
      assetIds.add(row.asset_id);
    }
  }

  const profileMap = new Map<string, ProfileLookup>();
  if (profileIds.size > 0) {
    const { data: profiles } = await supabaseAdmin
      .from('profiles')
      .select('id, full_name, role')
      .in('id', Array.from(profileIds));

    for (const p of profiles ?? []) {
      profileMap.set(String(p.id), {
        fullName: String(p.full_name),
        role: p.role as UserRole,
      });
    }
  }

  const assetMap = new Map<string, string>();
  if (assetIds.size > 0) {
    let assetQuery = supabaseAdmin
      .from('assets')
      .select('id, hostname, environment')
      .in('id', Array.from(assetIds));

    // Prevent exposing internal Production/Staging inventory hostnames to Employees
    if (viewer.role === 'Employee') {
      assetQuery = assetQuery.eq('environment', 'Corporate');
    }

    const { data: assets } = await assetQuery;
    for (const a of assets ?? []) {
      assetMap.set(String(a.id), String(a.hostname));
    }
  }

  const commentCounts = new Map<string, number>();
  if (incidentIds.length > 0) {
    let commentQuery = supabaseAdmin
      .from('incident_comments')
      .select('incident_id, is_internal')
      .in('incident_id', incidentIds);

    if (viewer.role === 'Employee') {
      commentQuery = commentQuery.eq('is_internal', false);
    }

    const { data: comments } = await commentQuery;
    for (const c of comments ?? []) {
      const iid = String(c.incident_id);
      commentCounts.set(iid, (commentCounts.get(iid) ?? 0) + 1);
    }
  }

  return rows.map((row) => {
    const id = String(row.id);
    const reporterId = String(row.reporter_id);
    const assigneeId = typeof row.assignee_id === 'string' && row.assignee_id ? row.assignee_id : null;
    const assetId = typeof row.asset_id === 'string' && row.asset_id ? row.asset_id : null;
    const reporter = profileMap.get(reporterId);
    const assignee = assigneeId ? profileMap.get(assigneeId) : undefined;
    const status = String(row.status);
    const slaDueAt = String(row.sla_due_at);
    const resolvedAt = typeof row.resolved_at === 'string' ? row.resolved_at : null;
    const createdAt = String(row.created_at);

    let affectedAsset = 'Unspecified Asset';
    if (assetId) {
      affectedAsset =
        assetMap.get(assetId) ??
        (viewer.role === 'Employee' ? 'Protected Corporate Asset' : 'Unspecified Asset');
    }

    return {
      id,
      incidentCode: String(row.incident_code),
      title: String(row.title),
      severity: row.severity as z.infer<typeof severityEnum>,
      status: status as z.infer<typeof statusEnum>,
      vector: String(row.vector),
      mitreTactic:
        typeof row.mitre_tactic === 'string' && row.mitre_tactic.trim()
          ? row.mitre_tactic
          : 'Unclassified',
      sourceIp:
        typeof row.source_ip === 'string' && row.source_ip.trim()
          ? row.source_ip
          : 'Not captured',
      summary: String(row.summary),
      evidencePath: typeof row.evidence_path === 'string' ? row.evidence_path : null,
      assetId,
      affectedAsset,
      reporterId,
      reportedBy: reporter ? `${reporter.fullName} (${reporter.role})` : 'Registered User',
      assigneeId,
      assignee: assignee ? assignee.fullName : 'Unassigned',
      slaDueAt,
      resolvedAt,
      createdAt,
      updatedAt: String(row.updated_at ?? createdAt),
      detectedAt: formatDetectedAt(createdAt),
      slaRemaining: formatSlaRemaining(slaDueAt, status, resolvedAt),
      commentCount: commentCounts.get(id) ?? 0,
    };
  });
}

async function generateIncidentCode(): Promise<string> {
  if (!supabaseAdmin) {
    return `INC-${4822 + Math.floor(Math.random() * 500)}`;
  }

  const { data } = await supabaseAdmin
    .from('incidents')
    .select('incident_code')
    .order('created_at', { ascending: false })
    .limit(50);

  let maxNum = 4821;
  for (const row of data ?? []) {
    const match = /^INC-(\d+)$/.exec(String(row.incident_code ?? ''));
    if (match) {
      const parsed = Number.parseInt(match[1], 10);
      if (Number.isFinite(parsed) && parsed > maxNum) {
        maxNum = parsed;
      }
    }
  }

  return `INC-${maxNum + 1}`;
}

async function resolveAssetForUser(
  viewer: AuthenticatedUser,
  assetId: string | null | undefined,
  affectedAsset: string | undefined,
  rlsClient: NonNullable<ReturnType<typeof getRlsClient>>,
): Promise<{ resolvedAssetId: string | null; unmatchedAssetLabel: string | null }> {
  if (!supabaseAdmin) {
    return { resolvedAssetId: null, unmatchedAssetLabel: null };
  }

  if (assetId) {
    if (viewer.role === 'Employee') {
      // Check against safe Corporate reportable assets RPC / Corporate filter
      const rpcRes = await rlsClient.rpc('list_employee_reportable_assets');
      const reportableRows = Array.isArray(rpcRes?.data)
        ? (rpcRes.data as Array<{ id: string; hostname: string }>)
        : [];
      const allowedViaRpc = reportableRows.some((a) => String(a.id) === assetId);
      if (!allowedViaRpc) {
        const { data: corpAsset } = await supabaseAdmin
          .from('assets')
          .select('id, environment')
          .eq('id', assetId)
          .single();
        if (!corpAsset || corpAsset.environment !== 'Corporate') {
          throw new AppError(
            'Employees may only link incidents to reportable Corporate assets.',
            403,
            'ASSET_ACCESS_FORBIDDEN',
          );
        }
      }
      return { resolvedAssetId: assetId, unmatchedAssetLabel: null };
    }

    const { data: asset } = await supabaseAdmin
      .from('assets')
      .select('id')
      .eq('id', assetId)
      .single();
    if (!asset) {
      throw new AppError('Referenced asset does not exist.', 400, 'ASSET_NOT_FOUND');
    }
    return { resolvedAssetId: assetId, unmatchedAssetLabel: null };
  }

  const trimmedHostname = affectedAsset?.trim();
  if (!trimmedHostname) {
    return { resolvedAssetId: null, unmatchedAssetLabel: null };
  }

  let lookup = supabaseAdmin
    .from('assets')
    .select('id, hostname, environment')
    .ilike('hostname', trimmedHostname)
    .limit(1);

  if (viewer.role === 'Employee') {
    lookup = lookup.eq('environment', 'Corporate');
  }

  const { data: matched } = await lookup;
  if (matched && matched.length > 0) {
    return { resolvedAssetId: String(matched[0].id), unmatchedAssetLabel: null };
  }

  return { resolvedAssetId: null, unmatchedAssetLabel: trimmedHostname };
}

async function validateAssigneeId(assigneeId: string | null | undefined): Promise<string | null> {
  if (!assigneeId) return null;
  if (!supabaseAdmin) return assigneeId;

  const { data: profile, error } = await supabaseAdmin
    .from('profiles')
    .select('id, role, status')
    .eq('id', assigneeId)
    .single();

  if (error || !profile) {
    throw new AppError('Assigned analyst profile not found.', 400, 'ASSIGNEE_NOT_FOUND');
  }

  if (profile.status !== 'Active') {
    throw new AppError('Cannot assign incidents to a suspended user.', 400, 'ASSIGNEE_SUSPENDED');
  }

  if (profile.role !== 'Admin' && profile.role !== 'Security Analyst') {
    throw new AppError(
      'Incidents can only be assigned to Admin or Security Analyst personnel.',
      400,
      'INVALID_ASSIGNEE_ROLE',
    );
  }

  return String(profile.id);
}

async function loadAuthorizedIncidentRow(
  id: string,
  req: { user?: AuthenticatedUser; accessToken?: string },
  attemptedAction: string,
) {
  if (!supabaseAdmin || !req.user) {
    throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
  }

  const rlsClient = getRlsClient(req.accessToken);
  let query = rlsClient!.from('incidents').select('*').eq('id', id);
  if (req.user.role === 'Employee') {
    query = query.eq('reporter_id', req.user.id);
  }

  const { data: incidentRow } = await query.single();

  if (!incidentRow) {
    if (req.user.role === 'Employee') {
      const { data: existingRow } = await supabaseAdmin
        .from('incidents')
        .select('id, reporter_id')
        .eq('id', id)
        .single();

      if (existingRow && String(existingRow.reporter_id) !== req.user.id) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'INCIDENT_ACCESS_BLOCKED',
          resource: `incidents/${id}`,
          outcome: 'Blocked',
          detail: `Blocked Employee attempt to ${attemptedAction} another user's incident.`,
        });
        throw new AppError(
          'Access denied. Employees can only access incidents they reported.',
          403,
          'FORBIDDEN',
        );
      }
    }
    throw new AppError('Incident not found', 404, 'INCIDENT_NOT_FOUND');
  }

  return incidentRow as Record<string, unknown>;
}

// GET /api/v1/incidents/meta - Role-scoped assets, assignable analysts, and vectors
incidentsRouter.get('/meta', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const rlsClient = getRlsClient(req.accessToken);
    let reportableAssets: Array<{
      id: string;
      hostname: string;
      environment?: string;
      criticality?: string;
    }> = [];

    if (req.user.role === 'Employee') {
      const rpcRes = await rlsClient!.rpc('list_employee_reportable_assets');
      if (!rpcRes.error && Array.isArray(rpcRes.data)) {
        reportableAssets = (rpcRes.data as Array<{ id: string; hostname: string }>).map((a) => ({
          id: String(a.id),
          hostname: String(a.hostname),
        }));
      } else {
        const { data: corpAssets } = await supabaseAdmin
          .from('assets')
          .select('id, hostname')
          .eq('environment', 'Corporate')
          .order('hostname', { ascending: true });
        reportableAssets = (corpAssets ?? []).map((a) => ({
          id: String(a.id),
          hostname: String(a.hostname),
        }));
      }
    } else {
      const { data: allAssets } = await rlsClient!
        .from('assets')
        .select('id, hostname, environment, criticality')
        .order('hostname', { ascending: true });
      reportableAssets = (allAssets ?? []).map((a) => ({
        id: String(a.id),
        hostname: String(a.hostname),
        environment: String(a.environment),
        criticality: String(a.criticality),
      }));
    }

    let assignableAnalysts: Array<{
      id: string;
      fullName: string;
      role: UserRole;
      department: string;
    }> = [];

    if (req.user.role === 'Admin' || req.user.role === 'Security Analyst') {
      const { data: analysts } = await supabaseAdmin
        .from('profiles')
        .select('id, full_name, role, department')
        .in('role', ['Admin', 'Security Analyst'])
        .eq('status', 'Active')
        .order('full_name', { ascending: true });

      assignableAnalysts = (analysts ?? []).map((u) => ({
        id: String(u.id),
        fullName: String(u.full_name),
        role: u.role as UserRole,
        department: String(u.department ?? 'Security Operations'),
      }));
    }

    res.status(200).json({
      reportableAssets,
      assignableAnalysts,
      vectors: DEFAULT_VECTORS,
    });
  } catch (error) {
    next(error);
  }
});

// GET /api/v1/incidents - List incidents with filtering, search, sorting, pagination, and RLS isolation
incidentsRouter.get(
  '/',
  validate({ query: listIncidentsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { search, severity, status, vector, sortBy, sortOrder, page, limit } =
        req.query as unknown as z.infer<typeof listIncidentsQuerySchema>;

      const rlsClient = getRlsClient(req.accessToken);
      const isEmployee = req.user.role === 'Employee';
      const from = (page - 1) * limit;
      const to = from + limit - 1;

      let query = rlsClient!.from('incidents').select('*', { count: 'exact' });

      if (isEmployee) {
        query = query.eq('reporter_id', req.user.id);
      }
      if (severity !== 'All') {
        query = query.eq('severity', severity);
      }
      if (status !== 'All') {
        query = query.eq('status', status);
      }
      if (vector !== 'All') {
        query = query.eq('vector', vector);
      }

      const safeSearch = sanitizeSearchTerm(search);
      if (safeSearch) {
        const orClauses = [
          `incident_code.ilike.%${safeSearch}%`,
          `title.ilike.%${safeSearch}%`,
          `summary.ilike.%${safeSearch}%`,
          `vector.ilike.%${safeSearch}%`,
          `mitre_tactic.ilike.%${safeSearch}%`,
        ];

        // Include matching asset hostnames (Corporate only for Employee)
        let assetSearch = supabaseAdmin
          .from('assets')
          .select('id')
          .ilike('hostname', `%${safeSearch}%`)
          .limit(20);
        if (isEmployee) {
          assetSearch = assetSearch.eq('environment', 'Corporate');
        }
        const { data: matchedAssets } = await assetSearch;
        const matchedAssetIds = (matchedAssets ?? []).map((a) => String(a.id));
        if (matchedAssetIds.length > 0) {
          orClauses.push(`asset_id.in.(${matchedAssetIds.join(',')})`);
        }

        // For Admin/Analyst, also match assigned analyst names
        if (!isEmployee) {
          const { data: matchedProfiles } = await supabaseAdmin
            .from('profiles')
            .select('id')
            .ilike('full_name', `%${safeSearch}%`)
            .limit(20);
          const matchedProfileIds = (matchedProfiles ?? []).map((p) => String(p.id));
          if (matchedProfileIds.length > 0) {
            orClauses.push(`assignee_id.in.(${matchedProfileIds.join(',')})`);
          }
        }

        query = query.or(orClauses.join(','));
      }

      let rows: Record<string, unknown>[] = [];
      let total = 0;

      if (sortBy === 'severity') {
        const { data: allMatched, error: listError } = await query.order('created_at', {
          ascending: false,
        });
        if (listError) {
          throw new AppError('Failed to query security incidents', 500, 'INCIDENTS_QUERY_FAILED');
        }
        const sorted = [...(allMatched ?? [])].sort((a, b) => {
          const rankA = SEVERITY_RANK[a.severity as z.infer<typeof severityEnum>] ?? 0;
          const rankB = SEVERITY_RANK[b.severity as z.infer<typeof severityEnum>] ?? 0;
          if (rankA !== rankB) {
            return sortOrder === 'asc' ? rankA - rankB : rankB - rankA;
          }
          return (
            new Date(String(b.created_at)).getTime() - new Date(String(a.created_at)).getTime()
          );
        });
        total = sorted.length;
        rows = sorted.slice(from, to + 1) as Record<string, unknown>[];
      } else {
        query = query.order(sortBy, { ascending: sortOrder === 'asc' });
        const { data: pagedRows, error: listError, count } = await query.range(from, to);
        if (listError) {
          throw new AppError('Failed to query security incidents', 500, 'INCIDENTS_QUERY_FAILED');
        }
        rows = (pagedRows ?? []) as Record<string, unknown>[];
        total = count ?? rows.length;
      }

      // Compute role-scoped summary & available vectors across visible incidents
      let summaryQuery = rlsClient!.from('incidents').select('severity, status, vector');
      if (isEmployee) {
        summaryQuery = summaryQuery.eq('reporter_id', req.user.id);
      }
      const { data: visibleMetaRows } = await summaryQuery;
      const metaRows = visibleMetaRows ?? [];

      const summary = {
        total: metaRows.length,
        openCount: metaRows.filter((r) => r.status === 'Open').length,
        investigatingCount: metaRows.filter((r) => r.status === 'Investigating').length,
        containedCount: metaRows.filter((r) => r.status === 'Contained').length,
        resolvedCount: metaRows.filter((r) => r.status === 'Resolved').length,
        criticalActiveCount: metaRows.filter(
          (r) => r.severity === 'Critical' && r.status !== 'Resolved',
        ).length,
      };

      const vectorSet = new Set<string>(DEFAULT_VECTORS);
      for (const r of metaRows) {
        if (typeof r.vector === 'string' && r.vector.trim()) {
          vectorSet.add(r.vector.trim());
        }
      }

      const incidents = await hydrateIncidentRows(rows, req.user);

      res.status(200).json({
        incidents,
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit)),
        },
        summary,
        vectors: Array.from(vectorSet),
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/incidents/:id - Fetch single incident & role-filtered comments
incidentsRouter.get(
  '/:id',
  validate({ params: incidentIdParamsSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof incidentIdParamsSchema>;
      const incidentRow = await loadAuthorizedIncidentRow(id, req, 'view');
      const [hydratedIncident] = await hydrateIncidentRows([incidentRow], req.user);

      const rlsClient = getRlsClient(req.accessToken);
      let commentsQuery = rlsClient!
        .from('incident_comments')
        .select('id, incident_id, author_id, body, is_internal, created_at')
        .eq('incident_id', id)
        .order('created_at', { ascending: true });

      if (req.user.role === 'Employee') {
        commentsQuery = commentsQuery.eq('is_internal', false);
      }

      const { data: commentRows, error: commentError } = await commentsQuery;
      if (commentError) {
        throw new AppError('Failed to load incident comments', 500, 'COMMENTS_QUERY_FAILED');
      }

      const authorIds = Array.from(
        new Set((commentRows ?? []).map((c) => String(c.author_id)).filter(Boolean)),
      );
      const authorMap = new Map<string, ProfileLookup>();
      if (authorIds.length > 0) {
        const { data: authors } = await supabaseAdmin
          .from('profiles')
          .select('id, full_name, role')
          .in('id', authorIds);
        for (const a of authors ?? []) {
          authorMap.set(String(a.id), {
            fullName: String(a.full_name),
            role: a.role as UserRole,
          });
        }
      }

      const comments = (commentRows ?? []).map((c) => {
        const author = authorMap.get(String(c.author_id));
        return {
          id: String(c.id),
          incidentId: String(c.incident_id),
          authorId: String(c.author_id),
          authorName: author?.fullName ?? 'CyberGuard User',
          authorRole: author?.role ?? 'Employee',
          body: String(c.body),
          isInternal: Boolean(c.is_internal),
          createdAt: String(c.created_at),
        };
      });

      res.status(200).json({
        incident: hydratedIncident,
        comments,
      });
    } catch (error) {
      next(error);
    }
  },
);

// POST /api/v1/incidents - Create security incident (Employees strictly limited to Open + unassigned + self-reported)
incidentsRouter.post('/', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const ipAddress = getClientIp(req);
    const rawBody =
      req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};

    if (req.user.role === 'Employee') {
      const attemptedForeignReporter =
        'reporterId' in rawBody && rawBody.reporterId !== undefined && rawBody.reporterId !== req.user.id;
      const attemptedAssignee =
        'assigneeId' in rawBody && rawBody.assigneeId !== undefined && rawBody.assigneeId !== null && rawBody.assigneeId !== '';
      const attemptedNonOpenStatus =
        'status' in rawBody && rawBody.status !== undefined && rawBody.status !== 'Open';
      const attemptedResolvedAt =
        'resolvedAt' in rawBody && rawBody.resolvedAt !== undefined && rawBody.resolvedAt !== null && rawBody.resolvedAt !== '';

      if (
        attemptedForeignReporter ||
        attemptedAssignee ||
        attemptedNonOpenStatus ||
        attemptedResolvedAt
      ) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'INCIDENT_PRIVILEGE_ESCALATION_BLOCKED',
          resource: 'incidents/create',
          ipAddress,
          outcome: 'Blocked',
          detail: 'Blocked Employee attempt to set privileged incident fields (status, assignee, or reporterId) during creation.',
          metadata: {
            attemptedForeignReporter,
            attemptedAssignee,
            attemptedNonOpenStatus,
            attemptedResolvedAt,
          },
        });
        throw new AppError(
          'Employees can only submit Open, unassigned incidents under their own account.',
          403,
          'INCIDENT_PRIVILEGE_FORBIDDEN',
        );
      }
    }

    const parsed = createIncidentSchema.parse(req.body);
    const rlsClient = getRlsClient(req.accessToken);
    const { resolvedAssetId, unmatchedAssetLabel } = await resolveAssetForUser(
      req.user,
      parsed.assetId,
      parsed.affectedAsset,
      rlsClient!,
    );

    const status = req.user.role === 'Employee' ? 'Open' : parsed.status ?? 'Open';
    const assigneeId =
      req.user.role === 'Employee' ? null : await validateAssigneeId(parsed.assigneeId);

    const nowIso = new Date().toISOString();
    const resolvedAt = status === 'Resolved' ? nowIso : null;
    const slaDueAt = computeSlaDueAt(parsed.severity);
    const incidentCode = await generateIncidentCode();

    const summaryText = unmatchedAssetLabel
      ? `${parsed.summary}\n\n[Reported Asset: ${unmatchedAssetLabel}]`
      : parsed.summary;

    const insertPayload = {
      incident_code: incidentCode,
      title: parsed.title,
      severity: parsed.severity,
      status,
      vector: parsed.vector,
      mitre_tactic: parsed.mitreTactic?.trim() || 'TA0001 · Initial Access',
      source_ip: parsed.sourceIp?.trim() || null,
      summary: summaryText,
      evidence_path: parsed.evidencePath?.trim() || null,
      asset_id: resolvedAssetId,
      reporter_id: req.user.id,
      assignee_id: assigneeId,
      sla_due_at: slaDueAt,
      resolved_at: resolvedAt,
    };

    let { data: createdRow, error: insertError } = await rlsClient!
      .from('incidents')
      .insert(insertPayload)
      .select('*')
      .single();

    if (insertError && insertError.code === '23505') {
      const retryCode = `${incidentCode}-${Math.floor(Math.random() * 90 + 10)}`;
      const retry = await rlsClient!
        .from('incidents')
        .insert({ ...insertPayload, incident_code: retryCode })
        .select('*')
        .single();
      createdRow = retry.data;
      insertError = retry.error;
    }

    if (insertError || !createdRow) {
      throw new AppError(
        insertError?.message || 'Failed to create security incident',
        400,
        'INCIDENT_CREATE_FAILED',
      );
    }

    const [incident] = await hydrateIncidentRows([createdRow as Record<string, unknown>], req.user);

    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: 'INCIDENT_CREATED',
      resource: `incidents/${incident.id}`,
      ipAddress,
      outcome: 'Success',
      detail: `Created ${incident.incidentCode} (${incident.severity} · ${incident.status}): ${incident.title}`,
      metadata: {
        incidentId: incident.id,
        incidentCode: incident.incidentCode,
        severity: incident.severity,
        status: incident.status,
        assetId: incident.assetId,
      },
    });

    if (incident.severity === 'Critical' || incident.severity === 'High') {
      await createSystemNotifications({
        recipientRoles: ['Admin', 'Security Analyst'],
        excludeUserIds: [req.user.id],
        title: `${incident.incidentCode}: ${incident.title}`,
        description: `New ${incident.severity} security incident reported via ${incident.vector} (${incident.affectedAsset}).`,
        severity: incident.severity,
        category: 'Threat Alert',
        targetResource: `incidents/${incident.id}`,
      });
    }

    if (assigneeId && assigneeId !== req.user.id) {
      await createSystemNotifications({
        recipientIds: [assigneeId],
        title: `Incident Assigned: ${incident.incidentCode}`,
        description: `${req.user.fullName} assigned ${incident.title} (${incident.severity}) to you for investigation.`,
        severity: incident.severity,
        category: 'Threat Alert',
        targetResource: `incidents/${incident.id}`,
      });
    }

    res.status(201).json({ incident });
  } catch (error) {
    next(error);
  }
});

// PATCH /api/v1/incidents/:id - Update/triage/assign incident (Admin and Security Analyst only)
incidentsRouter.patch(
  '/:id',
  validate({ params: incidentIdParamsSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof incidentIdParamsSchema>;
      const ipAddress = getClientIp(req);

      if (req.user.role !== 'Admin' && req.user.role !== 'Security Analyst') {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'INCIDENT_UPDATE_BLOCKED',
          resource: `incidents/${id}`,
          ipAddress,
          outcome: 'Blocked',
          detail: 'Blocked unauthorized Employee attempt to modify or triage an incident.',
        });
        throw new AppError(
          'Access denied. Required role: Admin or Security Analyst',
          403,
          'FORBIDDEN',
        );
      }

      const parsed = updateIncidentSchema.parse(req.body);
      const rlsClient = getRlsClient(req.accessToken);

      const { data: existing, error: fetchError } = await rlsClient!
        .from('incidents')
        .select('*')
        .eq('id', id)
        .single();

      if (fetchError || !existing) {
        throw new AppError('Incident not found', 404, 'INCIDENT_NOT_FOUND');
      }

      const updates: Record<string, unknown> = {};
      if (parsed.title !== undefined) updates.title = parsed.title;
      if (parsed.vector !== undefined) updates.vector = parsed.vector;
      if (parsed.summary !== undefined) updates.summary = parsed.summary;
      if (parsed.mitreTactic !== undefined) {
        updates.mitre_tactic = parsed.mitreTactic?.trim() || null;
      }
      if (parsed.evidencePath !== undefined) {
        updates.evidence_path = parsed.evidencePath?.trim() || null;
      }
      if (parsed.sourceIp !== undefined) {
        updates.source_ip = parsed.sourceIp?.trim() || null;
      }

      if (parsed.severity !== undefined) {
        updates.severity = parsed.severity;
        if (parsed.severity !== existing.severity && (parsed.status ?? existing.status) !== 'Resolved') {
          const baseCreated = new Date(String(existing.created_at));
          updates.sla_due_at = computeSlaDueAt(
            parsed.severity,
            Number.isNaN(baseCreated.getTime()) ? new Date() : baseCreated,
          );
        }
      }

      if (parsed.status !== undefined) {
        updates.status = parsed.status;
        if (parsed.status === 'Resolved' && existing.status !== 'Resolved') {
          updates.resolved_at = new Date().toISOString();
        } else if (parsed.status !== 'Resolved' && existing.status === 'Resolved') {
          updates.resolved_at = null;
        }
      }

      if (parsed.assigneeId !== undefined) {
        updates.assignee_id = await validateAssigneeId(parsed.assigneeId);
      }

      if (parsed.assetId !== undefined || parsed.affectedAsset !== undefined) {
        const { resolvedAssetId } = await resolveAssetForUser(
          req.user,
          parsed.assetId,
          parsed.affectedAsset,
          rlsClient!,
        );
        if (parsed.assetId === null) {
          updates.asset_id = null;
        } else if (resolvedAssetId !== null) {
          updates.asset_id = resolvedAssetId;
        }
      }

      if (Object.keys(updates).length === 0) {
        const [hydrated] = await hydrateIncidentRows([existing as Record<string, unknown>], req.user);
        res.status(200).json({ incident: hydrated });
        return;
      }

      const { data: updatedRow, error: updateError } = await rlsClient!
        .from('incidents')
        .update(updates)
        .eq('id', id)
        .select('*')
        .single();

      if (updateError || !updatedRow) {
        throw new AppError('Failed to update security incident', 500, 'INCIDENT_UPDATE_FAILED');
      }

      const [incident] = await hydrateIncidentRows([updatedRow as Record<string, unknown>], req.user);

      const actionName =
        parsed.status !== undefined && parsed.status !== existing.status
          ? 'INCIDENT_STATUS_CHANGED'
          : parsed.assigneeId !== undefined && parsed.assigneeId !== existing.assignee_id
            ? 'INCIDENT_ASSIGNED'
            : 'INCIDENT_UPDATED';

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: actionName,
        resource: `incidents/${id}`,
        ipAddress,
        outcome: 'Success',
        detail: `Updated ${incident.incidentCode} (${Object.keys(updates).join(', ')}).`,
        metadata: {
          incidentId: id,
          incidentCode: incident.incidentCode,
          previousStatus: existing.status,
          newStatus: updatedRow.status,
          previousSeverity: existing.severity,
          newSeverity: updatedRow.severity,
          previousAssigneeId: existing.assignee_id,
          newAssigneeId: updatedRow.assignee_id,
        },
      });

      if (
        updatedRow.assignee_id &&
        updatedRow.assignee_id !== existing.assignee_id &&
        String(updatedRow.assignee_id) !== req.user.id
      ) {
        await createSystemNotifications({
          recipientIds: [String(updatedRow.assignee_id)],
          title: `Incident Assigned: ${incident.incidentCode}`,
          description: `${req.user.fullName} assigned ${incident.title} (${incident.severity}) to you for triage.`,
          severity: incident.severity,
          category: 'Threat Alert',
          targetResource: `incidents/${id}`,
        });
      }

      if (
        updatedRow.status !== existing.status &&
        (updatedRow.status === 'Contained' || updatedRow.status === 'Resolved') &&
        existing.reporter_id &&
        String(existing.reporter_id) !== req.user.id
      ) {
        await createSystemNotifications({
          recipientIds: [String(existing.reporter_id)],
          title: `${incident.incidentCode} Marked ${String(updatedRow.status)}`,
          description: `Your reported incident "${incident.title}" has been marked ${String(updatedRow.status)} by ${req.user.fullName}.`,
          severity: incident.severity === 'Critical' ? 'High' : incident.severity,
          category: 'Threat Alert',
          targetResource: `incidents/${id}`,
        });
      }

      res.status(200).json({ incident });
    } catch (error) {
      next(error);
    }
  },
);

// DELETE /api/v1/incidents/:id - Strictly Admin-only per incidents_delete_admin_only RLS policy
incidentsRouter.delete(
  '/:id',
  validate({ params: incidentIdParamsSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof incidentIdParamsSchema>;
      const ipAddress = getClientIp(req);

      if (req.user.role !== 'Admin') {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'INCIDENT_DELETE_BLOCKED',
          resource: `incidents/${id}`,
          ipAddress,
          outcome: 'Blocked',
          detail: `Blocked ${req.user.role} attempt to delete incident ${id}.`,
        });
        throw new AppError('Access denied. Required role: Admin', 403, 'FORBIDDEN');
      }

      const rlsClient = getRlsClient(req.accessToken);
      const { data: existing, error: fetchError } = await rlsClient!
        .from('incidents')
        .select('id, incident_code, title, severity')
        .eq('id', id)
        .single();

      if (fetchError || !existing) {
        throw new AppError('Incident not found', 404, 'INCIDENT_NOT_FOUND');
      }

      const { error: deleteError } = await rlsClient!.from('incidents').delete().eq('id', id);
      if (deleteError) {
        throw new AppError('Failed to delete security incident', 500, 'INCIDENT_DELETE_FAILED');
      }

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'INCIDENT_DELETED',
        resource: `incidents/${id}`,
        ipAddress,
        outcome: 'Success',
        detail: `Deleted incident ${String(existing.incident_code)} (${String(existing.title)}).`,
        metadata: {
          incidentId: id,
          incidentCode: existing.incident_code,
          severity: existing.severity,
        },
      });

      res.status(200).json({
        message: 'Incident deleted successfully',
        id,
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/incidents/:id/comments - Role-scoped incident comments
incidentsRouter.get(
  '/:id/comments',
  validate({ params: incidentIdParamsSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof incidentIdParamsSchema>;
      await loadAuthorizedIncidentRow(id, req, 'read comments on');

      const rlsClient = getRlsClient(req.accessToken);
      let query = rlsClient!
        .from('incident_comments')
        .select('id, incident_id, author_id, body, is_internal, created_at')
        .eq('incident_id', id)
        .order('created_at', { ascending: true });

      if (req.user.role === 'Employee') {
        query = query.eq('is_internal', false);
      }

      const { data: rows, error } = await query;
      if (error) {
        throw new AppError('Failed to load incident comments', 500, 'COMMENTS_QUERY_FAILED');
      }

      const authorIds = Array.from(
        new Set((rows ?? []).map((c) => String(c.author_id)).filter(Boolean)),
      );
      const authorMap = new Map<string, ProfileLookup>();
      if (authorIds.length > 0) {
        const { data: authors } = await supabaseAdmin
          .from('profiles')
          .select('id, full_name, role')
          .in('id', authorIds);
        for (const a of authors ?? []) {
          authorMap.set(String(a.id), {
            fullName: String(a.full_name),
            role: a.role as UserRole,
          });
        }
      }

      const comments = (rows ?? []).map((c) => {
        const author = authorMap.get(String(c.author_id));
        return {
          id: String(c.id),
          incidentId: String(c.incident_id),
          authorId: String(c.author_id),
          authorName: author?.fullName ?? 'CyberGuard User',
          authorRole: author?.role ?? 'Employee',
          body: String(c.body),
          isInternal: Boolean(c.is_internal),
          createdAt: String(c.created_at),
        };
      });

      res.status(200).json({ comments });
    } catch (error) {
      next(error);
    }
  },
);

// POST /api/v1/incidents/:id/comments - Add investigation or reporter comment
incidentsRouter.post(
  '/:id/comments',
  validate({ params: incidentIdParamsSchema, body: createCommentSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof incidentIdParamsSchema>;
      const { body, isInternal } = req.body as z.infer<typeof createCommentSchema>;
      const ipAddress = getClientIp(req);

      const incidentRow = await loadAuthorizedIncidentRow(id, req, 'comment on');

      if (req.user.role === 'Employee' && isInternal) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'INTERNAL_COMMENT_BLOCKED',
          resource: `incidents/${id}/comments`,
          ipAddress,
          outcome: 'Blocked',
          detail: 'Blocked Employee attempt to post an internal SOC investigation note.',
        });
        throw new AppError(
          'Employees cannot create internal investigation notes.',
          403,
          'INTERNAL_COMMENT_FORBIDDEN',
        );
      }

      const enforcedInternal = req.user.role === 'Employee' ? false : Boolean(isInternal);
      const rlsClient = getRlsClient(req.accessToken);

      const { data: created, error: insertError } = await rlsClient!
        .from('incident_comments')
        .insert({
          incident_id: id,
          author_id: req.user.id,
          body,
          is_internal: enforcedInternal,
        })
        .select('id, incident_id, author_id, body, is_internal, created_at')
        .single();

      if (insertError || !created) {
        throw new AppError(
          insertError?.message || 'Failed to add incident comment',
          400,
          'COMMENT_CREATE_FAILED',
        );
      }

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'INCIDENT_COMMENT_ADDED',
        resource: `incidents/${id}/comments/${created.id}`,
        ipAddress,
        outcome: 'Success',
        detail: `Added ${enforcedInternal ? 'internal SOC note' : 'comment'} to ${String(incidentRow.incident_code)}.`,
        metadata: {
          incidentId: id,
          incidentCode: incidentRow.incident_code,
          commentId: created.id,
          isInternal: enforcedInternal,
        },
      });

      res.status(201).json({
        comment: {
          id: String(created.id),
          incidentId: String(created.incident_id),
          authorId: String(created.author_id),
          authorName: req.user.fullName,
          authorRole: req.user.role,
          body: String(created.body),
          isInternal: Boolean(created.is_internal),
          createdAt: String(created.created_at),
        },
      });
    } catch (error) {
      next(error);
    }
  },
);
