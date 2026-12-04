import { Request, Router } from 'express';
import { z } from 'zod';
import { createSupabaseUserClient, supabaseAdmin } from '../config/supabase.ts';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import {
  CVE_IDENTIFIER_REGEX,
  lookupCveIntelligence,
  normalizeCveId,
} from '../services/cveIntel.service.ts';
import { createSystemNotifications } from '../services/notifications.service.ts';
import { UserRole } from '../types/auth.ts';

export const vulnerabilitiesRouter = Router();

// Every vulnerability route requires an authenticated session
vulnerabilitiesRouter.use(authenticate);

const severityEnum = z.enum(['Critical', 'High', 'Medium', 'Low']);
const statusEnum = z.enum(['Unpatched', 'In Remediation', 'Mitigated', 'Patched']);
const sourceEnum = z.enum(['NVD', 'OSV', 'Scanner', 'Manual']);

const SEVERITY_RANK: Record<z.infer<typeof severityEnum>, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
};

const DEFAULT_OWNER_TEAMS = [
  'Platform Infrastructure',
  'Data Engineering',
  'Edge Networking',
  'Core Backend',
  'Kubernetes Ops',
  'Identity Infrastructure',
  'Corporate IT',
  'Security Operations',
];

const vulnerabilityIdParamsSchema = z.object({
  id: z.string().uuid('Valid vulnerability UUID is required'),
});

const cveQuerySchema = z.object({
  cve: z
    .string()
    .trim()
    .regex(
      CVE_IDENTIFIER_REGEX,
      'Provide a valid CVE (e.g. CVE-2026-21488), GHSA, or OSV identifier',
    ),
  bypassCache: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
});

const listVulnerabilitiesQuerySchema = z.object({
  search: z.string().max(120).optional().default(''),
  severity: z.enum(['All', 'Critical', 'High', 'Medium', 'Low']).optional().default('All'),
  status: z
    .enum(['All', 'Unpatched', 'In Remediation', 'Mitigated', 'Patched'])
    .optional()
    .default('All'),
  source: z.enum(['All', 'NVD', 'OSV', 'Scanner', 'Manual']).optional().default('All'),
  ownerTeam: z.string().max(120).optional().default('All'),
  sortBy: z
    .enum(['cvss', 'severity', 'due_date', 'discovered_at', 'cve', 'status'])
    .optional()
    .default('cvss'),
  sortOrder: z.enum(['asc', 'desc']).optional().default('desc'),
  page: z.coerce.number().int().min(1).max(1000).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(10),
});

const detailQuerySchema = z.object({
  enrich: z
    .enum(['true', 'false'])
    .optional()
    .transform((v) => v === 'true'),
});

function parseIsoDueDate(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const normalized = /^\d{4}-\d{2}-\d{2}$/.test(trimmed) ? `${trimmed}T23:59:59.000Z` : trimmed;
  const parsed = new Date(normalized);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

const dueDateSchema = z
  .string()
  .trim()
  .min(4, 'Due date is required')
  .max(64)
  .refine((val) => parseIsoDueDate(val) !== null, 'Due date must be a valid calendar date');

const createVulnerabilitySchema = z
  .object({
    cve: z
      .string()
      .trim()
      .regex(CVE_IDENTIFIER_REGEX, 'CVE identifier must follow CVE-YYYY-NNNN, GHSA, or OSV format'),
    title: z.string().trim().min(3, 'Advisory title must be at least 3 characters').max(200),
    severity: severityEnum,
    cvss: z.coerce
      .number()
      .min(0, 'CVSS must be between 0.0 and 10.0')
      .max(10, 'CVSS must be between 0.0 and 10.0'),
    status: statusEnum.optional().default('Unpatched'),
    affectedPackage: z
      .string()
      .trim()
      .min(2, 'Affected package is required')
      .max(200),
    ownerTeam: z.string().trim().min(2, 'Owner team is required').max(120),
    recommendation: z
      .string()
      .trim()
      .min(5, 'Remediation recommendation must be at least 5 characters')
      .max(4000),
    source: sourceEnum.optional().default('Manual'),
    dueDate: dueDateSchema,
    assetIds: z.array(z.string().uuid('Valid asset UUID required')).max(50).optional().default([]),
  })
  .strict();

const assetPatchUpdateSchema = z
  .object({
    assetId: z.string().uuid('Valid asset UUID required'),
    patchStatus: statusEnum,
  })
  .strict();

const updateVulnerabilitySchema = z
  .object({
    cve: z
      .string()
      .trim()
      .regex(CVE_IDENTIFIER_REGEX, 'CVE identifier must follow CVE-YYYY-NNNN, GHSA, or OSV format')
      .optional(),
    title: z.string().trim().min(3, 'Advisory title must be at least 3 characters').max(200).optional(),
    severity: severityEnum.optional(),
    cvss: z.coerce
      .number()
      .min(0, 'CVSS must be between 0.0 and 10.0')
      .max(10, 'CVSS must be between 0.0 and 10.0')
      .optional(),
    status: statusEnum.optional(),
    affectedPackage: z.string().trim().min(2).max(200).optional(),
    ownerTeam: z.string().trim().min(2).max(120).optional(),
    recommendation: z.string().trim().min(5).max(4000).optional(),
    source: sourceEnum.optional(),
    dueDate: dueDateSchema.optional(),
    assetIds: z.array(z.string().uuid('Valid asset UUID required')).max(50).optional(),
    assetPatchUpdates: z.array(assetPatchUpdateSchema).max(50).optional(),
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

function formatCalendarDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Scheduled';
  return date.toLocaleDateString('en-US', {
    month: 'short',
    day: '2-digit',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

async function enforceVulnerabilityRole(
  req: Request,
  actionDetail: string,
  resource: string,
): Promise<void> {
  if (!req.user) {
    throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
  }
  if (req.user.role === 'Admin' || req.user.role === 'Security Analyst') {
    return;
  }

  await recordAuditLog({
    actorId: req.user.id,
    actorName: req.user.fullName,
    actorRole: req.user.role,
    action: 'VULNERABILITY_ACCESS_BLOCKED',
    resource,
    ipAddress: getClientIp(req),
    outcome: 'Blocked',
    detail: `Blocked Employee attempt to ${actionDetail}.`,
  });

  throw new AppError(
    'Access denied. Required role: Admin or Security Analyst',
    403,
    'FORBIDDEN',
  );
}

interface HydratedAssetLink {
  id: string;
  assetId: string;
  hostname: string;
  environment: string;
  assetType: string;
  ownerTeam: string;
  criticality: string;
  ipAddress: string | null;
  patchStatus: z.infer<typeof statusEnum>;
  detectedAt: string;
  patchedAt: string | null;
}

async function hydrateVulnerabilityRows(
  rows: Record<string, unknown>[],
  accessToken?: string,
) {
  if (!supabaseAdmin || rows.length === 0) {
    return [];
  }

  const rlsClient = getRlsClient(accessToken);
  const vulnIds = rows.map((r) => String(r.id));

  const { data: linkRows } = await rlsClient!
    .from('asset_vulnerabilities')
    .select('id, asset_id, vulnerability_id, patch_status, detected_at, patched_at')
    .in('vulnerability_id', vulnIds);

  const assetIds = Array.from(
    new Set((linkRows ?? []).map((l) => String(l.asset_id)).filter(Boolean)),
  );

  const assetMap = new Map<string, Record<string, unknown>>();
  if (assetIds.length > 0) {
    const { data: assetRows } = await rlsClient!
      .from('assets')
      .select('id, hostname, environment, asset_type, owner_team, criticality, ip_address')
      .in('id', assetIds);

    for (const a of assetRows ?? []) {
      assetMap.set(String(a.id), a as Record<string, unknown>);
    }
  }

  const linksByVuln = new Map<string, HydratedAssetLink[]>();
  for (const link of linkRows ?? []) {
    const vid = String(link.vulnerability_id);
    const aid = String(link.asset_id);
    const asset = assetMap.get(aid);
    const list = linksByVuln.get(vid) ?? [];
    list.push({
      id: String(link.id),
      assetId: aid,
      hostname: asset ? String(asset.hostname) : 'Unknown Asset',
      environment: asset ? String(asset.environment ?? 'Production') : 'Production',
      assetType: asset ? String(asset.asset_type ?? 'Server') : 'Server',
      ownerTeam: asset ? String(asset.owner_team ?? 'Platform Infrastructure') : 'Platform Infrastructure',
      criticality: asset ? String(asset.criticality ?? 'High') : 'High',
      ipAddress: asset && typeof asset.ip_address === 'string' ? asset.ip_address : null,
      patchStatus: link.patch_status as z.infer<typeof statusEnum>,
      detectedAt: String(link.detected_at ?? ''),
      patchedAt: typeof link.patched_at === 'string' ? link.patched_at : null,
    });
    linksByVuln.set(vid, list);
  }

  return rows.map((row) => {
    const id = String(row.id);
    const linkedAssets = (linksByVuln.get(id) ?? []).sort((a, b) =>
      a.hostname.localeCompare(b.hostname),
    );
    const discoveredIso = String(row.discovered_at ?? row.created_at ?? new Date().toISOString());
    const dueIso = String(row.due_date ?? discoveredIso);

    return {
      id,
      cve: String(row.cve),
      title: String(row.title),
      severity: row.severity as z.infer<typeof severityEnum>,
      cvss: Number(Number(row.cvss).toFixed(1)),
      status: row.status as z.infer<typeof statusEnum>,
      affectedPackage: String(row.affected_package),
      assetCount: linkedAssets.length,
      linkedAssets,
      ownerTeam: String(row.owner_team),
      discoveredAt: formatCalendarDate(discoveredIso),
      discoveredAtRaw: discoveredIso,
      dueDate: formatCalendarDate(dueIso),
      dueDateRaw: dueIso,
      remediationNote: String(row.recommendation),
      source: (row.source as z.infer<typeof sourceEnum>) ?? 'Manual',
      createdAt: String(row.created_at ?? discoveredIso),
      updatedAt: String(row.updated_at ?? discoveredIso),
    };
  });
}

async function validateAssetIdsExist(assetIds: string[]): Promise<string[]> {
  const uniqueIds = Array.from(new Set(assetIds));
  if (uniqueIds.length === 0 || !supabaseAdmin) return uniqueIds;

  const { data: found, error } = await supabaseAdmin
    .from('assets')
    .select('id')
    .in('id', uniqueIds);

  if (error) {
    throw new AppError('Failed to verify referenced assets', 500, 'ASSETS_VERIFY_FAILED');
  }

  const foundSet = new Set((found ?? []).map((a) => String(a.id)));
  const missing = uniqueIds.filter((id) => !foundSet.has(id));
  if (missing.length > 0) {
    throw new AppError(
      'One or more selected assets do not exist in inventory.',
      400,
      'ASSET_NOT_FOUND',
    );
  }

  return uniqueIds;
}

// GET /api/v1/vulnerabilities/meta - Organization assets, teams, analysts, sources
vulnerabilitiesRouter.get('/meta', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    await enforceVulnerabilityRole(req, 'access vulnerability inventory metadata', 'vulnerabilities/meta');

    const rlsClient = getRlsClient(req.accessToken);

    const { data: assetRows } = await rlsClient!
      .from('assets')
      .select('id, hostname, environment, asset_type, owner_team, criticality, ip_address')
      .order('hostname', { ascending: true });

    const { data: analysts } = await supabaseAdmin
      .from('profiles')
      .select('id, full_name, role, department')
      .in('role', ['Admin', 'Security Analyst'])
      .eq('status', 'Active')
      .order('full_name', { ascending: true });

    const { data: teamRows } = await rlsClient!.from('vulnerabilities').select('owner_team');
    const teamSet = new Set<string>(DEFAULT_OWNER_TEAMS);
    for (const a of assetRows ?? []) {
      if (typeof a.owner_team === 'string' && a.owner_team.trim()) {
        teamSet.add(a.owner_team.trim());
      }
    }
    for (const t of teamRows ?? []) {
      if (typeof t.owner_team === 'string' && t.owner_team.trim()) {
        teamSet.add(t.owner_team.trim());
      }
    }

    res.status(200).json({
      assets: (assetRows ?? []).map((a) => ({
        id: String(a.id),
        hostname: String(a.hostname),
        environment: String(a.environment),
        assetType: String(a.asset_type),
        ownerTeam: String(a.owner_team),
        criticality: String(a.criticality),
        ipAddress: typeof a.ip_address === 'string' ? a.ip_address : null,
      })),
      teams: Array.from(teamSet).sort((a, b) => a.localeCompare(b)),
      assignableAnalysts: (analysts ?? []).map((u) => ({
        id: String(u.id),
        fullName: String(u.full_name),
        role: u.role as UserRole,
        department: String(u.department ?? 'Security Operations'),
      })),
      sources: ['NVD', 'OSV', 'Scanner', 'Manual'],
      statuses: ['Unpatched', 'In Remediation', 'Mitigated', 'Patched'],
    });
  } catch (error) {
    next(error);
  }
});

// GET /api/v1/vulnerabilities/intel?cve=CVE-... - Server-side NVD v2 + OSV v1 intelligence lookup
vulnerabilitiesRouter.get(
  '/intel',
  validate({ query: cveQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      await enforceVulnerabilityRole(req, 'query external CVE intelligence feeds', 'vulnerabilities/intel');

      const { cve, bypassCache } = req.query as unknown as z.infer<typeof cveQuerySchema>;
      const intelligence = await lookupCveIntelligence(cve, { bypassCache });

      const bothUnavailable =
        intelligence.sources.nvd.status === 'unavailable' &&
        intelligence.sources.osv.status === 'unavailable';

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'CVE_INTEL_LOOKUP',
        resource: `vulnerabilities/intel/${intelligence.cve}`,
        ipAddress: getClientIp(req),
        outcome: bothUnavailable ? 'Warning' : 'Success',
        detail: bothUnavailable
          ? `CVE intelligence lookup for ${intelligence.cve} encountered unavailable upstream feeds (NVD/OSV).`
          : `Fetched ${intelligence.cve} intelligence (NVD: ${intelligence.sources.nvd.status}, OSV: ${intelligence.sources.osv.status}${intelligence.cached ? ', cached' : ''}).`,
        metadata: {
          cve: intelligence.cve,
          nvdStatus: intelligence.sources.nvd.status,
          osvStatus: intelligence.sources.osv.status,
          cached: intelligence.cached,
        },
      });

      res.status(200).json({ intelligence });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/vulnerabilities - List vulnerabilities with search, filtering, sorting, pagination & stats
vulnerabilitiesRouter.get(
  '/',
  validate({ query: listVulnerabilitiesQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      await enforceVulnerabilityRole(req, 'list organization vulnerabilities', 'vulnerabilities');

      const {
        search,
        severity,
        status,
        source,
        ownerTeam,
        sortBy,
        sortOrder,
        page,
        limit,
      } = req.query as unknown as z.infer<typeof listVulnerabilitiesQuerySchema>;

      const rlsClient = getRlsClient(req.accessToken);
      const from = (page - 1) * limit;
      const to = from + limit - 1;

      let query = rlsClient!.from('vulnerabilities').select('*', { count: 'exact' });

      if (severity !== 'All') {
        query = query.eq('severity', severity);
      }
      if (status !== 'All') {
        query = query.eq('status', status);
      }
      if (source !== 'All') {
        query = query.eq('source', source);
      }
      if (ownerTeam && ownerTeam !== 'All') {
        query = query.eq('owner_team', ownerTeam);
      }

      const safeSearch = sanitizeSearchTerm(search);
      if (safeSearch) {
        const orClauses = [
          `cve.ilike.%${safeSearch}%`,
          `title.ilike.%${safeSearch}%`,
          `affected_package.ilike.%${safeSearch}%`,
          `owner_team.ilike.%${safeSearch}%`,
          `recommendation.ilike.%${safeSearch}%`,
        ];

        // Also match linked asset hostnames via assets -> asset_vulnerabilities
        const { data: matchedAssets } = await rlsClient!
          .from('assets')
          .select('id')
          .ilike('hostname', `%${safeSearch}%`)
          .limit(20);

        const matchedAssetIds = (matchedAssets ?? []).map((a) => String(a.id));
        if (matchedAssetIds.length > 0) {
          const { data: matchedLinks } = await rlsClient!
            .from('asset_vulnerabilities')
            .select('vulnerability_id')
            .in('asset_id', matchedAssetIds)
            .limit(50);

          const matchedVulnIds = Array.from(
            new Set((matchedLinks ?? []).map((l) => String(l.vulnerability_id))),
          );
          if (matchedVulnIds.length > 0) {
            orClauses.push(`id.in.(${matchedVulnIds.join(',')})`);
          }
        }

        query = query.or(orClauses.join(','));
      }

      let rows: Record<string, unknown>[] = [];
      let total = 0;

      if (sortBy === 'severity') {
        const { data: allMatched, error: listError } = await query.order('cvss', {
          ascending: false,
        });
        if (listError) {
          throw new AppError('Failed to query vulnerabilities', 500, 'VULNERABILITIES_QUERY_FAILED');
        }

        const sorted = [...(allMatched ?? [])].sort((a, b) => {
          const rankA = SEVERITY_RANK[a.severity as z.infer<typeof severityEnum>] ?? 0;
          const rankB = SEVERITY_RANK[b.severity as z.infer<typeof severityEnum>] ?? 0;
          if (rankA !== rankB) {
            return sortOrder === 'asc' ? rankA - rankB : rankB - rankA;
          }
          const cvssA = Number(a.cvss ?? 0);
          const cvssB = Number(b.cvss ?? 0);
          return sortOrder === 'asc' ? cvssA - cvssB : cvssB - cvssA;
        });

        total = sorted.length;
        rows = sorted.slice(from, to + 1) as Record<string, unknown>[];
      } else {
        query = query.order(sortBy, { ascending: sortOrder === 'asc' });
        const { data: pagedRows, error: listError, count } = await query.range(from, to);
        if (listError) {
          throw new AppError('Failed to query vulnerabilities', 500, 'VULNERABILITIES_QUERY_FAILED');
        }
        rows = (pagedRows ?? []) as Record<string, unknown>[];
        total = count ?? rows.length;
      }

      // Compute full statistics across visible vulnerabilities & asset_vulnerabilities
      const { data: allMetaRows } = await rlsClient!
        .from('vulnerabilities')
        .select('id, severity, status, owner_team, due_date');
      const metaRows = allMetaRows ?? [];

      const { data: allLinks } = await rlsClient!
        .from('asset_vulnerabilities')
        .select('asset_id, patch_status');

      const impactedAssetIds = new Set<string>();
      for (const link of allLinks ?? []) {
        if (link.patch_status !== 'Patched' && link.asset_id) {
          impactedAssetIds.add(String(link.asset_id));
        }
      }

      const nowMs = Date.now();
      const in48hMs = nowMs + 48 * 60 * 60 * 1000;

      const summary = {
        total: metaRows.length,
        unpatchedCount: metaRows.filter((r) => r.status !== 'Patched').length,
        strictlyUnpatchedCount: metaRows.filter((r) => r.status === 'Unpatched').length,
        inRemediationCount: metaRows.filter((r) => r.status === 'In Remediation').length,
        mitigatedCount: metaRows.filter((r) => r.status === 'Mitigated').length,
        patchedCount: metaRows.filter((r) => r.status === 'Patched').length,
        criticalCount: metaRows.filter((r) => r.severity === 'Critical').length,
        criticalOpenCount: metaRows.filter(
          (r) => r.severity === 'Critical' && r.status !== 'Patched',
        ).length,
        highCount: metaRows.filter((r) => r.severity === 'High').length,
        mediumCount: metaRows.filter((r) => r.severity === 'Medium').length,
        lowCount: metaRows.filter((r) => r.severity === 'Low').length,
        impactedAssetsCount: impactedAssetIds.size,
        dueWithin48hCount: metaRows.filter((r) => {
          if (r.status === 'Patched' || !r.due_date) return false;
          const dueMs = new Date(String(r.due_date)).getTime();
          return Number.isFinite(dueMs) && dueMs <= in48hMs;
        }).length,
      };

      const teamSet = new Set<string>(DEFAULT_OWNER_TEAMS);
      for (const r of metaRows) {
        if (typeof r.owner_team === 'string' && r.owner_team.trim()) {
          teamSet.add(r.owner_team.trim());
        }
      }

      const vulnerabilities = await hydrateVulnerabilityRows(rows, req.accessToken);

      res.status(200).json({
        vulnerabilities,
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit)),
        },
        summary,
        teams: Array.from(teamSet).sort((a, b) => a.localeCompare(b)),
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/vulnerabilities/:id - Fetch single vulnerability, linked assets, and optional live CVE intelligence
vulnerabilitiesRouter.get(
  '/:id',
  validate({ params: vulnerabilityIdParamsSchema, query: detailQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof vulnerabilityIdParamsSchema>;
      const { enrich } = req.query as unknown as z.infer<typeof detailQuerySchema>;

      await enforceVulnerabilityRole(req, `view vulnerability ${id}`, `vulnerabilities/${id}`);

      const rlsClient = getRlsClient(req.accessToken);
      const { data: vulnRow, error } = await rlsClient!
        .from('vulnerabilities')
        .select('*')
        .eq('id', id)
        .single();

      if (error || !vulnRow) {
        throw new AppError('Vulnerability not found', 404, 'VULNERABILITY_NOT_FOUND');
      }

      const [vulnerability] = await hydrateVulnerabilityRows(
        [vulnRow as Record<string, unknown>],
        req.accessToken,
      );

      let intelligence = null;
      if (enrich) {
        try {
          intelligence = await lookupCveIntelligence(vulnerability.cve);
        } catch {
          intelligence = null;
        }
      }

      res.status(200).json({
        vulnerability,
        intelligence,
      });
    } catch (error) {
      next(error);
    }
  },
);

// POST /api/v1/vulnerabilities - Create CVE record & connect impacted assets
vulnerabilitiesRouter.post(
  '/',
  validate({ body: createVulnerabilitySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      await enforceVulnerabilityRole(req, 'create a vulnerability record', 'vulnerabilities/create');

      const parsed = req.body as z.infer<typeof createVulnerabilitySchema>;
      const normalizedCve = normalizeCveId(parsed.cve);
      const dueDateIso = parseIsoDueDate(parsed.dueDate);
      if (!dueDateIso) {
        throw new AppError('Invalid SLA due date', 400, 'INVALID_DUE_DATE');
      }

      const rlsClient = getRlsClient(req.accessToken);

      // Check duplicate CVE
      const { data: existingCve } = await rlsClient!
        .from('vulnerabilities')
        .select('id, cve')
        .eq('cve', normalizedCve)
        .single();

      if (existingCve) {
        throw new AppError(
          `A vulnerability record for ${normalizedCve} already exists.`,
          409,
          'CVE_EXISTS',
        );
      }

      const verifiedAssetIds = await validateAssetIdsExist(parsed.assetIds);

      const { data: createdRow, error: insertError } = await rlsClient!
        .from('vulnerabilities')
        .insert({
          cve: normalizedCve,
          title: parsed.title,
          severity: parsed.severity,
          cvss: Number(parsed.cvss.toFixed(1)),
          status: parsed.status,
          affected_package: parsed.affectedPackage,
          owner_team: parsed.ownerTeam,
          recommendation: parsed.recommendation,
          source: parsed.source,
          due_date: dueDateIso,
        })
        .select('*')
        .single();

      if (insertError) {
        if (insertError.code === '23505') {
          throw new AppError(
            `A vulnerability record for ${normalizedCve} already exists.`,
            409,
            'CVE_EXISTS',
          );
        }
        throw new AppError(
          insertError.message || 'Failed to create vulnerability record',
          400,
          'VULNERABILITY_CREATE_FAILED',
        );
      }

      if (!createdRow) {
        throw new AppError('Failed to create vulnerability record', 400, 'VULNERABILITY_CREATE_FAILED');
      }

      if (verifiedAssetIds.length > 0) {
        const nowIso = new Date().toISOString();
        const linkPayload = verifiedAssetIds.map((assetId) => ({
          asset_id: assetId,
          vulnerability_id: String(createdRow.id),
          patch_status: parsed.status,
          patched_at: parsed.status === 'Patched' ? nowIso : null,
        }));

        const { error: linkError } = await rlsClient!
          .from('asset_vulnerabilities')
          .insert(linkPayload);

        if (linkError) {
          throw new AppError(
            'Vulnerability created but failed to link one or more assets.',
            500,
            'ASSET_LINK_FAILED',
          );
        }
      }

      const [vulnerability] = await hydrateVulnerabilityRows(
        [createdRow as Record<string, unknown>],
        req.accessToken,
      );

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'VULNERABILITY_CREATED',
        resource: `vulnerabilities/${vulnerability.id}`,
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: `Logged ${vulnerability.cve} (${vulnerability.severity}, CVSS ${vulnerability.cvss.toFixed(1)}, ${verifiedAssetIds.length} linked assets) assigned to ${vulnerability.ownerTeam}.`,
        metadata: {
          vulnerabilityId: vulnerability.id,
          cve: vulnerability.cve,
          severity: vulnerability.severity,
          cvss: vulnerability.cvss,
          status: vulnerability.status,
          source: vulnerability.source,
          ownerTeam: vulnerability.ownerTeam,
          assetIds: verifiedAssetIds,
        },
      });

      if (vulnerability.severity === 'Critical' || vulnerability.severity === 'High') {
        await createSystemNotifications({
          recipientRoles: ['Admin', 'Security Analyst'],
          excludeUserIds: [req.user.id],
          title: `${vulnerability.cve} Logged (${vulnerability.severity})`,
          description: `${vulnerability.title} affecting ${vulnerability.affectedPackage} (CVSS ${vulnerability.cvss.toFixed(1)}, ${vulnerability.assetCount} linked asset(s)).`,
          severity: vulnerability.severity,
          category: 'Vulnerability',
          targetResource: `vulnerabilities/${vulnerability.id}`,
        });
      }

      res.status(201).json({ vulnerability });
    } catch (error) {
      next(error);
    }
  },
);

// PATCH /api/v1/vulnerabilities/:id - Update advisory, assign team, update status, or sync asset_vulnerabilities
vulnerabilitiesRouter.patch(
  '/:id',
  validate({ params: vulnerabilityIdParamsSchema, body: updateVulnerabilitySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof vulnerabilityIdParamsSchema>;
      const ipAddress = getClientIp(req);

      await enforceVulnerabilityRole(req, `update vulnerability ${id}`, `vulnerabilities/${id}`);

      const parsed = req.body as z.infer<typeof updateVulnerabilitySchema>;
      const rlsClient = getRlsClient(req.accessToken);

      const { data: existing, error: fetchError } = await rlsClient!
        .from('vulnerabilities')
        .select('*')
        .eq('id', id)
        .single();

      if (fetchError || !existing) {
        throw new AppError('Vulnerability not found', 404, 'VULNERABILITY_NOT_FOUND');
      }

      const updates: Record<string, unknown> = {};
      if (parsed.cve !== undefined) {
        const normalizedCve = normalizeCveId(parsed.cve);
        if (normalizedCve !== existing.cve) {
          const { data: dupCve } = await rlsClient!
            .from('vulnerabilities')
            .select('id')
            .eq('cve', normalizedCve)
            .single();
          if (dupCve && String(dupCve.id) !== id) {
            throw new AppError(
              `A vulnerability record for ${normalizedCve} already exists.`,
              409,
              'CVE_EXISTS',
            );
          }
          updates.cve = normalizedCve;
        }
      }
      if (parsed.title !== undefined) updates.title = parsed.title;
      if (parsed.severity !== undefined) updates.severity = parsed.severity;
      if (parsed.cvss !== undefined) updates.cvss = Number(parsed.cvss.toFixed(1));
      if (parsed.status !== undefined) updates.status = parsed.status;
      if (parsed.affectedPackage !== undefined) updates.affected_package = parsed.affectedPackage;
      if (parsed.ownerTeam !== undefined) updates.owner_team = parsed.ownerTeam;
      if (parsed.recommendation !== undefined) updates.recommendation = parsed.recommendation;
      if (parsed.source !== undefined) updates.source = parsed.source;
      if (parsed.dueDate !== undefined) {
        const dueDateIso = parseIsoDueDate(parsed.dueDate);
        if (!dueDateIso) {
          throw new AppError('Invalid SLA due date', 400, 'INVALID_DUE_DATE');
        }
        updates.due_date = dueDateIso;
      }

      let assetLinksChanged = false;
      const nowIso = new Date().toISOString();

      // Sync full assetIds list if supplied
      if (parsed.assetIds !== undefined) {
        const desiredIds = await validateAssetIdsExist(parsed.assetIds);
        const { data: currentLinks } = await rlsClient!
          .from('asset_vulnerabilities')
          .select('id, asset_id')
          .eq('vulnerability_id', id);

        const currentMap = new Map<string, string>();
        for (const link of currentLinks ?? []) {
          currentMap.set(String(link.asset_id), String(link.id));
        }

        const desiredSet = new Set(desiredIds);
        const toAdd = desiredIds.filter((aid) => !currentMap.has(aid));
        const toRemove = Array.from(currentMap.keys()).filter((aid) => !desiredSet.has(aid));

        if (toRemove.length > 0 && req.user.role !== 'Admin') {
          await recordAuditLog({
            actorId: req.user.id,
            actorName: req.user.fullName,
            actorRole: req.user.role,
            action: 'VULNERABILITY_ASSET_UNLINK_BLOCKED',
            resource: `vulnerabilities/${id}`,
            ipAddress,
            outcome: 'Blocked',
            detail: `Blocked Security Analyst attempt to unlink ${toRemove.length} asset(s) from ${String(existing.cve)}.`,
          });
          throw new AppError(
            'Unlinking existing assets from a CVE requires Admin privileges.',
            403,
            'ASSET_UNLINK_ADMIN_ONLY',
          );
        }

        if (toRemove.length > 0) {
          const removeLinkIds = toRemove.map((aid) => currentMap.get(aid)!);
          const { error: delError } = await rlsClient!
            .from('asset_vulnerabilities')
            .delete()
            .in('id', removeLinkIds);
          if (delError) {
            throw new AppError('Failed to unlink removed assets', 500, 'ASSET_UNLINK_FAILED');
          }
          assetLinksChanged = true;
        }

        if (toAdd.length > 0) {
          const defaultLinkStatus = (parsed.status ?? existing.status) as z.infer<typeof statusEnum>;
          const addPayload = toAdd.map((assetId) => ({
            asset_id: assetId,
            vulnerability_id: id,
            patch_status: defaultLinkStatus,
            patched_at: defaultLinkStatus === 'Patched' ? nowIso : null,
          }));
          const { error: addError } = await rlsClient!
            .from('asset_vulnerabilities')
            .insert(addPayload);
          if (addError) {
            throw new AppError('Failed to link selected assets', 500, 'ASSET_LINK_FAILED');
          }
          assetLinksChanged = true;
        }
      }

      // Apply per-asset patch status updates
      if (parsed.assetPatchUpdates && parsed.assetPatchUpdates.length > 0) {
        const updateAssetIds = parsed.assetPatchUpdates.map((u) => u.assetId);
        await validateAssetIdsExist(updateAssetIds);

        for (const item of parsed.assetPatchUpdates) {
          const { data: existingLink } = await rlsClient!
            .from('asset_vulnerabilities')
            .select('id, patch_status')
            .eq('vulnerability_id', id)
            .eq('asset_id', item.assetId)
            .single();

          const patchedAt = item.patchStatus === 'Patched' ? nowIso : null;

          if (existingLink) {
            const { error: linkPatchError } = await rlsClient!
              .from('asset_vulnerabilities')
              .update({
                patch_status: item.patchStatus,
                patched_at: patchedAt,
              })
              .eq('id', String(existingLink.id));
            if (linkPatchError) {
              throw new AppError('Failed to update asset patch status', 500, 'ASSET_PATCH_FAILED');
            }
          } else {
            const { error: linkInsertError } = await rlsClient!
              .from('asset_vulnerabilities')
              .insert({
                asset_id: item.assetId,
                vulnerability_id: id,
                patch_status: item.patchStatus,
                patched_at: patchedAt,
              });
            if (linkInsertError) {
              throw new AppError('Failed to link asset patch status', 500, 'ASSET_PATCH_FAILED');
            }
          }
          assetLinksChanged = true;
        }
      }

      let updatedRow = existing as Record<string, unknown>;
      if (Object.keys(updates).length > 0) {
        const { data: savedRow, error: updateError } = await rlsClient!
          .from('vulnerabilities')
          .update(updates)
          .eq('id', id)
          .select('*')
          .single();

        if (updateError || !savedRow) {
          throw new AppError(
            updateError?.message || 'Failed to update vulnerability record',
            500,
            'VULNERABILITY_UPDATE_FAILED',
          );
        }
        updatedRow = savedRow as Record<string, unknown>;
      }

      // If overall vulnerability status was explicitly transitioned to Patched without granular overrides, sync linked assets
      if (
        parsed.status !== undefined &&
        parsed.status !== existing.status &&
        parsed.status === 'Patched' &&
        !parsed.assetPatchUpdates
      ) {
        const { data: existingLinks } = await rlsClient!
          .from('asset_vulnerabilities')
          .select('id, patch_status')
          .eq('vulnerability_id', id);

        for (const link of existingLinks ?? []) {
          if (link.patch_status !== 'Patched') {
            await rlsClient!
              .from('asset_vulnerabilities')
              .update({ patch_status: 'Patched', patched_at: nowIso })
              .eq('id', String(link.id));
          }
        }
      }

      const [vulnerability] = await hydrateVulnerabilityRows([updatedRow], req.accessToken);

      if (Object.keys(updates).length > 0 || assetLinksChanged) {
        const actionName =
          parsed.status !== undefined && parsed.status !== existing.status
            ? 'VULNERABILITY_STATUS_CHANGED'
            : parsed.ownerTeam !== undefined && parsed.ownerTeam !== existing.owner_team
              ? 'VULNERABILITY_ASSIGNED'
              : assetLinksChanged && Object.keys(updates).length === 0
                ? 'VULNERABILITY_ASSETS_UPDATED'
                : 'VULNERABILITY_UPDATED';

        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: actionName,
          resource: `vulnerabilities/${id}`,
          ipAddress,
          outcome: 'Success',
          detail: `Updated ${vulnerability.cve} (${[...Object.keys(updates), ...(assetLinksChanged ? ['asset_vulnerabilities'] : [])].join(', ')}).`,
          metadata: {
            vulnerabilityId: id,
            cve: vulnerability.cve,
            previousStatus: existing.status,
            newStatus: vulnerability.status,
            previousOwnerTeam: existing.owner_team,
            newOwnerTeam: vulnerability.ownerTeam,
            assetCount: vulnerability.assetCount,
          },
        });

        if (parsed.status === 'Patched' && existing.status !== 'Patched') {
          await createSystemNotifications({
            recipientRoles: ['Admin'],
            excludeUserIds: [req.user.id],
            title: `${vulnerability.cve} Marked Patched`,
            description: `${req.user.fullName} marked ${vulnerability.cve} as Patched for ${vulnerability.ownerTeam}.`,
            severity: 'Low',
            category: 'Vulnerability',
            targetResource: `vulnerabilities/${id}`,
          });
        }
      }

      res.status(200).json({ vulnerability });
    } catch (error) {
      next(error);
    }
  },
);
