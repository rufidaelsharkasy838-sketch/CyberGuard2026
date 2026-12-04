import { env } from '../config/env.ts';

export type SeverityLevel = 'Critical' | 'High' | 'Medium' | 'Low';
export type IntelSourceStatus = 'ok' | 'not_found' | 'unavailable' | 'skipped';

export interface CveAffectedProduct {
  ecosystem?: string;
  product: string;
  versions: string[];
}

export interface CveReferenceLink {
  url: string;
  source?: string;
  tags?: string[];
}

export interface CveSourceResult {
  status: IntelSourceStatus;
  message?: string;
  fetchedAt: string;
}

export interface CveIntelligence {
  cve: string;
  title: string;
  description: string;
  cvss: number | null;
  cvssVector: string | null;
  severity: SeverityLevel | null;
  publishedAt: string | null;
  lastModifiedAt: string | null;
  affectedProducts: CveAffectedProduct[];
  references: CveReferenceLink[];
  recommendedSource: 'NVD' | 'OSV' | 'Manual';
  suggestedPackage: string;
  suggestedRecommendation: string;
  cached: boolean;
  sources: {
    nvd: CveSourceResult;
    osv: CveSourceResult;
  };
}

export const CVE_IDENTIFIER_REGEX =
  /^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-[a-zA-Z0-9._-]{4,64})$/i;

const NVD_CVE_ENDPOINT = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const OSV_VULNS_ENDPOINT = 'https://api.osv.dev/v1/vulns';
const CACHE_TTL_MS = 15 * 60 * 1000;
const UPSTREAM_TIMEOUT_MS = 5500;

interface CacheEntry {
  expiresAt: number;
  data: CveIntelligence;
}

const intelCache = new Map<string, CacheEntry>();

export function clearCveIntelCache(): void {
  intelCache.clear();
}

export function normalizeCveId(raw: string): string {
  const trimmed = raw.trim();
  if (/^ghsa-/i.test(trimmed)) {
    const [, ...rest] = trimmed.split('-');
    return `GHSA-${rest.join('-').toLowerCase()}`;
  }
  return trimmed.toUpperCase();
}

export function isValidCveIdentifier(raw: string): boolean {
  return CVE_IDENTIFIER_REGEX.test(raw.trim());
}

export function sanitizeExternalUrl(rawUrl: unknown): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 1000) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function severityFromCvss(cvss: number | null): SeverityLevel | null {
  if (cvss === null || !Number.isFinite(cvss)) return null;
  if (cvss >= 9.0) return 'Critical';
  if (cvss >= 7.0) return 'High';
  if (cvss >= 4.0) return 'Medium';
  return 'Low';
}

function normalizeSeverityLabel(raw: unknown): SeverityLevel | null {
  if (typeof raw !== 'string') return null;
  const upper = raw.trim().toUpperCase();
  if (upper === 'CRITICAL') return 'Critical';
  if (upper === 'HIGH') return 'High';
  if (upper === 'MEDIUM' || upper === 'MODERATE') return 'Medium';
  if (upper === 'LOW') return 'Low';
  return null;
}

interface ParsedSourceData {
  title?: string;
  description?: string;
  cvss: number | null;
  cvssVector: string | null;
  severity: SeverityLevel | null;
  publishedAt: string | null;
  lastModifiedAt: string | null;
  affectedProducts: CveAffectedProduct[];
  references: CveReferenceLink[];
  fixedVersions: string[];
}

function parseNvdCpeProduct(criteria: string): { vendor: string; product: string; version: string } | null {
  // CPE 2.3 format: cpe:2.3:part:vendor:product:version:...
  const parts = criteria.split(':');
  if (parts.length < 6 || parts[0] !== 'cpe') return null;
  const vendor = parts[3] && parts[3] !== '*' ? parts[3] : '';
  const product = parts[4] && parts[4] !== '*' ? parts[4] : '';
  const version = parts[5] && parts[5] !== '*' && parts[5] !== '-' ? parts[5] : '';
  if (!product) return null;
  return { vendor, product, version };
}

function extractNvdData(payload: unknown): ParsedSourceData | null {
  if (!payload || typeof payload !== 'object') return null;
  const vulns = (payload as { vulnerabilities?: unknown[] }).vulnerabilities;
  if (!Array.isArray(vulns) || vulns.length === 0) return null;

  const first = vulns[0] as { cve?: Record<string, unknown> };
  const cveObj = first?.cve;
  if (!cveObj || typeof cveObj !== 'object') return null;

  const descriptions = Array.isArray(cveObj.descriptions)
    ? (cveObj.descriptions as Array<{ lang?: string; value?: string }>)
    : [];
  const enDesc =
    descriptions.find((d) => d.lang === 'en' && typeof d.value === 'string')?.value?.trim() ??
    descriptions.find((d) => typeof d.value === 'string')?.value?.trim() ??
    '';

  const metrics = (cveObj.metrics ?? {}) as Record<string, unknown[]>;
  const metricCandidates = [
    ...(Array.isArray(metrics.cvssMetricV31) ? metrics.cvssMetricV31 : []),
    ...(Array.isArray(metrics.cvssMetricV30) ? metrics.cvssMetricV30 : []),
    ...(Array.isArray(metrics.cvssMetricV40) ? metrics.cvssMetricV40 : []),
    ...(Array.isArray(metrics.cvssMetricV2) ? metrics.cvssMetricV2 : []),
  ] as Array<{
    cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string };
    baseSeverity?: string;
  }>;

  let cvss: number | null = null;
  let cvssVector: string | null = null;
  let severity: SeverityLevel | null = null;

  for (const metric of metricCandidates) {
    const score = metric?.cvssData?.baseScore;
    if (typeof score === 'number' && Number.isFinite(score)) {
      cvss = Math.min(10, Math.max(0, Number(score.toFixed(1))));
      cvssVector =
        typeof metric.cvssData?.vectorString === 'string' ? metric.cvssData.vectorString : null;
      severity =
        normalizeSeverityLabel(metric.cvssData?.baseSeverity ?? metric.baseSeverity) ??
        severityFromCvss(cvss);
      break;
    }
  }

  const productMap = new Map<string, Set<string>>();
  const configurations = Array.isArray(cveObj.configurations) ? cveObj.configurations : [];
  for (const cfg of configurations as Array<{ nodes?: Array<{ cpeMatch?: Array<Record<string, unknown>> }> }>) {
    const nodes = Array.isArray(cfg?.nodes) ? cfg.nodes : [];
    for (const node of nodes) {
      const matches = Array.isArray(node?.cpeMatch) ? node.cpeMatch : [];
      for (const m of matches) {
        if (m.vulnerable === false) continue;
        if (typeof m.criteria !== 'string') continue;
        const parsed = parseNvdCpeProduct(m.criteria);
        if (!parsed) continue;
        const label =
          parsed.vendor && parsed.vendor !== parsed.product
            ? `${parsed.vendor}/${parsed.product}`
            : parsed.product;
        const verSet = productMap.get(label) ?? new Set<string>();
        const startIncl = typeof m.versionStartIncluding === 'string' ? m.versionStartIncluding : '';
        const endExcl = typeof m.versionEndExcluding === 'string' ? m.versionEndExcluding : '';
        const endIncl = typeof m.versionEndIncluding === 'string' ? m.versionEndIncluding : '';
        if (startIncl || endExcl || endIncl) {
          const rangeParts = [
            startIncl ? `>=${startIncl}` : '',
            endExcl ? `<${endExcl}` : endIncl ? `<=${endIncl}` : '',
          ].filter(Boolean);
          if (rangeParts.length > 0) verSet.add(rangeParts.join(' '));
        } else if (parsed.version) {
          verSet.add(parsed.version);
        } else {
          verSet.add('all versions');
        }
        productMap.set(label, verSet);
      }
    }
  }

  const affectedProducts: CveAffectedProduct[] = Array.from(productMap.entries())
    .slice(0, 12)
    .map(([product, versions]) => ({
      ecosystem: 'CPE',
      product,
      versions: Array.from(versions).slice(0, 8),
    }));

  const rawRefs = Array.isArray(cveObj.references)
    ? (cveObj.references as Array<{ url?: string; source?: string; tags?: string[] }>)
    : [];
  const references: CveReferenceLink[] = [];
  for (const ref of rawRefs) {
    const safeUrl = sanitizeExternalUrl(ref?.url);
    if (!safeUrl) continue;
    references.push({
      url: safeUrl,
      source: typeof ref.source === 'string' ? ref.source : undefined,
      tags: Array.isArray(ref.tags)
        ? ref.tags.filter((t): t is string => typeof t === 'string').slice(0, 4)
        : undefined,
    });
    if (references.length >= 10) break;
  }

  const firstSentence = enDesc.split(/(?<=[.!?])\s+/)[0] ?? '';
  const conciseTitle =
    firstSentence.length > 10 && firstSentence.length <= 120
      ? firstSentence.replace(/\.$/, '')
      : enDesc.slice(0, 110).trim();

  return {
    title: conciseTitle || undefined,
    description: enDesc || undefined,
    cvss,
    cvssVector,
    severity,
    publishedAt: typeof cveObj.published === 'string' ? cveObj.published : null,
    lastModifiedAt: typeof cveObj.lastModified === 'string' ? cveObj.lastModified : null,
    affectedProducts,
    references,
    fixedVersions: [],
  };
}

function estimateSeverityFallback(rawSeverity: SeverityLevel | null): number | null {
  if (rawSeverity === 'Critical') return 9.4;
  if (rawSeverity === 'High') return 7.8;
  if (rawSeverity === 'Medium') return 5.5;
  if (rawSeverity === 'Low') return 3.1;
  return null;
}

function extractOsvData(payload: unknown): ParsedSourceData | null {
  if (!payload || typeof payload !== 'object') return null;
  const obj = payload as Record<string, unknown>;
  if (typeof obj.id !== 'string') return null;

  const summary = typeof obj.summary === 'string' ? obj.summary.trim() : '';
  const details = typeof obj.details === 'string' ? obj.details.trim() : '';

  let cvss: number | null = null;
  let cvssVector: string | null = null;

  const severities = Array.isArray(obj.severity)
    ? (obj.severity as Array<{ type?: string; score?: string | number }>)
    : [];
  for (const sev of severities) {
    if (typeof sev.score === 'number' && Number.isFinite(sev.score)) {
      cvss = Math.min(10, Math.max(0, Number(sev.score.toFixed(1))));
      break;
    }
    if (typeof sev.score === 'string') {
      if (sev.score.startsWith('CVSS:')) {
        cvssVector = sev.score;
      } else {
        const parsedScore = Number.parseFloat(sev.score);
        if (Number.isFinite(parsedScore) && parsedScore >= 0 && parsedScore <= 10) {
          cvss = Number(parsedScore.toFixed(1));
        }
      }
    }
  }

  const dbSpecific =
    obj.database_specific && typeof obj.database_specific === 'object'
      ? (obj.database_specific as { severity?: string })
      : null;
  const dbSeverity = normalizeSeverityLabel(dbSpecific?.severity);

  if (cvss === null && dbSeverity) {
    cvss = estimateSeverityFallback(dbSeverity);
  }
  const severity = dbSeverity ?? severityFromCvss(cvss);

  const affectedProducts: CveAffectedProduct[] = [];
  const fixedVersions: string[] = [];
  const affectedList = Array.isArray(obj.affected)
    ? (obj.affected as Array<{
        package?: { ecosystem?: string; name?: string };
        versions?: string[];
        ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
      }>)
    : [];

  for (const item of affectedList.slice(0, 12)) {
    const pkgName = item.package?.name?.trim();
    if (!pkgName) continue;
    const ecosystem = item.package?.ecosystem?.trim();
    const versionLabels: string[] = [];

    if (Array.isArray(item.versions) && item.versions.length > 0) {
      versionLabels.push(...item.versions.slice(0, 5));
      if (item.versions.length > 5) {
        versionLabels.push(`+${item.versions.length - 5} more`);
      }
    }

    if (Array.isArray(item.ranges)) {
      for (const r of item.ranges) {
        const events = Array.isArray(r.events) ? r.events : [];
        let intro = '';
        let fixed = '';
        for (const ev of events) {
          if (typeof ev.introduced === 'string') intro = ev.introduced;
          if (typeof ev.fixed === 'string') {
            fixed = ev.fixed;
            fixedVersions.push(`${pkgName} >= ${ev.fixed}`);
          }
        }
        if (intro || fixed) {
          versionLabels.push(
            [intro ? `from ${intro}` : '', fixed ? `fixed ${fixed}` : '']
              .filter(Boolean)
              .join(', '),
          );
        }
      }
    }

    affectedProducts.push({
      ecosystem,
      product: pkgName,
      versions: versionLabels.length > 0 ? versionLabels.slice(0, 6) : ['affected'],
    });
  }

  const rawRefs = Array.isArray(obj.references)
    ? (obj.references as Array<{ url?: string; type?: string }>)
    : [];
  const references: CveReferenceLink[] = [];
  for (const ref of rawRefs) {
    const safeUrl = sanitizeExternalUrl(ref?.url);
    if (!safeUrl) continue;
    references.push({
      url: safeUrl,
      source: typeof ref.type === 'string' ? ref.type : 'OSV',
    });
    if (references.length >= 10) break;
  }

  return {
    title: summary || undefined,
    description: details || summary || undefined,
    cvss,
    cvssVector,
    severity,
    publishedAt: typeof obj.published === 'string' ? obj.published : null,
    lastModifiedAt: typeof obj.modified === 'string' ? obj.modified : null,
    affectedProducts,
    references,
    fixedVersions,
  };
}

async function fetchNvdCve(cve: string): Promise<{
  status: IntelSourceStatus;
  message?: string;
  data: ParsedSourceData | null;
}> {
  if (!/^CVE-\d{4}-\d{4,7}$/i.test(cve)) {
    return {
      status: 'skipped',
      message: 'NVD supports standard CVE-YYYY-NNNN identifiers.',
      data: null,
    };
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': 'CyberGuard-Security-Platform/1.0',
  };
  if (env.NVD_API_KEY) {
    // Passed strictly in server-side upstream request header; never returned or logged
    headers.apiKey = env.NVD_API_KEY;
  }

  const url = `${NVD_CVE_ENDPOINT}?cveId=${encodeURIComponent(cve)}`;

  try {
    const response = await fetch(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (response.status === 404) {
      return { status: 'not_found', message: 'No matching CVE record in NVD.', data: null };
    }
    if (!response.ok) {
      return {
        status: 'unavailable',
        message: `NVD API responded with HTTP ${response.status}.`,
        data: null,
      };
    }

    const json = await response.json();
    const parsed = extractNvdData(json);
    if (!parsed) {
      return { status: 'not_found', message: 'CVE not found in NVD dataset.', data: null };
    }

    return { status: 'ok', data: parsed };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'TimeoutError';
    return {
      status: 'unavailable',
      message: isTimeout ? 'NVD API request timed out.' : 'Unable to reach NVD API.',
      data: null,
    };
  }
}

async function fetchOsvVuln(cve: string): Promise<{
  status: IntelSourceStatus;
  message?: string;
  data: ParsedSourceData | null;
}> {
  const url = `${OSV_VULNS_ENDPOINT}/${encodeURIComponent(cve)}`;

  try {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json',
        'User-Agent': 'CyberGuard-Security-Platform/1.0',
      },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });

    if (response.status === 404) {
      return { status: 'not_found', message: 'No matching advisory in OSV.', data: null };
    }
    if (!response.ok) {
      return {
        status: 'unavailable',
        message: `OSV API responded with HTTP ${response.status}.`,
        data: null,
      };
    }

    const json = await response.json();
    const parsed = extractOsvData(json);
    if (!parsed) {
      return { status: 'not_found', message: 'Advisory not found in OSV.', data: null };
    }

    return { status: 'ok', data: parsed };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'TimeoutError';
    return {
      status: 'unavailable',
      message: isTimeout ? 'OSV API request timed out.' : 'Unable to reach OSV API.',
      data: null,
    };
  }
}

export async function lookupCveIntelligence(
  rawId: string,
  options?: { bypassCache?: boolean },
): Promise<CveIntelligence> {
  const cve = normalizeCveId(rawId);
  if (!isValidCveIdentifier(cve)) {
    throw new Error('Invalid CVE, GHSA, or OSV identifier format.');
  }

  const now = Date.now();
  const cachedEntry = intelCache.get(cve);
  if (!options?.bypassCache && cachedEntry && cachedEntry.expiresAt > now) {
    return {
      ...cachedEntry.data,
      cached: true,
    };
  }

  const fetchedAt = new Date().toISOString();
  const [nvdSettled, osvSettled] = await Promise.allSettled([
    fetchNvdCve(cve),
    fetchOsvVuln(cve),
  ]);

  const nvdRes =
    nvdSettled.status === 'fulfilled'
      ? nvdSettled.value
      : { status: 'unavailable' as const, message: 'NVD lookup failed.', data: null };
  const osvRes =
    osvSettled.status === 'fulfilled'
      ? osvSettled.value
      : { status: 'unavailable' as const, message: 'OSV lookup failed.', data: null };

  const nvdData = nvdRes.data;
  const osvData = osvRes.data;

  const cvss = nvdData?.cvss ?? osvData?.cvss ?? null;
  const cvssVector = nvdData?.cvssVector ?? osvData?.cvssVector ?? null;
  const severity = nvdData?.severity ?? osvData?.severity ?? severityFromCvss(cvss);

  const mergedProducts: CveAffectedProduct[] = [];
  const seenProducts = new Set<string>();
  for (const prod of [...(osvData?.affectedProducts ?? []), ...(nvdData?.affectedProducts ?? [])]) {
    const key = `${prod.ecosystem ?? ''}:${prod.product}`.toLowerCase();
    if (seenProducts.has(key)) continue;
    seenProducts.add(key);
    mergedProducts.push(prod);
    if (mergedProducts.length >= 12) break;
  }

  const mergedRefs: CveReferenceLink[] = [];
  const seenUrls = new Set<string>();
  for (const ref of [...(nvdData?.references ?? []), ...(osvData?.references ?? [])]) {
    if (seenUrls.has(ref.url)) continue;
    seenUrls.add(ref.url);
    mergedRefs.push(ref);
    if (mergedRefs.length >= 12) break;
  }

  const recommendedSource: 'NVD' | 'OSV' | 'Manual' =
    nvdRes.status === 'ok' ? 'NVD' : osvRes.status === 'ok' ? 'OSV' : 'Manual';

  const title =
    osvData?.title ||
    nvdData?.title ||
    `${cve} Security Advisory`;

  const description =
    nvdData?.description ||
    osvData?.description ||
    'External CVE feeds did not return a detailed description for this identifier. Review vendor advisories or enter remediation details manually.';

  const suggestedPackage =
    mergedProducts.length > 0
      ? `${mergedProducts[0].product}${
          mergedProducts[0].versions[0] && mergedProducts[0].versions[0] !== 'affected'
            ? ` (${mergedProducts[0].versions[0]})`
            : ''
        }`
      : '';

  const fixedNotes = osvData?.fixedVersions ?? [];
  const suggestedRecommendation =
    fixedNotes.length > 0
      ? `Upgrade affected packages (${fixedNotes.slice(0, 3).join('; ')}) and verify deployment posture across linked hosts.`
      : mergedRefs.length > 0
        ? `Apply vendor security patch per ${recommendedSource} advisory and verify compensating controls across impacted assets.`
        : '';

  const intelligence: CveIntelligence = {
    cve,
    title: title.slice(0, 200),
    description,
    cvss,
    cvssVector,
    severity,
    publishedAt: nvdData?.publishedAt ?? osvData?.publishedAt ?? null,
    lastModifiedAt: nvdData?.lastModifiedAt ?? osvData?.lastModifiedAt ?? null,
    affectedProducts: mergedProducts,
    references: mergedRefs,
    recommendedSource,
    suggestedPackage,
    suggestedRecommendation,
    cached: false,
    sources: {
      nvd: {
        status: nvdRes.status,
        message: nvdRes.message,
        fetchedAt,
      },
      osv: {
        status: osvRes.status,
        message: osvRes.message,
        fetchedAt,
      },
    },
  };

  if (nvdRes.status === 'ok' || osvRes.status === 'ok') {
    intelCache.set(cve, {
      expiresAt: now + CACHE_TTL_MS,
      data: intelligence,
    });
  }

  return intelligence;
}
