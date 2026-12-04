export type PageId =
  | 'login'
  | 'register'
  | 'admin-dashboard'
  | 'analyst-dashboard'
  | 'employee-dashboard'
  | 'incidents'
  | 'vulnerabilities'
  | 'notifications'
  | 'users'
  | 'analytics'
  | 'audit-logs';

export type UserRole = 'Admin' | 'Security Analyst' | 'Employee';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type IncidentStatus = 'Open' | 'Investigating' | 'Contained' | 'Resolved';

export type VulnerabilityStatus = 'Unpatched' | 'In Remediation' | 'Mitigated' | 'Patched';

export interface Incident {
  id: string;
  incidentCode?: string;
  title: string;
  severity: Severity;
  status: IncidentStatus;
  vector: string;
  affectedAsset: string;
  assetId?: string | null;
  assignee: string;
  assigneeId?: string | null;
  reportedBy: string;
  reporterId?: string;
  detectedAt: string;
  slaRemaining: string;
  slaDueAt?: string;
  resolvedAt?: string | null;
  createdAt?: string;
  updatedAt?: string;
  mitreTactic: string;
  summary: string;
  sourceIp: string;
  evidencePath?: string | null;
  commentCount?: number;
}

export interface IncidentComment {
  id: string;
  incidentId: string;
  authorId: string;
  authorName: string;
  authorRole: UserRole;
  body: string;
  isInternal: boolean;
  createdAt: string;
}

export interface IncidentSummary {
  total: number;
  openCount: number;
  investigatingCount: number;
  containedCount: number;
  resolvedCount: number;
  criticalActiveCount: number;
}

export interface ReportableAssetOption {
  id: string;
  hostname: string;
  environment?: string;
  criticality?: string;
}

export interface AssignableAnalystOption {
  id: string;
  fullName: string;
  role: UserRole;
  department: string;
}

export interface IncidentMetaResponse {
  reportableAssets: ReportableAssetOption[];
  assignableAnalysts: AssignableAnalystOption[];
  vectors: string[];
}

export interface IncidentsListResponse {
  incidents: Incident[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
  summary: IncidentSummary;
  vectors: string[];
}

export type VulnerabilitySource = 'NVD' | 'OSV' | 'Scanner' | 'Manual';

export interface LinkedAssetVulnerability {
  id: string;
  assetId: string;
  hostname: string;
  environment: string;
  assetType: string;
  ownerTeam: string;
  criticality: string;
  ipAddress: string | null;
  patchStatus: VulnerabilityStatus;
  detectedAt: string;
  patchedAt: string | null;
}

export interface Vulnerability {
  id: string;
  cve: string;
  title: string;
  severity: Severity;
  cvss: number;
  status: VulnerabilityStatus;
  affectedPackage: string;
  assetCount: number;
  linkedAssets?: LinkedAssetVulnerability[];
  ownerTeam: string;
  discoveredAt: string;
  discoveredAtRaw?: string;
  dueDate: string;
  dueDateRaw?: string;
  remediationNote: string;
  source?: VulnerabilitySource;
  createdAt?: string;
  updatedAt?: string;
}

export interface VulnerabilitySummary {
  total: number;
  unpatchedCount: number;
  strictlyUnpatchedCount: number;
  inRemediationCount: number;
  mitigatedCount: number;
  patchedCount: number;
  criticalCount: number;
  criticalOpenCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  impactedAssetsCount: number;
  dueWithin48hCount: number;
}

export interface AssetInventoryOption {
  id: string;
  hostname: string;
  environment: string;
  assetType: string;
  ownerTeam: string;
  criticality: string;
  ipAddress: string | null;
}

export interface VulnerabilityMetaResponse {
  assets: AssetInventoryOption[];
  teams: string[];
  assignableAnalysts: AssignableAnalystOption[];
  sources: VulnerabilitySource[];
  statuses: VulnerabilityStatus[];
}

export interface VulnerabilitiesListResponse {
  vulnerabilities: Vulnerability[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
  summary: VulnerabilitySummary;
  teams: string[];
}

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

export interface CveSourceStatus {
  status: 'ok' | 'not_found' | 'unavailable' | 'skipped';
  message?: string;
  fetchedAt: string;
}

export interface CveIntelligence {
  cve: string;
  title: string;
  description: string;
  cvss: number | null;
  cvssVector: string | null;
  severity: Severity | null;
  publishedAt: string | null;
  lastModifiedAt: string | null;
  affectedProducts: CveAffectedProduct[];
  references: CveReferenceLink[];
  recommendedSource: 'NVD' | 'OSV' | 'Manual';
  suggestedPackage: string;
  suggestedRecommendation: string;
  cached: boolean;
  sources: {
    nvd: CveSourceStatus;
    osv: CveSourceStatus;
  };
}

export interface ActivityEvent {
  id: string;
  actor: string;
  actorRole: string;
  action: string;
  target: string;
  timestamp: string;
  category: 'incident' | 'vulnerability' | 'access' | 'policy';
}

export type NotificationCategory =
  | 'Threat Alert'
  | 'Vulnerability'
  | 'Access Control'
  | 'SLA Escalation'
  | 'System';

export interface NotificationItem {
  id: string;
  userId?: string;
  title: string;
  description: string;
  severity: Severity;
  category: NotificationCategory;
  timestamp: string;
  createdAt?: string;
  read: boolean;
  targetResource?: string | null;
  targetPage: PageId;
}

export interface NotificationSummary {
  total: number;
  unreadCount: number;
  readCount: number;
  criticalUnreadCount: number;
}

export interface NotificationsListResponse {
  notifications: NotificationItem[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
  summary: NotificationSummary;
}

export interface NotificationRecipientOption {
  id: string;
  fullName: string;
  role: UserRole;
  department: string;
}

export interface NotificationMetaResponse {
  canDispatch: boolean;
  allowedCategories: NotificationCategory[];
  allowedRoles: UserRole[];
  severities: Severity[];
  recipients: NotificationRecipientOption[];
}

export interface PlatformUser {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  department: string;
  status: 'Active' | 'Suspended';
  mfaEnabled: boolean;
  lastActive: string;
  assignedCount: number;
}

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

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  createdAt?: string;
  actorId?: string | null;
  actor: string;
  actorRole: string;
  action: string;
  category?: AuditActionCategory;
  resource: string;
  resourceType?: AuditResourceType;
  ipAddress: string;
  outcome: 'Success' | 'Blocked' | 'Warning';
  detail: string;
  metadata?: Record<string, unknown>;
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

export interface AuditLogsListResponse {
  logs: AuditLogEntry[];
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

export interface TimeSeriesPoint {
  label: string;
  incidents: number;
  critical: number;
  resolved: number;
}

export interface AuthUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  department: string;
  status: 'Active' | 'Suspended';
  mfaEnabled: boolean;
  lastActiveAt: string | null;
}

export interface AuthSessionTokens {
  access_token: string;
  refresh_token: string;
  expires_at: number | null;
  expires_in: number;
  token_type: string;
}

export type AnalyticsRange = '7d' | '30d' | '90d' | 'custom';
export type AnalyticsScope = 'organization' | 'security' | 'personal';

export interface AnalyticsQueryWindow {
  range: AnalyticsRange;
  startDate: string;
  endDate: string;
  days: number;
}

export interface IncidentTrendPoint extends TimeSeriesPoint {
  startDate: string;
  endDate: string;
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

