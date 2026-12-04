import { supabaseAdmin } from '../config/supabase.ts';
import { UserRole } from '../types/auth.ts';

export type NotificationSeverity = 'Critical' | 'High' | 'Medium' | 'Low';
export type NotificationCategory =
  | 'Threat Alert'
  | 'Vulnerability'
  | 'Access Control'
  | 'SLA Escalation'
  | 'System';

export type NotificationTargetPage =
  | 'admin-dashboard'
  | 'analyst-dashboard'
  | 'employee-dashboard'
  | 'incidents'
  | 'vulnerabilities'
  | 'notifications'
  | 'users'
  | 'analytics'
  | 'audit-logs';

export interface NotificationDto {
  id: string;
  userId: string;
  title: string;
  description: string;
  severity: NotificationSeverity;
  category: NotificationCategory;
  read: boolean;
  targetResource: string | null;
  targetPage: NotificationTargetPage;
  createdAt: string;
  timestamp: string;
}

export interface CreateSystemNotificationsInput {
  recipientIds?: string[];
  recipientRoles?: UserRole[];
  excludeUserIds?: string[];
  title: string;
  description: string;
  severity: NotificationSeverity;
  category: NotificationCategory;
  targetResource?: string | null;
}

const VALID_TARGET_PAGES = new Set<NotificationTargetPage>([
  'admin-dashboard',
  'analyst-dashboard',
  'employee-dashboard',
  'incidents',
  'vulnerabilities',
  'notifications',
  'users',
  'analytics',
  'audit-logs',
]);

export function resolveTargetPage(
  targetResource: unknown,
  category: NotificationCategory,
): NotificationTargetPage {
  if (typeof targetResource === 'string' && targetResource.trim()) {
    const normalized = targetResource.trim().toLowerCase().replace(/^\/+/, '');
    const segment = normalized.split('/')[0] as NotificationTargetPage;
    if (VALID_TARGET_PAGES.has(segment)) {
      return segment;
    }
    if (normalized.startsWith('profiles')) return 'users';
    if (normalized.startsWith('audit')) return 'audit-logs';
    if (normalized.startsWith('incident')) return 'incidents';
    if (normalized.startsWith('vulnerabilit') || normalized.startsWith('cve')) {
      return 'vulnerabilities';
    }
  }

  if (category === 'Threat Alert' || category === 'SLA Escalation') return 'incidents';
  if (category === 'Vulnerability') return 'vulnerabilities';
  if (category === 'Access Control') return 'users';
  return 'notifications';
}

export function formatNotificationTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Recently';

  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  if (diffSec >= 0 && diffSec < 60) return 'Just now';
  if (diffSec >= 60 && diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec >= 3600 && diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;

  return (
    date.toLocaleString('en-US', {
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: 'UTC',
    }) + ' UTC'
  );
}

export function mapNotificationRow(row: Record<string, unknown>): NotificationDto {
  const category = (row.category as NotificationCategory) ?? 'System';
  const targetResource =
    typeof row.target_resource === 'string' && row.target_resource.trim()
      ? row.target_resource.trim()
      : null;
  const createdAt = String(row.created_at ?? new Date().toISOString());

  return {
    id: String(row.id),
    userId: String(row.user_id),
    title: String(row.title),
    description: String(row.description),
    severity: (row.severity as NotificationSeverity) ?? 'Medium',
    category,
    read: Boolean(row.is_read),
    targetResource,
    targetPage: resolveTargetPage(targetResource, category),
    createdAt,
    timestamp: formatNotificationTimestamp(createdAt),
  };
}

export async function createSystemNotifications(
  input: CreateSystemNotificationsInput,
): Promise<NotificationDto[]> {
  if (!supabaseAdmin) {
    return [];
  }

  try {
    const targetIds = new Set<string>();
    const excluded = new Set(input.excludeUserIds ?? []);

    if (Array.isArray(input.recipientIds) && input.recipientIds.length > 0) {
      const { data: explicitProfiles, error } = await supabaseAdmin
        .from('profiles')
        .select('id, status')
        .in('id', input.recipientIds)
        .eq('status', 'Active');

      if (!error) {
        for (const p of explicitProfiles ?? []) {
          const uid = String(p.id);
          if (!excluded.has(uid)) {
            targetIds.add(uid);
          }
        }
      }
    }

    if (Array.isArray(input.recipientRoles) && input.recipientRoles.length > 0) {
      const { data: roleProfiles, error } = await supabaseAdmin
        .from('profiles')
        .select('id')
        .in('role', input.recipientRoles)
        .eq('status', 'Active');

      if (!error) {
        for (const p of roleProfiles ?? []) {
          const uid = String(p.id);
          if (!excluded.has(uid)) {
            targetIds.add(uid);
          }
        }
      }
    }

    if (targetIds.size === 0) {
      return [];
    }

    const payload = Array.from(targetIds).map((userId) => ({
      user_id: userId,
      title: input.title.trim().slice(0, 200),
      description: input.description.trim().slice(0, 1000),
      severity: input.severity,
      category: input.category,
      is_read: false,
      target_resource: input.targetResource ? input.targetResource.trim().slice(0, 120) : null,
    }));

    const { data: inserted, error: insertError } = await supabaseAdmin
      .from('notifications')
      .insert(payload)
      .select('id, user_id, title, description, severity, category, is_read, target_resource, created_at');

    if (insertError) {
      if (process.env.NODE_ENV !== 'test') {
        console.warn('[CyberGuard Notifications] Insert failed:', insertError.message);
      }
      return [];
    }

    return (inserted ?? []).map((row) => mapNotificationRow(row as Record<string, unknown>));
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.warn('[CyberGuard Notifications] Unexpected notification error:', err);
    }
    return [];
  }
}
