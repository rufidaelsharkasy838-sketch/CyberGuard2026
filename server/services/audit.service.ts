import { Request } from 'express';
import * as supabaseConfig from '../config/supabase.ts';

export type AuditOutcome = 'Success' | 'Blocked' | 'Warning';

export interface AuditLogInput {
  actorId?: string | null;
  actorName: string;
  actorRole: string;
  action: string;
  resource: string;
  ipAddress?: string | null;
  outcome: AuditOutcome;
  detail: string;
  metadata?: Record<string, unknown>;
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip ?? req.socket?.remoteAddress ?? 'unknown').slice(0, 64);
}

function safeExport<K extends keyof typeof supabaseConfig>(
  key: K,
): (typeof supabaseConfig)[K] | undefined {
  return Object.prototype.hasOwnProperty.call(supabaseConfig, key)
    ? supabaseConfig[key]
    : undefined;
}

export async function recordAuditLog(entry: AuditLogInput): Promise<void> {
  const adminClient = safeExport('supabaseAdmin') ?? null;
  const pgPool = safeExport('pgPool') ?? null;

  if (!adminClient && !pgPool) {
    return;
  }

  try {
    if (adminClient) {
      const { error } = await adminClient.from('audit_logs').insert({
        actor_id: entry.actorId ?? null,
        actor_name: entry.actorName,
        actor_role: entry.actorRole,
        action: entry.action,
        resource: entry.resource,
        ip_address: entry.ipAddress ?? null,
        outcome: entry.outcome,
        detail: entry.detail,
        metadata: entry.metadata ?? {},
      });

      if (!error) {
        return;
      }

      const isInvalidApiKey = Boolean(error.message?.toLowerCase().includes('invalid api key'));
      if (!isInvalidApiKey || !pgPool) {
        if (process.env.NODE_ENV !== 'test') {
          console.error('[CyberGuard Audit] Failed to insert audit log:', error.message);
        }
        return;
      }
    }

    if (pgPool) {
      await pgPool.query(
        `INSERT INTO public.audit_logs (
          actor_id,
          actor_name,
          actor_role,
          action,
          resource,
          ip_address,
          outcome,
          detail,
          metadata
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)`,
        [
          entry.actorId ?? null,
          entry.actorName,
          entry.actorRole,
          entry.action,
          entry.resource,
          entry.ipAddress ?? null,
          entry.outcome,
          entry.detail,
          JSON.stringify(entry.metadata ?? {}),
        ],
      );
    }
  } catch (err) {
    if (process.env.NODE_ENV !== 'test') {
      console.error('[CyberGuard Audit] Unexpected audit logging error:', err);
    }
  }
}
