import { Request, Router } from 'express';
import { z } from 'zod';
import { createSupabaseUserClient, supabaseAdmin } from '../config/supabase.ts';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import {
  createSystemNotifications,
  mapNotificationRow,
  NotificationCategory,
  NotificationSeverity,
} from '../services/notifications.service.ts';
import { UserRole } from '../types/auth.ts';

export const notificationsRouter = Router();

// Every notification endpoint requires an authenticated CyberGuard session
notificationsRouter.use(authenticate);

const severityEnum = z.enum(['Critical', 'High', 'Medium', 'Low']);
const categoryEnum = z.enum([
  'Threat Alert',
  'Vulnerability',
  'Access Control',
  'SLA Escalation',
  'System',
]);
const roleEnum = z.enum(['Admin', 'Security Analyst', 'Employee']);

const ANALYST_ALLOWED_CATEGORIES = new Set<NotificationCategory>([
  'Threat Alert',
  'Vulnerability',
  'SLA Escalation',
]);

const notificationIdParamsSchema = z.object({
  id: z.string().uuid('Valid notification UUID is required'),
});

const listNotificationsQuerySchema = z.object({
  filter: z.enum(['all', 'unread', 'read']).optional().default('all'),
  category: z
    .enum([
      'All',
      'Threat Alert',
      'Vulnerability',
      'Access Control',
      'SLA Escalation',
      'System',
    ])
    .optional()
    .default('All'),
  severity: z.enum(['All', 'Critical', 'High', 'Medium', 'Low']).optional().default('All'),
  search: z.string().max(120).optional().default(''),
  page: z.coerce.number().int().min(1).max(1000).optional().default(1),
  limit: z.coerce.number().int().min(1).max(50).optional().default(10),
});

const markNotificationBodySchema = z
  .object({
    read: z.boolean().optional(),
    isRead: z.boolean().optional(),
  })
  .strict();

const createNotificationSchema = z
  .object({
    title: z.string().trim().min(3, 'Notification title must be at least 3 characters').max(200),
    description: z
      .string()
      .trim()
      .min(5, 'Notification description must be at least 5 characters')
      .max(1000),
    severity: severityEnum,
    category: categoryEnum,
    targetResource: z.string().trim().max(120).nullable().optional(),
    recipientIds: z
      .array(z.string().uuid('Each recipient ID must be a valid UUID'))
      .max(100)
      .optional()
      .default([]),
    recipientRoles: z.array(roleEnum).max(3).optional().default([]),
  })
  .strict()
  .refine((data) => data.recipientIds.length > 0 || data.recipientRoles.length > 0, {
    message: 'Select at least one recipient user or target role.',
    path: ['recipientRoles'],
  });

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

async function computeUserNotificationSummary(
  rlsClient: NonNullable<ReturnType<typeof getRlsClient>>,
  userId: string,
) {
  const { data: metaRows } = await rlsClient
    .from('notifications')
    .select('severity, is_read')
    .eq('user_id', userId);

  const rows = metaRows ?? [];
  const unreadRows = rows.filter((r) => !Boolean(r.is_read));

  return {
    total: rows.length,
    unreadCount: unreadRows.length,
    readCount: rows.length - unreadRows.length,
    criticalUnreadCount: unreadRows.filter((r) => r.severity === 'Critical').length,
  };
}

// GET /api/v1/notifications/meta - Role-scoped dispatch capabilities & recipient directory
notificationsRouter.get('/meta', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const canDispatch = req.user.role === 'Admin' || req.user.role === 'Security Analyst';
    const allowedCategories: NotificationCategory[] =
      req.user.role === 'Admin'
        ? ['Threat Alert', 'Vulnerability', 'Access Control', 'SLA Escalation', 'System']
        : req.user.role === 'Security Analyst'
          ? ['Threat Alert', 'Vulnerability', 'SLA Escalation']
          : [];

    const allowedRoles: UserRole[] =
      req.user.role === 'Admin'
        ? ['Admin', 'Security Analyst', 'Employee']
        : req.user.role === 'Security Analyst'
          ? ['Admin', 'Security Analyst']
          : [];

    let recipients: Array<{
      id: string;
      fullName: string;
      role: UserRole;
      department: string;
    }> = [];

    if (canDispatch && allowedRoles.length > 0) {
      const { data: profileRows } = await supabaseAdmin
        .from('profiles')
        .select('id, full_name, role, department')
        .in('role', allowedRoles)
        .eq('status', 'Active')
        .order('full_name', { ascending: true });

      recipients = (profileRows ?? []).map((p) => ({
        id: String(p.id),
        fullName: String(p.full_name),
        role: p.role as UserRole,
        department: String(p.department ?? 'General'),
      }));
    }

    res.status(200).json({
      canDispatch,
      allowedCategories,
      allowedRoles,
      severities: ['Critical', 'High', 'Medium', 'Low'] satisfies NotificationSeverity[],
      recipients,
    });
  } catch (error) {
    next(error);
  }
});

// GET /api/v1/notifications - List authenticated user's notifications with filtering, search & pagination
notificationsRouter.get(
  '/',
  validate({ query: listNotificationsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { filter, category, severity, search, page, limit } =
        req.query as unknown as z.infer<typeof listNotificationsQuerySchema>;

      const rlsClient = getRlsClient(req.accessToken);
      const from = (page - 1) * limit;
      const to = from + limit - 1;

      let query = rlsClient!
        .from('notifications')
        .select(
          'id, user_id, title, description, severity, category, is_read, target_resource, created_at',
          { count: 'exact' },
        )
        .eq('user_id', req.user.id);

      if (filter === 'unread') {
        query = query.eq('is_read', false);
      } else if (filter === 'read') {
        query = query.eq('is_read', true);
      }

      if (category !== 'All') {
        query = query.eq('category', category);
      }

      if (severity !== 'All') {
        query = query.eq('severity', severity);
      }

      const safeSearch = sanitizeSearchTerm(search);
      if (safeSearch) {
        query = query.or(
          `title.ilike.%${safeSearch}%,description.ilike.%${safeSearch}%,category.ilike.%${safeSearch}%`,
        );
      }

      const { data: rows, error, count } = await query
        .order('created_at', { ascending: false })
        .range(from, to);

      if (error) {
        throw new AppError('Failed to load notifications', 500, 'NOTIFICATIONS_QUERY_FAILED');
      }

      const summary = await computeUserNotificationSummary(rlsClient!, req.user.id);
      const total = count ?? (rows ?? []).length;

      res.status(200).json({
        notifications: (rows ?? []).map((row) =>
          mapNotificationRow(row as Record<string, unknown>),
        ),
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.max(1, Math.ceil(total / limit)),
        },
        summary,
      });
    } catch (error) {
      next(error);
    }
  },
);

// PATCH /api/v1/notifications/read-all - Mark all unread notifications for the signed-in user as read
notificationsRouter.patch('/read-all', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const rlsClient = getRlsClient(req.accessToken);
    const { data: updatedRows, error } = await rlsClient!
      .from('notifications')
      .update({ is_read: true })
      .eq('user_id', req.user.id)
      .eq('is_read', false)
      .select('id');

    if (error) {
      throw new AppError('Failed to mark all notifications as read', 500, 'NOTIFICATION_UPDATE_FAILED');
    }

    const updatedCount = (updatedRows ?? []).length;
    const summary = await computeUserNotificationSummary(rlsClient!, req.user.id);

    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: 'NOTIFICATIONS_MARKED_ALL_READ',
      resource: 'notifications/read-all',
      ipAddress: getClientIp(req),
      outcome: 'Success',
      detail: `Marked ${updatedCount} unread notification(s) as read.`,
      metadata: { updatedCount },
    });

    res.status(200).json({
      updatedCount,
      summary,
    });
  } catch (error) {
    next(error);
  }
});

async function handleMarkSingleNotification(req: Request, res: any, next: any) {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const { id } = req.params as z.infer<typeof notificationIdParamsSchema>;
    const body = (req.body ?? {}) as z.infer<typeof markNotificationBodySchema>;
    const targetRead = body.isRead ?? body.read ?? true;
    const ipAddress = getClientIp(req);

    const rlsClient = getRlsClient(req.accessToken);

    const { data: ownRow } = await rlsClient!
      .from('notifications')
      .select('id, user_id, title, description, severity, category, is_read, target_resource, created_at')
      .eq('id', id)
      .eq('user_id', req.user.id)
      .single();

    if (!ownRow) {
      const { data: otherRow } = await supabaseAdmin
        .from('notifications')
        .select('id, user_id')
        .eq('id', id)
        .single();

      if (otherRow && String(otherRow.user_id) !== req.user.id) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'NOTIFICATION_ACCESS_BLOCKED',
          resource: `notifications/${id}`,
          ipAddress,
          outcome: 'Blocked',
          detail: `Blocked ${req.user.role} attempt to modify another user's notification.`,
        });
        throw new AppError(
          'Access denied. You can only modify your own notifications.',
          403,
          'FORBIDDEN',
        );
      }

      throw new AppError('Notification not found', 404, 'NOTIFICATION_NOT_FOUND');
    }

    const { data: updatedRow, error: updateError } = await rlsClient!
      .from('notifications')
      .update({ is_read: targetRead })
      .eq('id', id)
      .eq('user_id', req.user.id)
      .select('id, user_id, title, description, severity, category, is_read, target_resource, created_at')
      .single();

    if (updateError || !updatedRow) {
      throw new AppError('Failed to update notification status', 500, 'NOTIFICATION_UPDATE_FAILED');
    }

    const notification = mapNotificationRow(updatedRow as Record<string, unknown>);
    const summary = await computeUserNotificationSummary(rlsClient!, req.user.id);

    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: targetRead ? 'NOTIFICATION_MARK_READ' : 'NOTIFICATION_STATUS_UPDATED',
      resource: `notifications/${id}`,
      ipAddress,
      outcome: 'Success',
      detail: `${targetRead ? 'Marked notification as read' : 'Marked notification as unread'}: ${notification.title}`,
      metadata: {
        notificationId: id,
        isRead: targetRead,
        category: notification.category,
        severity: notification.severity,
      },
    });

    res.status(200).json({ notification, summary });
  } catch (error) {
    next(error);
  }
}

// PATCH /api/v1/notifications/:id/read & PATCH /api/v1/notifications/:id
notificationsRouter.patch(
  '/:id/read',
  validate({ params: notificationIdParamsSchema, body: markNotificationBodySchema }),
  handleMarkSingleNotification,
);

notificationsRouter.patch(
  '/:id',
  validate({ params: notificationIdParamsSchema, body: markNotificationBodySchema }),
  handleMarkSingleNotification,
);

// POST /api/v1/notifications - Dispatch targeted notifications for authorized Admin/Analyst personnel
notificationsRouter.post('/', async (req, res, next) => {
  try {
    if (!supabaseAdmin || !req.user) {
      throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
    }

    const ipAddress = getClientIp(req);

    if (req.user.role === 'Employee') {
      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'NOTIFICATION_CREATE_BLOCKED',
        resource: 'notifications/create',
        ipAddress,
        outcome: 'Blocked',
        detail: 'Blocked Employee attempt to dispatch platform notifications.',
      });
      throw new AppError(
        'Access denied. Required role: Admin or Security Analyst',
        403,
        'FORBIDDEN',
      );
    }

    const parsed = createNotificationSchema.parse(req.body);

    if (req.user.role === 'Security Analyst') {
      const invalidCategory = !ANALYST_ALLOWED_CATEGORIES.has(parsed.category);
      const targetsEmployeesByRole = parsed.recipientRoles.includes('Employee');

      let targetsEmployeesById = false;
      if (parsed.recipientIds.length > 0) {
        const { data: targetProfiles } = await supabaseAdmin
          .from('profiles')
          .select('id, role')
          .in('id', parsed.recipientIds);

        targetsEmployeesById = (targetProfiles ?? []).some((p) => p.role === 'Employee');
      }

      if (invalidCategory || targetsEmployeesByRole || targetsEmployeesById) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'NOTIFICATION_PRIVILEGE_FORBIDDEN',
          resource: 'notifications/create',
          ipAddress,
          outcome: 'Blocked',
          detail:
            'Blocked Security Analyst attempt to dispatch restricted notification category or target Employee accounts.',
          metadata: {
            category: parsed.category,
            recipientRoles: parsed.recipientRoles,
            recipientIds: parsed.recipientIds,
          },
        });
        throw new AppError(
          'Security Analysts may only dispatch Threat Alert, Vulnerability, or SLA Escalation notifications to Admin and Security Analyst personnel.',
          403,
          'NOTIFICATION_PRIVILEGE_FORBIDDEN',
        );
      }
    }

    if (parsed.recipientIds.length > 0) {
      const { data: foundRecipients, error: lookupError } = await supabaseAdmin
        .from('profiles')
        .select('id, status')
        .in('id', parsed.recipientIds);

      if (lookupError) {
        throw new AppError('Failed to verify target recipients', 500, 'RECIPIENT_LOOKUP_FAILED');
      }

      const activeSet = new Set(
        (foundRecipients ?? []).filter((p) => p.status === 'Active').map((p) => String(p.id)),
      );
      const missingOrSuspended = parsed.recipientIds.filter((uid) => !activeSet.has(uid));
      if (missingOrSuspended.length > 0) {
        throw new AppError(
          'One or more selected recipients do not exist or are suspended.',
          400,
          'RECIPIENT_NOT_FOUND',
        );
      }
    }

    const created = await createSystemNotifications({
      recipientIds: parsed.recipientIds,
      recipientRoles: parsed.recipientRoles,
      title: parsed.title,
      description: parsed.description,
      severity: parsed.severity,
      category: parsed.category,
      targetResource: parsed.targetResource ?? null,
    });

    if (created.length === 0) {
      throw new AppError(
        'No active recipients matched the selected target users or roles.',
        400,
        'NO_RECIPIENTS',
      );
    }

    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: 'NOTIFICATION_DISPATCHED',
      resource: 'notifications/create',
      ipAddress,
      outcome: 'Success',
      detail: `Dispatched ${parsed.category} (${parsed.severity}) notification "${parsed.title}" to ${created.length} recipient(s).`,
      metadata: {
        createdCount: created.length,
        category: parsed.category,
        severity: parsed.severity,
        recipientRoles: parsed.recipientRoles,
        recipientIds: parsed.recipientIds,
        targetResource: parsed.targetResource ?? null,
      },
    });

    res.status(201).json({
      createdCount: created.length,
      notifications: created,
    });
  } catch (error) {
    next(error);
  }
});
