import { Router } from 'express';
import { z } from 'zod';
import { supabaseAdmin } from '../config/supabase.ts';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { requireRole } from '../middleware/rbac.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import { createSystemNotifications } from '../services/notifications.service.ts';
import { UserRole } from '../types/auth.ts';

export const usersRouter = Router();

// All user management routes require Admin authorization
usersRouter.use(authenticate, requireRole('Admin'));

const roleEnum = z.enum(['Admin', 'Security Analyst', 'Employee']);
const statusEnum = z.enum(['Active', 'Suspended']);

const listUsersQuerySchema = z.object({
  search: z.string().max(120).optional().default(''),
  role: z.enum(['All', 'Admin', 'Security Analyst', 'Employee']).optional().default('All'),
  status: z.enum(['All', 'Active', 'Suspended']).optional().default('All'),
  page: z.coerce.number().int().min(1).max(1000).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

const userIdParamsSchema = z.object({
  id: z.string().uuid('Valid user UUID is required'),
});

const createUserSchema = z
  .object({
    email: z.string().trim().email('Valid corporate email is required').max(254),
    fullName: z.string().trim().min(2, 'Full name is required').max(120),
    role: roleEnum,
    department: z.string().trim().min(2).max(80).default('Security Operations'),
    mfaEnabled: z.boolean().default(true),
    password: z
      .string()
      .min(10, 'Initial password must be at least 10 characters')
      .max(128)
      .optional(),
  })
  .strict();

const updateUserSchema = z
  .object({
    fullName: z.string().trim().min(2).max(120).optional(),
    department: z.string().trim().min(2).max(80).optional(),
    role: roleEnum.optional(),
    status: statusEnum.optional(),
    mfaEnabled: z.boolean().optional(),
  })
  .strict();

function sanitizeSearchTerm(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9\s@._-]/g, '').trim();
}

function serializeUserRow(row: Record<string, unknown>, assignedCount = 0) {
  return {
    id: String(row.id),
    email: String(row.email),
    fullName: String(row.full_name),
    role: row.role as UserRole,
    department: String(row.department ?? 'General'),
    status: (row.status as 'Active' | 'Suspended') ?? 'Active',
    mfaEnabled: Boolean(row.mfa_enabled),
    lastActiveAt: (row.last_active_at as string | null) ?? null,
    createdAt: String(row.created_at),
    assignedCount,
  };
}

usersRouter.get(
  '/',
  validate({ query: listUsersQuerySchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { search, role, status, page, limit } = req.query as unknown as z.infer<
        typeof listUsersQuerySchema
      >;
      const from = (page - 1) * limit;
      const to = from + limit - 1;

      let query = supabaseAdmin
        .from('profiles')
        .select(
          'id, email, full_name, role, department, status, mfa_enabled, last_active_at, created_at',
          { count: 'exact' },
        )
        .order('created_at', { ascending: false });

      if (role !== 'All') {
        query = query.eq('role', role);
      }
      if (status !== 'All') {
        query = query.eq('status', status);
      }

      const safeSearch = sanitizeSearchTerm(search);
      if (safeSearch) {
        query = query.or(
          `full_name.ilike.%${safeSearch}%,email.ilike.%${safeSearch}%,department.ilike.%${safeSearch}%`,
        );
      }

      const { data: rows, error, count } = await query.range(from, to);

      if (error) {
        throw new AppError('Failed to query users directory', 500, 'USERS_QUERY_FAILED');
      }

      const { data: allStatsRows } = await supabaseAdmin
        .from('profiles')
        .select('role, status, mfa_enabled');

      const summaryRows = allStatsRows ?? [];
      const summary = {
        totalUsers: summaryRows.length,
        activeUsers: summaryRows.filter((r) => r.status === 'Active').length,
        mfaEnabledCount: summaryRows.filter((r) => Boolean(r.mfa_enabled)).length,
        analystCount: summaryRows.filter((r) => r.role === 'Security Analyst').length,
      };

      const userIds = (rows ?? []).map((r) => String(r.id));
      const assignedMap = new Map<string, number>();

      if (userIds.length > 0) {
        const { data: incidentCounts } = await supabaseAdmin
          .from('incidents')
          .select('assignee_id')
          .in('assignee_id', userIds)
          .neq('status', 'Resolved');

        for (const inc of incidentCounts ?? []) {
          const aid = inc.assignee_id as string | null;
          if (aid) {
            assignedMap.set(aid, (assignedMap.get(aid) ?? 0) + 1);
          }
        }
      }

      const total = count ?? (rows ?? []).length;

      res.status(200).json({
        users: (rows ?? []).map((row) =>
          serializeUserRow(row as Record<string, unknown>, assignedMap.get(String(row.id)) ?? 0),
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

usersRouter.get(
  '/:id',
  validate({ params: userIdParamsSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof userIdParamsSchema>;
      const { data: profile, error } = await supabaseAdmin
        .from('profiles')
        .select(
          'id, email, full_name, role, department, status, mfa_enabled, last_active_at, created_at',
        )
        .eq('id', id)
        .single();

      if (error || !profile) {
        throw new AppError('User not found', 404, 'USER_NOT_FOUND');
      }

      res.status(200).json({ user: serializeUserRow(profile as Record<string, unknown>) });
    } catch (error) {
      next(error);
    }
  },
);

usersRouter.post(
  '/',
  validate({ body: createUserSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { email, fullName, role, department, mfaEnabled, password } = req.body as z.infer<
        typeof createUserSchema
      >;
      const normalizedEmail = email.toLowerCase();

      const authResult = password
        ? await supabaseAdmin.auth.admin.createUser({
            email: normalizedEmail,
            password,
            email_confirm: true,
            user_metadata: { full_name: fullName },
          })
        : await supabaseAdmin.auth.admin.inviteUserByEmail(normalizedEmail, {
            data: { full_name: fullName },
          });

      if (authResult.error || !authResult.data.user) {
        const msg = authResult.error?.message ?? 'Failed to provision Supabase Auth user';
        const isDuplicate = msg.toLowerCase().includes('already');
        throw new AppError(msg, isDuplicate ? 409 : 400, isDuplicate ? 'EMAIL_EXISTS' : 'USER_CREATE_FAILED');
      }

      const createdAuthUser = authResult.data.user;

      const { data: profile, error: profileError } = await supabaseAdmin
        .from('profiles')
        .upsert(
          {
            id: createdAuthUser.id,
            email: normalizedEmail,
            full_name: fullName,
            role,
            department,
            status: 'Active',
            mfa_enabled: mfaEnabled,
          },
          { onConflict: 'id' },
        )
        .select(
          'id, email, full_name, role, department, status, mfa_enabled, last_active_at, created_at',
        )
        .single();

      if (profileError || !profile) {
        throw new AppError('User created in Auth but failed to synchronize profile', 500, 'PROFILE_SYNC_FAILED');
      }

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'USER_CREATED',
        resource: `profiles/${createdAuthUser.id}`,
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: `Provisioned ${normalizedEmail} with role ${role}.`,
        metadata: { targetUserId: createdAuthUser.id, assignedRole: role, invited: !password },
      });

      res.status(201).json({
        user: serializeUserRow(profile as Record<string, unknown>),
        inviteSent: !password,
      });
    } catch (error) {
      next(error);
    }
  },
);

usersRouter.patch(
  '/:id',
  validate({ params: userIdParamsSchema, body: updateUserSchema }),
  async (req, res, next) => {
    try {
      if (!supabaseAdmin || !req.user) {
        throw new AppError('Database service is not configured', 503, 'AUTH_NOT_CONFIGURED');
      }

      const { id } = req.params as z.infer<typeof userIdParamsSchema>;
      const body = req.body as z.infer<typeof updateUserSchema>;

      if (
        id === req.user.id &&
        ((body.role !== undefined && body.role !== 'Admin') || body.status === 'Suspended')
      ) {
        throw new AppError(
          'Administrators cannot demote or suspend their own active account.',
          400,
          'SELF_LOCKOUT_FORBIDDEN',
        );
      }

      const { data: existing, error: fetchError } = await supabaseAdmin
        .from('profiles')
        .select(
          'id, email, full_name, role, department, status, mfa_enabled, last_active_at, created_at',
        )
        .eq('id', id)
        .single();

      if (fetchError || !existing) {
        throw new AppError('User not found', 404, 'USER_NOT_FOUND');
      }

      const updates: Record<string, unknown> = {};
      if (body.fullName !== undefined) updates.full_name = body.fullName;
      if (body.department !== undefined) updates.department = body.department;
      if (body.role !== undefined) updates.role = body.role;
      if (body.status !== undefined) updates.status = body.status;
      if (body.mfaEnabled !== undefined) updates.mfa_enabled = body.mfaEnabled;

      if (Object.keys(updates).length === 0) {
        res.status(200).json({ user: serializeUserRow(existing as Record<string, unknown>) });
        return;
      }

      const { data: updated, error: updateError } = await supabaseAdmin
        .from('profiles')
        .update(updates)
        .eq('id', id)
        .select(
          'id, email, full_name, role, department, status, mfa_enabled, last_active_at, created_at',
        )
        .single();

      if (updateError || !updated) {
        throw new AppError('Failed to update user profile', 500, 'USER_UPDATE_FAILED');
      }

      if (body.status !== undefined && body.status !== existing.status) {
        await supabaseAdmin.auth.admin
          .updateUserById(id, {
            ban_duration: body.status === 'Suspended' ? '876000h' : 'none',
          })
          .catch(() => {});
      }

      const actionName =
        body.role !== undefined && body.role !== existing.role
          ? 'USER_ROLE_CHANGED'
          : body.status !== undefined && body.status !== existing.status
            ? 'USER_STATUS_CHANGED'
            : 'USER_UPDATED';

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: actionName,
        resource: `profiles/${id}`,
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: `Updated account ${String(existing.email)} (${Object.keys(updates).join(', ')}).`,
        metadata: {
          targetUserId: id,
          previousRole: existing.role,
          newRole: updated.role,
          previousStatus: existing.status,
          newStatus: updated.status,
        },
      });

      if (body.role !== undefined && body.role !== existing.role && updated.status === 'Active') {
        await createSystemNotifications({
          recipientIds: [id],
          title: 'Account Role Updated',
          description: `Your CyberGuard role was updated from ${String(existing.role)} to ${String(updated.role)} by ${req.user.fullName}.`,
          severity: 'Medium',
          category: 'Access Control',
          targetResource: 'notifications',
        });
      }

      if (body.status !== undefined && body.status !== existing.status) {
        await createSystemNotifications({
          recipientRoles: ['Admin'],
          excludeUserIds: [req.user.id],
          title: `Account ${String(updated.status)}: ${String(existing.full_name)}`,
          description: `${req.user.fullName} changed ${String(existing.email)} account status from ${String(existing.status)} to ${String(updated.status)}.`,
          severity: updated.status === 'Suspended' ? 'High' : 'Low',
          category: 'Access Control',
          targetResource: 'users',
        });
      }

      res.status(200).json({ user: serializeUserRow(updated as Record<string, unknown>) });
    } catch (error) {
      next(error);
    }
  },
);
