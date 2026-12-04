import { NextFunction, Request, Response, Router } from 'express';
import { z } from 'zod';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import {
  ALL_AUDIT_CATEGORIES,
  ALL_RESOURCE_TYPES,
  buildAuditLogsCsv,
  getAuditLogById,
  listAuditLogs,
  shouldRecordAuditAccess,
} from '../services/auditLogs.service.ts';

export const auditLogsRouter = Router();

// Every audit log route requires an active authenticated session
auditLogsRouter.use(authenticate);

const listAuditLogsQuerySchema = z.object({
  page: z.coerce.number().int().min(1).max(1000).optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(15),
  search: z.string().trim().max(120).optional(),
  category: z.string().trim().max(60).optional(),
  actor: z.string().trim().max(120).optional(),
  resourceType: z.string().trim().max(60).optional(),
  outcome: z.enum(['All', 'Success', 'Blocked', 'Warning', 'Failure']).optional().default('All'),
  startDate: z.string().trim().max(40).optional(),
  endDate: z.string().trim().max(40).optional(),
  source: z.enum(['page', 'dashboard']).optional().default('page'),
});

const exportAuditLogsQuerySchema = z.object({
  search: z.string().trim().max(120).optional(),
  category: z.string().trim().max(60).optional(),
  actor: z.string().trim().max(120).optional(),
  resourceType: z.string().trim().max(60).optional(),
  outcome: z.enum(['All', 'Success', 'Blocked', 'Warning', 'Failure']).optional().default('All'),
  startDate: z.string().trim().max(40).optional(),
  endDate: z.string().trim().max(40).optional(),
});

const auditLogIdParamSchema = z.object({
  id: z.string().uuid('Invalid audit log identifier'),
});

async function requireAdminAuditAccess(
  req: Request,
  _res: Response,
  next: NextFunction,
): Promise<void> {
  if (!req.user) {
    next(new AppError('Authentication required', 401, 'AUTH_REQUIRED'));
    return;
  }

  if (req.user.role !== 'Admin') {
    const isExport = req.path.startsWith('/export');
    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: isExport ? 'AUDIT_LOG_EXPORT_BLOCKED' : 'AUDIT_LOG_ACCESS_BLOCKED',
      resource: isExport ? 'audit-logs/export' : 'audit-logs',
      ipAddress: getClientIp(req),
      outcome: 'Blocked',
      detail: `Blocked ${req.user.role} attempt to ${isExport ? 'export' : 'read'} immutable audit logs.`,
    });
    next(new AppError('Access denied. Required role: Admin', 403, 'FORBIDDEN'));
    return;
  }

  next();
}

// Explicitly reject any client-initiated mutations (POST / PUT / PATCH / DELETE)
async function rejectAuditLogMutation(req: Request, _res: Response, next: NextFunction) {
  if (req.user) {
    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: 'AUDIT_LOG_MUTATION_BLOCKED',
      resource: 'audit-logs',
      ipAddress: getClientIp(req),
      outcome: 'Blocked',
      detail: `Blocked ${req.method} attempt against append-only audit_logs endpoint.`,
      metadata: { method: req.method, path: req.originalUrl },
    });
  }

  if (req.user && req.user.role !== 'Admin') {
    next(new AppError('Access denied. Required role: Admin', 403, 'FORBIDDEN'));
    return;
  }

  next(
    new AppError(
      'Audit logs are strictly immutable and read-only; client mutations are prohibited.',
      405,
      'AUDIT_LOGS_IMMUTABLE',
    ),
  );
}

auditLogsRouter.post('*', rejectAuditLogMutation);
auditLogsRouter.put('*', rejectAuditLogMutation);
auditLogsRouter.patch('*', rejectAuditLogMutation);
auditLogsRouter.delete('*', rejectAuditLogMutation);

// GET /api/v1/audit-logs - Paginated, filtered read-only audit trail (Admin only)
auditLogsRouter.get(
  '/',
  requireAdminAuditAccess,
  validate({ query: listAuditLogsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      const query = req.query as unknown as z.infer<typeof listAuditLogsQuerySchema>;

      const result = await listAuditLogs({
        accessToken: req.accessToken,
        query: {
          page: query.page,
          limit: query.limit,
          search: query.search,
          category: query.category,
          actor: query.actor,
          resourceType: query.resourceType,
          outcome: query.outcome,
          startDate: query.startDate,
          endDate: query.endDate,
        },
      });

      const hasActiveFilters =
        Boolean(query.search) ||
        Boolean(query.category && query.category !== 'All') ||
        Boolean(query.actor && query.actor !== 'All') ||
        Boolean(query.resourceType && query.resourceType !== 'All') ||
        Boolean(query.outcome && query.outcome !== 'All') ||
        Boolean(query.startDate) ||
        Boolean(query.endDate);

      // Record initial unfiltered Audit Logs page access without causing recursion on pagination, filtering, or dashboard timeline refreshes
      if (
        query.source === 'page' &&
        query.page === 1 &&
        !hasActiveFilters &&
        shouldRecordAuditAccess(req.user.id)
      ) {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'AUDIT_LOG_ACCESSED',
          resource: 'audit-logs',
          ipAddress: getClientIp(req),
          outcome: 'Success',
          detail: 'Opened organization audit log forensic viewer.',
        });
      }

      res.status(200).json(result);
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/audit-logs/meta - Filter metadata options (Admin only)
auditLogsRouter.get('/meta', requireAdminAuditAccess, async (req, res, next) => {
  try {
    const result = await listAuditLogs({
      accessToken: req.accessToken,
      query: { page: 1, limit: 1 },
    });

    res.status(200).json({
      categories: ALL_AUDIT_CATEGORIES,
      resourceTypes: ALL_RESOURCE_TYPES,
      outcomes: ['All', 'Success', 'Blocked', 'Warning'],
      actors: result.actors,
    });
  } catch (error) {
    next(error);
  }
});

// GET /api/v1/audit-logs/export - CSV export of filtered audit records (Admin only)
auditLogsRouter.get(
  '/export',
  requireAdminAuditAccess,
  validate({ query: exportAuditLogsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      const query = req.query as unknown as z.infer<typeof exportAuditLogsQuerySchema>;

      const result = await listAuditLogs({
        accessToken: req.accessToken,
        query: {
          page: 1,
          limit: 2000,
          search: query.search,
          category: query.category,
          actor: query.actor,
          resourceType: query.resourceType,
          outcome: query.outcome,
          startDate: query.startDate,
          endDate: query.endDate,
        },
      });

      const csv = buildAuditLogsCsv(result.logs);
      const stamp = new Date().toISOString().slice(0, 10);
      const filename = `cyberguard-audit-logs-${stamp}.csv`;

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'AUDIT_LOG_EXPORTED',
        resource: 'audit-logs/export',
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: `Exported ${result.logs.length} filtered audit log record(s) to CSV.`,
        metadata: {
          exportedCount: result.logs.length,
          outcome: query.outcome,
          category: query.category ?? 'All',
          resourceType: query.resourceType ?? 'All',
        },
      });

      res.status(200).json({
        filename,
        csv,
        exportedCount: result.logs.length,
        generatedAt: new Date().toISOString(),
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/audit-logs/:id - Inspect single audit record (Admin only)
auditLogsRouter.get(
  '/:id',
  requireAdminAuditAccess,
  validate({ params: auditLogIdParamSchema }),
  async (req, res, next) => {
    try {
      const { id } = req.params as z.infer<typeof auditLogIdParamSchema>;
      const log = await getAuditLogById({
        accessToken: req.accessToken,
        id,
      });

      res.status(200).json({ log });
    } catch (error) {
      next(error);
    }
  },
);
