import { Request, Router } from 'express';
import { z } from 'zod';
import { authenticate } from '../middleware/auth.ts';
import { AppError } from '../middleware/errorHandler.ts';
import { validate } from '../middleware/validate.ts';
import { getClientIp, recordAuditLog } from '../services/audit.service.ts';
import {
  AnalyticsRange,
  buildAnalyticsCsv,
  generateAnalyticsReport,
} from '../services/analytics.service.ts';

export const analyticsRouter = Router();

// Every analytics route requires an active authenticated session
analyticsRouter.use(authenticate);

const analyticsQuerySchema = z.object({
  range: z.enum(['7d', '30d', '90d', 'custom']).optional().default('30d'),
  startDate: z.string().trim().max(40).optional(),
  endDate: z.string().trim().max(40).optional(),
  scope: z.enum(['auto', 'organization', 'personal']).optional().default('auto'),
});

async function enforceScopeAccess(
  req: Request,
  requestedScope: 'auto' | 'organization' | 'personal',
  resource: string,
): Promise<void> {
  if (!req.user) {
    throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
  }

  if (req.user.role === 'Employee' && requestedScope === 'organization') {
    await recordAuditLog({
      actorId: req.user.id,
      actorName: req.user.fullName,
      actorRole: req.user.role,
      action: 'ANALYTICS_SCOPE_BLOCKED',
      resource,
      ipAddress: getClientIp(req),
      outcome: 'Blocked',
      detail: 'Blocked Employee attempt to request organization-wide analytics scope.',
    });
    throw new AppError(
      'Employees may only view analytics for their own permitted reports and alerts.',
      403,
      'FORBIDDEN',
    );
  }
}

// GET /api/v1/analytics - Role-scoped security & posture analytics
analyticsRouter.get(
  '/',
  validate({ query: analyticsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      const { range, startDate, endDate, scope } = req.query as unknown as z.infer<
        typeof analyticsQuerySchema
      >;

      await enforceScopeAccess(req, scope, 'analytics');

      const report = await generateAnalyticsReport({
        viewer: req.user,
        accessToken: req.accessToken,
        range: range as AnalyticsRange,
        startDate,
        endDate,
      });

      res.status(200).json(report);
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/analytics/incidents - Incident statistics & trends scoped by RLS
analyticsRouter.get(
  '/incidents',
  validate({ query: analyticsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      const { range, startDate, endDate, scope } = req.query as unknown as z.infer<
        typeof analyticsQuerySchema
      >;

      await enforceScopeAccess(req, scope, 'analytics/incidents');

      const report = await generateAnalyticsReport({
        viewer: req.user,
        accessToken: req.accessToken,
        range: range as AnalyticsRange,
        startDate,
        endDate,
      });

      res.status(200).json({
        scope: report.scope,
        window: report.window,
        incidents: report.incidents,
        generatedAt: report.generatedAt,
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/analytics/vulnerabilities - Vulnerability & asset exposure analytics (Admin & Analyst only)
analyticsRouter.get(
  '/vulnerabilities',
  validate({ query: analyticsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      if (req.user.role === 'Employee') {
        await recordAuditLog({
          actorId: req.user.id,
          actorName: req.user.fullName,
          actorRole: req.user.role,
          action: 'ANALYTICS_VULNERABILITY_BLOCKED',
          resource: 'analytics/vulnerabilities',
          ipAddress: getClientIp(req),
          outcome: 'Blocked',
          detail: 'Blocked Employee attempt to access organization vulnerability & asset analytics.',
        });
        throw new AppError(
          'Access denied. Required role: Admin or Security Analyst',
          403,
          'FORBIDDEN',
        );
      }

      const { range, startDate, endDate } = req.query as unknown as z.infer<
        typeof analyticsQuerySchema
      >;

      const report = await generateAnalyticsReport({
        viewer: req.user,
        accessToken: req.accessToken,
        range: range as AnalyticsRange,
        startDate,
        endDate,
      });

      res.status(200).json({
        scope: report.scope,
        window: report.window,
        vulnerabilities: report.vulnerabilities,
        generatedAt: report.generatedAt,
      });
    } catch (error) {
      next(error);
    }
  },
);

// GET /api/v1/analytics/export - Export role-scoped CSV summary and record audit log
analyticsRouter.get(
  '/export',
  validate({ query: analyticsQuerySchema }),
  async (req, res, next) => {
    try {
      if (!req.user) {
        throw new AppError('Authentication required', 401, 'AUTH_REQUIRED');
      }

      const { range, startDate, endDate, scope } = req.query as unknown as z.infer<
        typeof analyticsQuerySchema
      >;

      await enforceScopeAccess(req, scope, 'analytics/export');

      const report = await generateAnalyticsReport({
        viewer: req.user,
        accessToken: req.accessToken,
        range: range as AnalyticsRange,
        startDate,
        endDate,
      });

      const csv = buildAnalyticsCsv(report);
      const filename = `cyberguard-analytics-${report.scope}-${report.window.startDate}-to-${report.window.endDate}.csv`;

      await recordAuditLog({
        actorId: req.user.id,
        actorName: req.user.fullName,
        actorRole: req.user.role,
        action: 'ANALYTICS_SUMMARY_EXPORTED',
        resource: 'analytics/export',
        ipAddress: getClientIp(req),
        outcome: 'Success',
        detail: `Exported ${report.scope} analytics summary (${report.window.startDate} to ${report.window.endDate}).`,
        metadata: {
          scope: report.scope,
          range: report.window.range,
          startDate: report.window.startDate,
          endDate: report.window.endDate,
        },
      });

      res.status(200).json({
        filename,
        csv,
        generatedAt: report.generatedAt,
      });
    } catch (error) {
      next(error);
    }
  },
);
