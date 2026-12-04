import { Router } from 'express';
import { env } from '../config/env.ts';
import { checkDatabaseHealth, checkSupabaseAuthHealth } from '../config/supabase.ts';

export const healthRouter = Router();

healthRouter.get('/health', async (_req, res, next) => {
  try {
    const [authHealth, dbHealth] = await Promise.all([
      checkSupabaseAuthHealth(),
      checkDatabaseHealth(),
    ]);

    const overallStatus =
      authHealth.status === 'error'
        ? 'error'
        : dbHealth.status === 'error'
          ? 'degraded'
          : 'ok';

    const httpStatus = authHealth.status === 'error' ? 503 : 200;

    const diagnostics: Record<string, string> = {};
    if (authHealth.code) diagnostics.supabaseAuthCode = authHealth.code;
    if (dbHealth.code) diagnostics.postgresCode = dbHealth.code;

    res.status(httpStatus).json({
      status: overallStatus,
      service: 'cyberguard-api',
      version: '1.0.0',
      environment: env.NODE_ENV,
      timestamp: new Date().toISOString(),
      dependencies: {
        supabaseAuth: authHealth.status,
        postgres: dbHealth.status,
      },
      integrations: {
        nvdApiKey: env.NVD_API_KEY ? 'configured' : 'unconfigured',
      },
      ...(Object.keys(diagnostics).length > 0 ? { diagnostics } : {}),
    });
  } catch (error) {
    next(error);
  }
});
