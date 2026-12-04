import { NextFunction, Request, Response } from 'express';
import { UserRole } from '../types/auth.ts';
import { AppError } from './errorHandler.ts';

export function requireRole(...allowedRoles: UserRole[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(new AppError('Authentication required', 401, 'UNAUTHORIZED'));
      return;
    }

    if (!allowedRoles.includes(req.user.role)) {
      next(
        new AppError(
          `Access denied. Required role: ${allowedRoles.join(' or ')}`,
          403,
          'FORBIDDEN',
        ),
      );
      return;
    }

    next();
  };
}
