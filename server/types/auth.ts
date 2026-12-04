export type UserRole = 'Admin' | 'Security Analyst' | 'Employee';

export interface AuthenticatedUser {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  department: string;
  status: 'Active' | 'Suspended';
  mfaEnabled: boolean;
  lastActiveAt: string | null;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
      accessToken?: string;
    }
  }
}
