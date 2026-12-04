import { PageId, UserRole } from '../types/cyberguard';

export const PAGE_PATHS: Record<PageId, string> = {
  login: '/login',
  register: '/register',
  'admin-dashboard': '/dashboard',
  'analyst-dashboard': '/analyst',
  'employee-dashboard': '/employee',
  incidents: '/incidents',
  vulnerabilities: '/vulnerabilities',
  analytics: '/analytics',
  notifications: '/notifications',
  users: '/users',
  'audit-logs': '/audit-logs',
};

export const PAGE_ALLOWED_ROLES: Record<PageId, UserRole[] | null> = {
  login: null,
  register: null,
  'admin-dashboard': ['Admin'],
  'analyst-dashboard': ['Admin', 'Security Analyst'],
  'employee-dashboard': ['Admin', 'Employee'],
  incidents: ['Admin', 'Security Analyst', 'Employee'],
  vulnerabilities: ['Admin', 'Security Analyst'],
  analytics: ['Admin', 'Security Analyst', 'Employee'],
  notifications: ['Admin', 'Security Analyst', 'Employee'],
  users: ['Admin'],
  'audit-logs': ['Admin'],
};

export function getDefaultPageForRole(role: UserRole): PageId {
  if (role === 'Admin') return 'admin-dashboard';
  if (role === 'Security Analyst') return 'analyst-dashboard';
  return 'employee-dashboard';
}

export function getDefaultPathForRole(role: UserRole): string {
  return PAGE_PATHS[getDefaultPageForRole(role)];
}

export function canAccessPage(role: UserRole | undefined | null, page: PageId): boolean {
  const allowed = PAGE_ALLOWED_ROLES[page];
  if (allowed === null) return true;
  if (!role) return false;
  return allowed.includes(role);
}

export function getPageFromPath(pathname: string): PageId {
  const normalized = pathname.replace(/\/+$/, '') || '/';
  for (const [pageId, path] of Object.entries(PAGE_PATHS) as [PageId, string][]) {
    if (path === normalized) return pageId;
  }
  return 'admin-dashboard';
}
