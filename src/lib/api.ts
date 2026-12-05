export interface ApiErrorDetail {
  path: string;
  message: string;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: ApiErrorDetail[];

  constructor(
    message: string,
    status: number,
    code = 'API_ERROR',
    details?: ApiErrorDetail[],
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
    Object.setPrototypeOf(this, ApiError.prototype);
  }
}

export interface ApiRequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
  body?: unknown;
  token?: string | null;
  signal?: AbortSignal;
}

export function resolveApiBaseUrl(rawBase?: string): string {
  const trimmed = rawBase?.trim() ?? '';
  if (!trimmed) {
    return '/api/v1';
  }

  if (trimmed.startsWith('/')) {
    return trimmed.replace(/\/+$/, '') || '/api/v1';
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '/api/v1';
    }
    const clean = parsed.toString().replace(/\/+$/, '');
    return clean.endsWith('/api/v1') ? clean : `${clean}/api/v1`;
  } catch {
    return '/api/v1';
  }
}

export function buildApiUrl(path: string, rawBase = import.meta.env.VITE_API_BASE_URL): string {
  const base = resolveApiBaseUrl(rawBase);
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${base}${normalizedPath}`;
}

export async function apiRequest<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.token) {
    headers['Authorization'] = `Bearer ${options.token}`;
  }

  const response = await fetch(buildApiUrl(path), {
    method: options.method ?? 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    credentials: 'include',
    signal: options.signal,
  });

  const contentType = response.headers.get('content-type') ?? '';
  const payload = contentType.includes('application/json')
    ? await response.json().catch(() => null)
    : null;

  if (!response.ok) {
    const errorObj = payload?.error as
      | { code?: string; message?: string; details?: ApiErrorDetail[] }
      | undefined;
    throw new ApiError(
      errorObj?.message || `Request failed with status ${response.status}`,
      response.status,
      errorObj?.code || 'API_ERROR',
      errorObj?.details,
    );
  }

  return payload as T;
}
