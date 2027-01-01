import {
  clearSession,
  getAccessToken,
  getRefreshToken,
  getSessionVersion,
  updateTokens,
} from '../auth/session';

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(message: string, status: number, code = 'API_ERROR', details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

interface ErrorEnvelope {
  error?: { code?: string; message?: string; details?: unknown };
  message?: string;
}

function extractError(payload: unknown, status: number): ApiError {
  const envelope = (payload || {}) as ErrorEnvelope;
  return new ApiError(
    envelope.error?.message || envelope.message || `Request failed with HTTP ${status}`,
    status,
    envelope.error?.code || 'API_ERROR',
    envelope.error?.details
  );
}

async function parseResponse(response: Response): Promise<unknown> {
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return response.json().catch(() => null);
  }
  return response.text().catch(() => null);
}

let refreshInFlight: { version: number; promise: Promise<boolean> } | null = null;

async function refreshSession(): Promise<boolean> {
  const version = getSessionVersion();
  if (refreshInFlight?.version === version) return refreshInFlight.promise;

  const refreshToken = getRefreshToken();
  if (!refreshToken) {
    clearSession();
    return false;
  }

  const promise = (async () => {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken }),
      });
      const payload = (await parseResponse(response)) as {
        data?: { accessToken?: string; refreshToken?: string };
      };
      if (version !== getSessionVersion()) return false;
      if (!response.ok || !payload?.data?.accessToken) {
        if (response.status === 401 || response.status === 403) clearSession();
        return false;
      }
      updateTokens(payload.data.accessToken, payload.data.refreshToken);
      return true;
    } catch {
      return false;
    }
  })();

  refreshInFlight = { version, promise };
  try {
    return await promise;
  } finally {
    if (refreshInFlight?.promise === promise) refreshInFlight = null;
  }
}

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  auth?: boolean;
  raw?: boolean;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { body, auth = true, raw = false, headers, ...rest } = options;
  const execute = async (): Promise<Response> => {
    const requestHeaders = new Headers(headers || {});
    if (body !== undefined && !(body instanceof FormData)) {
      requestHeaders.set('Content-Type', 'application/json');
    }
    if (auth) {
      const token = getAccessToken();
      if (token) requestHeaders.set('Authorization', `Bearer ${token}`);
    }
    return fetch(`${API_BASE}${path}`, {
      ...rest,
      headers: requestHeaders,
      body:
        body === undefined
          ? undefined
          : body instanceof FormData
            ? body
            : JSON.stringify(body),
    });
  };

  const version = getSessionVersion();
  const initialToken = auth ? getAccessToken() : null;
  let response = await execute();
  if (response.status === 401 && auth && version === getSessionVersion()) {
    const refreshed = initialToken !== getAccessToken() || await refreshSession();
    if (refreshed && version === getSessionVersion()) {
      response = await execute();
    }
  }

  const payload = await parseResponse(response);
  if (auth && version !== getSessionVersion() && response.ok) {
    throw new ApiError('Session changed during request', 401, 'SESSION_CHANGED');
  }
  if (!response.ok) {
    throw extractError(payload, response.status);
  }

  if (raw) return payload as T;
  return payload as T;
}

export function buildQuery(params: Record<string, unknown> | object): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params as Record<string, unknown>)) {
    if (value !== undefined && value !== null && value !== '') search.set(key, String(value));
  }
  const query = search.toString();
  return query ? `?${query}` : '';
}
