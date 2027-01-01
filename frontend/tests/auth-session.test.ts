import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { apiRequest } from '../src/lib/api/client';
import {
  getStoredSession,
  setStoredSession,
  clearStoredSession,
  getAccessToken,
  getRefreshToken,
  updateTokens,
} from '../src/lib/auth/session';

describe('Auth Session Store', () => {
  afterEach(() => {
    clearStoredSession();
    vi.unstubAllGlobals();
  });

  const user = {
    userId: 'user-a', username: 'analyst', role: 'SECURITY_ANALYST' as const,
    orgId: 'org-a', email: 'analyst@example.com', createdAt: '2026-11-03T00:00:00Z',
  };

  it('removes the previous refresh token when the new session has none', () => {
    const values = new Map<string, string>();
    vi.stubGlobal('window', { sessionStorage: {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    } });
    setStoredSession({ accessToken: 'old', refreshToken: 'old-refresh', user });
    setStoredSession({ accessToken: 'new', user });
    expect(getRefreshToken()).toBeNull();
  });

  it('does not overwrite a newer login or retry an old request after a session change', async () => {
    setStoredSession({ accessToken: 'old', refreshToken: 'old-refresh', user });
    const fetcher = vi.fn()
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockImplementationOnce(async () => {
        setStoredSession({ accessToken: 'new', user: { ...user, orgId: 'org-b' } });
        return Response.json({ data: { accessToken: 'late-token' } });
      });
    vi.stubGlobal('fetch', fetcher);
    await expect(apiRequest('/events')).rejects.toMatchObject({ status: 401 });
    expect(getAccessToken()).toBe('new');
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it('shares one token rotation across concurrent requests', async () => {
    setStoredSession({ accessToken: 'old', refreshToken: 'refresh', user });
    const fetcher = vi.fn(async (url: string, options: RequestInit) => {
      if (url.endsWith('/auth/refresh')) return Response.json({ data: { accessToken: 'rotated' } });
      return new Headers(options.headers).get('Authorization') === 'Bearer rotated'
        ? Response.json({ success: true })
        : new Response(null, { status: 401 });
    });
    vi.stubGlobal('fetch', fetcher);
    await Promise.all([apiRequest('/events'), apiRequest('/incidents')]);
    expect(fetcher.mock.calls.filter(([url]) => url.endsWith('/auth/refresh'))).toHaveLength(1);
  });

  beforeEach(() => {
    clearStoredSession();
  });

  it('stores access token in memory/storage and retrieves sanitized user identity', () => {
    setStoredSession({
      accessToken: 'jwt_mock_token_123',
      refreshToken: 'jwt_refresh_mock_456',
      user: {
        userId: 'usr-1',
        username: 'soc_analyst',
        email: 'analyst@corp.com',
        role: 'SECURITY_ANALYST',
        orgId: 'org-main',
        createdAt: '2026-11-03T00:00:00Z',
      },
    });

    const session = getStoredSession();
    expect(session?.accessToken).toBe('jwt_mock_token_123');
    expect(session?.refreshToken).toBe('jwt_refresh_mock_456');
    expect(session?.user.role).toBe('SECURITY_ANALYST');
    expect(getAccessToken()).toBe('jwt_mock_token_123');
    expect(getRefreshToken()).toBe('jwt_refresh_mock_456');
  });

  it('updates rotated access and refresh tokens without clobbering user object', () => {
    setStoredSession({
      accessToken: 'jwt_old_token',
      refreshToken: 'jwt_old_refresh',
      user: {
        userId: 'usr-2',
        username: 'sec_admin',
        email: 'admin@corp.com',
        role: 'ORG_ADMIN',
        orgId: 'org-main',
        createdAt: '2026-11-03T00:00:00Z',
      },
    });

    updateTokens('jwt_new_token', 'jwt_new_refresh');
    const session = getStoredSession();
    expect(session?.accessToken).toBe('jwt_new_token');
    expect(session?.refreshToken).toBe('jwt_new_refresh');
    expect(session?.user.username).toBe('sec_admin');
    expect(getAccessToken()).toBe('jwt_new_token');
  });

  it('clears stored session and purges tokens upon logout', () => {
    setStoredSession({
      accessToken: 'temp_token',
      user: {
        userId: 'usr-3',
        username: 'temp',
        email: 'temp@corp.com',
        role: 'READ_ONLY_VIEWER',
        orgId: 'org-main',
        createdAt: '2026-11-03T00:00:00Z',
      },
    });

    clearStoredSession();
    expect(getStoredSession()).toBeNull();
    expect(getAccessToken()).toBeNull();
  });
});
