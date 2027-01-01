import { createPublicKey, type JsonWebKey, type KeyObject } from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { AuthUser, AuthSession, TokenPayload, UserRole } from '@veltrix/shared';
import type { AuthProvider, RegisterParams, LoginParams, RefreshResult } from './auth-interface.js';
import { JwtService } from './jwt-service.js';

interface SupabaseJwk extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

const VALID_ROLES = new Set<UserRole>([
  'SUPER_ADMIN',
  'ORG_ADMIN',
  'SECURITY_ANALYST',
  'READ_ONLY_VIEWER',
]);

const JWKS_CACHE_TTL_MS = 60 * 60 * 1000;

export interface SupabaseAuthProviderOptions {
  supabaseUrl?: string;
  publishableKey?: string;
  secretKey?: string;
  legacyJwtSecret?: string;
  jwtService?: JwtService;
  fetcher?: typeof globalThis.fetch;
  jwksFetcher?: (jwksUrl: string) => Promise<{ keys: SupabaseJwk[] }>;
  membershipResolver?: (userId: string) => Promise<{ orgId: string; role: UserRole } | null>;
}

/**
 * Supabase Auth provider replacing AWS Cognito.
 *
 * Security invariants:
 * - Verifies asymmetric ES256/RS256 JWTs against `<SUPABASE_URL>/auth/v1/.well-known/jwks.json`.
 * - Legacy HS256 is permitted ONLY when `SUPABASE_JWT_SECRET` is explicitly configured.
 * - NEVER reads user-editable `user_metadata` for authorization decisions.
 *   Uses server-controlled `app_metadata` (and optional authoritative `organization_memberships` lookup).
 * - Supports modern `sb_publishable_...` / `sb_secret_...` keys as well as legacy `anon` / `service_role`.
 * - Fails closed when `SUPABASE_URL`, signing keys, issuer, audience, or tenant `org_id` are missing/invalid.
 */
export class SupabaseAuthProvider implements AuthProvider {
  private readonly supabaseUrl: string;
  private readonly publishableKey: string;
  private readonly secretKey: string;
  private readonly legacyJwtSecret?: string;
  private readonly jwtService: JwtService;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly jwksFetcher: (jwksUrl: string) => Promise<{ keys: SupabaseJwk[] }>;
  private readonly membershipResolver?: (userId: string) => Promise<{ orgId: string; role: UserRole } | null>;

  private jwksCache = new Map<string, KeyObject>();
  private jwksCachedAt = 0;

  constructor(options?: SupabaseAuthProviderOptions) {
    if (process.env.NODE_ENV === 'production' && (options?.jwksFetcher || options?.fetcher)) {
      throw new Error(
        'FATAL_SECURITY_ERROR: Injected fetch/jwksFetcher overrides are prohibited in production.'
      );
    }

    this.supabaseUrl = (options?.supabaseUrl ?? process.env.SUPABASE_URL ?? '').replace(/\/+$/, '');
    this.publishableKey =
      options?.publishableKey ??
      process.env.SUPABASE_PUBLISHABLE_KEY ??
      process.env.SUPABASE_ANON_KEY ??
      '';
    this.secretKey =
      options?.secretKey ??
      process.env.SUPABASE_SECRET_KEY ??
      process.env.SUPABASE_SERVICE_ROLE_KEY ??
      '';
    this.legacyJwtSecret = options?.legacyJwtSecret ?? process.env.SUPABASE_JWT_SECRET;
    this.jwtService = options?.jwtService || new JwtService();
    this.fetcher = options?.fetcher || globalThis.fetch;
    this.jwksFetcher = options?.jwksFetcher || this.defaultJwksFetcher.bind(this);
    this.membershipResolver = options?.membershipResolver;
  }

  private getIssuer(): string {
    if (!this.supabaseUrl) {
      throw new Error('SUPABASE_NOT_CONFIGURED: Missing SUPABASE_URL');
    }
    return `${this.supabaseUrl}/auth/v1`;
  }

  private async defaultJwksFetcher(jwksUrl: string): Promise<{ keys: SupabaseJwk[] }> {
    const response = await this.fetcher(jwksUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new Error(`SUPABASE_JWKS_FETCH_FAILED: HTTP ${response.status}`);
    }
    return (await response.json()) as { keys: SupabaseJwk[] };
  }

  private async getPublicKeyForKid(kid: string, issuer: string): Promise<KeyObject> {
    const now = Date.now();
    if (now - this.jwksCachedAt < JWKS_CACHE_TTL_MS && this.jwksCache.size > 0) {
      const cached = this.jwksCache.get(kid);
      if (cached) return cached;
    }

    const body = await this.jwksFetcher(`${issuer}/.well-known/jwks.json`);
    if (!body || !Array.isArray(body.keys)) {
      throw new Error('TOKEN_INVALID: Malformed Supabase JWKS response');
    }

    const refreshed = new Map<string, KeyObject>();
    for (const jwk of body.keys) {
      if (jwk && typeof jwk.kid === 'string' && (jwk.kty === 'EC' || jwk.kty === 'RSA')) {
        try {
          refreshed.set(jwk.kid, createPublicKey({ key: jwk, format: 'jwk' }));
        } catch {
          // Skip invalid individual JWK
        }
      }
    }

    if (refreshed.size === 0) {
      throw new Error('TOKEN_INVALID: No usable signing keys in Supabase JWKS');
    }

    this.jwksCache = refreshed;
    this.jwksCachedAt = now;

    const resolved = this.jwksCache.get(kid);
    if (!resolved) {
      throw new Error('TOKEN_INVALID: Unknown Supabase signing key ID (kid)');
    }
    return resolved;
  }

  private authHeaders(useSecret = false): Record<string, string> {
    const key = useSecret ? this.secretKey : this.publishableKey;
    if (!key) {
      throw new Error(
        useSecret
          ? 'SUPABASE_NOT_CONFIGURED: Missing SUPABASE_SECRET_KEY'
          : 'SUPABASE_NOT_CONFIGURED: Missing SUPABASE_PUBLISHABLE_KEY'
      );
    }
    return {
      'Content-Type': 'application/json',
      apikey: key,
      Authorization: `Bearer ${key}`,
    };
  }

  async register(params: RegisterParams): Promise<AuthUser> {
    if (!this.supabaseUrl) {
      throw new Error('SUPABASE_NOT_CONFIGURED: Missing SUPABASE_URL');
    }

    // Use admin endpoint (server-only secret key) so org_id and role are placed
    // strictly inside trusted app_metadata — never user-editable user_metadata.
    const response = await this.fetcher(`${this.supabaseUrl}/auth/v1/admin/users`, {
      method: 'POST',
      headers: this.authHeaders(true),
      body: JSON.stringify({
        email: params.email,
        password: params.password,
        email_confirm: false,
        app_metadata: {
          org_id: params.orgId,
          role: params.role,
        },
        user_metadata: {
          username: params.username,
        },
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (response.status === 422 || response.status === 409) {
      throw new Error('USER_ALREADY_EXISTS');
    }
    if (!response.ok) {
      throw new Error(`SUPABASE_REGISTER_FAILED: HTTP ${response.status}`);
    }

    const data = (await response.json()) as { id?: string; email?: string; created_at?: string };
    return {
      userId: data.id || '',
      email: data.email || params.email,
      username: params.username,
      role: params.role,
      orgId: params.orgId,
      createdAt: data.created_at || new Date().toISOString(),
    };
  }

  async login(params: LoginParams): Promise<AuthSession> {
    if (!this.supabaseUrl) {
      throw new Error('SUPABASE_NOT_CONFIGURED: Missing SUPABASE_URL');
    }

    const response = await this.fetcher(
      `${this.supabaseUrl}/auth/v1/token?grant_type=password`,
      {
        method: 'POST',
        headers: this.authHeaders(false),
        body: JSON.stringify({
          email: params.email,
          password: params.password,
        }),
        signal: AbortSignal.timeout(10_000),
      }
    );

    if (response.status === 400 || response.status === 401) {
      throw new Error('INVALID_CREDENTIALS');
    }
    if (!response.ok) {
      throw new Error(`SUPABASE_LOGIN_FAILED: HTTP ${response.status}`);
    }

    const data = (await response.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
    };
    if (!data.access_token) {
      throw new Error('INVALID_CREDENTIALS');
    }

    const verified = await this.verifyToken(data.access_token);
    if (params.orgId && verified.orgId !== params.orgId) {
      throw new Error('ORGANIZATION_MISMATCH');
    }

    return {
      user: {
        userId: verified.userId,
        email: verified.email || params.email,
        username: verified.username,
        role: verified.role,
        orgId: verified.orgId,
        createdAt: new Date().toISOString(),
      },
      tokens: {
        accessToken: data.access_token,
        refreshToken: data.refresh_token,
        expiresIn: data.expires_in || 3600,
        tokenType: 'Bearer',
      },
    };
  }

  async refresh(refreshToken: string): Promise<RefreshResult> {
    if (!this.supabaseUrl) {
      throw new Error('SUPABASE_NOT_CONFIGURED: Missing SUPABASE_URL');
    }

    const response = await this.fetcher(
      `${this.supabaseUrl}/auth/v1/token?grant_type=refresh_token`,
      {
        method: 'POST',
        headers: this.authHeaders(false),
        body: JSON.stringify({ refresh_token: refreshToken }),
        signal: AbortSignal.timeout(10_000),
      }
    );

    if (!response.ok) {
      throw new Error('INVALID_REFRESH_TOKEN');
    }

    const data = (await response.json()) as {
      access_token?: string;
      refresh_token?: string;
      expires_in?: number;
    };
    if (!data.access_token) {
      throw new Error('INVALID_REFRESH_TOKEN');
    }

    return {
      accessToken: data.access_token,
      refreshToken: data.refresh_token || refreshToken,
      expiresIn: data.expires_in || 3600,
    };
  }

  async logout(accessToken: string, refreshToken?: string): Promise<void> {
    try {
      if (this.supabaseUrl && this.publishableKey) {
        await this.fetcher(`${this.supabaseUrl}/auth/v1/logout`, {
          method: 'POST',
          headers: {
            apikey: this.publishableKey,
            Authorization: `Bearer ${accessToken}`,
          },
          signal: AbortSignal.timeout(5000),
        });
      }
    } finally {
      this.jwtService.revokeToken(accessToken);
      if (refreshToken) {
        this.jwtService.revokeToken(refreshToken);
      }
    }
  }

  async verifyToken(token: string): Promise<TokenPayload> {
    if (await this.isTokenRevoked(token)) {
      throw new Error('TOKEN_REVOKED');
    }

    const issuer = this.getIssuer();
    const decodedComplete = jwt.decode(token, { complete: true });
    if (!decodedComplete || typeof decodedComplete !== 'object') {
      throw new Error('TOKEN_INVALID');
    }

    const { header } = decodedComplete;
    let payload: Record<string, unknown>;

    if (header.alg === 'ES256' || header.alg === 'RS256') {
      if (!header.kid || typeof header.kid !== 'string') {
        throw new Error('TOKEN_INVALID: Missing key ID (kid) in Supabase token header');
      }
      const key = await this.getPublicKeyForKid(header.kid, issuer);
      try {
        payload = jwt.verify(token, key, {
          algorithms: [header.alg],
          issuer,
          audience: 'authenticated',
        }) as Record<string, unknown>;
      } catch (err: unknown) {
        if (err instanceof jwt.TokenExpiredError) {
          throw new Error('TOKEN_EXPIRED');
        }
        throw new Error('TOKEN_INVALID: Supabase signature or claim verification failed');
      }
    } else if (header.alg === 'HS256') {
      if (!this.legacyJwtSecret || this.legacyJwtSecret.trim().length < 32) {
        throw new Error('TOKEN_INVALID: HS256 rejected because SUPABASE_JWT_SECRET is not configured');
      }
      try {
        payload = jwt.verify(token, this.legacyJwtSecret.trim(), {
          algorithms: ['HS256'],
          issuer,
          audience: 'authenticated',
        }) as Record<string, unknown>;
      } catch (err: unknown) {
        if (err instanceof jwt.TokenExpiredError) {
          throw new Error('TOKEN_EXPIRED');
        }
        throw new Error('TOKEN_INVALID: Supabase HS256 signature verification failed');
      }
    } else {
      throw new Error('TOKEN_INVALID: Unsupported JWT signing algorithm');
    }

    const userId = payload.sub;
    if (typeof userId !== 'string' || !userId.trim()) {
      throw new Error('TOKEN_INVALID: Missing sub claim');
    }

    // NEVER read user_metadata for orgId or role (user-editable in Supabase Auth!)
    const appMeta =
      payload.app_metadata && typeof payload.app_metadata === 'object'
        ? (payload.app_metadata as Record<string, unknown>)
        : {};

    let orgId =
      typeof appMeta.org_id === 'string' && appMeta.org_id.trim()
        ? appMeta.org_id.trim()
        : undefined;
    let role: UserRole | undefined;

    if (typeof appMeta.role === 'string' && appMeta.role.trim()) {
      if (!VALID_ROLES.has(appMeta.role as UserRole)) {
        throw new Error('TOKEN_INVALID: Invalid role claim in app_metadata');
      }
      role = appMeta.role as UserRole;
    }

    if (this.membershipResolver) {
      const membership = await this.membershipResolver(userId);
      if (!membership) {
        throw new Error('TOKEN_INVALID: User has no active organization membership');
      }
      orgId = membership.orgId;
      role = membership.role;
    }

    if (!orgId) {
      throw new Error('TOKEN_INVALID: Missing trusted org_id in app_metadata or membership');
    }

    const resolvedRole: UserRole = role || 'READ_ONLY_VIEWER';
    const email = typeof payload.email === 'string' ? payload.email : '';
    const username = email ? email.split('@')[0]! : userId;

    return {
      userId,
      email,
      username,
      role: resolvedRole,
      orgId,
      iat: payload.iat as number | undefined,
      exp: payload.exp as number | undefined,
      iss: payload.iss as string | undefined,
      aud: typeof payload.aud === 'string' ? payload.aud : undefined,
    };
  }

  async revokeToken(token: string): Promise<void> {
    this.jwtService.revokeToken(token);
  }

  async isTokenRevoked(token: string): Promise<boolean> {
    return this.jwtService.isRevoked(token);
  }
}
