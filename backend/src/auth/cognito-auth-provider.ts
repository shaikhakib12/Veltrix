import {
  CognitoIdentityProviderClient,
  InitiateAuthCommand,
  SignUpCommand,
  GlobalSignOutCommand,
  AuthFlowType,
} from '@aws-sdk/client-cognito-identity-provider';
import { createPublicKey, type JsonWebKey, type KeyObject } from 'node:crypto';
import jwt from 'jsonwebtoken';
import type { AuthUser, AuthSession, TokenPayload, UserRole } from '@veltrix/shared';
import type { AuthProvider, RegisterParams, LoginParams, RefreshResult } from './auth-interface.js';
import { JwtService } from './jwt-service.js';

interface CognitoJwk extends JsonWebKey {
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

const JWKS_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour

export interface CognitoAuthProviderOptions {
  jwtService?: JwtService;
  jwksFetcher?: (jwksUrl: string) => Promise<{ keys: CognitoJwk[] }>;
}

export class CognitoAuthProvider implements AuthProvider {
  private client: CognitoIdentityProviderClient;
  private userPoolId: string;
  private clientId: string;
  private region: string;
  private jwtService: JwtService;
  private jwksFetcher: (jwksUrl: string) => Promise<{ keys: CognitoJwk[] }>;
  private jwksCache = new Map<string, KeyObject>();
  private jwksCachedAt = 0;

  constructor(jwtServiceOrOptions?: JwtService | CognitoAuthProviderOptions) {
    this.userPoolId = process.env.COGNITO_USER_POOL_ID || '';
    this.clientId = process.env.COGNITO_CLIENT_ID || '';
    this.region = process.env.AWS_REGION || 'us-east-1';

    this.client = new CognitoIdentityProviderClient({ region: this.region });

    if (jwtServiceOrOptions instanceof JwtService) {
      this.jwtService = jwtServiceOrOptions;
      this.jwksFetcher = this.defaultJwksFetcher.bind(this);
    } else {
      if (process.env.NODE_ENV === 'production' && jwtServiceOrOptions?.jwksFetcher) {
        throw new Error('FATAL_SECURITY_ERROR: Injected jwksFetcher is prohibited in production.');
      }
      this.jwtService = jwtServiceOrOptions?.jwtService || new JwtService();
      this.jwksFetcher =
        jwtServiceOrOptions?.jwksFetcher || this.defaultJwksFetcher.bind(this);
    }
  }

  private async defaultJwksFetcher(jwksUrl: string): Promise<{ keys: CognitoJwk[] }> {
    const response = await fetch(jwksUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new Error(`COGNITO_JWKS_FETCH_FAILED: HTTP ${response.status}`);
    }
    return (await response.json()) as { keys: CognitoJwk[] };
  }

  private async getPublicKeyForKid(kid: string, issuer: string): Promise<KeyObject> {
    const now = Date.now();
    const isFresh = now - this.jwksCachedAt < JWKS_CACHE_TTL_MS && this.jwksCache.size > 0;
    if (isFresh) {
      const cached = this.jwksCache.get(kid);
      if (cached) return cached;
    }

    const jwksUrl = `${issuer}/.well-known/jwks.json`;
    const body = await this.jwksFetcher(jwksUrl);
    if (!body || !Array.isArray(body.keys)) {
      throw new Error('TOKEN_INVALID: Malformed Cognito JWKS response');
    }

    const updated = new Map<string, KeyObject>();
    for (const jwk of body.keys) {
      if (jwk && typeof jwk.kid === 'string' && jwk.kty === 'RSA') {
        try {
          const keyObj = createPublicKey({ key: jwk, format: 'jwk' });
          updated.set(jwk.kid, keyObj);
        } catch {
          // Skip unparseable individual JWK entries
        }
      }
    }

    if (updated.size === 0) {
      throw new Error('TOKEN_INVALID: No valid RSA signing keys in Cognito JWKS');
    }

    this.jwksCache = updated;
    this.jwksCachedAt = now;

    const resolved = this.jwksCache.get(kid);
    if (!resolved) {
      throw new Error('TOKEN_INVALID: Unknown Cognito signing key ID (kid)');
    }
    return resolved;
  }

  private extractVerifiedClaims(
    payload: Record<string, unknown>,
    tokenUse: 'id' | 'access'
  ): {
    userId: string;
    email: string;
    username: string;
    role: UserRole;
    orgId: string;
  } {
    // Enforce audience / client_id binding
    if (this.clientId) {
      if (tokenUse === 'id' && payload.aud !== this.clientId) {
        throw new Error('TOKEN_INVALID: Cognito IdToken audience mismatch');
      }
      if (tokenUse === 'access' && payload.client_id !== this.clientId) {
        throw new Error('TOKEN_INVALID: Cognito AccessToken client_id mismatch');
      }
    } else if (process.env.NODE_ENV === 'production') {
      throw new Error('COGNITO_NOT_CONFIGURED: Missing COGNITO_CLIENT_ID in production');
    }

    const userId = (payload.sub as string) || (payload['cognito:username'] as string);
    if (!userId || typeof userId !== 'string') {
      throw new Error('TOKEN_INVALID: Missing subject claim in Cognito token');
    }

    // Fail closed if tenant orgId claim is absent (never default to another tenant!)
    const orgId = payload['custom:orgId'];
    if (typeof orgId !== 'string' || !orgId.trim()) {
      throw new Error('TOKEN_INVALID: Missing custom:orgId tenant claim in Cognito token');
    }

    // Validate role against allowlist; default only to least-privilege READ_ONLY_VIEWER
    const rawRole = payload['custom:role'];
    let role: UserRole = 'READ_ONLY_VIEWER';
    if (rawRole !== undefined && rawRole !== '') {
      if (typeof rawRole !== 'string' || !VALID_ROLES.has(rawRole as UserRole)) {
        throw new Error('TOKEN_INVALID: Invalid custom:role claim in Cognito token');
      }
      role = rawRole as UserRole;
    }

    const email = (payload.email as string) || '';
    const username =
      (payload.preferred_username as string) ||
      (payload['cognito:username'] as string) ||
      (email ? email.split('@')[0]! : userId);

    return {
      userId,
      email,
      username,
      role,
      orgId: orgId.trim(),
    };
  }

  async register(params: RegisterParams): Promise<AuthUser> {
    if (!this.clientId) {
      throw new Error('COGNITO_NOT_CONFIGURED: Missing COGNITO_CLIENT_ID');
    }

    const command = new SignUpCommand({
      ClientId: this.clientId,
      Username: params.email,
      Password: params.password,
      UserAttributes: [
        { Name: 'email', Value: params.email },
        { Name: 'preferred_username', Value: params.username },
        { Name: 'custom:orgId', Value: params.orgId },
        { Name: 'custom:role', Value: params.role },
      ],
    });

    const response = await this.client.send(command);
    return {
      userId: response.UserSub || `usr-cognito-${Date.now()}`,
      email: params.email,
      username: params.username,
      role: params.role,
      orgId: params.orgId,
      createdAt: new Date().toISOString(),
    };
  }

  async login(params: LoginParams): Promise<AuthSession> {
    if (!this.clientId) {
      throw new Error('COGNITO_NOT_CONFIGURED: Missing COGNITO_CLIENT_ID');
    }

    const command = new InitiateAuthCommand({
      AuthFlow: AuthFlowType.USER_PASSWORD_AUTH,
      ClientId: this.clientId,
      AuthParameters: {
        USERNAME: params.email,
        PASSWORD: params.password,
      },
    });

    const response = await this.client.send(command);
    const result = response.AuthenticationResult;

    if (!result || !result.IdToken) {
      throw new Error('INVALID_CREDENTIALS: Authentication failed or requires challenge');
    }

    // Cryptographically verify Cognito IdToken instead of trusting unverified decode()
    const verified = await this.verifyToken(result.IdToken);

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
        accessToken: result.AccessToken || result.IdToken,
        refreshToken: result.RefreshToken,
        expiresIn: result.ExpiresIn || 3600,
        tokenType: 'Bearer',
      },
    };
  }

  async refresh(refreshToken: string): Promise<RefreshResult> {
    if (!this.clientId) {
      throw new Error('COGNITO_NOT_CONFIGURED: Missing COGNITO_CLIENT_ID');
    }

    const command = new InitiateAuthCommand({
      AuthFlow: AuthFlowType.REFRESH_TOKEN_AUTH,
      ClientId: this.clientId,
      AuthParameters: {
        REFRESH_TOKEN: refreshToken,
      },
    });

    const response = await this.client.send(command);
    const result = response.AuthenticationResult;

    if (!result || !result.AccessToken) {
      throw new Error('INVALID_REFRESH_TOKEN');
    }

    return {
      accessToken: result.AccessToken,
      refreshToken: result.RefreshToken || refreshToken, // Cognito optionally rotates
      expiresIn: result.ExpiresIn || 3600,
    };
  }

  async logout(accessToken: string, refreshToken?: string): Promise<void> {
    try {
      const command = new GlobalSignOutCommand({
        AccessToken: accessToken,
      });
      await this.client.send(command);
    } finally {
      // Always revoke locally as defense-in-depth for immediate token invalidation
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

    if (!this.userPoolId) {
      throw new Error('COGNITO_NOT_CONFIGURED: Missing COGNITO_USER_POOL_ID');
    }

    const decodedComplete = jwt.decode(token, { complete: true });
    if (!decodedComplete || typeof decodedComplete !== 'object') {
      throw new Error('TOKEN_INVALID');
    }

    const header = decodedComplete.header;
    if (header.alg !== 'RS256') {
      throw new Error('TOKEN_INVALID: Unsupported algorithm for Cognito provider');
    }

    if (!header.kid || typeof header.kid !== 'string') {
      throw new Error('TOKEN_INVALID: Missing key ID (kid) in Cognito token header');
    }

    const expectedIssuer = `https://cognito-idp.${this.region}.amazonaws.com/${this.userPoolId}`;
    const publicKey = await this.getPublicKeyForKid(header.kid, expectedIssuer);

    let payload: Record<string, unknown>;
    try {
      payload = jwt.verify(token, publicKey, {
        algorithms: ['RS256'],
        issuer: expectedIssuer,
      }) as Record<string, unknown>;
    } catch (err: unknown) {
      if (err instanceof jwt.TokenExpiredError) {
        throw new Error('TOKEN_EXPIRED');
      }
      throw new Error('TOKEN_INVALID: Cognito signature or claim verification failed');
    }

    const tokenUse = payload.token_use;
    if (tokenUse !== 'id' && tokenUse !== 'access') {
      throw new Error('TOKEN_INVALID: Invalid Cognito token_use');
    }

    const claims = this.extractVerifiedClaims(payload, tokenUse);

    return {
      ...claims,
      iat: payload.iat as number | undefined,
      exp: payload.exp as number | undefined,
      iss: payload.iss as string | undefined,
      aud: (payload.aud as string | undefined) || (payload.client_id as string | undefined),
    };
  }

  async revokeToken(token: string): Promise<void> {
    this.jwtService.revokeToken(token);
  }

  async isTokenRevoked(token: string): Promise<boolean> {
    return this.jwtService.isRevoked(token);
  }

  getUserPoolId(): string {
    return this.userPoolId;
  }
}
