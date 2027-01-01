import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { generateKeyPairSync, type JsonWebKey } from 'node:crypto';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { CognitoAuthProvider } from '../src/auth/cognito-auth-provider.js';
import { JwtService } from '../src/auth/jwt-service.js';
import { LocalAuthProvider } from '../src/auth/local-auth-provider.js';
import { resetAuthProviderForTesting } from '../src/auth/index.js';
import { getStorage, resetStorageForTesting, MemoryStore, DynamoDBStore } from '../src/storage/index.js';
import type { AssessmentFindingEvidence } from '@veltrix/shared';

describe('Production Engineering & Security Hardening', () => {
  const savedEnv = { ...process.env };

  beforeEach(() => {
    process.env = { ...savedEnv };
  });

  afterEach(() => {
    process.env = { ...savedEnv };
    resetStorageForTesting();
    resetAuthProviderForTesting();
  });

  describe('CognitoAuthProvider RS256 JWKS verification', () => {
    const region = 'us-east-1';
    const userPoolId = 'us-east-1_TestPool123';
    const clientId = 'test-client-id-abc';
    const issuer = `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;

    const trustedPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const roguePair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const trustedJwk = {
      ...(trustedPair.publicKey.export({ format: 'jwk' }) as JsonWebKey),
      kid: 'trusted-kid-1',
      alg: 'RS256',
      use: 'sig',
    };

    function createProvider() {
      process.env.AWS_REGION = region;
      process.env.COGNITO_USER_POOL_ID = userPoolId;
      process.env.COGNITO_CLIENT_ID = clientId;
      return new CognitoAuthProvider({
        jwksFetcher: async () => ({ keys: [trustedJwk] }),
      });
    }

    it('accepts a genuinely RS256-signed Cognito IdToken with matching issuer, aud, orgId, and role', async () => {
      const provider = createProvider();
      const token = jwt.sign(
        {
          sub: 'usr-cog-1',
          email: 'alice@corp.example',
          preferred_username: 'alice',
          token_use: 'id',
          aud: clientId,
          'custom:orgId': 'org-corp-a',
          'custom:role': 'ORG_ADMIN',
        },
        trustedPair.privateKey,
        {
          algorithm: 'RS256',
          issuer,
          keyid: 'trusted-kid-1',
          expiresIn: 300,
        }
      );

      const verified = await provider.verifyToken(token);
      expect(verified.userId).toBe('usr-cog-1');
      expect(verified.orgId).toBe('org-corp-a');
      expect(verified.role).toBe('ORG_ADMIN');
    });

    it('rejects a forged RS256 JWT signed by an untrusted private key', async () => {
      const provider = createProvider();
      const forged = jwt.sign(
        {
          sub: 'attacker',
          token_use: 'id',
          aud: clientId,
          'custom:orgId': 'org-victim',
          'custom:role': 'SUPER_ADMIN',
        },
        roguePair.privateKey,
        {
          algorithm: 'RS256',
          issuer,
          keyid: 'trusted-kid-1',
          expiresIn: 300,
        }
      );

      await expect(provider.verifyToken(forged)).rejects.toThrow(/signature or claim verification failed/i);
    });

    it('rejects tokens with mismatched audience, missing custom:orgId, invalid role, or missing kid', async () => {
      const provider = createProvider();

      const wrongAud = jwt.sign(
        { sub: 'u1', token_use: 'id', aud: 'other-client', 'custom:orgId': 'org-a', 'custom:role': 'ORG_ADMIN' },
        trustedPair.privateKey,
        { algorithm: 'RS256', issuer, keyid: 'trusted-kid-1', expiresIn: 300 }
      );
      await expect(provider.verifyToken(wrongAud)).rejects.toThrow(/audience mismatch/i);

      const missingOrg = jwt.sign(
        { sub: 'u1', token_use: 'id', aud: clientId, 'custom:role': 'ORG_ADMIN' },
        trustedPair.privateKey,
        { algorithm: 'RS256', issuer, keyid: 'trusted-kid-1', expiresIn: 300 }
      );
      await expect(provider.verifyToken(missingOrg)).rejects.toThrow(/custom:orgId/i);

      const badRole = jwt.sign(
        { sub: 'u1', token_use: 'id', aud: clientId, 'custom:orgId': 'org-a', 'custom:role': 'ROOT_GOD' },
        trustedPair.privateKey,
        { algorithm: 'RS256', issuer, keyid: 'trusted-kid-1', expiresIn: 300 }
      );
      await expect(provider.verifyToken(badRole)).rejects.toThrow(/custom:role/i);

      const missingKid = jwt.sign(
        { sub: 'u1', token_use: 'id', aud: clientId, 'custom:orgId': 'org-a' },
        trustedPair.privateKey,
        { algorithm: 'RS256', issuer, expiresIn: 300 }
      );
      await expect(provider.verifyToken(missingKid)).rejects.toThrow(/kid/i);
    });

    it('rejects injected jwksFetcher when NODE_ENV=production', () => {
      process.env.NODE_ENV = 'production';
      expect(
        () => new CognitoAuthProvider({ jwksFetcher: async () => ({ keys: [] }) })
      ).toThrow(/FATAL_SECURITY_ERROR/);
    });
  });

  describe('Fail-closed production config, storage, CORS, and readiness', () => {
    it('JwtService refuses missing or weak JWT_SECRET in production', () => {
      process.env.NODE_ENV = 'production';
      delete process.env.JWT_SECRET;
      const service = new JwtService();
      expect(() =>
        service.signAccessToken({
          userId: 'u1',
          email: 'u1@example.com',
          username: 'u1',
          role: 'ORG_ADMIN',
          orgId: 'org-1',
        })
      ).toThrow(/PRODUCTION_CONFIG_ERROR/);

      process.env.JWT_SECRET = 'too-short';
      expect(() =>
        service.signAccessToken({
          userId: 'u1',
          email: 'u1@example.com',
          username: 'u1',
          role: 'ORG_ADMIN',
          orgId: 'org-1',
        })
      ).toThrow(/PRODUCTION_CONFIG_ERROR/);
    });

    it('getStorage refuses volatile memory mode in production without explicit opt-in', () => {
      process.env.NODE_ENV = 'production';
      process.env.STORAGE_MODE = 'memory';
      delete process.env.ALLOW_MEMORY_STORAGE_IN_PROD;
      resetStorageForTesting();

      expect(() => getStorage()).toThrow(/PRODUCTION_CONFIG_ERROR/);
    });

    it('disables demo-login and demo-seed by default in production even without Cognito', async () => {
      process.env.NODE_ENV = 'production';
      process.env.STORAGE_MODE = 'memory';
      process.env.ALLOW_MEMORY_STORAGE_IN_PROD = 'true';
      process.env.JWT_SECRET = 'prod-test-jwt-secret-with-at-least-32-chars!';
      delete process.env.COGNITO_CLIENT_ID;
      delete process.env.ENABLE_DEMO_LOGIN;
      delete process.env.ENABLE_DEMO_SEED;

      const store = new MemoryStore();
      resetStorageForTesting(store);
      const jwtService = new JwtService(process.env.JWT_SECRET);
      resetAuthProviderForTesting(new LocalAuthProvider(jwtService));

      const app = createApp();
      const loginRes = await request(app).post('/api/v1/auth/demo-login').send({ role: 'ORG_ADMIN' });
      expect(loginRes.status).toBe(404);

      const adminToken = jwtService.signAccessToken({
        userId: 'admin-1',
        email: 'admin@corp.example',
        username: 'admin',
        role: 'ORG_ADMIN',
        orgId: 'org-corp',
      });
      const seedRes = await request(app)
        .post('/api/v1/demo/seed')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(seedRes.status).toBe(404);
    });

    it('rejects arbitrary .vercel.app CORS origins in production and sets security headers + X-Request-Id', async () => {
      process.env.NODE_ENV = 'production';
      process.env.STORAGE_MODE = 'memory';
      process.env.ALLOW_MEMORY_STORAGE_IN_PROD = 'true';
      process.env.JWT_SECRET = 'prod-test-jwt-secret-with-at-least-32-chars!';
      process.env.FRONTEND_URL = 'https://console.veltrix.example';
      delete process.env.CORS_ALLOW_VERCEL_PREVIEWS;

      resetStorageForTesting(new MemoryStore());
      const app = createApp();

      const blocked = await request(app)
        .get('/health')
        .set('Origin', 'https://evil-attacker.vercel.app');
      expect(blocked.status).toBe(403);
      expect(blocked.headers['x-request-id']).toBeDefined();
      expect(blocked.headers['x-content-type-options']).toBe('nosniff');
      expect(blocked.headers['x-frame-options']).toBe('DENY');

      const allowed = await request(app)
        .get('/ready')
        .set('Origin', 'https://console.veltrix.example');
      expect(allowed.status).toBe(200);
      expect(allowed.body.status).toBe('ready');
      expect(allowed.headers['access-control-allow-origin']).toBe('https://console.veltrix.example');
    });

    it('/ready returns 503 when production JWT_SECRET is missing', async () => {
      process.env.NODE_ENV = 'production';
      process.env.STORAGE_MODE = 'memory';
      process.env.ALLOW_MEMORY_STORAGE_IN_PROD = 'true';
      process.env.AUTH_MODE = 'local';
      delete process.env.JWT_SECRET;

      resetStorageForTesting(new MemoryStore());
      const app = createApp();

      const res = await request(app).get('/ready');
      expect(res.status).toBe(503);
      expect(res.body.reason).toBe('JWT_SECRET_MISSING_OR_WEAK');
    });
  });

  describe('Response attribution, incidents validation, and optimistic concurrency', () => {
    it('attributes response approvals to the authenticated operator rather than hardcoded console.approver', async () => {
      const store = new MemoryStore();
      resetStorageForTesting(store);
      const jwtService = new JwtService('test-jwt-secret-with-at-least-32-characters!');
      resetAuthProviderForTesting(new LocalAuthProvider(jwtService));

      await store.saveExecution({
        executionId: 'exec-attrib-1',
        incidentId: 'inc-1',
        orgId: 'org-attrib',
        actionType: 'BLOCK_IP',
        target: '198.51.100.77',
        parameters: {},
        status: 'PENDING_APPROVAL',
        requestedBy: 'analyst.alice',
        isSimulated: true,
        rollbackCapable: true,
      });

      const adminToken = jwtService.signAccessToken({
        userId: 'usr-approver-99',
        email: 'sarah.admin@corp.example',
        username: 'sarah.admin',
        role: 'ORG_ADMIN',
        orgId: 'org-attrib',
      });

      const app = createApp();
      const approveRes = await request(app)
        .post('/api/v1/response/exec-attrib-1/approve')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(approveRes.status).toBe(200);
      expect(approveRes.body.data.approvedBy).toBe('sarah.admin@corp.example');
    });

    it('rejects invalid limit parameter on GET /api/v1/incidents with HTTP 400', async () => {
      const store = new MemoryStore();
      resetStorageForTesting(store);
      const jwtService = new JwtService('test-jwt-secret-with-at-least-32-characters!');
      resetAuthProviderForTesting(new LocalAuthProvider(jwtService));
      const token = jwtService.signAccessToken({
        userId: 'u1',
        email: 'u1@corp.example',
        username: 'u1',
        role: 'READ_ONLY_VIEWER',
        orgId: 'org-inc',
      });

      const app = createApp();
      const res = await request(app)
        .get('/api/v1/incidents?limit=notanumber')
        .set('Authorization', `Bearer ${token}`);
      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('INVALID_QUERY_PARAMETERS');
    });

    it('enforces optimistic concurrency control via expectedUpdatedAt in MemoryStore and DynamoDBStore', async () => {
      const mem = new MemoryStore();
      const finding: AssessmentFindingEvidence = {
        findingId: 'fnd-occ-1',
        scanId: 'scan-1',
        orgId: 'org-occ',
        siteId: 'site-1',
        ruleId: 'RULE-1',
        vulnerabilityType: 'MISSING_HSTS_HEADER',
        title: 'Missing HSTS',
        description: 'Desc',
        remediation: 'Fix',
        severity: 'LOW',
        confidence: 'CONFIRMED',
        riskScore: 3.7,
        cvss: { score: 3.7, severity: 'LOW', vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N' },
        targetUrl: 'https://occ.example.com/',
        curlReproduction: 'curl -I https://occ.example.com/',
        requestExcerpt: 'GET /',
        responseExcerpt: '200 OK',
        observationDetails: {},
        discoveredAt: '2027-01-01T00:00:00.000Z',
        sha256Digest: 'abc',
        status: 'OPEN',
        updatedAt: '2027-01-01T00:00:00.000Z',
      };
      await mem.saveFinding(finding);

      const first = await mem.updateFinding(
        'org-occ',
        'fnd-occ-1',
        { status: 'IN_REMEDIATION' },
        { expectedUpdatedAt: '2027-01-01T00:00:00.000Z' }
      );
      expect(first?.status).toBe('IN_REMEDIATION');

      await expect(
        mem.updateFinding(
          'org-occ',
          'fnd-occ-1',
          { status: 'RESOLVED' },
          { expectedUpdatedAt: '2027-01-01T00:00:00.000Z' }
        )
      ).rejects.toThrow(/CONCURRENT_UPDATE_CONFLICT/);

      // DynamoDBStore conditional PutCommand verification
      const ddb = new DynamoDBStore();
      let sentPutInput: any = null;
      (ddb as any).docClient = {
        send: async (cmd: any) => {
          if (cmd.constructor.name === 'GetCommand') {
            return { Item: finding };
          }
          sentPutInput = cmd.input;
          return {};
        },
      };

      await ddb.updateFinding(
        'org-occ',
        'fnd-occ-1',
        { status: 'RESOLVED' },
        { expectedUpdatedAt: '2027-01-01T00:00:00.000Z' }
      );
      expect(sentPutInput.ConditionExpression).toBe('attribute_exists(PK) AND updatedAt = :expectedUpdatedAt');
      expect(sentPutInput.ExpressionAttributeValues[':expectedUpdatedAt']).toBe('2027-01-01T00:00:00.000Z');
      expect(sentPutInput.Item.GSI1_SK).toBe('SEVERITY#LOW#STATUS#RESOLVED#fnd-occ-1');
    });
  });
});
