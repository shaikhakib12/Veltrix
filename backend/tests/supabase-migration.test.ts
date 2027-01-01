import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { generateKeyPairSync, createHash } from 'node:crypto';
import { readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import jwt from 'jsonwebtoken';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { SupabaseAuthProvider } from '../src/auth/supabase-auth-provider.js';
import { getAuthProvider, resetAuthProviderForTesting } from '../src/auth/index.js';
import { SupabaseStore } from '../src/storage/supabase-store.js';
import { SupabaseEvidenceStorage } from '../src/storage/supabase-evidence-storage.js';
import { getStorage, resetStorageForTesting } from '../src/storage/index.js';
import { SupabaseReplayRegistry } from '../src/detection/supabase-replay-registry.js';
import { SecretLoader } from '../src/auth/secret-loader.js';
import { InternalEvidenceAuthority } from '../src/detection/evidence-authority.js';
import { BackgroundJobWorker, type BackgroundJobRecord } from '../src/workers/job-worker.js';
import { signCursor, computeFilterHash } from '../src/utils/cursor.js';
import { convertDynamoExportToSql } from '../../scripts/migrate-aws-to-supabase.mjs';

const SUPABASE_URL = 'https://example-veltrix.supabase.co';
const SECRET_KEY = 'sb_secret_test_only_key_not_real';
const PUB_KEY = 'sb_publishable_test_only_key_not_real';

function mockJsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('Supabase Auth Provider (ES256 / RS256 / Security Invariants)', () => {
  const esKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const esJwk = {
    ...esKeys.publicKey.export({ format: 'jwk' }),
    kid: 'es-kid-1',
    alg: 'ES256',
    use: 'sig',
  };
  const rsaKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaJwk = {
    ...rsaKeys.publicKey.export({ format: 'jwk' }),
    kid: 'rsa-kid-1',
    alg: 'RS256',
    use: 'sig',
  };
  const forgedKeys = generateKeyPairSync('ec', { namedCurve: 'P-256' });

  it('verifies a genuine ES256 Supabase JWT using JWKS and reads trusted app_metadata', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      secretKey: SECRET_KEY,
      jwksFetcher: async () => ({ keys: [esJwk, rsaJwk] }),
    });

    const token = jwt.sign(
      {
        sub: 'user-123',
        email: 'analyst@veltrix.test',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-alpha', role: 'SECURITY_ANALYST' },
        // Attempted privilege escalation via user_metadata MUST be ignored
        user_metadata: { org_id: 'org-evil', role: 'SUPER_ADMIN', username: 'alice' },
      },
      esKeys.privateKey,
      { algorithm: 'ES256', keyid: 'es-kid-1', expiresIn: '1h' }
    );

    const payload = await provider.verifyToken(token);
    expect(payload.userId).toBe('user-123');
    expect(payload.orgId).toBe('org-alpha');
    expect(payload.role).toBe('SECURITY_ANALYST');
    expect(payload.username).toBe('analyst');
  });

  it('verifies a genuine RS256 Supabase JWT, defaults missing role to READ_ONLY_VIEWER, and rejects unknown roles', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      jwksFetcher: async () => ({ keys: [rsaJwk] }),
    });

    const missingRoleToken = jwt.sign(
      {
        sub: 'user-456',
        email: 'viewer@veltrix.test',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-beta' },
      },
      rsaKeys.privateKey,
      { algorithm: 'RS256', keyid: 'rsa-kid-1', expiresIn: '1h' }
    );

    const payload = await provider.verifyToken(missingRoleToken);
    expect(payload.orgId).toBe('org-beta');
    expect(payload.role).toBe('READ_ONLY_VIEWER');

    const badRoleToken = jwt.sign(
      {
        sub: 'user-456',
        email: 'viewer@veltrix.test',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-beta', role: 'INVENTED_ADMIN' },
      },
      rsaKeys.privateKey,
      { algorithm: 'RS256', keyid: 'rsa-kid-1', expiresIn: '1h' }
    );
    await expect(provider.verifyToken(badRoleToken)).rejects.toThrow(/Invalid role claim/);
  });

  it('rejects JWT signed by an untrusted key (signature forgery)', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      jwksFetcher: async () => ({ keys: [esJwk] }),
    });

    const forged = jwt.sign(
      {
        sub: 'attacker',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-alpha', role: 'SUPER_ADMIN' },
      },
      forgedKeys.privateKey,
      { algorithm: 'ES256', keyid: 'es-kid-1', expiresIn: '1h' }
    );

    await expect(provider.verifyToken(forged)).rejects.toThrow();
  });

  it('ignores user_metadata when app_metadata.org_id is absent (fail closed)', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      jwksFetcher: async () => ({ keys: [esJwk] }),
    });

    const token = jwt.sign(
      {
        sub: 'user-no-org',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        user_metadata: { org_id: 'org-spoofed', role: 'SUPER_ADMIN' },
      },
      esKeys.privateKey,
      { algorithm: 'ES256', keyid: 'es-kid-1', expiresIn: '1h' }
    );

    await expect(provider.verifyToken(token)).rejects.toThrow();
  });

  it('uses authoritative membershipResolver when configured', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      jwksFetcher: async () => ({ keys: [esJwk] }),
      membershipResolver: async (userId) =>
        userId === 'user-db' ? { orgId: 'org-db-resolved', role: 'ORG_ADMIN' } : null,
    });

    const token = jwt.sign(
      {
        sub: 'user-db',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-stale', role: 'READ_ONLY_VIEWER' },
      },
      esKeys.privateKey,
      { algorithm: 'ES256', keyid: 'es-kid-1', expiresIn: '1h' }
    );

    const payload = await provider.verifyToken(token);
    expect(payload.orgId).toBe('org-db-resolved');
    expect(payload.role).toBe('ORG_ADMIN');
  });

  it('rejects HS256 token when SUPABASE_JWT_SECRET is not configured', async () => {
    const provider = new SupabaseAuthProvider({
      supabaseUrl: SUPABASE_URL,
      publishableKey: PUB_KEY,
      legacyJwtSecret: '',
      jwksFetcher: async () => ({ keys: [esJwk] }),
    });

    const hsToken = jwt.sign(
      {
        sub: 'user-hs',
        aud: 'authenticated',
        iss: `${SUPABASE_URL}/auth/v1`,
        app_metadata: { org_id: 'org-alpha', role: 'ORG_ADMIN' },
      },
      'some-legacy-hs256-secret-at-least-32-chars',
      { algorithm: 'HS256', expiresIn: '1h' }
    );

    await expect(provider.verifyToken(hsToken)).rejects.toThrow();
  });

  it('blocks injected fetch/jwksFetcher overrides in NODE_ENV=production', () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(
        () =>
          new SupabaseAuthProvider({
            supabaseUrl: SUPABASE_URL,
            publishableKey: PUB_KEY,
            jwksFetcher: async () => ({ keys: [] }),
          })
      ).toThrow(/FATAL_SECURITY_ERROR/);
    } finally {
      process.env.NODE_ENV = prev;
    }
  });
});

describe('SupabaseStore (PostgREST Contract & Tenant Isolation)', () => {
  it('fails closed when SUPABASE_URL or secret key is missing', () => {
    expect(() => new SupabaseStore({ supabaseUrl: '', secretKey: '' })).toThrow(
      /SUPABASE_NOT_CONFIGURED/
    );
  });

  it('blocks injected fetcher in NODE_ENV=production', () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(
        () =>
          new SupabaseStore({
            supabaseUrl: SUPABASE_URL,
            secretKey: SECRET_KEY,
            fetcher: vi.fn() as unknown as typeof fetch,
          })
      ).toThrow(/FATAL_SECURITY_ERROR/);
    } finally {
      process.env.NODE_ENV = prev;
    }
  });

  it('enforces org_id scoping, duplicate detection, and payload mismatch in saveEvent', async () => {
    const calls: string[] = [];
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push(`${init?.method || 'GET'} ${url}`);
      if (init?.method === 'POST') {
        return mockJsonResponse(409, { message: 'duplicate key value' });
      }
      return mockJsonResponse(200, [{ event_id: 'evt-1', payload_hash: 'hash-original' }]);
    });

    const store = new SupabaseStore({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    const baseEvent = {
      eventId: 'evt-1',
      orgId: 'org-tenant-a',
      timestamp: '2027-01-01T00:00:00.000Z',
      eventType: 'AUTH_LOGIN_FAILURE',
      severity: 'HIGH' as const,
      category: 'AUTHENTICATION' as const,
      sourceIp: '203.0.113.10',
      sourceSystem: 'api-gateway',
      idempotencyKey: 'idem-1',
    };

    const dup = await store.saveEvent(baseEvent, 'hash-original');
    expect(dup).toEqual({ saved: false, isDuplicate: true, eventId: 'evt-1' });
    expect(calls[1]).toContain('org_id=eq.org-tenant-a');

    await expect(store.saveEvent(baseEvent, 'hash-tampered')).rejects.toThrow(/Idempotency key/);
  });

  it('surfaces DOMAIN_ALREADY_CLAIMED on 409 in saveWebsite', async () => {
    const fetcher = vi.fn(async () => mockJsonResponse(409, { message: 'unique constraint' }));
    const store = new SupabaseStore({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    await expect(
      store.saveWebsite({
        siteId: 'site-1',
        orgId: 'org-b',
        name: 'Example',
        primaryDomain: 'example.com',
        approvedSubdomains: [],
        environment: 'PRODUCTION',
        status: 'PENDING_VERIFICATION',
        riskTier: 'MEDIUM',
        tags: [],
        verificationToken: 'tok',
        tokenCreatedAt: '2027-01-01T00:00:00.000Z',
        dnsTxtRecord: { host: '_veltrix.example.com', value: 'tok' },
        httpChallenge: {
          url: 'https://example.com/.well-known/veltrix.json',
          expectedBody: { veltrixChallengeToken: 'tok', orgId: 'org-b' },
        },
        scanBlocked: true,
        health: { telemetryStatus: 'INACTIVE' },
        createdAt: '2027-01-01T00:00:00.000Z',
        updatedAt: '2027-01-01T00:00:00.000Z',
      })
    ).rejects.toThrow(/DOMAIN_ALREADY_CLAIMED/);
  });

  it('supports signed cursor pagination and rejects cross-tenant cursors in listFindings', async () => {
    const fetcher = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      expect(url).toContain('org_id=eq.org-a');
      return mockJsonResponse(
        200,
        [
          {
            finding_id: 'f-1',
            scan_id: 's-1',
            org_id: 'org-a',
            site_id: 'site-1',
            rule_id: 'R-1',
            vulnerability_type: 'MISSING_CSP',
            title: 'Missing CSP',
            description: 'desc',
            remediation: 'fix',
            severity: 'MEDIUM',
            confidence: 'HIGH',
            status: 'OPEN',
            risk_score: 5.3,
            cvss: { score: 5.3, severity: 'MEDIUM', vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' },
            target_url: 'https://example.com',
            curl_reproduction: '',
            request_excerpt: '',
            response_excerpt: '',
            observation_details: {},
            sha256_digest: 'a'.repeat(64),
            discovered_at: '2027-01-01T00:00:00.000Z',
          },
        ],
        { 'content-range': '0-0/3' }
      );
    });

    const store = new SupabaseStore({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    const page1 = await store.listFindings('org-a', { limit: 1, severity: 'MEDIUM' });
    expect(page1.items).toHaveLength(1);
    expect(page1.total).toBe(3);
    expect(page1.nextCursor).toBeDefined();

    const foreignCursor = signCursor({
      orgId: 'org-other',
      filterHash: computeFilterHash({ limit: 1, severity: 'MEDIUM' }),
      offset: 1,
    });
    await expect(
      store.listFindings('org-a', { limit: 1, severity: 'MEDIUM', cursor: foreignCursor })
    ).rejects.toThrow('INVALID_CURSOR');
  });

  it('throws 409 CONCURRENT_UPDATE_CONFLICT when expectedUpdatedAt mismatches', async () => {
    let callNum = 0;
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      callNum++;
      if (init?.method === 'PATCH') {
        expect(String(_input)).toContain('updated_at=eq.2027-01-01T00%3A00%3A00.000Z');
        return mockJsonResponse(200, []);
      }
      return mockJsonResponse(200, [
        {
          finding_id: 'f-1',
          scan_id: 's-1',
          org_id: 'org-a',
          site_id: 'site-1',
          rule_id: 'R-1',
          vulnerability_type: 'XSS',
          title: 'XSS',
          description: 'd',
          remediation: 'r',
          severity: 'HIGH',
          confidence: 'HIGH',
          status: 'RESOLVED',
          risk_score: 7.5,
          cvss: { score: 7.5, severity: 'HIGH', vector: 'V' },
          target_url: 'https://example.com',
          sha256_digest: 'b'.repeat(64),
          discovered_at: '2027-01-01T00:00:00.000Z',
          updated_at: '2027-01-01T00:05:00.000Z',
        },
      ]);
    });

    const store = new SupabaseStore({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    await expect(
      store.updateFinding(
        'org-a',
        'f-1',
        { status: 'FALSE_POSITIVE' },
        { expectedUpdatedAt: '2027-01-01T00:00:00.000Z' }
      )
    ).rejects.toThrow(/CONCURRENT_UPDATE_CONFLICT/);
    expect(callNum).toBe(2);
  });

  it('chains audit logs with SHA-256 and detects tampering on verifyAuditChain', async () => {
    const logs: Array<Record<string, unknown>> = [];
    let lastHash: string | null = null;

    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/audit_state')) {
        if (init?.method === 'POST') {
          const body = JSON.parse(String(init.body));
          lastHash = body.last_verified_hash;
          return mockJsonResponse(201, undefined);
        }
        return mockJsonResponse(
          200,
          lastHash ? [{ org_id: 'org-a', last_verified_hash: lastHash, updated_at: '2027-01-01T00:00:00Z' }] : []
        );
      }
      if (init?.method === 'POST') {
        logs.push(JSON.parse(String(init.body)));
        return mockJsonResponse(201, undefined);
      }
      return mockJsonResponse(200, logs);
    });

    const store = new SupabaseStore({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    const entry1 = await store.appendAuditLog({
      logId: 'log-1',
      orgId: 'org-a',
      timestamp: '2027-01-01T00:00:00.000Z',
      action: 'SITE_CREATED',
      actor: { userId: 'u1', role: 'ORG_ADMIN' },
      details: { siteId: 'site-1' },
    });
    expect(entry1.prevHash).toBe('0'.repeat(64));

    const entry2 = await store.appendAuditLog({
      logId: 'log-2',
      orgId: 'org-a',
      timestamp: '2027-01-01T00:01:00.000Z',
      action: 'SCAN_STARTED',
      actor: { userId: 'u1', role: 'ORG_ADMIN' },
      details: { scanId: 'scan-1' },
    });
    expect(entry2.prevHash).toBe(entry1.currentHash);

    const ok = await store.verifyAuditChain('org-a');
    expect(ok).toEqual({ verified: true, length: 2 });

    // Tamper with stored details
    logs[0].details = { siteId: 'tampered' };
    const tampered = await store.verifyAuditChain('org-a');
    expect(tampered).toEqual({ verified: false, length: 2, brokenRecordId: 'log-1' });
  });
});

describe('SupabaseEvidenceStorage', () => {
  it('blocks path traversal, disallowed MIME types, and oversized uploads', async () => {
    const storage = new SupabaseEvidenceStorage({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: vi.fn(async () => mockJsonResponse(200, { Key: 'ok' })) as unknown as typeof fetch,
    });

    await expect(
      storage.uploadEvidence({
        orgId: '../evil',
        scanId: 's1',
        findingId: 'f1',
        filename: 'evidence.json',
        content: '{}',
        contentType: 'application/json',
      })
    ).rejects.toThrow(/INVALID_STORAGE_PATH/);

    await expect(
      storage.uploadEvidence({
        orgId: 'org-a',
        scanId: 's1',
        findingId: 'f1',
        filename: 'evil.html',
        content: '<script/>',
        contentType: 'image/svg+xml',
      })
    ).rejects.toThrow(/INVALID_CONTENT_TYPE/);

    await expect(
      storage.uploadEvidence({
        orgId: 'org-a',
        scanId: 's1',
        findingId: 'f1',
        filename: 'huge.txt',
        content: Buffer.alloc(10 * 1024 * 1024 + 1, 65),
        contentType: 'text/plain',
      })
    ).rejects.toThrow(/INVALID_FILE_SIZE/);
  });

  it('verifies SHA-256 integrity, caps signed URL TTL <= 900s, and enforces tenant prefix', async () => {
    const payload = Buffer.from('{"finding":"ok"}', 'utf8');
    const digest = createHash('sha256').update(payload).digest('hex');

    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/object/sign/')) {
        const body = JSON.parse(String(init?.body));
        expect(body.expiresIn).toBe(900);
        return mockJsonResponse(200, { signedURL: '/object/sign/veltrix-evidence/org-a/s1/f1/e.json?token=abc' });
      }
      if (init?.method === 'GET') {
        return new Response(payload, { status: 200 });
      }
      return mockJsonResponse(200, { Key: 'uploaded' });
    });

    const storage = new SupabaseEvidenceStorage({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    const uploaded = await storage.uploadEvidence({
      orgId: 'org-a',
      scanId: 's1',
      findingId: 'f1',
      filename: 'e.json',
      content: payload,
      contentType: 'application/json',
    });
    expect(uploaded.sha256Digest).toBe(digest);

    const signed = await storage.createSignedDownloadUrl('org-a', uploaded.objectPath, 99999);
    expect(signed).toContain(`${SUPABASE_URL}/storage/v1/object/sign/`);

    await expect(
      storage.createSignedDownloadUrl('org-other', uploaded.objectPath, 60)
    ).rejects.toThrow(/FORBIDDEN_STORAGE_PATH/);

    const verified = await storage.verifyObjectIntegrity('org-a', uploaded.objectPath, digest);
    expect(verified).toEqual({ verified: true, actualDigest: digest });

    const mismatch = await storage.verifyObjectIntegrity('org-a', uploaded.objectPath, '0'.repeat(64));
    expect(mismatch.verified).toBe(false);
  });
});

describe('SupabaseReplayRegistry', () => {
  it('handles new nonce, idempotent retry, replay attack, expiry, and DB outage', async () => {
    const now = Date.now();
    const store = new Map<string, { event_id: string; org_id: string; site_id: string }>();
    let failMode = false;

    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (failMode) return mockJsonResponse(503, { message: 'down' });
      if (init?.method === 'POST') {
        const body = JSON.parse(String(init.body));
        if (store.has(body.nonce)) return mockJsonResponse(409, { message: 'exists' });
        store.set(body.nonce, {
          event_id: body.event_id,
          org_id: body.org_id,
          site_id: body.site_id,
        });
        return mockJsonResponse(201, undefined);
      }
      const match = /nonce=eq\.([^&]+)/.exec(String(input));
      const nonce = match ? decodeURIComponent(match[1]) : '';
      const row = store.get(nonce);
      return mockJsonResponse(200, row ? [row] : []);
    });

    const registry = new SupabaseReplayRegistry({
      supabaseUrl: SUPABASE_URL,
      secretKey: SECRET_KEY,
      fetcher: fetcher as unknown as typeof fetch,
    });

    const expired = await registry.consumeNonce({
      nonce: 'n-old',
      orgId: 'org-a',
      eventId: 'e-old',
      timestampEpoch: now - 30 * 60 * 1000,
      expiresAtEpoch: now - 1000,
    });
    expect(expired.reason).toBe('EVIDENCE_EXPIRED');

    const first = await registry.consumeNonce({
      nonce: 'n-1',
      orgId: 'org-a',
      eventId: 'e-1',
      siteId: 'site-1',
      timestampEpoch: now,
      expiresAtEpoch: now + 60_000,
    });
    expect(first.success).toBe(true);

    const retry = await registry.consumeNonce({
      nonce: 'n-1',
      orgId: 'org-a',
      eventId: 'e-1',
      siteId: 'site-1',
      timestampEpoch: now,
      expiresAtEpoch: now + 60_000,
    });
    expect(retry.isIdempotentRetry).toBe(true);

    const replay = await registry.consumeNonce({
      nonce: 'n-1',
      orgId: 'org-evil',
      eventId: 'e-2',
      siteId: 'site-1',
      timestampEpoch: now,
      expiresAtEpoch: now + 60_000,
    });
    expect(replay.isReplayAttack).toBe(true);

    failMode = true;
    await expect(
      registry.consumeNonce({
        nonce: 'n-2',
        orgId: 'org-a',
        eventId: 'e-2',
        timestampEpoch: now,
        expiresAtEpoch: now + 60_000,
      })
    ).rejects.toThrow(/PERSISTENT_STORAGE_UNAVAILABLE/);
  });
});

describe('BackgroundJobWorker', () => {
  it('claims, completes, retries, tracks DLQ counts, and stops gracefully', async () => {
    const jobs: BackgroundJobRecord[] = [
      {
        job_id: 'j-1',
        org_id: 'org-a',
        job_type: 'VULN_SCAN',
        payload: { scanId: 's-1' },
        status: 'QUEUED',
        attempts: 1,
        max_attempts: 3,
      },
      {
        job_id: 'j-2',
        org_id: 'org-a',
        job_type: 'EVENT_DETECTION',
        payload: {},
        status: 'QUEUED',
        attempts: 3,
        max_attempts: 3,
      },
    ];
    const completed: string[] = [];
    const failed: string[] = [];

    const worker = new BackgroundJobWorker({
      workerId: 'w-test',
      pollIntervalMs: 50,
      queue: {
        claimJob: async () => jobs.shift() || null,
        completeJob: async (jobId) => {
          completed.push(jobId);
        },
        failJob: async (jobId) => {
          failed.push(jobId);
          return 'DEAD_LETTER';
        },
      },
      handlers: {
        VULN_SCAN: async () => {},
        EVENT_DETECTION: async () => {
          throw new Error('boom');
        },
      },
    });

    expect(await worker.processNext()).toBe(true);
    expect(await worker.processNext()).toBe(true);
    expect(await worker.processNext()).toBe(false);
    await worker.stop();

    expect(completed).toEqual(['j-1']);
    expect(failed).toEqual(['j-2']);
    const health = worker.getHealth();
    expect(health.processedCount).toBe(1);
    expect(health.failedCount).toBe(1);
    expect(health.deadLetterCount).toBe(1);
  });
});

describe('Supabase Mode Wiring, Readiness, SQL Audit & Migration Converter', () => {
  const savedEnv = { ...process.env };

  beforeEach(() => {
    resetStorageForTesting();
    resetAuthProviderForTesting();
  });

  afterEach(() => {
    process.env = { ...savedEnv };
    resetStorageForTesting();
    resetAuthProviderForTesting();
  });

  it('wires STORAGE_MODE=supabase and AUTH_MODE=supabase and fails /ready when incomplete', async () => {
    const app = createApp();

    process.env.STORAGE_MODE = 'supabase';
    process.env.AUTH_MODE = 'supabase';
    delete process.env.SUPABASE_URL;
    delete process.env.SUPABASE_SECRET_KEY;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    delete process.env.SUPABASE_PUBLISHABLE_KEY;
    delete process.env.SUPABASE_ANON_KEY;
    resetStorageForTesting();
    resetAuthProviderForTesting();

    expect(() => getStorage()).toThrow(/SUPABASE_NOT_CONFIGURED/);
    expect(getAuthProvider()).toBeInstanceOf(SupabaseAuthProvider);

    const res = await request(app).get('/ready');
    expect(res.status).toBe(503);
    expect(res.body.status).toBe('not_ready');
  });

  it('SQL migrations enable RLS on every public table and forbid auth.role()/user_metadata', () => {
    const dir = resolve(process.cwd(), '..', 'supabase', 'migrations');
    const files = readdirSync(dir).filter((f) => f.endsWith('.sql')).sort();
    expect(files.length).toBeGreaterThanOrEqual(2);
    const sql = files.map((f) => readFileSync(join(dir, f), 'utf8')).join('\n\n');
    const stripped = sql.replace(/--.*$/gm, '');

    const tables = [...sql.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?public\.([a-z0-9_]+)/gi)].map(
      (m) => m[1].toLowerCase()
    );
    expect(tables.length).toBeGreaterThanOrEqual(20);
    for (const t of tables) {
      expect(sql).toMatch(new RegExp(`alter\\s+table\\s+public\\.${t}\\s+enable\\s+row\\s+level\\s+security`, 'i'));
    }
    expect(stripped).not.toMatch(/\bauth\.role\s*\(/i);
    expect(stripped).not.toMatch(/user_metadata/i);
    expect(sql).toMatch(/create\s+trigger\s+trg_audit_logs_immutable/i);
  });

  it('convertDynamoExportToSql emits idempotent SQL and rejects invalid SHA-256 digests', () => {
    const dir = mkdtempSync(join(tmpdir(), 'veltrix-mig-'));
    try {
      writeFileSync(
        join(dir, 'websites.json'),
        JSON.stringify([
          { siteId: 'site-1', orgId: 'org-1', name: 'App', primaryDomain: 'app.example.com' },
        ])
      );
      writeFileSync(
        join(dir, 'findings.json'),
        JSON.stringify([
          {
            findingId: 'f-bad',
            orgId: 'org-1',
            siteId: 'site-1',
            scanId: 's-1',
            ruleId: 'R1',
            vulnerabilityType: 'XSS',
            title: 'Bad digest',
            description: 'd',
            remediation: 'r',
            severity: 'HIGH',
            confidence: 'HIGH',
            sha256Digest: 'not-a-sha256',
          },
        ])
      );

      const { sql, stats } = convertDynamoExportToSql(dir);
      expect(sql).toContain('ON CONFLICT DO NOTHING');
      expect(sql).toContain('public.website_assets');
      expect(stats.websites).toBe(1);
      expect(stats.findings).toBe(0);
      expect(stats.errors).toHaveLength(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('SecretLoader & InternalEvidenceAuthority work in production STORAGE_MODE=supabase without AWS Secrets Manager and fail closed if keys are missing', async () => {
    process.env.NODE_ENV = 'production';
    process.env.STORAGE_MODE = 'supabase';
    process.env.SUPABASE_URL = SUPABASE_URL;
    process.env.SUPABASE_SECRET_KEY = SECRET_KEY;
    delete process.env.VELTRIX_EVIDENCE_SIGNING_KEY;
    delete process.env.VELTRIX_AUTH_CORE_SCANNER;

    const loader = new SecretLoader({ strictEnforcement: true });
    await expect(loader.loadSecrets(true)).rejects.toThrow(/VELTRIX_EVIDENCE_SIGNING_KEY/);

    process.env.VELTRIX_EVIDENCE_SIGNING_KEY = 'a'.repeat(64);
    await expect(loader.loadSecrets(true)).rejects.toThrow(/VELTRIX_AUTH_CORE_SCANNER/);

    process.env.VELTRIX_AUTH_CORE_SCANNER = 'scanner-service-token-min-32-chars-entropy';
    const loaded = await loader.loadSecrets(true);
    expect(loaded.signingKey).toBe('a'.repeat(64));
    expect(loaded.serviceCredentials['core-scanner:active-audit']).toEqual([
      'scanner-service-token-min-32-chars-entropy',
    ]);

    const authority = new InternalEvidenceAuthority({
      signingKey: loaded.signingKey,
      serviceCredentials: loaded.serviceCredentials,
      strictEnforcement: true,
    });
    expect(authority.getReplayRegistry()).toBeInstanceOf(SupabaseReplayRegistry);
  });
});
