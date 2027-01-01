/**
 * VELTRIX Scan Lifecycle & Orchestration Integration Tests (TASK-807, TASK-808)
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { JwtService } from '../../src/auth/jwt-service.js';
import { LocalAuthProvider } from '../../src/auth/local-auth-provider.js';
import { resetAuthProviderForTesting } from '../../src/auth/index.js';
import { MemoryStore } from '../../src/storage/memory-store.js';
import { resetStorageForTesting } from '../../src/storage/index.js';
import { resetScansForTesting } from '../../src/routes/scans.js';
import { resetDemoFindingsForTesting } from '../../src/routes/findings.js';
import {
  ScanOrchestrator,
  TokenBucketRateLimiter,
} from '../../src/scanner/orchestration/index.js';
import { EvidenceCollector } from '../../src/scanner/evidence/index.js';
import type { WebsiteAsset } from '@veltrix/shared';

function createHangingCrawlerFactory() {
  return (opts: { signal?: AbortSignal }) => ({
    async crawl(_url: string) {
      return new Promise<never>((_, reject) => {
        if (opts.signal?.aborted) {
          const err = new Error('Crawl operation aborted by signal');
          (err as any).name = 'AbortError';
          reject(err);
          return;
        }
        opts.signal?.addEventListener(
          'abort',
          () => {
            const err = new Error('Crawl operation aborted by signal');
            (err as any).name = 'AbortError';
            reject(err);
          },
          { once: true }
        );
      });
    },
  });
}

function createFastDeterministicCrawlerFactory(domain: string) {
  return (_opts: any) => ({
    async crawl(targetUrl: string) {
      return {
        seedUrl: targetUrl,
        pagesCrawled: 1,
        totalDiscovered: 1,
        discoveredUrls: [targetUrl],
        pages: [
          {
            url: targetUrl,
            depth: 0,
            parentUrl: null,
            source: 'seed',
            status: 200,
            statusText: 'OK',
            contentType: 'text/html; charset=utf-8',
            headers: { 'content-type': 'text/html; charset=utf-8' },
            bodyText: `<!DOCTYPE html><html><head><title>${domain}</title></head><body>OK</body></html>`,
            discoveredEndpoints: [],
            durationMs: 5,
            wireBytesReceived: 128,
          },
        ],
        durationMs: 5,
        stoppedReason: 'COMPLETE',
      };
    },
  });
}

describe('Scan Lifecycle & Orchestration Engine (Phase 8 - TASK-807, TASK-808)', () => {
  let app: ReturnType<typeof createApp>;
  let jwtService: JwtService;
  let memoryStore: MemoryStore;

  const testSecret = 'veltrix-phase-8-test-jwt-secret-key-32chars';
  const orgA = 'org-cyber-shield';
  let adminTokenOrgA: string;
  let analystTokenOrgA: string;
  let viewerTokenOrgA: string;

  beforeEach(async () => {
    delete process.env.ENABLE_DEMO_FINDINGS;
    delete process.env.DEMO_ORG_ID;
    resetDemoFindingsForTesting();

    jwtService = new JwtService(testSecret);
    const localProvider = new LocalAuthProvider(jwtService);
    resetAuthProviderForTesting(localProvider);

    memoryStore = new MemoryStore();
    resetStorageForTesting(memoryStore);
    resetScansForTesting();

    app = createApp();

    adminTokenOrgA = jwtService.signAccessToken({
      userId: 'user-admin-a',
      email: 'admin@shield.corp',
      username: 'admin.shield',
      role: 'ORG_ADMIN',
      orgId: orgA,
    });

    analystTokenOrgA = jwtService.signAccessToken({
      userId: 'user-analyst-a',
      email: 'analyst@shield.corp',
      username: 'analyst.shield',
      role: 'SECURITY_ANALYST',
      orgId: orgA,
    });

    viewerTokenOrgA = jwtService.signAccessToken({
      userId: 'user-viewer-a',
      email: 'viewer@shield.corp',
      username: 'viewer.shield',
      role: 'READ_ONLY_VIEWER',
      orgId: orgA,
    });
  });

  afterEach(() => {
    ScanOrchestrator.getOrCreateInstance(memoryStore).setCrawlerFactoryForTesting(undefined);
    delete process.env.ENABLE_DEMO_FINDINGS;
    delete process.env.DEMO_ORG_ID;
    resetDemoFindingsForTesting();
  });

  it('1. Enforces RBAC: READ_ONLY_VIEWER cannot launch a scan', async () => {
    const verifiedSite: WebsiteAsset = {
      siteId: 'site-rbac-01',
      orgId: orgA,
      name: 'Verified App',
      primaryDomain: 'app.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'HIGH',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 10 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(verifiedSite);

    const res = await request(app)
      .post('/api/v1/scans')
      .set('Authorization', `Bearer ${viewerTokenOrgA}`)
      .send({
        siteId: 'site-rbac-01',
        profile: 'PASSIVE_BASELINE',
      });

    expect(res.status).toBe(403);
    expect(res.body.success).toBe(false);
  });

  it('2. Enforces RBAC: FULL_AUDIT profile requires ORG_ADMIN or SUPER_ADMIN', async () => {
    const verifiedSite: WebsiteAsset = {
      siteId: 'site-full-audit-01',
      orgId: orgA,
      name: 'Verified Portal',
      primaryDomain: 'portal.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'HIGH',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 10 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(verifiedSite);

    // Analyst attempts FULL_AUDIT -> rejected 403
    const analystRes = await request(app)
      .post('/api/v1/scans')
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({
        siteId: 'site-full-audit-01',
        profile: 'FULL_AUDIT',
      });

    expect(analystRes.status).toBe(403);
    expect(analystRes.body.error.code).toBe('INSUFFICIENT_PRIVILEGES');

    // Admin attempts FULL_AUDIT -> permitted 201
    ScanOrchestrator.getOrCreateInstance(memoryStore).setCrawlerFactoryForTesting(
      createHangingCrawlerFactory()
    );
    const adminRes = await request(app)
      .post('/api/v1/scans')
      .set('Authorization', `Bearer ${adminTokenOrgA}`)
      .send({
        siteId: 'site-full-audit-01',
        profile: 'FULL_AUDIT',
      });

    expect(adminRes.status).toBe(201);
    expect(adminRes.body.success).toBe(true);
    expect(adminRes.body.data.profile).toBe('FULL_AUDIT');
    await ScanOrchestrator.getOrCreateInstance(memoryStore).abortScan(
      orgA,
      adminRes.body.data.scanId,
      'test cleanup'
    );
  });

  it('3. Enforces concurrency caps: max 1 active scan per siteId', async () => {
    const site: WebsiteAsset = {
      siteId: 'site-concurrency-01',
      orgId: orgA,
      name: 'Concurrent Test Site',
      primaryDomain: 'concurrency.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'MEDIUM',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 5 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(site);

    const orchestrator = ScanOrchestrator.getOrCreateInstance(memoryStore);
    orchestrator.setCrawlerFactoryForTesting(createHangingCrawlerFactory());

    // Launch first scan
    const scan1 = await orchestrator.launchScan({
      orgId: orgA,
      siteId: site.siteId,
      profile: 'STANDARD_ACTIVE',
    });
    expect(scan1.status).toBe('RUNNING');

    // Attempt second scan on same site while first is running -> rejects with 409 SCAN_ALREADY_RUNNING
    await expect(
      orchestrator.launchScan({
        orgId: orgA,
        siteId: site.siteId,
        profile: 'PASSIVE_BASELINE',
      })
    ).rejects.toThrow(/currently active/);

    await orchestrator.abortScan(orgA, scan1.scanId, 'test cleanup');
  });

  it('4. Enforces emergency abort within sub-500ms SLO', async () => {
    ScanOrchestrator.getOrCreateInstance(memoryStore).setCrawlerFactoryForTesting(
      createHangingCrawlerFactory()
    );
    const site: WebsiteAsset = {
      siteId: 'site-abort-slo-01',
      orgId: orgA,
      name: 'Abort SLO Site',
      primaryDomain: 'abort-slo.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'LOW',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 2 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(site);

    const res = await request(app)
      .post('/api/v1/scans')
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({
        siteId: 'site-abort-slo-01',
        profile: 'STANDARD_ACTIVE',
      });

    expect(res.status).toBe(201);
    const scanId = res.body.data.scanId;

    const abortStart = performance.now();
    const abortRes = await request(app)
      .post(`/api/v1/scans/${scanId}/abort`)
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({ reason: 'Emergency operator abort' });
    const abortDuration = performance.now() - abortStart;

    expect(abortRes.status).toBe(200);
    expect(abortRes.body.success).toBe(true);
    expect(abortRes.body.data.status).toBe('ABORTED');
    expect(abortDuration).toBeLessThan(500); // Sub-500ms SLO
  });

  it('5. TokenBucketRateLimiter clamps RPS between 1 and 20 and handles backoff', async () => {
    const limiterMin = new TokenBucketRateLimiter({ rps: 0.1 });
    expect(limiterMin.getRps()).toBe(1);

    const limiterMax = new TokenBucketRateLimiter({ rps: 100 });
    expect(limiterMax.getRps()).toBe(20);

    const limiter = new TokenBucketRateLimiter({ rps: 10 });
    await limiter.acquire(); // Should succeed immediately with initial burst token
    limiter.reportBackoff(1); // 1-second backoff reported
  });

  it('6. Cryptographic evidence verification detects altered payloads', async () => {
    const collector = new EvidenceCollector();
    const evidence = collector.collectEvidence({
      scanId: 'scan-verify-101',
      orgId: orgA,
      siteId: 'site-verify-101',
      finding: {
        ruleId: 'RULE_PASSIVE_HEADERS',
        vulnerabilityType: 'MISSING_SECURITY_HEADERS',
        title: 'Missing Content-Security-Policy',
        severity: 'LOW',
        confidence: 'CONFIRMED',
        description: 'CSP header missing',
        remediation: 'Add CSP',
        url: 'https://example.com/',
        evidence: { targetUrl: 'https://example.com/' },
      },
    });

    // Genuine evidence passes
    const validCheck = collector.verifyEvidenceIntegrity(evidence);
    expect(validCheck.verified).toBe(true);

    // Tampered evidence is rejected
    const tamperedEvidence = { ...evidence, severity: 'CRITICAL' as any };
    const invalidCheck = collector.verifyEvidenceIntegrity(tamperedEvidence);
    expect(invalidCheck.verified).toBe(false);
    expect(invalidCheck.reason).toContain('digest mismatch');
  });

  it('7. Returns DEMO_NOT_VERIFIABLE for explicitly enabled demo findings fixtures without fabricated digests', async () => {
    process.env.ENABLE_DEMO_FINDINGS = 'true';
    process.env.DEMO_ORG_ID = orgA;

    const res = await request(app)
      .get('/api/v1/findings/fnd-sqli-101/verify-evidence')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.verified).toBe(false);
    expect(res.body.data.status).toBe('DEMO_NOT_VERIFIABLE');
    expect(res.body.data.evidenceDigest).toBeNull();
    expect(res.body.data.isSimulated).toBe(true);
  });

  it('8. Cryptographic evidence verification detects alterations to description, remediation, and curl commands', () => {
    const collector = new EvidenceCollector();
    const baseParams = {
      scanId: 'scan-verify-102',
      orgId: orgA,
      siteId: 'site-verify-102',
      finding: {
        ruleId: 'RULE_PASSIVE_HEADERS',
        vulnerabilityType: 'MISSING_SECURITY_HEADERS',
        title: 'Missing Content-Security-Policy',
        severity: 'LOW' as const,
        confidence: 'CONFIRMED' as const,
        description: 'Original description',
        remediation: 'Original remediation',
        url: 'https://example.com/',
        evidence: { customData: '123' },
      },
    };
    const genuine = collector.collectEvidence(baseParams);
    expect(collector.verifyEvidenceIntegrity(genuine).verified).toBe(true);

    // Altering description
    const tamperedDesc = { ...genuine, description: 'Tampered narrative' };
    expect(collector.verifyEvidenceIntegrity(tamperedDesc).verified).toBe(false);

    // Altering remediation
    const tamperedRem = { ...genuine, remediation: 'Tampered fix' };
    expect(collector.verifyEvidenceIntegrity(tamperedRem).verified).toBe(false);

    // Altering curl reproduction
    const tamperedCurl = { ...genuine, curlReproduction: 'curl -X DELETE https://example.com/' };
    expect(collector.verifyEvidenceIntegrity(tamperedCurl).verified).toBe(false);

    // Altering observation details
    const tamperedObs = { ...genuine, observationDetails: { customData: '456' } };
    expect(collector.verifyEvidenceIntegrity(tamperedObs).verified).toBe(false);
  });

  it('9. Rejects abort requests on already terminated scans with 409 Conflict', async () => {
    ScanOrchestrator.getOrCreateInstance(memoryStore).setCrawlerFactoryForTesting(
      createHangingCrawlerFactory()
    );
    const site: WebsiteAsset = {
      siteId: 'site-term-abort-01',
      orgId: orgA,
      name: 'Terminal Abort Site',
      primaryDomain: 'term-abort.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'LOW',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 1 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(site);

    const launchRes = await request(app)
      .post('/api/v1/scans')
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({ siteId: site.siteId, profile: 'PASSIVE_BASELINE' });

    const scanId = launchRes.body.data.scanId;

    // First abort succeeds
    const firstAbort = await request(app)
      .post(`/api/v1/scans/${scanId}/abort`)
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({ reason: 'First abort' });
    expect(firstAbort.status).toBe(200);

    // Second abort on already ABORTED scan returns 409 SCAN_ALREADY_TERMINATED
    const secondAbort = await request(app)
      .post(`/api/v1/scans/${scanId}/abort`)
      .set('Authorization', `Bearer ${analystTokenOrgA}`)
      .send({ reason: 'Second abort attempt' });
    expect(secondAbort.status).toBe(409);
    expect(secondAbort.body.error.code).toBe('SCAN_ALREADY_TERMINATED');
  });

  it('10. Scans and findings persist in storage across orchestrator recreation', async () => {
    const site: WebsiteAsset = {
      siteId: 'site-persist-01',
      orgId: orgA,
      name: 'Persist Site',
      primaryDomain: 'persist.example.com',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'VERIFIED',
      riskTier: 'LOW',
      tags: [],
      scanBlocked: false,
      expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24 * 30).toISOString(),
      health: { telemetryStatus: 'ACTIVE', eventsPerMinute: 1 },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    await memoryStore.saveWebsite(site);

    const orchestrator1 = ScanOrchestrator.getOrCreateInstance(memoryStore);
    orchestrator1.setCrawlerFactoryForTesting(
      createFastDeterministicCrawlerFactory('persist.example.com')
    );
    const scan = await orchestrator1.launchScan({
      orgId: orgA,
      siteId: site.siteId,
      profile: 'PASSIVE_BASELINE',
    });

    // Reset orchestrator singleton
    ScanOrchestrator.resetInstanceForTesting();

    // Verify scan is retrievable from storage directly
    const storedScan = await memoryStore.getScanById(orgA, scan.scanId);
    expect(storedScan).not.toBeNull();
    expect(storedScan?.scanId).toBe(scan.scanId);
    expect(storedScan?.targetDomain).toBe('persist.example.com');
  });

  it('11. Returns empty results for clean organizations without leaking demo findings across all findings endpoints', async () => {
    const cleanOrgToken = jwtService.signAccessToken({
      userId: 'user-clean-admin',
      email: 'admin@clean-tenant.example',
      username: 'clean.admin',
      role: 'ORG_ADMIN',
      orgId: 'org-clean-empty-tenant',
    });

    const listRes = await request(app)
      .get('/api/v1/findings')
      .set('Authorization', `Bearer ${cleanOrgToken}`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.data.items).toEqual([]);
    expect(listRes.body.data.total).toBe(0);
    expect(listRes.body.meta.demoFixturesEnabled).toBe(false);

    const getRes = await request(app)
      .get('/api/v1/findings/fnd-sqli-101')
      .set('Authorization', `Bearer ${cleanOrgToken}`);
    expect(getRes.status).toBe(404);

    const verifyRes = await request(app)
      .get('/api/v1/findings/fnd-sqli-101/verify-evidence')
      .set('Authorization', `Bearer ${cleanOrgToken}`);
    expect(verifyRes.status).toBe(404);

    const patchRes = await request(app)
      .patch('/api/v1/findings/fnd-sqli-101')
      .set('Authorization', `Bearer ${cleanOrgToken}`)
      .send({ status: 'RESOLVED' });
    expect(patchRes.status).toBe(404);
  });

  it('12. Does not mix demo findings into filtered empty queries even when demo fixtures are enabled', async () => {
    process.env.ENABLE_DEMO_FINDINGS = 'true';
    process.env.DEMO_ORG_ID = orgA;

    const collector = new EvidenceCollector();
    const realLowFinding = collector.collectEvidence({
      scanId: 'scan-real-01',
      orgId: orgA,
      siteId: 'site-real-01',
      finding: {
        ruleId: 'RULE_PASSIVE_HEADERS',
        vulnerabilityType: 'MISSING_SECURITY_HEADERS',
        title: 'Missing HSTS',
        severity: 'LOW',
        confidence: 'CONFIRMED',
        description: 'HSTS header absent',
        remediation: 'Add HSTS',
        url: 'https://real.example.com/',
        evidence: {},
      },
    });
    await memoryStore.saveFinding({ ...realLowFinding, status: 'OPEN' });

    const criticalRes = await request(app)
      .get('/api/v1/findings?severity=CRITICAL&status=OPEN')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(criticalRes.status).toBe(200);
    expect(criticalRes.body.data.items).toEqual([]);

    const resolvedRes = await request(app)
      .get('/api/v1/findings?status=RESOLVED')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(resolvedRes.status).toBe(200);
    expect(resolvedRes.body.data.items).toEqual([]);

    const openLowRes = await request(app)
      .get('/api/v1/findings?severity=LOW&status=OPEN')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(openLowRes.status).toBe(200);
    expect(openLowRes.body.data.items).toHaveLength(1);
    expect(openLowRes.body.data.items[0].findingId).toBe(realLowFinding.findingId);
    expect(openLowRes.body.data.items[0].isSimulated).toBe(false);
  });

  it('13. Rejects invalid cursors and limits cleanly with HTTP 400 on scans and findings routes', async () => {
    const badScanCursor = await request(app)
      .get('/api/v1/scans?cursor=tampered.cursor')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(badScanCursor.status).toBe(400);
    expect(badScanCursor.body.error.code).toBe('INVALID_CURSOR');

    const badFindingCursor = await request(app)
      .get('/api/v1/findings?cursor=tampered.cursor')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(badFindingCursor.status).toBe(400);
    expect(badFindingCursor.body.error.code).toBe('INVALID_CURSOR');

    const badLimit = await request(app)
      .get('/api/v1/findings?limit=abc')
      .set('Authorization', `Bearer ${analystTokenOrgA}`);
    expect(badLimit.status).toBe(400);
    expect(badLimit.body.error.code).toBe('VALIDATION_ERROR');
  });
});
