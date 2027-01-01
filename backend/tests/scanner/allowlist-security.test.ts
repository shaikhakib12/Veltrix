import { describe, it, expect, beforeEach } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { JwtService } from '../../src/auth/jwt-service.js';
import { LocalAuthProvider } from '../../src/auth/local-auth-provider.js';
import { resetAuthProviderForTesting } from '../../src/auth/index.js';
import { MemoryStore } from '../../src/storage/memory-store.js';
import { resetStorageForTesting } from '../../src/storage/index.js';
import { ActiveSafetyGate } from '../../src/scanner/analyzers/active-safety-gate.js';
import { createTestScanContext } from './helpers/test-context-helper.js';

describe('Active Probe Endpoint Allowlist Security (TASK-805 Hardening)', () => {
  describe('Boundary path-segment prefix matching', () => {
    it('accurately matches exact prefix and subpaths with path-segment boundary', async () => {
      const gate = new ActiveSafetyGate({
        enabled: true,
        allowedEndpointPrefixes: ['/api/public'],
      });
      const ctx = await createTestScanContext({ primaryDomain: 'example.com' });

      // Exact match
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public', ctx, 'GET');
      }).not.toThrow();

      // Trailing slash
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public/', ctx, 'GET');
      }).not.toThrow();

      // Sub-path segment
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public/items', ctx, 'GET');
      }).not.toThrow();

      // With query string
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public?sort=asc', ctx, 'GET');
      }).not.toThrow();
    });

    it('rejects lookalike routes that do not respect path-segment boundaries', async () => {
      const gate = new ActiveSafetyGate({
        enabled: true,
        allowedEndpointPrefixes: ['/api/public'],
      });
      const ctx = await createTestScanContext({ primaryDomain: 'example.com' });

      // /api/publicity does NOT share a segment boundary with /api/public
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/publicity', ctx, 'GET');
      }).toThrowError(/not permitted by server-controlled active probe endpoint allowlist/i);

      // /api/public-danger does NOT share a segment boundary
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public-danger', ctx, 'GET');
      }).toThrowError(/not permitted by server-controlled active probe endpoint allowlist/i);

      // /api/public_keys does NOT share a segment boundary
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public_keys', ctx, 'GET');
      }).toThrowError(/not permitted by server-controlled active probe endpoint allowlist/i);
    });

    it('trailing slash prefix matches sub-paths but not bare prefix', async () => {
      const gate = new ActiveSafetyGate({
        enabled: true,
        allowedEndpointPrefixes: ['/admin/'],
      });
      const ctx = await createTestScanContext({ primaryDomain: 'example.com' });

      // Sub-paths permitted
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/admin/dashboard', ctx, 'GET');
      }).not.toThrow();

      // Clean prefix normalization permits /admin as well
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/admin', ctx, 'GET');
      }).not.toThrow();

      // Lookalike blocked
      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/admin-bypass', ctx, 'GET');
      }).toThrowError(/not permitted by server-controlled active probe endpoint allowlist/i);
    });

    it('strictly denies all active probes when allowlist is explicitly empty', async () => {
      const gate = new ActiveSafetyGate({
        enabled: true,
        allowedEndpointPrefixes: [],
      });
      const ctx = await createTestScanContext({ primaryDomain: 'example.com' });

      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/api/public', ctx, 'GET');
      }).toThrowError(/explicitly empty \(denies all endpoints\)/i);

      expect(() => {
        gate.checkAndAcquireProbeSlot('https://example.com/', ctx, 'GET');
      }).toThrowError(/explicitly empty \(denies all endpoints\)/i);
    });
  });

  describe('Website Asset configuration API for approvedEndpointPrefixes', () => {
    let app: ReturnType<typeof createApp>;
    let memoryStore: MemoryStore;
    let jwtService: JwtService;
    let adminToken: string;
    let analystToken: string;
    const orgId = 'org-website-config-test';

    beforeEach(() => {
      jwtService = new JwtService('allowlist-security-test-jwt-secret-32ch');
      const localProvider = new LocalAuthProvider(jwtService);
      resetAuthProviderForTesting(localProvider);

      memoryStore = new MemoryStore();
      resetStorageForTesting(memoryStore);

      app = createApp();

      adminToken = jwtService.signAccessToken({
        userId: 'admin-1',
        email: 'admin@corp.test',
        username: 'admin',
        role: 'ORG_ADMIN',
        orgId,
      });

      analystToken = jwtService.signAccessToken({
        userId: 'analyst-1',
        email: 'analyst@corp.test',
        username: 'analyst',
        role: 'SECURITY_ANALYST',
        orgId,
      });
    });

    it('creates website asset with approvedEndpointPrefixes and persists properly', async () => {
      const res = await request(app)
        .post('/api/v1/websites')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          name: 'Public API Portal',
          primaryDomain: 'api-portal.example.com',
          approvedSubdomains: ['v1.api-portal.example.com'],
          environment: 'PRODUCTION',
          riskTier: 'HIGH',
          approvedEndpointPrefixes: ['/api/public', '/search'],
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.site.approvedEndpointPrefixes).toEqual(['/api/public', '/search']);

      // Verify persisted in storage
      const site = await memoryStore.getWebsiteById(orgId, res.body.site.siteId);
      expect(site).toBeDefined();
      expect(site!.approvedEndpointPrefixes).toEqual(['/api/public', '/search']);
    });

    it('updates approvedEndpointPrefixes on an existing website asset', async () => {
      const createRes = await request(app)
        .post('/api/v1/websites')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          name: 'Updatable API',
          primaryDomain: 'updatable.example.com',
          environment: 'STAGING',
          riskTier: 'LOW',
          approvedEndpointPrefixes: ['/api/v1'],
        });

      const siteId = createRes.body.site.siteId;

      const updateRes = await request(app)
        .patch(`/api/v1/websites/${siteId}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          approvedEndpointPrefixes: ['/api/v1', '/api/v2', '/healthz'],
        });

      expect(updateRes.status).toBe(200);
      expect(updateRes.body.success).toBe(true);
      expect(updateRes.body.site.approvedEndpointPrefixes).toEqual(['/api/v1', '/api/v2', '/healthz']);

      const site = await memoryStore.getWebsiteById(orgId, siteId);
      expect(site!.approvedEndpointPrefixes).toEqual(['/api/v1', '/api/v2', '/healthz']);
    });

    it('denies website creation to non-admin roles', async () => {
      const res = await request(app)
        .post('/api/v1/websites')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({
          name: 'Unauthorized Portal',
          primaryDomain: 'unauth.example.com',
          environment: 'PRODUCTION',
          riskTier: 'HIGH',
          approvedEndpointPrefixes: ['/'],
        });

      expect(res.status).toBe(403);
    });
  });
});
