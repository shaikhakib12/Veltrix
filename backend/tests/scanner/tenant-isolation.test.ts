import { describe, it, expect, beforeEach } from 'vitest';
import request from 'supertest';
import { createApp } from '../../src/app.js';
import { JwtService } from '../../src/auth/jwt-service.js';
import { LocalAuthProvider } from '../../src/auth/local-auth-provider.js';
import { resetAuthProviderForTesting } from '../../src/auth/index.js';
import { MemoryStore } from '../../src/storage/memory-store.js';
import { DynamoDBStore } from '../../src/storage/dynamodb-store.js';
import { resetStorageForTesting } from '../../src/storage/index.js';
import type { VulnerabilityScanRecord, VulnerabilityFinding, AssessmentFindingEvidence } from '../../src/storage/storage-interface.js';

describe('Tenant Isolation in GSI Queries and Storage (TASK-805 Hardening)', () => {
  describe('DynamoDBStore GSI tenant partitioning & GSI1-FindingTriage', () => {
    it('enforces ORG#orgId#SITE#siteId in GSI1-SiteScans query', async () => {
      const store = new DynamoDBStore();
      let sentInput: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentInput = command.input;
          return { Items: [], LastEvaluatedKey: undefined };
        },
      };

      await store.listScans('org-alpha', { siteId: 'site-shared-100' });

      expect(sentInput).toBeDefined();
      expect(sentInput.IndexName).toBe('GSI1-SiteScans');
      expect(sentInput.KeyConditionExpression).toBe('GSI1_PK = :gsi1Pk');
      expect(sentInput.ExpressionAttributeValues[':gsi1Pk']).toBe('ORG#org-alpha#SITE#site-shared-100');

      await store.listScans('org-beta', { siteId: 'site-shared-100' });
      expect(sentInput.ExpressionAttributeValues[':gsi1Pk']).toBe('ORG#org-beta#SITE#site-shared-100');
    });

    it('enforces ORG#orgId#SCAN#scanId in GSI2-ScanFindings query', async () => {
      const store = new DynamoDBStore();
      let sentInput: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentInput = command.input;
          return { Items: [], LastEvaluatedKey: undefined };
        },
      };

      await store.listFindings('org-alpha', { scanId: 'scan-shared-999' });

      expect(sentInput).toBeDefined();
      expect(sentInput.IndexName).toBe('GSI2-ScanFindings');
      expect(sentInput.KeyConditionExpression).toBe('GSI2_PK = :scanPk');
      expect(sentInput.ExpressionAttributeValues[':scanPk']).toBe('ORG#org-alpha#SCAN#scan-shared-999');

      await store.listFindings('org-beta', { scanId: 'scan-shared-999' });
      expect(sentInput.ExpressionAttributeValues[':scanPk']).toBe('ORG#org-beta#SCAN#scan-shared-999');
    });

    it('writes composite GSI1_SK = SEVERITY#${severity}#STATUS#${status}#${findingId} on saveFinding', async () => {
      const store = new DynamoDBStore();
      let putItem: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          putItem = command.input.Item;
          return {};
        },
      };

      const finding: AssessmentFindingEvidence = {
        findingId: 'fnd-triage-101',
        orgId: 'org-alpha',
        siteId: 'site-alpha-portal',
        scanId: 'scan-001',
        ruleId: 'XSS-001',
        vulnerabilityType: 'CROSS_SITE_SCRIPTING',
        title: 'Reflected XSS',
        description: 'Echoes query param',
        remediation: 'Encode output',
        severity: 'HIGH',
        confidence: 'CONFIRMED',
        status: 'OPEN',
        riskScore: 7.5,
        cvss: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', rationale: 'High' },
        targetUrl: 'https://portal.example.com',
        curlReproduction: 'curl ...',
        requestExcerpt: 'GET /',
        responseExcerpt: '<html>',
        observationDetails: {},
        discoveredAt: new Date().toISOString(),
        sha256Digest: 'digest-101',
      };

      await store.saveFinding(finding);

      expect(putItem).toBeDefined();
      expect(putItem.GSI1_PK).toBe('ORG#org-alpha#SITE#site-alpha-portal');
      expect(putItem.GSI1_SK).toBe('SEVERITY#HIGH#STATUS#OPEN#fnd-triage-101');
    });

    it('queries GSI1-FindingTriage with begins_with for site + severity', async () => {
      const store = new DynamoDBStore();
      let sentInput: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentInput = command.input;
          return { Items: [], LastEvaluatedKey: undefined };
        },
      };

      await store.listFindings('org-alpha', { siteId: 'site-alpha-portal', severity: 'HIGH' });

      expect(sentInput).toBeDefined();
      expect(sentInput.IndexName).toBe('GSI1-FindingTriage');
      expect(sentInput.KeyConditionExpression).toBe('GSI1_PK = :sitePk AND begins_with(GSI1_SK, :gsi1Prefix)');
      expect(sentInput.ExpressionAttributeValues[':sitePk']).toBe('ORG#org-alpha#SITE#site-alpha-portal');
      expect(sentInput.ExpressionAttributeValues[':gsi1Prefix']).toBe('SEVERITY#HIGH#');
    });

    it('queries GSI1-FindingTriage with begins_with for site + severity + status', async () => {
      const store = new DynamoDBStore();
      let sentInput: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentInput = command.input;
          return { Items: [], LastEvaluatedKey: undefined };
        },
      };

      await store.listFindings('org-alpha', {
        siteId: 'site-alpha-portal',
        severity: 'CRITICAL',
        status: 'OPEN',
      });

      expect(sentInput).toBeDefined();
      expect(sentInput.IndexName).toBe('GSI1-FindingTriage');
      expect(sentInput.KeyConditionExpression).toBe('GSI1_PK = :sitePk AND begins_with(GSI1_SK, :gsi1Prefix)');
      expect(sentInput.ExpressionAttributeValues[':sitePk']).toBe('ORG#org-alpha#SITE#site-alpha-portal');
      expect(sentInput.ExpressionAttributeValues[':gsi1Prefix']).toBe('SEVERITY#CRITICAL#STATUS#OPEN#');
    });

    it('uses FilterExpression for status-only query when severity is omitted on GSI1', async () => {
      const store = new DynamoDBStore();
      let sentInput: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentInput = command.input;
          return { Items: [], LastEvaluatedKey: undefined };
        },
      };

      await store.listFindings('org-alpha', { siteId: 'site-alpha-portal', status: 'RESOLVED' });

      expect(sentInput).toBeDefined();
      expect(sentInput.IndexName).toBe('GSI1-FindingTriage');
      expect(sentInput.KeyConditionExpression).toBe('GSI1_PK = :sitePk');
      expect(sentInput.FilterExpression).toBe('#st = :status');
      expect(sentInput.ExpressionAttributeNames['#st']).toBe('status');
      expect(sentInput.ExpressionAttributeValues[':status']).toBe('RESOLVED');
    });

    it('updates GSI1_SK derived key when status or severity is modified via updateFinding', async () => {
      const store = new DynamoDBStore();
      let savedItems: any[] = [];

      const initialFinding: AssessmentFindingEvidence = {
        findingId: 'fnd-triage-202',
        orgId: 'org-alpha',
        siteId: 'site-alpha-portal',
        scanId: 'scan-001',
        ruleId: 'XSS-001',
        vulnerabilityType: 'CROSS_SITE_SCRIPTING',
        title: 'Reflected XSS',
        description: 'Echoes query param',
        remediation: 'Encode output',
        severity: 'HIGH',
        confidence: 'CONFIRMED',
        status: 'OPEN',
        riskScore: 7.5,
        cvss: { score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', rationale: 'High' },
        targetUrl: 'https://portal.example.com',
        curlReproduction: 'curl ...',
        requestExcerpt: 'GET /',
        responseExcerpt: '<html>',
        observationDetails: {},
        discoveredAt: new Date().toISOString(),
        sha256Digest: 'digest-202',
      };

      (store as any).docClient = {
        send: async (command: any) => {
          if (command.constructor.name === 'GetCommand') {
            return { Item: initialFinding };
          }
          if (command.constructor.name === 'PutCommand') {
            savedItems.push(command.input.Item);
            return {};
          }
          return {};
        },
      };

      // 1. Status update
      await store.updateFinding('org-alpha', 'fnd-triage-202', { status: 'FALSE_POSITIVE' as any });
      expect(savedItems).toHaveLength(1);
      expect(savedItems[0].GSI1_SK).toBe('SEVERITY#HIGH#STATUS#FALSE_POSITIVE#fnd-triage-202');

      // 2. Severity update
      initialFinding.status = 'FALSE_POSITIVE' as any;
      await store.updateFinding('org-alpha', 'fnd-triage-202', { severity: 'MEDIUM' as any });
      expect(savedItems).toHaveLength(2);
      expect(savedItems[1].GSI1_SK).toBe('SEVERITY#MEDIUM#STATUS#FALSE_POSITIVE#fnd-triage-202');
    });

    it('preserves distinct GSI1_SK entries for findings with identical severity and status', async () => {
      const store = new DynamoDBStore();
      const savedItems: any[] = [];

      (store as any).docClient = {
        send: async (command: any) => {
          if (command.constructor.name === 'PutCommand') {
            savedItems.push(command.input.Item);
          }
          return {};
        },
      };

      const finding1: any = {
        findingId: 'fnd-dup-01',
        orgId: 'org-alpha',
        siteId: 'site-1',
        severity: 'HIGH',
        status: 'OPEN',
      };
      const finding2: any = {
        findingId: 'fnd-dup-02',
        orgId: 'org-alpha',
        siteId: 'site-1',
        severity: 'HIGH',
        status: 'OPEN',
      };

      await store.saveFinding(finding1);
      await store.saveFinding(finding2);

      expect(savedItems[0].GSI1_SK).toBe('SEVERITY#HIGH#STATUS#OPEN#fnd-dup-01');
      expect(savedItems[1].GSI1_SK).toBe('SEVERITY#HIGH#STATUS#OPEN#fnd-dup-02');
    });

    it('prevents caller-supplied PK/SK/GSI keys from overwriting computed keys in saveFinding and saveScan', async () => {
      const store = new DynamoDBStore();
      const savedItems: any[] = [];

      (store as any).docClient = {
        send: async (command: any) => {
          savedItems.push(command.input.Item);
          return {};
        },
      };

      const poisonedFinding: any = {
        findingId: 'fnd-guard-1',
        orgId: 'org-alpha',
        siteId: 'site-alpha',
        scanId: 'scan-alpha',
        severity: 'HIGH',
        status: 'OPEN',
        PK: 'ORG#org-evil',
        SK: 'FINDING#forged',
        GSI1_PK: 'ORG#org-evil#SITE#stolen',
        GSI1_SK: 'SEVERITY#LOW#STATUS#RESOLVED#forged',
        GSI2_PK: 'ORG#org-evil#SCAN#stolen',
        GSI2_SK: 'forged',
      };
      await store.saveFinding(poisonedFinding);

      expect(savedItems[0].PK).toBe('ORG#org-alpha');
      expect(savedItems[0].SK).toBe('FINDING#fnd-guard-1');
      expect(savedItems[0].GSI1_PK).toBe('ORG#org-alpha#SITE#site-alpha');
      expect(savedItems[0].GSI1_SK).toBe('SEVERITY#HIGH#STATUS#OPEN#fnd-guard-1');
      expect(savedItems[0].GSI2_PK).toBe('ORG#org-alpha#SCAN#scan-alpha');
      expect(savedItems[0].GSI2_SK).toBe('fnd-guard-1');

      const poisonedScan: any = {
        scanId: 'scan-guard-1',
        orgId: 'org-alpha',
        siteId: 'site-alpha',
        status: 'running',
        startedAt: '2027-01-01T00:00:00.000Z',
        PK: 'ORG#org-evil',
        SK: 'SCAN#forged',
        GSI1_PK: 'ORG#org-evil#SITE#stolen',
        GSI1_SK: '1999-01-01T00:00:00.000Z',
        GSI2_PK: 'ORG#org-evil#STATUS#COMPLETED',
        GSI2_SK: '1999-01-01T00:00:00.000Z',
      };
      await store.saveScan(poisonedScan);

      expect(savedItems[1].PK).toBe('ORG#org-alpha');
      expect(savedItems[1].SK).toBe('SCAN#scan-guard-1');
      expect(savedItems[1].GSI1_PK).toBe('ORG#org-alpha#SITE#site-alpha');
      expect(savedItems[1].GSI1_SK).toBe('2027-01-01T00:00:00.000Z');
      expect(savedItems[1].GSI2_PK).toBe('ORG#org-alpha#STATUS#RUNNING');
      expect(savedItems[1].GSI2_SK).toBe('2027-01-01T00:00:00.000Z');
      expect(savedItems[0].GSI1_SK).not.toBe(savedItems[1].GSI1_SK);
    });

    it('rejects listScans and listFindings without orgId', async () => {
      const store = new DynamoDBStore();
      (store as any).docClient = {
        send: async () => ({ Items: [] }),
      };
      await expect(store.listScans('', {})).rejects.toThrow('orgId is required');
      await expect(store.listFindings('', {})).rejects.toThrow('orgId is required');
    });
  });

  describe('MemoryStore tenant isolation', () => {
    let memoryStore: MemoryStore;

    beforeEach(() => {
      memoryStore = new MemoryStore();
    });

    it('strictly isolates scans across tenants even with identical siteIds', async () => {
      const scanA: VulnerabilityScanRecord = {
        scanId: 'scan-org-a-1',
        orgId: 'org-alpha',
        siteId: 'shared-site-id',
        targetDomain: 'alpha.example.com',
        profile: 'PASSIVE_BASELINE',
        status: 'COMPLETED',
        currentStage: 'REPORT_GENERATION',
        progressPercent: 100,
        findingsCount: 0,
        startedAt: new Date().toISOString(),
      };

      const scanB: VulnerabilityScanRecord = {
        scanId: 'scan-org-b-1',
        orgId: 'org-beta',
        siteId: 'shared-site-id',
        targetDomain: 'beta.example.com',
        profile: 'PASSIVE_BASELINE',
        status: 'COMPLETED',
        currentStage: 'REPORT_GENERATION',
        progressPercent: 100,
        findingsCount: 0,
        startedAt: new Date().toISOString(),
      };

      await memoryStore.saveScan(scanA);
      await memoryStore.saveScan(scanB);

      const alphaScans = await memoryStore.listScans('org-alpha', { siteId: 'shared-site-id' });
      expect(alphaScans.items).toHaveLength(1);
      expect(alphaScans.items[0].orgId).toBe('org-alpha');
      expect(alphaScans.items[0].scanId).toBe('scan-org-a-1');

      const betaScans = await memoryStore.listScans('org-beta', { siteId: 'shared-site-id' });
      expect(betaScans.items).toHaveLength(1);
      expect(betaScans.items[0].orgId).toBe('org-beta');
      expect(betaScans.items[0].scanId).toBe('scan-org-b-1');
    });

    it('strictly isolates findings across tenants even with identical scanIds', async () => {
      const findingA: VulnerabilityFinding = {
        findingId: 'finding-alpha-1',
        orgId: 'org-alpha',
        siteId: 'site-a',
        scanId: 'shared-scan-id',
        ruleId: 'SEC-001',
        category: 'XSS',
        name: 'Reflected XSS',
        severity: 'MEDIUM',
        confidence: 'CONFIRMED',
        status: 'UNCONFIRMED',
        targetUrl: 'https://alpha.example.com/search',
        discoveredAt: new Date().toISOString(),
        evidenceDigest: 'digest-alpha',
      };

      const findingB: VulnerabilityFinding = {
        findingId: 'finding-beta-1',
        orgId: 'org-beta',
        siteId: 'site-b',
        scanId: 'shared-scan-id',
        ruleId: 'SEC-001',
        category: 'XSS',
        name: 'Reflected XSS',
        severity: 'MEDIUM',
        confidence: 'CONFIRMED',
        status: 'UNCONFIRMED',
        targetUrl: 'https://beta.example.com/search',
        discoveredAt: new Date().toISOString(),
        evidenceDigest: 'digest-beta',
      };

      await memoryStore.saveFinding(findingA);
      await memoryStore.saveFinding(findingB);

      const alphaFindings = await memoryStore.listFindings('org-alpha', { scanId: 'shared-scan-id' });
      expect(alphaFindings.items).toHaveLength(1);
      expect(alphaFindings.items[0].orgId).toBe('org-alpha');
      expect(alphaFindings.items[0].findingId).toBe('finding-alpha-1');

      const betaFindings = await memoryStore.listFindings('org-beta', { scanId: 'shared-scan-id' });
      expect(betaFindings.items).toHaveLength(1);
      expect(betaFindings.items[0].orgId).toBe('org-beta');
      expect(betaFindings.items[0].findingId).toBe('finding-beta-1');
    });
  });

  describe('REST API tenant isolation enforcement', () => {
    let app: ReturnType<typeof createApp>;
    let memoryStore: MemoryStore;
    let jwtService: JwtService;
    let tokenOrgA: string;
    let tokenOrgB: string;

    beforeEach(async () => {
      jwtService = new JwtService('tenant-isolation-test-jwt-secret-32ch');
      const localProvider = new LocalAuthProvider(jwtService);
      resetAuthProviderForTesting(localProvider);

      memoryStore = new MemoryStore();
      resetStorageForTesting(memoryStore);

      app = createApp();

      tokenOrgA = jwtService.signAccessToken({
        userId: 'user-a',
        email: 'user@org-a.com',
        username: 'user.a',
        role: 'SECURITY_ANALYST',
        orgId: 'org-alpha',
      });

      tokenOrgB = jwtService.signAccessToken({
        userId: 'user-b',
        email: 'user@org-b.com',
        username: 'user.b',
        role: 'SECURITY_ANALYST',
        orgId: 'org-beta',
      });

      // Populate Org Beta scan and finding
      await memoryStore.saveScan({
        scanId: 'scan-beta-secret',
        orgId: 'org-beta',
        siteId: 'site-beta-target',
        targetDomain: 'beta-target.example.com',
        profile: 'STANDARD_ACTIVE',
        status: 'RUNNING',
        currentStage: 'ACTIVE_PROBING',
        progressPercent: 50,
        findingsCount: 1,
        startedAt: new Date().toISOString(),
      });

      await memoryStore.saveFinding({
        findingId: 'finding-beta-secret',
        orgId: 'org-beta',
        siteId: 'site-beta-target',
        scanId: 'scan-beta-secret',
        ruleId: 'XSS-001',
        title: 'Sensitive Beta Vulnerability',
        vulnerabilityType: 'CROSS_SITE_SCRIPTING',
        category: 'XSS',
        name: 'Sensitive Beta Vulnerability',
        severity: 'HIGH',
        confidence: 'CONFIRMED',
        status: 'UNCONFIRMED',
        targetUrl: 'https://beta-target.example.com/admin',
        discoveredAt: new Date().toISOString(),
        evidenceDigest: 'secret-digest-beta',
        updatedAt: '2026-01-01T00:00:00.000Z',
        sha256Digest: 'secret-digest-beta',
        cvss: {
          score: 7.5,
          vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          rationale: 'High severity vulnerability',
        },
      } as any);
    });

    it('prevents Org A from reading Org B scans via query filter', async () => {
      const res = await request(app)
        .get('/api/v1/scans?siteId=site-beta-target')
        .set('Authorization', `Bearer ${tokenOrgA}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.items).toHaveLength(0);
    });

    it('prevents Org A from reading Org B findings via scanId query filter', async () => {
      const res = await request(app)
        .get('/api/v1/findings?scanId=scan-beta-secret')
        .set('Authorization', `Bearer ${tokenOrgA}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.items).toHaveLength(0);
    });

    it('prevents Org A from aborting Org B scan', async () => {
      const res = await request(app)
        .post('/api/v1/scans/scan-beta-secret/abort')
        .set('Authorization', `Bearer ${tokenOrgA}`);

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('SCAN_NOT_FOUND');
    });

    it('returns the triage version and editor and rejects a stale second save', async () => {
      const auth = 'Bearer ' + tokenOrgB;
      const url = '/api/v1/findings/finding-beta-secret';
      const list = await request(app).get('/api/v1/findings').set('Authorization', auth).expect(200);
      const expectedUpdatedAt = list.body.data.items[0].updatedAt;
      expect(expectedUpdatedAt).toBe('2026-01-01T00:00:00.000Z');
      const saved = await request(app).patch(url).set('Authorization', auth)
        .send({ status: 'RESOLVED', expectedUpdatedAt }).expect(200);
      expect(saved.body.data.updatedBy).toBe('user-b');
      expect(saved.body.data.updatedAt).toEqual(expect.any(String));
      expect(saved.body.data.updatedAt).not.toBe(expectedUpdatedAt);
      const stale = await request(app).patch(url).set('Authorization', auth)
        .send({ status: 'OPEN', expectedUpdatedAt }).expect(409);
      expect(stale.body.error.code).toBe('CONCURRENT_UPDATE_CONFLICT');
      const latest = await request(app).get(url).set('Authorization', auth).expect(200);
      expect(latest.body.data).toMatchObject({
        status: 'RESOLVED', updatedAt: saved.body.data.updatedAt, updatedBy: 'user-b',
      });
    });

    it('allows Org B to read their own scans and findings', async () => {
      const scansRes = await request(app)
        .get('/api/v1/scans?siteId=site-beta-target')
        .set('Authorization', `Bearer ${tokenOrgB}`);

      expect(scansRes.status).toBe(200);
      expect(scansRes.body.data.items).toHaveLength(1);
      expect(scansRes.body.data.items[0].scanId).toBe('scan-beta-secret');

      const findingsRes = await request(app)
        .get('/api/v1/findings?scanId=scan-beta-secret')
        .set('Authorization', `Bearer ${tokenOrgB}`);

      expect(findingsRes.status).toBe(200);
      expect(findingsRes.body.data.items).toHaveLength(1);
      expect(findingsRes.body.data.items[0].findingId).toBe('finding-beta-secret');
    });
  });
});
