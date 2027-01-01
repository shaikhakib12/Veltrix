import { describe, it, expect, beforeEach } from 'vitest';
import { MemoryStore } from '../../src/storage/memory-store.js';
import { DynamoDBStore } from '../../src/storage/dynamodb-store.js';
import type { VulnerabilityScanRecord, VulnerabilityFinding } from '../../src/storage/storage-interface.js';

describe('Storage Cursor Pagination & Loop Filtering (TASK-805 Hardening)', () => {
  describe('MemoryStore pagination and cursor integrity', () => {
    let memoryStore: MemoryStore;
    const orgId = 'org-pagi-test';

    beforeEach(async () => {
      memoryStore = new MemoryStore();

      // Populate 5 scans: scan-005 is most recent, scan-001 is oldest
      for (let i = 1; i <= 5; i++) {
        const scan: VulnerabilityScanRecord = {
          scanId: `scan-${String(i).padStart(3, '0')}`,
          orgId,
          siteId: 'site-pagi-01',
          targetDomain: 'target.example.com',
          profile: 'PASSIVE_BASELINE',
          status: i % 2 === 0 ? 'COMPLETED' : 'RUNNING',
          currentStage: 'SCANNING',
          progressPercent: i * 20,
          findingsCount: i,
          startedAt: new Date(Date.now() - (6 - i) * 60000).toISOString(),
        };
        await memoryStore.saveScan(scan);
      }
    });

    it('paginates forward through all items in descending chronological order with limit and valid cursors', async () => {
      const page1 = await memoryStore.listScans(orgId, { limit: 2 });
      expect(page1.items).toHaveLength(2);
      expect(page1.items[0].scanId).toBe('scan-005');
      expect(page1.items[1].scanId).toBe('scan-004');
      expect(page1.nextCursor).toBeDefined();

      const page2 = await memoryStore.listScans(orgId, { limit: 2, cursor: page1.nextCursor });
      expect(page2.items).toHaveLength(2);
      expect(page2.items[0].scanId).toBe('scan-003');
      expect(page2.items[1].scanId).toBe('scan-002');
      expect(page2.nextCursor).toBeDefined();

      const page3 = await memoryStore.listScans(orgId, { limit: 2, cursor: page2.nextCursor });
      expect(page3.items).toHaveLength(1);
      expect(page3.items[0].scanId).toBe('scan-001');
      expect(page3.nextCursor).toBeUndefined();
    });

    it('filters by status across pagination pages without premature exhaustion', async () => {
      // scans 5, 3, 1 are RUNNING; scans 4, 2 are COMPLETED
      const runningPage1 = await memoryStore.listScans(orgId, { status: 'RUNNING', limit: 2 });
      expect(runningPage1.items).toHaveLength(2);
      expect(runningPage1.items[0].scanId).toBe('scan-005');
      expect(runningPage1.items[1].scanId).toBe('scan-003');
      expect(runningPage1.nextCursor).toBeDefined();

      const runningPage2 = await memoryStore.listScans(orgId, {
        status: 'RUNNING',
        limit: 2,
        cursor: runningPage1.nextCursor,
      });
      expect(runningPage2.items).toHaveLength(1);
      expect(runningPage2.items[0].scanId).toBe('scan-001');
      expect(runningPage2.nextCursor).toBeUndefined();
    });

    it('rejects tampered or forged cursor strings', async () => {
      await expect(
        memoryStore.listScans(orgId, { cursor: 'not-a-valid-cursor' })
      ).rejects.toThrow();

      const validPage = await memoryStore.listScans(orgId, { limit: 2 });
      const [payload, sig] = validPage.nextCursor!.split('.');
      const tamperedPayload = Buffer.from('{"offset":999}').toString('base64url');
      const tamperedCursor = `${tamperedPayload}.${sig}`;

      await expect(
        memoryStore.listScans(orgId, { cursor: tamperedCursor })
      ).rejects.toThrow();
    });

    it('rejects using a cursor signed for a different tenant', async () => {
      const pageAlpha = await memoryStore.listScans(orgId, { limit: 2 });
      expect(pageAlpha.nextCursor).toBeDefined();

      // Org Beta attempts to replay Org Alpha's cursor
      await expect(
        memoryStore.listScans('org-beta', { cursor: pageAlpha.nextCursor })
      ).rejects.toThrow();
    });

    it('paginates findings with limit and cursor', async () => {
      for (let i = 1; i <= 3; i++) {
        const finding: VulnerabilityFinding = {
          findingId: `finding-${i}`,
          orgId,
          siteId: 'site-pagi-01',
          scanId: 'scan-001',
          ruleId: 'SEC-001',
          category: 'XSS',
          name: 'Reflected XSS',
          severity: 'HIGH',
          confidence: 'CONFIRMED',
          status: 'UNCONFIRMED',
          targetUrl: 'https://target.example.com',
          discoveredAt: new Date(Date.now() - (4 - i) * 60000).toISOString(),
          evidenceDigest: `digest-${i}`,
        };
        await memoryStore.saveFinding(finding);
      }

      const p1 = await memoryStore.listFindings(orgId, { limit: 2 });
      expect(p1.items).toHaveLength(2);
      expect(p1.nextCursor).toBeDefined();

      const p2 = await memoryStore.listFindings(orgId, { limit: 2, cursor: p1.nextCursor });
      expect(p2.items).toHaveLength(1);
      expect(p2.nextCursor).toBeUndefined();
    });
  });

  describe('DynamoDBStore pagination, signing & loop filtering', () => {
    it('generates signed cursor from LastEvaluatedKey and unpacks ExclusiveStartKey', async () => {
      const store = new DynamoDBStore();
      const orgId = 'org-dynamo-pagi';

      const mockItems = [
        {
          scanId: 'scan-dyn-1',
          orgId,
          siteId: 'site-1',
          targetDomain: 'dyn.example.com',
          profile: 'PASSIVE_BASELINE',
          status: 'COMPLETED',
          currentStage: 'REPORT_GENERATION',
          progressPercent: 100,
          findingsCount: 0,
          startedAt: new Date().toISOString(),
        },
      ];

      const dummyLastKey = { PK: 'SCAN#dyn-1', SK: 'METADATA' };
      let sentStartKey: any = null;

      (store as any).docClient = {
        send: async (command: any) => {
          sentStartKey = command.input.ExclusiveStartKey;
          return {
            Items: mockItems,
            LastEvaluatedKey: sentStartKey ? undefined : dummyLastKey,
          };
        },
      };

      const page1 = await store.listScans(orgId, { limit: 1 });
      expect(page1.items).toHaveLength(1);
      expect(page1.nextCursor).toBeDefined();
      expect(sentStartKey).toBeUndefined();

      // Next page passes cursor
      const page2 = await store.listScans(orgId, { limit: 1, cursor: page1.nextCursor });
      expect(page2.items).toHaveLength(1);
      expect(page2.nextCursor).toBeUndefined();
      expect(sentStartKey).toEqual(dummyLastKey);
    });

    it('rejects tampered DynamoDB cursor signatures', async () => {
      const store = new DynamoDBStore();
      (store as any).docClient = {
        send: async () => ({ Items: [] }),
      };

      await expect(
        store.listScans('org-test', { cursor: 'malicious.signature' })
      ).rejects.toThrow();
    });

    it('performs iterative loop querying until requested limit is satisfied', async () => {
      const store = new DynamoDBStore();
      const orgId = 'org-loop-test';

      let callCount = 0;
      (store as any).docClient = {
        send: async () => {
          callCount++;
          if (callCount === 1) {
            // First batch returns 1 item + LastEvaluatedKey
            return {
              Items: [
                {
                  scanId: 'scan-batch-1',
                  orgId,
                  siteId: 'site-1',
                  targetDomain: 'target.example.com',
                  profile: 'PASSIVE_BASELINE',
                  status: 'COMPLETED',
                  currentStage: 'REPORT_GENERATION',
                  progressPercent: 100,
                  findingsCount: 0,
                  startedAt: new Date().toISOString(),
                },
              ],
              LastEvaluatedKey: { PK: 'SCAN#batch-1', SK: 'METADATA' },
            };
          } else {
            // Second batch returns second item satisfying limit: 2
            return {
              Items: [
                {
                  scanId: 'scan-batch-2',
                  orgId,
                  siteId: 'site-1',
                  targetDomain: 'target.example.com',
                  profile: 'PASSIVE_BASELINE',
                  status: 'COMPLETED',
                  currentStage: 'REPORT_GENERATION',
                  progressPercent: 100,
                  findingsCount: 0,
                  startedAt: new Date().toISOString(),
                },
              ],
              LastEvaluatedKey: undefined,
            };
          }
        },
      };

      const result = await store.listScans(orgId, { limit: 2 });
      expect(result.items).toHaveLength(2);
      expect(callCount).toBe(2);
      expect(result.nextCursor).toBeUndefined();
    });

    it('paginates GSI1-FindingTriage queries across filtered results with signed cursor', async () => {
      const store = new DynamoDBStore();
      const orgId = 'org-triage-pagi';
      const siteId = 'site-triage-01';

      const mockFindingPage1 = [
        {
          findingId: 'fnd-dyn-1',
          orgId,
          siteId,
          scanId: 'scan-01',
          ruleId: 'SEC-01',
          severity: 'HIGH',
          status: 'OPEN',
          title: 'Finding 1',
          vulnerabilityType: 'XSS',
          discoveredAt: new Date().toISOString(),
        },
      ];

      const mockFindingPage2 = [
        {
          findingId: 'fnd-dyn-2',
          orgId,
          siteId,
          scanId: 'scan-01',
          ruleId: 'SEC-02',
          severity: 'HIGH',
          status: 'OPEN',
          title: 'Finding 2',
          vulnerabilityType: 'SQLI',
          discoveredAt: new Date().toISOString(),
        },
      ];

      const lastKeyPage1 = {
        PK: `ORG#${orgId}`,
        SK: 'FINDING#fnd-dyn-1',
        GSI1_PK: `ORG#${orgId}#SITE#${siteId}`,
        GSI1_SK: 'SEVERITY#HIGH#STATUS#OPEN#fnd-dyn-1',
      };

      let sentCommand: any = null;
      let queryCount = 0;

      (store as any).docClient = {
        send: async (command: any) => {
          sentCommand = command.input;
          queryCount++;
          if (queryCount === 1) {
            return {
              Items: mockFindingPage1,
              LastEvaluatedKey: lastKeyPage1,
            };
          } else {
            return {
              Items: mockFindingPage2,
              LastEvaluatedKey: undefined,
            };
          }
        },
      };

      // Page 1
      const page1 = await store.listFindings(orgId, { siteId, severity: 'HIGH', limit: 1 });
      expect(page1.items).toHaveLength(1);
      expect(page1.items[0].findingId).toBe('fnd-dyn-1');
      expect(page1.nextCursor).toBeDefined();
      expect(sentCommand.IndexName).toBe('GSI1-FindingTriage');
      expect(sentCommand.KeyConditionExpression).toBe('GSI1_PK = :sitePk AND begins_with(GSI1_SK, :gsi1Prefix)');
      expect(sentCommand.ExpressionAttributeValues[':gsi1Prefix']).toBe('SEVERITY#HIGH#');
      expect(sentCommand.ExclusiveStartKey).toBeUndefined();

      // Page 2
      const page2 = await store.listFindings(orgId, {
        siteId,
        severity: 'HIGH',
        limit: 1,
        cursor: page1.nextCursor,
      });
      expect(page2.items).toHaveLength(1);
      expect(page2.items[0].findingId).toBe('fnd-dyn-2');
      expect(page2.nextCursor).toBeUndefined();
      expect(sentCommand.ExclusiveStartKey).toEqual(lastKeyPage1);
    });

    it('never skips or duplicates findings when a filtered batch fills limit partway through', async () => {
      const store = new DynamoDBStore();
      const orgId = 'org-no-skip-findings';
      const siteId = 'site-noskip-01';

      // Simulated DynamoDB table items ordered by GSI1_SK
      const tableItems = Array.from({ length: 7 }, (_, idx) => {
        const id = `fnd-ns-${String(idx + 1).padStart(2, '0')}`;
        // Items 1, 3, 4, 5, 7 match status=OPEN; items 2, 6 are RESOLVED
        const status = idx === 1 || idx === 5 ? 'RESOLVED' : 'OPEN';
        return {
          PK: `ORG#${orgId}`,
          SK: `FINDING#${id}`,
          GSI1_PK: `ORG#${orgId}#SITE#${siteId}`,
          GSI1_SK: `SEVERITY#HIGH#STATUS#${status}#${id}`,
          findingId: id,
          orgId,
          siteId,
          scanId: 'scan-noskip',
          ruleId: 'SEC-01',
          severity: 'HIGH',
          confidence: 'CONFIRMED',
          status,
          title: `Finding ${idx + 1}`,
          vulnerabilityType: 'XSS',
          discoveredAt: new Date(Date.now() - idx * 1000).toISOString(),
        };
      });

      // Simulated DynamoDB returning 3 evaluated items per page (server-side FilterExpression applied)
      const evalPageSize = 3;
      (store as any).docClient = {
        send: async (command: any) => {
          const input = command.input;
          let startIdx = 0;
          if (input.ExclusiveStartKey) {
            const matchIdx = tableItems.findIndex(
              (it) =>
                it.PK === input.ExclusiveStartKey.PK &&
                it.SK === input.ExclusiveStartKey.SK
            );
            startIdx = matchIdx >= 0 ? matchIdx + 1 : tableItems.length;
          }
          const slice = tableItems.slice(startIdx, startIdx + evalPageSize);
          const hasMore = startIdx + evalPageSize < tableItems.length;
          const lastSliceItem = slice[slice.length - 1];
          const filtered = input.FilterExpression
            ? slice.filter((it) => it.status === input.ExpressionAttributeValues[':status'])
            : slice;
          return {
            Items: filtered,
            LastEvaluatedKey: hasMore && lastSliceItem
              ? {
                  PK: lastSliceItem.PK,
                  SK: lastSliceItem.SK,
                  GSI1_PK: lastSliceItem.GSI1_PK,
                  GSI1_SK: lastSliceItem.GSI1_SK,
                }
              : undefined,
          };
        },
      };

      const collected: string[] = [];
      let cursor: string | undefined;
      for (let hop = 0; hop < 10; hop++) {
        const page = await store.listFindings(orgId, {
          siteId,
          status: 'OPEN',
          limit: 2,
          cursor,
        });
        collected.push(...page.items.map((f) => f.findingId));
        cursor = page.nextCursor;
        if (!cursor) break;
      }

      // Every matching OPEN item must appear EXACTLY once: 1, 3, 4, 5, 7
      expect(collected).toEqual([
        'fnd-ns-01',
        'fnd-ns-03',
        'fnd-ns-04',
        'fnd-ns-05',
        'fnd-ns-07',
      ]);
      expect(new Set(collected).size).toBe(5);
    });

    it('never skips or duplicates scans when a filtered batch fills limit partway through', async () => {
      const store = new DynamoDBStore();
      const orgId = 'org-no-skip-scans';
      const siteId = 'site-noskip-scans';

      const tableItems = Array.from({ length: 6 }, (_, idx) => {
        const id = `scan-ns-${String(idx + 1).padStart(2, '0')}`;
        const status = idx === 2 ? 'FAILED' : 'COMPLETED';
        return {
          PK: `ORG#${orgId}`,
          SK: `SCAN#${id}`,
          GSI1_PK: `ORG#${orgId}#SITE#${siteId}`,
          GSI1_SK: new Date(Date.now() - idx * 60000).toISOString(),
          scanId: id,
          orgId,
          siteId,
          targetDomain: 'noskip.example.com',
          profile: 'PASSIVE_BASELINE',
          status,
          currentStage: 'REPORT_GENERATION',
          progressPercent: 100,
          findingsCount: idx,
          startedAt: new Date(Date.now() - idx * 60000).toISOString(),
        };
      });

      const evalPageSize = 3;
      (store as any).docClient = {
        send: async (command: any) => {
          const input = command.input;
          let startIdx = 0;
          if (input.ExclusiveStartKey) {
            const matchIdx = tableItems.findIndex(
              (it) =>
                it.PK === input.ExclusiveStartKey.PK &&
                it.SK === input.ExclusiveStartKey.SK
            );
            startIdx = matchIdx >= 0 ? matchIdx + 1 : tableItems.length;
          }
          const slice = tableItems.slice(startIdx, startIdx + evalPageSize);
          const hasMore = startIdx + evalPageSize < tableItems.length;
          const lastSliceItem = slice[slice.length - 1];
          const filtered = input.FilterExpression
            ? slice.filter((it) => it.status === input.ExpressionAttributeValues[':status'])
            : slice;
          return {
            Items: filtered,
            LastEvaluatedKey: hasMore && lastSliceItem
              ? {
                  PK: lastSliceItem.PK,
                  SK: lastSliceItem.SK,
                  GSI1_PK: lastSliceItem.GSI1_PK,
                  GSI1_SK: lastSliceItem.GSI1_SK,
                }
              : undefined,
          };
        },
      };

      const collected: string[] = [];
      let cursor: string | undefined;
      for (let hop = 0; hop < 10; hop++) {
        const page = await store.listScans(orgId, {
          siteId,
          status: 'COMPLETED',
          limit: 2,
          cursor,
        });
        collected.push(...page.items.map((s) => s.scanId));
        cursor = page.nextCursor;
        if (!cursor) break;
      }

      // Every COMPLETED scan (1, 2, 4, 5, 6) must appear EXACTLY once
      expect(collected).toEqual([
        'scan-ns-01',
        'scan-ns-02',
        'scan-ns-04',
        'scan-ns-05',
        'scan-ns-06',
      ]);
      expect(new Set(collected).size).toBe(5);
    });
  });
});
