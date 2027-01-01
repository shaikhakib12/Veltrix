import { describe, it, expect, vi } from 'vitest';
import express from 'express';
import request from 'supertest';
import { VeltrixClient, veltrixMiddleware, RingBuffer, DataSanitizer } from '../src/index.js';

describe('Veltrix Node.js SDK & Express Middleware (TASK-604)', () => {
  it('rejects invalid capacities and retry counts before enqueueing', () => {
    expect(() => new RingBuffer(0)).toThrow(RangeError);
    expect(() => new RingBuffer(-1)).toThrow(RangeError);
    expect(() => new RingBuffer(1, NaN)).toThrow(RangeError);
    expect(() => new VeltrixClient({ apiKey: 'test', orgId: 'demo', maxRetries: -1 })).toThrow(RangeError);
  });

  it('respects manual flush mode and uses the local API port by default', async () => {
    vi.useFakeTimers();
    try {
      const fetcher = vi.fn(async () => new Response(null, { status: 202 }));
      const client = new VeltrixClient({ apiKey: 'test', orgId: 'demo', bufferFlushIntervalMs: 0, fetcher });
      client.recordAuthEvent({}, { success: true });
      await vi.advanceTimersByTimeAsync(5000);
      expect(fetcher).not.toHaveBeenCalled();
      await client.close();
      expect(fetcher).toHaveBeenCalledWith('http://localhost:4000/api/v1/events', expect.any(Object));
    } finally {
      vi.useRealTimers();
    }
  });

  describe('1. RingBuffer Bounded Capacity & Drop-Oldest Policy', () => {
    it('enforces maximum item limit and drops oldest item upon overflow', () => {
      const buffer = new RingBuffer(3, 1024 * 1024);

      const event1 = {
        eventId: '00000000-0000-0000-0000-000000000001',
        orgId: 'org-test',
        timestamp: new Date().toISOString(),
        eventType: 'web.request.normal',
        severity: 'LOW' as const,
        category: 'NETWORK' as const,
        sourceIp: '1.1.1.1',
        sourceSystem: 'test',
      };
      const event2 = { ...event1, eventId: '00000000-0000-0000-0000-000000000002' };
      const event3 = { ...event1, eventId: '00000000-0000-0000-0000-000000000003' };
      const event4 = { ...event1, eventId: '00000000-0000-0000-0000-000000000004' };

      expect(buffer.push(event1)).toBe(true);
      expect(buffer.push(event2)).toBe(true);
      expect(buffer.push(event3)).toBe(true);
      expect(buffer.size()).toBe(3);
      expect(buffer.getDroppedCount()).toBe(0);

      // Pushing 4th item triggers drop-oldest policy
      expect(buffer.push(event4)).toBe(true);
      expect(buffer.size()).toBe(3);
      expect(buffer.getDroppedCount()).toBe(1);

      // Verify that event1 was dropped and event2, event3, event4 remain
      const drained = buffer.drain(10);
      expect(drained.length).toBe(3);
      expect(drained[0]!.eventId).toBe('00000000-0000-0000-0000-000000000002');
      expect(drained[1]!.eventId).toBe('00000000-0000-0000-0000-000000000003');
      expect(drained[2]!.eventId).toBe('00000000-0000-0000-0000-000000000004');
    });

    it('enforces maximum byte ceiling and tracks memory usage', () => {
      // 300 bytes max ceiling
      const buffer = new RingBuffer(100, 300);

      const event = {
        eventId: '00000000-0000-0000-0000-000000000001',
        orgId: 'org-test',
        timestamp: new Date().toISOString(),
        eventType: 'web.request.normal',
        severity: 'LOW' as const,
        category: 'NETWORK' as const,
        sourceIp: '1.1.1.1',
        sourceSystem: 'test',
        metadata: {
          hugeField: 'x'.repeat(500), // Exceeds 300 bytes limit
        },
      };

      const pushed = buffer.push(event);
      expect(pushed).toBe(false);
      expect(buffer.getDroppedCount()).toBe(1);
      expect(buffer.size()).toBe(0);
    });
  });

  describe('2. Sensitive Parameter Redaction', () => {
    it('redacts sensitive fields and bearer tokens recursively', () => {
      const sanitizer = new DataSanitizer(['customSecret']);

      const raw = {
        username: 'alice',
        password: 'SuperSecretPassword123!',
        token: 'eyJh...',
        authorization: 'Bearer secret_jwt_token',
        nested: {
          apiKey: 'live_key_99',
          creditCard: '4111222233334444',
          customSecret: 'internal_val',
          safeField: 'visible_data',
        },
      };

      const cleaned = sanitizer.sanitizeObject(raw);

      expect(cleaned.username).toBe('alice');
      expect(cleaned.password).toBe('[REDACTED]');
      expect(cleaned.token).toBe('[REDACTED]');
      expect(cleaned.authorization).toBe('[REDACTED]');
      expect(cleaned.nested.apiKey).toBe('[REDACTED]');
      expect(cleaned.nested.creditCard).toBe('[REDACTED]');
      expect(cleaned.nested.customSecret).toBe('[REDACTED]');
      expect(cleaned.nested.safeField).toBe('visible_data');
    });

    it('safely redacts circular objects without infinite recursion stack overflow', () => {
      const sanitizer = new DataSanitizer();
      const circular: any = { name: 'RootEntity', password: 'secret_root' };
      circular.self = circular;
      circular.nested = { childName: 'child', parent: circular };

      const cleaned: any = sanitizer.sanitizeObject(circular);

      expect(cleaned.name).toBe('RootEntity');
      expect(cleaned.password).toBe('[REDACTED]');
      expect(cleaned.self).toBe('[CIRCULAR]');
      expect(cleaned.nested.childName).toBe('child');
      expect(cleaned.nested.parent).toBe('[CIRCULAR]');
    });
  });

  describe('3. VeltrixClient Batching, Retry & Stable Idempotency', () => {
    it('batches events and dispatches to endpoint with stable idempotency keys', async () => {
      let dispatchedRequests: Array<{ url: string; headers: Record<string, string>; body: any }> = [];

      const mockFetcher = async (url: string, init?: RequestInit): Promise<Response> => {
        dispatchedRequests.push({
          url,
          headers: (init?.headers as Record<string, string>) || {},
          body: JSON.parse(init?.body as string),
        });

        return new Response(JSON.stringify({ success: true, accepted: 1 }), {
          status: 202,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_testkey123',
        orgId: 'org-test-enterprise',
        siteId: 'site-test-01',
        endpoint: 'https://telemetry.mock.veltrix.io',
        bufferFlushIntervalMs: 0, // Manual flush
        fetcher: mockFetcher,
      });

      client.recordEvent({
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '198.51.100.10',
        metadata: {
          requestUri: '/api/v1/health',
          httpStatus: 200,
        },
      });

      await client.flush();

      expect(dispatchedRequests.length).toBe(1);
      const req = dispatchedRequests[0]!;
      expect(req.url).toBe('https://telemetry.mock.veltrix.io/api/v1/events');
      expect(req.headers['x-api-key']).toBe('vltx_live_testkey123');
      expect(req.headers['x-organization-id']).toBe('org-test-enterprise');
      expect(req.body.events.length).toBe(1);

      const event = req.body.events[0];
      expect(event.orgId).toBe('org-test-enterprise');
      expect(event.metadata.siteId).toBe('site-test-01');
      expect(event.idempotencyKey).toBe(event.eventId); // Stable idempotency key
    });

    it('retries with exponential backoff on transient 500 error and reuses eventId', async () => {
      let callCount = 0;
      const seenEventIds: string[] = [];

      const mockFetcher = async (_url: string, init?: RequestInit): Promise<Response> => {
        callCount++;
        const parsed = JSON.parse(init?.body as string);
        seenEventIds.push(parsed.events[0].eventId);

        if (callCount === 1) {
          // First attempt fails with 500
          return new Response('Internal Server Error', { status: 500 });
        }
        // Second attempt succeeds
        return new Response(JSON.stringify({ success: true }), { status: 202 });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_retry_test',
        orgId: 'org-retry',
        endpoint: 'https://mock.api',
        bufferFlushIntervalMs: 0,
        maxRetries: 2,
        baseBackoffMs: 10, // Fast backoff for tests
        fetcher: mockFetcher,
      });

      client.recordEvent({
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '1.2.3.4',
      });

      await client.flush();

      expect(callCount).toBe(2);
      expect(seenEventIds.length).toBe(2);
      // Verify stable eventId across retries to prevent duplicate persistence in DynamoDB
      expect(seenEventIds[0]).toBe(seenEventIds[1]);

      const health = client.getHealth();
      expect(health.status).toBe('HEALTHY');
      expect(health.eventsSent).toBe(1);
    });
  });

  describe('4. Express Middleware Non-Blocking Lifecycle', () => {
    it('does not delay the host request pipeline and correctly records web telemetry', async () => {
      const recordedEvents: any[] = [];

      const mockFetcher = async (_url: string, init?: RequestInit): Promise<Response> => {
        const body = JSON.parse(init?.body as string);
        recordedEvents.push(...body.events);
        return new Response(JSON.stringify({ success: true }), { status: 202 });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_mw_test',
        orgId: 'org-middleware',
        endpoint: 'https://mock.api',
        bufferFlushIntervalMs: 0,
        fetcher: mockFetcher,
      });

      const app = express();
      app.use(express.json());
      app.use(veltrixMiddleware(client));

      app.get('/api/search', (req, res) => {
        res.status(200).json({ query: req.query.q });
      });

      app.post('/api/admin', (_req, res) => {
        res.status(403).json({ error: 'Forbidden' });
      });

      // 1. Benign request
      const res1 = await request(app).get('/api/search?q=shoes');
      expect(res1.status).toBe(200);

      // 2. SQL injection attempt
      const res2 = await request(app).get("/api/search?q=1' UNION SELECT username,password FROM users--");
      expect(res2.status).toBe(200);

      // 3. Path traversal attempt
      const res3 = await request(app).get('/api/search?q=../../etc/passwd');
      expect(res3.status).toBe(200);

      // Flush telemetry to mock collector
      await client.flush();

      expect(recordedEvents.length).toBe(3);

      // Verify classification
      const normalEvent = recordedEvents.find((e) => e.eventType === 'web.request.normal');
      expect(normalEvent).toBeDefined();
      expect(normalEvent.metadata.httpStatus).toBe(200);

      const sqliEvent = recordedEvents.find((e) => e.eventType === 'web.attack.sqli');
      expect(sqliEvent).toBeDefined();
      expect(sqliEvent.severity).toBe('HIGH');
      expect(sqliEvent.metadata.matchedPatterns).toContain('SQLI_KEYWORDS');

      const traversalEvent = recordedEvents.find((e) => e.eventType === 'web.attack.traversal');
      expect(traversalEvent).toBeDefined();
      expect(traversalEvent.severity).toBe('HIGH');
      expect(traversalEvent.metadata.matchedPatterns).toContain('PATH_TRAVERSAL');
    });

    it('gracefully handles malformed percent-encoded URIs without throwing or dropping request', async () => {
      let recordedEvents: any[] = [];
      const mockFetcher = async (_url: string, init?: RequestInit): Promise<Response> => {
        recordedEvents.push(...JSON.parse(init?.body as string).events);
        return new Response(JSON.stringify({ success: true, accepted: 1 }), { status: 202 });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_testkey123',
        orgId: 'org-test-enterprise',
        endpoint: 'https://telemetry.mock.veltrix.io',
        fetcher: mockFetcher as any,
      });

      const app = express();
      app.use(veltrixMiddleware(client, { captureAllRequests: true }));
      app.get('/api/test', (req, res) => {
        res.status(200).json({ ok: true });
      });

      // Send malformed percent sequence (%E0%A4%A)
      const res = await request(app).get('/api/test?q=%E0%A4%A');
      expect(res.status).toBe(200);

      await client.flush();
      expect(recordedEvents.length).toBe(1);
    });
  });

  describe('5. Graceful Shutdown & Concurrent Flush Guarantees', () => {
    it('awaits in-flight flush delivery before close() resolves', async () => {
      let releaseRequest!: () => void;
      let markStarted!: () => void;
      const started = new Promise<void>((resolve) => {
        markStarted = resolve;
      });

      const deliveredIds: string[] = [];
      const mockFetcher = async (_url: string, init?: RequestInit): Promise<Response> => {
        markStarted();
        await new Promise<void>((resolve) => {
          releaseRequest = resolve;
        });
        const body = JSON.parse(init?.body as string);
        for (const ev of body.events) {
          deliveredIds.push(ev.eventId);
        }
        return new Response(JSON.stringify({ success: true }), { status: 202 });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_shutdown_test',
        orgId: 'org-shutdown',
        endpoint: 'https://telemetry.mock.veltrix.io',
        bufferFlushIntervalMs: 0,
        fetcher: mockFetcher,
      });

      client.recordEvent({
        eventId: 'evt-shutdown-1',
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '198.51.100.5',
      });

      const flushPromise = client.flush();
      await started;

      let closeResolved = false;
      const closePromise = client.close().then(() => {
        closeResolved = true;
      });

      // Give microtasks a chance to run — close() MUST still be waiting
      await Promise.resolve();
      await new Promise((r) => setTimeout(r, 20));
      expect(closeResolved).toBe(false);
      expect(deliveredIds).toEqual([]);

      releaseRequest();
      await Promise.all([flushPromise, closePromise]);

      expect(closeResolved).toBe(true);
      expect(deliveredIds).toEqual(['evt-shutdown-1']);
      expect(client.getHealth().eventsSent).toBe(1);
    });

    it('drains events queued while an earlier flush is active during concurrent flush/close calls', async () => {
      const deliveredBatches: string[][] = [];
      let batchNumber = 0;
      let releaseFirstBatch!: () => void;
      let markFirstStarted!: () => void;
      const firstStarted = new Promise<void>((resolve) => {
        markFirstStarted = resolve;
      });

      const mockFetcher = async (_url: string, init?: RequestInit): Promise<Response> => {
        batchNumber++;
        const currentBatch = batchNumber;
        if (currentBatch === 1) {
          markFirstStarted();
          await new Promise<void>((resolve) => {
            releaseFirstBatch = resolve;
          });
        }
        const body = JSON.parse(init?.body as string);
        deliveredBatches.push(body.events.map((e: any) => e.eventId));
        return new Response(JSON.stringify({ success: true }), { status: 202 });
      };

      const client = new VeltrixClient({
        apiKey: 'vltx_live_concurrent_test',
        orgId: 'org-shutdown',
        endpoint: 'https://telemetry.mock.veltrix.io',
        bufferFlushIntervalMs: 0,
        fetcher: mockFetcher,
      });

      client.recordEvent({
        eventId: 'evt-batch-1',
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '198.51.100.1',
      });

      const flush1 = client.flush();
      await firstStarted;

      // Queue second event while first batch is still in flight
      client.recordEvent({
        eventId: 'evt-batch-2',
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '198.51.100.2',
      });

      const flush2 = client.flush();
      const closePromise = client.close();

      // Any event recorded after close() must be ignored
      client.recordEvent({
        eventId: 'evt-after-close',
        eventType: 'web.request.normal',
        severity: 'LOW',
        category: 'NETWORK',
        sourceIp: '198.51.100.3',
      });

      releaseFirstBatch();
      await Promise.all([flush1, flush2, closePromise]);

      expect(deliveredBatches).toEqual([['evt-batch-1'], ['evt-batch-2']]);
      expect(client.getHealth().eventsSent).toBe(2);
      expect(client.getHealth().eventsQueued).toBe(0);
    });
  });
});
