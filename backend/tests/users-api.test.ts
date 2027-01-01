import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import express from 'express';
import request from 'supertest';
import { createUsersRouter } from '../src/routes/users.js';
import { MemoryStore } from '../src/storage/memory-store.js';
import { resetStorageForTesting } from '../src/storage/index.js';
import { JwtService } from '../src/auth/jwt-service.js';
import { LocalAuthProvider } from '../src/auth/local-auth-provider.js';
import { resetAuthProviderForTesting } from '../src/auth/index.js';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('In-App Organization User Management API (/api/v1/users)', () => {
  const savedEnv = { ...process.env };
  const jwtService = new JwtService();
  let store: MemoryStore;

  const makeToken = (role: 'ORG_ADMIN' | 'SECURITY_ANALYST' | 'READ_ONLY_VIEWER' | 'SUPER_ADMIN', userId = 'u-admin', orgId = 'org-a') =>
    jwtService.signAccessToken({
      userId,
      email: `${role.toLowerCase()}@org-a.test`,
      username: role.toLowerCase(),
      role,
      orgId,
      createdAt: new Date().toISOString(),
    });

  beforeEach(() => {
    store = new MemoryStore();
    resetStorageForTesting(store);
    resetAuthProviderForTesting(new LocalAuthProvider(jwtService));
    process.env.AUTH_MODE = 'supabase';
    process.env.SUPABASE_URL = 'https://test-veltrix.supabase.co';
    process.env.SUPABASE_SECRET_KEY = 'sb_secret_test_only';
  });

  afterEach(() => {
    process.env = { ...savedEnv };
    resetStorageForTesting();
    resetAuthProviderForTesting();
  });

  it('blocks SECURITY_ANALYST and READ_ONLY_VIEWER with 403', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/v1/users', createUsersRouter({ fetcher: vi.fn() as unknown as typeof fetch }));

    const analystRes = await request(app)
      .get('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('SECURITY_ANALYST', 'u-1')}`);
    expect(analystRes.status).toBe(403);

    const viewerRes = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('READ_ONLY_VIEWER', 'u-2')}`)
      .send({ email: 'new@test.com', password: 'StrongPassword123!', role: 'READ_ONLY_VIEWER' });
    expect(viewerRes.status).toBe(403);
  });

  it('prevents ORG_ADMIN from granting SUPER_ADMIN role', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/v1/users', createUsersRouter({ fetcher: vi.fn() as unknown as typeof fetch }));

    const res = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN')}`)
      .send({ email: 'escalate@test.com', password: 'StrongPassword123!', role: 'SUPER_ADMIN' });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN_ROLE_ESCALATION');
  });

  it('creates user in trusted app_metadata (never user_metadata) and omits password from audit log', async () => {
    let capturedAuthBody: Record<string, unknown> | undefined;
    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/rest/v1/organizations')) return jsonRes(201, undefined);
      if (url.includes('/auth/v1/admin/users') && init?.method === 'POST') {
        capturedAuthBody = JSON.parse(String(init.body));
        return jsonRes(201, {
          id: 'new-user-uuid',
          email: 'alice@org-a.test',
          created_at: '2027-01-01T00:00:00.000Z',
        });
      }
      if (url.includes('/rest/v1/organization_memberships') && init?.method === 'POST') {
        return jsonRes(201, [{ user_id: 'new-user-uuid', org_id: 'org-a', role: 'SECURITY_ANALYST', status: 'ACTIVE' }]);
      }
      return jsonRes(404, {});
    });

    const app = express();
    app.use(express.json());
    app.use('/api/v1/users', createUsersRouter({ fetcher: fetcher as unknown as typeof fetch }));

    const tempPass = 'SuperTempPass!2027';
    // Cross-tenant spoofed orgId in body must be rejected with 403 by enforceTenantIsolation
    const spoofed = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN')}`)
      .send({
        email: 'alice@org-a.test',
        password: tempPass,
        username: 'alice',
        role: 'SECURITY_ANALYST',
        orgId: 'org-evil',
      });
    expect(spoofed.status).toBe(403);

    // Legitimate org-scoped creation succeeds
    const res = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN')}`)
      .send({
        email: 'alice@org-a.test',
        password: tempPass,
        username: 'alice',
        role: 'SECURITY_ANALYST',
      });

    expect(res.status).toBe(201);
    expect(res.body.data.role).toBe('SECURITY_ANALYST');
    expect((capturedAuthBody?.app_metadata as Record<string, unknown>)?.org_id).toBe('org-a');
    expect((capturedAuthBody?.app_metadata as Record<string, unknown>)?.role).toBe('SECURITY_ANALYST');
    expect(JSON.stringify(res.body)).not.toContain(tempPass);

    const logs = await store.getAuditLogs('org-a', 10);
    expect(logs.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(logs)).not.toContain(tempPass);
  });

  it('prevents self-suspend and self-demotion lockouts', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/v1/users', createUsersRouter({ fetcher: vi.fn() as unknown as typeof fetch }));

    const suspendSelf = await request(app)
      .patch('/api/v1/users/u-admin')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN', 'u-admin')}`)
      .send({ status: 'SUSPENDED' });
    expect(suspendSelf.status).toBe(400);
    expect(suspendSelf.body.error.code).toBe('SELF_SUSPEND_BLOCKED');

    const demoteSelf = await request(app)
      .patch('/api/v1/users/u-admin')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN', 'u-admin')}`)
      .send({ role: 'READ_ONLY_VIEWER' });
    expect(demoteSelf.status).toBe(400);
    expect(demoteSelf.body.error.code).toBe('SELF_DEMOTE_BLOCKED');
  });

  it('returns honest 501 when AUTH_MODE is not supabase', async () => {
    process.env.AUTH_MODE = 'local';
    const app = express();
    app.use(express.json());
    app.use('/api/v1/users', createUsersRouter({ fetcher: vi.fn() as unknown as typeof fetch }));

    const res = await request(app)
      .get('/api/v1/users')
      .set('Authorization', `Bearer ${makeToken('ORG_ADMIN')}`);
    expect(res.status).toBe(501);
  });

  it('blocks injected fetcher in NODE_ENV=production', () => {
    process.env.NODE_ENV = 'production';
    expect(() => createUsersRouter({ fetcher: vi.fn() as unknown as typeof fetch })).toThrow(
      /FATAL_SECURITY_ERROR/
    );
  });
});
