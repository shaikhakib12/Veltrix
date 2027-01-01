import { describe, it, expect, beforeEach, vi } from 'vitest';
import express from 'express';
import request from 'supertest';
import {
  insertVerificationMetaTag,
  GithubVerificationPrService,
  GithubVerificationPrRequestSchema,
} from '../src/services/github-verification-pr.js';
import { createWebsitesRouter } from '../src/routes/websites.js';
import { MemoryStore } from '../src/storage/memory-store.js';
import { resetStorageForTesting } from '../src/storage/index.js';
import { JwtService } from '../src/auth/jwt-service.js';

function jsonRes(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('GitHub Auto-PR Domain Verification', () => {
  it('inserts verification meta tag idempotently before </head>', () => {
    const html = '<html>\n  <head>\n    <title>Test</title>\n  </head>\n  <body></body>\n</html>';
    const first = insertVerificationMetaTag(html, 'vltx_tok_abc12345');
    expect(first.alreadyPresent).toBe(false);
    expect(first.html).toContain('<meta name="veltrix-site-verification" content="vltx_tok_abc12345" />');
    expect(first.html.indexOf('veltrix-site-verification')).toBeLessThan(first.html.indexOf('</head>'));

    const second = insertVerificationMetaTag(first.html, 'vltx_tok_abc12345');
    expect(second.alreadyPresent).toBe(true);
    expect(second.html).toBe(first.html);
  });

  it('rejects HTML without a closing </head> tag', () => {
    expect(() => insertVerificationMetaTag('<html><body>hi</body></html>', 'vltx_tok_abc12345')).toThrow(
      /closing <\/head>/i
    );
  });

  it('validates repository, branch, and filePath strictly (blocks traversal & non-HTML)', () => {
    expect(
      GithubVerificationPrRequestSchema.safeParse({
        repository: 'owner/repo',
        baseBranch: 'main',
        filePath: 'index.html',
        githubToken: 'github_pat_1234567890',
      }).success
    ).toBe(true);

    expect(
      GithubVerificationPrRequestSchema.safeParse({
        repository: '../evil/repo',
        filePath: 'index.html',
        githubToken: 'github_pat_1234567890',
      }).success
    ).toBe(false);

    expect(
      GithubVerificationPrRequestSchema.safeParse({
        repository: 'owner/repo',
        filePath: '../../etc/passwd',
        githubToken: 'github_pat_1234567890',
      }).success
    ).toBe(false);

    expect(
      GithubVerificationPrRequestSchema.safeParse({
        repository: 'owner/repo',
        filePath: 'src/index.ts',
        githubToken: 'github_pat_1234567890',
      }).success
    ).toBe(false);
  });

  it('blocks injected fetcher override in NODE_ENV=production', () => {
    const prev = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(
        () => new GithubVerificationPrService({ fetcher: vi.fn() as unknown as typeof fetch })
      ).toThrow(/FATAL_SECURITY_ERROR/);
    } finally {
      process.env.NODE_ENV = prev;
    }
  });

  it('opens a branch + PR without touching base branch and never returns token', async () => {
    const calls: Array<{ method: string; url: string; body?: Record<string, unknown> }> = [];
    const originalHtml = '<!doctype html><html><head><title>App</title></head><body>ok</body></html>';

    const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method || 'GET';
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      calls.push({ method, url, body });

      if (url.includes('/git/ref/heads/main')) {
        return jsonRes(200, { object: { sha: 'base-sha-111' } });
      }
      if (url.includes('/contents/index.html') && method === 'GET') {
        return jsonRes(200, {
          encoding: 'base64',
          sha: 'file-sha-222',
          content: Buffer.from(originalHtml, 'utf8').toString('base64'),
        });
      }
      if (url.endsWith('/git/refs') && method === 'POST') {
        return jsonRes(201, { ref: body?.ref });
      }
      if (url.includes('/contents/index.html') && method === 'PUT') {
        expect(body?.branch).not.toBe('main');
        const decoded = Buffer.from(String(body?.content), 'base64').toString('utf8');
        expect(decoded).toContain('veltrix-site-verification');
        return jsonRes(200, { commit: { sha: 'new-sha-333' } });
      }
      if (url.endsWith('/pulls') && method === 'POST') {
        return jsonRes(201, {
          number: 42,
          html_url: 'https://github.com/owner/site/pull/42',
        });
      }
      return jsonRes(404, { message: 'Not Found' });
    });

    const service = new GithubVerificationPrService({
      fetcher: fetcher as unknown as typeof fetch,
    });
    const secretToken = 'github_pat_super_secret_token_value';
    const result = await service.createVerificationPr({
      siteId: 'site-12345678',
      domain: 'example.com',
      verificationToken: 'vltx_tok_test9999',
      repository: 'owner/site',
      baseBranch: 'main',
      filePath: 'index.html',
      githubToken: secretToken,
    });

    expect(result.created).toBe(true);
    expect(result.prNumber).toBe(42);
    expect(result.prUrl).toBe('https://github.com/owner/site/pull/42');
    expect(result.branch).toMatch(/^veltrix\/verify-/);
    expect(JSON.stringify(result)).not.toContain(secretToken);
    expect(calls).toHaveLength(5);
  });

  it('route enforces auth/tenant isolation and omits githubToken from audit logs', async () => {
    const store = new MemoryStore();
    resetStorageForTesting(store);

    const jwtService = new JwtService();
    const adminToken = jwtService.signAccessToken({
      userId: 'u-admin',
      email: 'admin@org-a.test',
      username: 'admin',
      role: 'ORG_ADMIN',
      orgId: 'org-a',
      createdAt: new Date().toISOString(),
    });
    const otherOrgToken = jwtService.signAccessToken({
      userId: 'u-b',
      email: 'admin@org-b.test',
      username: 'adminb',
      role: 'ORG_ADMIN',
      orgId: 'org-b',
      createdAt: new Date().toISOString(),
    });

    await store.saveWebsite({
      siteId: 'site-a1',
      orgId: 'org-a',
      name: 'Org A Site',
      primaryDomain: 'orga.example',
      approvedSubdomains: [],
      environment: 'PRODUCTION',
      status: 'PENDING_VERIFICATION',
      riskTier: 'HIGH',
      tags: [],
      verificationToken: 'vltx_tok_orga1234',
      tokenCreatedAt: new Date().toISOString(),
      dnsTxtRecord: { host: '_veltrix-challenge.orga.example', value: 'v' },
      httpChallenge: {
        url: 'https://orga.example/.well-known/veltrix-challenge/vltx_tok_orga1234',
        expectedBody: { veltrixChallengeToken: 'vltx_tok_orga1234', orgId: 'org-a' },
      },
      scanBlocked: true,
      health: { telemetryStatus: 'INACTIVE' },
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    });

    const ghToken = 'github_pat_never_log_this_secret';
    const githubFetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/git/ref/heads/main')) return jsonRes(200, { object: { sha: 'sha1' } });
      if (url.includes('/contents/index.html') && (!init?.method || init.method === 'GET')) {
        return jsonRes(200, {
          encoding: 'base64',
          sha: 'fsha1',
          content: Buffer.from('<html><head></head><body></body></html>').toString('base64'),
        });
      }
      if (url.endsWith('/git/refs')) return jsonRes(201, {});
      if (url.includes('/contents/index.html') && init?.method === 'PUT') return jsonRes(200, {});
      if (url.endsWith('/pulls')) {
        return jsonRes(201, { number: 7, html_url: 'https://github.com/org-a/site/pull/7' });
      }
      return jsonRes(404, {});
    });

    const app = express();
    app.use(express.json());
    app.use('/api/v1/websites', createWebsitesRouter({ githubFetcher: githubFetcher as unknown as typeof fetch }));

    // Cross-tenant access must return 404
    const crossTenant = await request(app)
      .post('/api/v1/websites/site-a1/github-verification-pr')
      .set('Authorization', `Bearer ${otherOrgToken}`)
      .send({ repository: 'org-a/site', githubToken: ghToken });
    expect(crossTenant.status).toBe(404);

    // Owner ORG_ADMIN succeeds
    const ok = await request(app)
      .post('/api/v1/websites/site-a1/github-verification-pr')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({ repository: 'org-a/site', baseBranch: 'main', filePath: 'index.html', githubToken: ghToken });
    expect(ok.status).toBe(201);
    expect(ok.body.data.prUrl).toBe('https://github.com/org-a/site/pull/7');

    // Audit log must NEVER contain githubToken
    const logs = await store.getAuditLogs('org-a', 10);
    expect(logs.length).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(logs)).not.toContain(ghToken);
  });
});

beforeEach(() => {
  resetStorageForTesting();
});
