import { describe, it, expect } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { ScansPage } from '../src/pages/ScansPage';
import { FindingsPage } from '../src/pages/FindingsPage';
import { AuthProvider } from '../src/features/auth/AuthProvider';

describe('ScansPage Component', () => {
  it('renders scan orchestrator view with contract-first backend status indicator and scope verification', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    // Mock websites for target scope validation
    qc.setQueryData(['websites'], {
      success: true,
      sites: [
        {
          siteId: 'site-shop-01',
          name: 'Shop Core Production',
          primaryDomain: 'shop.veltrix.io',
          environment: 'PRODUCTION',
          status: 'VERIFIED',
          scanBlocked: false,
          riskTier: 'CRITICAL',
          approvedSubdomains: [],
          tags: ['ecommerce'],
          createdAt: '2026-11-01T00:00:00.000Z',
          updatedAt: '2026-11-01T00:00:00.000Z',
        },
        {
          siteId: 'site-staging-02',
          name: 'Staging Portal',
          primaryDomain: 'staging.veltrix.io',
          environment: 'STAGING',
          status: 'PENDING_VERIFICATION',
          scanBlocked: true,
          riskTier: 'MEDIUM',
          approvedSubdomains: [],
          tags: ['staging'],
          createdAt: '2026-11-02T00:00:00.000Z',
          updatedAt: '2026-11-02T00:00:00.000Z',
        },
      ],
    });

    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <ScansPage />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    );

    expect(html).toContain('Vulnerability Scans');
    expect(html).toContain('Phase 8 Backend Scan Engine');
    expect(html).toContain('Launch Scan');
    expect(html).toContain('Scope Verification');
    expect(html).toContain('Target Asset Scope');
    expect(html).toContain('shop.veltrix.io');
  });
});

describe('FindingsPage Component', () => {
  it('renders an honest empty state when no findings exist (no hardcoded demo fallback)', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    qc.setQueryData(
      ['findings', { severity: undefined, status: undefined, cursor: undefined, limit: 50 }],
      { items: [], total: 0 }
    );

    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <FindingsPage />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    );

    expect(html).toContain('Vulnerability Findings');
    expect(html).toContain('Evidence Ledger');
    expect(html).toContain('No Security Findings Recorded');
    expect(html).not.toContain('/api/v1/auth/login');
  });

  it('renders vulnerability findings with severity filters, pagination controls, and SIMULATED DEMO tag when flagged', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    qc.setQueryData(
      ['findings', { severity: undefined, status: undefined, cursor: undefined, limit: 50 }],
      {
        items: [
          {
            findingId: 'fnd-real-01',
            siteId: 'site-shop-01',
            ruleId: 'RULE_ACTIVE_SQLI_ANOMALY',
            title: 'Unauthenticated SQL Injection in Authentication Endpoint',
            vulnType: 'SQL_INJECTION',
            cwe: 'CWE-89: SQL Injection',
            owasp: 'A03:2021-Injection',
            severity: 'CRITICAL',
            confidence: 'CONFIRMED',
            status: 'OPEN',
            targetUri: '/api/v1/auth/login',
            targetParameter: 'username',
            cvssScore: 9.8,
            evidenceRequest: 'POST /api/v1/auth/login',
            evidenceResponse: 'HTTP/1.1 200 OK',
            curlReproduction: 'curl -s https://shop.veltrix.io/api/v1/auth/login',
            remediation: 'Use parameterized queries.',
            discoveredAt: '2026-11-06T00:00:00.000Z',
            isSimulated: true,
            dataSource: 'DEMO_FIXTURE',
          },
        ],
        total: 1,
        nextCursor: 'cursor-page-2',
      }
    );

    const html = renderToStaticMarkup(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <MemoryRouter>
            <FindingsPage />
          </MemoryRouter>
        </AuthProvider>
      </QueryClientProvider>
    );

    expect(html).toContain('CRITICAL');
    expect(html).toContain('SQL_INJECTION');
    expect(html).toContain('9.8');
    expect(html).toContain('/api/v1/auth/login');
    expect(html).toContain('SIMULATED DEMO');
    expect(html).toContain('Next');
  });
});
