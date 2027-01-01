import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { authenticate, requireBearerAuth } from '../middleware/auth.js';
import { enforceTenantIsolation } from '../middleware/tenant.js';
import { requireRole } from '../middleware/rbac.js';
import { getStorage } from '../storage/index.js';
import { ScanOrchestrator } from '../scanner/orchestration/scan-orchestrator.js';
import { EvidenceCollector, type AssessmentFindingEvidence } from '../scanner/evidence/evidence-collector.js';

export interface FindingRecord {
  findingId: string;
  orgId: string;
  siteId: string;
  scanId?: string;
  ruleId: string;
  title: string;
  vulnType: string;
  cwe: string;
  owasp: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'CONFIRMED' | 'HIGH' | 'MEDIUM' | 'LOW';
  status: 'OPEN' | 'IN_REMEDIATION' | 'RESOLVED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK';
  targetUri: string;
  targetParameter?: string;
  cvssScore: number;
  cvssVector?: string;
  evidenceRequest: string;
  evidenceResponse: string;
  curlReproduction: string;
  remediation: string;
  discoveredAt: string;
  updatedAt?: string;
  updatedBy?: string;
  evidenceDigest?: string;
  justification?: string;
  isSimulated?: boolean;
  dataSource?: 'SCANNER' | 'DEMO_FIXTURE';
}

export function isDemoFindingsEnabled(orgId?: string): boolean {
  if (process.env.ENABLE_DEMO_FINDINGS !== 'true') {
    return false;
  }
  const demoOrgId = process.env.DEMO_ORG_ID || 'org-enterprise-01';
  if (orgId && orgId !== demoOrgId) {
    return false;
  }
  return true;
}

const INITIAL_DEMO_FINDINGS: FindingRecord[] = [
  {
    findingId: 'fnd-sqli-101',
    orgId: 'org-enterprise-01',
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
    evidenceRequest: `POST /api/v1/auth/login HTTP/1.1\nHost: shop.veltrix.io\nContent-Type: application/json\n\n{"username": "admin' OR 1=1 --", "password": "x"}`,
    evidenceResponse: `HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"token": "eyJhbGciOi...", "role": "ADMIN", "bypassed": true}`,
    curlReproduction: `curl -s -X POST https://shop.veltrix.io/api/v1/auth/login \\\n  -H "Content-Type: application/json" \\\n  -d '{"username": "admin\\' OR 1=1 --", "password": "x"}'`,
    remediation: 'Use parameterized queries or an ORM with prepared statement bindings. Sanitize all dynamic SQL inputs.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 120).toISOString(),
    isSimulated: true,
    dataSource: 'DEMO_FIXTURE',
  },
  {
    findingId: 'fnd-xss-102',
    orgId: 'org-enterprise-01',
    siteId: 'site-shop-01',
    ruleId: 'RULE_ACTIVE_XSS_CANARY',
    title: 'Reflected Cross-Site Scripting (XSS) via Canary Probe',
    vulnType: 'CROSS_SITE_SCRIPTING',
    cwe: 'CWE-79: Improper Neutralization of Input During Web Page Generation',
    owasp: 'A03:2021-Injection',
    severity: 'MEDIUM',
    confidence: 'MEDIUM',
    status: 'IN_REMEDIATION',
    targetUri: '/products/search?q=vxcanary7a8b9c',
    targetParameter: 'q',
    cvssScore: 4.3,
    evidenceRequest: `GET /products/search?q=vxcanary7a8b9c HTTP/1.1\nHost: shop.veltrix.io`,
    evidenceResponse: `HTTP/1.1 200 OK\nContent-Type: text/html\n\n<div class="search-term"><span>vxcanary7a8b9c</span></div>`,
    curlReproduction: `curl -s "https://shop.veltrix.io/products/search?q=vxcanary7a8b9c"`,
    remediation: 'Contextually encode all user-controlled inputs with HTML entity encoding before rendering into DOM contexts.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 240).toISOString(),
    isSimulated: true,
    dataSource: 'DEMO_FIXTURE',
  },
  {
    findingId: 'fnd-tls-103',
    orgId: 'org-enterprise-01',
    siteId: 'site-shop-01',
    ruleId: 'RULE_PASSIVE_TLS',
    title: 'TLS Certificate Expiring within 14 Days',
    vulnType: 'INSECURE_TLS',
    cwe: 'CWE-295: Improper Certificate Validation',
    owasp: 'A02:2021-Cryptographic Failures',
    severity: 'MEDIUM',
    confidence: 'HIGH',
    status: 'OPEN',
    targetUri: 'https://shop.veltrix.io',
    cvssScore: 5.3,
    evidenceRequest: `TLS Handshake ClientHello -> shop.veltrix.io:443`,
    evidenceResponse: `ServerCertificate: valid_to="2026-11-18T00:00:00Z" (Days remaining: 14)`,
    curlReproduction: `curl -Iv https://shop.veltrix.io 2>&1 | grep "expire date"`,
    remediation: 'Renew and deploy updated TLS certificate from trusted ACME / CA provider before expiration.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 360).toISOString(),
    isSimulated: true,
    dataSource: 'DEMO_FIXTURE',
  },
  {
    findingId: 'fnd-headers-104',
    orgId: 'org-enterprise-01',
    siteId: 'site-shop-01',
    ruleId: 'RULE_PASSIVE_HEADERS',
    title: 'Missing Content-Security-Policy (CSP) and HSTS Preload',
    vulnType: 'MISSING_SECURITY_HEADERS',
    cwe: 'CWE-1021: Improper Restriction of Rendered UI Layers',
    owasp: 'A05:2021-Security Misconfiguration',
    severity: 'LOW',
    confidence: 'CONFIRMED',
    status: 'OPEN',
    targetUri: 'https://shop.veltrix.io/',
    cvssScore: 3.8,
    evidenceRequest: `GET / HTTP/1.1\nHost: shop.veltrix.io`,
    evidenceResponse: `HTTP/1.1 200 OK\nStrict-Transport-Security: missing\nContent-Security-Policy: missing`,
    curlReproduction: `curl -I https://shop.veltrix.io | grep -i -E "content-security|strict-transport"`,
    remediation: 'Configure Content-Security-Policy with default-src \'self\' and Strict-Transport-Security max-age=31536000; includeSubDomains; preload.',
    discoveredAt: new Date(Date.now() - 1000 * 60 * 480).toISOString(),
    isSimulated: true,
    dataSource: 'DEMO_FIXTURE',
  },
];

const demoFindingsRegistry = new Map<string, FindingRecord[]>();

function mapProcessedFindingToRecord(f: AssessmentFindingEvidence | any): FindingRecord {
  return {
    findingId: f.findingId,
    orgId: f.orgId,
    siteId: f.siteId,
    scanId: f.scanId,
    ruleId: f.ruleId,
    title: f.title,
    vulnType: f.vulnerabilityType,
    cwe: (f.observationDetails as any)?.cwe || 'CWE-699: Software Development Flaw',
    owasp: (f.observationDetails as any)?.owasp || 'A05:2021-Security Misconfiguration',
    severity: f.severity as any,
    confidence: f.confidence,
    status: (f.status as any) || ((f.observationDetails as any)?.status as any) || 'OPEN',
    targetUri: f.targetUrl,
    cvssScore: f.cvss?.score ?? (f as any).cvssScore ?? 0.0,
    cvssVector: f.cvss?.vector ?? (f as any).cvssVector ?? '',
    evidenceRequest: f.requestExcerpt || 'GET',
    evidenceResponse: f.responseExcerpt || 'Observed header/certificate metadata anomaly',
    curlReproduction: f.curlReproduction || `curl -i '${f.targetUrl}'`,
    remediation: f.remediation,
    discoveredAt: f.discoveredAt,
    updatedAt: f.updatedAt,
    updatedBy: f.updatedBy,
    evidenceDigest: f.sha256Digest,
    justification: f.justification || (f.observationDetails as any)?.justification,
    isSimulated: false,
    dataSource: 'SCANNER',
  };
}

function getDemoFindingsForOrg(orgId: string): FindingRecord[] {
  if (!isDemoFindingsEnabled(orgId)) {
    return [];
  }
  let list = demoFindingsRegistry.get(orgId);
  if (!list) {
    list = INITIAL_DEMO_FINDINGS.map((f) => ({
      ...f,
      orgId,
      isSimulated: true,
      dataSource: 'DEMO_FIXTURE' as const,
    }));
    demoFindingsRegistry.set(orgId, list);
  }
  return list;
}

export function getFindingsRegistryForOrg(orgId: string): FindingRecord[] {
  const storage = getStorage();
  const orchestrator = ScanOrchestrator.getOrCreateInstance(storage);
  const realFindings = orchestrator.getFindingsRegistry().getFindings({ orgId });

  if (realFindings.length > 0) {
    return realFindings.map(mapProcessedFindingToRecord);
  }

  return getDemoFindingsForOrg(orgId);
}

export function resetDemoFindingsForTesting(): void {
  demoFindingsRegistry.clear();
}

function parseLimitParam(raw: unknown): { limit?: number; error?: string } {
  if (raw === undefined || raw === null || raw === '') {
    return {};
  }
  const str = String(raw);
  if (!/^\d+$/.test(str)) {
    return { error: 'limit must be a positive integer between 1 and 100.' };
  }
  const parsed = Number.parseInt(str, 10);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100) {
    return { error: 'limit must be a positive integer between 1 and 100.' };
  }
  return { limit: parsed };
}

const UpdateFindingStatusSchema = z.object({
  status: z.enum(['OPEN', 'IN_REMEDIATION', 'RESOLVED', 'FALSE_POSITIVE', 'ACCEPTED_RISK']),
  justification: z.string().max(1000).optional(),
  expectedUpdatedAt: z.string().optional(),
});

export function createFindingsRouter(): Router {
  const router = Router();
  const storage = getStorage();
  const orchestrator = ScanOrchestrator.getOrCreateInstance(storage);

  router.use(requireBearerAuth);
  router.use(authenticate);
  router.use(enforceTenantIsolation);

  /**
   * GET /api/v1/findings
   */
  router.get('/', async (req: Request, res: Response) => {
    try {
      const orgId = req.tenantOrgId!;
      const siteId = typeof req.query.siteId === 'string' && req.query.siteId.trim()
        ? req.query.siteId.trim()
        : undefined;
      const scanId = typeof req.query.scanId === 'string' && req.query.scanId.trim()
        ? req.query.scanId.trim()
        : undefined;
      const severity = typeof req.query.severity === 'string' && req.query.severity.trim()
        ? req.query.severity.trim()
        : undefined;
      const status = typeof req.query.status === 'string' && req.query.status.trim()
        ? req.query.status.trim()
        : undefined;
      const confidence = typeof req.query.confidence === 'string' && req.query.confidence.trim()
        ? req.query.confidence.trim()
        : undefined;
      const cursor = typeof req.query.cursor === 'string' && req.query.cursor.trim()
        ? req.query.cursor.trim()
        : undefined;

      const parsedLimit = parseLimitParam(req.query.limit);
      if (parsedLimit.error) {
        return res.status(400).json({
          success: false,
          error: { code: 'VALIDATION_ERROR', message: parsedLimit.error },
        });
      }

      const persistentResult = await storage.listFindings(orgId, {
        siteId,
        scanId,
        severity,
        status,
        confidence,
        limit: parsedLimit.limit,
        cursor,
      });

      let items: FindingRecord[] = persistentResult.items.map(mapProcessedFindingToRecord);
      let total = persistentResult.total;
      let nextCursor = persistentResult.nextCursor;

      // Serve demo fixtures ONLY when explicitly enabled for the demo org AND the org has zero real findings.
      if (items.length === 0 && !cursor && isDemoFindingsEnabled(orgId)) {
        const hasAnyRealInOrchestrator =
          orchestrator.getFindingsRegistry().getFindings({ orgId }).length > 0;
        const hasAnyFilters = Boolean(siteId || scanId || (severity && severity !== 'ALL') || status || confidence);
        const hasAnyRealInStorage = hasAnyFilters
          ? (await storage.listFindings(orgId, { limit: 1 })).items.length > 0
          : false;

        if (!hasAnyRealInOrchestrator && !hasAnyRealInStorage) {
          items = getDemoFindingsForOrg(orgId);
          if (siteId) {
            items = items.filter((f) => f.siteId === siteId);
          }
          if (scanId) {
            items = items.filter((f) => f.scanId === scanId);
          }
          if (severity && severity !== 'ALL') {
            items = items.filter((f) => f.severity.toLowerCase() === severity.toLowerCase());
          }
          if (status) {
            items = items.filter((f) => f.status.toLowerCase() === status.toLowerCase());
          }
          if (confidence) {
            items = items.filter((f) => f.confidence.toLowerCase() === confidence.toLowerCase());
          }
          total = items.length;
          nextCursor = undefined;
        }
      }

      return res.status(200).json({
        success: true,
        data: {
          items,
          total,
          nextCursor,
        },
        meta: {
          timestamp: new Date().toISOString(),
          hasMore: Boolean(nextCursor),
          cursor: nextCursor,
          demoFixturesEnabled: isDemoFindingsEnabled(orgId),
        },
      });
    } catch (err: unknown) {
      if (err instanceof Error && err.message.startsWith('INVALID_CURSOR')) {
        return res.status(400).json({
          success: false,
          error: {
            code: 'INVALID_CURSOR',
            message: 'Provided pagination cursor is invalid, expired, or does not match query filters.',
          },
        });
      }
      console.error('[VELTRIX] List findings error:', err);
      return res.status(500).json({
        success: false,
        error: {
          code: 'STORAGE_QUERY_ERROR',
          message: 'Failed to retrieve vulnerability findings.',
        },
      });
    }
  });

  /**
   * GET /api/v1/findings/:findingId
   */
  router.get('/:findingId', async (req: Request, res: Response) => {
    try {
      const orgId = req.tenantOrgId!;
      const findingId = req.params.findingId;
      if (!findingId) {
        return res.status(400).json({
          success: false,
          error: { code: 'INVALID_FINDING_ID', message: 'findingId is required' },
        });
      }

      // 1. Storage lookup
      const persistent = await storage.getFindingById(orgId, findingId);
      if (persistent) {
        if (persistent.orgId !== orgId) {
          return res.status(404).json({
            success: false,
            error: { code: 'FINDING_NOT_FOUND', message: `Finding '${findingId}' was not found.` },
          });
        }
        return res.status(200).json({
          success: true,
          data: mapProcessedFindingToRecord(persistent),
        });
      }

      // 2. Orchestrator in-memory registry lookup (real findings only)
      const orchestratorFinding = orchestrator.getFindingsRegistry().getFindingById(orgId, findingId);
      if (orchestratorFinding && orchestratorFinding.orgId === orgId) {
        return res.status(200).json({
          success: true,
          data: mapProcessedFindingToRecord(orchestratorFinding),
        });
      }

      // 3. Demo fixtures lookup ONLY when explicitly enabled for this demo org
      if (isDemoFindingsEnabled(orgId)) {
        const demoItem = getDemoFindingsForOrg(orgId).find((f) => f.findingId === findingId);
        if (demoItem) {
          return res.status(200).json({
            success: true,
            data: demoItem,
          });
        }
      }

      return res.status(404).json({
        success: false,
        error: {
          code: 'FINDING_NOT_FOUND',
          message: `Finding '${findingId}' was not found.`,
        },
      });
    } catch (err: unknown) {
      console.error('[VELTRIX] Get finding error:', err);
      return res.status(500).json({
        success: false,
        error: {
          code: 'STORAGE_QUERY_ERROR',
          message: 'Failed to retrieve vulnerability finding.',
        },
      });
    }
  });

  /**
   * GET /api/v1/findings/:findingId/verify-evidence
   * Verifies cryptographic integrity of the finding's evidence artifact.
   *
   * Security Invariants:
   * - Demo fixtures are served ONLY when ENABLE_DEMO_FINDINGS=true for the demo org,
   *   and NEVER return verified: true or fabricated digests.
   * - Real findings check SHA-256 digest over ALL material fields.
   * - Returns INTEGRITY_VERIFIED_UNSIGNED when verified without HMAC authority.
   * - Returns VERIFIED_GENUINE when authenticated by InternalEvidenceAuthority.
   * - Returns TAMPER_DETECTED when hash digest mismatch occurs.
   * - Enforces tenant isolation.
   */
  router.get('/:findingId/verify-evidence', async (req: Request, res: Response) => {
    try {
      const orgId = req.tenantOrgId!;
      const findingId = req.params.findingId;
      if (!findingId) {
        return res.status(400).json({
          success: false,
          error: { code: 'INVALID_FINDING_ID', message: 'findingId is required' },
        });
      }

      // Check storage or orchestrator registry for authentic finding
      let realFinding = await storage.getFindingById(orgId, findingId);
      if (!realFinding) {
        realFinding = orchestrator.getFindingsRegistry().getFindingById(orgId, findingId);
      }

      // If not a genuine scan finding, check demo fixtures ONLY when explicitly enabled
      if (!realFinding) {
        if (isDemoFindingsEnabled(orgId)) {
          const demoItem = getDemoFindingsForOrg(orgId).find((f) => f.findingId === findingId);
          if (demoItem) {
            return res.status(200).json({
              success: true,
              data: {
                findingId,
                verified: false,
                authenticated: false,
                verifierIdentity: 'none',
                evidenceDigest: null,
                algorithm: 'SHA-256',
                verifiedAt: new Date().toISOString(),
                status: 'DEMO_NOT_VERIFIABLE',
                isSimulated: true,
                reason: 'Demo fixtures do not have cryptographically signed evidence records.',
              },
            });
          }
        }

        return res.status(404).json({
          success: false,
          error: {
            code: 'FINDING_NOT_FOUND',
            message: `Finding '${findingId}' was not found.`,
          },
        });
      }

      // Enforce tenant organization ownership
      if (realFinding.orgId !== orgId) {
        return res.status(404).json({
          success: false,
          error: {
            code: 'FINDING_NOT_FOUND',
            message: `Finding '${findingId}' was not found.`,
          },
        });
      }

      const evidenceCollector = new EvidenceCollector();
      const verificationResult = evidenceCollector.verifyEvidenceIntegrity(realFinding as any);

      if (!verificationResult.verified) {
        return res.status(200).json({
          success: true,
          data: {
            findingId,
            verified: false,
            authenticated: false,
            verifierIdentity: 'core-scanner:active-audit',
            evidenceDigest: realFinding.sha256Digest,
            algorithm: 'SHA-256',
            verifiedAt: new Date().toISOString(),
            status: 'TAMPER_DETECTED',
            reason: verificationResult.reason,
          },
        });
      }

      const status = verificationResult.authenticated
        ? 'VERIFIED_GENUINE'
        : 'INTEGRITY_VERIFIED_UNSIGNED';

      return res.status(200).json({
        success: true,
        data: {
          findingId,
          verified: true,
          authenticated: verificationResult.authenticated,
          verifierIdentity: verificationResult.authenticated
            ? 'core-scanner:active-audit'
            : 'unsigned-local',
          evidenceDigest: realFinding.sha256Digest,
          algorithm: 'SHA-256',
          verifiedAt: new Date().toISOString(),
          status,
        },
      });
    } catch (err: unknown) {
      console.error('[VELTRIX] Verify finding evidence error:', err);
      return res.status(500).json({
        success: false,
        error: {
          code: 'EVIDENCE_VERIFICATION_ERROR',
          message: 'Failed to verify finding evidence integrity.',
        },
      });
    }
  });

  /**
   * PATCH /api/v1/findings/:findingId
   * Triages a vulnerability finding (OPEN, IN_REMEDIATION, RESOLVED, FALSE_POSITIVE, ACCEPTED_RISK).
   * RBAC: SECURITY_ANALYST, ORG_ADMIN, SUPER_ADMIN.
   */
  router.patch(
    '/:findingId',
    requireRole('SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ANALYST'),
    async (req: Request, res: Response) => {
      try {
        const orgId = req.tenantOrgId!;
        const findingId = req.params.findingId;
        if (!findingId) {
          return res.status(400).json({
            success: false,
            error: { code: 'INVALID_FINDING_ID', message: 'findingId is required' },
          });
        }

        const parseResult = UpdateFindingStatusSchema.safeParse(req.body);
        if (!parseResult.success) {
          return res.status(400).json({
            success: false,
            error: {
              code: 'VALIDATION_ERROR',
              message: 'Invalid finding status update parameters.',
              details: parseResult.error.errors,
            },
          });
        }

        const { status, justification, expectedUpdatedAt } = parseResult.data;

        // Update in persistent storage
        const persistentFinding = await storage.getFindingById(orgId, findingId);
        if (persistentFinding) {
          const updated = await storage.updateFinding(
            orgId,
            findingId,
            {
              status,
              justification,
              updatedBy: req.user?.userId,
            },
            expectedUpdatedAt !== undefined ? { expectedUpdatedAt } : undefined
          );
          if (updated) {
            orchestrator.getFindingsRegistry().updateFindingStatus(
              orgId,
              findingId,
              status,
              justification,
              req.user?.userId
            );
            return res.status(200).json({
              success: true,
              data: mapProcessedFindingToRecord(updated),
              message: `Finding '${findingId}' status updated to '${status}'.`,
            });
          }
        }

        // Fallback update in orchestrator registry
        const updatedReal = orchestrator.getFindingsRegistry().updateFindingStatus(
          orgId,
          findingId,
          status,
          justification,
          req.user?.userId
        );

        if (updatedReal) {
          await storage.saveFinding(updatedReal);
          return res.status(200).json({
            success: true,
            data: mapProcessedFindingToRecord(updatedReal),
            message: `Finding '${findingId}' status updated to '${status}'.`,
          });
        }

        // Demo fixture update ONLY when explicitly enabled for the demo org
        if (isDemoFindingsEnabled(orgId)) {
          const demoList = getDemoFindingsForOrg(orgId);
          const demoFinding = demoList.find((f) => f.findingId === findingId);
          if (demoFinding) {
            demoFinding.status = status;
            if (justification !== undefined) demoFinding.justification = justification;
            return res.status(200).json({
              success: true,
              data: demoFinding,
              message: `Demo finding '${findingId}' status updated to '${status}'.`,
            });
          }
        }

        return res.status(404).json({
          success: false,
          error: {
            code: 'FINDING_NOT_FOUND',
            message: `Finding '${findingId}' was not found.`,
          },
        });
      } catch (err: unknown) {
        const errCode = (err as { code?: string; name?: string })?.code;
        if (
          errCode === 'CONCURRENT_UPDATE_CONFLICT' ||
          (err as { name?: string })?.name === 'ConditionalCheckFailedException'
        ) {
          return res.status(409).json({
            success: false,
            error: {
              code: 'CONCURRENT_UPDATE_CONFLICT',
              message: 'Finding was modified concurrently by another analyst. Reload and retry.',
            },
          });
        }
        console.error('[VELTRIX] Update finding status error:', err);
        return res.status(500).json({
          success: false,
          error: {
            code: 'STORAGE_UPDATE_ERROR',
            message: 'Failed to update finding status.',
          },
        });
      }
    }
  );

  return router;
}
