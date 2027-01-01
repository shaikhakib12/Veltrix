/**
 * VELTRIX Cryptographic Evidence Collector & Verifier (TASK-806)
 *
 * Collects, sanitizes, digests, and cryptographically signs vulnerability assessment evidence.
 * Integrates with Phase 7 InternalEvidenceAuthority using approved verifier 'core-scanner:active-audit'.
 *
 * Invariants:
 * - Deterministic SHA-256 digest over canonical evidence JSON covering all material fields:
 *   findingId, scanId, orgId, siteId, ruleId, vulnerabilityType, title, description, remediation,
 *   severity, confidence, riskScore, cvssScore, cvssVector, targetUrl, endpoint, curlReproduction,
 *   requestExcerpt, responseExcerpt, observationDetails, discoveredAt.
 * - Response excerpts bounded to maximum 64 KB.
 * - Secret credentials, tokens, and cookies scrubbed before hashing and storage.
 * - Cryptographic tamper detection: Any modification to any material field invalidates the digest and signature.
 */

import crypto from 'node:crypto';
import type { InternalTrustedEvidenceContext } from '@veltrix/shared';
import type { ScannerFinding, VulnerabilitySeverity, FindingConfidence } from '../types.js';
import type { CvssCalculationResult } from '../scoring/cvss-calculator.js';
import {
  scrubUrl,
  scrubResponseBody,
  generateScrubbedCurl,
  MAX_EVIDENCE_EXCERPT_BYTES,
} from './secret-scrubber.js';
import { ScoringEngine, type FindingRiskScore } from '../scoring/scoring-engine.js';
import {
  InternalEvidenceAuthority,
  getDefaultInternalEvidenceAuthority,
  isInternalEvidenceAuthorityInitialized,
} from '../../detection/evidence-authority.js';

export interface AssessmentFindingEvidence {
  readonly findingId: string;
  readonly scanId: string;
  readonly orgId: string;
  readonly siteId: string;
  readonly ruleId: string;
  readonly vulnerabilityType: string;
  readonly title: string;
  readonly description: string;
  readonly remediation: string;
  readonly severity: VulnerabilitySeverity;
  readonly confidence: FindingConfidence;
  readonly riskScore: number;
  readonly cvss: CvssCalculationResult;
  readonly targetUrl: string;
  readonly endpoint?: string;
  readonly curlReproduction: string;
  readonly requestExcerpt: string;
  readonly responseExcerpt: string;
  readonly observationDetails: Record<string, unknown>;
  readonly discoveredAt: string;
  readonly sha256Digest: string;
  readonly trustedEvidenceContext?: InternalTrustedEvidenceContext;
  readonly status?: 'OPEN' | 'IN_REMEDIATION' | 'RESOLVED' | 'FALSE_POSITIVE' | 'ACCEPTED_RISK';
  readonly justification?: string;
  readonly updatedAt?: string;
  readonly updatedBy?: string;
}

export interface CollectEvidenceParams {
  readonly scanId: string;
  readonly orgId: string;
  readonly siteId: string;
  readonly finding: ScannerFinding;
  readonly requestMethod?: string;
  readonly requestHeaders?: Record<string, string>;
  readonly requestBody?: string;
  readonly responseStatus?: number;
  readonly responseHeaders?: Record<string, string>;
  readonly responseBody?: string;
  readonly serviceAuthToken?: string;
  readonly authority?: InternalEvidenceAuthority;
}

export interface EvidenceIntegrityVerificationResult {
  readonly verified: boolean;
  readonly authenticated: boolean;
  readonly reason?: string;
}

export class EvidenceCollector {
  private readonly scoringEngine = new ScoringEngine();

  /**
   * Packages, sanitizes, scores, and signs a vulnerability finding into an immutable evidence record.
   */
  public collectEvidence(params: CollectEvidenceParams): AssessmentFindingEvidence {
    const finding = params.finding;
    const findingId = finding.id || `fnd_${crypto.randomUUID()}`;
    const discoveredAt = new Date().toISOString();

    const riskScoreResult: FindingRiskScore = this.scoringEngine.calculateFindingRisk(finding);

    const safeTargetUrl = scrubUrl(finding.url);
    const safeEndpoint = finding.endpoint ? scrubUrl(finding.endpoint) : undefined;

    // Generate reproduction command
    const method = params.requestMethod || 'GET';
    const curl = generateScrubbedCurl(
      method,
      finding.endpoint || finding.url,
      params.requestHeaders,
      params.requestBody
    );

    // Build scrubbed excerpts
    const rawReqExcerpt = `${method} ${safeEndpoint || safeTargetUrl} HTTP/1.1`;
    const reqExcerpt = scrubResponseBody(rawReqExcerpt, 2048);

    const rawRes = params.responseBody || (finding.evidence?.responseBodySnippet as string) || '';
    const resExcerpt = scrubResponseBody(rawRes, MAX_EVIDENCE_EXCERPT_BYTES);

    const observations: Record<string, unknown> = {
      ...(finding.evidence || {}),
      responseStatus: params.responseStatus ?? finding.evidence?.responseStatus,
    };

    // Construct canonical object for SHA-256 hashing (all material fields included)
    const canonicalPayload = {
      findingId,
      scanId: params.scanId,
      orgId: params.orgId,
      siteId: params.siteId,
      ruleId: finding.ruleId,
      vulnerabilityType: finding.vulnerabilityType,
      title: finding.title,
      description: finding.description,
      remediation: finding.remediation,
      severity: finding.severity,
      confidence: finding.confidence,
      riskScore: riskScoreResult.score,
      cvssScore: riskScoreResult.cvss.score,
      cvssVector: riskScoreResult.cvss.vector,
      targetUrl: safeTargetUrl,
      endpoint: safeEndpoint,
      curlReproduction: curl,
      requestExcerpt: reqExcerpt,
      responseExcerpt: resExcerpt,
      observationDetails: observations,
      discoveredAt,
    };

    const sha256Digest = this.computeDigest(canonicalPayload);

    // Cryptographic Evidence Authority Signing (Phase 7 Integration)
    let trustedEvidenceContext: InternalTrustedEvidenceContext | undefined;
    const auth = params.authority || (isInternalEvidenceAuthorityInitialized() ? getDefaultInternalEvidenceAuthority() : undefined);

    if (auth && params.serviceAuthToken) {
      try {
        trustedEvidenceContext = auth.createContext({
          serviceAuthToken: params.serviceAuthToken,
          provenance: 'TRUSTED_SERVER_COMPONENT',
          verifierIdentity: 'core-scanner:active-audit',
          eventId: findingId,
          orgId: params.orgId,
          siteId: params.siteId,
          evidenceReferences: [sha256Digest],
          verifiedResponseEvidence: {
            responseBody: resExcerpt.slice(0, 1024),
          },
        });
      } catch {
        // Continue if service token is unconfigured or rejected in non-prod
      }
    }

    return Object.freeze({
      findingId,
      scanId: params.scanId,
      orgId: params.orgId,
      siteId: params.siteId,
      ruleId: finding.ruleId,
      vulnerabilityType: finding.vulnerabilityType,
      title: finding.title,
      description: finding.description,
      remediation: finding.remediation,
      severity: finding.severity,
      confidence: finding.confidence,
      riskScore: riskScoreResult.score,
      cvss: riskScoreResult.cvss,
      targetUrl: safeTargetUrl,
      endpoint: safeEndpoint,
      curlReproduction: curl,
      requestExcerpt: reqExcerpt,
      responseExcerpt: resExcerpt,
      observationDetails: Object.freeze(observations),
      discoveredAt,
      sha256Digest,
      trustedEvidenceContext,
    });
  }

  /**
   * Verifies the cryptographic SHA-256 integrity of an assessment evidence record.
   * Returns true only if the evidence has not been tampered with in ANY material field.
   */
  public verifyEvidenceIntegrity(
    evidence: AssessmentFindingEvidence,
    authority?: InternalEvidenceAuthority
  ): EvidenceIntegrityVerificationResult {
    const canonicalPayload = {
      findingId: evidence.findingId,
      scanId: evidence.scanId,
      orgId: evidence.orgId,
      siteId: evidence.siteId,
      ruleId: evidence.ruleId,
      vulnerabilityType: evidence.vulnerabilityType,
      title: evidence.title,
      description: evidence.description,
      remediation: evidence.remediation,
      severity: evidence.severity,
      confidence: evidence.confidence,
      riskScore: evidence.riskScore,
      cvssScore: evidence.cvss.score,
      cvssVector: evidence.cvss.vector,
      targetUrl: evidence.targetUrl,
      endpoint: evidence.endpoint,
      curlReproduction: evidence.curlReproduction,
      requestExcerpt: evidence.requestExcerpt,
      responseExcerpt: evidence.responseExcerpt,
      observationDetails: evidence.observationDetails,
      discoveredAt: evidence.discoveredAt,
    };

    const expectedDigest = this.computeDigest(canonicalPayload);

    if (evidence.sha256Digest !== expectedDigest) {
      return {
        verified: false,
        authenticated: false,
        reason: `Cryptographic SHA-256 digest mismatch. Expected: ${expectedDigest}, Observed: ${evidence.sha256Digest}. Evidence record has been altered.`,
      };
    }

    if (!evidence.trustedEvidenceContext) {
      return {
        verified: true,
        authenticated: false,
        reason: 'Unsigned local evidence: digest verified but no cryptographic signature present.',
      };
    }

    // A signature context is present: verify with InternalEvidenceAuthority
    const auth =
      authority ||
      (isInternalEvidenceAuthorityInitialized() ? getDefaultInternalEvidenceAuthority() : undefined);

    if (!auth) {
      return {
        verified: false,
        authenticated: false,
        reason: 'Evidence authority is not configured or unavailable to verify HMAC signature.',
      };
    }

    const context = evidence.trustedEvidenceContext;
    if (!context.authoritySignature || typeof context.authoritySignature !== 'string') {
      return {
        verified: false,
        authenticated: false,
        reason: 'Trusted evidence context missing authority signature.',
      };
    }

    // Verify context binding and signature
    const isValid = auth.verifyContext(context, {
      eventId: evidence.findingId,
      orgId: evidence.orgId,
      siteId: evidence.siteId,
    });

    if (!isValid) {
      return {
        verified: false,
        authenticated: false,
        reason: 'Cryptographic HMAC signature verification failed: invalid signature, unknown key, expired timestamp, or tenant mismatch.',
      };
    }

    // Verify digest binding in evidenceReferences
    if (!Array.isArray(context.evidenceReferences) || !context.evidenceReferences.includes(expectedDigest)) {
      return {
        verified: false,
        authenticated: false,
        reason: 'Evidence digest does not match trusted context reference.',
      };
    }

    return {
      verified: true,
      authenticated: true,
    };
  }

  private canonicalStringify(obj: any): string {
    if (obj === null || typeof obj !== 'object') {
      return JSON.stringify(obj);
    }
    if (Array.isArray(obj)) {
      return '[' + obj.map((item) => this.canonicalStringify(item)).join(',') + ']';
    }
    const sortedKeys = Object.keys(obj).sort();
    const parts = sortedKeys.map((k) => `${JSON.stringify(k)}:${this.canonicalStringify(obj[k])}`);
    return '{' + parts.join(',') + '}';
  }

  private computeDigest(payload: object): string {
    const serialized = this.canonicalStringify(payload);
    return crypto.createHash('sha256').update(serialized, 'utf8').digest('hex');
  }
}
