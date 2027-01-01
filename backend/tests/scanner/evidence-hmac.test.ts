import { describe, it, expect, beforeEach } from 'vitest';
import crypto from 'node:crypto';
import { EvidenceCollector } from '../../src/scanner/evidence/evidence-collector.js';
import {
  InternalEvidenceAuthority,
  _resetInternalEvidenceAuthorityForTesting,
  type ApprovedVerifierIdentity,
} from '../../src/detection/evidence-authority.js';
import { ScanOrchestrator } from '../../src/scanner/orchestration/scan-orchestrator.js';
import { MemoryStore } from '../../src/storage/memory-store.js';
import type { ScannerFinding } from '../../src/scanner/types.js';

describe('Cryptographic Evidence HMAC Authenticity Verification (TASK-806 / PR #22)', () => {
  const TEST_SIGNING_KEY = 'test-authority-hmac-sha256-signing-key-32bytes!';
  const UNKNOWN_FOREIGN_KEY = 'unknown-foreign-key-32bytes-secret!';
  const TEST_SERVICE_CREDENTIALS: Record<ApprovedVerifierIdentity, string> = {
    'canary-service:v1': 'test-secret-canary-service-credential-2026',
    'core-scanner:active-audit': 'test-secret-core-scanner-credential-2026',
    'internal-audit-worker:core': 'test-secret-audit-worker-credential-2026',
    'sensor:canary:db': 'test-secret-sensor-db-credential-2026',
    'sensor:canary:files': 'test-secret-sensor-files-credential-2026',
    'collector:nginx:authenticated': 'test-secret-collector-nginx-credential-2026',
    'waf:edge-gateway:authenticated': 'test-secret-waf-edge-credential-2026',
  };

  let authority: InternalEvidenceAuthority;
  let collector: EvidenceCollector;

  const orgId = 'org-crypto-proof';
  const siteId = 'site-crypto-proof';
  const scanId = 'scan-crypto-proof';

  const baseFinding: ScannerFinding = {
    id: 'fnd-test-001',
    ruleId: 'SEC-001',
    vulnerabilityType: 'CROSS_SITE_SCRIPTING_REFLECTED',
    title: 'Reflected Cross-Site Scripting in search endpoint',
    description: 'Parameter q reflected without encoding.',
    remediation: 'Apply contextual HTML entity encoding.',
    severity: 'MEDIUM',
    confidence: 'TENTATIVE',
    url: 'https://example.com/search?q=test',
    evidence: {
      parameterName: 'q',
      reflectionContext: 'HTML_ATTRIBUTE',
    },
  };

  beforeEach(() => {
    authority = new InternalEvidenceAuthority({
      signingKey: TEST_SIGNING_KEY,
      serviceCredentials: TEST_SERVICE_CREDENTIALS,
    });
    _resetInternalEvidenceAuthorityForTesting(authority);
    collector = new EvidenceCollector();
  });

  it('1. Valid signature produced with current active key verifies successfully as AUTHENTIC', () => {
    const evidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    expect(evidence.trustedEvidenceContext).toBeDefined();
    expect(evidence.trustedEvidenceContext?.authoritySignature).toBeDefined();

    const verification = collector.verifyEvidenceIntegrity(evidence, authority);
    expect(verification.verified).toBe(true);
    expect(verification.authenticated).toBe(true);
    expect(verification.reason).toBeUndefined();
  });

  it('2. Missing signature marks as UNVERIFIED (unsigned local evidence)', () => {
    // Generate without authority / serviceAuthToken
    const unsignedEvidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
    });

    expect(unsignedEvidence.trustedEvidenceContext).toBeUndefined();

    const verification = collector.verifyEvidenceIntegrity(unsignedEvidence, authority);
    expect(verification.verified).toBe(true);
    expect(verification.authenticated).toBe(false);
    expect(verification.reason).toContain('Unsigned local evidence');
  });

  it('3. Modified observation details cause digest mismatch and reject as INTEGRITY_VIOLATION / TAMPERED', () => {
    const evidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    // Tamper with observation details
    const tampered = {
      ...evidence,
      observationDetails: {
        ...evidence.observationDetails,
        tamperedField: 'malicious-data-injection',
      },
    };

    const verification = collector.verifyEvidenceIntegrity(tampered, authority);
    expect(verification.verified).toBe(false);
    expect(verification.authenticated).toBe(false);
    expect(verification.reason).toContain('Cryptographic SHA-256 digest mismatch');
  });

  it('4. Signature signed with unknown key ID fails verification', () => {
    const foreignAuthority = new InternalEvidenceAuthority({
      signingKey: UNKNOWN_FOREIGN_KEY,
      serviceCredentials: TEST_SERVICE_CREDENTIALS,
    });

    const foreignEvidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority: foreignAuthority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    // Verifying with canonical authority (which does not have UNKNOWN_FOREIGN_KEY) must fail
    const verification = collector.verifyEvidenceIntegrity(foreignEvidence, authority);
    expect(verification.verified).toBe(false);
    expect(verification.authenticated).toBe(false);
    expect(verification.reason).toContain('HMAC signature verification failed');
  });

  it('5. Modified evidence digest causes verification failure', () => {
    const evidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    // Forgery: replace sha256Digest with bogus digest
    const tampered = {
      ...evidence,
      sha256Digest: '0000000000000000000000000000000000000000000000000000000000000000',
    };

    const verification = collector.verifyEvidenceIntegrity(tampered, authority);
    expect(verification.verified).toBe(false);
    expect(verification.authenticated).toBe(false);
    expect(verification.reason).toContain('Cryptographic SHA-256 digest mismatch');
  });

  it('6. Forged signature fails verification', () => {
    const evidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    // Forgery: replace HMAC signature with invalid hex string
    const forgedSignature = crypto.randomBytes(32).toString('hex');
    const tampered = {
      ...evidence,
      trustedEvidenceContext: {
        ...evidence.trustedEvidenceContext!,
        authoritySignature: forgedSignature,
      },
    };

    const verification = collector.verifyEvidenceIntegrity(tampered, authority);
    expect(verification.verified).toBe(false);
    expect(verification.authenticated).toBe(false);
    expect(verification.reason).toContain('HMAC signature verification failed');
  });

  it('7. Updating finding triage status/justification preserves original cryptographic evidence authenticity', async () => {
    const memoryStore = new MemoryStore();
    const orchestrator = ScanOrchestrator.getOrCreateInstance(memoryStore);

    const evidence = collector.collectEvidence({
      finding: baseFinding,
      scanId,
      orgId,
      siteId,
      authority,
      serviceAuthToken: TEST_SERVICE_CREDENTIALS['core-scanner:active-audit'],
    });

    const initialVerification = collector.verifyEvidenceIntegrity(evidence, authority);
    expect(initialVerification.verified).toBe(true);
    expect(initialVerification.authenticated).toBe(true);

    // Register finding into orchestrator registry
    orchestrator.getFindingsRegistry().saveFinding(evidence);

    // Perform finding status triage update
    const updatedFinding = orchestrator.getFindingsRegistry().updateFindingStatus(
      orgId,
      evidence.findingId,
      'FALSE_POSITIVE',
      'Verified with engineering: expected benign behavior'
    );

    expect(updatedFinding).toBeDefined();
    expect(updatedFinding!.status).toBe('FALSE_POSITIVE');
    expect(updatedFinding!.justification).toBe('Verified with engineering: expected benign behavior');

    // Retrieve raw stored evidence from registry
    const registryFinding = orchestrator
      .getFindingsRegistry()
      .getFindings({ orgId, scanId })
      .find((f) => f.findingId === evidence.findingId);

    expect(registryFinding).toBeDefined();

    // Verify cryptographic evidence integrity remains AUTHENTIC and untampered
    const postTriageVerification = collector.verifyEvidenceIntegrity(registryFinding!, authority);
    expect(postTriageVerification.verified).toBe(true);
    expect(postTriageVerification.authenticated).toBe(true);
    expect(registryFinding!.sha256Digest).toBe(evidence.sha256Digest);
  });
});
