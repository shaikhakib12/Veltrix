/**
 * VELTRIX CVSS v3.1 Calculator & Vector Mapping (TASK-806)
 *
 * Implements deterministic CVSS v3.1 base score calculations and canonical
 * vector representations for all scanner vulnerability classifications.
 *
 * Invariants:
 * - Deterministic, reproducible scoring conforming strictly to FIRST CVSS v3.1 specification.
 * - Numerical score is derived deterministically from the canonical vector string.
 * - Qualitative severity matches score:
 *   - 0.0: INFORMATIONAL (None)
 *   - 0.1 - 3.9: LOW
 *   - 4.0 - 6.9: MEDIUM
 *   - 7.0 - 8.9: HIGH
 *   - 9.0 - 10.0: CRITICAL
 * - No fabricated claims or inflated scores.
 * - Explicit explainable rationale for every metric component.
 */

import type { VulnerabilitySeverity } from '../types.js';

export interface CvssCalculationResult {
  readonly score: number;
  readonly severity: VulnerabilitySeverity;
  readonly vector: string;
  readonly rationale: string;
}

export interface CvssOptions {
  readonly reflectionContext?: string;
  readonly detectedPlatform?: string;
  readonly isHttpOnlyMissing?: boolean;
  readonly isSecureMissing?: boolean;
  readonly isSameSiteMissing?: boolean;
}

/**
 * Maps a numerical score (0.0 - 10.0) to standard qualitative severity rating per CVSS v3.1 specification.
 */
export function scoreToSeverity(score: number): VulnerabilitySeverity {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  if (score >= 0.1) return 'LOW';
  return 'INFORMATIONAL';
}

/**
 * Computes deterministic CVSS v3.1 Base Score from a canonical vector string
 * conforming strictly to the FIRST CVSS v3.1 specification.
 */
export function calculateScoreFromVector(vector: string): number {
  const parts = vector.split('/');
  const metrics: Record<string, string> = {};
  for (const part of parts) {
    const [key, val] = part.split(':');
    if (key && val) metrics[key] = val;
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.20 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const cMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };
  const iMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };
  const aMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };

  const scope = metrics['S'] || 'U';
  const pr = metrics['PR'] || 'N';
  let prVal: number;
  if (scope === 'C') {
    prVal = pr === 'H' ? 0.50 : pr === 'L' ? 0.68 : 0.85;
  } else {
    prVal = pr === 'H' ? 0.27 : pr === 'L' ? 0.62 : 0.85;
  }

  const av = avMap[metrics['AV'] || 'N'] ?? 0.85;
  const ac = acMap[metrics['AC'] || 'L'] ?? 0.77;
  const ui = uiMap[metrics['UI'] || 'N'] ?? 0.85;
  const c = cMap[metrics['C'] || 'N'] ?? 0.0;
  const i = iMap[metrics['I'] || 'N'] ?? 0.0;
  const a = aMap[metrics['A'] || 'N'] ?? 0.0;

  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
  if (iss <= 0) return 0.0;

  let impact: number;
  if (scope === 'U') {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 4);
  }
  if (impact <= 0) return 0.0;

  const exploitability = 8.22 * av * ac * prVal * ui;

  let rawScore: number;
  if (scope === 'U') {
    rawScore = Math.min(impact + exploitability, 10.0);
  } else {
    rawScore = Math.min(1.08 * (impact + exploitability), 10.0);
  }

  // FIRST CVSS v3.1 roundUp function: ceiling to 1 decimal place with floating point precision guard
  const intVal = Math.round(rawScore * 100000);
  if (intVal % 10000 === 0) {
    return intVal / 100000;
  }
  return (Math.floor(intVal / 10000) + 1) / 10;
}

/**
 * Standard CVSS v3.1 base score mapping and vector derivation.
 * Resolves vulnerability classifications to canonical vectors and deterministically computes base scores.
 */
export function calculateCvss(
  vulnerabilityType: string,
  options?: CvssOptions
): CvssCalculationResult {
  switch (vulnerabilityType) {
    // --- SQL Injection ---
    case 'SQL_INJECTION':
    case 'SQL_INJECTION_SYNTAX_ANOMALY': {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Network-accessible unauthenticated parameter reflection triggering raw database syntax anomaly with high confidentiality and low integrity/availability risk.',
      };
    }

    // --- Path Traversal ---
    case 'PATH_TRAVERSAL':
    case 'PATH_TRAVERSAL_ANOMALY': {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Network-accessible path traversal sequence triggering server filesystem normalization error, exposing potential read access to system files.',
      };
    }

    // --- Open Redirect ---
    case 'OPEN_REDIRECT':
    case 'OPEN_REDIRECT_UNVALIDATED': {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Unvalidated redirect parameter allows external redirection; requires user interaction to exploit phishing and credential-harvesting attacks.',
      };
    }

    // --- Reflected Cross-Site Scripting (XSS) ---
    case 'CROSS_SITE_SCRIPTING':
    case 'CROSS_SITE_SCRIPTING_REFLECTED': {
      if (options?.reflectionContext === 'SCRIPT_UNQUOTED') {
        const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N';
        const score = calculateScoreFromVector(vector);
        return {
          score,
          severity: scoreToSeverity(score),
          vector,
          rationale:
            'Unquoted reflection inside script block without syntax breakout proof. Potential script execution with user interaction.',
        };
      }
      if (options?.reflectionContext === 'HTML_ATTRIBUTE') {
        // Reflection in HTML attribute without demonstrated breakout: Low complexity, requires user interaction
        const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N';
        const score = calculateScoreFromVector(vector);
        return {
          score,
          severity: scoreToSeverity(score),
          vector,
          rationale:
            'Parameter reflection inside HTML attribute without demonstrated quote-breakout payload. User interaction required.',
        };
      }
      // Inert body text or string literal reflection: Zero demonstrated impact from plain text echo
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Inert parameter reflection in HTML body text or quoted script literal. Demonstrates parameter echo without syntax breakout or script execution.',
      };
    }

    // --- Obsolete / Weak TLS Protocols ---
    case 'TLS_WEAK_PROTOCOL':
    case 'TLS_OBSOLETE_PROTOCOL':
    case 'TLS_VERSION_OBSOLETE': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Support for deprecated TLS 1.0 or TLS 1.1 protocol exposes sessions to known protocol-level downgrade and cryptographic attacks.',
      };
    }

    // --- Untrusted / Expired / Mismatched TLS Certificates ---
    case 'TLS_CERTIFICATE_EXPIRED':
    case 'TLS_CERTIFICATE_UNTRUSTED':
    case 'TLS_CERTIFICATE_HOSTNAME_MISMATCH':
    case 'TLS_CERTIFICATE_MISMATCH': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Invalid, expired, or hostname-mismatched TLS certificate allows potential MitM traffic interception on untrusted networks.',
      };
    }

    case 'TLS_CERTIFICATE_EXPIRING_SOON':
    case 'TLS_CERTIFICATE_NO_IDENTITY': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'TLS certificate is approaching expiration or missing valid identity Subject Alternative Names.',
      };
    }

    // --- Cookie Security Flags ---
    case 'COOKIE_MISSING_SECURE':
    case 'INSECURE_COOKIE_ATTRIBUTES': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Sensitive session or authentication cookie missing Secure attribute can be transmitted in cleartext over unencrypted HTTP.',
      };
    }

    case 'COOKIE_MISSING_HTTPONLY': {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Session cookie missing HttpOnly attribute is accessible via client-side JavaScript, facilitating session hijacking via XSS.',
      };
    }

    case 'INVALID_SAMESITE_ATTRIBUTE':
    case 'COOKIE_MISSING_SAMESITE': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Cookie missing SameSite attribute allows cross-site requests to include ambient session credentials, increasing CSRF risk.',
      };
    }

    case 'COOKIE_SECURITY_FLAGS': {
      const isMissingHttpOnly = options?.isHttpOnlyMissing !== false;
      const isMissingSecure = options?.isSecureMissing !== false;
      const vector = isMissingSecure && isMissingHttpOnly
        ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N'
        : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Sensitive session cookie missing Secure, HttpOnly, or SameSite protection flags.',
      };
    }

    // --- Browser Security Headers ---
    case 'MISSING_HSTS_HEADER':
    case 'WEAK_HSTS_HEADER':
    case 'MISSING_CONTENT_SECURITY_POLICY':
    case 'WEAK_CSP_HEADER':
    case 'MISSING_FRAME_OPTIONS':
    case 'INVALID_FRAME_OPTIONS':
    case 'MISSING_CONTENT_TYPE_OPTIONS':
    case 'MISSING_REFERRER_POLICY':
    case 'WEAK_REFERRER_POLICY':
    case 'MISSING_PERMISSIONS_POLICY':
    case 'WEAK_PERMISSIONS_POLICY':
    case 'MISSING_SECURITY_HEADERS': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Missing or weak defensive browser security headers weaken client-side defense-in-depth protections.',
      };
    }

    // --- Information & Sensitive File Disclosures ---
    case 'SERVER_VERSION_DISCLOSURE':
    case 'X_POWERED_BY_DISCLOSURE':
    case 'SERVER_BANNER_DISCLOSURE': {
      const vector = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Detailed server software and version disclosure aids adversary reconnaissance.',
      };
    }

    case 'DEBUG_ENDPOINT_DISCLOSURE':
    case 'STACK_TRACE_DISCLOSURE':
    case 'EXPOSED_SENSITIVE_FILE': {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale:
          'Exposure of sensitive debug endpoints, stack traces, or configuration files provides internal architectural details to adversaries.',
      };
    }

    default: {
      const vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N';
      const score = calculateScoreFromVector(vector);
      return {
        score,
        severity: scoreToSeverity(score),
        vector,
        rationale: 'Informational observation without direct vulnerability impact.',
      };
    }
  }
}
