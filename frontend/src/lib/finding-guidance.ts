import type { FindingDetail } from './api/types';

export interface Guidance {
  plainTitle: string;
  category: string;
  whyItMatters: string;
  realWorldImpact: string;
  fix: string;
  quickFixSnippet?: string;
}

const guidance = new Map<string, Guidance>();

function register(keys: string[], category: string, plainTitle: string, whyItMatters: string,
  realWorldImpact: string, fix: string, quickFixSnippet?: string) {
  for (const key of keys) {
    guidance.set(key, { plainTitle, category, whyItMatters, realWorldImpact, fix, quickFixSnippet });
  }
}

register(['MISSING_HSTS_HEADER', 'WEAK_HSTS_HEADER'], 'Transport', 'Enforce secure connections (HSTS)',
  'Returning visitors may start on an unencrypted connection before your site switches to HTTPS.',
  'Someone on public Wi-Fi opening an old HTTP bookmark could reach an altered page before the redirect.',
  'Confirm the whole site works over HTTPS. Start with a short policy and extend it after testing.',
  'Strict-Transport-Security: max-age=86400');
register(['MISSING_CONTENT_SECURITY_POLICY', 'WEAK_CSP_HEADER'], 'Browser protection', 'Restrict what the browser can load (CSP)',
  'The browser may load scripts or content from sources you did not intend to trust.',
  'A compromised chat widget could load another script that changes the checkout form.',
  'Inventory required scripts, fonts and payment providers. Test a report-only policy, then enforce only reviewed sources.',
  "Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self'");
register(['MISSING_FRAME_OPTIONS', 'INVALID_FRAME_OPTIONS'], 'Browser protection', 'Prevent unwanted embedding',
  'Another site could place your page under a misleading button.',
  'A visitor trying to play a video could click a hidden account action instead.',
  'Check whether partners embed this page. If only your site needs to frame it, restrict frames to the same origin.',
  'X-Frame-Options: SAMEORIGIN');
register(['MISSING_CONTENT_TYPE_OPTIONS'], 'Browser protection', 'Prevent file type guessing',
  'A browser may interpret a file differently from the type your server declared.',
  'A customer upload could be treated as active content when other safeguards are missing.',
  'Correct the Content-Type of scripts and stylesheets before disabling browser guessing.',
  'X-Content-Type-Options: nosniff');
register(['MISSING_REFERRER_POLICY', 'WEAK_REFERRER_POLICY'], 'Privacy', 'Limit page details shared with other sites',
  'External links may reveal more of the current address than intended.',
  'A partner could receive a private order reference in the referring URL on a permissive browser.',
  'Send only the origin across sites and check analytics integrations.',
  'Referrer-Policy: strict-origin-when-cross-origin');
register(['MISSING_PERMISSIONS_POLICY', 'WEAK_PERMISSIONS_POLICY'], 'Browser protection', 'Limit access to device features',
  'Embedded content may be able to request device features your site never uses.',
  'An embedded widget could ask a visitor for location access, creating a confusing permission prompt.',
  'Identify features your site needs. Disable only unused capabilities and test video or map widgets.',
  'Permissions-Policy: camera=(), microphone=(), geolocation=()');
register(['SQL_INJECTION', 'SQL_INJECTION_SYNTAX_ANOMALY', 'RULE_ACTIVE_SQLI_ANOMALY', 'SQLI'], 'Injection',
  'Possible database query manipulation', 'Input may change how the database interprets a request.',
  'A search field could return records belonging to other customers.',
  'Use parameterized queries for all data values and allow only known column names for sorting.');
register(['XSS', 'CROSS_SITE_SCRIPTING', 'CROSS_SITE_SCRIPTING_REFLECTED', 'RULE_ACTIVE_XSS_CANARY'], 'Injection',
  'Possible script injection (XSS)', 'Text submitted by a visitor may be treated as page code.',
  'A shared search link could change the page a customer sees and display a misleading form.',
  'Render text through escaped template values. Sanitize permitted rich text and avoid inserting raw HTML.');
register(['PATH_TRAVERSAL', 'PATH_TRAVERSAL_ANOMALY', 'RULE_ACTIVE_PATH_TRAVERSAL'], 'File access',
  'Possible access outside the intended folder', 'A file request might reach private server files.',
  'A document download could return another customer’s invoice.',
  'Map approved file IDs to known paths and verify access to each file before returning it.');
register(['OPEN_REDIRECT', 'OPEN_REDIRECT_UNVALIDATED', 'RULE_ACTIVE_OPEN_REDIRECT'], 'Redirect',
  'Unrestricted redirect destination', 'A trusted link on your domain may send visitors to another site.',
  'A customer following a sign-in link could land on an imitation login screen.',
  'Use local destinations or an explicit list of trusted origins and reject unexpected destinations.');
register(['INSECURE_COOKIE_ATTRIBUTES', 'COOKIE_MISSING_SECURE', 'COOKIE_MISSING_HTTPONLY', 'COOKIE_MISSING_SAMESITE',
  'INVALID_SAMESITE_ATTRIBUTE', 'COOKIE_SECURITY_FLAGS', 'RULE_PASSIVE_COOKIES'], 'Cookies',
  'Review cookie protections', 'A login cookie may be available in more situations than intended.',
  'A browser could include a session cookie with an unexpected cross-site request.',
  'For server-managed login cookies, review Secure, HttpOnly and SameSite. Test sign-in callbacks and embedded flows.');
register(['SERVER_VERSION_DISCLOSURE', 'X_POWERED_BY_DISCLOSURE', 'SERVER_BANNER_DISCLOSURE', 'RULE_PASSIVE_DISCLOSURE'],
  'Disclosure', 'Server software details are visible', 'Public responses may reveal the software running your site.',
  'Anyone loading a page could learn the exact server version from its headers.',
  'Remove optional version banners at the server or proxy and keep the software patched.');
register(['DEBUG_ENDPOINT_DISCLOSURE', 'STACK_TRACE_DISCLOSURE', 'EXPOSED_SENSITIVE_FILE'], 'Disclosure',
  'Internal details may be public', 'A public response may contain private configuration or debugging details.',
  'An error page could reveal internal file names to a customer.',
  'Restrict access to internal files and diagnostics. Return a generic error page and review any exposed secrets.');
register(['MISSING_SECURITY_HEADERS', 'RULE_PASSIVE_HEADERS'], 'Headers', 'Review browser security headers',
  'Some browser safeguards may be missing or too permissive.',
  'Two pages on the same website could apply different rules for embedded content.',
  'Check the affected response at your hosting provider and review the policy listed in the finding.');

export function guidanceFor(f: FindingDetail): Guidance {
  const known = guidance.get(f.vulnType) ?? guidance.get(f.ruleId);
  if (known) return known;
  if (f.vulnType?.startsWith('TLS_') || f.ruleId === 'RULE_PASSIVE_TLS') {
    return {
      plainTitle: f.title, category: 'Transport',
      whyItMatters: 'Browsers may have trouble establishing a trusted connection.',
      realWorldImpact: 'A customer could see a browser warning when opening your store.',
      fix: 'Review the certificate name, expiration, chain and protocol settings with your host.',
    };
  }
  return {
    plainTitle: f.title || f.vulnType || f.ruleId,
    category: 'Review',
    whyItMatters: 'Review the recorded behavior to determine who could be affected.',
    realWorldImpact: 'Check whether the affected page handles sensitive data or account changes.',
    fix: 'Ask the owner of this endpoint to review the evidence and the scanner recommendation.',
  };
}

export function cvssBand(score: number) {
  if (!Number.isFinite(score) || score < 0 || score > 10) return 'Unavailable';
  if (score >= 9) return 'Critical';
  if (score >= 7) return 'High';
  if (score >= 4) return 'Medium';
  return score >= 0.1 ? 'Low' : 'None';
}

export function scoreSummary(score: number) {
  const band = cvssBand(score);
  if (band === 'Unavailable') return 'No valid CVSS score was supplied.';
  return score.toFixed(1) + ' out of 10 is ' + band.toLowerCase() +
    ' on the CVSS scale. It measures technical severity. Your site’s exposure and the data involved also matter.';
}

export const isSimulated = (f: FindingDetail) => f.isSimulated || f.dataSource === 'DEMO_FIXTURE';
export const isHeader = (f: FindingDetail) => f.ruleId === 'RULE_PASSIVE_HEADERS' || !!guidanceFor(f).quickFixSnippet;

export function headerTemplate(items: FindingDetail[]) {
  const lines = new Set(items.map(f => guidanceFor(f).quickFixSnippet).filter(Boolean));
  return lines.size ? '/*\n  ' + [...lines].join('\n  ') : '';
}

export function findingsCsv(items: FindingDetail[]) {
  const fields = ['findingId', 'siteId', 'severity', 'cvssScore', 'status', 'confidence', 'title',
    'vulnType', 'ruleId', 'cwe', 'targetUri', 'isSimulated', 'discoveredAt'] as const;
  function escape(value: unknown) {
    const text = String(value ?? '');
    const safe = /^(?:[\t\r\n]|\s*[=+@-])/.test(text) ? "'" + text : text;
    return '"' + safe.replace(/"/g, '""') + '"';
  }
  return [fields.join(','), ...items.map(f =>
    fields.map(key => escape(key === 'isSimulated' ? Boolean(isSimulated(f)) : f[key])).join(',')
  )].join('\r\n');
}

export function markdownReport(items: FindingDetail[], page: number) {
  const clean = (s: string) => String(s ?? '').replace(/[\r\n]+/g, ' ').replace(/[\\`*_<>[\]()#|!]/g, '\\$&');
  const sections = items.map(f => {
    const g = guidanceFor(f);
    return [
      '## ' + (isSimulated(f) ? '[SIMULATED] ' : '') + clean(g.plainTitle),
      '- ' + [f.severity, 'CVSS ' + f.cvssScore, f.status, f.confidence].join(' · '),
      '- Site: ' + clean(f.siteId) + ' · ' + clean(f.targetUri),
      '- Rule: ' + clean(f.ruleId) + ' · ' + clean(f.cwe || ''),
      '- Impact: ' + g.whyItMatters,
      '- Fix: ' + clean(f.remediation || g.fix),
    ].join('\n');
  });
  return ['# Veltrix findings · page ' + page + ' · ' + items.length + ' visible', ...sections].join('\n\n');
}
