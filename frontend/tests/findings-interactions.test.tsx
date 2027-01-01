// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { FindingsPage } from '../src/pages/FindingsPage';
import { AuthProvider } from '../src/features/auth/AuthProvider';
import { clearSession, setStoredSession } from '../src/lib/auth/session';
import { ApiError } from '../src/lib/api/client';
import * as api from '../src/lib/api/endpoints';
import type { FindingDetail } from '../src/lib/api/types';
import { cvssBand, findingsCsv, guidanceFor, headerTemplate, markdownReport } from '../src/lib/finding-guidance';

const finding: FindingDetail = {
  findingId: 'a', siteId: 'website-a', title: 'Missing HSTS', ruleId: 'RULE_PASSIVE_HEADERS',
  vulnType: 'MISSING_HSTS_HEADER', cwe: 'CWE-319', owasp: 'A02', severity: 'MEDIUM', confidence: 'HIGH',
  status: 'OPEN', cvssScore: 3.7, cvssVector: 'CVSS:3.1/example', targetUri: 'https://example.test/',
  evidenceRequest: 'GET /', evidenceResponse: '<img src=x>', curlReproduction: 'example command',
  remediation: 'Review HTTPS', discoveredAt: '2026-01-01T00:00:00Z', updatedAt: '2026-02-01T00:00:00Z',
};
const second: FindingDetail = { ...finding, findingId: 'b', title: 'Missing frame policy', vulnType: 'MISSING_FRAME_OPTIONS' };
let root: Root;
let client: QueryClient;
const text = () => document.body.textContent || '';

beforeEach(async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  // jsdom has no native modal implementation.
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  setStoredSession({ accessToken: 'test', user: {
    orgId: 'org-a', userId: 'analyst', role: 'SECURITY_ANALYST', email: 'user@example.test',
    username: 'analyst', createdAt: finding.discoveredAt,
  } });
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(['websites'], { sites: [{ siteId: finding.siteId, primaryDomain: 'example.test' }] });
  client.setQueryData(['findings', { limit: 50 }], { items: [finding, second], total: 250, nextCursor: 'cursor' });
  vi.spyOn(api, 'fetchFindings').mockResolvedValue({ items: [finding], total: 250 });
  root = createRoot(document.body.appendChild(document.createElement('div')));
  await act(async () => root.render(
    <QueryClientProvider client={client}>
      <AuthProvider><MemoryRouter><FindingsPage /></MemoryRouter></AuthProvider>
    </QueryClientProvider>
  ));
});

afterEach(async () => {
  await act(async () => root.unmount());
  document.body.replaceChildren();
  client.clear();
  clearSession();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function click(label: string) {
  const button = [...document.querySelectorAll('button')].find(el => el.textContent?.includes(label));
  expect(button, label).toBeDefined();
  await act(async () => button!.click());
}

async function select(selector: string, value: string) {
  const field = document.querySelector<HTMLSelectElement>(selector)!;
  await act(async () => {
    field.value = value;
    field.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function waitForText(value: string) {
  await vi.waitFor(async () => {
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 5)); });
    expect(text().includes(value), value).toBe(true);
  });
}

it('switches reading modes, groups by severity and scopes totals to visible rows', async () => {
  expect(text()).toContain('Enforce secure connections');
  expect(text()).toContain('2 of 2 loaded');
  expect(text()).toContain('250 matching server filters');
  expect(text()).toContain('Counts and exports cover visible rows only');
  expect(text()).toContain('Copy combined _headers');
  await click('Technical');
  expect(text()).toContain('Missing HSTS');
  expect(text()).toContain('CVSS:3.1/example');
  await select('[aria-label="Group findings"]', 'By severity');
  expect(text()).toContain('MEDIUM · 2');
  await click('Plain English');
  expect(text()).not.toContain('CVSS:3.1/example');
});

it('uses server cursors, restarts filters on page one, and resets the filter selection', async () => {
  await click('Next');
  await waitForText('Page 2');
  expect(api.fetchFindings).toHaveBeenCalledWith(expect.objectContaining({ cursor: 'cursor' }));
  await select('[aria-label="Site"]', finding.siteId);
  await select('[aria-label="Confidence"]', 'HIGH');
  await select('[aria-label="Severity"]', 'MEDIUM');
  await select('[aria-label="Status"]', 'OPEN');
  expect(api.fetchFindings).toHaveBeenLastCalledWith(expect.objectContaining({
    severity: 'MEDIUM', siteId: finding.siteId, status: 'OPEN', confidence: 'HIGH', cursor: undefined,
  }));
  await click('Reset filters');
  expect(text()).toContain('2 of 2 loaded');
  expect(document.querySelector<HTMLSelectElement>('[aria-label="Site"]')!.value).toBe('');
});

it('keeps page navigation after a local search misses and restores the list on reset', async () => {
  const search = document.querySelector<HTMLInputElement>('input[type=search]')!;
  const setValue = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!;
  await act(async () => {
    setValue.call(search, 'unrelated keyword');
    search.dispatchEvent(new Event('input', { bubbles: true }));
  });
  expect(text()).toContain('No matching findings on this page');
  expect(text()).toContain('Next');
  await click('Reset filters');
  expect(search.value).toBe('');
  expect(text()).toContain('Enforce secure connections');
});

it('copies reviewed header values and reports clipboard failures inline', async () => {
  const writeText = vi.fn().mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('denied'));
  vi.stubGlobal('navigator', { clipboard: { writeText } });
  await click('Copy combined _headers');
  await waitForText('Copied');
  expect(writeText).toHaveBeenCalledWith(headerTemplate([finding, second]));
  await click('Copy Markdown report');
  await waitForText('Clipboard unavailable');
});

it('opens the drawer, switches tabs, renders excerpts as text and closes on Escape', async () => {
  await click('Enforce secure connections');
  expect(text()).toContain('What could happen');
  await click('How to Fix');
  expect(text()).toContain('Strict-Transport-Security: max-age');
  await click('Evidence');
  expect(text()).toContain('<img src=x>');
  expect(document.querySelector('dialog img')).toBeNull();
  await act(async () => {
    document.querySelector('dialog')!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
  });
  expect(document.querySelector('dialog')).toBeNull();
});

it.each(['VERIFIED_GENUINE', 'INTEGRITY_VERIFIED_UNSIGNED', 'DEMO_NOT_VERIFIABLE', 'TAMPER_DETECTED'] as const)(
  'displays server evidence state %s only after verification', async status => {
    vi.spyOn(api, 'verifyFindingEvidence').mockResolvedValue({
      findingId: 'a', status, authenticated: status === 'VERIFIED_GENUINE',
      verified: status === 'VERIFIED_GENUINE' || status === 'INTEGRITY_VERIFIED_UNSIGNED',
      algorithm: 'SHA-256', verifierIdentity: 'test', verifiedAt: finding.discoveredAt, evidenceDigest: null,
    });
    await click('Enforce secure connections');
    await click('Evidence');
    expect(text()).not.toContain(status);
    await click('Verify Evidence Integrity');
    await waitForText(status);
  });

it('keeps the triage draft on conflict and uses the refreshed version for an explicit retry', async () => {
  const update = vi.spyOn(api, 'updateFindingStatus')
    .mockRejectedValueOnce(new ApiError('Conflict', 409, 'CONCURRENT_UPDATE_CONFLICT'))
    .mockResolvedValueOnce({ ...finding, status: 'RESOLVED' });
  vi.spyOn(api, 'fetchFinding').mockResolvedValue({ ...finding, updatedAt: 'new-version', updatedBy: 'another editor' });
  await click('Enforce secure connections');
  await click('Triage');
  await select('dialog select', 'RESOLVED');
  await click('Save changes');
  await waitForText('Someone else updated');
  expect(update).toHaveBeenCalledWith('a', expect.objectContaining({ expectedUpdatedAt: finding.updatedAt }));
  await click('Reload latest');
  await waitForText('another editor');
  expect(update).toHaveBeenCalledTimes(1);
  await click('Save changes');
  await waitForText('Changes saved');
  expect(update).toHaveBeenLastCalledWith('a', expect.objectContaining({ status: 'RESOLVED', expectedUpdatedAt: 'new-version' }));
});

it('escapes exports, separates score from severity, and builds templates from known headers only', () => {
  const unknown = { ...finding, title: '  =SUM(1,2)', ruleId: 'UNKNOWN', vulnType: 'UNKNOWN', remediation: '<script>' };
  expect(findingsCsv([unknown])).toContain("'  =SUM(1,2)");
  expect(markdownReport([unknown], 1)).not.toContain('<script>');
  expect(guidanceFor(unknown).category).toBe('Review');
  expect(headerTemplate([finding, second, finding, unknown]).split('\n')).toHaveLength(3);
  expect([0, 0.1, 3.7, 4, 7, 9, 11].map(cvssBand)).toEqual(['None', 'Low', 'Low', 'Medium', 'High', 'Critical', 'Unavailable']);
});
