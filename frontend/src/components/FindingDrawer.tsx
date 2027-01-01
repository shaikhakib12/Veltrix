import { useEffect, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Check, Copy, ShieldCheck, X } from 'lucide-react';
import { Overlay } from './ui/Overlay';
import { useAuth } from '../features/auth/AuthProvider';
import { fetchFinding, updateFindingStatus, verifyFindingEvidence } from '../lib/api/endpoints';
import type { EvidenceVerificationResult, FindingDetail, FindingStatus } from '../lib/api/types';
import { cvssBand, guidanceFor, isSimulated, scoreSummary } from '../lib/finding-guidance';
import { Badge, Button, SeverityBadge, StatusBadge } from './ui/primitives';

export const statuses: FindingStatus[] = ['OPEN', 'IN_REMEDIATION', 'RESOLVED', 'FALSE_POSITIVE', 'ACCEPTED_RISK'];

export function CopyButton({ text, label, disabled }: { text: string; label: string; disabled?: boolean }) {
  const { mutate, isPending, isSuccess, isError, reset } = useMutation({
    mutationFn: async () => navigator.clipboard.writeText(text),
  });
  useEffect(() => {
    reset();
  }, [text, reset]);
  useEffect(() => {
    if (!isSuccess) return;
    const timer = setTimeout(reset, 2000);
    return () => clearTimeout(timer);
  }, [isSuccess, reset]);
  return (
    <span className="inline-flex flex-wrap items-center gap-2" aria-live="polite">
      <Button type="button" size="sm" icon={isSuccess ? Check : Copy}
        disabled={disabled || isPending || !text} onClick={() => mutate()}>
        {isSuccess ? 'Copied' : label}
      </Button>
      {isError && <span role="alert" className="text-xs text-rose-300">Clipboard unavailable. Check browser permissions.</span>}
    </span>
  );
}

export function Risk({ finding: f }: { finding: FindingDetail }) {
  const band = cvssBand(f.cvssScore);
  const tone = { Critical: 'critical', High: 'high', Medium: 'medium', Low: 'low', None: 'neutral', Unavailable: 'neutral' } as const;
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      <SeverityBadge severity={f.severity} />
      <span title={scoreSummary(f.cvssScore)} aria-label={scoreSummary(f.cvssScore)}>
        <Badge tone={tone[band]}>CVSS {band === 'Unavailable' ? '—' : f.cvssScore.toFixed(1)}</Badge>
      </span>
    </span>
  );
}

function Excerpt({ label, value, copy }: { label: string; value?: string; copy?: string }) {
  return (
    <section className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{label}</h3>
        {value && copy && <CopyButton text={value} label={copy} />}
      </div>
      <pre className="whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-5 text-slate-200">{value || 'Unavailable'}</pre>
    </section>
  );
}

const results = {
  VERIFIED_GENUINE: ['success', 'The digest matches and the server authenticated the evidence.'],
  INTEGRITY_VERIFIED_UNSIGNED: ['info', 'The digest matches. The origin of this unsigned evidence is unconfirmed.'],
  DEMO_NOT_VERIFIABLE: ['medium', 'This simulated record has no verifiable evidence.'],
  TAMPER_DETECTED: ['critical', 'Integrity verification failed. Review the original capture before relying on it.'],
} as const;

function Verification({ result }: { result: EvidenceVerificationResult }) {
  const verdict = results[result.status];
  if (!verdict || (result.status === 'VERIFIED_GENUINE' && (!result.verified || !result.authenticated)) ||
      (result.status === 'INTEGRITY_VERIFIED_UNSIGNED' && !result.verified)) {
    return <p role="alert">The server returned an inconsistent verification result.</p>;
  }
  return (
    <div role="status" className="space-y-2">
      <Badge tone={verdict[0]}>{result.status}</Badge>
      <p>{verdict[1]}</p>
      {result.reason && <p>{result.reason}</p>}
      <p className="text-xs">{result.verifierIdentity} · {result.verifiedAt}</p>
    </div>
  );
}

const tabs = ['Overview', 'How to Fix', 'Evidence', 'Triage'] as const;

export function FindingDrawer({ finding, close }: { finding: FindingDetail; close: () => void }) {
  const [tab, setTab] = useState<typeof tabs[number]>('Overview');
  const [record, setRecord] = useState(finding);
  const [status, setStatus] = useState(finding.status);
  const [note, setNote] = useState(finding.justification ?? '');
  const { can } = useAuth();
  const writable = can(['SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ANALYST']);
  const queryClient = useQueryClient();
  const guide = guidanceFor(record);
  const verify = useMutation({ mutationFn: () => verifyFindingEvidence(record.findingId) });
  const save = useMutation({
    mutationFn: () => updateFindingStatus(record.findingId, {
      status,
      justification: note.trim() || (record.justification ? '' : undefined),
      expectedUpdatedAt: record.updatedAt,
    }),
    onSuccess: updated => {
      setRecord(updated);
      setStatus(updated.status);
      setNote(updated.justification ?? '');
      queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
  });
  const conflict = save.error && 'status' in save.error && save.error.status === 409;
  const reload = useMutation({
    mutationFn: () => fetchFinding(record.findingId),
    onSuccess: latest => {
      setRecord(latest);
      verify.reset();
      save.reset();
      queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
  });

  return (
    <Overlay label={guide.plainTitle} onClose={close} drawer>
      <div className="flex h-full flex-col text-sm leading-6 [overflow-wrap:anywhere]">
        <header className="shrink-0 space-y-3 border-b border-slate-800 px-4 pt-5 sm:px-6">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-2">
              <Risk finding={record} />
              <h2 className="max-h-[18dvh] overflow-y-auto text-lg font-semibold">{guide.plainTitle}</h2>
              {isSimulated(record) && <Badge tone="medium">Simulated demo</Badge>}
            </div>
            <Button size="sm" icon={X} aria-label="Close drawer" onClick={close} />
          </div>
          <div role="tablist" aria-label="Finding details" className="flex justify-between gap-1">
            {tabs.map((name, index) => (
              <button key={name} role="tab" id={'tab-' + index} aria-controls="finding-panel"
                aria-selected={name === tab} tabIndex={name === tab ? 0 : -1}
                onKeyDown={e => {
                  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
                  const next = (index + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length;
                  setTab(tabs[next]);
                  document.getElementById('tab-' + next)?.focus();
                }}
                onClick={() => setTab(name)}
                className="border-b-2 border-transparent py-3 text-xs font-medium aria-selected:border-white aria-selected:text-white sm:px-3 sm:text-sm">
                {name}
              </button>
            ))}
          </div>
        </header>
        <div key={tab} role="tabpanel" id="finding-panel" aria-labelledby={'tab-' + tabs.indexOf(tab)}
          tabIndex={0} className="min-h-0 flex-1 space-y-5 overflow-y-auto p-4 sm:p-6">
          {tab === 'Overview' && <>
            <section><h3 className="font-semibold">Why this matters</h3>{guide.whyItMatters}</section>
            <section><h3 className="font-semibold">What could happen</h3>{guide.realWorldImpact}</section>
            <section className="space-y-2 rounded-lg border border-slate-800 bg-veltrix-subtle p-4">
              <h3 className="font-semibold">Risk and confidence</h3>
              <p>{scoreSummary(record.cvssScore)}</p>
              <p>The scanner rated this finding {record.severity.toLowerCase()}. Its priority can differ from the numeric score.</p>
              {guide.quickFixSnippet && <p>Browser safeguards reduce the impact of other weaknesses. A missing header alone does not show that anyone compromised your site.</p>}
              <Badge>Confidence · {record.confidence}</Badge>
            </section>
            <Excerpt label="Affected URL" value={record.targetUri} />
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
              {Object.entries({ Site: record.siteId, Finding: record.title, Rule: record.ruleId, Type: record.vulnType,
                Parameter: record.targetParameter, CWE: record.cwe, OWASP: record.owasp, 'CVSS vector': record.cvssVector,
                Discovered: record.discoveredAt }).map(([key, value]) => value &&
                  <div key={key} className="contents"><dt>{key}</dt><dd className="font-mono text-white">{value}</dd></div>)}
            </dl>
          </>}
          {tab === 'How to Fix' && <>
            <ol className="list-decimal space-y-4 pl-5 marker:font-semibold">
              <li>Reproduce the affected page’s normal behavior in staging and save the current configuration.</li>
              <li>{guide.fix}</li>
              <li>Check sign-in, forms and embedded content. After deployment, repeat the authorized assessment and review the result.</li>
            </ol>
            {record.remediation && <section><h3 className="font-semibold">Scanner recommendation</h3>{record.remediation}</section>}
            {guide.quickFixSnippet && <Excerpt label="Example response header" value={guide.quickFixSnippet} copy="Copy header" />}
          </>}
          {tab === 'Evidence' && <>
            <Excerpt label="SHA-256 digest" value={verify.data?.evidenceDigest ?? record.evidenceDigest} />
            <Button icon={ShieldCheck} disabled={verify.isPending} onClick={() => verify.mutate()}>
              {verify.isPending ? 'Verifying…' : 'Verify Evidence Integrity'}
            </Button>
            {verify.isError && <p role="alert">{verify.error.message}</p>}
            {verify.data && (verify.data.findingId === record.findingId
              ? <Verification result={verify.data} />
              : <p role="alert">The result belongs to a different finding. Verify again.</p>)}
            <Excerpt label="Request excerpt" value={record.evidenceRequest} />
            <Excerpt label="Response excerpt" value={record.evidenceResponse} />
            <Excerpt label="Reproduction" value={record.curlReproduction} copy="Copy cURL" />
          </>}
          {tab === 'Triage' && <>
            <StatusBadge status={record.status} />
            <p>Last update · {record.updatedAt || 'Time unavailable'}<br />Updated by · {record.updatedBy || 'Unavailable'}</p>
            {record.justification && <p>Current note · {record.justification}</p>}
            {writable ? <>
              {!record.updatedAt && <p className="text-amber-300">No record version was supplied. Concurrent edits cannot be detected automatically.</p>}
              <label className="block">New status
                <select className="vx-input mt-1" value={status} disabled={save.isPending}
                  onChange={e => { setStatus(e.target.value as FindingStatus); if (save.isSuccess) save.reset(); }}>
                  {statuses.map(s => <option key={s} value={s}>{s.replaceAll('_', ' ')}</option>)}
                </select>
              </label>
              <label className="block">Justification (optional)
                <textarea className="vx-input mt-1 h-28" maxLength={1000} value={note} disabled={save.isPending}
                  onChange={e => { setNote(e.target.value); if (save.isSuccess) save.reset(); }} />
              </label>
              {conflict ? <div role="alert" className="space-y-2 text-amber-300">
                <p>Someone else updated this finding. Reload the latest version and compare it with your draft before saving.</p>
                <Button disabled={reload.isPending} onClick={() => reload.mutate()}>Reload latest</Button>
                {reload.error && <p>{reload.error.message}</p>}
              </div> : save.error && <p role="alert" className="text-rose-300">{save.error.message}</p>}
              <Button variant="primary" disabled={save.isPending || !!conflict} onClick={() => save.mutate()}>
                {save.isPending ? 'Saving…' : 'Save changes'}
              </Button>
              {save.isSuccess && <p role="status" className="text-emerald-300">Changes saved</p>}
            </> : <p>You have read-only access to this finding.</p>}
          </>}
        </div>
      </div>
    </Overlay>
  );
}
