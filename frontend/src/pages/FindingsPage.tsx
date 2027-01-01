import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ChevronRight, Download, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { fetchFindings, fetchWebsites } from '../lib/api/endpoints';
import type { FindingDetail } from '../lib/api/types';
import { findingsCsv, guidanceFor, headerTemplate, isHeader, isSimulated, markdownReport } from '../lib/finding-guidance';
import { Badge, Button, Card, EmptyState, ErrorState, Skeleton, StatusBadge } from '../components/ui/primitives';
import { CopyButton, FindingDrawer, Risk, statuses } from '../components/FindingDrawer';

export type { FindingDetail };

const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const confidenceLevels = ['CONFIRMED', 'HIGH', 'MEDIUM', 'LOW'];
const defaults = { severity: '', status: '', confidence: '', siteId: '' };
const groups = ['Flat list', 'By site', 'By category', 'By severity'] as const;
type Group = typeof groups[number];

function groupRows(items: FindingDetail[], group: Group) {
  const buckets = new Map<string, FindingDetail[]>();
  for (const f of items) {
    const label = {
      'By site': f.siteId,
      'By severity': f.severity,
      'By category': isHeader(f) ? 'Security Headers Hardening' : guidanceFor(f).category,
      'Flat list': '',
    }[group];
    const bucket = buckets.get(label) ?? [];
    bucket.push(f);
    buckets.set(label, bucket);
  }
  const rows = [...buckets];
  if (group === 'By severity') rows.sort(([a], [b]) => severities.indexOf(a) - severities.indexOf(b));
  return rows;
}

function Summary({ items }: { items: FindingDetail[] }) {
  const counts = [
    ['Total open', items.filter(f => f.status === 'OPEN').length, 'text-white'],
    ['Critical & high', items.filter(f => ['CRITICAL', 'HIGH'].includes(f.severity)).length, 'text-rose-300'],
    ['Medium', items.filter(f => f.severity === 'MEDIUM').length, 'text-amber-300'],
    ['Low / info', items.filter(f => ['LOW', 'INFORMATIONAL'].includes(f.severity)).length, 'text-sky-300'],
    ['Resolved', items.filter(f => f.status === 'RESOLVED').length, 'text-emerald-300'],
  ] as const;
  return (
    <dl className="grid grid-cols-2 gap-2 sm:grid-cols-5">
      {counts.map(([label, count, color]) => (
        <div key={label} className="vx-card p-3 last:col-span-2 sm:last:col-span-1 sm:p-4">
          <dt className="text-xs font-medium text-slate-300">{label}</dt>
          <dd className={'mt-1 text-2xl font-semibold tabular-nums ' + color}>{count}</dd>
        </div>
      ))}
    </dl>
  );
}

function exportPage(items: FindingDetail[], page: number) {
  const blob = new Blob([findingsCsv(items)], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'veltrix-findings-page-' + page + '.csv';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export function FindingsPage() {
  const [filters, setFilters] = useState(defaults);
  const [search, setSearch] = useState('');
  const [group, setGroup] = useState<Group>('Flat list');
  const [technical, setTechnical] = useState(false);
  const [selected, setSelected] = useState<FindingDetail | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const page = cursors.length + 1;
  const params = {
    siteId: filters.siteId || undefined, severity: filters.severity || undefined,
    status: filters.status || undefined, confidence: filters.confidence || undefined,
    limit: 50, cursor: cursors.at(-1),
  };
  const query = useQuery({ queryKey: ['findings', params], queryFn: () => fetchFindings(params) });
  const websites = useQuery({ queryKey: ['websites'], queryFn: fetchWebsites });
  const sites = new Map(websites.data?.sites.map(site => [site.siteId, site.primaryDomain]));
  const items = query.data?.items ?? [];
  for (const item of items) if (!sites.has(item.siteId)) sites.set(item.siteId, item.siteId);
  if (filters.siteId && !sites.has(filters.siteId)) sites.set(filters.siteId, filters.siteId);
  const term = search.trim().toLowerCase();
  const visible = items.filter(f => {
    const g = guidanceFor(f);
    return [f.title, g.plainTitle, g.category, f.vulnType, f.ruleId, f.cwe, f.targetUri, sites.get(f.siteId)]
      .join(' ').toLowerCase().includes(term);
  });
  const next = query.data?.nextCursor;
  // Some adapters only report the page size. Only display a larger server count as a total.
  const total = query.data?.total;
  const reportedTotal = total != null && total > items.length ? total : undefined;
  const filtered = Boolean(term || Object.values(filters).some(Boolean));
  const controls = [
    ['severity', 'Severity', severities], ['status', 'Status', statuses],
    ['confidence', 'Confidence', confidenceLevels], ['siteId', 'Site', [...sites.keys()]],
  ] as const;
  const bundles = groupRows(visible.filter(f => isHeader(f) && !isSimulated(f) &&
    ['OPEN', 'IN_REMEDIATION'].includes(f.status)), 'By site');
  const reset = () => {
    setFilters(defaults);
    setCursors([]);
    setSearch('');
  };

  return (
    <div className="min-w-0 space-y-5">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Vulnerability Findings</h1>
          <p className="mt-1 text-sm">Evidence Ledger · Review risks and fixes by site.</p>
        </div>
        <div className={items.length ? 'flex flex-wrap gap-2' : 'flex flex-wrap gap-2 max-sm:hidden'}>
          <Button size="sm" icon={RefreshCw} aria-label="Refresh findings" disabled={query.isFetching}
            onClick={() => query.refetch()} />
          <Button size="sm" icon={Download} disabled={!visible.length || query.isError}
            onClick={() => exportPage(visible, page)}>Export CSV</Button>
          <CopyButton label="Copy Markdown report" text={markdownReport(visible, page)} disabled={!visible.length || query.isError} />
        </div>
      </header>

      <Card className="space-y-3 p-3 sm:p-4">
        <div className="grid grid-cols-2 gap-2 lg:grid-cols-4 xl:grid-cols-[1.6fr_repeat(4,minmax(0,1fr))]">
          <label className="relative col-span-2 lg:col-span-4 xl:col-span-1">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2" />
            <input type="search" className="vx-input pl-9" placeholder="Search this page" aria-label="Search this page"
              value={search} onChange={e => setSearch(e.target.value)} />
          </label>
          {controls.map(([key, label, options]) => (
            <select className="vx-input min-w-0 truncate rounded-full" aria-label={label} key={key} value={filters[key]}
              onChange={e => { setFilters({ ...filters, [key]: e.target.value }); setCursors([]); }}>
              <option value="">{label} · All</option>
              {options.map(option => <option key={option} value={option}>
                {key === 'siteId' ? sites.get(option) : option.replaceAll('_', ' ')}
              </option>)}
            </select>
          ))}
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="contents sm:flex sm:flex-wrap sm:items-center sm:gap-2">
            <div role="group" aria-label="Reading mode" className="flex rounded-md border border-slate-800 bg-veltrix-chrome p-1">
              {['Plain English', 'Technical'].map((mode, index) => (
                <button key={mode} aria-pressed={technical === Boolean(index)} onClick={() => setTechnical(index === 1)}
                  className="rounded px-3 py-1.5 text-xs font-medium aria-pressed:bg-veltrix-subtle aria-pressed:text-white">{mode}</button>
              ))}
            </div>
            <select className="vx-input w-auto" aria-label="Group findings" value={group} onChange={e => setGroup(e.target.value as Group)}>
              {groups.map(name => <option key={name}>{name}</option>)}
            </select>
          </div>
          <Button size="sm" variant="ghost" onClick={reset}>Reset filters</Button>
        </div>
        {websites.isError && <p className="text-xs text-amber-300">Site directory unavailable. Showing site IDs from this page. <button className="underline" onClick={() => websites.refetch()}>Retry</button></p>}
      </Card>

      {query.isLoading ? <div role="status" aria-label="Loading findings" className="space-y-3">
        {[0, 1, 2, 3].map(i => <Skeleton key={i} className="h-24" />)}
      </div> : query.isError ? <ErrorState message={query.error.message} onRetry={() => query.refetch()} /> :
      <>
        <div className="space-y-2">
          <p className="text-xs" aria-live="polite">
            Page {page} · {visible.length} of {items.length} loaded
            {reportedTotal && <> · {reportedTotal} matching server filters</>}
            {visible.length > 0 && <> · Counts and exports cover visible rows only.</>}
          </p>
          {visible.length > 0 && <Summary items={visible} />}
        </div>
        {bundles.map(([siteId, rows]) => {
          const snippet = headerTemplate(rows);
          if (rows.length < 2 || !snippet) return null;
          return <Card key={siteId} className="space-y-2 p-4 text-xs [overflow-wrap:anywhere]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-semibold">Security Headers Hardening · {sites.get(siteId)} · {rows.length} findings</h2>
              <CopyButton label="Copy combined _headers" text={snippet} />
            </div>
            <details><summary className="cursor-pointer">Review site-wide template before applying</summary>
              <p className="my-2">Merge with existing headers for static assets. Check route scope, browser features and policy compatibility in staging. Report-only policies log violations without enforcing them.</p>
              <pre className="whitespace-pre-wrap break-all">{snippet}</pre>
            </details>
          </Card>;
        })}
        {!visible.length && <Card>
          <EmptyState icon={ShieldCheck} title={filtered || page > 1 ? 'No matching findings on this page' : 'No Security Findings Recorded'}
            description={filtered ? 'Clear filters or search another page.' : 'Run a baseline assessment on a verified website to collect findings.'}
            action={<Link className="text-sm font-medium text-white underline underline-offset-4" to="/scans">Go to Scans</Link>} />
        </Card>}
        {groupRows(visible, group).map(([name, rows]) => (
          <section key={name} className="space-y-2">
            {name && <h2 className="break-words text-sm font-semibold">{group === 'By site' ? sites.get(name) : name} · {rows.length}</h2>}
            <Card className="divide-y divide-slate-800">
              <div className="hidden grid-cols-[9rem_minmax(0,1fr)_9rem_1rem] gap-3 bg-veltrix-subtle px-4 py-3 text-xs font-medium lg:grid">
                <span>Severity / CVSS</span><span>Finding and affected page</span><span>Triage</span>
              </div>
              {rows.map(f => {
                const g = guidanceFor(f);
                return (
                  <button key={f.findingId} onClick={() => setSelected(f)}
                    className="grid w-full min-w-0 grid-cols-[minmax(0,1fr)_auto] items-center gap-3 p-4 text-left transition hover:bg-white/5 focus-visible:-outline-offset-2 lg:grid-cols-[9rem_minmax(0,1fr)_9rem_auto]">
                    <span className="col-span-2 lg:col-span-1"><Risk finding={f} /></span>
                    <span className="min-w-0 space-y-1.5 [overflow-wrap:anywhere]">
                      <span title={f.title} className="block text-sm font-semibold text-white">{technical ? f.title : g.plainTitle}</span>
                      <span className="block text-[13px] leading-5">{technical ? f.cvssVector || 'Vector unavailable' : g.whyItMatters}</span>
                      <span className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge>{g.category}</Badge>
                        {isHeader(f) && <Badge>Security Headers Hardening</Badge>}
                        {isSimulated(f) && <Badge tone="medium">SIMULATED DEMO</Badge>}
                        <span className="font-mono" title={f.vulnType}>{f.ruleId}</span>
                        {f.cwe && <span className="font-mono" title={f.cwe}>{technical ? f.cwe : f.cwe.split(':')[0]}</span>}
                      </span>
                      <span className="block text-xs">{sites.get(f.siteId)} · {f.targetUri}</span>
                      {technical && <span className="block font-mono text-xs">{f.vulnType}</span>}
                    </span>
                    <span className="col-start-1 flex flex-wrap items-center gap-2 lg:col-start-auto lg:flex-col lg:items-start">
                      <StatusBadge status={f.status} />
                      <span className="text-xs">Confidence · {f.confidence}</span>
                    </span>
                    <ChevronRight aria-hidden className="col-start-2 row-start-2 h-4 w-4 lg:col-start-auto lg:row-start-auto" />
                  </button>
                );
              })}
            </Card>
          </section>
        ))}
      </>}
      {(page > 1 || next) && <nav aria-label="Findings pages" className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <Button size="sm" disabled={page === 1 || query.isFetching} onClick={() => setCursors(cursors.slice(0, -1))}>Previous</Button>
        Page {page}
        <Button size="sm" disabled={!next || query.isFetching} onClick={() => next && setCursors([...cursors, next])}>Next</Button>
      </nav>}
      {selected && <FindingDrawer key={selected.findingId} finding={selected} close={() => setSelected(null)} />}
    </div>
  );
}
