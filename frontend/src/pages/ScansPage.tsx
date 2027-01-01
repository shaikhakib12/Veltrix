import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  ScanLine,
  AlertTriangle,
  ShieldCheck,
  Play,
  RefreshCw,
  StopCircle,
  Globe,
  X,
  Lock,
} from 'lucide-react';
import { fetchWebsites, fetchScans, createScan, abortScan } from '../lib/api/endpoints';
import {
  Card,
  Button,
  Badge,
  LoadingPanel,
  EmptyState,
} from '../components/ui/primitives';
import type { Tone } from '../lib/format';
import { Overlay } from '../components/ui/Overlay';
import { useAuth } from '../features/auth/AuthProvider';

const PAGE_SIZE = 50;

const STATUS_TABS = [
  { key: 'ALL', label: 'All Scans' },
  { key: 'RUNNING', label: 'Running' },
  { key: 'COMPLETED', label: 'Completed' },
  { key: 'FAILED', label: 'Failed' },
  { key: 'ABORTED', label: 'Aborted' },
] as const;

type StatusTab = (typeof STATUS_TABS)[number]['key'];

export function ScansPage() {
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const canManage = can(['SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ANALYST']);
  const canAudit = can(['SUPER_ADMIN', 'ORG_ADMIN']);
  const [activeTab, setActiveTab] = useState<StatusTab>('ALL');
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [showLaunchModal, setShowLaunchModal] = useState(false);

  // Form state
  const [selectedSiteId, setSelectedSiteId] = useState('');
  const [selectedProfile, setSelectedProfile] = useState<'PASSIVE_BASELINE' | 'STANDARD_ACTIVE' | 'FULL_AUDIT'>('STANDARD_ACTIVE');
  const [maxDepth, setMaxDepth] = useState(3);
  const [maxPages, setMaxPages] = useState(250);
  const [formError, setFormError] = useState<string | null>(null);
  const [abortError, setAbortError] = useState<string | null>(null);

  const cursor = cursorStack[cursorStack.length - 1];
  const statusFilter = activeTab === 'ALL' ? undefined : activeTab;

  const {
    data: scansPage,
    isLoading: scansLoading,
    isFetching: scansFetching,
    error: scansError,
    refetch: refetchScans,
  } = useQuery({
    queryKey: ['scans', { status: statusFilter, cursor, limit: PAGE_SIZE }],
    queryFn: () => fetchScans({ status: statusFilter, cursor, limit: PAGE_SIZE }),
    refetchInterval: query => query.state.data?.items.some(job =>
      job.status === 'QUEUED' || job.status === 'RUNNING') ? 5000 : false,
  });

  const { data: websitesRes, isLoading: sitesLoading, error: sitesError, refetch: refetchSites } = useQuery({
    queryKey: ['websites'],
    queryFn: () => fetchWebsites(),
  });

  const createMutation = useMutation({
    mutationFn: createScan,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      setCursorStack([undefined]);
      setShowLaunchModal(false);
      setSelectedSiteId('');
      setFormError(null);
    },
    onError: (err: Error) => {
      setFormError(err.message || 'Failed to start scan.');
    },
  });

  const abortMutation = useMutation({
    mutationFn: abortScan,
    onSuccess: () => {
      setAbortError(null);
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
    onError: (err: Error) => {
      setAbortError(err.message || 'Failed to abort scan.');
    },
  });

  const scans = scansPage?.items || [];
  const nextCursor = scansPage?.nextCursor;

  const sites = websitesRes?.sites || [];
  const selectedSite = sites.find((s) => s.siteId === selectedSiteId);
  const isSiteVerified = selectedSite ? selectedSite.status === 'VERIFIED' && !selectedSite.scanBlocked : false;

  const runningCount = scans.filter((s) => s.status === 'RUNNING').length;
  const verifiedSitesCount = sites.filter((s) => s.status === 'VERIFIED' && !s.scanBlocked).length;
  const blockedSitesCount = sites.filter((s) => s.status !== 'VERIFIED' || s.scanBlocked).length;

  const handleTabChange = (tab: StatusTab) => {
    setActiveTab(tab);
    setCursorStack([undefined]);
  };

  const handleAbort = (scanId: string) => {
    setAbortError(null);
    abortMutation.mutate(scanId);
  };

  const handleLaunch = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSite || !isSiteVerified) return;

    createMutation.mutate({
      siteId: selectedSite.siteId,
      profile: selectedProfile,
      maxDepth: Math.min(5, Math.max(1, maxDepth)),
      maxPages: Math.min(1000, Math.max(1, maxPages)),
    });
  };

  const formatStage = (stage: string) => {
    switch (stage) {
      case 'DISCOVERY':
        return 'Recon & DNS Scoping';
      case 'CRAWL':
        return 'Bounded Web Crawler';
      case 'PASSIVE_EVALUATION':
        return 'Passive Security Evaluation';
      case 'ACTIVE_PROBING':
        return 'Non-Destructive Active Probes';
      case 'REPORT_GENERATION':
        return 'Finalizing Evidence Report';
      default:
        return stage;
    }
  };

  const getStageTone = (status: string): Tone => {
    switch (status) {
      case 'RUNNING':
        return 'info';
      case 'COMPLETED':
        return 'success';
      case 'ABORTED':
      case 'FAILED':
        return 'critical';
      default:
        return 'medium';
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-white">
            <ScanLine className="h-5 w-5 text-cyan-400" />
            Vulnerability Scans & Scope Verification
          </h1>
          <p className="text-xs text-slate-400">
            Review progress, completed assessments and any checks that were skipped.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            icon={RefreshCw}
            disabled={scansFetching}
            onClick={() => {
              refetchScans();
              refetchSites();
            }}
          >
            Refresh
          </Button>

          <Button
            variant="primary"
            size="sm"
            icon={Play}
            disabled={!canManage}
            title={canManage ? undefined : 'Requires analyst or administrator access'}
            onClick={() => {
              setShowLaunchModal(true);
              setFormError(null);
            }}
          >
            Launch Scan
          </Button>
        </div>
      </div>

      {/* Engine Status Banner */}
      <div className="flex items-start gap-3 rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3.5">
        <ShieldCheck className="h-5 w-5 text-cyan-400 shrink-0 mt-0.5" />
        <div className="text-xs space-y-1">
          <div className="font-semibold text-cyan-200">
            Scan history · {scansError ? 'Unavailable' : scansLoading ? 'Connecting' : 'Connected'}
          </div>
          <div className="text-slate-300">
            Only verified sites are eligible. Active checks are limited to paths approved by the server.
          </div>
        </div>
      </div>

      {/* Target Asset Scope & Authorization Gate Section */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Globe className="h-4 w-4 text-cyan-400" />
            Target Asset Scope & Authorization Gate
          </h2>
          <span className="text-[11px] font-mono text-slate-500">
            Strict SSRF Scope Enforcement Active
          </span>
        </div>
        <p className="text-xs text-slate-400">
          Scans may only target assets in <strong className="text-emerald-300">VERIFIED</strong> status. Any target pending ownership confirmation is strictly blocked from crawler dispatch.
        </p>

        {sitesLoading ? (
          <LoadingPanel rows={2} />
        ) : sitesError ? (
          <div role="alert" className="text-xs text-rose-300">
            Unable to load website assets. Use Refresh to try again.
          </div>
        ) : sites.length === 0 ? (
          <div className="text-xs text-slate-500 italic py-2">No website assets registered in this organization.</div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
            {sites.map((site) => {
              const eligible = site.status === 'VERIFIED' && !site.scanBlocked;
              return (
                <div
                  key={site.siteId}
                  className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-semibold text-white text-xs truncate">{site.name}</span>
                      <span className="font-mono text-[11px] text-cyan-400 truncate">{site.primaryDomain}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 mt-1">
                      <span className="text-[10px] text-slate-500 font-mono">{site.environment}</span>
                      <Badge tone={eligible ? 'success' : 'critical'}>
                        {site.status}
                      </Badge>
                    </div>
                  </div>

                  {canManage && <div className="shrink-0">
                    {eligible ? (
                      <button
                        type="button"
                        onClick={() => {
                          setFormError(null);
                          setSelectedSiteId(site.siteId);
                          setShowLaunchModal(true);
                        }}
                        className="px-2.5 py-1 text-xs font-semibold rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-500/20"
                      >
                        Scan Asset
                      </button>
                    ) : (
                      <span className="text-[11px] font-mono text-slate-500 flex items-center gap-1">
                        <Lock className="h-3 w-3" />
                        Verification Gate
                      </span>
                    )}
                  </div>}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Card className="p-3">
          <div className="text-slate-400 text-xs">
            {activeTab === 'ALL' ? 'Scans (This Page)' : `${activeTab} Scans (Page)`}
          </div>
          <div className="text-xl font-bold font-mono text-white mt-0.5">{scans.length}</div>
        </Card>
        <Card className="p-3">
          <div className="text-cyan-400 text-xs">Active on Page</div>
          <div className="text-xl font-bold font-mono text-cyan-300 mt-0.5">{runningCount}</div>
        </Card>
        <Card className="p-3">
          <div className="text-emerald-400 text-xs">Scope-Verified Targets</div>
          <div className="text-xl font-bold font-mono text-emerald-300 mt-0.5">{verifiedSitesCount}</div>
        </Card>
        <Card className="p-3">
          <div className="text-rose-400 text-xs">Blocked / Unverified Sites</div>
          <div className="text-xl font-bold font-mono text-rose-300 mt-0.5">{blockedSitesCount}</div>
        </Card>
      </div>

      {/* Scans Table / List */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
          <div className="flex flex-wrap items-center gap-1.5" role="tablist" aria-label="Filter scans by status">
            {STATUS_TABS.map((tab) => (
              <button
                key={tab.key}
                type="button"
                role="tab"
                aria-selected={activeTab === tab.key}
                onClick={() => handleTabChange(tab.key)}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  activeTab === tab.key
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <span className="text-xs text-slate-500 font-mono">
            Emergency Abort SLO: &lt;500ms
          </span>
        </div>

        {(scansError || abortError) && (
          <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>
                {abortError || (scansError instanceof Error ? scansError.message : 'Failed to load scans.')}
              </span>
            </div>
            <Button variant="secondary" size="sm" onClick={() => {
              setAbortError(null);
              refetchScans();
            }}>
              {abortError ? 'Refresh status' : 'Retry'}
            </Button>
          </div>
        )}

        {scansLoading && <LoadingPanel rows={4} />}

        {!scansLoading && !scansError && scans.length === 0 && (
          <EmptyState
            icon={ScanLine}
            title="No Scans Found"
            description={
              !canManage ? 'No scans match this view.' : activeTab === 'ALL'
                ? 'Launch your first authorized vulnerability scan against a verified website.'
                : `No ${activeTab.toLowerCase()} scans found in this organization.`
            }
            action={canManage && (
              <Button variant="primary" size="sm" icon={Play} onClick={() => {
                setFormError(null);
                setShowLaunchModal(true);
              }}>
                Launch Scan
              </Button>
            )}
          />
        )}

        <div className="space-y-3">
          {scans.map((scan) => {
            const tone = getStageTone(scan.status);
            const stage = scan.status === 'COMPLETED' ? 4 : scan.status === 'QUEUED' ? -1 :
              { DISCOVERY: 0, CRAWL: 1, PASSIVE_EVALUATION: 2, ACTIVE_PROBING: 2, REPORT_GENERATION: 3 }[scan.currentStage];
            return (
              <Card key={scan.scanId} className="p-4 space-y-3">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="flex flex-col items-center justify-center h-10 w-10 shrink-0 rounded-lg bg-cyan-500/10 border border-cyan-500/20 font-mono font-bold text-cyan-400">
                      <ScanLine className="h-5 w-5" />
                    </div>

                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                        <span className="break-all font-sans text-base font-semibold text-white">{scan.targetDomain}</span>
                        <Badge tone={tone}>{scan.status}</Badge>
                        <span className="text-slate-400">Profile: {scan.profile}</span>
                      </div>
                      <div className="text-sm font-semibold text-slate-200 mt-0.5 truncate">
                        <span className="font-mono text-xs text-slate-300">{scan.scanId}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    {canManage && scan.status === 'RUNNING' && (
                      <Button
                        variant="danger"
                        size="sm"
                        icon={StopCircle}
                        disabled={abortMutation.isPending}
                        onClick={() => handleAbort(scan.scanId)}
                      >
                        Abort (500ms SLO)
                      </Button>
                    )}
                    <span className="text-xs font-mono text-slate-400">
                      Findings: <strong className="text-amber-400">{scan.findingsCount}</strong>
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap gap-x-5 gap-y-2 border-y border-slate-800 py-3 text-xs tabular-nums">
                  <span>Duration · {scan.durationSeconds != null ? scan.durationSeconds + 's' : '—'}</span>
                  <span>Pages crawled · {scan.metrics?.pagesCrawled ?? '—'}</span>
                  <span>Requests sent · {scan.metrics?.requestsSent ?? '—'}</span>
                </div>

                {scan.error && (
                  <section className="space-y-1 rounded-md border border-rose-500/30 bg-rose-950 p-3 text-xs text-rose-300">
                    <h3 className="font-semibold">Assessment error</h3>
                    <p className="whitespace-pre-wrap break-words font-mono [overflow-wrap:anywhere]">{scan.error}</p>
                  </section>
                )}
                {scan.metrics?.activeProbingSkipped && (
                  <details className="rounded-md border border-slate-800 bg-veltrix-subtle p-3 text-xs">
                    <summary className="cursor-pointer text-sky-300" title="Only server-approved paths can receive active checks.">
                      {scan.metrics.activeProbingSkipped === 'EMPTY_OR_ABSENT_ALLOWLIST'
                        ? 'Active checks skipped · No approved paths for this site'
                        : 'Active checks skipped · View details'}
                    </summary>
                    <p className="mt-2">Passive checks can still run. Active checks require explicit approval for specific paths.</p>
                    <code className="break-all">{scan.metrics.activeProbingSkipped}</code>
                  </details>
                )}
                <ol aria-label="Scan stages" className="flex flex-wrap gap-2 text-xs">
                  {['Recon', 'Crawl', 'Passive checks', 'Evidence', 'Complete'].map((step, index) => {
                    return <li key={step} aria-current={index === stage ? 'step' : undefined}
                      className={index < stage ? 'text-emerald-300' : index === stage ? 'font-semibold text-white' : 'text-slate-400'}>
                      {index > 0 && <span aria-hidden className="mr-2">→</span>}{step}
                    </li>;
                  })}
                </ol>

                {/* Progress bar */}
                <div className="space-y-1.5 pt-1 font-mono text-[11px]">
                  <div className="flex flex-wrap justify-between gap-2 text-slate-300">
                    <span>Stage: <strong className="text-white">{scan.status === 'COMPLETED' ? 'Complete' : scan.status === 'QUEUED' ? 'Queued' : formatStage(scan.currentStage)}</strong></span>
                    <span>{scan.progressPercent}%</span>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-950 overflow-hidden border border-slate-800">
                    <div
                      className={`h-full transition-all duration-500 ${
                        scan.status === 'COMPLETED'
                          ? 'bg-emerald-400'
                          : scan.status === 'ABORTED' || scan.status === 'FAILED'
                          ? 'bg-rose-400'
                          : 'bg-cyan-400'
                      }`}
                      style={{ width: `${scan.progressPercent}%` }}
                    />
                  </div>
                </div>
              </Card>
            );
          })}
        </div>

        {/* Pagination controls */}
        {(cursorStack.length > 1 || nextCursor) && (
          <div className="flex items-center justify-between border-t border-slate-800 pt-3">
            <span className="text-[11px] font-mono text-slate-500">
              Page {cursorStack.length} · showing {scans.length} scans
            </span>
            <div className="flex items-center gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={cursorStack.length === 1 || scansFetching}
                onClick={() => setCursorStack((stack) => stack.slice(0, -1))}
              >
                Previous
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={!nextCursor || scansFetching}
                onClick={() => nextCursor && setCursorStack((stack) => [...stack, nextCursor])}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Launch Scan Modal */}
      {showLaunchModal && (
        <Overlay label="Launch vulnerability scan" onClose={() => setShowLaunchModal(false)}>
          <div className="w-full rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div id="launch-scan-title" className="flex items-center gap-2 text-white font-bold text-base">
                <Play className="h-5 w-5 text-cyan-400" />
                Launch Vulnerability Scan
              </div>
              <button
                type="button"
                aria-label="Close launch scan dialog"
                onClick={() => setShowLaunchModal(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <form onSubmit={handleLaunch} className="space-y-4">
              <div>
                <label htmlFor="scan-target-site" className="block text-xs font-medium text-slate-300 mb-1">
                  Target Website Asset
                </label>
                <select
                  id="scan-target-site"
                  value={selectedSiteId}
                  onChange={(e) => setSelectedSiteId(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
                  required
                >
                  <option value="">Select a registered website asset...</option>
                  {sites.map((s) => (
                    <option key={s.siteId} value={s.siteId}>
                      {s.name} ({s.primaryDomain}) — {s.status}
                    </option>
                  ))}
                </select>
              </div>

              {selectedSite && !isSiteVerified && (
                <div className="flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-300">
                  <Lock className="h-4 w-4 shrink-0 text-amber-400 mt-0.5" />
                  <div>
                    <span className="font-semibold text-amber-200">Domain Verification Required:</span> Active and passive vulnerability probes cannot be launched against unverified targets. Verify domain ownership in Website Details first.
                  </div>
                </div>
              )}

              {selectedSite && isSiteVerified && (
                <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
                  <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400 mt-0.5" />
                  <div>
                    <span className="font-semibold text-emerald-200">Domain Verified:</span> Scanning authorized under strict scope controls and rate limits.
                  </div>
                </div>
              )}

              <div>
                <span className="block text-xs font-medium text-slate-300 mb-1">
                  Scanner Profile
                </span>
                <div className="space-y-2">
                  <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs text-slate-300 cursor-pointer hover:border-slate-700">
                    <input
                      type="radio"
                      name="profile"
                      value="PASSIVE_BASELINE"
                      checked={selectedProfile === 'PASSIVE_BASELINE'}
                      onChange={() => setSelectedProfile('PASSIVE_BASELINE')}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-white">Passive Baseline</div>
                      <div className="text-[11px] text-slate-400">
                        TLS/SSL certificates, HTTP security headers (HSTS, CSP), insecure cookie flags, and server disclosures.
                      </div>
                    </div>
                  </label>

                  <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs text-slate-300 cursor-pointer hover:border-slate-700">
                    <input
                      type="radio"
                      name="profile"
                      value="STANDARD_ACTIVE"
                      checked={selectedProfile === 'STANDARD_ACTIVE'}
                      onChange={() => setSelectedProfile('STANDARD_ACTIVE')}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-white">Standard Active (Safe)</div>
                      <div className="text-[11px] text-slate-400">
                        Includes Passive Baseline + Non-destructive Reflected XSS canary tokens and Open Redirect probes on server-approved prefixes.
                      </div>
                    </div>
                  </label>

                  <label className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/40 p-2.5 text-xs text-slate-300 cursor-pointer hover:border-slate-700">
                    <input
                      type="radio"
                      name="profile"
                      value="FULL_AUDIT"
                      disabled={!canAudit}
                      checked={selectedProfile === 'FULL_AUDIT'}
                      onChange={() => setSelectedProfile('FULL_AUDIT')}
                      className="mt-0.5"
                    />
                    <div>
                      <div className="font-semibold text-white">Full Security Audit</div>
                      <div className="text-[11px] text-slate-400">
                        Bounded crawler + Passive evaluation + SQL injection anomaly probes + Path traversal &amp; sensitive files checks (requires Admin).
                      </div>
                    </div>
                  </label>
                </div>
              </div>

              {/* Crawler Depth & Limits (matched to backend CreateScanSchema) */}
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="scan-max-depth" className="block text-[11px] font-medium text-slate-400 mb-1">
                    Max Crawl Depth (1–5)
                  </label>
                  <input
                    id="scan-max-depth"
                    type="number"
                    min={1}
                    max={5}
                    value={maxDepth}
                    onChange={(e) => setMaxDepth(Number(e.target.value))}
                    className="w-full rounded bg-slate-950 border border-slate-800 px-3 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div>
                  <label htmlFor="scan-max-pages" className="block text-[11px] font-medium text-slate-400 mb-1">
                    Max Crawl Pages (1–1000)
                  </label>
                  <input
                    id="scan-max-pages"
                    type="number"
                    min={1}
                    max={1000}
                    value={maxPages}
                    onChange={(e) => setMaxPages(Number(e.target.value))}
                    className="w-full rounded bg-slate-950 border border-slate-800 px-3 py-1.5 text-white font-mono text-xs focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              {formError && (
                <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
                  <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                  <span>{formError}</span>
                </div>
              )}

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-800">
                <Button variant="ghost" size="sm" type="button" onClick={() => setShowLaunchModal(false)}>
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  size="sm"
                  type="submit"
                  disabled={!selectedSite || !isSiteVerified || createMutation.isPending}
                  icon={Play}
                >
                  {createMutation.isPending ? 'Launching...' : 'Start Assessment'}
                </Button>
              </div>
            </form>
          </div>
        </Overlay>
      )}
    </div>
  );
}
