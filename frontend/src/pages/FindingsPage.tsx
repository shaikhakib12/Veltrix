import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Bug,
  Download,
  Search,
  ShieldAlert,
  Terminal,
  Copy,
  Check,
  X,
  ShieldCheck,
  FileCode,
  RefreshCw,
  Sparkles,
  AlertTriangle,
} from 'lucide-react';
import {
  fetchFindings,
  updateFindingStatus,
  verifyFindingEvidence,
} from '../lib/api/endpoints';
import type {
  EvidenceVerificationResult,
  FindingDetail,
  FindingStatus,
} from '../lib/api/types';
import { useAuth } from '../features/auth/AuthProvider';
import {
  Card,
  Button,
  Badge,
  SeverityBadge,
  EmptyState,
  LoadingPanel,
} from '../components/ui/primitives';

export { type FindingDetail };

const PAGE_SIZE = 50;

const SEVERITY_OPTIONS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
const STATUS_OPTIONS: Array<'ALL' | FindingStatus> = [
  'ALL',
  'OPEN',
  'IN_REMEDIATION',
  'RESOLVED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
];

function escapeCsvCell(value: unknown): string {
  const str = String(value ?? '');
  // Neutralize spreadsheet formula injection characters
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function FindingsPage() {
  const queryClient = useQueryClient();
  const { can } = useAuth();
  const canTriage = can(['SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ANALYST']);

  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | FindingStatus>('ALL');
  const [cursorStack, setCursorStack] = useState<Array<string | undefined>>([undefined]);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedFinding, setSelectedFinding] = useState<FindingDetail | null>(null);
  const [copied, setCopied] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [verificationState, setVerificationState] = useState<EvidenceVerificationResult | null>(null);

  const cursor = cursorStack[cursorStack.length - 1];
  const severityParam = severityFilter !== 'ALL' ? severityFilter : undefined;
  const statusParam = statusFilter !== 'ALL' ? statusFilter : undefined;

  const {
    data: findingsPage,
    isLoading,
    isFetching,
    error,
    refetch,
  } = useQuery({
    queryKey: ['findings', { severity: severityParam, status: statusParam, cursor, limit: PAGE_SIZE }],
    queryFn: () =>
      fetchFindings({
        severity: severityParam,
        status: statusParam,
        cursor,
        limit: PAGE_SIZE,
      }),
  });

  const statusMutation = useMutation({
    mutationFn: ({ findingId, status }: { findingId: string; status: FindingStatus }) =>
      updateFindingStatus(findingId, { status }),
    onSuccess: (updated) => {
      setActionError(null);
      setSelectedFinding((prev) =>
        prev && prev.findingId === updated.findingId ? { ...prev, status: updated.status } : prev
      );
      queryClient.invalidateQueries({ queryKey: ['findings'] });
    },
    onError: (err: Error) => {
      setActionError(err.message || 'Failed to update finding status.');
    },
  });

  const verifyMutation = useMutation({
    mutationFn: (findingId: string) => verifyFindingEvidence(findingId),
    onSuccess: (result) => {
      setActionError(null);
      setVerificationState(result);
    },
    onError: (err: Error) => {
      setActionError(err.message || 'Failed to verify finding evidence.');
    },
  });

  const findings = findingsPage?.items || [];
  const nextCursor = findingsPage?.nextCursor;

  const filtered = findings.filter((f) => {
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const matchTitle = f.title.toLowerCase().includes(q);
      const matchType = f.vulnType.toLowerCase().includes(q);
      const matchUri = f.targetUri.toLowerCase().includes(q);
      const matchCwe = (f.cwe || '').toLowerCase().includes(q);
      const matchRule = (f.ruleId || '').toLowerCase().includes(q);
      if (!matchTitle && !matchType && !matchUri && !matchCwe && !matchRule) return false;
    }
    return true;
  });

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const openCount = findings.filter((f) => f.status === 'OPEN').length;
  const hasDemoItems = findings.some((f) => f.isSimulated || f.dataSource === 'DEMO_FIXTURE');

  const handleSeverityChange = (sev: string) => {
    setSeverityFilter(sev);
    setCursorStack([undefined]);
  };

  const handleStatusFilterChange = (st: 'ALL' | FindingStatus) => {
    setStatusFilter(st);
    setCursorStack([undefined]);
  };

  const handleSelectFinding = (finding: FindingDetail) => {
    setSelectedFinding(finding);
    setVerificationState(null);
    setActionError(null);
  };

  const handleCopy = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleStatusChange = (findingId: string, newStatus: FindingStatus) => {
    setActionError(null);
    statusMutation.mutate({ findingId, status: newStatus });
  };

  const handleExportCsv = () => {
    const headers = [
      'findingId',
      'severity',
      'cvssScore',
      'status',
      'confidence',
      'title',
      'vulnType',
      'ruleId',
      'cwe',
      'targetUri',
      'isSimulated',
      'discoveredAt',
    ];
    const rows = filtered.map((f) =>
      [
        f.findingId,
        f.severity,
        f.cvssScore,
        f.status,
        f.confidence,
        f.title,
        f.vulnType,
        f.ruleId,
        f.cwe,
        f.targetUri,
        Boolean(f.isSimulated),
        f.discoveredAt,
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `veltrix-findings-page-${cursorStack.length}.csv`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-white">
            <Bug className="h-5 w-5 text-rose-400" />
            Vulnerability Findings & Evidence Ledger
          </h1>
          <p className="text-xs text-slate-400">
            Detected security flaws, CWE/OWASP mappings, and reproducible evidence logs
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            icon={RefreshCw}
            disabled={isFetching}
            onClick={() => refetch()}
          >
            Refresh
          </Button>
          <Button
            variant="secondary"
            size="sm"
            icon={Download}
            disabled={filtered.length === 0}
            onClick={handleExportCsv}
          >
            Export CSV
          </Button>
        </div>
      </div>

      {/* Contract Notice Banner */}
      <div className="flex items-start gap-3 rounded-xl border border-cyan-500/20 bg-cyan-500/5 p-4 text-cyan-200">
        <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-cyan-400" />
        <div className="text-xs">
          <span className="font-semibold text-cyan-300">Phase 8 Vulnerability Catalog Ready:</span>{' '}
          Findings generated during authorized scans, passive analysis, and active probes are aggregated here with CWE ratings, confidence markers, and reproduction cURL commands.
          {hasDemoItems ? (
            <span className="ml-1 font-semibold text-amber-300">
              Showing explicitly enabled simulated demo fixtures — these are not live scan findings.
            </span>
          ) : null}
        </div>
      </div>

      {/* KPI Stats Banner */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Card className="p-3">
          <div className="text-slate-400 text-xs">Loaded on Page</div>
          <div className="text-xl font-bold font-mono text-white mt-0.5">{findings.length}</div>
        </Card>
        <Card className="p-3">
          <div className="text-rose-400 text-xs">Critical (Page)</div>
          <div className="text-xl font-bold font-mono text-rose-300 mt-0.5">{criticalCount}</div>
        </Card>
        <Card className="p-3">
          <div className="text-amber-400 text-xs">High Severity (Page)</div>
          <div className="text-xl font-bold font-mono text-amber-300 mt-0.5">{highCount}</div>
        </Card>
        <Card className="p-3">
          <div className="text-cyan-400 text-xs">Open (Page)</div>
          <div className="text-xl font-bold font-mono text-cyan-300 mt-0.5">{openCount}</div>
        </Card>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by severity">
          {SEVERITY_OPTIONS.map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => handleSeverityChange(sev)}
              className={`rounded-lg px-3 py-1 text-xs font-semibold border transition ${
                severityFilter === sev
                  ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:border-slate-700'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
          <label className="sr-only" htmlFor="finding-status-filter">Filter by status</label>
          <select
            id="finding-status-filter"
            value={statusFilter}
            onChange={(e) => handleStatusFilterChange(e.target.value as 'ALL' | FindingStatus)}
            className="rounded-lg border border-slate-800 bg-slate-900/60 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            {STATUS_OPTIONS.map((st) => (
              <option key={st} value={st}>
                {st === 'ALL' ? 'All Statuses' : st}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              aria-label="Search findings on current page"
              placeholder={nextCursor ? 'Search current page...' : 'Search CWE, endpoint, vuln type...'}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full sm:w-64 rounded-lg border border-slate-800 bg-slate-900/60 pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* Error State */}
      {error && (
        <div className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-300">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
            <span>{error instanceof Error ? error.message : 'Failed to load findings.'}</span>
          </div>
          <Button variant="secondary" size="sm" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      )}

      {/* Loading State */}
      {isLoading && (
        <Card className="p-6">
          <LoadingPanel rows={4} />
        </Card>
      )}

      {/* Findings Table */}
      {!isLoading && !error && filtered.length === 0 ? (
        <Card className="p-8">
          <EmptyState
            icon={Bug}
            title="No Security Findings Recorded"
            description="Verified findings from authorized vulnerability scans will appear here once assessments complete."
          />
        </Card>
      ) : !isLoading && !error ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900/50 text-[10px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">CVSS</th>
                  <th className="px-4 py-3">Vulnerability Flaw & Rule</th>
                  <th className="px-4 py-3">CWE Mapping</th>
                  <th className="px-4 py-3">Target Endpoint</th>
                  <th className="px-4 py-3">Confidence & Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono text-slate-300">
                {filtered.map((f) => (
                  <tr
                    key={f.findingId}
                    className="hover:bg-slate-800/30 transition cursor-pointer"
                    onClick={() => handleSelectFinding(f)}
                  >
                    <td className="px-4 py-3 font-sans">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <span className="font-bold text-rose-300">{f.cvssScore}</span>
                    </td>
                    <td className="px-4 py-3 font-sans">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-white">{f.title}</span>
                        {(f.isSimulated || f.dataSource === 'DEMO_FIXTURE') && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
                            SIMULATED DEMO
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-2 mt-1 flex-wrap">
                        <span className="text-[11px] font-mono text-cyan-400">{f.vulnType}</span>
                        {f.ruleId && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300 border border-slate-700">
                            {f.ruleId}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400 text-[11px]">
                      {f.cwe || 'N/A'}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {f.targetUri}
                    </td>
                    <td className="px-4 py-3 font-sans">
                      <div className="flex flex-col gap-1">
                        {f.confidence && (
                          <span className="inline-flex items-center gap-1 font-mono text-[10px] px-1.5 py-0.5 rounded bg-purple-500/10 text-purple-300 border border-purple-500/20 w-fit">
                            <Sparkles className="h-2.5 w-2.5" />
                            {f.confidence}
                          </span>
                        )}
                        <Badge
                          tone={
                            f.status === 'RESOLVED'
                              ? 'success'
                              : f.status === 'IN_REMEDIATION'
                                ? 'medium'
                                : f.status === 'FALSE_POSITIVE' || f.status === 'ACCEPTED_RISK'
                                  ? 'info'
                                  : 'critical'
                          }
                        >
                          {f.status}
                        </Badge>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-sans">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleSelectFinding(f);
                        }}
                        className="text-xs text-cyan-400 hover:text-cyan-300 font-semibold"
                      >
                        Inspect Evidence →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {(cursorStack.length > 1 || nextCursor) && (
            <div className="flex items-center justify-between border-t border-slate-800 px-4 py-3">
              <span className="text-[11px] font-mono text-slate-500">
                Page {cursorStack.length} · showing {findings.length} findings
              </span>
              <div className="flex items-center gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={cursorStack.length === 1 || isFetching}
                  onClick={() => setCursorStack((stack) => stack.slice(0, -1))}
                >
                  Previous
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={!nextCursor || isFetching}
                  onClick={() => nextCursor && setCursorStack((stack) => [...stack, nextCursor])}
                >
                  Next
                </Button>
              </div>
            </div>
          )}
        </Card>
      ) : null}

      {/* Finding Evidence Drawer / Modal */}
      {selectedFinding && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="finding-detail-title"
        >
          <Card className="w-full max-w-2xl border-slate-700 bg-slate-900 shadow-2xl p-6 space-y-5 animate-in fade-in zoom-in-95 max-h-[90vh] overflow-y-auto">
            <div className="flex items-start justify-between border-b border-slate-800 pb-3 gap-2">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={selectedFinding.severity} />
                  <span className="font-mono text-xs font-bold text-rose-400">
                    CVSS {selectedFinding.cvssScore}
                  </span>
                  <span className="font-mono text-xs text-slate-400">
                    {selectedFinding.findingId}
                  </span>
                  {(selectedFinding.isSimulated || selectedFinding.dataSource === 'DEMO_FIXTURE') && (
                    <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                      SIMULATED DEMO
                    </span>
                  )}
                  {selectedFinding.ruleId && (
                    <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                      {selectedFinding.ruleId}
                    </span>
                  )}
                  {selectedFinding.confidence && (
                    <span className="font-mono text-xs px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 border border-purple-500/30">
                      {selectedFinding.confidence}
                    </span>
                  )}
                </div>
                <h2 id="finding-detail-title" className="text-base font-bold text-white mt-1.5">
                  {selectedFinding.title}
                </h2>
                <div className="flex items-center gap-2 text-xs text-slate-400 mt-1 font-mono flex-wrap">
                  <span>{selectedFinding.cwe}</span> • <span>{selectedFinding.owasp}</span>
                </div>
              </div>
              <button
                type="button"
                aria-label="Close evidence dialog"
                onClick={() => setSelectedFinding(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {actionError && (
              <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-xs text-rose-300">
                <AlertTriangle className="h-4 w-4 shrink-0 text-rose-400" />
                <span>{actionError}</span>
              </div>
            )}

            {/* Target Endpoint */}
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs flex flex-wrap justify-between items-center gap-2">
              <div className="min-w-0 break-all">
                <span className="text-slate-500">Target URI: </span>
                <span className="text-cyan-300 font-semibold">{selectedFinding.targetUri}</span>
                {selectedFinding.targetParameter && (
                  <span className="ml-2 text-slate-400">(Param: {selectedFinding.targetParameter})</span>
                )}
              </div>
              <Badge tone="info">{selectedFinding.vulnType}</Badge>
            </div>

            {/* Cryptographic Evidence Verification */}
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs">
              <div className="space-y-0.5">
                <div className="font-semibold text-white">Evidence Integrity Verification</div>
                {verificationState ? (
                  <div className="font-mono text-[11px] text-slate-300">
                    Status:{' '}
                    <span
                      className={
                        verificationState.status === 'VERIFIED_GENUINE'
                          ? 'text-emerald-400 font-bold'
                          : verificationState.status === 'INTEGRITY_VERIFIED_UNSIGNED'
                            ? 'text-cyan-300 font-bold'
                            : 'text-amber-300 font-bold'
                      }
                    >
                      {verificationState.status}
                    </span>
                    {verificationState.reason ? ` — ${verificationState.reason}` : ''}
                  </div>
                ) : (
                  <div className="text-[11px] text-slate-400">
                    Recomputes canonical SHA-256 digest and verifies authority signature when present.
                  </div>
                )}
              </div>
              <Button
                variant="secondary"
                size="sm"
                icon={ShieldCheck}
                disabled={verifyMutation.isPending}
                onClick={() => verifyMutation.mutate(selectedFinding.findingId)}
              >
                {verifyMutation.isPending ? 'Verifying...' : 'Verify Evidence'}
              </Button>
            </div>

            {/* Reproducible Evidence Section */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-white flex items-center gap-1.5">
                  <Terminal className="h-3.5 w-3.5 text-cyan-400" />
                  Reproducible PoC Command
                </h3>
                <Button
                  variant="ghost"
                  size="sm"
                  icon={copied ? Check : Copy}
                  onClick={() => handleCopy(selectedFinding.curlReproduction)}
                >
                  {copied ? 'Copied' : 'Copy cURL'}
                </Button>
              </div>
              <pre className="p-3 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-emerald-300 overflow-x-auto">
                {selectedFinding.curlReproduction}
              </pre>
            </div>

            {/* Evidence HTTP Logs */}
            <div className="space-y-2">
              <h3 className="text-xs font-bold text-white flex items-center gap-1.5">
                <FileCode className="h-3.5 w-3.5 text-cyan-400" />
                Evidence HTTP Exchange
              </h3>
              <div className="space-y-1.5">
                <div className="text-[10px] text-slate-500 font-mono uppercase">Request Payload</div>
                <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] text-slate-300 overflow-x-auto">
                  {selectedFinding.evidenceRequest}
                </pre>
                <div className="text-[10px] text-slate-500 font-mono uppercase">Server Response</div>
                <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-[11px] text-amber-200 overflow-x-auto">
                  {selectedFinding.evidenceResponse}
                </pre>
              </div>
            </div>

            {/* Remediation Guidance */}
            <div className="p-3.5 rounded-lg bg-emerald-950/20 border border-emerald-800/40 text-xs text-emerald-200 space-y-1">
              <div className="font-bold flex items-center gap-1.5 text-emerald-300">
                <ShieldCheck className="h-4 w-4" />
                Remediation Guidance
              </div>
              <p className="text-[11px] leading-relaxed text-emerald-200/90">
                {selectedFinding.remediation}
              </p>
            </div>

            {/* Status Change & Footer */}
            <div className="flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-slate-800">
              <div className="flex items-center gap-2 text-xs">
                <label htmlFor="finding-triage-status" className="text-slate-400">Status:</label>
                <select
                  id="finding-triage-status"
                  disabled={!canTriage || statusMutation.isPending}
                  value={selectedFinding.status}
                  onChange={(e) =>
                    handleStatusChange(selectedFinding.findingId, e.target.value as FindingStatus)
                  }
                  className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-white text-xs disabled:opacity-60"
                >
                  <option value="OPEN">OPEN</option>
                  <option value="IN_REMEDIATION">IN_REMEDIATION</option>
                  <option value="RESOLVED">RESOLVED</option>
                  <option value="ACCEPTED_RISK">ACCEPTED_RISK</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                </select>
              </div>

              <Button variant="ghost" size="sm" onClick={() => setSelectedFinding(null)}>
                Close Evidence
              </Button>
            </div>
          </Card>
        </div>
      )}
    </div>
  );
}
