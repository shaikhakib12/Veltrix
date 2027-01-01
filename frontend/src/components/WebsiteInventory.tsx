import { Overlay } from './ui/Overlay';
import React, { useState, useEffect } from 'react';
import {
  Globe,
  Plus,
  CheckCircle2,
  AlertTriangle,
  Clock,
  ShieldCheck,
  ShieldX,
  Trash2,
  Copy,
  Check,
  ExternalLink,
  RefreshCw,
  X,
  AlertCircle,
  Activity,
} from 'lucide-react';
import type { WebsiteAsset } from '@veltrix/shared';
import {
  fetchWebsites,
  createWebsite,
  verifyDomainOwnership,
  createGithubVerificationPr,
  revokeDomainVerification,
  deleteWebsite,
} from '../api';

export function WebsiteInventory() {
  const [sites, setSites] = useState<WebsiteAsset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  // Modals state
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [selectedSiteForVerify, setSelectedSiteForVerify] = useState<WebsiteAsset | null>(null);
  const [isVerifying, setIsVerifying] = useState(false);
  const [verifyMethod, setVerifyMethod] = useState<'DNS_TXT' | 'HTTP_CHALLENGE' | 'META_TAG' | 'GITHUB_PR'>('META_TAG');
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ghForm, setGhForm] = useState({
    repository: '',
    baseBranch: 'main',
    filePath: 'index.html',
    githubToken: '',
  });
  const [ghPrResult, setGhPrResult] = useState<{ prUrl?: string; message: string } | null>(null);

  // Form state
  const [formData, setFormData] = useState({
    name: '',
    primaryDomain: '',
    subdomains: '',
    environment: 'PRODUCTION' as 'PRODUCTION' | 'STAGING' | 'DEVELOPMENT',
    riskTier: 'CRITICAL' as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW',
    tags: '',
  });

  const loadSites = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await fetchWebsites();
      setSites(data.sites);
    } catch (err: unknown) {
      setError((err as Error).message || 'Failed to load website inventory.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSites();
  }, []);

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setActionMessage(null);
      const subdomainsList = formData.subdomains
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      const tagsList = formData.tags
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      const created = await createWebsite({
        name: formData.name,
        primaryDomain: formData.primaryDomain.toLowerCase().trim(),
        approvedSubdomains: subdomainsList,
        environment: formData.environment,
        riskTier: formData.riskTier,
        tags: tagsList,
      });

      setIsAddModalOpen(false);
      setFormData({
        name: '',
        primaryDomain: '',
        subdomains: '',
        environment: 'PRODUCTION',
        riskTier: 'CRITICAL',
        tags: '',
      });
      setActionMessage({
        type: 'success',
        text: `Website '${created.name}' registered! Complete domain verification to enable vulnerability scanning.`,
      });
      await loadSites();
    } catch (err: unknown) {
      setActionMessage({
        type: 'error',
        text: (err as Error).message || 'Failed to register website.',
      });
    }
  };

  const handleCreateGithubPr = async () => {
    if (!selectedSiteForVerify) return;
    setIsVerifying(true);
    setVerifyError(null);
    setGhPrResult(null);
    try {
      const result = await createGithubVerificationPr(selectedSiteForVerify.siteId, {
        repository: ghForm.repository.trim(),
        baseBranch: ghForm.baseBranch.trim() || 'main',
        filePath: ghForm.filePath.trim() || 'index.html',
        githubToken: ghForm.githubToken.trim(),
      });
      setGhPrResult({ prUrl: result.prUrl, message: result.message });
      // Clear token from React state immediately after request completes
      setGhForm((prev) => ({ ...prev, githubToken: '' }));
    } catch (err: unknown) {
      setVerifyError((err as Error).message || 'Failed to open GitHub pull request.');
    } finally {
      setIsVerifying(false);
    }
  };

  const handleVerify = async (method: 'DNS_TXT' | 'HTTP_CHALLENGE' | 'META_TAG') => {
    if (!selectedSiteForVerify) return;
    setIsVerifying(true);
    setVerifyError(null);
    setActionMessage(null);
    try {
      const res = await verifyDomainOwnership(selectedSiteForVerify.siteId, method);
      setActionMessage({
        type: 'success',
        text: res.message || `Domain '${selectedSiteForVerify.primaryDomain}' successfully verified!`,
      });
      setSelectedSiteForVerify(null);
      setGhForm(prev => ({ ...prev, githubToken: '' }));
      setVerifyError(null);
      await loadSites();
    } catch (err: unknown) {
      const msg = (err as Error).message || 'Verification attempt failed.';
      setVerifyError(msg);
    } finally {
      setIsVerifying(false);
    }
  };

  const handleRevoke = async (site: WebsiteAsset) => {
    if (!window.confirm(`Revoke verification for '${site.primaryDomain}'? This will immediately place the asset in GRACE_PERIOD and freeze all active and scheduled vulnerability scans.`)) {
      return;
    }

    try {
      await revokeDomainVerification(site.siteId, 'Manual revocation from SOC Console');
      setActionMessage({
        type: 'success',
        text: `Domain verification revoked for '${site.primaryDomain}'. Asset placed in 7-day GRACE_PERIOD with immediate scan freeze.`,
      });
      await loadSites();
    } catch (err: unknown) {
      setActionMessage({
        type: 'error',
        text: (err as Error).message || 'Failed to revoke verification.',
      });
    }
  };

  const handleDelete = async (site: WebsiteAsset) => {
    if (!window.confirm(`Are you sure you want to delete website '${site.name}' (${site.primaryDomain})?`)) {
      return;
    }

    try {
      await deleteWebsite(site.siteId);
      setActionMessage({
        type: 'success',
        text: `Website '${site.name}' deleted.`,
      });
      await loadSites();
    } catch (err: unknown) {
      setActionMessage({
        type: 'error',
        text: (err as Error).message || 'Failed to delete website.',
      });
    }
  };

  const copyToClipboard = async (text: string, key = 'default') => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      setVerifyError('Clipboard unavailable. Select the value and copy it manually.');
      return;
    }
    setCopiedKey(key);
    window.setTimeout(() => {
      setCopiedKey((prev) => (prev === key ? null : prev));
    }, 2000);
  };

  return (
    <div className="space-y-6">
      {/* Action Banner Message */}
      {actionMessage && (
        <div
          className={`p-4 rounded-lg border text-sm flex items-start justify-between ${
            actionMessage.type === 'success'
              ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300'
              : 'bg-rose-950/40 border-rose-800/60 text-rose-300'
          }`}
        >
          <div className="flex items-center space-x-2">
            {actionMessage.type === 'success' ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
            ) : (
              <AlertCircle className="w-5 h-5 text-rose-400 shrink-0" />
            )}
            <span>{actionMessage.text}</span>
          </div>
          <button
            aria-label="Dismiss message"
            onClick={() => setActionMessage(null)}
            className="text-slate-400 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Header and Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-veltrix-card border border-slate-800 p-5 rounded-xl shadow-lg">
        <div>
          <h2 className="text-xl font-bold text-white flex items-center space-x-2">
            <Globe className="w-6 h-6 text-cyan-400" />
            <span>Website Asset Inventory & Domain Registry</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1">
            Registered web assets, domain ownership verification, and continuous vulnerability assessment readiness.
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={loadSites}
            disabled={loading}
            className="flex items-center space-x-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 rounded-lg transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="flex items-center space-x-2 px-4 py-2 text-xs font-semibold text-veltrix-inverse bg-veltrix-textBright hover:bg-veltrix-textBright/85 rounded-control transition-colors"
          >
            <Plus className="w-4 h-4" />
            <span>Register Website</span>
          </button>
        </div>
      </div>

      {/* Error View */}
      {error && (
        <div className="p-6 bg-rose-950/20 border border-rose-800/50 rounded-xl text-center space-y-3">
          <AlertTriangle className="w-8 h-8 text-rose-400 mx-auto" />
          <p className="text-sm text-rose-300 font-medium">{error}</p>
          <button
            onClick={loadSites}
            className="px-4 py-1.5 text-xs bg-rose-900/60 hover:bg-rose-800 text-white rounded border border-rose-700/60"
          >
            Retry Connection
          </button>
        </div>
      )}

      {/* Loading State */}
      {loading && !error && (
        <div className="p-12 text-center space-y-3 bg-veltrix-card border border-slate-800 rounded-xl">
          <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
          <p className="text-sm text-slate-400">Loading website inventory from API Gateway...</p>
        </div>
      )}

      {/* Empty State */}
      {!loading && !error && sites.length === 0 && (
        <div className="p-12 text-center space-y-4 bg-veltrix-card border border-slate-800 rounded-xl">
          <Globe className="w-12 h-12 text-slate-600 mx-auto" />
          <div className="space-y-1">
            <h3 className="text-base font-semibold text-white">No Website Assets Registered</h3>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              Register your primary domain to begin continuous attack monitoring and configure authorized vulnerability scanning.
            </p>
          </div>
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="inline-flex items-center space-x-2 px-4 py-2 text-xs font-semibold text-veltrix-inverse bg-veltrix-textBright hover:bg-veltrix-textBright/85 rounded-control"
          >
            <Plus className="w-4 h-4" />
            <span>Add Your First Website</span>
          </button>
        </div>
      )}

      {/* Website Cards Grid */}
      {!loading && !error && sites.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {sites.map((site) => {
            const isVerified = site.status === 'VERIFIED';
            const isGrace = site.status === 'GRACE_PERIOD';

            return (
              <div
                key={site.siteId}
                className="bg-veltrix-card border border-slate-800 hover:border-slate-700 flex min-w-0 flex-col gap-4 rounded-xl p-4 transition-colors sm:p-5 [overflow-wrap:anywhere]"
              >
                {/* Header row */}
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-[min(100%,10rem)] flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-bold text-base text-white">{site.name}</span>
                      <span
                        className={`text-[10px] font-semibold px-2 py-0.5 rounded border uppercase ${
                          site.environment === 'PRODUCTION'
                            ? 'bg-sky-950 text-sky-300 border-sky-800'
                            : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}
                      >
                        {site.environment}
                      </span>
                    </div>
                    <div className="flex items-center space-x-2 text-xs text-cyan-400 font-mono">
                      <span>{site.primaryDomain}</span>
                      <ExternalLink className="w-3 h-3 text-slate-500" />
                    </div>
                  </div>

                  {/* Verification Status Badge */}
                  <div className="flex flex-col items-end space-y-1">
                    <span
                      className={`inline-flex items-center space-x-1.5 text-xs font-medium px-2.5 py-1 rounded-full border ${
                        isVerified
                          ? 'bg-emerald-950/70 text-emerald-400 border-emerald-800/60'
                          : isGrace
                          ? 'bg-amber-950/70 text-amber-400 border-amber-800/60'
                          : 'bg-sky-950 text-sky-300 border-sky-800'
                      }`}
                    >
                      {isVerified ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : isGrace ? (
                        <Clock className="w-3.5 h-3.5" />
                      ) : (
                        <AlertCircle className="w-3.5 h-3.5" />
                      )}
                      <span>{site.status.replace('_', ' ')}</span>
                    </span>

                    {/* Scan Eligibility Indicator */}
                    <div className="flex items-center space-x-1 text-[10px]">
                      {!isVerified || site.scanBlocked ? (
                        <span className="text-amber-400 flex items-center space-x-1">
                          <ShieldX className="w-3 h-3" />
                          <span>Scan Freeze Active</span>
                        </span>
                      ) : (
                        <span className="text-emerald-400 flex items-center space-x-1">
                          <ShieldCheck className="w-3 h-3" />
                          <span>Scan Eligible</span>
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Metadata & Subdomains */}
                <div className="grid grid-cols-2 gap-3 text-xs bg-slate-900/50 p-3 rounded-lg border border-slate-800/60">
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-semibold">Risk Tier</span>
                    <span
                      className={`font-semibold ${
                        site.riskTier === 'CRITICAL'
                          ? 'text-rose-400'
                          : site.riskTier === 'HIGH'
                          ? 'text-orange-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {site.riskTier}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-semibold">Telemetry Status</span>
                    <span className="text-slate-300 flex items-center space-x-1">
                      <Activity className="w-3 h-3 text-cyan-400" />
                      <span>{site.health?.telemetryStatus || 'INACTIVE'}</span>
                    </span>
                  </div>

                  {site.approvedSubdomains && site.approvedSubdomains.length > 0 && (
                    <div className="col-span-2 pt-1 border-t border-slate-800/50">
                      <span className="text-slate-500 block text-[10px] uppercase font-semibold mb-1">
                        Approved Subdomains ({site.approvedSubdomains.length})
                      </span>
                      <div className="flex flex-wrap gap-1">
                        {site.approvedSubdomains.map((sub) => (
                          <span
                            key={sub}
                            className="bg-slate-800/80 text-slate-300 px-2 py-0.5 rounded text-[11px] font-mono border border-slate-700/50"
                          >
                            {sub}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Expiration and Timeline */}
                <div className="mt-auto flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-300">
                  {site.expiresAt && (
                    <span>
                      Verification valid until:{' '}
                      <strong className="text-slate-200">
                        {new Date(site.expiresAt).toLocaleDateString()}
                      </strong>
                    </span>
                  )}
                  {site.gracePeriodEndsAt && (
                    <span className="text-amber-400">
                      Grace period ends:{' '}
                      <strong>{new Date(site.gracePeriodEndsAt).toLocaleDateString()}</strong>
                    </span>
                  )}
                  <span className="text-slate-500">ID: {site.siteId.slice(0, 14)}...</span>
                </div>

                {/* Action buttons */}
                <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center space-x-2">
                    {(!isVerified || isGrace) && (
                      <button
                        onClick={() => {
                          setVerifyMethod('META_TAG');
                          setVerifyError(null);
                          setCopiedKey(null);
                          setGhPrResult(null);
                          setSelectedSiteForVerify(site);
                        }}
                        className="px-3 py-1.5 text-xs font-semibold rounded bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 hover:bg-cyan-500/30 transition-colors"
                      >
                        Verify Domain
                      </button>
                    )}
                    {isVerified && (
                      <button
                        onClick={() => handleRevoke(site)}
                        className="px-2.5 py-1.5 text-xs font-medium rounded text-amber-400 hover:text-amber-300 hover:bg-amber-950/30 border border-transparent hover:border-amber-800/50 transition-colors"
                      >
                        Revoke
                      </button>
                    )}
                  </div>

                  <button
                    onClick={() => handleDelete(site)}
                    className="p-1.5 text-slate-500 hover:text-rose-400 rounded hover:bg-slate-800 transition-colors"
                    aria-label={`Delete ${site.primaryDomain}`}
                    title="Delete Website Asset"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Modal: Register Website Asset */}
      {isAddModalOpen && (
        <Overlay label="Register website" onClose={() => setIsAddModalOpen(false)}>
          <div className="bg-veltrix-card border border-slate-800 rounded-xl w-full p-4 sm:p-6 space-y-5 shadow-2xl relative">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-lg font-bold text-white flex items-center space-x-2">
                <Globe className="w-5 h-5 text-cyan-400" />
                <span>Register New Website Asset</span>
              </h3>
              <button
                aria-label="Close registration"
                onClick={() => setIsAddModalOpen(false)}
                className="text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <form onSubmit={handleCreateSubmit} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-300 font-medium mb-1">Asset Name</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Production Customer Portal"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  Primary Domain (FQDN only, no http://)
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. app.example.com"
                  value={formData.primaryDomain}
                  onChange={(e) => setFormData({ ...formData, primaryDomain: e.target.value })}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1">
                  Approved Subdomains (comma-separated)
                </label>
                <input
                  type="text"
                  placeholder="e.g. api.example.com, auth.example.com"
                  value={formData.subdomains}
                  onChange={(e) => setFormData({ ...formData, subdomains: e.target.value })}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white font-mono focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 font-medium mb-1">Environment</label>
                  <select
                    value={formData.environment}
                    onChange={(e) => setFormData({ ...formData, environment: e.target.value as any })}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
                  >
                    <option value="PRODUCTION">PRODUCTION</option>
                    <option value="STAGING">STAGING</option>
                    <option value="DEVELOPMENT">DEVELOPMENT</option>
                  </select>
                </div>

                <div>
                  <label className="block text-slate-300 font-medium mb-1">Criticality Risk Tier</label>
                  <select
                    value={formData.riskTier}
                    onChange={(e) => setFormData({ ...formData, riskTier: e.target.value as any })}
                    className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-slate-300 font-medium mb-1">Tags (comma-separated)</label>
                <input
                  type="text"
                  placeholder="e.g. ecommerce, pci-dss, customer-facing"
                  value={formData.tags}
                  onChange={(e) => setFormData({ ...formData, tags: e.target.value })}
                  className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-white focus:outline-none focus:border-cyan-400"
                />
              </div>

              <div className="pt-3 border-t border-slate-800 flex items-center justify-end space-x-3">
                <button
                  type="button"
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-4 py-2 text-slate-400 hover:text-white"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-5 py-2 font-semibold bg-white hover:bg-white/90 text-veltrix-inverse rounded-lg shadow-md transition-all"
                >
                  Register Asset
                </button>
              </div>
            </form>
          </div>
        </Overlay>
      )}

      {/* Modal: Domain Ownership Verification Details & Trigger */}
      {selectedSiteForVerify && (() => {
        const site = selectedSiteForVerify;
        const bareToken =
          site.verificationToken ||
          site.httpChallenge?.expectedBody?.veltrixChallengeToken ||
          '';
        const expectedMetaTag =
          site.metaTag?.tag ||
          `<meta name="veltrix-site-verification" content="${bareToken}" />`;
        const dnsHost = site.dnsTxtRecord?.host || `_veltrix-challenge.${site.primaryDomain}`;
        const dnsValue = site.dnsTxtRecord?.value || '';
        const httpUrl =
          site.httpChallenge?.url ||
          `https://${site.primaryDomain}/.well-known/veltrix-challenge/${bareToken}`;
        const httpBody = JSON.stringify(site.httpChallenge?.expectedBody || {}, null, 2);
        const closeModal = () => {
          setSelectedSiteForVerify(null);
          setVerifyError(null);
          setGhPrResult(null);
          setGhForm((prev) => ({ ...prev, githubToken: '' }));
        };

        const copyField = (label: string, value: string, key: string, multiline = false) => (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-300">
                {label}
              </span>
              <button
                type="button"
                onClick={() => copyToClipboard(value, key)}
                className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-slate-300 hover:bg-white/10 hover:text-white transition-colors"
              >
                {copiedKey === key ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <div className="rounded-lg border border-veltrix-borderStrong bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 select-all">
              {multiline ? (
                <pre className="whitespace-pre-wrap break-all leading-relaxed">{value}</pre>
              ) : (
                <div className="break-all leading-relaxed">{value}</div>
              )}
            </div>
          </div>
        );

        const tabs: Array<{
          id: 'META_TAG' | 'HTTP_CHALLENGE' | 'DNS_TXT' | 'GITHUB_PR';
          label: string;
          hint: string;
        }> = [
          { id: 'META_TAG', label: 'Meta Tag', hint: 'Vercel / SPA' },
          { id: 'GITHUB_PR', label: 'GitHub PR', hint: 'Auto 1-line PR' },
          { id: 'HTTP_CHALLENGE', label: 'HTTP File', hint: 'Well-known' },
          { id: 'DNS_TXT', label: 'DNS TXT', hint: 'Custom domain' },
        ];

        return (
          <Overlay label="Verify domain ownership" onClose={closeModal}>
            <div className="flex w-full max-w-xl max-h-[88vh] flex-col overflow-hidden rounded-2xl border border-veltrix-borderStrong bg-veltrix-card shadow-2xl">
              {/* Sticky Header */}
              <div className="flex shrink-0 items-start justify-between border-b border-veltrix-borderStrong px-6 py-4">
                <div className="min-w-0 pr-4">
                  <h3 id="verify-domain-title" className="flex items-center gap-2 text-base font-semibold text-white">
                    <ShieldCheck className="h-4.5 w-4.5 shrink-0 text-emerald-400" />
                    <span>Verify domain ownership</span>
                  </h3>
                  <p className="mt-0.5 truncate font-mono text-xs text-slate-300">
                    {site.primaryDomain}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={closeModal}
                  aria-label="Close verification modal"
                  className="rounded-lg p-1.5 text-slate-300 hover:bg-white/10 hover:text-white transition-colors"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Scrollable Body */}
              <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4">
                <p className="text-xs leading-relaxed text-slate-300">
                  Prove you control this domain using one of these four methods before running authorized security scans.
                </p>

                {/* Method Tabs */}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 rounded-xl border border-veltrix-borderStrong bg-veltrix-chrome p-1">
                  {tabs.map((tab) => {
                    const active = verifyMethod === tab.id;
                    return (
                      <button
                        key={tab.id}
                        aria-pressed={active}
                        type="button"
                        onClick={() => {
                          setVerifyMethod(tab.id);
                          setVerifyError(null);
                        }}
                        className={`rounded-lg px-2.5 py-2 text-left transition-colors ${
                          active
                            ? 'bg-veltrix-subtle text-white shadow-sm ring-1 ring-white/10'
                            : 'text-slate-300 hover:bg-white/5 hover:text-slate-200'
                        }`}
                      >
                        <div className="text-xs font-medium">{tab.label}</div>
                        <div className="text-[10px] text-slate-300">{tab.hint}</div>
                      </button>
                    );
                  })}
                </div>

                {/* Inline Error Feedback (inside modal!) */}
                {verifyError && (
                  <div
                    role="alert"
                    className="flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                    <span className="break-words leading-relaxed">{verifyError}</span>
                  </div>
                )}

                {/* Active Method Content */}
                {verifyMethod === 'META_TAG' && (
                  <div className="space-y-3 rounded-xl border border-veltrix-borderStrong bg-slate-900/50 p-4">
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Add this exact tag inside <code className="rounded bg-white/10 px-1 py-0.5 font-mono text-[11px] text-slate-100">&lt;head&gt;</code> on your homepage, redeploy, then click Verify.
                    </p>
                    {copyField('HTML Meta Tag', expectedMetaTag, 'meta-tag')}
                  </div>
                )}

                {verifyMethod === 'GITHUB_PR' && (
                  <div className="space-y-3 rounded-xl border border-veltrix-borderStrong bg-slate-900/50 p-4">
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Authorize VELTRIX to open a 1-line pull request adding the verification meta tag to your repository. Your token is used once in memory and <strong className="text-white">never stored</strong>.
                    </p>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <label className="space-y-1">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-300">
                          Repository (owner/repo)
                        </span>
                        <input
                          type="text"
                          placeholder="username/my-site"
                          value={ghForm.repository}
                          onChange={(e) => setGhForm({ ...ghForm, repository: e.target.value })}
                          className="w-full rounded-lg border border-veltrix-borderStrong bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-400 focus:outline-none"
                        />
                      </label>
                      <label className="space-y-1">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-300">
                          Base Branch
                        </span>
                        <input
                          type="text"
                          placeholder="main"
                          value={ghForm.baseBranch}
                          onChange={(e) => setGhForm({ ...ghForm, baseBranch: e.target.value })}
                          className="w-full rounded-lg border border-veltrix-borderStrong bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-400 focus:outline-none"
                        />
                      </label>
                    </div>
                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium uppercase tracking-wider text-slate-300">
                        HTML File Path
                      </span>
                      <input
                        type="text"
                        placeholder="index.html"
                        value={ghForm.filePath}
                        onChange={(e) => setGhForm({ ...ghForm, filePath: e.target.value })}
                        className="w-full rounded-lg border border-veltrix-borderStrong bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-400 focus:outline-none"
                      />
                    </label>
                    <label className="block space-y-1">
                      <span className="text-[11px] font-medium uppercase tracking-wider text-slate-300">
                        GitHub Fine-Grained Token (Contents &amp; Pull Requests R/W)
                      </span>
                      <input
                        type="password"
                        autoComplete="off"
                        placeholder="github_pat_..."
                        value={ghForm.githubToken}
                        onChange={(e) => setGhForm({ ...ghForm, githubToken: e.target.value })}
                        className="w-full rounded-lg border border-veltrix-borderStrong bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-400 focus:outline-none"
                      />
                    </label>
                    {ghPrResult && (
                      <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-100 space-y-1.5">
                        <p>{ghPrResult.message}</p>
                        {ghPrResult.prUrl && (
                          <a
                            href={ghPrResult.prUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 font-semibold text-emerald-300 underline hover:text-emerald-200"
                          >
                            <span>Open pull request on GitHub</span>
                            <ExternalLink className="h-3 w-3" />
                          </a>
                        )}
                      </div>
                    )}
                  </div>
                )}

                {verifyMethod === 'HTTP_CHALLENGE' && (
                  <div className="space-y-3 rounded-xl border border-veltrix-borderStrong bg-slate-900/50 p-4">
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Serve the exact JSON body below at the endpoint URL with HTTP <code className="rounded bg-white/10 px-1 py-0.5 font-mono text-[11px] text-slate-100">200</code>.
                    </p>
                    {copyField('Endpoint URL', httpUrl, 'http-url')}
                    {copyField('Expected JSON Body', httpBody, 'http-body', true)}
                  </div>
                )}

                {verifyMethod === 'DNS_TXT' && (
                  <div className="space-y-3 rounded-xl border border-veltrix-borderStrong bg-slate-900/50 p-4">
                    <p className="text-xs text-slate-300 leading-relaxed">
                      Add a TXT record in your DNS provider (custom domains only — not available on shared <code className="rounded bg-white/10 px-1 py-0.5 font-mono text-[11px] text-slate-100">*.vercel.app</code> subdomains).
                    </p>
                    {copyField('Host / Name', dnsHost, 'dns-host')}
                    {copyField('Value / Target', dnsValue, 'dns-val')}
                  </div>
                )}
              </div>

              {/* Sticky Footer */}
              <div className="flex shrink-0 flex-wrap items-center justify-end gap-2.5 border-t border-veltrix-borderStrong bg-veltrix-chrome px-6 py-3.5">
                <button
                  type="button"
                  onClick={closeModal}
                  className="rounded-lg border border-veltrix-borderStrong px-4 py-2 text-xs font-medium text-slate-300 hover:bg-white/5 hover:text-white transition-colors"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={
                    isVerifying ||
                    (verifyMethod === 'GITHUB_PR' && (!ghForm.repository.trim() || !ghForm.githubToken.trim()))
                  }
                  onClick={() =>
                    verifyMethod === 'GITHUB_PR'
                      ? handleCreateGithubPr()
                      : handleVerify(verifyMethod)
                  }
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-veltrix-inverse hover:bg-white/90 disabled:opacity-60 transition-colors"
                >
                  {isVerifying && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
                  <span>
                    {isVerifying
                      ? verifyMethod === 'GITHUB_PR'
                        ? 'Opening PR…'
                        : 'Checking…'
                      : verifyMethod === 'GITHUB_PR'
                      ? 'Open Verification PR'
                      : verifyMethod === 'META_TAG'
                      ? 'Check & Verify Meta Tag'
                      : verifyMethod === 'HTTP_CHALLENGE'
                      ? 'Check & Verify HTTP File'
                      : 'Check & Verify DNS TXT'}
                  </span>
                </button>
              </div>
            </div>
          </Overlay>
        );
      })()}
    </div>
  );
}
