/**
 * VELTRIX Scan Orchestration Engine (Phase 8 - TASK-807)
 *
 * Coordinates end-to-end vulnerability assessment lifecycle:
 * Request -> Authorization -> Scope Minting -> Bounded Crawl -> Passive Checks ->
 * Controlled Active Probes -> Severity Scoring -> Cryptographic Evidence Signing -> Persistence.
 *
 * Invariants:
 * - Concurrency caps: max 1 active scan per siteId, max 3 active scans per organization.
 * - Sub-500ms emergency abort SLO via AbortCoordinator & ActiveSocketRegistry.
 * - Real findings generation backed by EvidenceCollector and ScoringEngine.
 * - Real scan & finding persistence backed by StorageInterface.
 * - No synthetic crawl success fallback on crawler failure (fails scan with genuine error).
 * - Outbound rate limiting enforced per HTTP request across crawler and active probes.
 * - Terminal scan states (COMPLETED, FAILED, ABORTED) reject abort requests with 409 Conflict.
 * - Server-controlled active probe allowlist: absent or empty allowlist denies all probes.
 */

import { randomUUID } from 'node:crypto';
import type { StorageInterface } from '../../storage/storage-interface.js';
import { DomainOwnershipVerifier } from '../verification/verifier.js';
import { createAuthoritativeScanScopeContext } from '../transport/context-authority.js';
import { SafeHttpClient } from '../transport/safe-http-client.js';
import { defaultActiveSocketRegistry } from '../transport/active-socket-registry.js';
import { BoundedCrawler } from '../crawler/crawler.js';
import type { CrawlResult } from '../crawler/types.js';
import { PassiveAnalyzer } from '../analyzers/passive-analyzer.js';
import { ActiveAnalyzer } from '../analyzers/active-analyzer.js';
import {
  EvidenceCollector,
  type AssessmentFindingEvidence,
} from '../evidence/evidence-collector.js';
import { ScoringEngine, type SiteSecurityPosture } from '../scoring/scoring-engine.js';
import type { ScannerFinding } from '../types.js';
import { AbortCoordinator } from './abort-coordinator.js';
import { TokenBucketRateLimiter } from './rate-limiter.js';

export type ScanProfile = 'PASSIVE_BASELINE' | 'STANDARD_ACTIVE' | 'FULL_AUDIT';
export type ScanStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'ABORTED' | 'FAILED';
export type ScanStage =
  | 'DISCOVERY'
  | 'CRAWL'
  | 'PASSIVE_EVALUATION'
  | 'ACTIVE_PROBING'
  | 'REPORT_GENERATION';

export interface ScanRecord {
  scanId: string;
  orgId: string;
  siteId: string;
  targetDomain: string;
  profile: ScanProfile;
  status: ScanStatus;
  currentStage: ScanStage;
  progressPercent: number;
  findingsCount: number;
  startedAt: string;
  completedAt?: string;
  durationSeconds?: number;
  error?: string;
  posture?: SiteSecurityPosture;
  metrics?: {
    pagesCrawled: number;
    requestsSent: number;
    findingsCount: number;
    activeProbingSkipped?: string;
  };
}

export interface LaunchScanOptions {
  readonly orgId: string;
  readonly siteId: string;
  readonly profile: ScanProfile;
  readonly targetUrl?: string;
  readonly maxDepth?: number;
  readonly maxPages?: number;
  readonly rateLimitRps?: number;
  readonly excludedPaths?: string[];
  readonly requestedBy?: string;
}

export interface FindingsRegistryInterface {
  saveFinding(finding: AssessmentFindingEvidence): void;
  getFindings(options: { orgId: string; siteId?: string; scanId?: string }): AssessmentFindingEvidence[];
  getFindingById(orgId: string, findingId: string): AssessmentFindingEvidence | null;
  updateFindingStatus(
    orgId: string,
    findingId: string,
    status: string,
    justification?: string,
    updatedBy?: string
  ): AssessmentFindingEvidence | null;
  clearForTesting(): void;
}

// In-memory findings registry for caching and fast test queries
class DefaultFindingsRegistry implements FindingsRegistryInterface {
  private readonly findings = new Map<string, AssessmentFindingEvidence[]>();

  public saveFinding(finding: AssessmentFindingEvidence): void {
    let list = this.findings.get(finding.orgId);
    if (!list) {
      list = [];
      this.findings.set(finding.orgId, list);
    }
    const idx = list.findIndex((f) => f.findingId === finding.findingId);
    if (idx >= 0) {
      list[idx] = finding;
    } else {
      list.unshift(finding);
    }
  }

  public getFindings(options: {
    orgId: string;
    siteId?: string;
    scanId?: string;
  }): AssessmentFindingEvidence[] {
    const list = this.findings.get(options.orgId) || [];
    return list.filter((f) => {
      if (options.siteId && f.siteId !== options.siteId) return false;
      if (options.scanId && f.scanId !== options.scanId) return false;
      return true;
    });
  }

  public getFindingById(orgId: string, findingId: string): AssessmentFindingEvidence | null {
    const list = this.findings.get(orgId) || [];
    return list.find((f) => f.findingId === findingId) || null;
  }

  public updateFindingStatus(
    orgId: string,
    findingId: string,
    status: string,
    justification?: string,
    _updatedBy?: string
  ): AssessmentFindingEvidence | null {
    const finding = this.getFindingById(orgId, findingId);
    if (!finding) return null;

    const updated: AssessmentFindingEvidence = {
      ...finding,
      status: status as any,
      justification: justification ?? finding.justification,
      updatedBy: _updatedBy,
      updatedAt: new Date().toISOString(),
      // observationDetails MUST remain immutable to preserve original evidence digest
      observationDetails: finding.observationDetails,
    };

    this.saveFinding(updated);
    return updated;
  }

  public clearForTesting(): void {
    this.findings.clear();
  }
}

export const defaultFindingsRegistry: FindingsRegistryInterface = new DefaultFindingsRegistry();

export class ScanOrchestrator {
  private static instance: ScanOrchestrator;
  private readonly storage: StorageInterface;
  private readonly abortCoordinator: AbortCoordinator;
  private readonly findingsRegistry: FindingsRegistryInterface;
  private readonly scans = new Map<string, ScanRecord[]>(); // orgId -> ScanRecord[]
  private crawlerFactory?: (options: any) => { crawl(targetUrl: string, context?: any): Promise<any> };

  public setCrawlerFactoryForTesting(
    factory?: (options: any) => { crawl(targetUrl: string, context?: any): Promise<any> }
  ): void {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('Test crawler factories are prohibited in production.');
    }
    this.crawlerFactory = factory;
  }

  public static readonly MAX_ACTIVE_SCANS_PER_ORG = 3;

  constructor(options: {
    storage: StorageInterface;
    abortCoordinator?: AbortCoordinator;
    findingsRegistry?: FindingsRegistryInterface;
  }) {
    this.storage = options.storage;
    this.abortCoordinator = options.abortCoordinator ?? AbortCoordinator.getInstance();
    this.findingsRegistry = options.findingsRegistry ?? defaultFindingsRegistry;
  }

  public static getOrCreateInstance(storage: StorageInterface): ScanOrchestrator {
    if (!ScanOrchestrator.instance || ScanOrchestrator.instance.storage !== storage) {
      ScanOrchestrator.instance = new ScanOrchestrator({ storage });
    }
    return ScanOrchestrator.instance;
  }

  public static resetInstanceForTesting(): void {
    ScanOrchestrator.instance = undefined as any;
  }

  public getScansForOrg(orgId: string): ScanRecord[] {
    let list = this.scans.get(orgId);
    if (!list) {
      list = [];
      this.scans.set(orgId, list);
    }
    return list;
  }

  public getScanById(orgId: string, scanId: string): ScanRecord | null {
    const list = this.getScansForOrg(orgId);
    return list.find((s) => s.scanId === scanId) || null;
  }

  public getFindingsRegistry(): FindingsRegistryInterface {
    return this.findingsRegistry;
  }

  public clearForTesting(): void {
    this.scans.clear();
    this.findingsRegistry.clearForTesting();
  }

  /**
   * Preflight authorization and concurrency validation.
   */
  public async preflightScan(options: LaunchScanOptions): Promise<{
    site: any;
    targetUrl: string;
  }> {
    const { orgId, siteId, targetUrl } = options;

    const site = await this.storage.getWebsiteById(orgId, siteId);
    if (!site) {
      const err = new Error(`Website '${siteId}' was not found in organization '${orgId}'.`);
      (err as any).code = 'WEBSITE_NOT_FOUND';
      (err as any).statusCode = 404;
      throw err;
    }

    const authCheck = DomainOwnershipVerifier.isScanAuthorized(site);
    if (!authCheck.authorized) {
      const err = new Error(
        authCheck.message || 'Scanning is blocked until domain ownership verification succeeds.'
      );
      (err as any).code = 'SCAN_UNAUTHORIZED_UNVERIFIED_DOMAIN';
      (err as any).statusCode = 403;
      (err as any).details = {
        siteId: site.siteId,
        domain: site.primaryDomain,
        status: site.status,
        scanBlocked: site.scanBlocked,
        reasonCode: authCheck.code,
      };
      throw err;
    }

    const tenantScans = this.getScansForOrg(orgId);
    const siteActiveScan = tenantScans.find(
      (s) => s.siteId === siteId && (s.status === 'RUNNING' || s.status === 'QUEUED')
    );
    if (siteActiveScan) {
      const err = new Error(
        `Another scan ('${siteActiveScan.scanId}') is currently active on website '${site.primaryDomain}'.`
      );
      (err as any).code = 'SCAN_ALREADY_RUNNING';
      (err as any).statusCode = 409;
      throw err;
    }

    const orgActiveCount = tenantScans.filter(
      (s) => s.status === 'RUNNING' || s.status === 'QUEUED'
    ).length;
    if (orgActiveCount >= ScanOrchestrator.MAX_ACTIVE_SCANS_PER_ORG) {
      const err = new Error(
        `Organization active scan concurrency limit (${ScanOrchestrator.MAX_ACTIVE_SCANS_PER_ORG}) reached.`
      );
      (err as any).code = 'CONCURRENT_SCAN_LIMIT_REACHED';
      (err as any).statusCode = 429;
      throw err;
    }

    const resolvedTargetUrl = targetUrl || `https://${site.primaryDomain}`;
    return { site, targetUrl: resolvedTargetUrl };
  }

  /**
   * Initializes, persists, and executes a real security scan job.
   */
  public async launchScan(options: LaunchScanOptions): Promise<ScanRecord> {
    const { site, targetUrl } = await this.preflightScan(options);
    const { orgId, siteId, profile, maxDepth, maxPages, rateLimitRps, excludedPaths } = options;

    const scanId = `scan-${Date.now()}-${randomUUID().slice(0, 8)}`;
    const nowIso = new Date().toISOString();

    const scanRecord: ScanRecord = {
      scanId,
      orgId,
      siteId,
      targetDomain: site.primaryDomain,
      profile,
      status: 'RUNNING',
      currentStage: 'DISCOVERY',
      progressPercent: 10,
      findingsCount: 0,
      startedAt: nowIso,
      metrics: {
        pagesCrawled: 0,
        requestsSent: 0,
        findingsCount: 0,
      },
    };

    const tenantScans = this.getScansForOrg(orgId);
    tenantScans.unshift(scanRecord);

    // Persist scan launch to storage
    await this.storage.saveScan(scanRecord as any);

    this.executePipeline({
      scanRecord,
      site,
      targetUrl,
      maxDepth,
      maxPages,
      rateLimitRps,
      excludedPaths,
    }).catch((err) => {
      console.error(`[ScanOrchestrator] Scan '${scanId}' failed with unhandled error:`, err);
    });

    return scanRecord;
  }

  /**
   * Emergency Abort Coordinator integration.
   * Rejects abort attempts on terminal scan states (COMPLETED, FAILED, ABORTED) with 409 Conflict.
   */
  public async abortScan(orgId: string, scanId: string, reason?: string): Promise<ScanRecord> {
    let scan = this.getScanById(orgId, scanId);
    if (!scan) {
      const stored = await this.storage.getScanById(orgId, scanId);
      if (stored) {
        scan = stored as ScanRecord;
      }
    }

    if (!scan) {
      const err = new Error(`Scan '${scanId}' was not found.`);
      (err as any).code = 'SCAN_NOT_FOUND';
      (err as any).statusCode = 404;
      throw err;
    }

    // Invariant: Cannot abort already terminated scans
    if (scan.status === 'COMPLETED' || scan.status === 'FAILED' || scan.status === 'ABORTED') {
      const err = new Error(
        `Cannot abort scan '${scanId}' because it is already in terminal state '${scan.status}'.`
      );
      (err as any).code = 'SCAN_ALREADY_TERMINATED';
      (err as any).statusCode = 409;
      throw err;
    }

    this.abortCoordinator.abort(orgId, scanId, reason);

    const now = new Date();
    scan.status = 'ABORTED';
    scan.completedAt = now.toISOString();
    scan.durationSeconds = Math.max(
      1,
      Math.round((now.getTime() - new Date(scan.startedAt).getTime()) / 1000)
    );

    // Persist abort status to storage
    try {
      await this.storage.saveScan(scan as any);
    } catch (saveErr) {
      console.warn(`[ScanOrchestrator] Failed to persist abort status for scan '${scanId}':`, saveErr);
    }

    return scan;
  }

  private async executePipeline(params: {
    scanRecord: ScanRecord;
    site: any;
    targetUrl: string;
    maxDepth?: number;
    maxPages?: number;
    rateLimitRps?: number;
    excludedPaths?: string[];
  }): Promise<void> {
    const { scanRecord, site, targetUrl, maxDepth, maxPages, rateLimitRps, excludedPaths } = params;
    const { orgId, scanId, siteId, profile } = scanRecord;

    const abortController = new AbortController();
    const socketRegistry = defaultActiveSocketRegistry;
    const unregisterAbort = this.abortCoordinator.registerScan(
      orgId,
      scanId,
      abortController,
      socketRegistry
    );

    const rateLimiter = new TokenBucketRateLimiter({ rps: rateLimitRps ?? 5 });

    try {
      const scanContext = await createAuthoritativeScanScopeContext(this.storage, {
        orgId,
        siteId,
        scanId,
        excludedPaths: excludedPaths || [],
      });

      // Pass token bucket rate limiter directly to SafeHttpClient
      // This enforces rate limiting on EVERY individual outbound request and hop
      // Use the singleton defaultActiveSocketRegistry so SafeHttpClient's production guard passes
      const httpClient = new SafeHttpClient({
        rateLimiter,
      });

      scanRecord.currentStage = 'CRAWL';
      scanRecord.progressPercent = 25;
      await this.storage.saveScan(scanRecord as any);

      const crawler = this.crawlerFactory
        ? this.crawlerFactory({
            scanContext,
            httpClient,
            maxDepth: maxDepth ?? 2,
            maxPages: maxPages ?? 50,
            signal: abortController.signal,
          })
        : new BoundedCrawler(scanContext, httpClient, {
            maxDepth: maxDepth ?? 2,
            maxPages: maxPages ?? 50,
          });

      let crawlResult: CrawlResult;
      try {
        crawlResult = await crawler.crawl(targetUrl);
      } catch (crawlErr: any) {
        if (abortController.signal.aborted) {
          scanRecord.status = 'ABORTED';
        } else {
          scanRecord.status = 'FAILED';
          scanRecord.error = `Crawl failed: ${crawlErr?.message || String(crawlErr)}`;
        }
        scanRecord.completedAt = new Date().toISOString();
        await this.storage.saveScan(scanRecord as any);
        return;
      }

      // Check if crawl yielded zero reachable pages
      const reachablePages = crawlResult.pages.filter((p) => p.status > 0);
      if (reachablePages.length === 0) {
        if (abortController.signal.aborted) {
          scanRecord.status = 'ABORTED';
        } else {
          scanRecord.status = 'FAILED';
          scanRecord.error =
            crawlResult.pages[0]?.error || 'Target unreachable: unable to crawl any pages.';
        }
        scanRecord.completedAt = new Date().toISOString();
        await this.storage.saveScan(scanRecord as any);
        return;
      }

      if (scanRecord.metrics) {
        scanRecord.metrics.pagesCrawled = reachablePages.length;
        scanRecord.metrics.requestsSent = httpClient.getRequestsSentCount();
      }

      if (abortController.signal.aborted) {
        scanRecord.status = 'ABORTED';
        scanRecord.completedAt = new Date().toISOString();
        await this.storage.saveScan(scanRecord as any);
        return;
      }

      // Passive Evaluation
      scanRecord.currentStage = 'PASSIVE_EVALUATION';
      scanRecord.progressPercent = 50;
      await this.storage.saveScan(scanRecord as any);

      const passiveAnalyzer = new PassiveAnalyzer();
      const passiveFindings: readonly ScannerFinding[] = await passiveAnalyzer.analyze(crawlResult);
      const allRawFindings: ScannerFinding[] = [...passiveFindings];

      // Active Probing
      if (profile === 'STANDARD_ACTIVE' || profile === 'FULL_AUDIT') {
        scanRecord.currentStage = 'ACTIVE_PROBING';
        scanRecord.progressPercent = 75;
        await this.storage.saveScan(scanRecord as any);

        // Server-controlled allowlist derived strictly from verified site / server context
        const serverAllowedPrefixes =
          scanContext.allowedEndpointPrefixes ?? site.approvedEndpointPrefixes;

        if (!serverAllowedPrefixes || serverAllowedPrefixes.length === 0) {
          // Empty or absent allowlist: treat as deny-all. Do not dispatch active probes.
          if (scanRecord.metrics) {
            scanRecord.metrics.activeProbingSkipped = 'EMPTY_OR_ABSENT_ALLOWLIST';
          }
        } else if (!abortController.signal.aborted) {
          const activeAnalyzer = new ActiveAnalyzer({
            client: httpClient,
            context: scanContext,
            enabled: true,
            allowedEndpointPrefixes: serverAllowedPrefixes,
            maxTotalRequests: 20,
            timeoutMs: 4000,
            signal: abortController.signal,
          });

          try {
            const activeFindings = await activeAnalyzer.analyze(crawlResult);
            allRawFindings.push(...activeFindings);
          } catch (activeErr) {
            console.warn(`[ScanOrchestrator] Active analyzer encountered non-fatal error:`, activeErr);
          }
        }
      }

      if (abortController.signal.aborted) {
        scanRecord.status = 'ABORTED';
        scanRecord.completedAt = new Date().toISOString();
        await this.storage.saveScan(scanRecord as any);
        return;
      }

      // Severity Scoring & Cryptographic Evidence Signing (TASK-806)
      scanRecord.currentStage = 'REPORT_GENERATION';
      scanRecord.progressPercent = 90;
      await this.storage.saveScan(scanRecord as any);

      const evidenceCollector = new EvidenceCollector();
      const processedFindings: AssessmentFindingEvidence[] = [];

      for (const finding of allRawFindings) {
        const evidence = evidenceCollector.collectEvidence({
          scanId,
          orgId,
          siteId,
          finding,
        });
        processedFindings.push(evidence);
        this.findingsRegistry.saveFinding(evidence);
        await this.storage.saveFinding(evidence);
      }

      // Posture calculation
      const scoringEngine = new ScoringEngine();
      const posture = scoringEngine.calculateSitePosture(allRawFindings);
      scanRecord.posture = posture;

      // Completion (final abort guard prevents overwriting an in-flight emergency abort)
      if (abortController.signal.aborted || scanRecord.status === 'ABORTED') {
        scanRecord.status = 'ABORTED';
        scanRecord.completedAt = scanRecord.completedAt || new Date().toISOString();
        await this.storage.saveScan(scanRecord as any);
        return;
      }

      const completedTime = new Date();
      scanRecord.status = 'COMPLETED';
      scanRecord.progressPercent = 100;
      scanRecord.findingsCount = processedFindings.length;
      scanRecord.completedAt = completedTime.toISOString();
      scanRecord.durationSeconds = Math.max(
        1,
        Math.round((completedTime.getTime() - new Date(scanRecord.startedAt).getTime()) / 1000)
      );

      if (scanRecord.metrics) {
        scanRecord.metrics.findingsCount = processedFindings.length;
        scanRecord.metrics.requestsSent = httpClient.getRequestsSentCount();
      }

      await this.storage.saveScan(scanRecord as any);
    } catch (err: any) {
      if (abortController.signal.aborted) {
        scanRecord.status = 'ABORTED';
      } else {
        scanRecord.status = 'FAILED';
        scanRecord.error = err?.message || 'Scan execution encountered an unexpected failure.';
      }
      scanRecord.completedAt = new Date().toISOString();
      await this.storage.saveScan(scanRecord as any);
    } finally {
      unregisterAbort();
    }
  }
}
