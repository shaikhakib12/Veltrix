import { createHash } from 'node:crypto';
import type {
  SecurityEvent,
  Incident,
  IncidentStatus,
  Severity,
  DetectionRule,
  Detection,
  DetectionQueryOptions,
  ThreatIndicator,
  ResponseExecution,
  AuditLog,
  AuditState,
  WebsiteAsset,
  Integration,
  ScanJobRecord,
  AssessmentFindingEvidence,
} from '@veltrix/shared';
import type { StorageInterface, EventQueryOptions } from './storage-interface.js';
import { signCursor, verifyCursor, computeFilterHash } from '../utils/cursor.js';

export interface SupabaseStoreOptions {
  supabaseUrl?: string;
  secretKey?: string;
  fetcher?: typeof globalThis.fetch;
}

const GENESIS_HASH = '0'.repeat(64);
const DEFAULT_LIMIT = 50;
const MAX_LIMIT = 200;

function canonicalStringify(obj: unknown): string {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const record = obj as Record<string, unknown>;
  const sortedKeys = Object.keys(record).sort();
  return (
    '{' +
    sortedKeys
      .map((key) => `${JSON.stringify(key)}:${canonicalStringify(record[key])}`)
      .join(',') +
    '}'
  );
}

function computeAuditHash(
  prevHash: string,
  data: Omit<AuditLog, 'prevHash' | 'currentHash'>
): string {
  const payload = `${prevHash}|${data.logId}|${data.orgId}|${data.timestamp}|${data.action}|${data.actor.userId}|${canonicalStringify(data.details)}`;
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function enc(value: string): string {
  return encodeURIComponent(value);
}

function clampLimit(limit?: number): number {
  if (!limit || !Number.isFinite(limit)) return DEFAULT_LIMIT;
  return Math.max(1, Math.min(MAX_LIMIT, Math.floor(limit)));
}

function parseContentRangeTotal(header: string | null): number | undefined {
  if (!header) return undefined;
  const match = /\/(\d+)$/.exec(header.trim());
  return match && match[1] ? Number.parseInt(match[1], 10) : undefined;
}

/**
 * Supabase PostgreSQL implementation of `StorageInterface` over PostgREST.
 *
 * Security invariants:
 * - Uses server-side `SUPABASE_SECRET_KEY` (or legacy `SUPABASE_SERVICE_ROLE_KEY`).
 *   NEVER ship this key to browsers or client bundles.
 * - Because service-role / secret keys bypass PostgreSQL RLS, EVERY tenant-scoped
 *   read, update, and delete explicitly filters on `org_id=eq.<orgId>`.
 * - Fails closed when `SUPABASE_URL` or secret key is missing (never silently falls
 *   back to volatile `MemoryStore`).
 * - Uses signed HMAC keyset/offset cursors bound to `orgId` and canonical filter hash.
 * - Supports optimistic concurrency (`expectedUpdatedAt`) on `updateFinding()`.
 * - Uses canonical SHA-256 hash chaining on `audit_logs`.
 * - Rejects injected `fetcher` overrides in `NODE_ENV=production`.
 */
export class SupabaseStore implements StorageInterface {
  private readonly supabaseUrl: string;
  private readonly secretKey: string;
  private readonly fetcher: typeof globalThis.fetch;

  constructor(options?: SupabaseStoreOptions) {
    if (process.env.NODE_ENV === 'production' && options?.fetcher) {
      throw new Error(
        'FATAL_SECURITY_ERROR: Injected fetcher override is prohibited in production.'
      );
    }

    this.supabaseUrl = (options?.supabaseUrl ?? process.env.SUPABASE_URL ?? '').replace(/\/+$/, '');
    this.secretKey =
      options?.secretKey ??
      process.env.SUPABASE_SECRET_KEY ??
      process.env.SUPABASE_SERVICE_ROLE_KEY ??
      '';
    this.fetcher = options?.fetcher || globalThis.fetch;

    if (!this.supabaseUrl || !this.secretKey) {
      throw new Error(
        'SUPABASE_NOT_CONFIGURED: SUPABASE_URL and SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_ROLE_KEY) are required for SupabaseStore.'
      );
    }
  }

  private headers(prefer?: string): Record<string, string> {
    const h: Record<string, string> = {
      apikey: this.secretKey,
      Authorization: `Bearer ${this.secretKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    if (prefer) {
      h.Prefer = prefer;
    }
    return h;
  }

  private async request<T>(
    tableAndQuery: string,
    init: {
      method?: string;
      body?: unknown;
      prefer?: string;
      allowStatus?: number[];
    } = {}
  ): Promise<{ status: number; data: T; contentRange: string | null }> {
    const url = `${this.supabaseUrl}/rest/v1/${tableAndQuery}`;
    const response = await this.fetcher(url, {
      method: init.method || 'GET',
      headers: this.headers(init.prefer),
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      signal: AbortSignal.timeout(10_000),
    });

    const contentRange = response.headers.get('content-range');
    if (init.allowStatus?.includes(response.status)) {
      const text = await response.text();
      return {
        status: response.status,
        data: (text ? JSON.parse(text) : null) as T,
        contentRange,
      };
    }

    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      const err = new Error(
        `SUPABASE_QUERY_FAILED: ${init.method || 'GET'} ${tableAndQuery} returned HTTP ${response.status}${detail ? `: ${detail.slice(0, 300)}` : ''}`
      );
      (err as unknown as { statusCode: number }).statusCode = response.status;
      throw err;
    }

    if (response.status === 204) {
      return { status: 204, data: undefined as T, contentRange };
    }

    const text = await response.text();
    return {
      status: response.status,
      data: (text ? JSON.parse(text) : null) as T,
      contentRange,
    };
  }

  private resolveOffset(
    orgId: string,
    options?: Record<string, unknown>
  ): number {
    const cursor = typeof options?.cursor === 'string' ? options.cursor : undefined;
    if (!cursor) return 0;
    try {
      const verified = verifyCursor(cursor, orgId, options as EventQueryOptions);
      return verified.offset ?? 0;
    } catch {
      throw new Error('INVALID_CURSOR');
    }
  }

  private nextCursorIfMore(
    orgId: string,
    options: Record<string, unknown> | undefined,
    offset: number,
    returnedCount: number,
    limit: number,
    total?: number
  ): string | undefined {
    const nextOffset = offset + returnedCount;
    const hasMore =
      total !== undefined ? nextOffset < total : returnedCount === limit;
    if (!hasMore || returnedCount === 0) return undefined;
    return signCursor({
      orgId,
      filterHash: computeFilterHash(options),
      offset: nextOffset,
    });
  }

  // --- Row Mappers (snake_case <-> camelCase) ---

  private mapEventRow(row: Record<string, any>): SecurityEvent {
    return {
      eventId: row.event_id,
      orgId: row.org_id,
      timestamp: row.occurred_at,
      ingestedAt: row.ingested_at,
      eventType: row.event_type,
      severity: row.severity,
      category: row.category,
      sourceIp: row.source_ip || '',
      username: row.username ?? undefined,
      sourceSystem: row.source_system,
      idempotencyKey: row.idempotency_key ?? undefined,
      isSimulated: Boolean(row.is_simulated),
      metadata: row.metadata || {},
      trustedEvidenceContext: row.trusted_evidence_context ?? undefined,
    };
  }

  private mapDetectionRow(row: Record<string, any>): Detection {
    return {
      detectionId: row.detection_id,
      ruleId: row.rule_id,
      ruleName: row.rule_name,
      orgId: row.org_id,
      severity: row.severity,
      confidence: Number(row.confidence),
      category: row.category,
      title: row.title,
      description: row.description || '',
      detectedAt: row.detected_at,
      status: row.status,
      dedupKey: row.dedup_key,
      relatedEventIds: Array.isArray(row.related_event_ids) ? row.related_event_ids : [],
      evidence: row.evidence || {},
      mitreAttack: row.mitre_attack ?? undefined,
      ttl: row.expires_at ? Math.floor(new Date(row.expires_at).getTime() / 1000) : undefined,
    };
  }

  private mapIncidentRow(row: Record<string, any>): Incident {
    return {
      incidentId: row.incident_id,
      orgId: row.org_id,
      siteId: row.site_id ?? undefined,
      domain: row.domain ?? undefined,
      sourceIp: row.source_ip ?? undefined,
      title: row.title,
      description: row.description || '',
      severity: row.severity,
      riskScore: Number(row.risk_score),
      status: row.status,
      assignedTo: row.assigned_to ?? undefined,
      highestConfidence: row.highest_confidence ?? undefined,
      attackTypes: Array.isArray(row.attack_types) ? row.attack_types : [],
      associatedEventIds: Array.isArray(row.associated_event_ids) ? row.associated_event_ids : [],
      suggestedResponses: Array.isArray(row.suggested_responses) ? row.suggested_responses : [],
      riskFactors: row.risk_factors || {},
      webRiskFactors: row.web_risk_factors ?? undefined,
      riskBand: row.web_risk_factors?.riskBand ?? undefined,
      timeline: Array.isArray(row.timeline) ? row.timeline : [],
      notes: Array.isArray(row.notes) ? row.notes : [],
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapRuleRow(row: Record<string, any>): DetectionRule {
    return {
      ruleId: row.rule_id,
      orgId: row.org_id,
      name: row.name,
      description: row.description || '',
      category: row.category,
      severity: row.severity,
      threshold: Number(row.threshold),
      slidingWindowSeconds: Number(row.sliding_window_seconds),
      isEnabled: Boolean(row.is_enabled),
      mitreAttack: row.mitre_attack ?? undefined,
      condition: row.config || {},
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapIndicatorRow(row: Record<string, any>): ThreatIndicator {
    const meta = (row.metadata || {}) as Record<string, unknown>;
    return {
      indicatorId: row.indicator_id,
      orgId: row.org_id === 'global' ? undefined : row.org_id,
      type: row.type,
      value: row.value,
      threatType: row.threat_type,
      severity: row.severity,
      confidence: Number(row.confidence),
      source: row.source,
      provenance: row.provenance,
      isFlagged: Boolean(row.is_flagged),
      firstSeen: row.first_seen,
      lastSeen: row.last_seen,
      retrievedAt: row.retrieved_at,
      submittedBy: typeof meta.submittedBy === 'string' ? meta.submittedBy : undefined,
      expiresAt: typeof meta.expiresAt === 'string' ? meta.expiresAt : undefined,
      metadata: meta,
    };
  }

  private mapExecutionRow(row: Record<string, any>): ResponseExecution {
    return {
      executionId: row.execution_id,
      orgId: row.org_id,
      incidentId: row.incident_id,
      actionType: row.action_type,
      target: row.target,
      parameters: row.parameters || {},
      status: row.status,
      requestedBy: row.requested_by,
      approvedBy: row.approved_by ?? undefined,
      isSimulated: Boolean(row.is_simulated),
      rollbackCapable: Boolean(row.rollback_capable),
      result: row.result ?? undefined,
      executedAt: row.executed_at ?? undefined,
      rolledBackAt: row.rolled_back_at ?? undefined,
    };
  }

  private mapAuditRow(row: Record<string, any>): AuditLog {
    return {
      logId: row.log_id,
      orgId: row.org_id,
      timestamp: row.occurred_at,
      action: row.action,
      actor: row.actor,
      details: row.details || {},
      prevHash: row.prev_hash,
      currentHash: row.current_hash,
    };
  }

  private mapWebsiteRow(row: Record<string, any>): WebsiteAsset {
    const vp = (row.verification_payload || {}) as Record<string, any>;
    return {
      siteId: row.site_id,
      orgId: row.org_id,
      name: row.name,
      primaryDomain: row.primary_domain,
      approvedSubdomains: Array.isArray(row.approved_subdomains) ? row.approved_subdomains : [],
      approvedEndpointPrefixes: Array.isArray(row.approved_endpoint_prefixes)
        ? row.approved_endpoint_prefixes
        : [],
      environment: row.environment,
      status: row.status,
      riskTier: row.risk_tier,
      tags: Array.isArray(row.tags) ? row.tags : [],
      scanBlocked: Boolean(row.scan_blocked),
      verificationToken: vp.verificationToken || '',
      tokenHash: row.verification_token_hash ?? undefined,
      tokenCreatedAt: vp.tokenCreatedAt || row.created_at,
      dnsTxtRecord: vp.dnsTxtRecord || { host: '', value: '' },
      httpChallenge: vp.httpChallenge || {
        url: '',
        expectedBody: { veltrixChallengeToken: '', orgId: row.org_id },
      },
      metaTag: vp.metaTag ?? undefined,
      verifiedMethod: row.verification_method ?? undefined,
      verifiedAt: row.verified_at ?? undefined,
      expiresAt: row.expires_at ?? undefined,
      gracePeriodEndsAt: row.grace_period_ends_at ?? undefined,
      verificationAttempts: Number(row.verification_attempts || 0),
      lastVerificationAttemptAt: row.last_verification_attempt_at ?? undefined,
      health: row.health || { telemetryStatus: 'INACTIVE', eventsPerMinute: 0 },
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapIntegrationRow(row: Record<string, any>): Integration {
    const meta = (row.metadata || {}) as Record<string, any>;
    return {
      integrationId: row.integration_id,
      orgId: row.org_id,
      siteId: row.site_id ?? undefined,
      name: row.name,
      type: row.type,
      description: row.description ?? undefined,
      status: row.status,
      apiKeyPrefix: row.api_key_prefix,
      apiKeyHash: row.api_key_hash,
      lastSeenAt: row.last_seen_at ?? undefined,
      health: meta.health || { status: 'INACTIVE', eventsReceived: 0 },
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private mapScanRow(row: Record<string, any>): ScanJobRecord {
    return {
      scanId: row.scan_id,
      orgId: row.org_id,
      siteId: row.site_id,
      targetDomain: row.target_domain,
      profile: row.profile,
      status: row.status,
      currentStage: row.current_stage,
      progressPercent: Number(row.progress_percent),
      findingsCount: Number(row.findings_count),
      startedAt: row.started_at,
      completedAt: row.completed_at ?? undefined,
      durationSeconds: row.duration_seconds !== null && row.duration_seconds !== undefined
        ? Number(row.duration_seconds)
        : undefined,
      error: row.error ?? undefined,
      posture: row.posture ?? undefined,
      metrics: row.metrics ?? undefined,
    };
  }

  private mapFindingRow(row: Record<string, any>): AssessmentFindingEvidence {
    return {
      findingId: row.finding_id,
      scanId: row.scan_id,
      orgId: row.org_id,
      siteId: row.site_id,
      ruleId: row.rule_id,
      vulnerabilityType: row.vulnerability_type,
      title: row.title,
      description: row.description,
      remediation: row.remediation,
      severity: row.severity,
      confidence: row.confidence,
      status: row.status,
      riskScore: Number(row.risk_score),
      cvss: row.cvss,
      targetUrl: row.target_url,
      endpoint: row.endpoint ?? undefined,
      curlReproduction: row.curl_reproduction || '',
      requestExcerpt: row.request_excerpt || '',
      responseExcerpt: row.response_excerpt || '',
      observationDetails: row.observation_details || {},
      sha256Digest: row.sha256_digest,
      trustedEvidenceContext: row.trusted_evidence_context ?? undefined,
      justification: row.justification ?? undefined,
      discoveredAt: row.discovered_at,
      updatedAt: row.updated_at,
      updatedBy: row.updated_by ?? undefined,
    };
  }

  // --- Security Events Telemetry ---

  async saveEvent(
    event: SecurityEvent,
    payloadHash?: string
  ): Promise<{ saved: boolean; isDuplicate: boolean; eventId?: string }> {
    const idempotencyKey = event.idempotencyKey || event.eventId;
    const siteId =
      event.metadata && typeof (event.metadata as any).siteId === 'string'
        ? (event.metadata as any).siteId
        : null;

    const res = await this.request<Record<string, any>[]>('security_events', {
      method: 'POST',
      prefer: 'return=minimal',
      allowStatus: [409],
      body: {
        event_id: event.eventId,
        org_id: event.orgId,
        site_id: siteId,
        occurred_at: event.timestamp,
        ingested_at: event.ingestedAt || new Date().toISOString(),
        event_type: event.eventType,
        severity: event.severity,
        category: event.category,
        source_ip: event.sourceIp || null,
        username: event.username || null,
        source_system: event.sourceSystem,
        idempotency_key: idempotencyKey,
        payload_hash: payloadHash || null,
        is_simulated: Boolean(event.isSimulated),
        metadata: event.metadata || {},
        trusted_evidence_context: event.trustedEvidenceContext || null,
      },
    });

    if (res.status === 409) {
      const lookup = await this.request<Record<string, any>[]>(
        `security_events?org_id=eq.${enc(event.orgId)}&or=(idempotency_key.eq.${enc(idempotencyKey)},event_id.eq.${enc(event.eventId)})&select=event_id,payload_hash&limit=1`
      );
      const existing = lookup.data?.[0];
      if (existing && payloadHash && existing.payload_hash && existing.payload_hash !== payloadHash) {
        const err = new Error(
          'Idempotency key or Event ID was previously used with a different request payload.'
        );
        (err as unknown as { code: string }).code = 'IDEMPOTENCY_PAYLOAD_MISMATCH';
        throw err;
      }
      return {
        saved: false,
        isDuplicate: true,
        eventId: existing?.event_id || event.eventId,
      };
    }

    return { saved: true, isDuplicate: false, eventId: event.eventId };
  }

  async getEvents(
    orgId: string,
    options?: EventQueryOptions
  ): Promise<{ items: SecurityEvent[]; nextCursor?: string; total?: number }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];

    if (options?.eventType) params.push(`event_type=eq.${enc(options.eventType)}`);
    if (options?.severity) params.push(`severity=eq.${enc(options.severity)}`);
    if (options?.sourceIp) params.push(`source_ip=eq.${enc(options.sourceIp)}`);
    if (options?.username) params.push(`username=eq.${enc(options.username)}`);
    if (options?.sourceSystem) params.push(`source_system=eq.${enc(options.sourceSystem)}`);
    if (options?.startTime) params.push(`occurred_at=gte.${enc(options.startTime)}`);
    if (options?.endTime) params.push(`occurred_at=lte.${enc(options.endTime)}`);

    params.push('order=occurred_at.desc,event_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(`security_events?${params.join('&')}`, {
      prefer: 'count=exact',
    });
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange);

    return {
      items: rows.map((r) => this.mapEventRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
      total,
    };
  }

  async getEventById(orgId: string, eventId: string): Promise<SecurityEvent | null> {
    const res = await this.request<Record<string, any>[]>(
      `security_events?org_id=eq.${enc(orgId)}&event_id=eq.${enc(eventId)}&limit=1`
    );
    return res.data?.[0] ? this.mapEventRow(res.data[0]) : null;
  }

  // --- Threat Detections ---

  async saveDetection(detection: Detection): Promise<{ saved: boolean; isDuplicate: boolean }> {
    const dedupKey = detection.dedupKey || `${detection.ruleId}:${detection.detectionId}`;
    const siteId =
      detection.evidence?.details && typeof (detection.evidence.details as any).siteId === 'string'
        ? (detection.evidence.details as any).siteId
        : null;

    const res = await this.request<Record<string, any>[]>('detections', {
      method: 'POST',
      prefer: 'return=minimal',
      allowStatus: [409],
      body: {
        detection_id: detection.detectionId,
        org_id: detection.orgId,
        rule_id: detection.ruleId,
        rule_name: detection.ruleName,
        site_id: siteId,
        severity: detection.severity,
        confidence: detection.confidence,
        category: detection.category,
        title: detection.title,
        description: detection.description,
        detected_at: detection.detectedAt,
        status: detection.status || 'ACTIVE',
        dedup_key: dedupKey,
        related_event_ids: detection.relatedEventIds || [],
        evidence: detection.evidence || {},
        mitre_attack: detection.mitreAttack || null,
        expires_at: detection.ttl ? new Date(detection.ttl * 1000).toISOString() : null,
      },
    });

    if (res.status === 409) {
      return { saved: false, isDuplicate: true };
    }
    return { saved: true, isDuplicate: false };
  }

  async getDetections(
    orgId: string,
    options?: DetectionQueryOptions
  ): Promise<{ items: Detection[]; nextCursor?: string; total?: number }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];

    if (options?.ruleId) params.push(`rule_id=eq.${enc(options.ruleId)}`);
    if (options?.severity) params.push(`severity=eq.${enc(options.severity)}`);
    if (options?.status) params.push(`status=eq.${enc(options.status)}`);
    if (options?.siteId) params.push(`site_id=eq.${enc(options.siteId)}`);
    if (options?.startTime) params.push(`detected_at=gte.${enc(options.startTime)}`);
    if (options?.endTime) params.push(`detected_at=lte.${enc(options.endTime)}`);

    params.push('order=detected_at.desc,detection_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(`detections?${params.join('&')}`, {
      prefer: 'count=exact',
    });
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange);

    return {
      items: rows.map((r) => this.mapDetectionRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
      total,
    };
  }

  async getDetectionById(orgId: string, detectionId: string): Promise<Detection | null> {
    const res = await this.request<Record<string, any>[]>(
      `detections?org_id=eq.${enc(orgId)}&detection_id=eq.${enc(detectionId)}&limit=1`
    );
    return res.data?.[0] ? this.mapDetectionRow(res.data[0]) : null;
  }

  // --- Incidents Management ---

  async saveIncident(incident: Incident): Promise<void> {
    await this.request('incidents?on_conflict=incident_id', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: {
        incident_id: incident.incidentId,
        org_id: incident.orgId,
        site_id: incident.siteId || null,
        domain: incident.domain || null,
        source_ip: incident.sourceIp || null,
        title: incident.title,
        description: incident.description,
        severity: incident.severity,
        risk_score: incident.riskScore,
        status: incident.status,
        assigned_to: incident.assignedTo || null,
        highest_confidence: incident.highestConfidence || null,
        attack_types: incident.attackTypes || [],
        associated_event_ids: incident.associatedEventIds || [],
        suggested_responses: incident.suggestedResponses || [],
        risk_factors: incident.riskFactors || {},
        web_risk_factors: incident.webRiskFactors || null,
        timeline: incident.timeline || [],
        notes: incident.notes || [],
        created_at: incident.createdAt,
        updated_at: incident.updatedAt,
      },
    });
  }

  async getIncidents(
    orgId: string,
    options?: {
      status?: IncidentStatus;
      severity?: Severity;
      siteId?: string;
      limit?: number;
      cursor?: string;
    }
  ): Promise<{ items: Incident[]; nextCursor?: string }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];

    if (options?.status) params.push(`status=eq.${enc(options.status)}`);
    if (options?.severity) params.push(`severity=eq.${enc(options.severity)}`);
    if (options?.siteId) params.push(`site_id=eq.${enc(options.siteId)}`);

    params.push('order=risk_score.desc,created_at.desc,incident_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(`incidents?${params.join('&')}`, {
      prefer: 'count=exact',
    });
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange);

    return {
      items: rows.map((r) => this.mapIncidentRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
    };
  }

  async getIncidentById(orgId: string, incidentId: string): Promise<Incident | null> {
    const res = await this.request<Record<string, any>[]>(
      `incidents?org_id=eq.${enc(orgId)}&incident_id=eq.${enc(incidentId)}&limit=1`
    );
    return res.data?.[0] ? this.mapIncidentRow(res.data[0]) : null;
  }

  async updateIncident(
    orgId: string,
    incidentId: string,
    updates: Partial<Incident>
  ): Promise<Incident | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.title !== undefined) patch.title = updates.title;
    if (updates.description !== undefined) patch.description = updates.description;
    if (updates.severity !== undefined) patch.severity = updates.severity;
    if (updates.riskScore !== undefined) patch.risk_score = updates.riskScore;
    if (updates.status !== undefined) patch.status = updates.status;
    if (updates.assignedTo !== undefined) patch.assigned_to = updates.assignedTo;
    if (updates.associatedEventIds !== undefined) patch.associated_event_ids = updates.associatedEventIds;
    if (updates.suggestedResponses !== undefined) patch.suggested_responses = updates.suggestedResponses;
    if (updates.riskFactors !== undefined) patch.risk_factors = updates.riskFactors;
    if (updates.webRiskFactors !== undefined) patch.web_risk_factors = updates.webRiskFactors;
    if (updates.timeline !== undefined) patch.timeline = updates.timeline;
    if (updates.notes !== undefined) patch.notes = updates.notes;

    const res = await this.request<Record<string, any>[]>(
      `incidents?org_id=eq.${enc(orgId)}&incident_id=eq.${enc(incidentId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapIncidentRow(res.data[0]) : null;
  }

  // --- Detection Rules ---

  async saveRule(rule: DetectionRule): Promise<void> {
    await this.request('detection_rules?on_conflict=org_id,rule_id', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: {
        org_id: rule.orgId,
        rule_id: rule.ruleId,
        name: rule.name,
        description: rule.description,
        category: rule.category,
        severity: rule.severity,
        threshold: rule.threshold,
        sliding_window_seconds: rule.slidingWindowSeconds,
        is_enabled: rule.isEnabled,
        mitre_attack: rule.mitreAttack || null,
        config: rule.condition || {},
        created_at: rule.createdAt,
        updated_at: rule.updatedAt,
      },
    });
  }

  async getRules(orgId: string): Promise<DetectionRule[]> {
    const res = await this.request<Record<string, any>[]>(
      `detection_rules?org_id=eq.${enc(orgId)}&order=rule_id.asc`
    );
    return (res.data || []).map((r) => this.mapRuleRow(r));
  }

  async getRuleById(orgId: string, ruleId: string): Promise<DetectionRule | null> {
    const res = await this.request<Record<string, any>[]>(
      `detection_rules?org_id=eq.${enc(orgId)}&rule_id=eq.${enc(ruleId)}&limit=1`
    );
    return res.data?.[0] ? this.mapRuleRow(res.data[0]) : null;
  }

  async updateRule(
    orgId: string,
    ruleId: string,
    updates: Partial<DetectionRule>
  ): Promise<DetectionRule | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.name !== undefined) patch.name = updates.name;
    if (updates.description !== undefined) patch.description = updates.description;
    if (updates.category !== undefined) patch.category = updates.category;
    if (updates.severity !== undefined) patch.severity = updates.severity;
    if (updates.threshold !== undefined) patch.threshold = updates.threshold;
    if (updates.slidingWindowSeconds !== undefined) {
      patch.sliding_window_seconds = updates.slidingWindowSeconds;
    }
    if (updates.isEnabled !== undefined) patch.is_enabled = updates.isEnabled;
    if (updates.mitreAttack !== undefined) patch.mitre_attack = updates.mitreAttack;
    if (updates.condition !== undefined) patch.config = updates.condition;

    const res = await this.request<Record<string, any>[]>(
      `detection_rules?org_id=eq.${enc(orgId)}&rule_id=eq.${enc(ruleId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapRuleRow(res.data[0]) : null;
  }

  saveDetectionRule(rule: DetectionRule): Promise<void> {
    return this.saveRule(rule);
  }
  getDetectionRules(orgId: string): Promise<DetectionRule[]> {
    return this.getRules(orgId);
  }
  getDetectionRuleById(orgId: string, ruleId: string): Promise<DetectionRule | null> {
    return this.getRuleById(orgId, ruleId);
  }
  updateDetectionRule(
    orgId: string,
    ruleId: string,
    updates: Partial<DetectionRule>
  ): Promise<DetectionRule | null> {
    return this.updateRule(orgId, ruleId, updates);
  }

  // --- Threat Indicators ---

  async saveIndicator(indicator: ThreatIndicator): Promise<void> {
    const orgId = indicator.orgId || 'global';
    const meta: Record<string, unknown> = {
      ...(indicator.metadata || {}),
      ...(indicator.submittedBy ? { submittedBy: indicator.submittedBy } : {}),
      ...(indicator.expiresAt ? { expiresAt: indicator.expiresAt } : {}),
    };

    await this.request('threat_indicators?on_conflict=org_id,type,value', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: {
        indicator_id: indicator.indicatorId,
        org_id: orgId,
        type: indicator.type,
        value: indicator.value,
        threat_type: indicator.threatType,
        severity: indicator.severity,
        confidence: indicator.confidence,
        source: indicator.source,
        provenance: indicator.provenance,
        is_flagged: indicator.isFlagged,
        first_seen: indicator.firstSeen,
        last_seen: indicator.lastSeen,
        retrieved_at: indicator.retrievedAt || new Date().toISOString(),
        metadata: meta,
      },
    });
  }

  async getIndicatorByValue(
    type: ThreatIndicator['type'],
    value: string,
    orgId?: string
  ): Promise<ThreatIndicator | null> {
    const scope = orgId
      ? `or=(org_id.eq.${enc(orgId)},org_id.eq.global)`
      : `org_id=eq.global`;
    const res = await this.request<Record<string, any>[]>(
      `threat_indicators?type=eq.${enc(type)}&value=eq.${enc(value)}&${scope}&limit=1`
    );
    return res.data?.[0] ? this.mapIndicatorRow(res.data[0]) : null;
  }

  async getIndicatorById(indicatorId: string, orgId?: string): Promise<ThreatIndicator | null> {
    const scope = orgId
      ? `&or=(org_id.eq.${enc(orgId)},org_id.eq.global)`
      : '';
    const res = await this.request<Record<string, any>[]>(
      `threat_indicators?indicator_id=eq.${enc(indicatorId)}${scope}&limit=1`
    );
    return res.data?.[0] ? this.mapIndicatorRow(res.data[0]) : null;
  }

  async listIndicators(orgId?: string, limit = 100): Promise<ThreatIndicator[]> {
    const scope = orgId
      ? `or=(org_id.eq.${enc(orgId)},org_id.eq.global)&`
      : '';
    const res = await this.request<Record<string, any>[]>(
      `threat_indicators?${scope}order=confidence.desc,last_seen.desc&limit=${clampLimit(limit)}`
    );
    return (res.data || []).map((r) => this.mapIndicatorRow(r));
  }

  async updateIndicator(
    indicatorId: string,
    updates: Partial<ThreatIndicator>,
    orgId?: string
  ): Promise<ThreatIndicator | null> {
    const patch: Record<string, unknown> = {};
    if (updates.threatType !== undefined) patch.threat_type = updates.threatType;
    if (updates.severity !== undefined) patch.severity = updates.severity;
    if (updates.confidence !== undefined) patch.confidence = updates.confidence;
    if (updates.isFlagged !== undefined) patch.is_flagged = updates.isFlagged;
    if (updates.lastSeen !== undefined) patch.last_seen = updates.lastSeen;
    if (updates.metadata !== undefined) patch.metadata = updates.metadata;

    const scope = orgId ? `&org_id=eq.${enc(orgId)}` : '';
    const res = await this.request<Record<string, any>[]>(
      `threat_indicators?indicator_id=eq.${enc(indicatorId)}${scope}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapIndicatorRow(res.data[0]) : null;
  }

  async deleteIndicator(indicatorId: string, orgId?: string): Promise<boolean> {
    const scope = orgId ? `&org_id=eq.${enc(orgId)}` : '';
    const res = await this.request<Record<string, any>[]>(
      `threat_indicators?indicator_id=eq.${enc(indicatorId)}${scope}`,
      { method: 'DELETE', prefer: 'return=representation' }
    );
    return Array.isArray(res.data) && res.data.length > 0;
  }

  // --- Defensive Response Executions ---

  async saveExecution(execution: ResponseExecution): Promise<void> {
    await this.request('response_executions?on_conflict=execution_id', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: {
        execution_id: execution.executionId,
        org_id: execution.orgId,
        incident_id: execution.incidentId,
        action_type: execution.actionType,
        target: execution.target,
        parameters: execution.parameters || {},
        status: execution.status,
        requested_by: execution.requestedBy,
        approved_by: execution.approvedBy || null,
        is_simulated: execution.isSimulated,
        rollback_capable: execution.rollbackCapable,
        result: execution.result || null,
        executed_at: execution.executedAt || null,
        rolled_back_at: execution.rolledBackAt || null,
      },
    });
  }

  async getExecutionById(orgId: string, executionId: string): Promise<ResponseExecution | null> {
    const res = await this.request<Record<string, any>[]>(
      `response_executions?org_id=eq.${enc(orgId)}&execution_id=eq.${enc(executionId)}&limit=1`
    );
    return res.data?.[0] ? this.mapExecutionRow(res.data[0]) : null;
  }

  async listExecutions(orgId: string, incidentId?: string): Promise<ResponseExecution[]> {
    const filter = incidentId ? `&incident_id=eq.${enc(incidentId)}` : '';
    const res = await this.request<Record<string, any>[]>(
      `response_executions?org_id=eq.${enc(orgId)}${filter}&order=created_at.desc`
    );
    return (res.data || []).map((r) => this.mapExecutionRow(r));
  }

  async updateExecution(
    orgId: string,
    executionId: string,
    updates: Partial<ResponseExecution>
  ): Promise<ResponseExecution | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.status !== undefined) patch.status = updates.status;
    if (updates.approvedBy !== undefined) patch.approved_by = updates.approvedBy;
    if (updates.result !== undefined) patch.result = updates.result;
    if (updates.executedAt !== undefined) patch.executed_at = updates.executedAt;
    if (updates.rolledBackAt !== undefined) patch.rolled_back_at = updates.rolledBackAt;

    const res = await this.request<Record<string, any>[]>(
      `response_executions?org_id=eq.${enc(orgId)}&execution_id=eq.${enc(executionId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapExecutionRow(res.data[0]) : null;
  }

  // --- Cryptographic Audit Ledger ---

  async appendAuditLog(log: Omit<AuditLog, 'prevHash' | 'currentHash'>): Promise<AuditLog> {
    const state = await this.getAuditState(log.orgId);
    const prevHash = state?.lastVerifiedHash || GENESIS_HASH;
    const currentHash = computeAuditHash(prevHash, log);

    await this.request('audit_logs', {
      method: 'POST',
      prefer: 'return=minimal',
      body: {
        log_id: log.logId,
        org_id: log.orgId,
        occurred_at: log.timestamp,
        action: log.action,
        actor: log.actor,
        details: log.details || {},
        prev_hash: prevHash,
        current_hash: currentHash,
      },
    });

    await this.request('audit_state?on_conflict=org_id', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: {
        org_id: log.orgId,
        last_verified_hash: currentHash,
        updated_at: new Date().toISOString(),
      },
    });

    return {
      ...log,
      prevHash,
      currentHash,
    };
  }

  async getAuditLogs(orgId: string, limit = 100): Promise<AuditLog[]> {
    const res = await this.request<Record<string, any>[]>(
      `audit_logs?org_id=eq.${enc(orgId)}&order=occurred_at.asc,log_id.asc&limit=${clampLimit(limit)}`
    );
    return (res.data || []).map((r) => this.mapAuditRow(r));
  }

  async getAuditState(orgId: string): Promise<AuditState | null> {
    const res = await this.request<Record<string, any>[]>(
      `audit_state?org_id=eq.${enc(orgId)}&limit=1`
    );
    if (!res.data?.[0]) return null;
    return {
      orgId: res.data[0].org_id,
      lastVerifiedHash: res.data[0].last_verified_hash,
      updatedAt: res.data[0].updated_at,
    };
  }

  async verifyAuditChain(
    orgId: string
  ): Promise<{ verified: boolean; length: number; brokenRecordId?: string }> {
    const res = await this.request<Record<string, any>[]>(
      `audit_logs?org_id=eq.${enc(orgId)}&order=occurred_at.asc,log_id.asc`
    );
    const logs = (res.data || []).map((r) => this.mapAuditRow(r));
    if (logs.length === 0) {
      return { verified: true, length: 0 };
    }

    let expectedPrevHash = GENESIS_HASH;
    for (const log of logs) {
      if (log.prevHash !== expectedPrevHash) {
        return { verified: false, length: logs.length, brokenRecordId: log.logId };
      }
      const recomputed = computeAuditHash(expectedPrevHash, log);
      if (recomputed !== log.currentHash) {
        return { verified: false, length: logs.length, brokenRecordId: log.logId };
      }
      expectedPrevHash = log.currentHash;
    }

    return { verified: true, length: logs.length };
  }

  // --- Website Asset Inventory ---

  async saveWebsite(site: WebsiteAsset): Promise<WebsiteAsset> {
    const normalizedDomain = site.primaryDomain.toLowerCase().trim();
    const res = await this.request<Record<string, any>[]>('website_assets', {
      method: 'POST',
      prefer: 'return=representation',
      allowStatus: [409],
      body: {
        site_id: site.siteId,
        org_id: site.orgId,
        name: site.name,
        primary_domain: normalizedDomain,
        approved_subdomains: site.approvedSubdomains || [],
        approved_endpoint_prefixes: site.approvedEndpointPrefixes || [],
        environment: site.environment,
        status: site.status,
        risk_tier: site.riskTier,
        tags: site.tags || [],
        scan_blocked: site.scanBlocked,
        verification_token_hash: site.tokenHash || null,
        verification_method: site.verifiedMethod || null,
        verification_payload: {
          verificationToken: site.verificationToken,
          tokenCreatedAt: site.tokenCreatedAt,
          dnsTxtRecord: site.dnsTxtRecord,
          httpChallenge: site.httpChallenge,
          metaTag: site.metaTag || null,
        },
        verified_at: site.verifiedAt || null,
        expires_at: site.expiresAt || null,
        grace_period_ends_at: site.gracePeriodEndsAt || null,
        verification_attempts: site.verificationAttempts || 0,
        last_verification_attempt_at: site.lastVerificationAttemptAt || null,
        health: site.health || { telemetryStatus: 'INACTIVE', eventsPerMinute: 0 },
        created_at: site.createdAt,
        updated_at: site.updatedAt,
      },
    });

    if (res.status === 409) {
      const err = new Error(
        `DOMAIN_ALREADY_CLAIMED: Domain '${normalizedDomain}' is already claimed by another organization.`
      );
      (err as unknown as { name: string }).name = 'ConditionalCheckFailedException';
      throw err;
    }

    return res.data?.[0]
      ? this.mapWebsiteRow(res.data[0])
      : { ...site, primaryDomain: normalizedDomain };
  }

  async getWebsites(
    orgId: string,
    options?: { status?: string; limit?: number; cursor?: string }
  ): Promise<{ items: WebsiteAsset[]; nextCursor?: string; total?: number }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];
    if (options?.status) params.push(`status=eq.${enc(options.status)}`);
    params.push('order=created_at.desc,site_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(`website_assets?${params.join('&')}`, {
      prefer: 'count=exact',
    });
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange);

    return {
      items: rows.map((r) => this.mapWebsiteRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
      total,
    };
  }

  async getWebsiteById(orgId: string, siteId: string): Promise<WebsiteAsset | null> {
    const res = await this.request<Record<string, any>[]>(
      `website_assets?org_id=eq.${enc(orgId)}&site_id=eq.${enc(siteId)}&limit=1`
    );
    return res.data?.[0] ? this.mapWebsiteRow(res.data[0]) : null;
  }

  async getWebsiteByDomain(domain: string): Promise<WebsiteAsset | null> {
    const normalized = domain.toLowerCase().trim();
    const res = await this.request<Record<string, any>[]>(
      `website_assets?primary_domain=eq.${enc(normalized)}&limit=1`
    );
    return res.data?.[0] ? this.mapWebsiteRow(res.data[0]) : null;
  }

  async updateWebsite(
    orgId: string,
    siteId: string,
    updates: Partial<WebsiteAsset>
  ): Promise<WebsiteAsset | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.name !== undefined) patch.name = updates.name;
    if (updates.approvedSubdomains !== undefined) {
      patch.approved_subdomains = updates.approvedSubdomains;
    }
    if (updates.approvedEndpointPrefixes !== undefined) {
      patch.approved_endpoint_prefixes = updates.approvedEndpointPrefixes;
    }
    if (updates.environment !== undefined) patch.environment = updates.environment;
    if (updates.status !== undefined) patch.status = updates.status;
    if (updates.riskTier !== undefined) patch.risk_tier = updates.riskTier;
    if (updates.tags !== undefined) patch.tags = updates.tags;
    if (updates.scanBlocked !== undefined) patch.scan_blocked = updates.scanBlocked;
    if (updates.tokenHash !== undefined) patch.verification_token_hash = updates.tokenHash;
    if (updates.verifiedMethod !== undefined) patch.verification_method = updates.verifiedMethod;
    if (updates.verifiedAt !== undefined) patch.verified_at = updates.verifiedAt;
    if (updates.expiresAt !== undefined) patch.expires_at = updates.expiresAt;
    if (updates.gracePeriodEndsAt !== undefined) {
      patch.grace_period_ends_at = updates.gracePeriodEndsAt;
    }
    if (updates.verificationAttempts !== undefined) {
      patch.verification_attempts = updates.verificationAttempts;
    }
    if (updates.lastVerificationAttemptAt !== undefined) {
      patch.last_verification_attempt_at = updates.lastVerificationAttemptAt;
    }
    if (updates.health !== undefined) patch.health = updates.health;

    const res = await this.request<Record<string, any>[]>(
      `website_assets?org_id=eq.${enc(orgId)}&site_id=eq.${enc(siteId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapWebsiteRow(res.data[0]) : null;
  }

  async deleteWebsite(orgId: string, siteId: string): Promise<boolean> {
    const res = await this.request<Record<string, any>[]>(
      `website_assets?org_id=eq.${enc(orgId)}&site_id=eq.${enc(siteId)}`,
      { method: 'DELETE', prefer: 'return=representation' }
    );
    return Array.isArray(res.data) && res.data.length > 0;
  }

  // --- Integration Management ---

  async saveIntegration(integration: Integration): Promise<Integration> {
    const res = await this.request<Record<string, any>[]>('integrations?on_conflict=integration_id', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=representation',
      body: {
        integration_id: integration.integrationId,
        org_id: integration.orgId,
        site_id: integration.siteId || null,
        name: integration.name,
        type: integration.type,
        description: integration.description || null,
        status: integration.status,
        api_key_prefix: integration.apiKeyPrefix,
        api_key_hash: integration.apiKeyHash,
        last_seen_at: integration.lastSeenAt || null,
        metadata: { health: integration.health },
        created_at: integration.createdAt,
        updated_at: integration.updatedAt,
      },
    });
    return res.data?.[0] ? this.mapIntegrationRow(res.data[0]) : integration;
  }

  async getIntegrations(orgId: string, siteId?: string): Promise<Integration[]> {
    const filter = siteId ? `&site_id=eq.${enc(siteId)}` : '';
    const res = await this.request<Record<string, any>[]>(
      `integrations?org_id=eq.${enc(orgId)}${filter}&order=created_at.desc`
    );
    return (res.data || []).map((r) => this.mapIntegrationRow(r));
  }

  async getIntegrationById(orgId: string, integrationId: string): Promise<Integration | null> {
    const res = await this.request<Record<string, any>[]>(
      `integrations?org_id=eq.${enc(orgId)}&integration_id=eq.${enc(integrationId)}&limit=1`
    );
    return res.data?.[0] ? this.mapIntegrationRow(res.data[0]) : null;
  }

  async getIntegrationByApiKeyHash(apiKeyHash: string): Promise<Integration | null> {
    const res = await this.request<Record<string, any>[]>(
      `integrations?api_key_hash=eq.${enc(apiKeyHash)}&limit=1`
    );
    return res.data?.[0] ? this.mapIntegrationRow(res.data[0]) : null;
  }

  async updateIntegration(
    orgId: string,
    integrationId: string,
    updates: Partial<Integration>
  ): Promise<Integration | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.name !== undefined) patch.name = updates.name;
    if (updates.description !== undefined) patch.description = updates.description;
    if (updates.status !== undefined) patch.status = updates.status;
    if (updates.lastSeenAt !== undefined) patch.last_seen_at = updates.lastSeenAt;
    if (updates.apiKeyHash !== undefined) patch.api_key_hash = updates.apiKeyHash;
    if (updates.apiKeyPrefix !== undefined) patch.api_key_prefix = updates.apiKeyPrefix;
    if (updates.health !== undefined) patch.metadata = { health: updates.health };

    const res = await this.request<Record<string, any>[]>(
      `integrations?org_id=eq.${enc(orgId)}&integration_id=eq.${enc(integrationId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapIntegrationRow(res.data[0]) : null;
  }

  async deleteIntegration(orgId: string, integrationId: string): Promise<boolean> {
    const res = await this.request<Record<string, any>[]>(
      `integrations?org_id=eq.${enc(orgId)}&integration_id=eq.${enc(integrationId)}`,
      { method: 'DELETE', prefer: 'return=representation' }
    );
    return Array.isArray(res.data) && res.data.length > 0;
  }

  // --- Vulnerability Scans & Findings ---

  async saveScan(scan: ScanJobRecord): Promise<ScanJobRecord> {
    const res = await this.request<Record<string, any>[]>(
      'vulnerability_scans?on_conflict=scan_id',
      {
        method: 'POST',
        prefer: 'resolution=merge-duplicates,return=representation',
        body: {
          scan_id: scan.scanId,
          org_id: scan.orgId,
          site_id: scan.siteId,
          target_domain: scan.targetDomain,
          profile: scan.profile,
          status: scan.status.toUpperCase(),
          current_stage: scan.currentStage,
          progress_percent: scan.progressPercent,
          findings_count: scan.findingsCount,
          started_at: scan.startedAt,
          completed_at: scan.completedAt || null,
          duration_seconds: scan.durationSeconds ?? null,
          error: scan.error || null,
          posture: scan.posture || null,
          metrics: scan.metrics || {},
        },
      }
    );
    return res.data?.[0] ? this.mapScanRow(res.data[0]) : scan;
  }

  async getScanById(orgId: string, scanId: string): Promise<ScanJobRecord | null> {
    const res = await this.request<Record<string, any>[]>(
      `vulnerability_scans?org_id=eq.${enc(orgId)}&scan_id=eq.${enc(scanId)}&limit=1`
    );
    return res.data?.[0] ? this.mapScanRow(res.data[0]) : null;
  }

  async listScans(
    orgId: string,
    options?: { siteId?: string; status?: string; limit?: number; cursor?: string }
  ): Promise<{ items: ScanJobRecord[]; nextCursor?: string; total: number }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];

    if (options?.siteId) params.push(`site_id=eq.${enc(options.siteId)}`);
    if (options?.status) params.push(`status=eq.${enc(options.status.toUpperCase())}`);

    params.push('order=started_at.desc,scan_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(
      `vulnerability_scans?${params.join('&')}`,
      { prefer: 'count=exact' }
    );
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange) ?? rows.length;

    return {
      items: rows.map((r) => this.mapScanRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
      total,
    };
  }

  async updateScan(
    orgId: string,
    scanId: string,
    updates: Partial<ScanJobRecord>
  ): Promise<ScanJobRecord | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.status !== undefined) patch.status = updates.status.toUpperCase();
    if (updates.currentStage !== undefined) patch.current_stage = updates.currentStage;
    if (updates.progressPercent !== undefined) patch.progress_percent = updates.progressPercent;
    if (updates.findingsCount !== undefined) patch.findings_count = updates.findingsCount;
    if (updates.completedAt !== undefined) patch.completed_at = updates.completedAt;
    if (updates.durationSeconds !== undefined) patch.duration_seconds = updates.durationSeconds;
    if (updates.error !== undefined) patch.error = updates.error;
    if (updates.posture !== undefined) patch.posture = updates.posture;
    if (updates.metrics !== undefined) patch.metrics = updates.metrics;

    const res = await this.request<Record<string, any>[]>(
      `vulnerability_scans?org_id=eq.${enc(orgId)}&scan_id=eq.${enc(scanId)}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );
    return res.data?.[0] ? this.mapScanRow(res.data[0]) : null;
  }

  async saveFinding(finding: AssessmentFindingEvidence): Promise<AssessmentFindingEvidence> {
    const res = await this.request<Record<string, any>[]>(
      'vulnerability_findings?on_conflict=finding_id',
      {
        method: 'POST',
        prefer: 'resolution=merge-duplicates,return=representation',
        body: {
          finding_id: finding.findingId,
          org_id: finding.orgId,
          site_id: finding.siteId,
          scan_id: finding.scanId,
          rule_id: finding.ruleId,
          vulnerability_type: finding.vulnerabilityType,
          title: finding.title,
          description: finding.description,
          remediation: finding.remediation,
          severity: finding.severity.toUpperCase(),
          confidence: finding.confidence.toUpperCase(),
          status: (finding.status || 'OPEN').toUpperCase(),
          risk_score: finding.riskScore,
          cvss: finding.cvss,
          target_url: finding.targetUrl,
          endpoint: finding.endpoint || null,
          curl_reproduction: finding.curlReproduction || '',
          request_excerpt: finding.requestExcerpt || '',
          response_excerpt: finding.responseExcerpt || '',
          observation_details: finding.observationDetails || {},
          sha256_digest: finding.sha256Digest,
          trusted_evidence_context: finding.trustedEvidenceContext || null,
          justification: finding.justification || null,
          discovered_at: finding.discoveredAt,
          updated_at: finding.updatedAt || new Date().toISOString(),
          updated_by: finding.updatedBy || null,
        },
      }
    );
    return res.data?.[0] ? this.mapFindingRow(res.data[0]) : finding;
  }

  async getFindingById(orgId: string, findingId: string): Promise<AssessmentFindingEvidence | null> {
    const res = await this.request<Record<string, any>[]>(
      `vulnerability_findings?org_id=eq.${enc(orgId)}&finding_id=eq.${enc(findingId)}&limit=1`
    );
    return res.data?.[0] ? this.mapFindingRow(res.data[0]) : null;
  }

  async listFindings(
    orgId: string,
    options?: {
      siteId?: string;
      scanId?: string;
      severity?: string;
      status?: string;
      confidence?: string;
      limit?: number;
      cursor?: string;
    }
  ): Promise<{ items: AssessmentFindingEvidence[]; nextCursor?: string; total: number }> {
    const limit = clampLimit(options?.limit);
    const offset = this.resolveOffset(orgId, options as Record<string, unknown>);
    const params: string[] = [`org_id=eq.${enc(orgId)}`];

    if (options?.siteId) params.push(`site_id=eq.${enc(options.siteId)}`);
    if (options?.scanId) params.push(`scan_id=eq.${enc(options.scanId)}`);
    if (options?.severity) params.push(`severity=eq.${enc(options.severity.toUpperCase())}`);
    if (options?.status) params.push(`status=eq.${enc(options.status.toUpperCase())}`);
    if (options?.confidence) params.push(`confidence=eq.${enc(options.confidence.toUpperCase())}`);

    params.push('order=discovered_at.desc,finding_id.desc');
    params.push(`limit=${limit}`);
    params.push(`offset=${offset}`);

    const res = await this.request<Record<string, any>[]>(
      `vulnerability_findings?${params.join('&')}`,
      { prefer: 'count=exact' }
    );
    const rows = Array.isArray(res.data) ? res.data : [];
    const total = parseContentRangeTotal(res.contentRange) ?? rows.length;

    return {
      items: rows.map((r) => this.mapFindingRow(r)),
      nextCursor: this.nextCursorIfMore(
        orgId,
        options as Record<string, unknown>,
        offset,
        rows.length,
        limit,
        total
      ),
      total,
    };
  }

  async updateFinding(
    orgId: string,
    findingId: string,
    updates: Partial<AssessmentFindingEvidence>,
    options?: { expectedUpdatedAt?: string }
  ): Promise<AssessmentFindingEvidence | null> {
    const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (updates.status !== undefined) patch.status = updates.status.toUpperCase();
    if (updates.severity !== undefined) patch.severity = updates.severity.toUpperCase();
    if (updates.confidence !== undefined) patch.confidence = updates.confidence.toUpperCase();
    if (updates.justification !== undefined) patch.justification = updates.justification;
    if (updates.updatedBy !== undefined) patch.updated_by = updates.updatedBy;

    // Optimistic concurrency guard (prevents lost updates during simultaneous triage)
    const cond = options?.expectedUpdatedAt
      ? `&updated_at=eq.${enc(options.expectedUpdatedAt)}`
      : '';

    const res = await this.request<Record<string, any>[]>(
      `vulnerability_findings?org_id=eq.${enc(orgId)}&finding_id=eq.${enc(findingId)}${cond}`,
      { method: 'PATCH', prefer: 'return=representation', body: patch }
    );

    if (res.data?.[0]) {
      return this.mapFindingRow(res.data[0]);
    }

    if (options?.expectedUpdatedAt) {
      const existing = await this.getFindingById(orgId, findingId);
      if (existing) {
        const err = new Error(
          `CONCURRENT_UPDATE_CONFLICT: Finding '${findingId}' was modified by another operator.`
        );
        (err as unknown as { code: string; statusCode: number }).code = 'CONCURRENT_UPDATE_CONFLICT';
        (err as unknown as { statusCode: number }).statusCode = 409;
        throw err;
      }
    }

    return null;
  }
}
