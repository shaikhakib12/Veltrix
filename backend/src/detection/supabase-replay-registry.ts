import {
  MAX_EVIDENCE_AGE_MS,
  type IReplayRegistry,
  type ReplayConsumeResult,
  type ReplayRecord,
} from './replay-registry.js';

export interface SupabaseReplayRegistryOptions {
  supabaseUrl?: string;
  secretKey?: string;
  maxAgeMs?: number;
  fetcher?: typeof globalThis.fetch;
}

/**
 * Distributed single-use nonce replay registry backed by Supabase PostgreSQL
 * (`public.evidence_replay_nonces`), replacing DynamoDBReplayRegistry.
 *
 * Security invariants:
 * - Application-level 15-minute expiration check independent of background cleanup.
 * - Atomic primary-key uniqueness enforcement via PostgREST INSERT.
 * - Distinguishes legitimate idempotent retries from cross-event/tenant replay attacks.
 * - Fails closed on database outage.
 */
export class SupabaseReplayRegistry implements IReplayRegistry {
  private readonly supabaseUrl: string;
  private readonly secretKey: string;
  private readonly maxAgeMs: number;
  private readonly fetcher: typeof globalThis.fetch;

  constructor(options?: SupabaseReplayRegistryOptions) {
    this.supabaseUrl = (options?.supabaseUrl ?? process.env.SUPABASE_URL ?? '').replace(/\/+$/, '');
    this.secretKey =
      options?.secretKey ??
      process.env.SUPABASE_SECRET_KEY ??
      process.env.SUPABASE_SERVICE_ROLE_KEY ??
      '';
    this.maxAgeMs = options?.maxAgeMs ?? MAX_EVIDENCE_AGE_MS;
    this.fetcher = options?.fetcher || globalThis.fetch;

    if (!this.supabaseUrl || !this.secretKey) {
      throw new Error(
        'FATAL_REGISTRY_CONFIG_ERROR: SUPABASE_URL and SUPABASE_SECRET_KEY are required for SupabaseReplayRegistry.'
      );
    }
  }

  private headers(prefer?: string): Record<string, string> {
    const h: Record<string, string> = {
      apikey: this.secretKey,
      Authorization: `Bearer ${this.secretKey}`,
      'Content-Type': 'application/json',
    };
    if (prefer) {
      h.Prefer = prefer;
    }
    return h;
  }

  async consumeNonce(record: ReplayRecord): Promise<ReplayConsumeResult> {
    const now = Date.now();
    if (now - record.timestampEpoch > this.maxAgeMs || record.expiresAtEpoch < now) {
      return {
        success: false,
        isReplayAttack: false,
        isIdempotentRetry: false,
        reason: 'EVIDENCE_EXPIRED',
      };
    }

    try {
      const insertRes = await this.fetcher(
        `${this.supabaseUrl}/rest/v1/evidence_replay_nonces`,
        {
          method: 'POST',
          headers: this.headers('return=minimal'),
          body: JSON.stringify({
            nonce: record.nonce,
            org_id: record.orgId,
            event_id: record.eventId,
            site_id: record.siteId || '',
            timestamp_epoch: record.timestampEpoch,
            expires_at_epoch: record.expiresAtEpoch,
          }),
          signal: AbortSignal.timeout(5000),
        }
      );

      if (insertRes.ok) {
        return {
          success: true,
          isReplayAttack: false,
          isIdempotentRetry: false,
        };
      }

      if (insertRes.status === 409) {
        // Nonce already exists: distinguish idempotent retry vs replay attack
        const queryUrl =
          `${this.supabaseUrl}/rest/v1/evidence_replay_nonces` +
          `?nonce=eq.${encodeURIComponent(record.nonce)}&select=event_id,org_id,site_id&limit=1`;
        const getRes = await this.fetcher(queryUrl, {
          method: 'GET',
          headers: this.headers(),
          signal: AbortSignal.timeout(5000),
        });

        if (getRes.ok) {
          const rows = (await getRes.json()) as Array<{
            event_id?: string;
            org_id?: string;
            site_id?: string;
          }>;
          const existing = rows[0];
          if (
            existing &&
            existing.event_id === record.eventId &&
            existing.org_id === record.orgId &&
            (existing.site_id || '') === (record.siteId || '')
          ) {
            return {
              success: false,
              isReplayAttack: false,
              isIdempotentRetry: true,
              reason: 'IDEMPOTENT_RETRY',
            };
          }
        }

        return {
          success: false,
          isReplayAttack: true,
          isIdempotentRetry: false,
          reason: 'REPLAY_ATTACK_NONCE_REUSED',
        };
      }

      throw new Error(`HTTP ${insertRes.status}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error('[VELTRIX-REPLAY] Persistent storage error in SupabaseReplayRegistry:', msg);
      throw new Error(`PERSISTENT_STORAGE_UNAVAILABLE: ${msg}`);
    }
  }

  async hasNonce(nonce: string): Promise<boolean> {
    try {
      const url =
        `${this.supabaseUrl}/rest/v1/evidence_replay_nonces` +
        `?nonce=eq.${encodeURIComponent(nonce)}&select=expires_at_epoch&limit=1`;
      const res = await this.fetcher(url, {
        method: 'GET',
        headers: this.headers(),
        signal: AbortSignal.timeout(5000),
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }

      const rows = (await res.json()) as Array<{ expires_at_epoch?: number }>;
      const row = rows[0];
      if (!row) return false;
      if (row.expires_at_epoch && row.expires_at_epoch < Date.now()) {
        return false;
      }
      return true;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`PERSISTENT_STORAGE_UNAVAILABLE: ${msg}`);
    }
  }
}
