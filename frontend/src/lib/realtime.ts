/**
 * Tenant-scoped Realtime subscription client for VELTRIX SOC dashboard.
 *
 * Security invariants:
 * - Uses ONLY `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` (browser-safe).
 *   NEVER reference `SUPABASE_SECRET_KEY` or `service_role` in frontend code.
 * - All subscriptions are scoped to `orgId` (`org:<orgId>:<channel>`).
 * - Falls back cleanly to controlled polling when Realtime env vars are absent.
 * - Deduplicates rapid identical notifications and always cleans up on unsubscribe.
 */

export type RealtimeChannel = 'events' | 'detections' | 'incidents' | 'scans' | 'findings';

export interface RealtimeNotification {
  channel: RealtimeChannel;
  orgId: string;
  event: string;
  payload: Record<string, unknown>;
  receivedAt: string;
}

export interface RealtimeSubscriptionOptions {
  orgId: string;
  channel: RealtimeChannel;
  accessToken?: string;
  onMessage: (notification: RealtimeNotification) => void;
  onStatusChange?: (status: 'CONNECTED' | 'POLLING_FALLBACK' | 'DISCONNECTED') => void;
  pollIntervalMs?: number;
  onPoll?: () => void;
}

const MAX_RECONNECT_DELAY_MS = 30_000;
const BASE_RECONNECT_DELAY_MS = 1_000;
const DEDUP_WINDOW_MS = 2_000;

export function isSupabaseRealtimeConfigured(): boolean {
  const url = import.meta.env.VITE_SUPABASE_URL as string | undefined;
  const key = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined;
  return Boolean(url && key);
}

/**
 * Subscribes to tenant-scoped realtime updates over Supabase Realtime WebSocket,
 * with automatic exponential backoff, event deduplication, and clean fallback
 * to controlled polling when Realtime is not configured.
 */
export function subscribeTenantChannel(options: RealtimeSubscriptionOptions): () => void {
  const {
    orgId,
    channel,
    accessToken,
    onMessage,
    onStatusChange,
    pollIntervalMs = 15_000,
    onPoll,
  } = options;

  const supabaseUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.replace(/\/+$/, '');
  const publishableKey = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY as string | undefined;

  let disposed = false;
  let ws: WebSocket | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  let pollTimer: ReturnType<typeof setInterval> | null = null;
  let attempt = 0;
  let refCounter = 1;
  const recentKeys = new Map<string, number>();

  const shouldEmit = (key: string): boolean => {
    const now = Date.now();
    for (const [k, ts] of recentKeys.entries()) {
      if (now - ts > DEDUP_WINDOW_MS) {
        recentKeys.delete(k);
      }
    }
    if (recentKeys.has(key)) return false;
    recentKeys.set(key, now);
    return true;
  };

  const startPollingFallback = () => {
    onStatusChange?.('POLLING_FALLBACK');
    if (onPoll && !pollTimer && !disposed) {
      pollTimer = setInterval(() => {
        if (!disposed) onPoll();
      }, Math.max(5_000, pollIntervalMs));
    }
  };

  if (!supabaseUrl || !publishableKey || !orgId || typeof WebSocket === 'undefined') {
    startPollingFallback();
    return () => {
      disposed = true;
      if (pollTimer) clearInterval(pollTimer);
    };
  }

  const wsBase = supabaseUrl.replace(/^http/i, 'ws');
  const topic = `realtime:org:${orgId}:${channel}`;

  const connect = () => {
    if (disposed) return;

    const params = new URLSearchParams({
      apikey: publishableKey,
      vsn: '1.0.0',
    });
    const socket = new WebSocket(`${wsBase}/realtime/v1/websocket?${params.toString()}`);
    ws = socket;

    socket.onopen = () => {
      attempt = 0;
      onStatusChange?.('CONNECTED');
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }

      socket.send(
        JSON.stringify({
          topic,
          event: 'phx_join',
          payload: {
            config: {
              broadcast: { self: false },
              presence: { key: '' },
              postgres_changes: [],
            },
            ...(accessToken ? { access_token: accessToken } : {}),
          },
          ref: String(refCounter++),
        })
      );

      heartbeatTimer = setInterval(() => {
        if (socket.readyState === WebSocket.OPEN) {
          socket.send(
            JSON.stringify({
              topic: 'phoenix',
              event: 'heartbeat',
              payload: {},
              ref: String(refCounter++),
            })
          );
        }
      }, 25_000);
    };

    socket.onmessage = (event) => {
      if (disposed) return;
      try {
        const msg = JSON.parse(String(event.data)) as {
          topic?: string;
          event?: string;
          payload?: Record<string, unknown>;
        };
        if (msg.topic !== topic || !msg.event || msg.event.startsWith('phx_')) return;

        const payload = msg.payload || {};
        const dedupKey = `${msg.event}:${String(payload.id ?? payload.eventId ?? payload.scanId ?? payload.findingId ?? '')}`;
        if (dedupKey.endsWith(':') || shouldEmit(dedupKey)) {
          onMessage({
            channel,
            orgId,
            event: msg.event,
            payload,
            receivedAt: new Date().toISOString(),
          });
        }
      } catch {
        // Ignore malformed frames
      }
    };

    socket.onclose = () => {
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
      if (disposed) return;
      onStatusChange?.('DISCONNECTED');
      const delay = Math.min(
        MAX_RECONNECT_DELAY_MS,
        BASE_RECONNECT_DELAY_MS * Math.pow(2, attempt++)
      );
      reconnectTimer = setTimeout(connect, delay);
    };

    socket.onerror = () => {
      // Allow onclose handler to schedule reconnect
      startPollingFallback();
    };
  };

  connect();

  return () => {
    disposed = true;
    if (reconnectTimer) clearTimeout(reconnectTimer);
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    if (pollTimer) clearInterval(pollTimer);
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
      ws.close();
    }
    ws = null;
  };
}
