import { randomUUID } from 'node:crypto';

export type BackgroundJobType =
  | 'EVENT_DETECTION'
  | 'VULN_SCAN'
  | 'EVIDENCE_ARCHIVE'
  | 'NOTIFICATION';

export interface BackgroundJobRecord {
  job_id: string;
  org_id: string;
  job_type: BackgroundJobType;
  payload: Record<string, unknown>;
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'DEAD_LETTER';
  attempts: number;
  max_attempts: number;
  last_error?: string | null;
}

export interface JobQueueClient {
  claimJob(workerId: string, jobTypes?: BackgroundJobType[]): Promise<BackgroundJobRecord | null>;
  completeJob(jobId: string, workerId: string): Promise<void>;
  failJob(jobId: string, workerId: string, errorMessage: string): Promise<'QUEUED' | 'DEAD_LETTER'>;
}

export interface JobWorkerHealth {
  workerId: string;
  running: boolean;
  processedCount: number;
  failedCount: number;
  deadLetterCount: number;
  lastPollAt: string | null;
  lastError: string | null;
}

/**
 * Durable background worker replacing AWS Lambda + DynamoDB Streams + SQS consumers.
 * Uses claim/complete/fail semantics backed by Postgres `FOR UPDATE SKIP LOCKED`
 * (see `supabase/migrations/20270101000002_rls_and_storage.sql`).
 */
export class BackgroundJobWorker {
  public readonly workerId: string;
  private readonly queue: JobQueueClient;
  private readonly handlers: Partial<Record<BackgroundJobType, (job: BackgroundJobRecord) => Promise<void>>>;
  private readonly pollIntervalMs: number;
  private readonly jobTypes?: BackgroundJobType[];

  private timer?: NodeJS.Timeout;
  private activeJobPromise: Promise<void> | null = null;
  private stopped = true;

  private processedCount = 0;
  private failedCount = 0;
  private deadLetterCount = 0;
  private lastPollAt: string | null = null;
  private lastError: string | null = null;

  constructor(options: {
    workerId?: string;
    queue: JobQueueClient;
    handlers: Partial<Record<BackgroundJobType, (job: BackgroundJobRecord) => Promise<void>>>;
    pollIntervalMs?: number;
    jobTypes?: BackgroundJobType[];
  }) {
    this.workerId = options.workerId || `worker-${randomUUID().slice(0, 8)}`;
    this.queue = options.queue;
    this.handlers = options.handlers;
    this.pollIntervalMs = Math.max(50, options.pollIntervalMs ?? 1000);
    this.jobTypes = options.jobTypes;
  }

  /**
   * Claims and executes at most one pending job. Safe to call directly in tests.
   */
  public async processNext(): Promise<boolean> {
    this.lastPollAt = new Date().toISOString();
    const job = await this.queue.claimJob(this.workerId, this.jobTypes);
    if (!job) {
      return false;
    }

    const work = (async () => {
      const handler = this.handlers[job.job_type];
      if (!handler) {
        this.failedCount++;
        const state = await this.queue.failJob(
          job.job_id,
          this.workerId,
          `No handler registered for job type '${job.job_type}'`
        );
        if (state === 'DEAD_LETTER') this.deadLetterCount++;
        return;
      }

      try {
        await handler(job);
        await this.queue.completeJob(job.job_id, this.workerId);
        this.processedCount++;
        this.lastError = null;
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        this.failedCount++;
        this.lastError = msg;
        const nextStatus = await this.queue.failJob(job.job_id, this.workerId, msg);
        if (nextStatus === 'DEAD_LETTER') {
          this.deadLetterCount++;
        }
      }
    })();

    this.activeJobPromise = work;
    try {
      await work;
    } finally {
      if (this.activeJobPromise === work) {
        this.activeJobPromise = null;
      }
    }

    return true;
  }

  public start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    const tick = () => {
      if (this.stopped) return;
      this.processNext()
        .catch((err) => {
          this.lastError = err instanceof Error ? err.message : String(err);
          console.error(`[VELTRIX-WORKER:${this.workerId}] Poll error:`, this.lastError);
        })
        .finally(() => {
          if (!this.stopped) {
            this.timer = setTimeout(tick, this.pollIntervalMs);
            this.timer.unref?.();
          }
        });
    };
    tick();
  }

  public async stop(): Promise<void> {
    this.stopped = true;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    if (this.activeJobPromise) {
      await this.activeJobPromise;
    }
  }

  public getHealth(): JobWorkerHealth {
    return {
      workerId: this.workerId,
      running: !this.stopped,
      processedCount: this.processedCount,
      failedCount: this.failedCount,
      deadLetterCount: this.deadLetterCount,
      lastPollAt: this.lastPollAt,
      lastError: this.lastError,
    };
  }
}
