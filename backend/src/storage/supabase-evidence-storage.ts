import { createHash } from 'node:crypto';

const MAX_EVIDENCE_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_SIGNED_URL_SECONDS = 900; // 15 minutes
const DEFAULT_SIGNED_URL_SECONDS = 300; // 5 minutes

const ALLOWED_CONTENT_TYPES = new Set([
  'application/json',
  'text/plain',
  'text/html',
  'application/octet-stream',
]);

export interface SupabaseEvidenceStorageOptions {
  supabaseUrl?: string;
  secretKey?: string;
  bucketId?: string;
  fetcher?: typeof globalThis.fetch;
}

export interface UploadedEvidenceObject {
  objectPath: string;
  bucketId: string;
  sha256Digest: string;
  byteSize: number;
  contentType: string;
}

/**
 * Private Supabase Storage helper for vulnerability scan evidence artifacts.
 *
 * Security notes:
 * - Uses server-side secret/service_role key ONLY (never shipped to browsers).
 * - Enforces tenant-prefixed paths (`<orgId>/<scanId>/<findingId>/<filename>`)
 *   and rejects traversal sequences (`..`, leading `/`, null bytes).
 * - Enforces 10 MiB size ceiling and MIME allowlist.
 * - Computes and verifies SHA-256 digest.
 * - Generates short-lived signed URLs (max 15 minutes).
 *
 * Immutability limitation: Supabase Storage does NOT provide AWS S3 Object Lock
 * WORM compliance protection against privileged secret-key deletion. If regulatory
 * WORM immutability is required, mirror digests/artifacts to an external WORM anchor.
 */
export class SupabaseEvidenceStorage {
  private readonly supabaseUrl: string;
  private readonly secretKey: string;
  private readonly bucketId: string;
  private readonly fetcher: typeof globalThis.fetch;

  constructor(options?: SupabaseEvidenceStorageOptions) {
    this.supabaseUrl = (options?.supabaseUrl ?? process.env.SUPABASE_URL ?? '').replace(/\/+$/, '');
    this.secretKey =
      options?.secretKey ??
      process.env.SUPABASE_SECRET_KEY ??
      process.env.SUPABASE_SERVICE_ROLE_KEY ??
      '';
    this.bucketId = options?.bucketId ?? process.env.SUPABASE_EVIDENCE_BUCKET ?? 'veltrix-evidence';
    this.fetcher = options?.fetcher || globalThis.fetch;
  }

  private assertConfigured(): void {
    if (!this.supabaseUrl || !this.secretKey) {
      throw new Error('SUPABASE_STORAGE_NOT_CONFIGURED: SUPABASE_URL and SUPABASE_SECRET_KEY are required.');
    }
  }

  private sanitizeSegment(value: string, label: string): string {
    if (!value || typeof value !== 'string') {
      throw new Error(`INVALID_STORAGE_PATH: ${label} is required.`);
    }
    const trimmed = value.trim();
    if (
      trimmed.includes('..') ||
      trimmed.includes('/') ||
      trimmed.includes('\\') ||
      trimmed.includes('\0') ||
      !/^[a-zA-Z0-9._-]{1,128}$/.test(trimmed)
    ) {
      throw new Error(`INVALID_STORAGE_PATH: Unsafe characters in ${label}.`);
    }
    return trimmed;
  }

  public buildObjectPath(orgId: string, scanId: string, findingId: string, filename: string): string {
    const safeOrg = this.sanitizeSegment(orgId, 'orgId');
    const safeScan = this.sanitizeSegment(scanId, 'scanId');
    const safeFinding = this.sanitizeSegment(findingId, 'findingId');
    const safeFile = this.sanitizeSegment(filename, 'filename');
    return `${safeOrg}/${safeScan}/${safeFinding}/${safeFile}`;
  }

  private assertTenantPath(orgId: string, objectPath: string): void {
    const safeOrg = this.sanitizeSegment(orgId, 'orgId');
    if (
      !objectPath ||
      objectPath.includes('..') ||
      objectPath.includes('\\') ||
      objectPath.includes('\0') ||
      objectPath.startsWith('/') ||
      !objectPath.startsWith(`${safeOrg}/`)
    ) {
      throw new Error('FORBIDDEN_STORAGE_PATH: Object path escapes tenant namespace.');
    }
  }

  async uploadEvidence(params: {
    orgId: string;
    scanId: string;
    findingId: string;
    filename: string;
    content: Buffer | string;
    contentType: string;
  }): Promise<UploadedEvidenceObject> {
    this.assertConfigured();

    if (!ALLOWED_CONTENT_TYPES.has(params.contentType)) {
      throw new Error(`INVALID_CONTENT_TYPE: '${params.contentType}' is not permitted for evidence storage.`);
    }

    const buf = typeof params.content === 'string' ? Buffer.from(params.content, 'utf8') : params.content;
    if (buf.byteLength === 0 || buf.byteLength > MAX_EVIDENCE_BYTES) {
      throw new Error(`INVALID_FILE_SIZE: Evidence size must be between 1 and ${MAX_EVIDENCE_BYTES} bytes.`);
    }

    const objectPath = this.buildObjectPath(
      params.orgId,
      params.scanId,
      params.findingId,
      params.filename
    );
    const sha256Digest = createHash('sha256').update(buf).digest('hex');

    const response = await this.fetcher(
      `${this.supabaseUrl}/storage/v1/object/${this.bucketId}/${objectPath}`,
      {
        method: 'POST',
        headers: {
          apikey: this.secretKey,
          Authorization: `Bearer ${this.secretKey}`,
          'Content-Type': params.contentType,
          'x-upsert': 'false', // Never silently overwrite existing evidence
        },
        body: new Uint8Array(buf),
        signal: AbortSignal.timeout(15_000),
      }
    );

    if (!response.ok) {
      throw new Error(`SUPABASE_STORAGE_UPLOAD_FAILED: HTTP ${response.status}`);
    }

    return {
      objectPath,
      bucketId: this.bucketId,
      sha256Digest,
      byteSize: buf.byteLength,
      contentType: params.contentType,
    };
  }

  async createSignedDownloadUrl(
    orgId: string,
    objectPath: string,
    expiresInSeconds = DEFAULT_SIGNED_URL_SECONDS
  ): Promise<string> {
    this.assertConfigured();
    this.assertTenantPath(orgId, objectPath);

    const ttl = Math.max(30, Math.min(expiresInSeconds, MAX_SIGNED_URL_SECONDS));
    const response = await this.fetcher(
      `${this.supabaseUrl}/storage/v1/object/sign/${this.bucketId}/${objectPath}`,
      {
        method: 'POST',
        headers: {
          apikey: this.secretKey,
          Authorization: `Bearer ${this.secretKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ expiresIn: ttl }),
        signal: AbortSignal.timeout(5000),
      }
    );

    if (!response.ok) {
      throw new Error(`SUPABASE_STORAGE_SIGN_FAILED: HTTP ${response.status}`);
    }

    const body = (await response.json()) as { signedURL?: string };
    if (!body.signedURL) {
      throw new Error('SUPABASE_STORAGE_SIGN_FAILED: Missing signedURL in response.');
    }

    return body.signedURL.startsWith('http')
      ? body.signedURL
      : `${this.supabaseUrl}/storage/v1${body.signedURL}`;
  }

  async verifyObjectIntegrity(
    orgId: string,
    objectPath: string,
    expectedSha256Digest: string
  ): Promise<{ verified: boolean; actualDigest?: string }> {
    this.assertConfigured();
    this.assertTenantPath(orgId, objectPath);

    const response = await this.fetcher(
      `${this.supabaseUrl}/storage/v1/object/${this.bucketId}/${objectPath}`,
      {
        method: 'GET',
        headers: {
          apikey: this.secretKey,
          Authorization: `Bearer ${this.secretKey}`,
        },
        signal: AbortSignal.timeout(15_000),
      }
    );

    if (!response.ok) {
      throw new Error(`SUPABASE_STORAGE_READ_FAILED: HTTP ${response.status}`);
    }

    const buf = Buffer.from(await response.arrayBuffer());
    const actualDigest = createHash('sha256').update(buf).digest('hex');
    return {
      verified: actualDigest === expectedSha256Digest,
      actualDigest,
    };
  }
}
