import { randomBytes } from 'node:crypto';
import { z } from 'zod';

const GITHUB_API_BASE = 'https://api.github.com';
const SAFE_SEGMENT = /^[A-Za-z0-9._-]{1,100}$/;
const SAFE_BRANCH = /^[A-Za-z0-9._/-]{1,120}$/;

export const GithubVerificationPrRequestSchema = z.object({
  repository: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/, 'Repository must be in owner/repo format.'),
  baseBranch: z
    .string()
    .trim()
    .min(1)
    .max(120)
    .default('main')
    .refine(
      (b) => SAFE_BRANCH.test(b) && !b.includes('..') && !b.startsWith('/') && !b.endsWith('/'),
      'Invalid branch name.'
    ),
  filePath: z
    .string()
    .trim()
    .min(1)
    .max(200)
    .default('index.html')
    .refine(
      (p) =>
        !p.startsWith('/') &&
        !p.includes('\\') &&
        !p.includes('..') &&
        !p.includes('\0') &&
        /^[A-Za-z0-9._/-]+\.(html|htm)$/i.test(p),
      'filePath must be a relative .html or .htm file path (e.g. index.html or public/index.html).'
    ),
  githubToken: z
    .string()
    .trim()
    .min(10, 'A valid GitHub access token is required.')
    .max(512),
});

export type GithubVerificationPrInput = z.infer<typeof GithubVerificationPrRequestSchema>;

export interface GithubVerificationPrResult {
  created: boolean;
  alreadyPresent: boolean;
  repository: string;
  baseBranch: string;
  branch: string;
  filePath: string;
  prUrl?: string;
  prNumber?: number;
  message: string;
}

export class GithubPrError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
    public readonly code: string
  ) {
    super(message);
    this.name = 'GithubPrError';
  }
}

/**
 * Safely and idempotently inserts the exact VELTRIX domain verification meta tag
 * before the closing `</head>` tag of an HTML document.
 */
export function insertVerificationMetaTag(
  html: string,
  token: string
): { html: string; alreadyPresent: boolean } {
  if (!token || !/^[A-Za-z0-9._-]{8,200}$/.test(token)) {
    throw new GithubPrError('Invalid site verification token.', 400, 'INVALID_TOKEN');
  }

  const tag = `<meta name="veltrix-site-verification" content="${token}" />`;
  const existingExact = new RegExp(
    `<meta\\s+[^>]*name\\s*=\\s*["']?veltrix-site-verification["']?[^>]*content\\s*=\\s*["']?${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']?[^>]*>`,
    'i'
  );
  if (existingExact.test(html)) {
    return { html, alreadyPresent: true };
  }

  const headCloseMatch = /([ \t]*)<\/head>/i.exec(html);
  if (!headCloseMatch || headCloseMatch.index === undefined) {
    throw new GithubPrError(
      'Target HTML file does not contain a closing </head> tag.',
      422,
      'MISSING_HEAD_TAG'
    );
  }

  const indent = `${headCloseMatch[1] || ''}  `;
  const insertion = `${indent}${tag}\n`;
  const updated =
    html.slice(0, headCloseMatch.index) + insertion + html.slice(headCloseMatch.index);

  return { html: updated, alreadyPresent: false };
}

/**
 * Owner-authorized GitHub Pull Request generator for domain ownership verification.
 *
 * Security invariants:
 * - Strict fixed `https://api.github.com` host (zero SSRF).
 * - NEVER stores, logs, or returns the caller's GitHub token.
 * - NEVER pushes directly to the base branch; always creates a dedicated branch and PR.
 * - Rejects path traversal and non-HTML files.
 * - Blocks injected `fetcher` overrides in `NODE_ENV=production`.
 */
export class GithubVerificationPrService {
  private readonly fetcher: typeof globalThis.fetch;

  constructor(options?: { fetcher?: typeof globalThis.fetch }) {
    if (process.env.NODE_ENV === 'production' && options?.fetcher) {
      throw new Error('FATAL_SECURITY_ERROR: Injected fetcher override is prohibited in production.');
    }
    this.fetcher = options?.fetcher || globalThis.fetch;
  }

  private async githubRequest<T>(
    path: string,
    token: string,
    init: { method?: string; body?: unknown } = {}
  ): Promise<T> {
    const response = await this.fetcher(`${GITHUB_API_BASE}${path}`, {
      method: init.method || 'GET',
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'VELTRIX-Domain-Verification/1.0',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      signal: AbortSignal.timeout(12_000),
    });

    if (!response.ok) {
      if (response.status === 401) {
        throw new GithubPrError(
          'GitHub authentication failed. Check that your token is valid and not expired.',
          401,
          'GITHUB_UNAUTHORIZED'
        );
      }
      if (response.status === 403) {
        throw new GithubPrError(
          'GitHub rejected the request. Ensure your token has Contents (read & write) and Pull requests (read & write) permissions for this repository.',
          403,
          'GITHUB_FORBIDDEN'
        );
      }
      if (response.status === 404) {
        throw new GithubPrError(
          'Repository, branch, or HTML file was not found on GitHub (or your token lacks access).',
          404,
          'GITHUB_NOT_FOUND'
        );
      }
      throw new GithubPrError(
        `GitHub API returned HTTP ${response.status}.`,
        502,
        'GITHUB_API_ERROR'
      );
    }

    return (await response.json()) as T;
  }

  async createVerificationPr(params: {
    siteId: string;
    domain: string;
    verificationToken: string;
    repository: string;
    baseBranch: string;
    filePath: string;
    githubToken: string;
  }): Promise<GithubVerificationPrResult> {
    const [owner, repo] = params.repository.split('/');
    if (!owner || !repo || !SAFE_SEGMENT.test(owner) || !SAFE_SEGMENT.test(repo)) {
      throw new GithubPrError('Invalid repository name.', 400, 'INVALID_REPOSITORY');
    }

    const encodedFilePath = params.filePath
      .split('/')
      .map((seg) => encodeURIComponent(seg))
      .join('/');
    const encodedBaseBranch = encodeURIComponent(params.baseBranch);

    // 1. Fetch base branch SHA
    const refData = await this.githubRequest<{ object?: { sha?: string } }>(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/ref/heads/${encodedBaseBranch}`,
      params.githubToken
    );
    const baseSha = refData.object?.sha;
    if (!baseSha) {
      throw new GithubPrError(
        `Could not resolve base branch '${params.baseBranch}'.`,
        404,
        'GITHUB_BRANCH_NOT_FOUND'
      );
    }

    // 2. Fetch target HTML file on base branch
    const fileData = await this.githubRequest<{ content?: string; encoding?: string; sha?: string }>(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedFilePath}?ref=${encodedBaseBranch}`,
      params.githubToken
    );
    if (!fileData.content || !fileData.sha || fileData.encoding !== 'base64') {
      throw new GithubPrError(
        `Target file '${params.filePath}' could not be read as text.`,
        422,
        'INVALID_TARGET_FILE'
      );
    }

    const originalHtml = Buffer.from(fileData.content, 'base64').toString('utf8');
    const updated = insertVerificationMetaTag(originalHtml, params.verificationToken);

    if (updated.alreadyPresent) {
      return {
        created: false,
        alreadyPresent: true,
        repository: params.repository,
        baseBranch: params.baseBranch,
        branch: params.baseBranch,
        filePath: params.filePath,
        message: `Verification meta tag is already present in '${params.filePath}' on '${params.baseBranch}'.`,
      };
    }

    // 3. Create a dedicated verification branch (never commit directly to baseBranch)
    const shortId = randomBytes(3).toString('hex');
    const safeSiteShort = params.siteId.replace(/[^A-Za-z0-9]/g, '').slice(-8) || 'site';
    const branch = `veltrix/verify-${safeSiteShort}-${shortId}`;

    await this.githubRequest(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/refs`, params.githubToken, {
      method: 'POST',
      body: {
        ref: `refs/heads/${branch}`,
        sha: baseSha,
      },
    });

    // 4. Commit updated HTML file to the new branch
    await this.githubRequest(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodedFilePath}`,
      params.githubToken,
      {
        method: 'PUT',
        body: {
          message: `chore(security): add VELTRIX domain verification meta tag for ${params.domain}`,
          content: Buffer.from(updated.html, 'utf8').toString('base64'),
          sha: fileData.sha,
          branch,
        },
      }
    );

    // 5. Open Pull Request for owner review and merge
    const pr = await this.githubRequest<{ html_url?: string; number?: number }>(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls`,
      params.githubToken,
      {
        method: 'POST',
        body: {
          title: `Add VELTRIX domain verification meta tag for ${params.domain}`,
          head: branch,
          base: params.baseBranch,
          body: [
            `This pull request adds the **VELTRIX** domain ownership verification meta tag to \`${params.filePath}\` for **${params.domain}**.`,
            '',
            '### Next steps',
            '1. Review the 1-line `<meta name="veltrix-site-verification" ... />` diff below.',
            '2. Merge this PR and wait for your host (Vercel / Cloudflare / Netlify) to finish deploying.',
            '3. Return to VELTRIX → **Websites** → click **Check & Verify Meta Tag**.',
            '',
            '> Opened by explicit owner authorization from the VELTRIX SOC console. No GitHub credentials were stored.',
          ].join('\n'),
        },
      }
    );

    return {
      created: true,
      alreadyPresent: false,
      repository: params.repository,
      baseBranch: params.baseBranch,
      branch,
      filePath: params.filePath,
      prUrl: pr.html_url,
      prNumber: pr.number,
      message: `Opened PR #${pr.number ?? ''} to add the verification meta tag to '${params.filePath}'. Merge it, wait for redeploy, then click Check & Verify Meta Tag.`,
    };
  }
}
