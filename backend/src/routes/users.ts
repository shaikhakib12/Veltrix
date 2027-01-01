import { Router, type Request, type Response } from 'express';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import type { UserRole } from '@veltrix/shared';
import { authenticate, requireBearerAuth } from '../middleware/auth.js';
import { enforceTenantIsolation } from '../middleware/tenant.js';
import { requireRole } from '../middleware/rbac.js';
import { getStorage } from '../storage/index.js';

const ASSIGNABLE_ROLES = [
  'ORG_ADMIN',
  'SECURITY_ANALYST',
  'READ_ONLY_VIEWER',
  'SUPER_ADMIN',
] as const;

export const CreateOrgUserSchema = z.object({
  email: z.string().trim().email('Enter a valid email address.').max(200),
  password: z.string().min(8, 'Password must be at least 8 characters.').max(128),
  username: z.string().trim().min(2).max(100).optional(),
  role: z.enum(ASSIGNABLE_ROLES).default('SECURITY_ANALYST'),
});

export const UpdateOrgUserSchema = z
  .object({
    role: z.enum(ASSIGNABLE_ROLES).optional(),
    status: z.enum(['ACTIVE', 'SUSPENDED']).optional(),
  })
  .refine((v) => v.role !== undefined || v.status !== undefined, {
    message: 'Provide at least a role or status update.',
  });

export interface OrgMemberSummary {
  userId: string;
  email: string;
  username: string;
  role: UserRole;
  status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
  createdAt: string;
  lastSignInAt?: string | null;
}

interface SupabaseMembershipRow {
  user_id: string;
  org_id: string;
  role: UserRole;
  status: 'ACTIVE' | 'INVITED' | 'SUSPENDED';
  created_at: string;
}

interface SupabaseAdminUser {
  id: string;
  email?: string;
  created_at?: string;
  last_sign_in_at?: string | null;
  app_metadata?: Record<string, unknown>;
  user_metadata?: Record<string, unknown>;
}

function getSupabaseAdminConfig() {
  const supabaseUrl = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
  const secretKey =
    process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  return { supabaseUrl, secretKey };
}

/**
 * In-app organization team management backed by Supabase Auth Admin API +
 * `public.organization_memberships`.
 *
 * Security invariants:
 * - Restricted to `ORG_ADMIN` and `SUPER_ADMIN` with strict tenant isolation.
 * - `orgId` ALWAYS comes from `req.tenantOrgId!` (never client body).
 * - Only `SUPER_ADMIN` may assign or modify `SUPER_ADMIN` role.
 * - Trusted `org_id` and `role` live in `app_metadata` and `organization_memberships`
 *   (NEVER `user_metadata`).
 * - Prevents self-suspend and self-demotion lockouts.
 * - Never returns passwords, tokens, or secret keys.
 * - Returns honest `501` when not running in `AUTH_MODE=supabase`.
 */
export function createUsersRouter(options?: { fetcher?: typeof globalThis.fetch }): Router {
  if (process.env.NODE_ENV === 'production' && options?.fetcher) {
    throw new Error('FATAL_SECURITY_ERROR: Injected fetcher override is prohibited in production.');
  }

  const router = Router();
  const storage = getStorage();
  const fetcher = options?.fetcher || globalThis.fetch;

  router.use(requireBearerAuth);
  router.use(authenticate);
  router.use(enforceTenantIsolation);
  router.use(requireRole('SUPER_ADMIN', 'ORG_ADMIN'));

  const ensureSupabase = (res: Response): { supabaseUrl: string; secretKey: string } | null => {
    if (process.env.AUTH_MODE !== 'supabase') {
      res.status(501).json({
        success: false,
        error: {
          code: 'NOT_SUPPORTED_IN_AUTH_MODE',
          message: 'In-app user provisioning is available when AUTH_MODE=supabase.',
        },
      });
      return null;
    }
    const cfg = getSupabaseAdminConfig();
    if (!cfg.supabaseUrl || !cfg.secretKey) {
      res.status(503).json({
        success: false,
        error: {
          code: 'SUPABASE_NOT_CONFIGURED',
          message: 'Supabase admin credentials are not configured on the server.',
        },
      });
      return null;
    }
    return cfg;
  };

  const adminHeaders = (secretKey: string, prefer?: string): Record<string, string> => ({
    apikey: secretKey,
    Authorization: `Bearer ${secretKey}`,
    'Content-Type': 'application/json',
    ...(prefer ? { Prefer: prefer } : {}),
  });

  // GET /api/v1/users — List members in caller's organization
  router.get('/', async (req: Request, res: Response) => {
    const cfg = ensureSupabase(res);
    if (!cfg) return;
    const orgId = req.tenantOrgId!;

    try {
      const mRes = await fetcher(
        `${cfg.supabaseUrl}/rest/v1/organization_memberships?org_id=eq.${encodeURIComponent(orgId)}&order=created_at.asc`,
        { method: 'GET', headers: adminHeaders(cfg.secretKey), signal: AbortSignal.timeout(10_000) }
      );
      if (!mRes.ok) {
        res.status(502).json({
          success: false,
          error: { code: 'USERS_FETCH_FAILED', message: `Failed to load team members (HTTP ${mRes.status}).` },
        });
        return;
      }

      const memberships = (await mRes.json()) as SupabaseMembershipRow[];
      const userMap = new Map<string, SupabaseAdminUser>();

      const uRes = await fetcher(
        `${cfg.supabaseUrl}/auth/v1/admin/users?page=1&per_page=200`,
        { method: 'GET', headers: adminHeaders(cfg.secretKey), signal: AbortSignal.timeout(10_000) }
      );
      if (uRes.ok) {
        const body = (await uRes.json()) as { users?: SupabaseAdminUser[] } | SupabaseAdminUser[];
        const list = Array.isArray(body) ? body : body.users || [];
        for (const u of list) {
          userMap.set(u.id, u);
        }
      }

      const items: OrgMemberSummary[] = memberships.map((m) => {
        const authUser = userMap.get(m.user_id);
        const email = authUser?.email || '';
        const username =
          typeof authUser?.user_metadata?.username === 'string' && authUser.user_metadata.username.trim()
            ? authUser.user_metadata.username.trim()
            : email
            ? email.split('@')[0]!
            : m.user_id.slice(0, 8);
        return {
          userId: m.user_id,
          email,
          username,
          role: m.role,
          status: m.status,
          createdAt: m.created_at,
          lastSignInAt: authUser?.last_sign_in_at ?? null,
        };
      });

      res.status(200).json({
        success: true,
        data: { items, total: items.length, orgId },
      });
    } catch (err: unknown) {
      res.status(502).json({
        success: false,
        error: {
          code: 'USERS_FETCH_FAILED',
          message: process.env.NODE_ENV === 'production' ? 'Failed to load team members.' : (err as Error).message,
        },
      });
    }
  });

  // POST /api/v1/users — Create user in caller's organization
  router.post('/', async (req: Request, res: Response) => {
    const cfg = ensureSupabase(res);
    if (!cfg) return;

    const parsed = CreateOrgUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: parsed.error.errors[0]?.message || 'Invalid user details.',
          details: parsed.error.errors,
        },
      });
      return;
    }

    const orgId = req.tenantOrgId!;
    const { email, password, role } = parsed.data;
    const username = parsed.data.username || email.split('@')[0]!;

    // Prevent privilege escalation: only SUPER_ADMIN can grant SUPER_ADMIN
    if (role === 'SUPER_ADMIN' && req.user?.role !== 'SUPER_ADMIN') {
      res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN_ROLE_ESCALATION',
          message: 'Only SUPER_ADMIN may assign the SUPER_ADMIN role.',
        },
      });
      return;
    }

    try {
      // Ensure org row exists so FK never fails
      await fetcher(`${cfg.supabaseUrl}/rest/v1/organizations?on_conflict=org_id`, {
        method: 'POST',
        headers: adminHeaders(cfg.secretKey, 'resolution=ignore-duplicates,return=minimal'),
        body: JSON.stringify({
          org_id: orgId,
          name: orgId,
          slug: orgId.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 60) || 'veltrix-org',
          status: 'ACTIVE',
        }),
        signal: AbortSignal.timeout(8_000),
      });

      const createRes = await fetcher(`${cfg.supabaseUrl}/auth/v1/admin/users`, {
        method: 'POST',
        headers: adminHeaders(cfg.secretKey),
        body: JSON.stringify({
          email,
          password,
          email_confirm: true,
          app_metadata: { org_id: orgId, role },
          user_metadata: { username },
        }),
        signal: AbortSignal.timeout(10_000),
      });

      if (createRes.status === 422 || createRes.status === 409) {
        res.status(409).json({
          success: false,
          error: {
            code: 'USER_ALREADY_EXISTS',
            message: `A user with email '${email}' already exists.`,
          },
        });
        return;
      }

      if (!createRes.ok) {
        res.status(502).json({
          success: false,
          error: { code: 'USER_CREATE_FAILED', message: `Supabase Auth returned HTTP ${createRes.status}.` },
        });
        return;
      }

      const created = (await createRes.json()) as SupabaseAdminUser;
      const memberRes = await fetcher(
        `${cfg.supabaseUrl}/rest/v1/organization_memberships?on_conflict=org_id,user_id`,
        {
          method: 'POST',
          headers: adminHeaders(cfg.secretKey, 'resolution=merge-duplicates,return=representation'),
          body: JSON.stringify({
            org_id: orgId,
            user_id: created.id,
            role,
            status: 'ACTIVE',
          }),
          signal: AbortSignal.timeout(8_000),
        }
      );

      if (!memberRes.ok) {
        res.status(502).json({
          success: false,
          error: {
            code: 'MEMBERSHIP_CREATE_FAILED',
            message: 'Auth user was created, but organization membership could not be saved.',
          },
        });
        return;
      }

      // Audit log (never record password!)
      await storage.appendAuditLog({
        logId: `audit-user-add-${Date.now()}-${randomBytes(4).toString('hex')}`,
        orgId,
        timestamp: new Date().toISOString(),
        action: 'WEBSITE_UPDATED',
        actor: {
          userId: req.user?.userId || 'unknown',
          role: req.user?.role || 'ORG_ADMIN',
          ipAddress: req.ip,
        },
        details: {
          operation: 'USER_CREATED',
          targetUserId: created.id,
          email,
          assignedRole: role,
        },
      });

      const summary: OrgMemberSummary = {
        userId: created.id,
        email: created.email || email,
        username,
        role,
        status: 'ACTIVE',
        createdAt: created.created_at || new Date().toISOString(),
        lastSignInAt: null,
      };

      res.status(201).json({ success: true, data: summary });
    } catch (err: unknown) {
      res.status(502).json({
        success: false,
        error: {
          code: 'USER_CREATE_FAILED',
          message: process.env.NODE_ENV === 'production' ? 'Failed to create user.' : (err as Error).message,
        },
      });
    }
  });

  // PATCH /api/v1/users/:userId — Update role or suspend/activate a member in caller's org
  router.patch('/:userId', async (req: Request, res: Response) => {
    const cfg = ensureSupabase(res);
    if (!cfg) return;

    const targetUserId = req.params.userId as string;
    const parsed = UpdateOrgUserSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: parsed.error.errors[0]?.message || 'Invalid update parameters.',
        },
      });
      return;
    }

    const orgId = req.tenantOrgId!;
    const { role, status } = parsed.data;

    if (role === 'SUPER_ADMIN' && req.user?.role !== 'SUPER_ADMIN') {
      res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN_ROLE_ESCALATION',
          message: 'Only SUPER_ADMIN may assign the SUPER_ADMIN role.',
        },
      });
      return;
    }

    // Prevent self-lockout
    if (targetUserId === req.user?.userId) {
      if (status === 'SUSPENDED') {
        res.status(400).json({
          success: false,
          error: { code: 'SELF_SUSPEND_BLOCKED', message: 'You cannot suspend your own account.' },
        });
        return;
      }
      if (role && role !== 'ORG_ADMIN' && role !== 'SUPER_ADMIN') {
        res.status(400).json({
          success: false,
          error: { code: 'SELF_DEMOTE_BLOCKED', message: 'You cannot remove your own admin role.' },
        });
        return;
      }
    }

    try {
      const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
      if (role !== undefined) patch.role = role;
      if (status !== undefined) patch.status = status;

      const mRes = await fetcher(
        `${cfg.supabaseUrl}/rest/v1/organization_memberships?org_id=eq.${encodeURIComponent(orgId)}&user_id=eq.${encodeURIComponent(targetUserId)}`,
        {
          method: 'PATCH',
          headers: adminHeaders(cfg.secretKey, 'return=representation'),
          body: JSON.stringify(patch),
          signal: AbortSignal.timeout(8_000),
        }
      );
      if (!mRes.ok) {
        res.status(502).json({
          success: false,
          error: { code: 'USER_UPDATE_FAILED', message: `Database returned HTTP ${mRes.status}.` },
        });
        return;
      }

      const rows = (await mRes.json()) as SupabaseMembershipRow[];
      const updated = rows[0];
      if (!updated) {
        res.status(404).json({
          success: false,
          error: { code: 'USER_NOT_FOUND', message: 'Team member not found in your organization.' },
        });
        return;
      }

      // Sync trusted role in Supabase Auth app_metadata
      if (role !== undefined) {
        await fetcher(`${cfg.supabaseUrl}/auth/v1/admin/users/${encodeURIComponent(targetUserId)}`, {
          method: 'PUT',
          headers: adminHeaders(cfg.secretKey),
          body: JSON.stringify({
            app_metadata: { org_id: orgId, role },
          }),
          signal: AbortSignal.timeout(8_000),
        });
      }

      await storage.appendAuditLog({
        logId: `audit-user-upd-${Date.now()}-${randomBytes(4).toString('hex')}`,
        orgId,
        timestamp: new Date().toISOString(),
        action: status === 'SUSPENDED' ? 'USER_SUSPENDED' : 'WEBSITE_UPDATED',
        actor: {
          userId: req.user?.userId || 'unknown',
          role: req.user?.role || 'ORG_ADMIN',
          ipAddress: req.ip,
        },
        details: {
          operation: 'USER_UPDATED',
          targetUserId,
          role: updated.role,
          status: updated.status,
        },
      });

      res.status(200).json({
        success: true,
        data: {
          userId: updated.user_id,
          role: updated.role,
          status: updated.status,
        },
      });
    } catch (err: unknown) {
      res.status(502).json({
        success: false,
        error: {
          code: 'USER_UPDATE_FAILED',
          message: process.env.NODE_ENV === 'production' ? 'Failed to update team member.' : (err as Error).message,
        },
      });
    }
  });

  return router;
}
