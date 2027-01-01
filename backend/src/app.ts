import express from 'express';
import cors from 'cors';
import { randomUUID } from 'node:crypto';
import { PLATFORM_INFO, type ApiResponse, type ApiErrorResponse } from '@veltrix/shared';
import { createAuthRouter } from './routes/auth.js';
import { createEventsRouter } from './routes/events.js';
import { createDetectionsRouter } from './routes/detections.js';
import { createDetectionRulesRouter } from './routes/detection-rules.js';
import { createThreatIndicatorsRouter } from './routes/threat-indicators.js';
import { createWebsitesRouter } from './routes/websites.js';
import { createIntegrationsRouter } from './routes/integrations.js';
import { createIncidentsRouter } from './routes/incidents.js';
import { createDashboardRouter } from './routes/dashboard.js';
import { createDemoRouter } from './routes/demo.js';
import { createAuditRouter } from './routes/audit.js';
import { createResponseRouter } from './routes/response.js';
import { createScansRouter } from './routes/scans.js';
import { createFindingsRouter } from './routes/findings.js';
import { createUsersRouter } from './routes/users.js';
import { authenticate } from './middleware/auth.js';
import { enforceTenantIsolation } from './middleware/tenant.js';
import { requireRole } from './middleware/rbac.js';
import { getStorage } from './storage/index.js';

function getAllowedCorsOrigins(): string[] {
  const configured = (process.env.FRONTEND_URL || '').replace(/\/$/, '');
  const extra = (process.env.CORS_ALLOWED_ORIGINS || '')
    .split(',')
    .map((o) => o.trim().replace(/\/$/, ''))
    .filter(Boolean);

  const defaults =
    process.env.NODE_ENV === 'production'
      ? []
      : ['http://localhost:5173', 'http://localhost:3000', 'http://127.0.0.1:5173'];

  return Array.from(new Set([configured, ...extra, ...defaults].filter(Boolean)));
}

export function createApp() {
  const app = express();
  const isProd = process.env.NODE_ENV === 'production';

  // Explicit proxy trust configuration for accurate client IP behind ALB/API Gateway
  const trustProxy = process.env.TRUST_PROXY;
  if (trustProxy === 'true' || trustProxy === '1') {
    app.set('trust proxy', 1);
  } else if (trustProxy && /^\d+$/.test(trustProxy)) {
    app.set('trust proxy', Number.parseInt(trustProxy, 10));
  }

  app.disable('x-powered-by');

  // Correlation ID & defensive security headers
  app.use((req, res, next) => {
    const incomingId = req.headers['x-request-id'];
    const requestId =
      typeof incomingId === 'string' && /^[a-zA-Z0-9._-]{1,128}$/.test(incomingId)
        ? incomingId
        : randomUUID();
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
    if (isProd) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  // Strict CORS origin validation (no wildcard *.vercel.app in production unless explicitly opted in)
  const allowedOrigins = getAllowedCorsOrigins();
  const allowVercelPreviews =
    !isProd || process.env.CORS_ALLOW_VERCEL_PREVIEWS === 'true';

  app.use(
    cors({
      origin: (origin, callback) => {
        if (!origin) {
          callback(null, true);
          return;
        }
        const normalized = origin.replace(/\/$/, '');
        if (
          allowedOrigins.includes(normalized) ||
          (allowVercelPreviews && normalized.endsWith('.vercel.app')) ||
          (!isProd && allowedOrigins.includes('*'))
        ) {
          callback(null, true);
        } else {
          const corsErr = new Error(`Origin '${normalized}' not allowed by CORS policy`);
          (corsErr as any).statusCode = 403;
          callback(corsErr);
        }
      },
      credentials: true,
    })
  );

  app.use(express.json({ limit: '1mb' }));

  // Liveness Health Check
  app.get('/health', (_req, res) => {
    res.status(200).json({
      status: 'ok',
      timestamp: new Date().toISOString(),
      service: 'veltrix-backend',
      mode: process.env.STORAGE_MODE || 'memory',
    });
  });

  // Readiness Check (verifies storage initialization and production config invariants)
  app.get('/ready', (_req, res) => {
    try {
      getStorage();
      const authMode = process.env.AUTH_MODE || 'local';
      if (isProd && authMode === 'local') {
        const jwtSecret = process.env.JWT_SECRET?.trim() || '';
        if (jwtSecret.length < 32) {
          res.status(503).json({
            status: 'not_ready',
            reason: 'JWT_SECRET_MISSING_OR_WEAK',
            timestamp: new Date().toISOString(),
          });
          return;
        }
      }
      if (isProd && authMode === 'cognito') {
        if (!process.env.COGNITO_USER_POOL_ID || !process.env.COGNITO_CLIENT_ID) {
          res.status(503).json({
            status: 'not_ready',
            reason: 'COGNITO_CONFIG_INCOMPLETE',
            timestamp: new Date().toISOString(),
          });
          return;
        }
      }
      if (authMode === 'supabase') {
        const hasPublicKey = Boolean(
          process.env.SUPABASE_PUBLISHABLE_KEY || process.env.SUPABASE_ANON_KEY
        );
        if (!process.env.SUPABASE_URL || !hasPublicKey) {
          res.status(503).json({
            status: 'not_ready',
            reason: 'SUPABASE_AUTH_CONFIG_INCOMPLETE',
            timestamp: new Date().toISOString(),
          });
          return;
        }
      }
      if ((process.env.STORAGE_MODE || 'memory') === 'supabase') {
        const hasSecretKey = Boolean(
          process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY
        );
        if (!process.env.SUPABASE_URL || !hasSecretKey) {
          res.status(503).json({
            status: 'not_ready',
            reason: 'SUPABASE_STORAGE_CONFIG_INCOMPLETE',
            timestamp: new Date().toISOString(),
          });
          return;
        }
      }
      res.status(200).json({
        status: 'ready',
        timestamp: new Date().toISOString(),
        service: 'veltrix-backend',
        storageMode: process.env.STORAGE_MODE || 'memory',
        authMode,
      });
    } catch (err: unknown) {
      res.status(503).json({
        status: 'not_ready',
        reason: isProd ? 'DEPENDENCY_NOT_READY' : (err instanceof Error ? err.message : String(err)),
        timestamp: new Date().toISOString(),
      });
    }
  });

  // Status & Telemetry Metadata Endpoint
  app.get('/api/v1/status', async (_req, res) => {
    const response: ApiResponse<{
      platform: typeof PLATFORM_INFO;
      storageMode: string;
      environment: string;
      uptimeSeconds: number;
    }> = {
      success: true,
      data: {
        platform: PLATFORM_INFO,
        storageMode: process.env.STORAGE_MODE || 'memory',
        environment: process.env.NODE_ENV || 'development',
        uptimeSeconds: Math.floor(process.uptime()),
      },
      meta: {
        timestamp: new Date().toISOString(),
      },
    };
    res.status(200).json(response);
  });

  // Authentication Routes (TASK-301)
  app.use('/api/v1/auth', createAuthRouter());

  // Telemetry Ingestion & Query Routes (TASK-401, TASK-402)
  app.use('/api/v1/events', createEventsRouter());

  // Threat Detection & Query Routes (TASK-501 to TASK-504)
  app.use('/api/v1/detections', createDetectionsRouter());
  app.use('/api/v1/detection-rules', createDetectionRulesRouter());
  app.use('/api/v1/threat-indicators', createThreatIndicatorsRouter());

  // Website Asset Inventory & Integration Routes (TASK-601 to TASK-603)
  app.use('/api/v1/websites', createWebsitesRouter());
  app.use('/api/v1/integrations', createIntegrationsRouter());

  // Correlated Incident Management Routes (TASK-706, TASK-707)
  app.use('/api/v1/incidents', createIncidentsRouter());

  // Aggregated SOC console read model (Phase 11)
  app.use('/api/v1/dashboard', createDashboardRouter());

  // Approval-gated response queue & tamper-evident audit ledger (Phase 10 read/act surface)
  app.use('/api/v1/response', createResponseRouter());
  app.use('/api/v1/audit', createAuditRouter());

  // Authorized Vulnerability Scans & Findings (Phase 8)
  app.use('/api/v1/scans', createScansRouter());
  app.use('/api/v1/findings', createFindingsRouter());

  // Organization Team & User Provisioning (ORG_ADMIN / SUPER_ADMIN, Supabase Auth)
  app.use('/api/v1/users', createUsersRouter());

  // Development-only deterministic demo dataset
  app.use('/api/v1/demo', createDemoRouter());

  // Multi-Tenant Isolation Verification Route (TASK-303)
  app.get(
    '/api/v1/tenant/telemetry-overview',
    authenticate,
    enforceTenantIsolation,
    (req, res) => {
      res.status(200).json({
        success: true,
        data: {
          orgId: req.tenantOrgId,
          user: req.user?.username,
          role: req.user?.role,
          message: `Authorized access granted for organization '${req.tenantOrgId}'.`,
        },
      });
    }
  );

  // RBAC Protected Administrative Route (TASK-304: requires ORG_ADMIN or SUPER_ADMIN)
  app.post(
    '/api/v1/admin/rules',
    authenticate,
    enforceTenantIsolation,
    requireRole('ORG_ADMIN'),
    (req, res) => {
      res.status(200).json({
        success: true,
        data: {
          orgId: req.tenantOrgId,
          authorizedBy: req.user?.email,
          message: 'Detection rule mutation permitted by administrator role.',
        },
      });
    }
  );

  // RBAC Protected Super Admin Route (TASK-304: requires SUPER_ADMIN)
  app.post(
    '/api/v1/admin/global-oversight',
    authenticate,
    requireRole('SUPER_ADMIN'),
    (req, res) => {
      res.status(200).json({
        success: true,
        data: {
          authorizedBy: req.user?.email,
          message: 'Cross-tenant platform administrative action permitted.',
        },
      });
    }
  );

  // Standardized 404 Handler for Unmatched Routes
  app.use((_req, res) => {
    const errorResponse: ApiErrorResponse = {
      success: false,
      error: {
        code: 'NOT_FOUND',
        message: 'The requested resource or endpoint does not exist',
      },
    };
    res.status(404).json(errorResponse);
  });

  // Global Error Handler with Production Sanitization
  app.use((err: Error & { statusCode?: number }, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const requestId = res.getHeader('X-Request-Id');
    console.error('[VELTRIX] Unhandled Error:', { requestId, message: err.message });
    const status = err.statusCode && err.statusCode >= 400 && err.statusCode < 600 ? err.statusCode : 500;
    const errorResponse: ApiErrorResponse = {
      success: false,
      error: {
        code: status === 403 ? 'FORBIDDEN_CORS' : 'INTERNAL_SERVER_ERROR',
        message:
          isProd && status >= 500
            ? 'An unexpected internal error occurred'
            : (err.message || 'An unexpected error occurred'),
      },
    };
    res.status(status).json(errorResponse);
  });

  return app;
}
