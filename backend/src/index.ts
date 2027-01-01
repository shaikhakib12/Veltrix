import dotenv from 'dotenv';
import { createApp } from './app.js';
import { initializeDefaultInternalEvidenceAuthority } from './detection/evidence-authority.js';
import { seedDemoDataset } from './routes/demo.js';
import { getStorage } from './storage/index.js';

dotenv.config();

const isProd = process.env.NODE_ENV === 'production';

process.on('unhandledRejection', (reason) => {
  console.error('[VELTRIX] Unhandled Promise Rejection:', reason);
  if (isProd) {
    process.exitCode = 1;
  }
});

process.on('uncaughtException', (err) => {
  console.error('[VELTRIX] Fatal Uncaught Exception:', err);
  process.exit(1);
});

const port = Number.parseInt(process.env.PORT || '4000', 10) || 4000;

function validateProductionEnvironment(): void {
  if (!isProd) return;

  const authMode = process.env.AUTH_MODE || 'local';
  if (authMode === 'local') {
    const jwtSecret = process.env.JWT_SECRET?.trim() || '';
    if (jwtSecret.length < 32) {
      throw new Error(
        'PRODUCTION_CONFIG_ERROR: JWT_SECRET must be set with at least 32 characters when AUTH_MODE=local.'
      );
    }
  } else if (authMode === 'cognito') {
    if (!process.env.COGNITO_USER_POOL_ID || !process.env.COGNITO_CLIENT_ID) {
      throw new Error(
        'PRODUCTION_CONFIG_ERROR: COGNITO_USER_POOL_ID and COGNITO_CLIENT_ID are required when AUTH_MODE=cognito.'
      );
    }
  } else if (authMode === 'supabase') {
    const hasPublicKey = Boolean(
      process.env.SUPABASE_PUBLISHABLE_KEY || process.env.SUPABASE_ANON_KEY
    );
    if (!process.env.SUPABASE_URL || !hasPublicKey) {
      throw new Error(
        'PRODUCTION_CONFIG_ERROR: SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY (or SUPABASE_ANON_KEY) are required when AUTH_MODE=supabase.'
      );
    }
  }

  const storageMode = process.env.STORAGE_MODE || 'memory';
  if (storageMode === 'supabase') {
    const hasSecretKey = Boolean(
      process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY
    );
    if (!process.env.SUPABASE_URL || !hasSecretKey) {
      throw new Error(
        'PRODUCTION_CONFIG_ERROR: SUPABASE_URL and SUPABASE_SECRET_KEY (or SUPABASE_SERVICE_ROLE_KEY) are required when STORAGE_MODE=supabase.'
      );
    }
  }

  const cursorSecret = process.env.CURSOR_SIGNING_SECRET?.trim() || '';
  if (cursorSecret.length < 32) {
    throw new Error(
      'PRODUCTION_CONFIG_ERROR: CURSOR_SIGNING_SECRET must be set with at least 32 characters in production.'
    );
  }
}

async function bootstrap(): Promise<void> {
  // Fail fast on unsafe or incomplete production configuration
  validateProductionEnvironment();
  getStorage();

  try {
    // Asynchronously initialize internal evidence authority and load secrets
    await initializeDefaultInternalEvidenceAuthority();
  } catch (err) {
    console.error('[VELTRIX] Fatal error initializing internal evidence authority:', err);
    if (isProd) {
      process.exit(1);
    }
  }

  // Pre-seed demo telemetry only in non-production memory mode or when explicitly opted in
  const storageMode = process.env.STORAGE_MODE || 'memory';
  const shouldAutoSeed =
    process.env.DISABLE_DEMO_SEED !== 'true' &&
    ((!isProd && storageMode === 'memory') || process.env.AUTO_SEED_DEMO === 'true');

  if (shouldAutoSeed) {
    try {
      await seedDemoDataset('org-enterprise-01');
      console.log('[VELTRIX] Pre-seeded demo dataset for evaluation tenant (org-enterprise-01)');
    } catch (err) {
      console.warn('[VELTRIX] Pre-seeding notice:', (err as Error).message);
    }
  }

  const app = createApp();
  const server = app.listen(port, () => {
    console.log(`[VELTRIX] Backend API running at http://localhost:${port}`);
    console.log(`[VELTRIX] Storage mode: ${storageMode}`);
  });

  server.on('error', (err) => {
    console.error('[VELTRIX] HTTP server failed to bind:', err);
    process.exit(1);
  });

  const shutdown = (signal: string) => {
    console.log(`[VELTRIX] Received ${signal}. Shutting down gracefully...`);
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

void bootstrap();
