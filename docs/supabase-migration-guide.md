# VELTRIX — AWS to Supabase Migration & Operations Guide

> **Status:** Code artifacts and static/unit verification complete. Live Supabase database deployment, `supabase db lint`, and authenticated PostgreSQL RLS tests are **BLOCKED** locally until Docker + Supabase CLI or a dedicated staging Supabase project are available. Existing `STORAGE_MODE=memory` and `STORAGE_MODE=aws` modes remain fully operational and backward-compatible.

---

## 1. Architecture Comparison

### Legacy AWS Architecture (`STORAGE_MODE=aws`)

```mermaid
flowchart LR
  FE["React/Vite Frontend"] --> APIGW["API Gateway / ALB"]
  APIGW --> BE["Express / AWS Lambda"]
  BE --> COG["AWS Cognito"]
  BE --> DDB["Amazon DynamoDB (12 tables, 15 GSIs)"]
  BE --> SQS["SQS FIFO + DLQ"]
  BE --> S3["S3 Object Lock Archive"]
  DDB --> STR["DynamoDB Streams"]
  STR --> LAM["Detection Lambda"]
```

### Modernized Supabase Architecture (`STORAGE_MODE=supabase`)

```mermaid
flowchart LR
  FE["React/Vite Frontend"] -->|"Publishable Key Only"| RT["Supabase Realtime (org:<orgId>:*)"]
  FE --> BE["Dedicated Node.js / Express API"]
  BE --> SA["Supabase Auth (ES256/RS256 JWKS)"]
  BE --> PG["Supabase PostgreSQL 17 (22 tables + RLS)"]
  BE --> ST["Supabase Storage (veltrix-evidence, private)"]
  BE --> Q["Postgres Durable Job Queue (FOR UPDATE SKIP LOCKED)"]
  Q --> WK["Dedicated BackgroundJobWorker"]
  PG --> AUDIT["Append-Only audit_logs Trigger + SHA-256 Chain"]
```

---

## 2. AWS Service Replacement Matrix

| AWS Component | Supabase / Provider-Neutral Replacement | Repository Artifact | Risk / Honesty Note |
|---|---|---|---|
| Amazon DynamoDB (12 tables, 15 GSIs) | Supabase PostgreSQL 17 (22 normalized tables) | `supabase/migrations/20270101000001_initial_schema.sql`, `backend/src/storage/supabase-store.ts` | Zero data loss: `aws` mode retained until cutover verified. |
| DynamoDB Replay Table | `public.evidence_replay_nonces` | `backend/src/detection/supabase-replay-registry.ts` | Fails closed on database outage; 15-min TTL check. |
| AWS Cognito User Pool | Supabase Auth (ES256/RS256 JWKS + `app_metadata`) | `backend/src/auth/supabase-auth-provider.ts` | **Never** reads `user_metadata` for authz. Passwords cannot be exported from Cognito. |
| DynamoDB Streams + Lambda + SQS FIFO | Postgres `background_jobs` + `outbox_events` (`FOR UPDATE SKIP LOCKED`) | `supabase/migrations/20270101000002_rls_and_storage.sql`, `backend/src/workers/job-worker.ts` | At-least-once delivery; handlers must be idempotent. |
| Amazon S3 Evidence Bucket | Private Supabase Storage (`veltrix-evidence`, 10 MiB limit) | `backend/src/storage/supabase-evidence-storage.ts` | **NOT WORM-equivalent** to S3 Object Lock (see Section 5). |
| CloudWatch / Polling | Structured logs + `X-Request-Id` + Supabase Realtime w/ polling fallback | `frontend/src/lib/realtime.ts`, `backend/src/app.ts` | Browser uses `VITE_SUPABASE_PUBLISHABLE_KEY` only. |

---

## 3. PostgreSQL Entity-Relationship Summary

```mermaid
erDiagram
  organizations ||--o{ organization_memberships : has
  organizations ||--o{ website_assets : owns
  website_assets ||--o{ domain_verifications : records
  website_assets ||--o{ integrations : attaches
  website_assets ||--o{ vulnerability_scans : targets
  vulnerability_scans ||--o{ vulnerability_findings : produces
  vulnerability_findings ||--o{ evidence_metadata : stores
  organizations ||--o{ security_events : ingests
  organizations ||--o{ detections : generates
  organizations ||--o{ incidents : correlates
  incidents ||--o{ response_executions : executes
  organizations ||--o{ audit_logs : appends
  organizations ||--o{ background_jobs : queues
```

### SQL Migration Inventory

1. `supabase/migrations/20270101000001_initial_schema.sql` — 22 tables, FKs, CHECKs, UNIQUEs (including global `primary_domain` ownership lock), composite/partial indexes, `updated_at` triggers, and append-only `trg_audit_logs_immutable`.
2. `supabase/migrations/20270101000002_rls_and_storage.sql` — `private` schema helpers (`is_super_admin`, `is_org_member`, `has_org_role` using `SECURITY DEFINER`, `SET search_path = ''`, `(select auth.uid())`, revoked from `PUBLIC, anon`), RLS enabled on all 22 `public` tables, `TO authenticated` policies, private `veltrix-evidence` bucket policies, and `private.claim_background_job` / `complete_background_job` / `fail_background_job` RPCs.
3. `supabase/seed.sql` — Local-dev-only evaluation org seed (`org-enterprise-01`).
4. `supabase/tests/rls_verification.sql` — Transaction-wrapped RLS verification script (run against real Postgres).

---

## 4. Cognito to Supabase Auth User Migration

Passwords **cannot** be exported from AWS Cognito. Recommended cutover flow:

1. Export Cognito user directory (`sub`, `email`, `custom:orgId`, `custom:role`, MFA status) via AWS CLI (`cognito-idp list-users`).
2. Pre-create users in Supabase Auth via the Admin API (`POST /auth/v1/admin/users`) setting `app_metadata: { org_id, role }` (never `user_metadata`), and insert authoritative rows into `public.organization_memberships`.
3. Trigger Supabase password-reset emails (`POST /auth/v1/recover`) so users establish fresh credentials and re-enroll TOTP MFA.
4. Keep Cognito active in read-only fallback window during cutover; revoke legacy tokens after 100% tenant migration.

---

## 5. Evidence Immutability & WORM Limitation

Supabase Storage does **not** provide AWS S3 Object Lock Compliance Mode against a privileged holder of `SUPABASE_SECRET_KEY` / `service_role`. To preserve regulatory tamper-evidence:

- `public.audit_logs` enforces an append-only SQL trigger (`trg_audit_logs_immutable`) blocking `UPDATE`/`DELETE`.
- Every audit entry is SHA-256 hash-chained (`prev_hash` -> `current_hash`) using canonical RFC 8785 JSON serialization.
- `SupabaseEvidenceStorage` disables overwrite (`x-upsert: false`), enforces 10 MiB / MIME allowlist, validates SHA-256 digests, and caps signed download URLs at `900s`.
- **Required for WORM compliance:** Periodically anchor `audit_state.last_verified_hash` (and critical evidence digests) to an independent external immutable store (e.g., S3 Object Lock Compliance Mode or RFC 3161 timestamping service).

---

## 6. Local Development Setup

Requires Docker Desktop and the Supabase CLI (`npx supabase` or global install):

```bash
# 1. Start local Supabase stack (PostgreSQL 17, Auth, Storage, Realtime)
supabase start

# 2. Apply migrations & local dev seed
supabase db reset

# 3. Static security audit & live DB lint
node scripts/verify-supabase-migrations.mjs
supabase db lint --local

# 4. Run RLS verification against live local Postgres
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/rls_verification.sql

# 5. Start VELTRIX backend in Supabase mode
STORAGE_MODE=supabase AUTH_MODE=supabase \
SUPABASE_URL=http://127.0.0.1:54321 \
SUPABASE_PUBLISHABLE_KEY=<local_publishable_key> \
SUPABASE_SECRET_KEY=<local_secret_key> \
CURSOR_SIGNING_SECRET=<min-32-char-random> \
npm run dev --workspace=@veltrix/backend
```

---

## 7. Data Migration, Cutover & Rollback

### Non-Destructive DynamoDB Export Conversion

```bash
# Step 1: Validate counts & SHA-256 digests (dry-run default)
node scripts/migrate-aws-to-supabase.mjs --input ./exports --dry-run

# Step 2: Emit idempotent INSERT ... ON CONFLICT DO NOTHING SQL
node scripts/migrate-aws-to-supabase.mjs --input ./exports --output ./tmp/migration.sql --write
```

### Cutover Checklist
1. Take point-in-time backup of DynamoDB tables & Supabase Postgres database.
2. Load `migration.sql` into an isolated staging Supabase project first.
3. Reconcile row counts per `org_id` and run `verifyAuditChain()` for every tenant.
4. Execute `supabase/tests/rls_verification.sql` and end-to-end login/scan/finding/triage tests.
5. Flip staging environment to `STORAGE_MODE=supabase AUTH_MODE=supabase`, observe `/ready` & latency.
6. Rollback trigger: keep DynamoDB read-only during burn-in; switch env vars back to `STORAGE_MODE=aws AUTH_MODE=cognito` if any P0/P1 regression appears (zero destructive schema or AWS deletes performed).

---

## 8. Hosting Options & Estimated Monthly Cost Model (Illustrative Assumptions)

> **Assumptions:** Small-to-mid enterprise SaaS pilot (~5–15 orgs, ~500k security events/month, <20 GB Postgres storage, <10 GB evidence artifacts, 1 dedicated Node.js backend + worker container). Prices are indicative 2025/2026 list tiers and **must** be verified directly with vendors before budgeting.

| Component | Entry / Staging | Production Pilot | Notes |
|---|---|---|---|
| Supabase Platform | Free / \$0 (pauses inactive) | Pro ~\$25/mo + compute add-on | Includes Postgres, Auth, Storage, Realtime; PITR add-on costs extra. |
| Frontend Hosting (Vercel / Cloudflare Pages) | Hobby \$0 | Pro ~\$20/mo | Static SPA build (`67 kB` entry chunk). |
| Backend API + `BackgroundJobWorker` (Render / Fly.io / Railway / ECS) | 1 small container ~\$7–\$15/mo | 2 HA containers ~\$30–\$60/mo | Dedicated Node 22 runtime required for long-running authorized scans. |
| External WORM Audit Anchor (optional S3 Object Lock) | <\$1/mo | ~\$1–\$5/mo | Recommended if SOC 2 / HIPAA immutable retention is required. |
| **Estimated Total** | **~\$7–\$15/mo** | **~\$76–\$110/mo** | Excludes egress spikes, enterprise SSO, and custom SLA add-ons. |

---

## 9. Known Limitations & Pending Verification

- `supabase`, `docker`, `psql`, and `sam` CLI tools are not installed on the current Windows host — live DB migration, `supabase db lint`, and authenticated RLS SQL execution are **BLOCKED** locally.
- `SupabaseStore` communicates via PostgREST (`fetch`) using zero extra dependencies; for high-volume batch inserts or multi-statement transactions beyond single RPCs, consider adding a direct Postgres pool (`pg`) once approved.
- `BackgroundJobWorker` is implemented and unit-tested, but must be deployed as a supervised process (with `SIGTERM` graceful stop) alongside the API server in staging/production.
