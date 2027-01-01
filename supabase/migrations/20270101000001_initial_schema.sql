-- ============================================================================
-- VELTRIX — Migration 001: Normalized PostgreSQL 17 Schema
-- Replaces DynamoDB tables from AWS architecture while preserving identifiers,
-- multi-tenant relationships, idempotency, audit chaining, and evidence fields.
-- ============================================================================

create extension if not exists pgcrypto;

-- Shared updated_at trigger function (SECURITY INVOKER, safe search_path)
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create or replace function private.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- Prevent any modification or deletion of append-only audit ledger records.
-- Note: This blocks SQL UPDATE/DELETE for standard roles, though a privileged
-- database superuser could still alter the trigger. See docs/supabase-migration-guide.md
-- for external immutable witness / WORM anchoring requirements.
create or replace function private.prevent_audit_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'AUDIT_LOG_IMMUTABLE: audit_logs is append-only; % is prohibited', tg_op;
end;
$$;

-- ============================================================================
-- 1. Organizations, Profiles & Memberships
-- ============================================================================

create table public.organizations (
  org_id text primary key,
  name text not null check (char_length(trim(name)) between 1 and 200),
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'SUSPENDED', 'ARCHIVED')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_organizations_updated_at
  before update on public.organizations
  for each row execute function private.set_updated_at();

create table public.user_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  username text not null check (char_length(trim(username)) between 2 and 100),
  display_name text,
  mfa_enabled boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_user_profiles_updated_at
  before update on public.user_profiles
  for each row execute function private.set_updated_at();

-- Authoritative RBAC membership table (never rely on user-editable user_metadata)
create table public.organization_memberships (
  membership_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('SUPER_ADMIN', 'ORG_ADMIN', 'SECURITY_ANALYST', 'READ_ONLY_VIEWER')),
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'INVITED', 'SUSPENDED')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, user_id)
);

create index idx_org_memberships_user on public.organization_memberships (user_id, status);
create index idx_org_memberships_org_role on public.organization_memberships (org_id, role) where status = 'ACTIVE';

create trigger trg_org_memberships_updated_at
  before update on public.organization_memberships
  for each row execute function private.set_updated_at();

create table public.organization_settings (
  org_id text primary key references public.organizations(org_id) on delete cascade,
  event_retention_days integer not null default 90 check (event_retention_days between 7 and 3650),
  audit_retention_days integer not null default 365 check (audit_retention_days between 90 and 3650),
  max_concurrent_scans integer not null default 3 check (max_concurrent_scans between 1 and 20),
  default_scan_rate_limit_rps integer not null default 5 check (default_scan_rate_limit_rps between 1 and 20),
  settings jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create trigger trg_org_settings_updated_at
  before update on public.organization_settings
  for each row execute function private.set_updated_at();

create table public.notification_settings (
  setting_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  channel_type text not null check (channel_type in ('WEBHOOK', 'EMAIL', 'SLACK')),
  target_ref text not null,
  min_severity text not null default 'HIGH' check (min_severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  is_enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index idx_notification_settings_org on public.notification_settings (org_id) where is_enabled = true;

-- ============================================================================
-- 2. Website Assets, Domain Ownership Verification & Integrations
-- ============================================================================

create table public.website_assets (
  site_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  name text not null check (char_length(trim(name)) between 1 and 200),
  primary_domain text not null check (primary_domain = lower(trim(primary_domain))),
  approved_subdomains text[] not null default '{}',
  approved_endpoint_prefixes text[] not null default '{}',
  environment text not null default 'PRODUCTION' check (environment in ('PRODUCTION', 'STAGING', 'DEVELOPMENT')),
  status text not null default 'PENDING_VERIFICATION'
    check (status in ('PENDING_VERIFICATION', 'VERIFIED', 'GRACE_PERIOD', 'EXPIRED', 'REVOKED', 'SUSPENDED')),
  risk_tier text not null default 'MEDIUM' check (risk_tier in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  tags text[] not null default '{}',
  scan_blocked boolean not null default true,
  verification_token_hash text,
  verification_method text check (verification_method in ('DNS_TXT', 'HTTP_CHALLENGE', 'META_TAG')),
  verification_payload jsonb not null default '{}'::jsonb,
  verified_at timestamptz,
  expires_at timestamptz,
  grace_period_ends_at timestamptz,
  verification_attempts integer not null default 0 check (verification_attempts >= 0),
  last_verification_attempt_at timestamptz,
  health jsonb not null default '{"telemetryStatus":"INACTIVE","eventsPerMinute":0}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, site_id),
  -- Global domain ownership uniqueness (replaces DynamoDB DOMAIN#OWNERSHIP lock item)
  unique (primary_domain)
);

create index idx_websites_org_status on public.website_assets (org_id, status, primary_domain);

create trigger trg_websites_updated_at
  before update on public.website_assets
  for each row execute function private.set_updated_at();

create table public.domain_verifications (
  verification_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text not null,
  method text not null check (method in ('DNS_TXT', 'HTTP_CHALLENGE', 'META_TAG')),
  challenge_token_hash text not null,
  outcome text not null check (outcome in ('PENDING', 'VERIFIED', 'FAILED', 'REVOKED')),
  failure_reason text,
  verified_at timestamptz,
  expires_at timestamptz,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  foreign key (org_id, site_id) references public.website_assets(org_id, site_id) on delete cascade
);

create index idx_domain_verifications_site on public.domain_verifications (org_id, site_id, created_at desc);

create table public.integrations (
  integration_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text,
  name text not null check (char_length(trim(name)) between 1 and 200),
  type text not null,
  description text,
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'INACTIVE', 'REVOKED')),
  api_key_prefix text not null,
  api_key_hash text not null unique check (char_length(api_key_hash) = 64),
  last_seen_at timestamptz,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (org_id, site_id) references public.website_assets(org_id, site_id) on delete set null
);

create index idx_integrations_org_created on public.integrations (org_id, created_at desc);
create index idx_integrations_org_site on public.integrations (org_id, site_id) where site_id is not null;

create trigger trg_integrations_updated_at
  before update on public.integrations
  for each row execute function private.set_updated_at();

-- ============================================================================
-- 3. Security Events, Detection Rules, Detections, Incidents & Threat Intel
-- ============================================================================

create table public.security_events (
  event_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text,
  occurred_at timestamptz not null,
  ingested_at timestamptz not null default now(),
  event_type text not null,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  category text not null,
  source_ip inet,
  username text,
  source_system text not null,
  idempotency_key text,
  payload_hash text,
  is_simulated boolean not null default false,
  metadata jsonb not null default '{}'::jsonb,
  trusted_evidence_context jsonb,
  unique (org_id, idempotency_key)
);

create index idx_events_org_time on public.security_events (org_id, occurred_at desc, event_id desc);
create index idx_events_org_type_time on public.security_events (org_id, event_type, occurred_at desc);
create index idx_events_org_ip_time on public.security_events (org_id, source_ip, occurred_at desc) where source_ip is not null;
create index idx_events_org_severity_time on public.security_events (org_id, severity, occurred_at desc);

create table public.detection_rules (
  rule_id text not null,
  org_id text not null references public.organizations(org_id) on delete cascade,
  name text not null,
  description text,
  category text not null,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  threshold integer not null default 1 check (threshold >= 1),
  sliding_window_seconds integer not null default 300 check (sliding_window_seconds >= 1),
  is_enabled boolean not null default true,
  mitre_attack jsonb,
  config jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (org_id, rule_id)
);

create index idx_detection_rules_org_enabled on public.detection_rules (org_id, category, severity) where is_enabled = true;

create trigger trg_detection_rules_updated_at
  before update on public.detection_rules
  for each row execute function private.set_updated_at();

create table public.detections (
  detection_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  rule_id text not null,
  rule_name text not null,
  site_id text,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  confidence numeric(5, 2) not null check (confidence between 0 and 100),
  category text not null,
  title text not null,
  description text,
  detected_at timestamptz not null,
  status text not null default 'ACTIVE' check (status in ('ACTIVE', 'RESOLVED', 'SUPPRESSED')),
  dedup_key text not null,
  related_event_ids text[] not null default '{}',
  evidence jsonb not null default '{}'::jsonb,
  mitre_attack jsonb,
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  unique (org_id, dedup_key)
);

create index idx_detections_org_time on public.detections (org_id, detected_at desc, detection_id desc);
create index idx_detections_org_severity_time on public.detections (org_id, severity, detected_at desc);
create index idx_detections_org_site_time on public.detections (org_id, site_id, detected_at desc) where site_id is not null;

create table public.incidents (
  incident_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text,
  domain text,
  source_ip inet,
  title text not null,
  description text,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  risk_score numeric(5, 2) not null default 0 check (risk_score between 0 and 100),
  status text not null default 'NEW'
    check (status in ('NEW', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE')),
  assigned_to text,
  highest_confidence text,
  attack_types text[] not null default '{}',
  associated_event_ids text[] not null default '{}',
  suggested_responses text[] not null default '{}',
  risk_factors jsonb not null default '{}'::jsonb,
  web_risk_factors jsonb,
  timeline jsonb not null default '[]'::jsonb,
  notes jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, incident_id)
);

create index idx_incidents_org_status_risk on public.incidents (org_id, status, risk_score desc, created_at desc);
create index idx_incidents_org_severity_time on public.incidents (org_id, severity, created_at desc);
create index idx_incidents_org_site on public.incidents (org_id, site_id, created_at desc) where site_id is not null;

create trigger trg_incidents_updated_at
  before update on public.incidents
  for each row execute function private.set_updated_at();

create table public.threat_indicators (
  indicator_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  type text not null check (type in ('IP', 'DOMAIN', 'HASH', 'USER_AGENT')),
  value text not null,
  threat_type text not null,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
  confidence numeric(5, 2) not null check (confidence between 0 and 100),
  source text not null,
  provenance text not null,
  is_flagged boolean not null default true,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  retrieved_at timestamptz not null default now(),
  metadata jsonb not null default '{}'::jsonb,
  unique (org_id, type, value)
);

create index idx_indicators_org_severity on public.threat_indicators (org_id, severity, confidence desc);

-- ============================================================================
-- 4. Vulnerability Scans, Findings, Evidence Metadata & Replay Nonces
-- ============================================================================

create table public.vulnerability_scans (
  scan_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text not null,
  target_domain text not null,
  profile text not null check (profile in ('PASSIVE_BASELINE', 'STANDARD_ACTIVE', 'FULL_AUDIT')),
  status text not null check (status in ('QUEUED', 'RUNNING', 'COMPLETED', 'ABORTED', 'FAILED')),
  current_stage text not null
    check (current_stage in ('DISCOVERY', 'CRAWL', 'PASSIVE_EVALUATION', 'ACTIVE_PROBING', 'REPORT_GENERATION')),
  progress_percent integer not null default 0 check (progress_percent between 0 and 100),
  findings_count integer not null default 0 check (findings_count >= 0),
  started_at timestamptz not null default now(),
  completed_at timestamptz,
  duration_seconds integer check (duration_seconds is null or duration_seconds >= 0),
  error text,
  posture jsonb,
  metrics jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  unique (org_id, scan_id),
  foreign key (org_id, site_id) references public.website_assets(org_id, site_id) on delete cascade
);

create index idx_scans_org_started on public.vulnerability_scans (org_id, started_at desc, scan_id desc);
create index idx_scans_org_site_started on public.vulnerability_scans (org_id, site_id, started_at desc, scan_id desc);
create index idx_scans_org_status_started on public.vulnerability_scans (org_id, status, started_at desc, scan_id desc);

create trigger trg_scans_updated_at
  before update on public.vulnerability_scans
  for each row execute function private.set_updated_at();

create table public.vulnerability_findings (
  finding_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  site_id text not null,
  scan_id text not null,
  rule_id text not null,
  vulnerability_type text not null,
  title text not null,
  description text not null,
  remediation text not null,
  severity text not null check (severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL')),
  confidence text not null check (confidence in ('CONFIRMED', 'HIGH', 'MEDIUM', 'LOW')),
  status text not null default 'OPEN'
    check (status in ('OPEN', 'IN_REMEDIATION', 'RESOLVED', 'FALSE_POSITIVE', 'ACCEPTED_RISK')),
  risk_score numeric(4, 1) not null default 0 check (risk_score between 0 and 10),
  cvss jsonb not null,
  target_url text not null,
  endpoint text,
  curl_reproduction text not null default '',
  request_excerpt text not null default '',
  response_excerpt text not null default '',
  observation_details jsonb not null default '{}'::jsonb,
  sha256_digest text not null check (char_length(sha256_digest) = 64),
  trusted_evidence_context jsonb,
  justification text,
  discovered_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  updated_by text,
  unique (org_id, finding_id),
  foreign key (org_id, site_id) references public.website_assets(org_id, site_id) on delete cascade,
  foreign key (org_id, scan_id) references public.vulnerability_scans(org_id, scan_id) on delete cascade
);

create index idx_findings_org_discovered on public.vulnerability_findings (org_id, discovered_at desc, finding_id desc);
create index idx_findings_org_site_triage on public.vulnerability_findings (org_id, site_id, severity, status, finding_id);
create index idx_findings_org_scan on public.vulnerability_findings (org_id, scan_id, finding_id);

create trigger trg_findings_updated_at
  before update on public.vulnerability_findings
  for each row execute function private.set_updated_at();

create table public.evidence_metadata (
  evidence_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  finding_id text,
  bucket_id text not null default 'veltrix-evidence',
  object_path text not null unique,
  content_type text not null,
  byte_size bigint not null check (byte_size > 0 and byte_size <= 10485760),
  sha256_digest text not null check (char_length(sha256_digest) = 64),
  retention_until timestamptz,
  created_by text,
  created_at timestamptz not null default now(),
  foreign key (org_id, finding_id) references public.vulnerability_findings(org_id, finding_id) on delete set null
);

create index idx_evidence_metadata_org on public.evidence_metadata (org_id, created_at desc);

create table public.evidence_replay_nonces (
  nonce text primary key,
  org_id text not null,
  event_id text not null,
  site_id text not null default '',
  timestamp_epoch bigint not null,
  expires_at_epoch bigint not null,
  consumed_at timestamptz not null default now()
);

create index idx_replay_nonces_expiry on public.evidence_replay_nonces (expires_at_epoch);

-- ============================================================================
-- 5. Defensive Response Executions & Append-Only Cryptographic Audit Ledger
-- ============================================================================

create table public.response_executions (
  execution_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  incident_id text not null,
  action_type text not null,
  target text not null,
  parameters jsonb not null default '{}'::jsonb,
  status text not null check (status in ('PENDING_APPROVAL', 'APPROVED', 'EXECUTED', 'FAILED', 'ROLLED_BACK', 'REJECTED')),
  requested_by text not null,
  approved_by text,
  is_simulated boolean not null default true,
  rollback_capable boolean not null default true,
  result jsonb,
  executed_at timestamptz,
  rolled_back_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (org_id, incident_id) references public.incidents(org_id, incident_id) on delete cascade
);

create index idx_responses_org_created on public.response_executions (org_id, created_at desc);
create index idx_responses_org_incident on public.response_executions (org_id, incident_id, created_at desc);

create trigger trg_responses_updated_at
  before update on public.response_executions
  for each row execute function private.set_updated_at();

create table public.audit_logs (
  log_id text primary key,
  org_id text not null references public.organizations(org_id) on delete cascade,
  occurred_at timestamptz not null default now(),
  action text not null,
  actor jsonb not null,
  details jsonb not null default '{}'::jsonb,
  prev_hash text not null check (char_length(prev_hash) = 64),
  current_hash text not null check (char_length(current_hash) = 64),
  external_anchor_ref text
);

create index idx_audit_logs_org_time on public.audit_logs (org_id, occurred_at desc, log_id desc);

create trigger trg_audit_logs_immutable
  before update or delete on public.audit_logs
  for each row execute function private.prevent_audit_mutation();

create table public.audit_state (
  org_id text primary key references public.organizations(org_id) on delete cascade,
  last_verified_hash text not null check (char_length(last_verified_hash) = 64),
  updated_at timestamptz not null default now()
);

-- ============================================================================
-- 6. Durable Background Job Queue & Transactional Outbox
-- ============================================================================

create table public.background_jobs (
  job_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  job_type text not null check (job_type in ('EVENT_DETECTION', 'VULN_SCAN', 'EVIDENCE_ARCHIVE', 'NOTIFICATION')),
  payload jsonb not null,
  idempotency_key text,
  status text not null default 'QUEUED'
    check (status in ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED', 'DEAD_LETTER')),
  attempts integer not null default 0 check (attempts >= 0),
  max_attempts integer not null default 5 check (max_attempts between 1 and 20),
  available_at timestamptz not null default now(),
  visibility_timeout_at timestamptz,
  worker_id text,
  last_error text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (org_id, idempotency_key)
);

create index idx_bg_jobs_claimable
  on public.background_jobs (available_at, created_at)
  where status in ('QUEUED', 'RUNNING');
create index idx_bg_jobs_org_status on public.background_jobs (org_id, status, created_at desc);

create trigger trg_bg_jobs_updated_at
  before update on public.background_jobs
  for each row execute function private.set_updated_at();

create table public.outbox_events (
  outbox_id uuid primary key default gen_random_uuid(),
  org_id text not null references public.organizations(org_id) on delete cascade,
  topic text not null,
  payload jsonb not null,
  published_at timestamptz,
  created_at timestamptz not null default now()
);

create index idx_outbox_unpublished on public.outbox_events (created_at) where published_at is null;
