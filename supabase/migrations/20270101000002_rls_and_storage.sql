-- ============================================================================
-- VELTRIX — Migration 002: Row Level Security, Storage Policies & Queue RPCs
-- Security rules enforced:
-- - RLS enabled on EVERY table in public schema.
-- - Zero reliance on user-editable user_metadata.
-- - Uses TO authenticated (never deprecated auth.role()).
-- - Uses (select auth.uid()) and private schema helpers for RLS performance.
-- - UPDATE policies always specify BOTH USING and WITH CHECK.
-- - SECURITY DEFINER helpers live ONLY in non-exposed private schema.
-- ============================================================================

-- ============================================================================
-- 1. Private Authorization Helper Functions (non-exposed schema)
-- ============================================================================

create or replace function private.is_super_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.organization_memberships m
    where m.user_id = (select auth.uid())
      and m.role = 'SUPER_ADMIN'
      and m.status = 'ACTIVE'
  );
$$;

create or replace function private.is_org_member(target_org_id text)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select private.is_super_admin()) or exists (
    select 1
    from public.organization_memberships m
    where m.org_id = target_org_id
      and m.user_id = (select auth.uid())
      and m.status = 'ACTIVE'
  );
$$;

create or replace function private.has_org_role(target_org_id text, allowed_roles text[])
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (select private.is_super_admin()) or exists (
    select 1
    from public.organization_memberships m
    where m.org_id = target_org_id
      and m.user_id = (select auth.uid())
      and m.status = 'ACTIVE'
      and m.role = any(allowed_roles)
  );
$$;

revoke execute on function private.is_super_admin() from public, anon;
revoke execute on function private.is_org_member(text) from public, anon;
revoke execute on function private.has_org_role(text, text[]) from public, anon;
grant usage on schema private to authenticated, service_role;
grant execute on function private.is_super_admin() to authenticated, service_role;
grant execute on function private.is_org_member(text) to authenticated, service_role;
grant execute on function private.has_org_role(text, text[]) to authenticated, service_role;

-- ============================================================================
-- 2. Least-Privilege Schema Grants (revoke anon from all protected tables)
-- ============================================================================

revoke all on all tables in schema public from public, anon;

grant select on
  public.organizations,
  public.user_profiles,
  public.organization_memberships,
  public.organization_settings,
  public.notification_settings,
  public.website_assets,
  public.domain_verifications,
  public.integrations,
  public.security_events,
  public.detection_rules,
  public.detections,
  public.incidents,
  public.threat_indicators,
  public.vulnerability_scans,
  public.vulnerability_findings,
  public.evidence_metadata,
  public.response_executions,
  public.audit_logs,
  public.audit_state,
  public.background_jobs
to authenticated;

grant insert, update on
  public.user_profiles,
  public.organization_settings,
  public.notification_settings,
  public.website_assets,
  public.domain_verifications,
  public.integrations,
  public.detection_rules,
  public.incidents,
  public.threat_indicators,
  public.vulnerability_scans,
  public.vulnerability_findings,
  public.response_executions
to authenticated;

grant delete on
  public.website_assets,
  public.integrations,
  public.notification_settings,
  public.threat_indicators
to authenticated;

-- Sensitive backend-only tables: NO authenticated writes, NO anon access
revoke all on public.evidence_replay_nonces from public, anon, authenticated;
revoke all on public.outbox_events from public, anon, authenticated;
revoke insert, update, delete on public.audit_logs from public, anon, authenticated;
revoke insert, update, delete on public.audit_state from public, anon, authenticated;

-- ============================================================================
-- 3. Enable RLS on EVERY Table in public
-- ============================================================================

alter table public.organizations enable row level security;
alter table public.user_profiles enable row level security;
alter table public.organization_memberships enable row level security;
alter table public.organization_settings enable row level security;
alter table public.notification_settings enable row level security;
alter table public.website_assets enable row level security;
alter table public.domain_verifications enable row level security;
alter table public.integrations enable row level security;
alter table public.security_events enable row level security;
alter table public.detection_rules enable row level security;
alter table public.detections enable row level security;
alter table public.incidents enable row level security;
alter table public.threat_indicators enable row level security;
alter table public.vulnerability_scans enable row level security;
alter table public.vulnerability_findings enable row level security;
alter table public.evidence_metadata enable row level security;
alter table public.evidence_replay_nonces enable row level security;
alter table public.response_executions enable row level security;
alter table public.audit_logs enable row level security;
alter table public.audit_state enable row level security;
alter table public.background_jobs enable row level security;
alter table public.outbox_events enable row level security;

-- ============================================================================
-- 4. Multi-Tenant RBAC RLS Policies (TO authenticated)
-- ============================================================================

-- Organizations
create policy orgs_select on public.organizations
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- User profiles (self only)
create policy profiles_select_self on public.user_profiles
  for select to authenticated
  using ((select auth.uid()) = user_id or (select private.is_super_admin()));

create policy profiles_insert_self on public.user_profiles
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

create policy profiles_update_self on public.user_profiles
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Organization memberships (read own org; no direct client self-escalation)
create policy memberships_select on public.organization_memberships
  for select to authenticated
  using ((select auth.uid()) = user_id or (select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Organization settings
create policy org_settings_select on public.organization_settings
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy org_settings_update_admin on public.organization_settings
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Notification settings
create policy notif_select on public.notification_settings
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy notif_manage_admin on public.notification_settings
  for all to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Website assets
create policy websites_select on public.website_assets
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy websites_insert_admin on public.website_assets
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy websites_update_admin on public.website_assets
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy websites_delete_admin on public.website_assets
  for delete to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Domain verifications
create policy domain_verifications_select on public.domain_verifications
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy domain_verifications_insert_admin on public.domain_verifications
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Integrations
create policy integrations_select on public.integrations
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy integrations_insert_admin on public.integrations
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy integrations_update_admin on public.integrations
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy integrations_delete_admin on public.integrations
  for delete to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Security events (read-only for authenticated users; ingested via backend API)
create policy events_select on public.security_events
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- Detection rules
create policy rules_select on public.detection_rules
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy rules_update_analyst on public.detection_rules
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

-- Detections
create policy detections_select on public.detections
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- Incidents
create policy incidents_select on public.incidents
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy incidents_update_analyst on public.incidents
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

-- Threat indicators
create policy indicators_select on public.threat_indicators
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy indicators_insert_analyst on public.threat_indicators
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

create policy indicators_update_analyst on public.threat_indicators
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

create policy indicators_delete_admin on public.threat_indicators
  for delete to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Vulnerability scans
create policy scans_select on public.vulnerability_scans
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy scans_insert_analyst on public.vulnerability_scans
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

create policy scans_update_analyst on public.vulnerability_scans
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

-- Vulnerability findings
create policy findings_select on public.vulnerability_findings
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy findings_update_analyst on public.vulnerability_findings
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN', 'SECURITY_ANALYST'])));

-- Evidence metadata (read-only for org members; written by backend)
create policy evidence_metadata_select on public.evidence_metadata
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- Response executions (approvals/rollbacks restricted to ORG_ADMIN)
create policy responses_select on public.response_executions
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy responses_update_admin on public.response_executions
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- Audit logs & state (strictly read-only to org members; immutable trigger enforced)
create policy audit_logs_select on public.audit_logs
  for select to authenticated
  using ((select private.is_org_member(org_id)));

create policy audit_state_select on public.audit_state
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- Background jobs (read-only status visibility for org members)
create policy bg_jobs_select on public.background_jobs
  for select to authenticated
  using ((select private.is_org_member(org_id)));

-- ============================================================================
-- 5. Private Evidence Storage Bucket & Tenant-Aware Object Policies
-- Path format: <org_id>/<scan_id>/<finding_id>/<filename>
-- Note: Supabase Storage does NOT provide AWS S3 Object Lock WORM guarantees
-- against privileged service_role keys. See docs/supabase-migration-guide.md.
-- ============================================================================

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'veltrix-evidence',
  'veltrix-evidence',
  false,
  10485760,
  array['application/json', 'text/plain', 'text/html', 'application/octet-stream']
)
on conflict (id) do nothing;

create policy evidence_objects_select_org on storage.objects
  for select to authenticated
  using (
    bucket_id = 'veltrix-evidence'
    and (select private.is_org_member((storage.foldername(name))[1]))
  );

-- Backend (service_role) performs evidence uploads; no UPDATE/DELETE policies
-- for authenticated clients to prevent tampering or deletion of evidence artifacts.

-- ============================================================================
-- 6. Durable Background Queue Functions (FOR UPDATE SKIP LOCKED, service_role only)
-- ============================================================================

create or replace function private.claim_background_job(
  p_worker_id text,
  p_job_types text[] default null,
  p_visibility_timeout_seconds integer default 300
)
returns setof public.background_jobs
language sql
security definer
set search_path = ''
as $$
  with next_job as (
    select job_id
    from public.background_jobs
    where (
      (status = 'QUEUED' and available_at <= now())
      or (status = 'RUNNING' and visibility_timeout_at is not null and visibility_timeout_at <= now())
    )
    and attempts < max_attempts
    and (p_job_types is null or job_type = any(p_job_types))
    order by available_at asc, created_at asc
    limit 1
    for update skip locked
  )
  update public.background_jobs j
  set
    status = 'RUNNING',
    attempts = j.attempts + 1,
    worker_id = p_worker_id,
    visibility_timeout_at = now() + make_interval(secs => greatest(30, p_visibility_timeout_seconds)),
    updated_at = now()
  from next_job
  where j.job_id = next_job.job_id
  returning j.*;
$$;

create or replace function private.complete_background_job(
  p_job_id uuid,
  p_worker_id text
)
returns boolean
language sql
security definer
set search_path = ''
as $$
  update public.background_jobs
  set
    status = 'COMPLETED',
    visibility_timeout_at = null,
    updated_at = now()
  where job_id = p_job_id
    and worker_id = p_worker_id
    and status = 'RUNNING'
  returning true;
$$;

create or replace function private.fail_background_job(
  p_job_id uuid,
  p_worker_id text,
  p_error text,
  p_backoff_seconds integer default 30
)
returns text
language sql
security definer
set search_path = ''
as $$
  update public.background_jobs
  set
    status = case when attempts >= max_attempts then 'DEAD_LETTER' else 'QUEUED' end,
    available_at = case
      when attempts >= max_attempts then available_at
      else now() + make_interval(secs => least(3600, greatest(5, p_backoff_seconds * power(2, greatest(0, attempts - 1))::integer)))
    end,
    visibility_timeout_at = null,
    last_error = left(coalesce(p_error, 'Unknown worker failure'), 2000),
    updated_at = now()
  where job_id = p_job_id
    and worker_id = p_worker_id
    and status = 'RUNNING'
  returning status;
$$;

revoke execute on function private.claim_background_job(text, text[], integer) from public, anon, authenticated;
revoke execute on function private.complete_background_job(uuid, text) from public, anon, authenticated;
revoke execute on function private.fail_background_job(uuid, text, text, integer) from public, anon, authenticated;
grant execute on function private.claim_background_job(text, text[], integer) to service_role;
grant execute on function private.complete_background_job(uuid, text) to service_role;
grant execute on function private.fail_background_job(uuid, text, text, integer) to service_role;
