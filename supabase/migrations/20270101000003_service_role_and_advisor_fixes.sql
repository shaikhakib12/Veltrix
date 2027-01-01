-- ============================================================================
-- VELTRIX — Migration 003: Explicit service_role Grants & Advisor Fixes
-- Fixes:
-- 1. Live PostgREST 42501 on service_role after revoking PUBLIC grants in 002.
-- 2. Splits notif_manage_admin FOR ALL policy into INSERT/UPDATE/DELETE to
--    eliminate multiple_permissive_policies warning on SELECT.
-- 3. Adds covering indexes for the 4 foreign keys flagged by Supabase advisor.
-- ============================================================================

-- 1. Explicit backend-only service_role grants (anon remains revoked; authenticated stays least-privilege)
grant usage on schema public to service_role;
grant all on all tables in schema public to service_role;
grant usage, select on all sequences in schema public to service_role;
alter default privileges in schema public grant all on tables to service_role;
alter default privileges in schema public grant usage, select on sequences to service_role;

-- 2. Resolve multiple_permissive_policies warning on public.notification_settings
drop policy if exists notif_manage_admin on public.notification_settings;

create policy notif_insert_admin on public.notification_settings
  for insert to authenticated
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy notif_update_admin on public.notification_settings
  for update to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])))
  with check ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

create policy notif_delete_admin on public.notification_settings
  for delete to authenticated
  using ((select private.has_org_role(org_id, array['ORG_ADMIN'])));

-- 3. Covering indexes for foreign keys flagged by Supabase performance advisor
create index if not exists idx_domain_verifications_created_by
  on public.domain_verifications (created_by) where created_by is not null;
create index if not exists idx_evidence_metadata_org_finding
  on public.evidence_metadata (org_id, finding_id) where finding_id is not null;
create index if not exists idx_org_settings_updated_by
  on public.organization_settings (updated_by) where updated_by is not null;
create index if not exists idx_outbox_events_org_id
  on public.outbox_events (org_id);
