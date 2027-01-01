-- ============================================================================
-- VELTRIX — RLS & Security Policy Verification Script (Local Postgres / Supabase)
-- Run against a local Supabase database after `supabase db reset`:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/rls_verification.sql
-- ============================================================================

begin;

-- Setup two isolated tenant orgs and synthetic auth users
insert into auth.users (id, email)
values
  ('00000000-0000-0000-0000-0000000000a1', 'admin-a@test.local'),
  ('00000000-0000-0000-0000-0000000000a2', 'viewer-a@test.local'),
  ('00000000-0000-0000-0000-0000000000b1', 'admin-b@test.local')
on conflict (id) do nothing;

insert into public.organizations (org_id, name, slug)
values
  ('org-rls-a', 'Tenant A', 'tenant-a-rls'),
  ('org-rls-b', 'Tenant B', 'tenant-b-rls')
on conflict (org_id) do nothing;

insert into public.organization_memberships (org_id, user_id, role, status)
values
  ('org-rls-a', '00000000-0000-0000-0000-0000000000a1', 'ORG_ADMIN', 'ACTIVE'),
  ('org-rls-a', '00000000-0000-0000-0000-0000000000a2', 'READ_ONLY_VIEWER', 'ACTIVE'),
  ('org-rls-b', '00000000-0000-0000-0000-0000000000b1', 'ORG_ADMIN', 'ACTIVE')
on conflict (org_id, user_id) do nothing;

insert into public.website_assets (site_id, org_id, name, primary_domain)
values
  ('site-rls-a', 'org-rls-a', 'Site A', 'a.rls-test.example'),
  ('site-rls-b', 'org-rls-b', 'Site B', 'b.rls-test.example')
on conflict (site_id) do nothing;

insert into public.audit_logs (log_id, org_id, action, actor, details, prev_hash, current_hash)
values
  ('log-rls-a-1', 'org-rls-a', 'TEST_EVENT', '{"userId":"a1"}'::jsonb, '{}'::jsonb, repeat('0', 64), repeat('a', 64))
on conflict (log_id) do nothing;

-- 1. Verify anonymous role cannot read protected tables
set local role anon;
do $$
begin
  perform count(*) from public.website_assets;
  raise exception 'SECURITY FAILURE: anon could query public.website_assets';
exception when insufficient_privilege then
  null;
end $$;
reset role;

-- 2. Verify Tenant A admin sees ONLY Tenant A assets
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-0000000000a1","role":"authenticated"}';
do $$
declare
  v_count integer;
begin
  select count(*) into v_count from public.website_assets;
  if v_count <> 1 then
    raise exception 'TENANT ISOLATION FAILURE: expected 1 asset for Tenant A, got %', v_count;
  end if;
end $$;
reset role;

-- 3. Verify READ_ONLY_VIEWER cannot insert website assets
set local role authenticated;
set local request.jwt.claims = '{"sub":"00000000-0000-0000-0000-0000000000a2","role":"authenticated"}';
do $$
begin
  insert into public.website_assets (site_id, org_id, name, primary_domain)
  values ('site-forbidden', 'org-rls-a', 'Forbidden', 'forbidden.rls-test.example');
  raise exception 'RBAC FAILURE: READ_ONLY_VIEWER inserted website asset';
exception when insufficient_privilege or check_violation then
  null;
end $$;
reset role;

-- 4. Verify audit_logs is immutable even for privileged writes
do $$
begin
  update public.audit_logs set action = 'TAMPERED' where log_id = 'log-rls-a-1';
  raise exception 'AUDIT INTEGRITY FAILURE: audit_logs UPDATE succeeded';
exception when others then
  if sqlerrm not like '%AUDIT_LOG_IMMUTABLE%' then
    raise;
  end if;
end $$;

rollback;
