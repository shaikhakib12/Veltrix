-- ============================================================================
-- VELTRIX — Local Development Seed ONLY
-- Do NOT execute against production databases.
-- Simulated records are explicitly separated via organization slug and flags.
-- ============================================================================

insert into public.organizations (org_id, name, slug, status)
values
  ('org-enterprise-01', 'CyberDefend Demo Enterprise', 'cyberdefend-demo', 'ACTIVE')
on conflict (org_id) do nothing;

insert into public.organization_settings (org_id, event_retention_days, audit_retention_days, max_concurrent_scans, default_scan_rate_limit_rps)
values
  ('org-enterprise-01', 90, 365, 3, 5)
on conflict (org_id) do nothing;
