-- ============================================================================
-- VELTRIX — Migration 004: Align vulnerability_findings.risk_score to 0-100
-- ScoringEngine.calculateFindingRisk() returns normalized scores in [0, 100],
-- matching cvss.score * 10 * severityMult * confidenceMult.
-- ============================================================================

alter table public.vulnerability_findings
  drop constraint if exists vulnerability_findings_risk_score_check;

alter table public.vulnerability_findings
  alter column risk_score type numeric(5, 1);

alter table public.vulnerability_findings
  add constraint vulnerability_findings_risk_score_check
  check (risk_score between 0 and 100);
