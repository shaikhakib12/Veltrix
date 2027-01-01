#!/usr/bin/env node
/**
 * VELTRIX — Static Security Audit for Supabase SQL Migrations
 * Verifies RLS enablement, forbidden auth patterns, SECURITY DEFINER hygiene,
 * and append-only audit ledger protection without requiring a live Postgres server.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const migrationsDir = resolve('supabase/migrations');
const files = readdirSync(migrationsDir)
  .filter((f) => f.endsWith('.sql'))
  .sort();

if (files.length === 0) {
  console.error('ERROR: No SQL migration files found in supabase/migrations');
  process.exit(1);
}

const combined = files.map((f) => readFileSync(join(migrationsDir, f), 'utf8')).join('\n\n');
const errors = [];

// 1. Every `public.<table>` created must have `enable row level security`
const tableRegex = /create\s+table\s+(?:if\s+not\s+exists\s+)?public\.([a-z0-9_]+)/gi;
const tables = [];
let match;
while ((match = tableRegex.exec(combined)) !== null) {
  tables.push(match[1].toLowerCase());
}

for (const table of tables) {
  const rlsPattern = new RegExp(`alter\\s+table\\s+public\\.${table}\\s+enable\\s+row\\s+level\\s+security`, 'i');
  if (!rlsPattern.test(combined)) {
    errors.push(`Missing ENABLE ROW LEVEL SECURITY for public.${table}`);
  }
}

// 2. Forbid deprecated auth.role() and untrusted user_metadata in RLS policies
const strippedComments = combined.replace(/--.*$/gm, '');
if (/\bauth\.role\s*\(/i.test(strippedComments)) {
  errors.push('Forbidden auth.role() call detected in SQL migrations.');
}
if (/user_metadata/i.test(strippedComments)) {
  errors.push('Forbidden user_metadata reference detected in SQL migrations (never trust for authorization).');
}

// 3. Require audit_logs immutability trigger
if (!/create\s+trigger\s+trg_audit_logs_immutable/i.test(combined)) {
  errors.push('Missing trg_audit_logs_immutable trigger on public.audit_logs.');
}

// 4. Every SECURITY DEFINER function must be in `private` schema and set `search_path = ''`
const secDefRegex = /create\s+(?:or\s+replace\s+)?function\s+([a-z0-9_.]+)\s*\([^)]*\)[\s\S]*?\$\$/gi;
while ((match = secDefRegex.exec(combined)) !== null) {
  const fnName = match[1];
  const header = match[0];
  if (/security\s+definer/i.test(header)) {
    if (!fnName.toLowerCase().startsWith('private.')) {
      errors.push(`SECURITY DEFINER function '${fnName}' must live in 'private' schema.`);
    }
    if (!/set\s+search_path\s*=\s*''/i.test(header)) {
      errors.push(`SECURITY DEFINER function '${fnName}' must declare SET search_path = ''.`);
    }
  }
}

if (errors.length > 0) {
  console.error('Supabase migration static security audit FAILED:');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`Supabase migration static security audit PASSED (${files.length} migrations, ${tables.length} public tables verified with RLS).`);
