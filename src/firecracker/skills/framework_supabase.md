---
id: framework-supabase
name: Supabase Security & RLS Review
category: framework
description: Defensive checklist for Supabase apps covering Row-Level Security (RLS), anon vs service_role keys, storage policies, and auth redirects.
triggers:
  - supabase
  - supabase.co
  - gotrue
  - postgrest
checklist_ids:
  - B.05
  - B.09
  - E.02
  - E.06
  - F.02
  - S.01
  - S.07
---

## Defensive Checklist
- Confirm `service_role` keys **never** appear in frontend code, JS bundles, or `VITE_*`/`NEXT_PUBLIC_*` variables — only the public `anon`/publishable key belongs in browsers.
- Verify **Row-Level Security (RLS)** is enabled on every table exposed through PostgREST (`ALTER TABLE ... ENABLE ROW LEVEL SECURITY`), with explicit `SELECT`/`INSERT`/`UPDATE`/`DELETE` policies scoped to `auth.uid()`.
- Audit Supabase **Storage** bucket policies so private files are not publicly readable or writable without ownership checks.
- Restrict Auth **Site URL** and **Redirect URLs** to exact trusted domains (no broad wildcards).
- Review any `SECURITY DEFINER` RPC functions to verify explicit `search_path` and caller authorization checks.
