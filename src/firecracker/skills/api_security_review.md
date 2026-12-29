---
id: api-security-review
name: API Security Review (OWASP API Top 10)
category: api
description: Defensive review playbook for REST, GraphQL, and JSON APIs covering CORS, caching, BOLA/BFLA handoff, and error hygiene.
triggers:
  - /api/
  - application/json
  - graphql
  - cors
  - rest/v1
checklist_ids:
  - E.01
  - E.02
  - E.03
  - E.06
  - E.07
  - E.08
  - E.10
  - E.11
  - E.12
  - E.13
---

## Passive Checks
- Verify JSON/API responses set `Cache-Control: no-store, private` when returning user-specific or sensitive data.
- Confirm CORS does not pair wildcard `*` or arbitrary `Origin` reflection with `Access-Control-Allow-Credentials: true`.
- Check that API errors return generic JSON messages without stack traces, SQL errors, or internal paths.
- Inspect `OPTIONS` `Allow` headers to verify unneeded HTTP methods (`TRACE`, `PUT`, `DELETE`) are not exposed.

## Manual Review Checklist
- Confirm every non-public API endpoint enforces server-side authentication and object-level ownership checks (BOLA/IDOR) plus role/function-level authorization (BFLA).
- Confirm request schemas reject unexpected writable fields (mass assignment protection).
- Confirm rate limits and pagination caps exist on expensive or sensitive API routes.
