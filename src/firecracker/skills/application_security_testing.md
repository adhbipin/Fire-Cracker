---
id: application-security-testing
name: Application Security Testing
category: methodology
description: Scoped end-to-end passive and white-box assessment workflow, risk prioritization, and consolidated remediation planning.
triggers:
  - always
checklist_ids:
  - A
  - B
  - C
  - D
  - E
  - I
  - M
  - N
---

## Defensive Workflow
1. Confirm explicit scope, written authorization reference, and testing window before collecting traffic.
2. Map reachable pages, API endpoints, forms, auth boundaries, and third-party dependencies passively.
3. Combine passive HTTP/DOM/TLS evidence with optional local white-box source review (`--source-dir`).
4. Group findings by root cause rather than reporting isolated header symptoms repeatedly.
5. Prioritize fixes by exposure, data sensitivity, and ease of exploitation, then schedule a retest pass.

## Planner Guidance
- Prefer visiting unvisited in-scope navigation routes (about, docs, pricing, login, signup, settings, API status).
- Flag pages that handle authentication, user profiles, file uploads, admin views, or payments for manual Burp Suite review.
- Keep all exploration strictly read-only and non-destructive.
