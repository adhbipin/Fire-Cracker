---
id: fix-and-retest
name: Root-Cause Fix & Retest Workflow
category: remediation
description: Structured guide to turn findings into clean, minimal fixes and verify resolution with a follow-up Fire Cracker scan.
triggers:
  - always
checklist_ids:
  - I
  - H
  - M
  - N
  - O
  - W
---

## Fix & Retest Loop
1. Triage `Critical`/`High`/`Medium` findings first, then batch low-risk hardening (security headers, cookie flags, source maps, SRI).
2. Fix the **root cause** in shared middleware, framework config (e.g., `vercel.json` / reverse proxy), or helper libraries rather than patching individual routes ad hoc.
3. Add an automated regression test or config check so the issue cannot silently return.
4. Re-run `./firecracker scan` (and `--source-dir` if white-box) after deployment, compare findings against the prior run, and update item statuses + notes in the Checklist Matrix tracker.
