---
id: framework-react-nextjs-vercel
name: React / Vite / Next.js on Vercel Hardening
category: framework
description: Defensive configuration checklist for React/Vite/Next.js applications deployed on Vercel.
triggers:
  - vercel.app
  - react
  - next.js
  - modulepreload
  - x-vercel-id
  - vite
checklist_ids:
  - I.01
  - I.02
  - I.03
  - I.04
  - I.05
  - I.06
  - Q.10
  - S.11
---

## Hardening Recommendations
- Add response headers in `vercel.json` (or `next.config.js` `headers()`):
  - `Content-Security-Policy` without `'unsafe-eval'` (use nonces/hashes instead of `'unsafe-inline'` where feasible).
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`)
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Cross-Origin-Opener-Policy: same-origin`
- Disable public JavaScript source maps in production builds unless gated behind error-tracking upload only.
- Audit all `VITE_*` / `NEXT_PUBLIC_*` environment variables to ensure no private API keys or service-role tokens are bundled into client assets.
- Review any `dangerouslySetInnerHTML` usage for strict HTML sanitization or replace with safe text rendering.
