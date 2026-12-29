---
id: web-app-review
name: Web App Passive & Browser Review
category: web
description: Passive HTTP header, cookie, redirect, CORS, and SPA/DOM security review plus structured manual Burp Suite handoff.
triggers:
  - text/html
  - security-headers
  - clickjacking
  - csrf
checklist_ids:
  - D.01
  - D.02
  - D.03
  - D.04
  - H.01
  - H.08
  - I.01
  - I.03
  - I.04
  - I.05
  - I.06
  - N.01
  - N.02
  - N.03
  - N.05
---

## Passive Review Focus
- Verify strict security headers on HTML responses: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options` / CSP `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, and `COOP`.
- Check session cookies carry `HttpOnly`, `Secure` (HTTPS), and `SameSite=Lax` or `Strict`.
- Inspect `localStorage` and `sessionStorage` key names only (avoid storing token values) and review whether sensitive auth state belongs in `HttpOnly` cookies.
- Confirm external `<script>` tags use Subresource Integrity (`integrity`) where static assets are served from third-party CDNs.

## Manual Verification in Burp Suite
- Use two test accounts to review horizontal/vertical access control on state-changing routes.
- Confirm POST forms enforce anti-CSRF tokens or strict `Origin`/`SameSite` policies.
- Verify output encoding on any reflected query parameters observed passively.
