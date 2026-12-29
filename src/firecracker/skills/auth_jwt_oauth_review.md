---
id: auth-jwt-oauth-review
name: Auth, JWT & OAuth Hygiene Review
category: auth
description: Defensive checks for JWT claims/algorithms, OAuth state and redirect URIs, session expiration, and MFA/recovery flows.
triggers:
  - oauth
  - jwt
  - oauth-jwt
  - /login
  - /signup
  - /auth
  - authorize
checklist_ids:
  - A.01
  - A.07
  - A.12
  - A.13
  - D.05
  - D.09
  - R.01
  - R.02
  - R.03
  - R.05
  - R.06
  - R.07
---

## Defensive Guidance
- Reject unsigned JWTs (`alg: none`), pin allowed signing algorithms explicitly server-side, and validate `exp`, `nbf`, `iss`, and `aud` on every request.
- Store short-lived access tokens safely and rotate/revoke refresh tokens on logout and password changes.
- Enforce unpredictable per-session `state` and PKCE on OAuth/OIDC authorization flows, and match `redirect_uri` against an exact allowlist.
- Protect login, password reset, and OTP endpoints with rate limiting, generic error responses, and single-use expiring tokens.
