---
id: owasp-top-10-triage
name: OWASP Top 10 Structured Triage
category: methodology
description: Maps passive, TLS, and white-box observations to OWASP Top 10 risk buckets for consistent prioritization.
triggers:
  - security-headers
  - error-handling
  - session-management
  - sensitive-data-exposure
  - transport-security
checklist_ids:
  - A
  - B
  - C
  - D
  - H
  - I
  - M
  - O
  - U
---

## Mapping Guide
- **A01 Broken Access Control**: Manual verification of RBAC, BOLA/IDOR, CORS misconfigurations, directory listings, and exposed admin paths.
- **A02 Cryptographic Failures**: Direct TLS inspection (`H.01`–`H.06`), HSTS, cookie `Secure` flag, password hashing/weak crypto static checks (`T.01`–`T.05`).
- **A03 Injection**: Passive reflection hints + white-box review of parameterized queries and output encoding (`W.03`, `W.05`, `C.02`).
- **A05 Security Misconfiguration**: Missing headers (`I.01`–`I.07`), verbose errors, default 404 banners, source maps, permissive `OPTIONS`.
- **A06 Vulnerable & Outdated Components**: Runtime JS library hints, lockfile presence, and local `npm audit`.
- **A07 Identification & Authentication Failures**: Cookie attributes, JWT claims hygiene, OAuth `state`/`redirect_uri`, and manual auth flow tests.
- **A09 Security Logging & Monitoring Failures**: White-box review of structured logging and audit trail coverage (`U.01`–`U.10`).
