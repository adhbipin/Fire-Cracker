---
id: code-security-review
name: White-Box Code Security Review
category: whitebox
description: Defensive SAST/SCA triage guide for local source repositories, secret hygiene, and safe coding fixes.
triggers:
  - whitebox
  - source-review
  - secret-exposure
  - dependency-security
  - cryptography
checklist_ids:
  - F.02
  - F.04
  - F.06
  - O.02
  - O.03
  - O.08
  - T.01
  - T.02
  - T.03
  - W.01
  - W.02
  - W.03
  - W.04
  - W.05
  - W.06
  - W.07
  - W.08
  - W.09
  - W.11
  - W.12
---

## Review Priorities
1. **Secrets & Environment Files**: Rotate any real key committed to source or `.env`, enforce `.gitignore`, and move runtime values to a secrets manager.
2. **Auth & Validation Coverage**: Verify every mutating handler runs authentication/authorization middleware and validates input with strict schemas (Zod/Pydantic/Joi).
3. **Database & Execution Safety**: Replace dynamic SQL concatenation with parameterized queries, avoid `eval`/`exec`/`shell=True`, and sanitize HTML sinks.
4. **Dependencies**: Commit lockfiles, run `npm audit --omit=dev` (plus `pip-audit`/`Trivy`/`Semgrep` when available), and enable automated dependency updates.
5. **Crypto Hygiene**: Use Argon2/bcrypt/scrypt for passwords, SHA-256+/AES-GCM/ChaCha20 for data protection, and CSPRNGs (`secrets`/`crypto.randomBytes`) for tokens.
