---
id: ci-and-container-hygiene
name: CI/CD, Container & IaC Hygiene
category: cloud
description: Hardening guide for Dockerfiles, docker-compose, GitHub Actions workflows, and Terraform infrastructure configs.
triggers:
  - dockerfile
  - docker-compose
  - github/workflows
  - terraform
  - .tf
checklist_ids:
  - S.01
  - S.02
  - S.03
  - S.04
  - S.05
  - S.06
  - S.12
---

## Hardening Guide
- **Containers**: Run as a non-root `USER`, pin immutable image tags/digests instead of `:latest`, avoid `privileged: true` and `network_mode: host`, and scan images with Trivy.
- **CI/CD**: Pin third-party GitHub Actions to full commit SHAs, minimize `GITHUB_TOKEN` permissions (`permissions: read-all`), and audit any `pull_request_target` workflow before running untrusted code.
- **IaC / Cloud**: Replace `0.0.0.0/0` ingress rules and wildcard IAM actions (`*`) with least-privilege scopes, and block public-read ACLs on private storage buckets.
