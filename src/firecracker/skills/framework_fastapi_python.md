---
id: framework-fastapi-python
name: Python / FastAPI / Django / Flask Hardening
category: framework
description: Defensive review guide for Python web backends covering Pydantic/schema validation, CORS, subprocess safety, YAML loading, and debug settings.
triggers:
  - fastapi
  - uvicorn
  - django
  - flask
  - .py
  - pyproject.toml
  - python
checklist_ids:
  - C.04
  - E.04
  - E.10
  - W.03
  - W.05
  - W.06
  - W.11
---

## Defensive Review Guide
- Validate request bodies, query params, and path params with Pydantic models (`extra="forbid"` where appropriate) to guard against mass assignment.
- Restrict `CORSMiddleware` `allow_origins` to explicit origins rather than `["*"]` when `allow_credentials=True`.
- Avoid `subprocess(..., shell=True)`, `eval()`, `exec()`, `pickle.loads()`, and `yaml.load()` without `SafeLoader`.
- Use parameterized SQL queries or ORM bound parameters rather than f-strings or string concatenation.
- Disable `DEBUG=True` and auto-generated API docs (`/docs`, `/redoc`) on sensitive production endpoints if unauthenticated.
