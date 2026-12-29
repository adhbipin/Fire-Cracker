"""Defensive, read-only local source code, dependency, container, CI/CD, and IaC static audit.

Runs strictly against a local directory supplied by the user — never sends network probes
or offensive payloads to any target website. All matched secret values are redacted.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

from firecracker.passive import PassiveFinding

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    ".pytest_cache",
    "coverage",
    ".turbo",
    ".vercel",
    "target",
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".java", ".kt", ".go", ".rs", ".rb", ".php", ".cs", ".sql",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
    ".tf", ".tfvars", ".sh", ".xml", ".html", ".htm", ".md",
}

MAX_FILES = 600
MAX_FILE_BYTES = 512_000


def _fp(cat: str, key: str) -> str:
    return hashlib.sha256(f"wb|{cat}|{key}".encode("utf-8")).hexdigest()[:20]


SECRET_RULES = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key committed in source"),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Potential AWS access key ID in source"),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Potential Google API key in source"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"), "Potential GitHub token in source"),
    ("stripe_live", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"), "Potential Stripe live secret key in source"),
    (
        "hardcoded_secret",
        re.compile(r"""(?i)\b(password|passwd|db_password|api_secret|jwt_secret|secret_key)\s*[:=]\s*["'][^"'\s]{8,}["']"""),
        "Possible hardcoded credential/secret assignment",
    ),
]

CODE_RULES = [
    ("eval_sink", re.compile(r"\b(?:eval|exec)\s*\(|new\s+Function\s*\("), "Dynamic code execution sink (eval/exec/Function)", "W.03", "CWE-95", "medium"),
    ("dom_html_sink", re.compile(r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=|document\.write\s*\("), "Unsafe HTML DOM sink (review escaping/sanitization)", "C.02", "CWE-79", "low"),
    ("shell_true", re.compile(r"subprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True"), "subprocess invoked with shell=True", "C.04", "CWE-78", "medium"),
    ("sql_concat", re.compile(r"""(?i)(?:SELECT|INSERT|UPDATE|DELETE)\s+[^;\n]{0,80}(?:\+\s*[A-Za-z_][A-Za-z0-9_]*|\$\{[^}]+\}|f["'][^"']*\{)"""), "Potential dynamic SQL string concatenation (review parameterization)", "W.05", "CWE-89", "medium"),
    ("debug_true", re.compile(r"""(?i)\bDEBUG\s*[:=]\s*(?:True|true|1)\b"""), "Debug flag enabled in source/config", "W.06", "CWE-489", "low"),
    ("empty_catch", re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+[A-Za-z_][A-Za-z0-9_]*)?:\s*pass\b"), "Empty catch/except block swallows errors", "W.07", "CWE-390", "info"),
]

CRYPTO_WEAK_RULES = [
    ("weak_hash", re.compile(r"""(?i)\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\b"""), "Weak hash algorithm (MD5/SHA-1) referenced", "T.01", "CWE-328"),
    ("weak_cipher", re.compile(r"""(?i)\b(?:DES|RC4|Blowfish)\b|MODE_ECB|AES\.ECB|createCipher\("""), "Weak cipher or ECB mode referenced", "T.01", "CWE-327"),
    ("math_random_sec", re.compile(r"""(?i)(?:token|secret|otp|nonce|session|password|key|id)[^\n]{0,40}Math\.random\(\)"""), "Math.random() used near security/token identifier", "T.02", "CWE-338"),
]

CARD_DATA_RE = re.compile(r"""(?i)\b(card_number|cardNumber|cvv|cvc|pan_number|track_data)\b""")
STRONG_HASH_RE = re.compile(r"""(?i)\b(bcrypt|argon2|scrypt|pbkdf2)\b""")
LOGGING_LIB_RE = re.compile(r"""(?i)\b(winston|pino|bunyan|sentry|structlog|loguru|datadog|opentelemetry|import\s+logging|console\.error)\b""")
AUTH_MIDDLEWARE_RE = re.compile(r"""(?i)\b(requireAuth|isAuthenticated|verifyToken|jwt\.verify|auth\.getUser|login_required|Depends\(get_current_user)\b""")
RLS_RE = re.compile(r"""(?i)(enable\s+row\s+level\s+security|create\s+policy)""")
VALIDATION_LIB_RE = re.compile(r"""(?i)\b(zod|yup|joi|pydantic|valibot|class-validator|marshmallow|ajv)\b""")


def _iter_project_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if len(files) >= MAX_FILES:
            break
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        name = path.name
        if (
            name in {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env", ".gitignore"}
            or name.startswith(".env.")
            or path.suffix.lower() in TEXT_EXTENSIONS
        ):
            try:
                if path.stat().st_size <= MAX_FILE_BYTES:
                    files.append(path)
            except OSError:
                continue
    return files


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _run_optional_npm_audit(root: Path) -> Optional[dict[str, Any]]:
    if not (root / "package-lock.json").is_file():
        return None
    npm_bin = shutil.which("npm")
    if not npm_bin:
        return None
    try:
        proc = subprocess.run(
            [npm_bin, "audit", "--json", "--omit=dev"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=25,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        meta = (data.get("metadata") or {}).get("vulnerabilities") or {}
        if not meta:
            return None
        return {
            "tool": "npm audit",
            "total": int(meta.get("total", 0)),
            "critical": int(meta.get("critical", 0)),
            "high": int(meta.get("high", 0)),
            "moderate": int(meta.get("moderate", 0)),
            "low": int(meta.get("low", 0)),
        }
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _run_optional_cli_tools_inventory() -> dict[str, bool]:
    return {
        tool: bool(shutil.which(tool))
        for tool in ("semgrep", "trivy", "gitleaks", "pip-audit", "npm", "testssl.sh", "nmap")
    }


def _run_optional_gitleaks(root: Path) -> Optional[int]:
    bin_path = shutil.which("gitleaks")
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, "detect", "--no-git", "--source", str(root), "--report-format", "json", "--report-path", "/dev/stdout", "--redact"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip().startswith("[") else []
        return len(data) if isinstance(data, list) else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _run_optional_pip_audit(root: Path) -> Optional[int]:
    if not (root / "requirements.txt").is_file():
        return None
    bin_path = shutil.which("pip-audit")
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, "-r", str(root / "requirements.txt"), "-f", "json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        vulns = sum(len(dep.get("vulns") or []) for dep in (data.get("dependencies") or []))
        return vulns
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _run_optional_semgrep(root: Path) -> Optional[int]:
    bin_path = shutil.which("semgrep")
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, "scan", "--config", "auto", "--json", "--quiet", str(root)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        results = data.get("results")
        return len(results) if isinstance(results, list) else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def _run_optional_trivy(root: Path) -> Optional[int]:
    bin_path = shutil.which("trivy")
    if not bin_path:
        return None
    try:
        proc = subprocess.run(
            [bin_path, "fs", "--format", "json", "--quiet", str(root)],
            capture_output=True,
            text=True,
            timeout=45,
        )
        data = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {}
        total = 0
        for res in data.get("Results") or []:
            total += len(res.get("Vulnerabilities") or []) + len(res.get("Misconfigurations") or [])
        return total
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def run_whitebox_audit(source_dir: str | Path, *, run_npm_audit: bool = True) -> dict[str, Any]:
    """Runs defensive local static checks and maps results onto checklist IDs."""
    root = Path(source_dir).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Source directory not found: {root}")

    files = _iter_project_files(root)
    rel_names = [str(p.relative_to(root)) for p in files]

    findings: list[PassiveFinding] = []
    item_evals: dict[str, tuple[str, str]] = {}

    secret_hits: list[str] = []
    env_files_found: list[str] = []
    code_hits: dict[str, list[str]] = {}
    crypto_hits: dict[str, list[str]] = {}
    docker_issues: list[str] = []
    compose_issues: list[str] = []
    ci_issues: list[str] = []
    iac_issues: list[str] = []
    card_hits: list[str] = []

    has_dockerfile = False
    has_compose = False
    has_k8s = False
    has_ci = False
    has_tf = False
    has_strong_hash = False
    has_logging = False
    has_auth_mw = False
    has_rls = False
    has_validation_lib = False
    has_dep_manifest = False
    has_lockfile = False
    has_dependabot = False
    has_vercel_headers = False

    for p in files:
        rel = str(p.relative_to(root))
        name = p.name
        lower_rel = rel.lower()

        if name in {"package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml"}:
            has_dep_manifest = True
        if name in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock"}:
            has_lockfile = True
        if "dependabot" in lower_rel or "renovate" in lower_rel:
            has_dependabot = True

        # Committed .env files (skip templates)
        if name == ".env" or (name.startswith(".env.") and not any(s in name for s in ("example", "sample", "template"))):
            env_files_found.append(rel)
            continue

        text = _read_text(p)
        if not text:
            continue

        # Secret scanning (values never stored!)
        for rname, pat, label in SECRET_RULES:
            if pat.search(text):
                # Skip obvious placeholder strings in example/test files
                if any(tok in lower_rel for tok in ("example", "sample", "test_")):
                    continue
                secret_hits.append(f"{rel} ({rname})")
                findings.append(
                    PassiveFinding(
                        fingerprint=_fp("secret", f"{rel}:{rname}"),
                        title=f"Source Audit: {label} in {rel}",
                        severity="high" if rname != "hardcoded_secret" else "medium",
                        confidence="tentative",
                        category="secret-exposure",
                        cwe="CWE-798",
                        cvss_estimate="7.5 (High)" if rname != "hardcoded_secret" else "5.3 (Medium)",
                        endpoint=f"file://{rel}",
                        method="SAST",
                        description=f"Static pattern `{rname}` matched in `{rel}`. Matched value is intentionally redacted.",
                        impact="Hardcoded credentials or API keys in source control can be leaked via repository history, forks, or build artifacts.",
                        reproduction_steps=[f"Open `{rel}` locally and verify whether the matched value is a real secret or a placeholder."],
                        remediation="Move secrets to environment variables or a secrets manager and rotate any exposed key.",
                        evidence_excerpt=f"File: {rel} (rule={rname}, value redacted)",
                    )
                )

        # Code & crypto checks on source files
        if p.suffix.lower() in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".sql"}:
            if STRONG_HASH_RE.search(text):
                has_strong_hash = True
            if LOGGING_LIB_RE.search(text):
                has_logging = True
            if AUTH_MIDDLEWARE_RE.search(text):
                has_auth_mw = True
            if RLS_RE.search(text):
                has_rls = True
            if VALIDATION_LIB_RE.search(text):
                has_validation_lib = True
            if CARD_DATA_RE.search(text):
                card_hits.append(rel)

            for rname, pat, label, cid, cwe, sev in CODE_RULES:
                if pat.search(text):
                    code_hits.setdefault(cid, []).append(f"{rel} ({rname})")
                    if len([f for f in findings if f.fingerprint.startswith(_fp(rname, "")[:4])]) < 15:
                        findings.append(
                            PassiveFinding(
                                fingerprint=_fp(rname, rel),
                                title=f"Source Audit: {label} ({rel})",
                                severity=sev,
                                confidence="tentative",
                                category="source-review",
                                cwe=cwe,
                                cvss_estimate="N/A (SAST Review)",
                                endpoint=f"file://{rel}",
                                method="SAST",
                                description=f"Static hygiene rule `{rname}` matched in `{rel}`. Review context to confirm whether input is untrusted or sanitized.",
                                impact="Unsafe sinks or missing error handling can introduce injection, XSS, or debug-disclosure bugs.",
                                reproduction_steps=[f"Inspect `{rel}` around the matched pattern `{rname}`."],
                                remediation="Use safe parameterized APIs, strict output encoding, proper error handling, and disable debug mode in production.",
                                evidence_excerpt=f"File: {rel} (rule={rname})",
                            )
                        )

            for rname, pat, label, cid, cwe in CRYPTO_WEAK_RULES:
                if pat.search(text):
                    crypto_hits.setdefault(cid, []).append(f"{rel} ({rname})")
                    findings.append(
                        PassiveFinding(
                            fingerprint=_fp(rname, rel),
                            title=f"Source Audit: {label} ({rel})",
                            severity="low",
                            confidence="tentative",
                            category="cryptography",
                            cwe=cwe,
                            cvss_estimate="3.7 (Low)",
                            endpoint=f"file://{rel}",
                            method="SAST",
                            description=f"Static crypto rule `{rname}` matched in `{rel}`.",
                            impact="Weak hashes, ciphers, or non-cryptographic RNG weaken confidentiality and token unpredictability.",
                            reproduction_steps=[f"Inspect `{rel}` and verify whether the matched primitive handles security-sensitive data."],
                            remediation="Use SHA-256+, AES-GCM/ChaCha20-Poly1305, Argon2/bcrypt/scrypt for passwords, and OS CSPRNG (`crypto.randomBytes`/`secrets`).",
                            evidence_excerpt=f"File: {rel} (rule={rname})",
                        )
                    )

        # Dockerfile
        if name == "Dockerfile":
            has_dockerfile = True
            if not re.search(r"(?im)^\s*USER\s+(?!root\b)\S+", text):
                docker_issues.append(f"{rel}: no non-root USER directive")
            if re.search(r"(?im)^\s*FROM\s+\S+:latest\b", text):
                docker_issues.append(f"{rel}: uses mutable :latest base image")

        # docker-compose
        if name in {"docker-compose.yml", "docker-compose.yaml"}:
            has_compose = True
            if re.search(r"privileged:\s*true", text, re.I):
                compose_issues.append(f"{rel}: privileged container enabled")
            if re.search(r"network_mode:\s*host", text, re.I):
                compose_issues.append(f"{rel}: host network mode enabled")

        # GitHub Actions CI/CD
        if ".github/workflows/" in lower_rel and p.suffix.lower() in {".yml", ".yaml"}:
            has_ci = True
            if "pull_request_target" in text:
                ci_issues.append(f"{rel}: uses pull_request_target trigger (review carefully)")
            if re.search(r"uses:\s*[^@\s]+@(?:main|master|latest)\b", text):
                ci_issues.append(f"{rel}: action pinned to mutable branch instead of tag/SHA")

        # Terraform / IaC
        if p.suffix.lower() in {".tf", ".tfvars"}:
            has_tf = True
            if "0.0.0.0/0" in text:
                iac_issues.append(f"{rel}: 0.0.0.0/0 CIDR rule found")
            if re.search(r"""(?i)"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]""", text):
                iac_issues.append(f"{rel}: wildcard IAM action found")
            if re.search(r"""(?i)acl\s*=\s*"public-read""", text):
                iac_issues.append(f"{rel}: public-read storage ACL found")

        # Kubernetes
        if p.suffix.lower() in {".yml", ".yaml"} and "kind:" in text and "apiVersion:" in text:
            has_k8s = True

        # Vercel/Netlify security headers config
        if name in {"vercel.json", "netlify.toml"} and "content-security-policy" in text.lower():
            has_vercel_headers = True

    npm_audit = _run_optional_npm_audit(root) if run_npm_audit else None
    tools_available = _run_optional_cli_tools_inventory()
    gitleaks_count = _run_optional_gitleaks(root) if run_npm_audit else None
    pip_audit_count = _run_optional_pip_audit(root) if run_npm_audit else None
    semgrep_count = _run_optional_semgrep(root) if run_npm_audit else None
    trivy_count = _run_optional_trivy(root) if run_npm_audit else None

    # Map local audit evidence to checklist items
    if env_files_found:
        item_evals["Q.09"] = ("Fail", f"Found local env file(s) in repo path: {', '.join(env_files_found[:5])}. Verify they are gitignored.")
    if secret_hits:
        msg = f"Potential secret/key matches in {len(secret_hits)} location(s) (redacted): {', '.join(secret_hits[:4])}."
        for cid in ("F.06", "W.01", "W.02", "W.08", "T.03", "S.07"):
            item_evals[cid] = ("Fail", msg)
    else:
        for cid in ("F.06", "W.01", "W.02", "W.08", "T.03"):
            item_evals[cid] = ("Pass", f"No hardcoded secret patterns matched across {len(files)} scanned file(s).")

    # Code hygiene items
    for cid, label in (
        ("W.03", "dynamic execution sinks"),
        ("W.05", "dynamic SQL concatenation"),
        ("W.06", "DEBUG flags"),
        ("W.07", "empty catch/except blocks"),
    ):
        hits = code_hits.get(cid) or []
        if hits:
            item_evals[cid] = ("Fail", f"Review {len(hits)} {label} match(es): {', '.join(hits[:4])}.")
        else:
            item_evals[cid] = ("Pass", f"No static {label} patterns matched in {len(files)} file(s).")

    item_evals["W.04"] = (
        ("Pass", "Authentication/authorization middleware/guards detected in code (verify coverage per route).")
        if has_auth_mw
        else ("Not tested", "No obvious auth middleware pattern matched; verify manually.")
    )
    item_evals["W.11"] = (
        ("Pass", "Schema validation library detected (e.g. zod/pydantic/joi/yup).")
        if has_validation_lib
        else ("Not tested", "No common schema validation library detected; verify server-side validation manually.")
    )
    item_evals["W.12"] = ("Pass", f"Local static pattern scan executed across {len(files)} file(s) (Semgrep installed: {tools_available['semgrep']}).")

    # Crypto items
    t01_hits = crypto_hits.get("T.01") or []
    item_evals["T.01"] = (
        ("Fail", f"Weak hash/cipher pattern matched: {', '.join(t01_hits[:4])}.")
        if t01_hits
        else ("Pass", "No MD5/SHA-1/DES/RC4/ECB patterns matched in scanned source files.")
    )
    t02_hits = crypto_hits.get("T.02") or []
    item_evals["T.02"] = (
        ("Fail", f"Math.random() near security identifier: {', '.join(t02_hits[:4])}.")
        if t02_hits
        else ("Pass", "No Math.random() security-identifier usage matched.")
    )
    if has_strong_hash:
        item_evals["F.04"] = ("Pass", "Strong password hashing library (bcrypt/argon2/scrypt/pbkdf2) referenced in source.")
        item_evals["T.05"] = ("Pass", "Strong password hashing library referenced in source.")
    if has_rls:
        item_evals["F.02"] = ("Pass", "Row-Level Security (RLS) policy SQL detected in repository (verify policies restrict all tables).")

    # Dependencies
    if has_dep_manifest:
        item_evals["O.08"] = (
            ("Pass", "Dependency lockfile present for reproducible supply-chain builds.")
            if has_lockfile
            else ("Fail", "Dependency manifest found without a lockfile.")
        )
        item_evals["O.09"] = (
            ("Pass", "Automated dependency update config (Dependabot/Renovate) detected.")
            if has_dependabot
            else ("Not tested", "No Dependabot/Renovate config detected in repository.")
        )
    if npm_audit is not None:
        vuln_total = npm_audit["total"]
        if vuln_total > 0:
            msg = f"npm audit reported {vuln_total} prod issue(s) (critical={npm_audit['critical']}, high={npm_audit['high']}, moderate={npm_audit['moderate']}, low={npm_audit['low']})."
            item_evals["O.02"] = ("Fail", msg)
            item_evals["O.03"] = ("Fail", msg)
            item_evals["W.09"] = ("Fail", msg)
            findings.append(
                PassiveFinding(
                    fingerprint=_fp("npm-audit", str(root)),
                    title=f"Dependency Audit: {vuln_total} Known npm Package Issue(s)",
                    severity="high" if (npm_audit["critical"] or npm_audit["high"]) else "medium",
                    confidence="certain",
                    category="dependency-security",
                    cwe="CWE-1104",
                    cvss_estimate="Pending package review",
                    endpoint=f"file://{root.name}/package-lock.json",
                    method="SCA",
                    description=msg,
                    impact="Outdated dependencies may contain publicly disclosed security flaws.",
                    reproduction_steps=["Run `npm audit --omit=dev` inside the project directory."],
                    remediation="Upgrade affected packages to patched versions and re-run `npm audit`.",
                    evidence_excerpt=json.dumps(npm_audit),
                )
            )
        else:
            msg = "npm audit --omit=dev reported 0 known vulnerabilities."
            item_evals["O.02"] = ("Pass", msg)
            item_evals["O.03"] = ("Pass", msg)
            item_evals["W.09"] = ("Pass", msg)

    # Cloud / Containers / CI/CD / IaC
    if has_dockerfile or has_compose:
        issues = docker_issues + compose_issues
        status = "Fail" if issues else "Pass"
        note = "; ".join(issues[:4]) if issues else "Basic Dockerfile/compose hygiene checks passed."
        item_evals["S.03"] = (status, note)
        item_evals["S.04"] = (status, note)
    else:
        item_evals["S.03"] = ("N/A", "No Dockerfile/compose file found in scanned repo.")
        item_evals["S.04"] = ("N/A", "No Dockerfile/compose file found in scanned repo.")

    item_evals["S.05"] = (
        ("Not tested", "Kubernetes manifests found; review RBAC/securityContext with Trivy/kube-bench.")
        if has_k8s
        else ("N/A", "No Kubernetes manifests detected in scanned repo.")
    )
    if has_ci:
        item_evals["S.06"] = (
            ("Fail", "; ".join(ci_issues[:4]))
            if ci_issues
            else ("Pass", "No obvious CI workflow trigger/pinning issues matched.")
        )
    else:
        item_evals["S.06"] = ("N/A", "No .github/workflows CI files found.")
    if has_tf:
        item_evals["S.12"] = (
            ("Fail", "; ".join(iac_issues[:4]))
            if iac_issues
            else ("Pass", "No 0.0.0.0/0, wildcard IAM, or public-read ACL patterns matched in Terraform files.")
        )
    else:
        item_evals["S.12"] = ("N/A", "No Terraform (.tf) files found.")

    if has_vercel_headers:
        item_evals["S.11"] = ("Pass", "Hosting config defines Content-Security-Policy headers.")

    # Payment card-data check
    item_evals["K.05"] = (
        ("Fail", f"Card-field identifier(s) found in source: {', '.join(card_hits[:4])}. Confirm no raw PAN/CVV storage.")
        if card_hits
        else ("Pass", "No card-number/CVV storage identifiers matched in scanned source files.")
    )

    # Logging signal
    if has_logging:
        item_evals["U.01"] = ("Not tested", "Logging framework detected; verify failed logins and admin actions are recorded.")
        item_evals["U.03"] = ("Not tested", "Logging framework detected; verify admin audit trail coverage.")

    if gitleaks_count is not None:
        item_evals["W.01"] = ("Fail" if gitleaks_count else "Pass", f"gitleaks (--redact) reported {gitleaks_count} finding(s).")
        item_evals["W.02"] = ("Fail" if gitleaks_count else "Pass", f"gitleaks (--redact) reported {gitleaks_count} finding(s).")
    if semgrep_count is not None:
        item_evals["W.12"] = ("Fail" if semgrep_count else "Pass", f"semgrep auto scan reported {semgrep_count} finding(s).")
    if trivy_count is not None:
        item_evals["O.03"] = ("Fail" if trivy_count else "Pass", f"trivy fs reported {trivy_count} vulnerability/misconfiguration item(s).")
    if pip_audit_count is not None:
        item_evals["O.02"] = ("Fail" if pip_audit_count else "Pass", f"pip-audit reported {pip_audit_count} known Python vulnerability/vulnerabilities.")

    return {
        "source_dir": str(root),
        "files_scanned": len(files),
        "npm_audit": npm_audit,
        "external_tool_counts": {
            "gitleaks": gitleaks_count,
            "pip_audit": pip_audit_count,
            "semgrep": semgrep_count,
            "trivy": trivy_count,
        },
        "tools_available": tools_available,
        "item_evaluations": {k: {"status": v[0], "note": v[1]} for k, v in item_evals.items()},
        "findings": [
            {
                "fingerprint": f.fingerprint,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "category": f.category,
                "cwe": f.cwe,
                "cvss_estimate": f.cvss_estimate,
                "endpoint": f.endpoint,
                "method": f.method,
                "description": f.description,
                "impact": f.impact,
                "reproduction_steps": f.reproduction_steps,
                "remediation": f.remediation,
                "evidence_excerpt": f.evidence_excerpt,
            }
            for f in findings
        ],
    }
