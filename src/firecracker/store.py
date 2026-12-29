"""SQLite evidence store for reproducible, auditable security testing runs."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    target_url TEXT NOT NULL,
    authorized_hosts TEXT NOT NULL,
    authorization_ref TEXT NOT NULL,
    mode TEXT NOT NULL,
    browser_backend TEXT NOT NULL,
    burp_enabled INTEGER NOT NULL,
    burp_edition TEXT,
    llm_provider TEXT NOT NULL,
    llm_model TEXT,
    scope_json TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    summary TEXT,
    stats_json TEXT
);

CREATE TABLE IF NOT EXISTS pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT,
    status_hint TEXT,
    snapshot_text TEXT,
    screenshot_path TEXT,
    links_json TEXT,
    forms_json TEXT,
    console_errors_json TEXT,
    visited_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS http_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT,
    port INTEGER,
    status_code INTEGER,
    request_raw TEXT,
    response_raw TEXT,
    request_redacted TEXT,
    response_redacted TEXT,
    content_type TEXT,
    dedup_key TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    UNIQUE(run_id, dedup_key),
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    category TEXT NOT NULL,
    cwe TEXT,
    cvss_estimate TEXT,
    endpoint TEXT NOT NULL,
    method TEXT,
    description TEXT NOT NULL,
    impact TEXT NOT NULL,
    reproduction_steps TEXT NOT NULL,
    remediation TEXT NOT NULL,
    evidence_tx_ids TEXT NOT NULL,
    evidence_screenshots TEXT NOT NULL,
    evidence_excerpt TEXT,
    raw_metadata_json TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, id),
    UNIQUE(run_id, fingerprint),
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    step INTEGER,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    input_json TEXT,
    output_text TEXT,
    allowed INTEGER NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    step INTEGER,
    note_type TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (run_id) REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS checklist_overrides (
    run_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    status TEXT NOT NULL,
    note TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (run_id, item_id),
    FOREIGN KEY (run_id) REFERENCES runs(id)
);
"""


class EvidenceStore:
    """Thread-safe SQLite store backing runs, evidence, audit logs, and offline reporting."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            self._ensure_column("runs", "tls_info_json", "TEXT")
            self._ensure_column("runs", "checklist_json", "TEXT")
            self._ensure_column("runs", "whitebox_json", "TEXT")
            self._ensure_column("pages", "extra_meta_json", "TEXT")
            self._migrate_findings_pk()
            self._conn.commit()

    def _migrate_findings_pk(self) -> None:
        """Migrates legacy single-column PK `findings(id)` to composite `PRIMARY KEY (run_id, id)`."""
        info = self._conn.execute("PRAGMA table_info(findings)").fetchall()
        pk_cols = {row["name"]: int(row["pk"]) for row in info if int(row["pk"]) > 0}
        if pk_cols == {"id": 1}:
            self._conn.execute("PRAGMA foreign_keys = OFF")
            try:
                self._conn.executescript(
                    """
                    CREATE TABLE findings_v2 (
                        id TEXT NOT NULL,
                        run_id TEXT NOT NULL,
                        source TEXT NOT NULL,
                        fingerprint TEXT NOT NULL,
                        title TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        confidence TEXT NOT NULL,
                        category TEXT NOT NULL,
                        cwe TEXT,
                        cvss_estimate TEXT,
                        endpoint TEXT NOT NULL,
                        method TEXT,
                        description TEXT NOT NULL,
                        impact TEXT NOT NULL,
                        reproduction_steps TEXT NOT NULL,
                        remediation TEXT NOT NULL,
                        evidence_tx_ids TEXT NOT NULL,
                        evidence_screenshots TEXT NOT NULL,
                        evidence_excerpt TEXT,
                        raw_metadata_json TEXT,
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (run_id, id),
                        UNIQUE(run_id, fingerprint),
                        FOREIGN KEY (run_id) REFERENCES runs(id)
                    );
                    INSERT INTO findings_v2 SELECT * FROM findings;
                    DROP TABLE findings;
                    ALTER TABLE findings_v2 RENAME TO findings;
                    """
                )
            finally:
                self._conn.execute("PRAGMA foreign_keys = ON")

    def _ensure_column(self, table: str, column: str, col_type: str) -> None:
        cols = {
            row["name"]
            for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if column not in cols:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def create_run(
        self,
        *,
        target_url: str,
        authorized_hosts: list[str],
        authorization_ref: str,
        mode: str,
        browser_backend: str,
        burp_enabled: bool,
        llm_provider: str,
        llm_model: Optional[str],
        scope_dict: dict[str, Any],
    ) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        run_id = f"{stamp}-{uuid.uuid4().hex[:6]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO runs (
                    id, target_url, authorized_hosts, authorization_ref, mode,
                    browser_backend, burp_enabled, llm_provider, llm_model,
                    scope_json, status, started_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    target_url,
                    json.dumps(authorized_hosts),
                    authorization_ref,
                    mode,
                    browser_backend,
                    1 if burp_enabled else 0,
                    llm_provider,
                    llm_model,
                    json.dumps(scope_dict),
                    "running",
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
        return run_id

    def update_run(
        self,
        run_id: str,
        *,
        status: Optional[str] = None,
        burp_edition: Optional[str] = None,
        llm_model: Optional[str] = None,
        summary: Optional[str] = None,
        stats: Optional[dict[str, Any]] = None,
        tls_info: Optional[dict[str, Any]] = None,
        checklist: Optional[dict[str, Any]] = None,
        whitebox: Optional[dict[str, Any]] = None,
        finished: bool = False,
    ) -> None:
        fields: list[str] = []
        values: list[Any] = []
        if status is not None:
            fields.append("status = ?")
            values.append(status)
        if burp_edition is not None:
            fields.append("burp_edition = ?")
            values.append(burp_edition)
        if llm_model is not None:
            fields.append("llm_model = ?")
            values.append(llm_model)
        if summary is not None:
            fields.append("summary = ?")
            values.append(summary)
        if stats is not None:
            fields.append("stats_json = ?")
            values.append(json.dumps(stats))
        if tls_info is not None:
            fields.append("tls_info_json = ?")
            values.append(json.dumps(tls_info))
        if checklist is not None:
            fields.append("checklist_json = ?")
            values.append(json.dumps(checklist))
        if whitebox is not None:
            fields.append("whitebox_json = ?")
            values.append(json.dumps(whitebox))
        if finished:
            fields.append("finished_at = ?")
            values.append(utc_now_iso())
        if not fields:
            return
        values.append(run_id)
        with self._lock:
            self._conn.execute(f"UPDATE runs SET {', '.join(fields)} WHERE id = ?", values)
            self._conn.commit()

    def get_run(self, run_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["authorized_hosts"] = json.loads(d["authorized_hosts"])
        d["scope"] = json.loads(d["scope_json"])
        d["stats"] = json.loads(d["stats_json"]) if d.get("stats_json") else {}
        d["tls_info"] = json.loads(d["tls_info_json"]) if d.get("tls_info_json") else None
        d["checklist"] = json.loads(d["checklist_json"]) if d.get("checklist_json") else None
        d["whitebox"] = json.loads(d["whitebox_json"]) if d.get("whitebox_json") else None
        d["burp_enabled"] = bool(d["burp_enabled"])
        return d

    def list_runs(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["authorized_hosts"] = json.loads(d["authorized_hosts"])
            d["stats"] = json.loads(d["stats_json"]) if d.get("stats_json") else {}
            d["burp_enabled"] = bool(d["burp_enabled"])
            out.append(d)
        return out

    def record_page(
        self,
        run_id: str,
        *,
        url: str,
        title: str = "",
        status_hint: str = "",
        snapshot_text: str = "",
        screenshot_path: Optional[str] = None,
        links: Optional[list[str]] = None,
        forms: Optional[list[dict[str, Any]]] = None,
        console_errors: Optional[list[str]] = None,
        extra_meta: Optional[dict[str, Any]] = None,
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO pages (
                    run_id, url, title, status_hint, snapshot_text, screenshot_path,
                    links_json, forms_json, console_errors_json, extra_meta_json, visited_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    url,
                    title,
                    status_hint,
                    snapshot_text,
                    screenshot_path,
                    json.dumps(links or []),
                    json.dumps(forms or []),
                    json.dumps(console_errors or []),
                    json.dumps(extra_meta or {}),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_pages(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM pages WHERE run_id = ? ORDER BY id ASC", (run_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["links"] = json.loads(d["links_json"] or "[]")
            d["forms"] = json.loads(d["forms_json"] or "[]")
            d["console_errors"] = json.loads(d["console_errors_json"] or "[]")
            d["extra_meta"] = json.loads(d["extra_meta_json"] or "{}") if d.get("extra_meta_json") else {}
            out.append(d)
        return out

    def record_http_transaction(
        self,
        run_id: str,
        *,
        source: str,
        method: str,
        url: str,
        host: str = "",
        port: Optional[int] = None,
        status_code: Optional[int] = None,
        request_raw: str = "",
        response_raw: str = "",
        request_redacted: str = "",
        response_redacted: str = "",
        content_type: str = "",
        dedup_key: str,
    ) -> Optional[int]:
        """Inserts a transaction using redacted copies as the primary stored payloads."""
        with self._lock:
            existing = self._conn.execute(
                "SELECT id FROM http_transactions WHERE run_id = ? AND dedup_key = ?",
                (run_id, dedup_key),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cur = self._conn.execute(
                """
                INSERT INTO http_transactions (
                    run_id, source, method, url, host, port, status_code,
                    request_raw, response_raw, request_redacted, response_redacted,
                    content_type, dedup_key, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    source,
                    method.upper(),
                    url,
                    host,
                    port,
                    status_code,
                    # Store redacted content in both columns to avoid persisting plaintext secrets.
                    request_redacted or request_raw,
                    response_redacted or response_raw,
                    request_redacted or request_raw,
                    response_redacted or response_raw,
                    content_type,
                    dedup_key,
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def get_http_transactions(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM http_transactions WHERE run_id = ? ORDER BY id ASC", (run_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def record_finding(
        self,
        run_id: str,
        *,
        source: str,
        fingerprint: str,
        title: str,
        severity: str,
        confidence: str,
        category: str,
        endpoint: str,
        description: str,
        impact: str,
        reproduction_steps: list[str] | str,
        remediation: str,
        method: str = "",
        cwe: str = "",
        cvss_estimate: str = "",
        evidence_tx_ids: Optional[list[int]] = None,
        evidence_screenshots: Optional[list[str]] = None,
        evidence_excerpt: str = "",
        raw_metadata: Optional[dict[str, Any]] = None,
    ) -> tuple[str, bool]:
        """Insert finding deduplicated by (run_id, fingerprint). Returns (finding_id, inserted)."""
        steps_text = (
            json.dumps(reproduction_steps)
            if isinstance(reproduction_steps, list)
            else json.dumps([reproduction_steps])
        )
        with self._lock:
            existing = self._conn.execute(
                "SELECT id FROM findings WHERE run_id = ? AND fingerprint = ?",
                (run_id, fingerprint),
            ).fetchone()
            if existing:
                return str(existing["id"]), False
            count = self._conn.execute(
                "SELECT COUNT(*) FROM findings WHERE run_id = ?", (run_id,)
            ).fetchone()[0]
            finding_id = f"FC-{count + 1:03d}"
            self._conn.execute(
                """
                INSERT INTO findings (
                    id, run_id, source, fingerprint, title, severity, confidence,
                    category, cwe, cvss_estimate, endpoint, method, description,
                    impact, reproduction_steps, remediation, evidence_tx_ids,
                    evidence_screenshots, evidence_excerpt, raw_metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    run_id,
                    source,
                    fingerprint,
                    title,
                    severity.lower(),
                    confidence.lower(),
                    category,
                    cwe,
                    cvss_estimate,
                    endpoint,
                    method.upper() if method else "",
                    description,
                    impact,
                    steps_text,
                    remediation,
                    json.dumps(evidence_tx_ids or []),
                    json.dumps(evidence_screenshots or []),
                    evidence_excerpt,
                    json.dumps(raw_metadata or {}),
                    utc_now_iso(),
                ),
            )
            self._conn.commit()
            return finding_id, True

    def get_findings(self, run_id: str) -> list[dict[str, Any]]:
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE run_id = ? ORDER BY created_at ASC", (run_id,)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["reproduction_steps"] = json.loads(d["reproduction_steps"] or "[]")
            d["evidence_tx_ids"] = json.loads(d["evidence_tx_ids"] or "[]")
            d["evidence_screenshots"] = json.loads(d["evidence_screenshots"] or "[]")
            d["raw_metadata"] = json.loads(d["raw_metadata_json"] or "{}")
            out.append(d)
        out.sort(key=lambda x: (severity_rank.get(x["severity"], 9), x["id"]))
        return out

    def log_audit(
        self,
        run_id: str,
        *,
        step: Optional[int],
        actor: str,
        action: str,
        target: str = "",
        input_data: Any = None,
        output_text: str = "",
        allowed: bool = True,
        reason: str = "",
    ) -> None:
        input_json = (
            json.dumps(input_data, default=str)[:8000] if input_data is not None else None
        )
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_log (
                    run_id, step, actor, action, target, input_json,
                    output_text, allowed, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    step,
                    actor,
                    action,
                    target[:1000],
                    input_json,
                    (output_text or "")[:8000],
                    1 if allowed else 0,
                    reason[:1000],
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def get_audit_log(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_log WHERE run_id = ? ORDER BY id ASC", (run_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def add_note(self, run_id: str, *, step: Optional[int], note_type: str, content: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO notes (run_id, step, note_type, content, created_at) VALUES (?, ?, ?, ?, ?)",
                (run_id, step, note_type, content[:4000], utc_now_iso()),
            )
            self._conn.commit()

    def get_notes(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM notes WHERE run_id = ? ORDER BY id ASC", (run_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def set_checklist_override(
        self, run_id: str, item_id: str, *, status: str, note: str = ""
    ) -> None:
        valid = {"Pass", "Fail", "Not tested", "N/A"}
        if status not in valid:
            raise ValueError(f"Invalid checklist status: {status!r}")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO checklist_overrides (run_id, item_id, status, note, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(run_id, item_id) DO UPDATE SET
                    status = excluded.status,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (run_id, item_id, status, note[:2000], utc_now_iso()),
            )
            self._conn.commit()

    def get_checklist_overrides(self, run_id: str) -> dict[str, dict[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT item_id, status, note, updated_at FROM checklist_overrides WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        return {
            str(r["item_id"]): {
                "status": str(r["status"]),
                "note": str(r["note"] or ""),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        }
