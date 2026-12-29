"""Strix-inspired modular defensive skill loader and dynamic context-based selector.

Loads plain-Markdown skill guides with YAML frontmatter from `src/firecracker/skills/`
and injects up to `max_skills` (default 5) relevant skills based on detected tech stack,
headers, URLs, passive findings, and white-box status.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

SKILLS_DIR = Path(__file__).resolve().parent / "skills"


@dataclass
class Skill:
    id: str
    name: str
    category: str
    description: str
    triggers: list[str] = field(default_factory=list)
    checklist_ids: list[str] = field(default_factory=list)
    body: str = ""
    path: str = ""

    def to_summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "triggers": self.triggers,
            "checklist_ids": self.checklist_ids,
        }


def _parse_skill_file(path: Path) -> Optional[Skill]:
    raw = path.read_text(encoding="utf-8")
    if not raw.startswith("---"):
        return None
    parts = raw.split("---", 2)
    if len(parts) < 3:
        return None
    meta = yaml.safe_load(parts[1]) or {}
    if not isinstance(meta, dict) or not meta.get("id"):
        return None
    return Skill(
        id=str(meta["id"]).strip(),
        name=str(meta.get("name") or meta["id"]).strip(),
        category=str(meta.get("category") or "general").strip(),
        description=str(meta.get("description") or "").strip(),
        triggers=[str(t).strip().lower() for t in (meta.get("triggers") or []) if str(t).strip()],
        checklist_ids=[str(c).strip() for c in (meta.get("checklist_ids") or []) if str(c).strip()],
        body=parts[2].strip(),
        path=str(path),
    )


def load_skills(skills_dir: Path = SKILLS_DIR) -> list[Skill]:
    if not skills_dir.is_dir():
        return []
    skills: list[Skill] = []
    for md in sorted(skills_dir.glob("*.md")):
        parsed = _parse_skill_file(md)
        if parsed is not None:
            skills.append(parsed)
    return skills


def get_skill_by_id(skill_id: str, skills_dir: Path = SKILLS_DIR) -> Optional[Skill]:
    for s in load_skills(skills_dir):
        if s.id == skill_id:
            return s
    return None


def _build_signal_corpus(
    *,
    target_url: str = "",
    pages: Optional[list[dict[str, Any]]] = None,
    txs: Optional[list[dict[str, Any]]] = None,
    findings: Optional[list[dict[str, Any]]] = None,
    whitebox_enabled: bool = False,
    extra_hints: Optional[list[str]] = None,
) -> str:
    chunks: list[str] = [target_url.lower()]
    if whitebox_enabled:
        chunks.append("whitebox source-review")
    for h in extra_hints or []:
        chunks.append(str(h).lower())
    for p in pages or []:
        chunks.append(str(p.get("url") or "").lower())
        chunks.append(str(p.get("title") or "").lower())
        meta = p.get("extra_meta") or {}
        for lib in meta.get("js_libraries") or []:
            chunks.append(str(lib).lower())
        for script in meta.get("external_scripts") or []:
            chunks.append(str(script.get("src") or "").lower())
        snap = str(p.get("snapshot_text") or "")[:600].lower()
        chunks.append(snap)
    for tx in (txs or [])[:40]:
        chunks.append(str(tx.get("url") or "").lower())
        chunks.append(str(tx.get("content_type") or "").lower())
        # Check response headers + short body head for framework/platform fingerprints
        resp = str(tx.get("response_redacted") or "")
        chunks.append(resp[:1200].lower())
    for f in findings or []:
        chunks.append(str(f.get("category") or "").lower())
        chunks.append(str(f.get("title") or "").lower())
        chunks.append(str(f.get("endpoint") or "").lower())
    return "\n".join(chunks)


def select_relevant_skills(
    *,
    target_url: str = "",
    pages: Optional[list[dict[str, Any]]] = None,
    txs: Optional[list[dict[str, Any]]] = None,
    findings: Optional[list[dict[str, Any]]] = None,
    whitebox_enabled: bool = False,
    requested_ids: Optional[list[str]] = None,
    extra_hints: Optional[list[str]] = None,
    max_skills: int = 5,
    skills_dir: Path = SKILLS_DIR,
) -> list[Skill]:
    """Selects up to `max_skills` defensive skills matching run context (Strix-style injection)."""
    all_skills = load_skills(skills_dir)
    if not all_skills:
        return []
    by_id = {s.id: s for s in all_skills}

    chosen: list[Skill] = []
    chosen_ids: set[str] = set()

    # 1. User-requested skills first
    for sid in requested_ids or []:
        s = by_id.get(sid.strip())
        if s and s.id not in chosen_ids:
            chosen.append(s)
            chosen_ids.add(s.id)
            if len(chosen) >= max_skills:
                return chosen

    # 2. Score remaining skills by matching triggers against detected corpus
    corpus = _build_signal_corpus(
        target_url=target_url,
        pages=pages,
        txs=txs,
        findings=findings,
        whitebox_enabled=whitebox_enabled,
        extra_hints=extra_hints,
    )
    scored: list[tuple[int, Skill]] = []
    for s in all_skills:
        if s.id in chosen_ids:
            continue
        score = 0
        for trig in s.triggers:
            if trig == "always":
                score += 1
            elif trig in corpus:
                # Prefer specific framework/tech matches slightly above generic headers
                score += 3 if s.category in {"framework", "auth", "cloud", "api"} else 2
        if score > 0:
            scored.append((score, s))

    scored.sort(key=lambda pair: (-pair[0], pair[1].id))
    for _, s in scored:
        if len(chosen) >= max_skills:
            break
        chosen.append(s)
        chosen_ids.add(s.id)

    return chosen


def format_skills_for_prompt(skills: list[Skill], *, max_chars: int = 2400) -> str:
    """Produces compact injected skill guidance sized for local 8K Ollama models."""
    if not skills:
        return ""
    blocks: list[str] = ["Active assessment skills (defensive guidance):"]
    used = len(blocks[0])
    for s in skills:
        snippet = f"\n[{s.id}] {s.name}: {s.description}"
        if used + len(snippet) > max_chars:
            break
        blocks.append(snippet)
        used += len(snippet)
    return "\n".join(blocks)
