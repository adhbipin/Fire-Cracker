"""Regression scorecard comparing discovered findings against an expected baseline JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from firecracker.store import EvidenceStore


def compute_scorecard(
    store: EvidenceStore,
    run_id: str,
    baseline_path: str | Path,
) -> dict[str, Any]:
    """Scores true positives, false positives, and false negatives using category/title matchers.

    Baseline JSON format:
    {
      "expected": [
        {"id": "missing-csp", "category": "security-headers", "title_contains": "CSP"}
      ]
    }
    """
    baseline = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
    expected = baseline.get("expected") or []
    actual = store.get_findings(run_id)

    matched_actual_ids: set[str] = set()
    matched_expected: list[str] = []
    missed_expected: list[str] = []

    for exp in expected:
        exp_cat = str(exp.get("category") or "").lower()
        exp_title = str(exp.get("title_contains") or "").lower()
        exp_endpoint = str(exp.get("endpoint_contains") or "").lower()
        hit = None
        for f in actual:
            cat_ok = (not exp_cat) or (exp_cat == str(f.get("category") or "").lower())
            title_ok = (not exp_title) or (exp_title in str(f.get("title") or "").lower())
            ep_ok = (not exp_endpoint) or (exp_endpoint in str(f.get("endpoint") or "").lower())
            if cat_ok and title_ok and ep_ok:
                hit = f
                break
        label = str(exp.get("id") or exp_title or exp_cat)
        if hit is not None:
            matched_expected.append(label)
            matched_actual_ids.add(str(hit["id"]))
        else:
            missed_expected.append(label)

    unmatched_actual = [f"{f['id']}: {f['title']}" for f in actual if str(f["id"]) not in matched_actual_ids]
    tp = len(matched_expected)
    fn = len(missed_expected)
    fp = len(unmatched_actual)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    return {
        "run_id": run_id,
        "baseline": str(baseline_path),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "matched_expected": matched_expected,
        "missed_expected": missed_expected,
        "unmatched_actual": unmatched_actual,
    }
