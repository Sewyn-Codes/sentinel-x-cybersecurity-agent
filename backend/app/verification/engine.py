"""Independent Verification Engine: validates results via secondary methods."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any


def verify_sha256_independent(raw_bytes: bytes, claimed_sha256: str) -> dict[str, Any]:
    """Recompute SHA-256 independently using chunked incremental hashing."""
    h = hashlib.sha256()
    for offset in range(0, len(raw_bytes), 1024):
        h.update(raw_bytes[offset : offset + 1024])
    actual = h.hexdigest()
    expected = claimed_sha256.strip().lower()
    return {
        "check": "independent_sha256_recompute",
        "passed": actual == expected,
        "expected": expected,
        "actual": actual,
    }


def verify_timeline_timestamps(events: list[dict[str, Any]], raw_sources: dict[str, str]) -> dict[str, Any]:
    """Spot-check parsed timeline events: chronological ordering, valid ISO UTC timestamps, and source line presence."""
    if not events:
        return {
            "check": "timeline_verification",
            "passed": False,
            "reason": "No parsed timeline events available to verify.",
            "checked_count": 0,
        }

    parsed_times: list[datetime] = []
    iso_valid = 0
    source_backed = 0
    for ev in events:
        ts = ev.get("timestamp_utc")
        if ts:
            try:
                parsed_times.append(datetime.fromisoformat(ts.replace("Z", "+00:00")))
                iso_valid += 1
            except ValueError:
                pass
        src_id = ev.get("evidence_id")
        raw_excerpt = (ev.get("raw_line") or "").strip()
        if src_id and src_id in raw_sources and raw_excerpt and raw_excerpt[:40] in raw_sources[src_id]:
            source_backed += 1

    ordered = all(parsed_times[i] <= parsed_times[i + 1] for i in range(len(parsed_times) - 1))
    total = len(events)
    return {
        "check": "timeline_verification",
        "passed": iso_valid == total and ordered and source_backed == total,
        "checked_count": total,
        "valid_utc_timestamps": iso_valid,
        "chronologically_ordered": ordered,
        "verified_against_raw_source": source_backed,
    }


def verify_recovery_state_assertions(post_state: dict[str, Any], assertions: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate structured recovery verification assertions against a post-recovery state snapshot."""
    results = []
    for assertion in assertions:
        check_id = assertion.get("id", "check")
        category = assertion.get("category", "state")
        path = assertion.get("path", "")
        operator = assertion.get("operator", "equals")
        expected = assertion.get("expected")
        actual = _resolve_dot_path(post_state, path)

        passed = False
        if operator == "equals":
            passed = actual == expected
        elif operator == "not_equals":
            passed = actual != expected
        elif operator == "contains":
            passed = expected in str(actual) if actual is not None else False
        elif operator == "not_contains":
            passed = expected not in str(actual) if actual is not None else True
        elif operator == "less_than":
            passed = isinstance(actual, (int, float)) and isinstance(expected, (int, float)) and actual < expected
        elif operator == "greater_than":
            passed = isinstance(actual, (int, float)) and isinstance(expected, (int, float)) and actual > expected
        elif operator == "exists":
            passed = actual is not None and actual is not False
        elif operator == "regex":
            passed = bool(actual is not None and re.search(str(expected), str(actual)))

        results.append(
            {
                "id": check_id,
                "category": category,
                "description": assertion.get("description", path),
                "path": path,
                "operator": operator,
                "expected": expected,
                "actual": actual,
                "passed": passed,
            }
        )

    passed_count = sum(1 for r in results if r["passed"])
    total = len(results)
    return {
        "total_checks": total,
        "passed_checks": passed_count,
        "failed_checks": total - passed_count,
        "pass_rate": round(passed_count / total, 4) if total else 0.0,
        "all_passed": total > 0 and passed_count == total,
        "details": results,
    }


def _resolve_dot_path(obj: dict[str, Any], path: str) -> Any:
    current: Any = obj
    for key in path.split("."):
        if isinstance(current, dict) and key in current:
            current = current[key]
        else:
            return None
    return current
