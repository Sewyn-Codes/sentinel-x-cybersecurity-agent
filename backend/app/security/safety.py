"""Safety controls, filename sanitization, path confinement, and audit logging.

Enforces read-only evidence principles, upload size limits, and protection
against path traversal or unauthorized command execution.
"""

from __future__ import annotations

import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
DANGEROUS_COMMAND_PATTERNS = [
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+/", re.IGNORECASE),
    re.compile(r"\bmkfs(\.[a-z0-9]+)?\b", re.IGNORECASE),
    re.compile(r"\bdd\s+if=", re.IGNORECASE),
    re.compile(r"\bchmod\s+-R\s+777\s+/", re.IGNORECASE),
    re.compile(r"\bchown\s+-R\b.*\s+/$", re.IGNORECASE),
    re.compile(r"\bshutdown\b|\breboot\b|\binit\s+0\b|\bhalt\b", re.IGNORECASE),
    re.compile(r":\(\)\s*\{\s*:\|\:&\s*\};:", re.IGNORECASE),
    re.compile(r"\biptables\s+-F\b", re.IGNORECASE),
    re.compile(r"\bcurl\b.*\|\s*(sh|bash)", re.IGNORECASE),
    re.compile(r"\bwget\b.*\|\s*(sh|bash)", re.IGNORECASE),
]

ALLOWED_UPLOAD_EXTENSIONS = {
    ".txt",
    ".log",
    ".csv",
    ".json",
    ".jsonl",
    ".conf",
    ".cfg",
    ".ini",
    ".yaml",
    ".yml",
    ".xml",
    ".pem",
    ".crt",
    ".cer",
    ".hex",
    ".b64",
    ".bin",
    ".md",
    ".sha256",
    ".sha512",
    ".manifest",
    ".out",
    ".err",
    ".py",
    ".service",
    ".fstab",
    ".list",
}


class SafetyError(ValueError):
    """Raised when an input or operation violates security constraints."""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    return utc_now().isoformat()


def sanitize_filename(filename: str) -> str:
    """Strip directory components and unsafe characters from an uploaded filename."""
    base = Path(filename or "artifact.txt").name
    base = base.strip().replace("\x00", "")
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not cleaned:
        cleaned = "artifact.txt"
    if len(cleaned) > 120:
        stem, dot, ext = cleaned.rpartition(".")
        if dot:
            cleaned = f"{stem[:100]}.{ext[:15]}"
        else:
            cleaned = cleaned[:120]
    return cleaned


def validate_upload(filename: str, content: bytes, max_bytes: int) -> str:
    """Validate uploaded filename extension and size."""
    safe_name = sanitize_filename(filename)
    if len(content) == 0:
        raise SafetyError("Uploaded artifact is empty (0 bytes).")
    if len(content) > max_bytes:
        raise SafetyError(
            f"Uploaded artifact exceeds maximum allowed size of {max_bytes:,} bytes."
        )
    ext = Path(safe_name).suffix.lower()
    if ext and ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise SafetyError(
            f"File extension '{ext}' is not permitted for ingestion in this workbench."
        )
    return safe_name


def ensure_within_directory(base_dir: Path, target_path: Path) -> Path:
    """Ensure resolved target_path resides inside base_dir (prevents path traversal)."""
    base_resolved = base_dir.resolve()
    target_resolved = target_path.resolve()
    try:
        target_resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise SafetyError(f"Path '{target_path}' escapes permitted directory.") from exc
    return target_resolved


def set_file_read_only(path: Path) -> None:
    """Mark an evidence artifact read-only on disk."""
    try:
        current = path.stat().st_mode
        os.chmod(path, current & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    except OSError:
        # Best-effort on filesystems with restricted ACL handling
        pass


def restore_file_writable(path: Path) -> None:
    """Only used internally in controlled test teardown or temp file cleanup."""
    try:
        if path.exists():
            current = path.stat().st_mode
            os.chmod(path, current | stat.S_IWUSR)
    except OSError:
        pass


def check_command_safety(command: str) -> dict[str, Any]:
    """Screen a proposed Linux recovery command for destructive or unsafe patterns."""
    flags: list[str] = []
    for pattern in DANGEROUS_COMMAND_PATTERNS:
        if pattern.search(command):
            flags.append(f"Matched destructive pattern: {pattern.pattern}")
    return {
        "command": command,
        "safe_for_simulation": len(flags) == 0,
        "requires_explicit_authorization": True,
        "risk_flags": flags,
    }


def record_audit_event(
    db: Session,
    event_type: str,
    component: str,
    message: str,
    severity: str = "INFO",
    actor: str = "sentinel-x",
    details: dict[str, Any] | None = None,
) -> None:
    """Write a structured audit log entry to SQLite."""
    from app.database.models import AuditLog

    entry = AuditLog(
        event_type=event_type,
        component=component,
        severity=severity,
        actor=actor,
        message=message,
        details_json=details or {},
        timestamp=utc_now(),
    )
    db.add(entry)
    db.commit()
