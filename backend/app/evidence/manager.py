"""Evidence Manager: read-only ingestion, SHA-256/SHA-512 hashing, metadata, integrity verification, and chain of custody."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.models import CustodyLog, EvidenceItem
from app.security.safety import (
    ensure_within_directory,
    record_audit_event,
    set_file_read_only,
    utc_now,
    validate_upload,
)


def compute_hashes(data: bytes) -> dict[str, str]:
    """Compute SHA-256 and SHA-512 digests independently from raw bytes."""
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
    }


def compute_file_hashes_streaming(path: Path, chunk_size: int = 65536) -> dict[str, str]:
    """Compute SHA-256 and SHA-512 by streaming file contents from disk."""
    h256 = hashlib.sha256()
    h512 = hashlib.sha512()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h256.update(chunk)
            h512.update(chunk)
    return {"sha256": h256.hexdigest(), "sha512": h512.hexdigest()}


def extract_basic_metadata(filename: str, content: bytes) -> dict[str, Any]:
    """Extract deterministic metadata without modifying artifact content."""
    media_type, _ = mimetypes.guess_type(filename)
    is_utf8 = True
    line_count = 0
    try:
        text = content.decode("utf-8")
        line_count = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
    except UnicodeDecodeError:
        is_utf8 = False
        text = ""

    return {
        "original_filename": filename,
        "extension": Path(filename).suffix.lower(),
        "media_type": media_type or ("text/plain" if is_utf8 else "application/octet-stream"),
        "size_bytes": len(content),
        "is_valid_utf8": is_utf8,
        "line_count": line_count if is_utf8 else None,
        "null_byte_count": content.count(b"\x00"),
        "preview_excerpt": text[:240] if is_utf8 else content[:64].hex(),
    }


def ingest_evidence(
    db: Session,
    filename: str,
    content: bytes,
    source_type: str = "uploaded_artifact",
    actor: str = "analyst",
    investigation_id: str | None = None,
    notes: str = "",
) -> EvidenceItem:
    """Safely ingest an artifact as immutable read-only evidence with chain-of-custody."""
    settings.ensure_directories()
    safe_name = validate_upload(filename, content, settings.max_upload_bytes)
    evidence_id = f"EVD-{uuid.uuid4().hex[:10].upper()}"
    hashes = compute_hashes(content)
    metadata = extract_basic_metadata(filename, content)
    if notes:
        metadata["ingestion_notes"] = notes

    target_dir = ensure_within_directory(settings.evidence_dir, settings.evidence_dir / evidence_id)
    target_dir.mkdir(parents=True, exist_ok=False)
    stored_path = ensure_within_directory(target_dir, target_dir / safe_name)

    with stored_path.open("wb") as fh:
        fh.write(content)

    # Independent verification immediately after write
    disk_hashes = compute_file_hashes_streaming(stored_path)
    if disk_hashes["sha256"] != hashes["sha256"] or disk_hashes["sha512"] != hashes["sha512"]:
        raise RuntimeError("Post-write hash verification failed for ingested evidence.")

    set_file_read_only(stored_path)
    now = utc_now()
    metadata["stored_mtime_utc"] = datetime.fromtimestamp(stored_path.stat().st_mtime, tz=timezone.utc).isoformat()
    metadata["collection_time_utc"] = now.isoformat()

    item = EvidenceItem(
        id=evidence_id,
        investigation_id=investigation_id,
        filename=safe_name,
        stored_path=str(stored_path),
        media_type=metadata["media_type"],
        source_type=source_type,
        size_bytes=len(content),
        sha256=hashes["sha256"],
        sha512=hashes["sha512"],
        read_only=True,
        status="INTACT",
        metadata_json=metadata,
        acquired_at=now,
        last_verified_at=now,
        created_at=now,
    )
    db.add(item)
    db.flush()
    db.add(
        CustodyLog(
            evidence_id=evidence_id,
            action="INGEST",
            actor=actor,
            detail=f"Ingested '{safe_name}' ({len(content)} bytes), SHA-256={hashes['sha256'][:16]}..., stored read-only and verified post-write.",
            integrity_ok=True,
            timestamp=now,
        )
    )
    db.commit()
    db.refresh(item)
    record_audit_event(
        db,
        event_type="EVIDENCE_INGESTED",
        component="evidence_manager",
        message=f"Evidence {evidence_id} ({safe_name}) acquired and verified.",
        actor=actor,
        details={"evidence_id": evidence_id, "sha256": hashes["sha256"], "size_bytes": len(content)},
    )
    return item


def verify_evidence_integrity(db: Session, evidence_id: str, actor: str = "verifier") -> dict[str, Any]:
    """Re-hash stored evidence from disk and compare against recorded acquisition hashes."""
    item = db.get(EvidenceItem, evidence_id)
    if not item:
        raise KeyError(f"Evidence item '{evidence_id}' not found.")

    path = Path(item.stored_path)
    now = utc_now()
    if not path.exists():
        item.status = "MISSING"
        item.last_verified_at = now
        db.add(
            CustodyLog(
                evidence_id=evidence_id,
                action="HASH_VERIFY",
                actor=actor,
                detail=f"Evidence file missing at {path}.",
                integrity_ok=False,
                timestamp=now,
            )
        )
        db.commit()
        return {
            "evidence_id": evidence_id,
            "filename": item.filename,
            "status": "MISSING",
            "integrity_ok": False,
            "recorded_sha256": item.sha256,
            "actual_sha256": None,
            "recorded_sha512": item.sha512,
            "actual_sha512": None,
            "verified_at": now.isoformat(),
        }

    actual = compute_file_hashes_streaming(path)
    ok = actual["sha256"] == item.sha256 and actual["sha512"] == item.sha512
    item.status = "INTACT" if ok else "TAMPERED"
    item.last_verified_at = now

    db.add(
        CustodyLog(
            evidence_id=evidence_id,
            action="HASH_VERIFY",
            actor=actor,
            detail=(
                "SHA-256 and SHA-512 match acquisition manifest."
                if ok
                else "ALERT: Hash mismatch detected against acquisition manifest!"
            ),
            integrity_ok=ok,
            timestamp=now,
        )
    )
    db.commit()

    return {
        "evidence_id": evidence_id,
        "filename": item.filename,
        "status": item.status,
        "integrity_ok": ok,
        "recorded_sha256": item.sha256,
        "actual_sha256": actual["sha256"],
        "recorded_sha512": item.sha512,
        "actual_sha512": actual["sha512"],
        "size_bytes": path.stat().st_size,
        "verified_at": now.isoformat(),
    }


def read_evidence_bytes(db: Session, evidence_id: str, actor: str = "analyst", purpose: str = "analysis") -> bytes:
    """Read evidence strictly read-only and log custody access."""
    item = db.get(EvidenceItem, evidence_id)
    if not item:
        raise KeyError(f"Evidence item '{evidence_id}' not found.")
    path = Path(item.stored_path)
    if not path.exists():
        raise FileNotFoundError(f"Stored evidence file for '{evidence_id}' is missing.")
    data = path.read_bytes()
    db.add(
        CustodyLog(
            evidence_id=evidence_id,
            action="ANALYZE",
            actor=actor,
            detail=f"Read-only access for: {purpose}",
            integrity_ok=hashlib.sha256(data).hexdigest() == item.sha256,
            timestamp=utc_now(),
        )
    )
    db.commit()
    return data


def read_evidence_text(db: Session, evidence_id: str, actor: str = "analyst", purpose: str = "analysis") -> str:
    return read_evidence_bytes(db, evidence_id, actor=actor, purpose=purpose).decode("utf-8", errors="replace")


def generate_evidence_manifest(db: Session, evidence_ids: list[str] | None = None) -> dict[str, Any]:
    """Generate a reproducible JSON evidence manifest with integrity verification."""
    stmt = select(EvidenceItem).order_by(EvidenceItem.created_at.asc())
    if evidence_ids:
        stmt = stmt.where(EvidenceItem.id.in_(evidence_ids))
    items = db.scalars(stmt).all()

    records = []
    for item in items:
        verification = verify_evidence_integrity(db, item.id, actor="manifest-generator")
        records.append(
            {
                "evidence_id": item.id,
                "filename": item.filename,
                "source_type": item.source_type,
                "media_type": item.media_type,
                "size_bytes": item.size_bytes,
                "sha256": item.sha256,
                "sha512": item.sha512,
                "read_only": item.read_only,
                "acquired_at": item.acquired_at.isoformat() if item.acquired_at else None,
                "status": verification["status"],
                "integrity_ok": verification["integrity_ok"],
            }
        )

    payload = {
        "manifest_id": f"MAN-{uuid.uuid4().hex[:8].upper()}",
        "generated_at": utc_now().isoformat(),
        "total_items": len(records),
        "all_intact": all(r["integrity_ok"] for r in records) if records else False,
        "entries": records,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    return payload


def serialize_evidence(item: EvidenceItem, custody_logs: list[CustodyLog] | None = None) -> dict[str, Any]:
    result = {
        "id": item.id,
        "investigation_id": item.investigation_id,
        "filename": item.filename,
        "media_type": item.media_type,
        "source_type": item.source_type,
        "size_bytes": item.size_bytes,
        "sha256": item.sha256,
        "sha512": item.sha512,
        "read_only": item.read_only,
        "status": item.status,
        "metadata": item.metadata_json or {},
        "acquired_at": item.acquired_at.isoformat() if item.acquired_at else None,
        "last_verified_at": item.last_verified_at.isoformat() if item.last_verified_at else None,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }
    if custody_logs is not None:
        result["custody_logs"] = [
            {
                "id": log.id,
                "action": log.action,
                "actor": log.actor,
                "detail": log.detail,
                "integrity_ok": log.integrity_ok,
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            }
            for log in custody_logs
        ]
    return result
