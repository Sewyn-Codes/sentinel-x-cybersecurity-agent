"""Reusable Python Security Toolkit.

Each tool is self-contained, validates inputs, handles errors explicitly,
and returns structured deterministic output.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from pathlib import Path
from typing import Any

from app.cryptanalysis.engine import shannon_entropy, verify_hash_integrity


def tool_sha_calculator(content: str, expected_hash: str | None = None, algorithm: str = "sha256") -> dict[str, Any]:
    raw = content.encode("utf-8")
    out = {
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha512": hashlib.sha512(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),
    }
    if expected_hash:
        out["verification"] = verify_hash_integrity(raw, expected_hash, algorithm=algorithm)
    return out


def tool_file_integrity_checker(manifest_entries: list[dict[str, str]], actual_files: dict[str, str]) -> dict[str, Any]:
    """Compare a manifest of filename->sha256 against provided filename->content."""
    results = []
    for entry in manifest_entries:
        name = entry.get("filename", "")
        expected = entry.get("sha256", "").strip().lower()
        if name not in actual_files:
            results.append({"filename": name, "status": "MISSING", "expected_sha256": expected, "actual_sha256": None})
            continue
        actual = hashlib.sha256(actual_files[name].encode("utf-8")).hexdigest()
        results.append(
            {
                "filename": name,
                "status": "INTACT" if actual == expected else "MODIFIED",
                "expected_sha256": expected,
                "actual_sha256": actual,
            }
        )
    all_ok = bool(results) and all(r["status"] == "INTACT" for r in results)
    return {"checked": len(results), "all_intact": all_ok, "results": results}


def tool_entropy_analyzer(content: str) -> dict[str, Any]:
    raw = content.encode("utf-8")
    ent = shannon_entropy(raw)
    return {
        "length_bytes": len(raw),
        "unique_bytes": len(set(raw)),
        "shannon_entropy": ent,
        "normalized_entropy": round(ent / 8.0, 4) if raw else 0.0,
        "classification": (
            "LOW (structured/plaintext)" if ent < 4.5 else "MEDIUM (encoded/mixed)" if ent < 6.8 else "HIGH (compressed/encrypted/random)"
        ),
    }


def tool_config_validator(config_text: str, required_keys: list[str] | None = None) -> dict[str, Any]:
    """Validate key=value / INI / simple nginx-like configuration syntax and required directives."""
    issues = []
    parsed: dict[str, str] = {}
    open_braces = 0
    for idx, raw_line in enumerate(config_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        open_braces += line.count("{") - line.count("}")
        if open_braces < 0:
            issues.append({"line": idx, "severity": "ERROR", "message": "Unmatched closing brace '}'."})
            open_braces = 0
        if "=" in line and not line.startswith("["):
            k, _, v = line.partition("=")
            key = k.strip()
            val = v.strip()
            if not key:
                issues.append({"line": idx, "severity": "ERROR", "message": "Empty configuration key."})
            else:
                parsed[key] = val
                if re.search(r"(?i)(password|secret|token|private_key)", key) and val and val not in {"${ENV}", "REDACTED"}:
                    issues.append({"line": idx, "severity": "WARNING", "message": f"Sensitive directive '{key}' may contain an inline secret."})
        elif line.startswith("[") and not line.endswith("]"):
            issues.append({"line": idx, "severity": "ERROR", "message": "Unclosed section header bracket."})
    if open_braces > 0:
        issues.append({"line": len(config_text.splitlines()), "severity": "ERROR", "message": f"{open_braces} unclosed '{{' brace(s)."})

    for req in required_keys or []:
        if req not in parsed:
            issues.append({"line": 0, "severity": "ERROR", "message": f"Required directive '{req}' is missing."})

    return {
        "valid": not any(i["severity"] == "ERROR" for i in issues),
        "parsed_keys": sorted(parsed.keys()),
        "parsed_count": len(parsed),
        "issues": issues,
    }


def tool_json_csv_processor(raw_text: str, fmt: str = "auto") -> dict[str, Any]:
    """Parse JSON or CSV evidence datasets and return schema summary + preview rows."""
    stripped = raw_text.strip()
    detected = fmt
    if fmt == "auto":
        if stripped.startswith("{") or stripped.startswith("["):
            detected = "json"
        else:
            detected = "csv"

    if detected == "json":
        parsed = json.loads(stripped)
        records = parsed if isinstance(parsed, list) else [parsed]
        keys = sorted({k for r in records if isinstance(r, dict) for k in r.keys()})
        return {
            "format": "json",
            "record_count": len(records),
            "fields": keys,
            "preview": records[:10],
        }
    else:
        reader = csv.DictReader(io.StringIO(stripped))
        rows = list(reader)
        return {
            "format": "csv",
            "record_count": len(rows),
            "fields": list(reader.fieldnames or []),
            "preview": rows[:10],
        }


def tool_metadata_extractor(filename: str, content: str) -> dict[str, Any]:
    raw = content.encode("utf-8")
    lines = content.splitlines()
    return {
        "filename": Path(filename).name,
        "extension": Path(filename).suffix.lower(),
        "size_bytes": len(raw),
        "line_count": len(lines),
        "word_count": len(content.split()),
        "entropy": shannon_entropy(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "ip_addresses_found": sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", content)))[:50],
    }


TOOL_REGISTRY: dict[str, dict[str, Any]] = {
    "sha_calculator": {
        "name": "SHA-256 / SHA-512 Calculator & Verifier",
        "description": "Compute cryptographic hashes and optionally verify against an expected digest.",
        "sample_input": {"content": "SENTINEL-X integrity verification test vector\n", "expected_hash": "", "algorithm": "sha256"},
        "expected_fields": ["sha256", "sha512", "size_bytes"],
    },
    "entropy_analyzer": {
        "name": "Shannon Entropy Analyzer",
        "description": "Measure bits-per-byte entropy and classify plaintext, encoded, or high-entropy artifacts.",
        "sample_input": {"content": "The quick brown fox jumps over the lazy dog 1234567890."},
        "expected_fields": ["shannon_entropy", "normalized_entropy", "classification"],
    },
    "config_validator": {
        "name": "Configuration Syntax Validator",
        "description": "Validate INI/key=value/brace syntax, detect missing required directives, and flag inline secrets.",
        "sample_input": {"content": "[service]\nport=8080\nhost=127.0.0.1\nlog_level=info\n", "required_keys": ["port", "host"]},
        "expected_fields": ["valid", "parsed_keys", "issues"],
    },
    "json_csv_processor": {
        "name": "JSON / CSV Evidence Processor",
        "description": "Inspect structured CSV or JSON forensic records and extract field schemas.",
        "sample_input": {"content": "timestamp,user,action,ip\n2026-10-01T08:00:00Z,alice,login_ok,10.0.0.12\n2026-10-01T08:05:00Z,alice,sudo_cmd,10.0.0.12\n", "fmt": "auto"},
        "expected_fields": ["format", "record_count", "fields", "preview"],
    },
    "metadata_extractor": {
        "name": "Artifact Metadata & IOC Extractor",
        "description": "Extract size, entropy, SHA-256, line counts, and IPv4 indicators from text artifacts.",
        "sample_input": {"filename": "auth_excerpt.log", "content": "Oct 10 02:14:01 srv01 sshd[1024]: Failed password for invalid user admin from 198.51.100.42 port 55210 ssh2\n"},
        "expected_fields": ["filename", "size_bytes", "entropy", "sha256", "ip_addresses_found"],
    },
    "file_integrity_checker": {
        "name": "Manifest File Integrity Checker",
        "description": "Verify a collection of filename->content snapshots against a SHA-256 manifest.",
        "sample_input": {
            "manifest_entries": [{"filename": "app.conf", "sha256": hashlib.sha256(b"port=443\n").hexdigest()}],
            "actual_files": {"app.conf": "port=443\n"},
        },
        "expected_fields": ["checked", "all_intact", "results"],
    },
}


def execute_toolkit_tool(tool_id: str, params: dict[str, Any]) -> dict[str, Any]:
    if tool_id == "sha_calculator":
        return tool_sha_calculator(
            content=str(params.get("content", "")),
            expected_hash=params.get("expected_hash") or None,
            algorithm=str(params.get("algorithm", "sha256")),
        )
    if tool_id == "entropy_analyzer":
        return tool_entropy_analyzer(str(params.get("content", "")))
    if tool_id == "config_validator":
        req = params.get("required_keys") or []
        if isinstance(req, str):
            req = [x.strip() for x in req.split(",") if x.strip()]
        return tool_config_validator(str(params.get("content", "")), required_keys=req)
    if tool_id == "json_csv_processor":
        return tool_json_csv_processor(str(params.get("content", "")), fmt=str(params.get("fmt", "auto")))
    if tool_id == "metadata_extractor":
        return tool_metadata_extractor(str(params.get("filename", "artifact.txt")), str(params.get("content", "")))
    if tool_id == "file_integrity_checker":
        return tool_file_integrity_checker(
            manifest_entries=list(params.get("manifest_entries", [])),
            actual_files=dict(params.get("actual_files", {})),
        )
    raise ValueError(f"Unknown toolkit utility: '{tool_id}'")
