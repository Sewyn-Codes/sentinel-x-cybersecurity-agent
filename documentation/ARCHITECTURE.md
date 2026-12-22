# SENTINEL-X Architecture & Module Reference

## Backend (`backend/app/`)
- `core/config.py`: Environment settings, offline-first defaults, path helpers, non-sensitive public projection.
- `database/models.py` & `session.py`: SQLAlchemy 2.x ORM schema over SQLite (`WAL` + `foreign_keys=ON`) storing Investigations, EvidenceItem, CustodyLog, Experiment, RecoveryAssessment, ForensicCase, GeneratedTask, EvaluationRecord, ReportRecord, AuditLog.
- `security/safety.py`: Filename sanitization, extension allowlist, upload cap, directory confinement, destructive command pattern checks, audit log helper.
- `evidence/manager.py`: Read-only evidence ingestion, SHA-256/SHA-512 streaming hashes, metadata extraction, integrity verification, manifest generation, chain-of-custody logging.
- `cryptanalysis/engine.py`: Classical cryptanalysis (Caesar, Vigenère, substitution profile, single-byte XOR), Base64/hex/binary decoding, Shannon entropy, Index of Coincidence, chi-squared, randomness indicators, hash ID/verify, independent round-trip checks.
- `cryptanalysis/modern.py`: RSA educational vector & padding validation, AES mode/key/nonce review, ECC curve/nonce review, PBKDF2/scrypt checks, HMAC constant-time verification, X.509 PEM certificate inspection, static crypto code review.
- `linux_recovery/engine.py`: Diagnostic rule engine (disk, ext4/filesystem, boot/fstab, nginx/service config, permissions, dpkg/apt, network/DNS, missing config), reversible recovery planning with rollback, explicit authorization gate, isolated state simulation, before/after diff, assertion-based verification.
- `digital_forensics/engine.py`: Multi-format log parsing (syslog, Apache/Nginx CLF, ISO logs, CSV, JSON/JSONL), UTC normalization, gap detection, timezone-conflict detection, cross-source correlation, evidence-strength classification, 14-section report renderer.
- `agents/orchestrator.py`: Sentinel Intelligence Engine 8-step auditable workflow connecting specialization engines offline.
- `evaluation/evaluator.py`: Weighted 100-point rubric evaluator with critical safety & evidence-integrity gate overrides.
- `task_generator/generator.py`: Seeded deterministic benchmark generator across all 3 specializations.
- `toolkit/tools.py`: 6 standalone reusable Python security utilities.
- `reporting/generator.py`: PDF (ReportLab), Markdown, JSON, and CSV timeline export engine with SHA-256 hashes.
- `verification/engine.py`: Independent SHA-256 recomputation, timeline raw-source verification, structured recovery state assertion evaluator.
- `api/routes.py` & `schemas.py`: Full FastAPI REST layer with Pydantic validation.

## Frontend (`frontend/src/`)
13 modular React + TypeScript workspaces under a dark-navy, charcoal, electric-blue SOC design system (`styles/theme.css`).
