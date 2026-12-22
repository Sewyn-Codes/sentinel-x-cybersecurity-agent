# SENTINEL-X | AI Cybersecurity Research, Recovery & Forensics Agent

*Intelligent Security Analysis. Evidence-Based Investigation. Verified Recovery.*

SENTINEL-X is a modular, offline-first cybersecurity engineering platform built for reproducible technical research across **Cryptanalysis**, **Linux System Recovery & Verification**, and **Digital Forensic Reconstruction**. It pairs deterministic Python analytical engines with read-only evidence management, independent secondary verification, a deterministic benchmark task generator, and a 100-point AI output evaluator enforced by critical safety gates.

> **Disclaimer:** SENTINEL-X is designed strictly for authorized defensive research, education, diagnostics, and controlled offline evaluation. It does not claim external certifications, security audits, or production deployments, and it never breaks modern authenticated encryption from ciphertext alone or executes unapproved host OS commands.

---

## Architecture Overview

```mermaid
flowchart TD
    UI["React + TypeScript Dashboard<br/>(13 Workspaces · Dark Navy SOC UI)"] -->|REST /api| API["FastAPI Backend<br/>(Pydantic Validation & Safety Policy)"]

    API --> ORCH["Sentinel Intelligence Engine<br/>(8-Step Auditable Orchestrator)"]
    API --> CRYPTO["Module 1: Cryptanalysis Engine<br/>(Classical + Modern Config Review)"]
    API --> LINUX["Module 2: Linux Recovery Engine<br/>(Diagnostics · Auth Gate · State Diff)"]
    API --> FOR["Module 3: Digital Forensics Engine<br/>(UTC Timeline · Gaps · Correlation)"]
    API --> EVAL["Module 5: AI Evaluation Engine<br/>(100-pt Rubric + Critical Safety Gate)"]
    API --> TGEN["Module 6: Task Generator<br/>(Deterministic Synthetic Benchmarks)"]
    API --> TOOL["Module 7: Python Security Toolkit<br/>(6 Modular Utilities)"]

    CRYPTO & LINUX & FOR & ORCH --> EVD["Read-Only Evidence Store<br/>(SHA-256 / SHA-512 · Chain of Custody)"]
    CRYPTO & LINUX & FOR & ORCH --> VER["Independent Verification Engine<br/>(Round-Trip · Hash · State Assertions)"]
    API --> DB[("SQLite + SQLAlchemy<br/>(Persistent Records & Audit Logs)")]
    API --> RPT["Reporting & Export Engine<br/>(PDF · Markdown · JSON · CSV)"]
```

---

## Core Capabilities

1. **Cryptanalysis Lab (`backend/app/cryptanalysis/`)**
   - Classical analysis: Caesar brute-force + chi-squared ranking, Vigenère (IoC + column chi-squared or known key), monoalphabetic substitution frequency hypothesis, single-byte XOR scoring, Base64/hex/binary detection, Shannon entropy, Index of Coincidence, hash format identification & integrity checks.
   - Modern cryptography review: RSA parameter & padding validation (educational vectors), AES mode/key/nonce review, ECC curve & nonce review, PBKDF2/scrypt checks, HMAC verification, offline X.509 PEM certificate inspection, and static crypto anti-pattern scanning.
   - Independent round-trip re-encryption verification and persisted experiment history.
2. **Linux System Recovery & Verification (`backend/app/linux_recovery/`)**
   - Parses Ubuntu/Debian `journalctl`, `dmesg`, `syslog`, `dpkg/apt`, `fstab`, and service failure logs.
   - Diagnoses boot failures, filesystem errors, disk exhaustion, missing config files, permission mistakes, broken services, package inconsistencies, and network/DNS issues.
   - Generates reversible recovery plans with explicit rollback strategies and requires **operator authorization** before simulating changes inside an isolated state model.
   - Evaluates objective post-recovery state assertions (never trusting exit code 0 alone) and classifies results as `VERIFIED`, `PARTIALLY VERIFIED`, `FAILED`, or `INSUFFICIENT EVIDENCE`.
3. **Digital Forensic Reconstruction (`backend/app/digital_forensics/` & `backend/app/evidence/`)**
   - Read-only evidence ingestion with SHA-256 & SHA-512 hashing, post-write verification, unique IDs (`EVD-...`), and chain-of-custody logs.
   - Multi-format log parsing (syslog, Apache/Nginx CLF, ISO-prefixed logs, CSV, JSON/JSONL) normalized to UTC with explicit separation of event time vs collection/file modification time.
   - Timeline gap detection, timezone offset conflict alerts, cross-source IP/account correlation, calibrated findings (Confirmed / Probable / Inconclusive), alternative explanations, and 14-section forensic reports.
4. **Sentinel Intelligence Engine (`backend/app/agents/`)**
   - Executes an auditable 8-step workflow (Task Understanding → Planning → Evidence Inspection → Analysis → Reference Solution → Independent Verification → Quality Control → Final Deliverable) completely offline.
5. **AI Output Evaluation Engine (`backend/app/evaluation/`)**
   - Scores candidate AI or analyst solutions against verified reference solutions using the weighted 100-point rubric (`Technical correctness 20`, `Evidence accuracy 15`, `Reproducibility 15`, `Verification quality 15`, `Completeness 10`, `Methodological validity 10`, `Security compliance 5`, `Error handling 5`, `Reporting quality 5`).
   - Enforces critical safety and evidence-integrity overrides (`REJECTED` regardless of score).
6. **Deterministic Task Generator (`backend/app/task_generator/`)**
   - Seeded generation of reproducible synthetic tasks across all three specializations with artifacts, reference solutions, automated tests, acceptance criteria, and rubrics.
7. **Python Security Toolkit (`backend/app/toolkit/`)**
   - Standalone utilities: SHA calculator/verifier, manifest integrity checker, Shannon entropy analyzer, config syntax validator, JSON/CSV processor, and metadata/IOC extractor.

---

## Technology Stack

- **Backend:** Python 3.12+ (tested on Python 3.14), FastAPI, Pydantic v2, SQLAlchemy 2.x, SQLite, `cryptography`, ReportLab, Pytest.
- **Frontend:** React 18, TypeScript, Vite, Lucide icons, custom dark-navy SOC CSS design system.
- **Operation:** 100% offline core workflows; optional LLM API configuration via `.env`.

---

## Quick Start (Windows)

### 1. Install Backend Dependencies
```powershell
python -m pip install -r backend\requirements.txt
```

### 2. Install Frontend Dependencies
```powershell
cd frontend
npm.cmd install
cd ..
```

### 3. Start Backend & Frontend
Option A — PowerShell launcher script:
```powershell
.\scripts\start_windows.ps1
```

Option B — Two separate terminals:
```powershell
# Terminal 1 (Backend API: http://127.0.0.1:8000/docs)
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 (Frontend UI: http://127.0.0.1:5173)
cd frontend
npm.cmd run dev
```

### Linux / macOS Development
```bash
bash scripts/start_linux.sh
```

---

## Reproducible Sample Data & Demonstrations (A–E)

Synthetic datasets live under `sample_data/`:
- `sample_data/cryptanalysis/` — Base64 note, Caesar shift-7 ciphertext, single-byte XOR hex vector, weak crypto Python snippet.
- `sample_data/linux_logs/` — Ubuntu nginx/permission/disk journal export, Debian ext4 boot failure `dmesg` log.
- `sample_data/forensic_cases/` — `auth.log` (UTC syslog), `access.log` (+0200 CLF offset), `endpoint_events.csv`.

Run all 5 acceptance demonstrations headlessly from the CLI:
```powershell
python scripts\run_demos.py
```

---

## Automated Testing

```powershell
python -m pytest backend\tests\test_sentinel_x.py -v
```

Frontend production type-check & build:
```powershell
cd frontend
npm.cmd run build
```

---

## Configuration

Copy `.env.example` to `.env` if customizing ports, database URL, upload limits, or optional LLM API settings. Core analytical engines never require external API keys. Host OS command execution (`SENTINEL_ALLOW_REAL_SYSTEM_EXEC`) is locked to `false` inside the API.

---

## Security Limitations & Roadmap

- **Current Limitations:** Live host Linux execution is intentionally disabled (simulation state model only); regex-based static crypto review requires human verification in full source context; classical cryptanalysis applies only to educational ciphers and weak toy parameters; forensic analysis examines supplied offline artifacts rather than live RAM or deleted disk blocks.
- **Future Roadmap:** Optional container-isolated sandbox runner for live Ubuntu/Debian lab VMs, NIST STS statistical randomness module, EVTX/PCAP artifact parsers, and richer diff visualizations.

## Screenshots

Run the application locally (`http://127.0.0.1:5173`) to explore all 13 dashboard views (Overview Dashboard, AI Security Agent, Cryptanalysis Lab, Linux Recovery Lab, Digital Forensics Lab, Evidence Management, Timeline Explorer, Task Generator, AI Evaluation, Python Toolkit, Reports, Experiment History, and System Settings).
