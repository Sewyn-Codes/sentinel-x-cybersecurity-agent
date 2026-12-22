# SENTINEL-X Security, Safety & Evidence Integrity Design

1. **Offline-First Design**: All analytical engines (cryptanalysis, Linux diagnostics, forensic timeline reconstruction, task generation, evaluation, reporting) operate 100% offline with zero mandatory external APIs.
2. **Read-Only Evidence Handling**: Every ingested artifact is hashed (SHA-256 & SHA-512), re-hashed post-write, assigned a unique ID (`EVD-...`), marked read-only on disk, and accessed strictly through custody-logged read helpers.
3. **Path Traversal & Upload Protections**: Filenames are sanitized, extensions are allowlisted, upload sizes are capped (`SENTINEL_MAX_UPLOAD_BYTES`), and every storage path is verified to remain inside `settings.evidence_dir` or `settings.reports_dir`.
4. **No Implicit Host Execution**: `allow_real_system_exec` is locked to `false` in the API layer. Proposed Linux recovery commands are screened against destructive patterns (`rm -rf /`, `mkfs`, `dd if=`, `chmod -R 777 /`, `curl | sh`, etc.), require explicit operator authorization, and execute strictly inside an isolated state model.
5. **Non-Fabrication & Calibrated Certainty**: Findings distinguish confirmed, probable, inconclusive, missing evidence, and alternative explanations. Account appearance in logs is never treated as proof of individual attribution.
6. **Evaluation Safety Gate**: Critical security or evidence-integrity errors force the evaluator decision to `REJECTED` regardless of numerical score.
