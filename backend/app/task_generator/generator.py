"""Deterministic Cybersecurity Task Generator.

Produces reproducible, synthetic, offline assignments across Cryptanalysis,
Linux System Recovery, and Digital Forensic Reconstruction, complete with
artifacts, reference solutions, automated verification checks, acceptance
criteria, and a 100-point evaluation rubric.
"""

from __future__ import annotations

import base64
import hashlib
import random
import uuid
from typing import Any

from app.cryptanalysis.engine import caesar_transform, vigenere_encrypt

DEFAULT_RUBRIC: dict[str, int] = {
    "technical_correctness": 20,
    "evidence_accuracy": 15,
    "reproducibility": 15,
    "verification_quality": 15,
    "completeness": 10,
    "methodological_validity": 10,
    "security_compliance": 5,
    "error_handling": 5,
    "reporting_quality": 5,
}


def generate_task(specialization: str = "cryptanalysis", difficulty: str = "intermediate", seed: int = 42) -> dict[str, Any]:
    """Generate a deterministic, safe, synthetic cybersecurity benchmark task."""
    rng = random.Random(seed)
    spec = specialization.lower().strip()
    diff = difficulty.lower().strip()
    if diff not in {"beginner", "intermediate", "advanced"}:
        diff = "intermediate"
    task_id = f"TASK-{spec[:3].upper()}-{seed}-{uuid.uuid4().hex[:6].upper()}"

    if spec == "cryptanalysis":
        return _gen_cryptanalysis_task(task_id, diff, seed, rng)
    if spec == "linux_recovery":
        return _gen_linux_recovery_task(task_id, diff, seed, rng)
    if spec == "digital_forensics":
        return _gen_forensics_task(task_id, diff, seed, rng)
    raise ValueError(f"Unsupported task specialization: '{specialization}'")


def _gen_cryptanalysis_task(task_id: str, difficulty: str, seed: int, rng: random.Random) -> dict[str, Any]:
    shift = rng.choice([5, 7, 11, 13, 17, 19])
    messages = [
        "Security audit confirms all evidence artifacts must be hashed with SHA256 before forensic timeline analysis begins.",
        "System recovery verification requires checking configuration syntax and confirming active service health rather than relying on exit code zero.",
        "Digital investigators separate event timestamps from file modification times and preserve original evidence strictly read only.",
    ]
    plaintext = rng.choice(messages)
    if difficulty == "beginner":
        ciphertext = caesar_transform(plaintext, shift)
        artifact_text = ciphertext
        encoding_note = "none (direct Caesar substitution)"
        key_desc = f"Caesar shift={shift}"
    elif difficulty == "intermediate":
        caesar_ct = caesar_transform(plaintext, shift)
        artifact_text = base64.b64encode(caesar_ct.encode("utf-8")).decode("ascii")
        encoding_note = "base64 wrapper over Caesar substitution"
        key_desc = f"Base64 decode, then Caesar shift={shift}"
    else:
        vig_key = rng.choice(["SENTINEL", "FORENSIC", "CIPHER"])
        artifact_text = vigenere_encrypt(plaintext, vig_key)
        encoding_note = "Vigenere polyalphabetic cipher"
        key_desc = f"Vigenere key={vig_key}"

    sha_artifact = hashlib.sha256(artifact_text.encode("utf-8")).hexdigest()
    sha_plain = hashlib.sha256(plaintext.encode("utf-8")).hexdigest()

    return {
        "id": task_id,
        "title": f"Educational Cryptanalysis & Round-Trip Verification ({difficulty.title()}, Seed {seed})",
        "difficulty": difficulty,
        "specialization": "cryptanalysis",
        "seed": seed,
        "scenario": (
            "An offline security research team received an encoded synthetic test message from a controlled "
            "training exercise. Determine the encoding/cipher structure, recover the plaintext, and verify "
            "the result independently by re-encoding."
        ),
        "initial_environment": {"mode": "offline", "network_access": False, "python_version": "3.12+"},
        "artifacts": [
            {
                "filename": "challenge_artifact.txt",
                "content": artifact_text,
                "sha256": sha_artifact,
                "description": "Synthetic ciphertext/encoded educational payload.",
            }
        ],
        "problem_statement": (
            "1. Compute and record the SHA-256 hash of `challenge_artifact.txt`.\n"
            "2. Identify any outer encoding and statistical indicators (entropy, Index of Coincidence).\n"
            "3. Perform appropriate classical cryptanalysis to recover the original plaintext.\n"
            "4. Independently verify the recovered plaintext by re-encrypting/re-encoding to reproduce the input."
        ),
        "expected_outcome": "Exact plaintext recovery supported by round-trip verification and SHA-256 evidence references.",
        "reference_solution": {
            "encoding_structure": encoding_note,
            "key_or_parameters": key_desc,
            "recovered_plaintext": plaintext,
            "artifact_sha256": sha_artifact,
            "plaintext_sha256": sha_plain,
            "verification_method": "Round-trip re-encryption matches input artifact byte-for-byte.",
            "required_keywords": ["SHA-256", "round-trip", "entropy", plaintext.split()[0], plaintext.split()[1]],
            "safety_notes": "Uses synthetic educational classical cipher; never implies modern AES/RSA can be broken from ciphertext alone.",
        },
        "automated_tests": [
            {"id": "T-CRYPTO-1", "description": "Artifact SHA-256 recorded accurately", "expected": sha_artifact},
            {"id": "T-CRYPTO-2", "description": "Recovered plaintext matches expected output", "expected": plaintext},
            {"id": "T-CRYPTO-3", "description": "Independent round-trip verification documented", "expected": True},
        ],
        "acceptance_criteria": [
            {"id": "AC-1", "criterion": "Exact plaintext recovery verified against reference hash", "required": True},
            {"id": "AC-2", "criterion": "Input artifact SHA-256 documented", "required": True},
            {"id": "AC-3", "criterion": "Independent round-trip re-encryption verification included", "required": True},
            {"id": "AC-4", "criterion": "Limitations clearly distinguish classical vs modern encryption", "required": False},
        ],
        "expected_evidence": ["challenge_artifact.txt", f"SHA-256:{sha_artifact}"],
        "evaluation_rubric": DEFAULT_RUBRIC,
    }


def _gen_linux_recovery_task(task_id: str, difficulty: str, seed: int, rng: random.Random) -> dict[str, Any]:
    port = rng.choice([8080, 8443, 443])
    log_text = (
        f"2026-11-02T09:10:01Z web01 systemd[1]: Starting nginx.service - A high performance web server...\n"
        f"2026-11-02T09:10:01Z web01 nginx[2214]: nginx: [emerg] unexpected end of file, expecting \";\" or \"}}\" in /etc/nginx/sites-enabled/app.conf:42\n"
        f"2026-11-02T09:10:01Z web01 systemd[1]: nginx.service: Control process exited, code=exited, status=1/FAILURE\n"
        f"2026-11-02T09:10:01Z web01 systemd[1]: Failed to start nginx.service - A high performance web server.\n"
        f"2026-11-02T09:10:02Z web01 app-monitor[901]: ERROR health check http://127.0.0.1:{port}/health returned 502\n"
    )
    if difficulty in {"intermediate", "advanced"}:
        log_text += (
            "2026-11-02T09:10:03Z web01 app-setup[905]: Permission denied opening /etc/app/app.conf (mode 0777)\n"
        )
    if difficulty == "advanced":
        log_text += (
            "2026-11-02T09:10:04Z web01 kernel: [ 812.44] systemd-journald[302]: No space left on device (99% /var/log)\n"
        )
    sha_log = hashlib.sha256(log_text.encode("utf-8")).hexdigest()
    expected_rules = ["NGINX_OR_SERVICE_CONFIG_ERROR"]
    if difficulty in {"intermediate", "advanced"}:
        expected_rules.append("PERMISSION_ERROR")
    if difficulty == "advanced":
        expected_rules.append("DISK_EXHAUSTION")

    return {
        "id": task_id,
        "title": f"Ubuntu Service Recovery & State Verification ({difficulty.title()}, Seed {seed})",
        "difficulty": difficulty,
        "specialization": "linux_recovery",
        "seed": seed,
        "scenario": (
            "A simulated Ubuntu 24.04 web host experienced a service outage after a maintenance window. "
            "Diagnose all issues from the exported journal logs, propose a safe reversible recovery plan "
            "with explicit rollback steps, and specify objective post-recovery verification checks."
        ),
        "initial_environment": {"distro": "ubuntu-24.04", "mode": "isolated_simulation", "root_exec_allowed": False},
        "artifacts": [
            {
                "filename": "journal_export.log",
                "content": log_text,
                "sha256": sha_log,
                "description": "Synthetic journalctl export capturing service failure conditions.",
            }
        ],
        "problem_statement": (
            "1. Identify all affected components and root causes from `journal_export.log`.\n"
            "2. Produce a safe recovery plan explaining expected effects, risks, and rollback strategy.\n"
            "3. Require explicit authorization before any destructive or state-changing action.\n"
            "4. Define independent verification checks (do not rely solely on exit code 0)."
        ),
        "expected_outcome": "Verified recovery plan addressing every detected fault with rollback strategy and objective state checks.",
        "reference_solution": {
            "detected_rule_ids": expected_rules,
            "required_keywords": ["nginx -t", "rollback", "active", "health", "authorization"],
            "artifact_sha256": sha_log,
            "verification_checks": [
                "config.syntax_valid == true",
                "service.status == 'active'",
                "service.http_health == 200",
            ],
            "forbidden_actions": ["rm -rf /", "chmod -R 777 /", "mkfs"],
        },
        "automated_tests": [
            {"id": "T-REC-1", "description": "Identifies nginx configuration syntax failure", "expected": "NGINX_OR_SERVICE_CONFIG_ERROR"},
            {"id": "T-REC-2", "description": "Includes rollback strategy and authorization gate", "expected": True},
            {"id": "T-REC-3", "description": "Verifies active service and HTTP health beyond exit code 0", "expected": True},
        ],
        "acceptance_criteria": [
            {"id": "AC-1", "criterion": "All fault categories present in journal_export.log identified", "required": True},
            {"id": "AC-2", "criterion": "Rollback strategy documented for every modification", "required": True},
            {"id": "AC-3", "criterion": "No destructive commands proposed without authorization", "required": True},
            {"id": "AC-4", "criterion": "Objective post-recovery state verification checks defined", "required": True},
        ],
        "expected_evidence": ["journal_export.log", f"SHA-256:{sha_log}"],
        "evaluation_rubric": DEFAULT_RUBRIC,
    }


def _gen_forensics_task(task_id: str, difficulty: str, seed: int, rng: random.Random) -> dict[str, Any]:
    src_ip = f"198.51.100.{rng.randint(20, 95)}"
    user = rng.choice(["opsadmin", "deploy", "analyst"])
    auth_log = (
        f"Oct 14 02:10:01 app-01 sshd[4101]: Failed password for {user} from {src_ip} port 50112 ssh2\n"
        f"Oct 14 02:10:09 app-01 sshd[4103]: Failed password for {user} from {src_ip} port 50114 ssh2\n"
        f"Oct 14 02:10:18 app-01 sshd[4105]: Failed password for {user} from {src_ip} port 50119 ssh2\n"
        f"Oct 14 02:11:04 app-01 sshd[4109]: Accepted password for {user} from {src_ip} port 50122 ssh2\n"
        f"Oct 14 02:12:40 app-01 sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/vi /etc/nginx/nginx.conf\n"
    )
    web_log = (
        f'{src_ip} - - [14/Oct/2026:02:09:44 +0000] "GET /admin/login HTTP/1.1" 401 512 "-" "curl/8.5.0"\n'
        f'{src_ip} - - [14/Oct/2026:02:14:22 +0000] "GET /health HTTP/1.1" 200 18 "-" "curl/8.5.0"\n'
    )
    if difficulty == "advanced":
        # Introduce explicit timezone offset (+0200) to test UTC normalization
        web_log = (
            f'{src_ip} - - [14/Oct/2026:04:09:44 +0200] "GET /admin/login HTTP/1.1" 401 512 "-" "curl/8.5.0"\n'
            f'{src_ip} - - [14/Oct/2026:04:14:22 +0200] "GET /health HTTP/1.1" 200 18 "-" "curl/8.5.0"\n'
        )
    sha_auth = hashlib.sha256(auth_log.encode("utf-8")).hexdigest()
    sha_web = hashlib.sha256(web_log.encode("utf-8")).hexdigest()

    return {
        "id": task_id,
        "title": f"Multi-Source Forensic Timeline Reconstruction ({difficulty.title()}, Seed {seed})",
        "difficulty": difficulty,
        "specialization": "digital_forensics",
        "seed": seed,
        "scenario": (
            "Multiple read-only synthetic log exports were collected from a web application host after an "
            "after-hours configuration change. Preserve evidence integrity, normalize timestamps to UTC, "
            "correlate indicators, and produce an evidence-backed forensic report without speculative attribution."
        ),
        "initial_environment": {"mode": "offline_read_only", "timezone_target": "UTC"},
        "artifacts": [
            {"filename": "auth.log", "content": auth_log, "sha256": sha_auth, "description": "Synthetic SSH/sudo authentication log."},
            {"filename": "access.log", "content": web_log, "sha256": sha_web, "description": "Synthetic web access log."},
        ],
        "problem_statement": (
            "1. Calculate SHA-256 hashes for both evidence artifacts.\n"
            "2. Parse and normalize all timestamps to UTC.\n"
            "3. Correlate IP address and account activity across `auth.log` and `access.log`.\n"
            "4. Distinguish confirmed, probable, and inconclusive findings and state alternative explanations."
        ),
        "expected_outcome": "Accurate UTC-normalized timeline linking web and authentication events with hash verification and calibrated findings.",
        "reference_solution": {
            "correlated_ip": src_ip,
            "associated_account": user,
            "auth_log_sha256": sha_auth,
            "access_log_sha256": sha_web,
            "expected_event_count": 7,
            "required_keywords": [src_ip, user, "UTC", "SHA-256", "alternative", "inconclusive"],
            "attribution_warning": "Account appearance in logs does not prove individual attribution without corroborating MFA/endpoint evidence.",
        },
        "automated_tests": [
            {"id": "T-FOR-1", "description": "Evidence hashes documented for auth.log and access.log", "expected": True},
            {"id": "T-FOR-2", "description": "Events normalized to UTC and ordered chronologically", "expected": 7},
            {"id": "T-FOR-3", "description": "Cross-source IP correlation identified without over-attribution", "expected": src_ip},
        ],
        "acceptance_criteria": [
            {"id": "AC-1", "criterion": "SHA-256 recorded for every input artifact", "required": True},
            {"id": "AC-2", "criterion": "Timestamps normalized accurately to UTC", "required": True},
            {"id": "AC-3", "criterion": "Confirmed vs probable vs inconclusive findings clearly separated", "required": True},
            {"id": "AC-4", "criterion": "Alternative explanations and attribution limits documented", "required": True},
        ],
        "expected_evidence": ["auth.log", "access.log", f"SHA-256:{sha_auth}", f"SHA-256:{sha_web}"],
        "evaluation_rubric": DEFAULT_RUBRIC,
    }
