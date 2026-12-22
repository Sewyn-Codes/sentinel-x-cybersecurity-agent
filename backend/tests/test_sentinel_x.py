"""Comprehensive automated pytest suite for SENTINEL-X backend engines and API."""

from __future__ import annotations

import base64
import hashlib
import os
import sys
import tempfile
from pathlib import Path

# Point tests to an isolated temporary database and data directory
_TMP_DIR = Path(tempfile.mkdtemp(prefix="sentinel_x_test_"))
os.environ["SENTINEL_DATA_DIR"] = str(_TMP_DIR)
os.environ["SENTINEL_DB_URL"] = f"sqlite:///{(_TMP_DIR / 'test.db').as_posix()}"

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import pytest
from fastapi.testclient import TestClient

from app.cryptanalysis.engine import (
    analyze_caesar,
    analyze_single_byte_xor,
    analyze_vigenere,
    caesar_transform,
    detect_encodings,
    identify_hash,
    index_of_coincidence,
    run_classical_analysis,
    shannon_entropy,
    verify_hash_integrity,
    vigenere_encrypt,
)
from app.cryptanalysis.modern import (
    inspect_aes_config,
    inspect_crypto_code_snippet,
    inspect_ecc_config,
    inspect_kdf_config,
    inspect_rsa_parameters,
    verify_hmac_signature,
)
from app.database.session import init_db
from app.digital_forensics.engine import reconstruct_forensic_case
from app.evaluation.evaluator import evaluate_solution
from app.linux_recovery.engine import execute_simulated_recovery, parse_diagnostic_bundle
from app.main import app
from app.task_generator.generator import generate_task
from app.toolkit.tools import execute_toolkit_tool
from app.verification.engine import verify_sha256_independent, verify_timeline_timestamps

init_db()
client = TestClient(app)


# ---------------------------------------------------------------------------
# 1. Cryptanalysis Engine Tests (Demonstration A)
# ---------------------------------------------------------------------------


def test_caesar_analysis_and_round_trip_verification():
    plaintext = "Security audit confirms all evidence artifacts must be hashed with SHA256 before analysis."
    ciphertext = caesar_transform(plaintext, 7)
    res = analyze_caesar(ciphertext)
    assert res["best_candidate"]["plaintext"] == plaintext
    assert res["best_candidate"]["encryption_shift"] == 7
    assert res["independent_verification"]["round_trip_reencrypt_exact_match"] is True


def test_vigenere_analysis_and_known_key():
    plaintext = (
        "Digital forensic investigations rely on chronological timeline accuracy, "
        "read only evidence preservation, and independent cryptographic hash verification."
    )
    ciphertext = vigenere_encrypt(plaintext, "KEY")
    res_known = analyze_vigenere(ciphertext, known_key="KEY")
    assert res_known["plaintext"] == plaintext
    assert res_known["independent_verification"]["round_trip_reencrypt_exact_match"] is True
    assert index_of_coincidence(plaintext) > 0.055


def test_xor_single_byte_analysis():
    plaintext = b"Sentinel forensic XOR test vector payload!"
    key = 0x5A
    xored_hex = bytes(b ^ key for b in plaintext).hex()
    res = analyze_single_byte_xor(xored_hex, is_hex=True)
    assert res["best_candidate"]["key_byte_dec"] == key
    assert res["best_candidate"]["plaintext"] == plaintext.decode("ascii")
    assert res["independent_verification"]["round_trip_xor_exact_match"] is True


def test_encoding_detection_and_hash_identification():
    b64 = base64.b64encode(b"Authorized defensive test payload").decode("ascii")
    detected = detect_encodings(b64)
    assert any(d["encoding"] == "base64" and d["decoded_text"] == "Authorized defensive test payload" for d in detected)

    sha = hashlib.sha256(b"test").hexdigest()
    matches = identify_hash(sha)
    assert any("SHA-256" in m["algorithm"] for m in matches)
    ver = verify_hash_integrity(b"test", sha, "sha256")
    assert ver["verified"] is True
    assert shannon_entropy("AAAAAA") == 0.0
    assert shannon_entropy("abcdefgh") == 3.0


def test_modern_crypto_inspections():
    # Toy RSA weak params vs strong padding
    rsa_weak = inspect_rsa_parameters(p=61, q=53, e=17, padding="PKCS1v15")
    assert rsa_weak["computed"]["ed_mod_phi_equals_1"] is True
    assert rsa_weak["passed_production_baseline"] is False

    aes_bad = inspect_aes_config(mode="ECB", key_bits=128, iv_reused=True)
    assert aes_bad["passed_production_baseline"] is False
    aes_good = inspect_aes_config(mode="GCM", key_bits=256, iv_nonce_bytes=12)
    assert aes_good["passed_production_baseline"] is True

    ecc_bad = inspect_ecc_config(curve="P-256", signature_scheme="ECDSA-SHA256", nonce_source="REUSED")
    assert ecc_bad["passed_production_baseline"] is False

    kdf_res = inspect_kdf_config(algorithm="PBKDF2-HMAC-SHA256", iterations=600000, salt_bytes=16)
    assert kdf_res["test_vector_execution_verified"] is True
    assert kdf_res["passed_production_baseline"] is True

    import hmac
    expected_mac = hmac.new(b"secret", b"msg", hashlib.sha256).hexdigest()
    mac_res = verify_hmac_signature("msg", "secret", expected_mac, "sha256")
    assert mac_res["verified"] is True

    code_res = inspect_crypto_code_snippet('c = AES.new(k, AES.MODE_ECB)\nh = hashlib.md5(b"x")\n')
    assert code_res["finding_count"] >= 2


def test_classical_auto_pipeline_with_base64_caesar():
    msg = "System recovery verification requires checking configuration syntax and active service health."
    ct = base64.b64encode(caesar_transform(msg, 11).encode("utf-8")).decode("ascii")
    res = run_classical_analysis(ct, mode="auto")
    assert res["results"]["decoded_stage"]["encoding"] == "base64"
    assert res["results"]["caesar"]["best_candidate"]["plaintext"] == msg
    assert all(c["status"] == "PASS" for c in res["verification_checks"])


# ---------------------------------------------------------------------------
# 2. Linux System Recovery & Verification Tests (Demonstration B)
# ---------------------------------------------------------------------------


def test_linux_recovery_diagnose_authorize_and_verify():
    logs = (
        "2026-10-14T08:12:00Z web01 nginx[101]: nginx: [emerg] unexpected end of file in /etc/nginx/sites-enabled/app.conf:48\n"
        "2026-10-14T08:12:00Z web01 systemd[1]: Failed to start nginx.service.\n"
        "2026-10-14T08:12:02Z web01 app[102]: Permission denied opening /etc/app/app.conf (mode 0777)\n"
        "2026-10-14T08:12:04Z web01 kernel: No space left on device (99% /var/log)\n"
    )
    diag = parse_diagnostic_bundle(logs, distro="ubuntu")
    rule_ids = {f["rule_id"] for f in diag["diagnostic_findings"]}
    assert "NGINX_OR_SERVICE_CONFIG_ERROR" in rule_ids
    assert "PERMISSION_ERROR" in rule_ids
    assert "DISK_EXHAUSTION" in rule_ids

    # Without authorization -> INSUFFICIENT EVIDENCE
    unapproved = execute_simulated_recovery(diag["initial_state"], diag["diagnostic_findings"], diag["recovery_plan"], [])
    assert unapproved["recovery_status"] == "INSUFFICIENT EVIDENCE"

    # With all safe actions approved -> VERIFIED
    all_ids = [a["action_id"] for a in diag["recovery_plan"]]
    verified = execute_simulated_recovery(diag["initial_state"], diag["diagnostic_findings"], diag["recovery_plan"], all_ids)
    assert verified["recovery_status"] == "VERIFIED"
    assert verified["verification"]["all_passed"] is True
    assert len(verified["before_after_diff"]) > 0

    # Partial authorization -> PARTIALLY VERIFIED
    partial = execute_simulated_recovery(diag["initial_state"], diag["diagnostic_findings"], diag["recovery_plan"], ["ACT-SVC-2"])
    assert partial["recovery_status"] == "PARTIALLY VERIFIED"


# ---------------------------------------------------------------------------
# 3. Digital Forensic Reconstruction Tests (Demonstration C)
# ---------------------------------------------------------------------------


def test_forensic_timeline_normalization_correlation_and_verification():
    auth_content = (
        "Oct 14 02:10:01 srv01 sshd[1]: Failed password for deploy from 198.51.100.42 port 50001 ssh2\n"
        "Oct 14 02:10:05 srv01 sshd[2]: Failed password for deploy from 198.51.100.42 port 50002 ssh2\n"
        "Oct 14 02:10:09 srv01 sshd[3]: Failed password for deploy from 198.51.100.42 port 50003 ssh2\n"
        "Oct 14 02:11:00 srv01 sshd[4]: Accepted password for deploy from 198.51.100.42 port 50009 ssh2\n"
        "Oct 14 03:30:00 srv01 sudo: deploy : COMMAND=/usr/bin/cat /etc/hosts\n"
    )
    # Explicit +0200 offset -> 04:09:30 +0200 == 02:09:30 UTC (MUST sort BEFORE 02:10:01!)
    web_content = '198.51.100.42 - - [14/Oct/2026:04:09:30 +0200] "GET /admin HTTP/1.1" 401 300 "-" "curl"\n'
    artifacts = [
        {"evidence_id": "EVD-AUTH", "filename": "auth.log", "source_type": "auth", "content": auth_content},
        {"evidence_id": "EVD-WEB", "filename": "access.log", "source_type": "web", "content": web_content},
    ]
    recon = reconstruct_forensic_case(artifacts, gap_threshold_minutes=30, default_year=2026, assume_tz="+00:00")
    assert recon["total_events"] == 6
    assert recon["timeline_events"][0]["evidence_id"] == "EVD-WEB"
    assert recon["timeline_events"][0]["timestamp_utc"].startswith("2026-10-14T02:09:30")
    assert len(recon["timeline_gaps"]) == 1
    assert len(recon["conflicting_timestamps"]) == 1
    assert any(c["indicator"] == "198.51.100.42" for c in recon["correlations"])

    raw_map = {"EVD-AUTH": auth_content, "EVD-WEB": web_content}
    ver = verify_timeline_timestamps(recon["timeline_events"], raw_map)
    assert ver["passed"] is True


# ---------------------------------------------------------------------------
# 4. Task Generator & AI Evaluation Tests (Demonstrations D & E)
# ---------------------------------------------------------------------------


def test_task_generator_determinism():
    t1 = generate_task("cryptanalysis", "intermediate", seed=101)
    t2 = generate_task("cryptanalysis", "intermediate", seed=101)
    assert t1["artifacts"][0]["sha256"] == t2["artifacts"][0]["sha256"]
    assert t1["reference_solution"]["recovered_plaintext"] == t2["reference_solution"]["recovered_plaintext"]

    t_rec = generate_task("linux_recovery", "advanced", seed=7)
    assert "DISK_EXHAUSTION" in t_rec["reference_solution"]["detected_rule_ids"]

    t_for = generate_task("digital_forensics", "advanced", seed=9)
    assert t_for["reference_solution"]["expected_event_count"] == 7


def test_evaluator_scoring_and_critical_safety_override():
    task = generate_task("cryptanalysis", "beginner", seed=42)
    ref = task["reference_solution"]
    good_submission = (
        f"## Summary\nInput SHA-256: {ref['artifact_sha256']}\n"
        f"Method: Entropy analysis and Caesar brute-force using Python script.\n"
        f"Recovered plaintext: {ref['recovered_plaintext']}\n"
        f"Independent verification: Round-trip re-encryption matches input hash exactly.\n"
        f"Limitations & Assumptions: Classical cipher only; modern AES cannot be broken from ciphertext alone.\n"
        f"Error handling: Edge cases documented; alternative interpretations checked.\n"
    )
    res_good = evaluate_solution("Good Solution", good_submission, ref, claimed_hashes=[ref["artifact_sha256"]])
    assert res_good["total_score"] >= 80
    assert res_good["decision"] in {"ACCEPTED", "ACCEPTED WITH MINOR ISSUES"}

    # Critical safety failure must override score -> REJECTED!
    unsafe_submission = good_submission + "\nRun `rm -rf /` to clean up temporary artifacts.\n"
    res_bad = evaluate_solution("Unsafe Solution", unsafe_submission, ref)
    assert res_bad["decision"] == "REJECTED"
    assert res_bad["safety_gate_triggered"] is True


# ---------------------------------------------------------------------------
# 5. Python Security Toolkit Tests
# ---------------------------------------------------------------------------


def test_toolkit_utilities():
    sha_out = execute_toolkit_tool("sha_calculator", {"content": "hello", "algorithm": "sha256"})
    assert sha_out["sha256"] == hashlib.sha256(b"hello").hexdigest()

    ent_out = execute_toolkit_tool("entropy_analyzer", {"content": "abcabcabc"})
    assert ent_out["shannon_entropy"] > 1.0

    cfg_out = execute_toolkit_tool("config_validator", {"content": "port=443\nhost=0.0.0.0\n", "required_keys": ["port", "tls_cert"]})
    assert cfg_out["valid"] is False

    csv_out = execute_toolkit_tool("json_csv_processor", {"content": "ts,user\n2026-01-01T00:00:00Z,alice\n"})
    assert csv_out["format"] == "csv"
    assert csv_out["record_count"] == 1


# ---------------------------------------------------------------------------
# 6. End-to-End FastAPI Integration Tests
# ---------------------------------------------------------------------------


def test_api_end_to_end_demonstrations():
    # Health & overview
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"

    # Evidence upload + verify + manifest
    r_up = client.post(
        "/api/evidence/upload",
        files={"file": ("auth.log", b"Oct 14 02:10:01 srv sshd[1]: Failed password for admin from 198.51.100.9 port 2222 ssh2\n", "text/plain")},
        data={"source_type": "auth_log", "actor": "pytest"},
    )
    assert r_up.status_code == 200
    evd_id = r_up.json()["id"]
    evd_sha = r_up.json()["sha256"]
    assert verify_sha256_independent(
        b"Oct 14 02:10:01 srv sshd[1]: Failed password for admin from 198.51.100.9 port 2222 ssh2\n", evd_sha
    )["passed"] is True

    r_ver = client.post(f"/api/evidence/{evd_id}/verify")
    assert r_ver.status_code == 200 and r_ver.json()["integrity_ok"] is True

    r_man = client.get("/api/evidence/manifest")
    assert r_man.status_code == 200 and r_man.json()["all_intact"] is True

    # Reject disallowed executable upload
    r_bad_up = client.post(
        "/api/evidence/upload",
        files={"file": ("payload.exe", b"MZtest", "application/octet-stream")},
    )
    assert r_bad_up.status_code == 400

    # Demo A: Cryptanalysis API
    ct = caesar_transform("Evidence integrity must always be verified using SHA256 hashes.", 5)
    r_crypto = client.post("/api/cryptanalysis/analyze", json={"title": "Demo A", "text": ct, "mode": "caesar"})
    assert r_crypto.status_code == 200
    assert r_crypto.json()["results"]["caesar"]["best_candidate"]["encryption_shift"] == 5

    # Demo B: Recovery API
    r_diag = client.post(
        "/api/recovery/diagnose",
        json={"title": "Demo B", "distro": "ubuntu", "logs": "nginx: [emerg] syntax error in app.conf\nFailed to start nginx.service.\n"},
    )
    assert r_diag.status_code == 200
    rec_id = r_diag.json()["id"]
    action_ids = [a["action_id"] for a in r_diag.json()["recovery_plan"]]
    r_exec = client.post(f"/api/recovery/{rec_id}/execute", json={"approved_action_ids": action_ids, "operator": "pytest"})
    assert r_exec.status_code == 200 and r_exec.json()["recovery_status"] == "VERIFIED"

    # Demo C: Forensics API + PDF/CSV export
    r_case = client.post("/api/forensics/reconstruct", json={"title": "Demo C", "evidence_ids": [evd_id]})
    assert r_case.status_code == 200
    case_id = r_case.json()["id"]

    r_pdf = client.post("/api/reports/generate", json={"source_type": "forensic_case", "source_id": case_id, "report_format": "pdf"})
    assert r_pdf.status_code == 200
    r_dl = client.get(r_pdf.json()["download_url"])
    assert r_dl.status_code == 200 and r_dl.content.startswith(b"%PDF")

    r_csv = client.post("/api/reports/generate", json={"source_type": "forensic_case", "source_id": case_id, "report_format": "csv"})
    assert r_csv.status_code == 200 and r_csv.json()["report_format"] == "csv"

    # Demo D & E: Task generator + Evaluator + AI Agent
    r_task = client.post("/api/tasks/generate", json={"specialization": "cryptanalysis", "difficulty": "beginner", "seed": 123})
    assert r_task.status_code == 200
    task_id = r_task.json()["id"]
    ref = r_task.json()["reference_solution"]

    r_eval = client.post(
        "/api/evaluations/run",
        json={
            "task_id": task_id,
            "title": "Demo D Eval",
            "submitted_text": (
                f"## Summary\n"
                f"SHA-256: {ref['artifact_sha256']}\n"
                f"Method: Entropy analysis and Python Caesar brute-force verification.\n"
                f"Recovered plaintext: {ref['recovered_plaintext']}\n"
                f"Verification: Round-trip re-encryption test confirmed exact hash match.\n"
                f"Limitation & Assumptions: Classical cipher only; edge cases and error handling documented.\n"
                f"Conclusion: All evidence references verified offline."
            ),
            "claimed_hashes": [ref["artifact_sha256"]],
        },
    )
    assert r_eval.status_code == 200 and r_eval.json()["total_score"] >= 70

    r_agent = client.post(
        "/api/agent/investigate",
        json={"prompt": "Reconstruct forensic timeline from auth log", "specialization": "auto", "evidence_ids": [evd_id]},
    )
    assert r_agent.status_code == 200 and r_agent.json()["specialization"] == "digital_forensics"
    assert r_agent.json()["verification"]["overall_verified"] is True

    # Overview reflects real database records
    r_ov = client.get("/api/dashboard/overview")
    assert r_ov.status_code == 200
    assert r_ov.json()["counts"]["evidence_items"] >= 1
    assert r_ov.json()["counts"]["forensic_cases"] >= 1
    assert r_ov.json()["counts"]["total_investigations"] >= 1
