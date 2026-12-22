"""Pydantic request validation schemas for SENTINEL-X API endpoints."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CryptoAnalyzeRequest(BaseModel):
    title: str = Field(default="Cryptanalysis Experiment", max_length=200)
    objective: str = Field(default="Analyze encoding, statistical profile, and classical structure.", max_length=600)
    text: str = Field(..., min_length=1, max_length=500000)
    mode: str = Field(default="auto")
    key: str | None = None
    max_key_len: int = Field(default=12, ge=2, le=20)
    is_hex: bool = True
    save_experiment: bool = True
    evidence_id: str | None = None


class HashVerifyRequest(BaseModel):
    content: str
    expected_hash: str
    algorithm: str = "sha256"


class RSAReviewRequest(BaseModel):
    p: int | None = None
    q: int | None = None
    e: int = 65537
    n: int | None = None
    padding: str = "OAEP-SHA256"


class AESReviewRequest(BaseModel):
    mode: str = "GCM"
    key_bits: int = 256
    iv_nonce_bytes: int = 12
    iv_reused: bool = False
    static_key_hardcoded: bool = False
    authenticated_tag_bits: int = 128


class ECCReviewRequest(BaseModel):
    curve: str = "P-256"
    signature_scheme: str = "ECDSA-SHA256"
    nonce_source: str = "RFC6979"


class KDFReviewRequest(BaseModel):
    algorithm: str = "PBKDF2-HMAC-SHA256"
    iterations: int = 600000
    salt_bytes: int = 16
    scrypt_n: int = 32768
    scrypt_r: int = 8
    scrypt_p: int = 1


class HMACVerifyRequest(BaseModel):
    message: str
    key: str
    expected_hex: str
    algorithm: str = "sha256"


class CertInspectRequest(BaseModel):
    pem_text: str = Field(..., min_length=20)


class CodeReviewRequest(BaseModel):
    source_code: str = Field(..., min_length=1, max_length=100000)


class RecoveryDiagnoseRequest(BaseModel):
    title: str = Field(default="Linux Diagnostic Assessment", max_length=200)
    distro: str = Field(default="ubuntu")
    reported_problem: str = Field(default="System service failure reported.", max_length=1000)
    logs: str = Field(..., min_length=1, max_length=500000)


class RecoveryExecuteRequest(BaseModel):
    approved_action_ids: list[str] = Field(default_factory=list)
    operator: str = Field(default="security-operator")
    observed_post_state: dict[str, Any] | None = None


class ForensicCaseRequest(BaseModel):
    title: str = Field(default="Forensic Timeline Reconstruction", max_length=200)
    scope: str = Field(default="Offline timeline reconstruction and multi-source correlation.", max_length=1000)
    evidence_ids: list[str] = Field(default_factory=list)
    inline_artifacts: list[dict[str, str]] = Field(default_factory=list)
    gap_threshold_minutes: int = Field(default=30, ge=1, le=1440)
    default_year: int = Field(default=2026, ge=2000, le=2035)
    assume_tz: str = Field(default="+00:00")


class AgentInvestigateRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=4000)
    specialization: str = Field(default="auto")
    evidence_ids: list[str] = Field(default_factory=list)
    inline_input: str = Field(default="", max_length=500000)


class TaskGenerateRequest(BaseModel):
    specialization: str = Field(default="cryptanalysis")
    difficulty: str = Field(default="intermediate")
    seed: int = Field(default=42, ge=0, le=999999)


class EvaluationRequest(BaseModel):
    task_id: str | None = None
    title: str = Field(default="Candidate Solution Evaluation", max_length=200)
    submitted_by: str = Field(default="candidate-model", max_length=120)
    submitted_text: str = Field(..., min_length=1, max_length=200000)
    claimed_hashes: list[str] = Field(default_factory=list)
    custom_reference: dict[str, Any] | None = None
    custom_weights: dict[str, int] | None = None


class ToolkitExecuteRequest(BaseModel):
    tool_id: str
    params: dict[str, Any] = Field(default_factory=dict)


class ReportGenerateRequest(BaseModel):
    source_type: str
    source_id: str
    report_format: str = Field(default="pdf")
