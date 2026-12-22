"""SQLAlchemy ORM models for persistent investigations, evidence, experiments, and evaluations."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    objective: Mapped[str] = mapped_column(Text, default="")
    specialization: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(40), default="COMPLETED", index=True)
    plan_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    evidence_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    analysis_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    findings_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    verification_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    quality_control_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    reference_solution_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    limitations_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    report_markdown: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    investigation_id: Mapped[str | None] = mapped_column(String(40), ForeignKey("investigations.id"), nullable=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_path: Mapped[str] = mapped_column(String(512), nullable=False)
    media_type: Mapped[str] = mapped_column(String(120), default="text/plain")
    source_type: Mapped[str] = mapped_column(String(80), default="uploaded_artifact")
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sha512: Mapped[str] = mapped_column(String(128), nullable=False)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(40), default="INTACT")
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class CustodyLog(Base):
    __tablename__ = "custody_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[str] = mapped_column(String(40), ForeignKey("evidence_items.id"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(60), nullable=False)
    actor: Mapped[str] = mapped_column(String(120), default="analyst")
    detail: Mapped[str] = mapped_column(Text, default="")
    integrity_ok: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class Experiment(Base):
    __tablename__ = "experiments"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    module: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    objective: Mapped[str] = mapped_column(Text, default="")
    input_artifact: Mapped[str] = mapped_column(Text, default="")
    input_evidence_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    methodology: Mapped[str] = mapped_column(Text, default="")
    implementation_ref: Mapped[str] = mapped_column(String(240), default="")
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    results_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    verification_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    interpretation: Mapped[str] = mapped_column(Text, default="")
    limitations_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(40), default="VERIFIED")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class RecoveryAssessment(Base):
    __tablename__ = "recovery_assessments"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    distro: Mapped[str] = mapped_column(String(60), default="ubuntu")
    reported_problem: Mapped[str] = mapped_column(Text, default="")
    initial_state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    diagnostic_findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    root_causes_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    recovery_plan_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    approval_status: Mapped[str] = mapped_column(String(40), default="PENDING")
    approved_actions_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    execution_results_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    post_state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    verification_results_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    remaining_issues_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    recovery_status: Mapped[str] = mapped_column(String(40), default="INSUFFICIENT EVIDENCE", index=True)
    confidence: Mapped[str] = mapped_column(String(40), default="LOW")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class ForensicCase(Base):
    __tablename__ = "forensic_cases"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    scope: Mapped[str] = mapped_column(Text, default="")
    evidence_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    timeline_events_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    timeline_gaps_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    conflicting_timestamps_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    correlations_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    confirmed_findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    probable_findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    inconclusive_findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    alternative_explanations_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    limitations_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    integrity_summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    report_markdown: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class GeneratedTask(Base):
    __tablename__ = "generated_tasks"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    difficulty: Mapped[str] = mapped_column(String(40), default="intermediate")
    specialization: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    seed: Mapped[int] = mapped_column(Integer, default=42)
    scenario: Mapped[str] = mapped_column(Text, default="")
    initial_environment_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    artifacts_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    problem_statement: Mapped[str] = mapped_column(Text, default="")
    expected_outcome: Mapped[str] = mapped_column(Text, default="")
    reference_solution_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    automated_tests_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    acceptance_criteria_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    expected_evidence_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    evaluation_rubric_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class EvaluationRecord(Base):
    __tablename__ = "evaluation_records"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    task_id: Mapped[str | None] = mapped_column(String(40), ForeignKey("generated_tasks.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    submitted_by: Mapped[str] = mapped_column(String(120), default="candidate-model")
    submitted_solution_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    reference_solution_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    criterion_scores_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    total_score: Mapped[float] = mapped_column(Float, default=0.0)
    critical_errors_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    missing_requirements_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    unsupported_conclusions_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    incorrect_assumptions_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    suggested_corrections_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    checks_executed_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    decision: Mapped[str] = mapped_column(String(50), default="REQUIRES REVISION", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class ReportRecord(Base):
    __tablename__ = "report_records"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    investigation_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    source_type: Mapped[str] = mapped_column(String(60), nullable=False)
    source_id: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    report_format: Mapped[str] = mapped_column(String(20), nullable=False)
    content_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    component: Mapped[str] = mapped_column(String(80), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), default="INFO")
    actor: Mapped[str] = mapped_column(String(120), default="sentinel-x")
    message: Mapped[str] = mapped_column(Text, default="")
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
