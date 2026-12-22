"""SENTINEL-X REST API router connecting all analytical engines to persistent SQLite storage."""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.agents.orchestrator import run_sentinel_investigation
from app.api.schemas import (
    AESReviewRequest,
    AgentInvestigateRequest,
    CertInspectRequest,
    CodeReviewRequest,
    CryptoAnalyzeRequest,
    ECCReviewRequest,
    EvaluationRequest,
    ForensicCaseRequest,
    HMACVerifyRequest,
    HashVerifyRequest,
    KDFReviewRequest,
    RSAReviewRequest,
    RecoveryDiagnoseRequest,
    RecoveryExecuteRequest,
    ReportGenerateRequest,
    TaskGenerateRequest,
    ToolkitExecuteRequest,
)
from app.core.config import SAMPLE_DATA_DIR, settings
from app.cryptanalysis.engine import run_classical_analysis, verify_hash_integrity
from app.cryptanalysis.modern import (
    inspect_aes_config,
    inspect_crypto_code_snippet,
    inspect_ecc_config,
    inspect_kdf_config,
    inspect_pem_certificate,
    inspect_rsa_parameters,
    verify_hmac_signature,
)
from app.database.models import (
    AuditLog,
    CustodyLog,
    EvaluationRecord,
    EvidenceItem,
    Experiment,
    ForensicCase,
    GeneratedTask,
    Investigation,
    RecoveryAssessment,
    ReportRecord,
)
from app.database.session import get_db
from app.digital_forensics.engine import reconstruct_forensic_case, render_forensic_report_markdown
from app.evaluation.evaluator import DEFAULT_WEIGHTS, evaluate_solution
from app.evidence.manager import (
    generate_evidence_manifest,
    ingest_evidence,
    read_evidence_text,
    serialize_evidence,
    verify_evidence_integrity,
)
from app.linux_recovery.engine import execute_simulated_recovery, parse_diagnostic_bundle
from app.reporting.generator import build_pdf_bytes, json_bytes, save_report_file, timeline_to_csv_bytes
from app.security.safety import SafetyError, record_audit_event, utc_now, utc_now_iso
from app.task_generator.generator import generate_task
from app.toolkit.tools import TOOL_REGISTRY, execute_toolkit_tool

router = APIRouter(prefix="/api")


# ---------------------------------------------------------------------------
# Health, Settings, Dashboard & Samples
# ---------------------------------------------------------------------------


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict[str, Any]:
    db.execute(select(func.count()).select_from(AuditLog))
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.version,
        "offline_mode": not settings.llm_enabled,
        "timestamp_utc": utc_now_iso(),
    }


@router.get("/settings")
def get_settings() -> dict[str, Any]:
    return settings.public_dict()


@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    total_investigations = db.scalar(select(func.count()).select_from(Investigation)) or 0
    crypto_experiments = db.scalar(select(func.count()).select_from(Experiment).where(Experiment.module == "cryptanalysis")) or 0
    recovery_assessments = db.scalar(select(func.count()).select_from(RecoveryAssessment)) or 0
    forensic_cases = db.scalar(select(func.count()).select_from(ForensicCase)) or 0
    generated_tasks = db.scalar(select(func.count()).select_from(GeneratedTask)) or 0
    evidence_items = db.scalar(select(func.count()).select_from(EvidenceItem)) or 0
    evaluations_count = db.scalar(select(func.count()).select_from(EvaluationRecord)) or 0
    reports_count = db.scalar(select(func.count()).select_from(ReportRecord)) or 0

    verified_recoveries = db.scalar(
        select(func.count()).select_from(RecoveryAssessment).where(RecoveryAssessment.recovery_status == "VERIFIED")
    ) or 0
    verified_experiments = db.scalar(
        select(func.count()).select_from(Experiment).where(Experiment.status == "VERIFIED")
    ) or 0
    verified_invs = db.scalar(
        select(func.count()).select_from(Investigation).where(Investigation.status == "COMPLETED")
    ) or 0

    denom = total_investigations + crypto_experiments + recovery_assessments
    ver_rate = round(((verified_invs + verified_experiments + verified_recoveries) / denom) * 100.0, 1) if denom else None

    pending_eval_tasks = max(0, generated_tasks - evaluations_count)

    recent_logs = db.scalars(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(12)).all()
    recent_invs = db.scalars(select(Investigation).order_by(desc(Investigation.created_at)).limit(5)).all()
    recent_exps = db.scalars(select(Experiment).order_by(desc(Experiment.created_at)).limit(5)).all()

    return {
        "counts": {
            "total_investigations": total_investigations,
            "cryptanalysis_experiments": crypto_experiments,
            "recovery_assessments": recovery_assessments,
            "forensic_cases": forensic_cases,
            "generated_tasks": generated_tasks,
            "evidence_items": evidence_items,
            "evaluations": evaluations_count,
            "reports": reports_count,
            "pending_evaluations": pending_eval_tasks,
        },
        "verification_success_rate_pct": ver_rate,
        "recent_activity": [
            {
                "id": log.id,
                "event_type": log.event_type,
                "component": log.component,
                "severity": log.severity,
                "actor": log.actor,
                "message": log.message,
                "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            }
            for log in recent_logs
        ],
        "recent_investigations": [
            {"id": i.id, "title": i.title, "specialization": i.specialization, "status": i.status, "created_at": i.created_at.isoformat()}
            for i in recent_invs
        ],
        "recent_experiments": [
            {"id": e.id, "title": e.title, "module": e.module, "status": e.status, "created_at": e.created_at.isoformat()}
            for e in recent_exps
        ],
    }


@router.get("/audit-logs")
def list_audit_logs(limit: int = 50, db: Session = Depends(get_db)) -> dict[str, Any]:
    logs = db.scalars(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(min(limit, 200))).all()
    return {
        "items": [
            {
                "id": l.id,
                "event_type": l.event_type,
                "component": l.component,
                "severity": l.severity,
                "actor": l.actor,
                "message": l.message,
                "details": l.details_json,
                "timestamp": l.timestamp.isoformat() if l.timestamp else None,
            }
            for l in logs
        ]
    }


@router.get("/samples")
def list_sample_datasets() -> dict[str, Any]:
    samples: dict[str, list[dict[str, Any]]] = {"cryptanalysis": [], "linux_logs": [], "forensic_cases": []}
    for category in samples:
        folder = SAMPLE_DATA_DIR / category
        if not folder.exists():
            continue
        for file in sorted(folder.iterdir()):
            if file.is_file():
                text = file.read_text(encoding="utf-8", errors="replace")
                samples[category].append(
                    {
                        "filename": file.name,
                        "category": category,
                        "size_bytes": file.stat().st_size,
                        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                        "content": text,
                    }
                )
    return {"samples": samples}


# ---------------------------------------------------------------------------
# Evidence Management
# ---------------------------------------------------------------------------


@router.post("/evidence/upload")
async def upload_evidence(
    file: UploadFile = File(...),
    source_type: str = Form("uploaded_artifact"),
    actor: str = Form("analyst"),
    notes: str = Form(""),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    try:
        content = await file.read()
        item = ingest_evidence(
            db=db,
            filename=file.filename or "artifact.txt",
            content=content,
            source_type=source_type,
            actor=actor,
            notes=notes,
        )
        custody = db.scalars(select(CustodyLog).where(CustodyLog.evidence_id == item.id).order_by(CustodyLog.timestamp.asc())).all()
        return serialize_evidence(item, list(custody))
    except SafetyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/evidence/ingest-text")
def ingest_evidence_text(
    payload: dict[str, Any],
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    filename = str(payload.get("filename") or "artifact.txt")
    content_str = str(payload.get("content") or "")
    source_type = str(payload.get("source_type") or "imported_sample")
    actor = str(payload.get("actor") or "analyst")
    notes = str(payload.get("notes") or "")
    try:
        item = ingest_evidence(
            db=db,
            filename=filename,
            content=content_str.encode("utf-8"),
            source_type=source_type,
            actor=actor,
            notes=notes,
        )
        custody = db.scalars(select(CustodyLog).where(CustodyLog.evidence_id == item.id).order_by(CustodyLog.timestamp.asc())).all()
        return serialize_evidence(item, list(custody))
    except SafetyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/evidence")
def list_evidence(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(EvidenceItem).order_by(desc(EvidenceItem.created_at))).all()
    return {"items": [serialize_evidence(it) for it in items]}


@router.get("/evidence/manifest")
def get_evidence_manifest(db: Session = Depends(get_db)) -> dict[str, Any]:
    return generate_evidence_manifest(db)


@router.get("/evidence/{evidence_id}")
def get_evidence_detail(evidence_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    item = db.get(EvidenceItem, evidence_id)
    if not item:
        raise HTTPException(status_code=404, detail="Evidence item not found.")
    custody = db.scalars(select(CustodyLog).where(CustodyLog.evidence_id == evidence_id).order_by(CustodyLog.timestamp.asc())).all()
    return serialize_evidence(item, list(custody))


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        res = verify_evidence_integrity(db, evidence_id, actor="analyst-ui")
        record_audit_event(
            db,
            event_type="EVIDENCE_VERIFIED",
            component="evidence_manager",
            severity="INFO" if res["integrity_ok"] else "CRITICAL",
            message=f"Integrity check for {evidence_id}: {res['status']}",
            details=res,
        )
        return res
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Module 1: Cryptanalysis Engine
# ---------------------------------------------------------------------------


@router.post("/cryptanalysis/analyze")
def cryptanalysis_analyze(req: CryptoAnalyzeRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        result = run_classical_analysis(
            text=req.text,
            mode=req.mode,
            options={"key": req.key, "max_key_len": req.max_key_len, "is_hex": req.is_hex},
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    exp_id = None
    if req.save_experiment:
        exp_id = f"EXP-{uuid.uuid4().hex[:8].upper()}"
        all_ok = all(c["status"] == "PASS" for c in result["verification_checks"])
        interpretation = _build_crypto_interpretation(result)
        exp = Experiment(
            id=exp_id,
            title=req.title,
            module="cryptanalysis",
            objective=req.objective,
            input_artifact=req.text[:2000],
            input_evidence_id=req.evidence_id,
            methodology=f"mode={req.mode}; encoding detection, entropy/IoC, frequency scoring, and round-trip verification",
            implementation_ref="app/cryptanalysis/engine.py::run_classical_analysis",
            config_json={"mode": req.mode, "max_key_len": req.max_key_len, "is_hex": req.is_hex, "key_provided": bool(req.key)},
            results_json=result["results"],
            verification_json={"checks": result["verification_checks"], "all_passed": all_ok},
            interpretation=interpretation,
            limitations_json=result["limitations"],
            status="VERIFIED" if all_ok else "PARTIAL",
            created_at=utc_now(),
        )
        db.add(exp)
        db.commit()
        record_audit_event(
            db,
            event_type="CRYPTO_EXPERIMENT",
            component="cryptanalysis_engine",
            message=f"Executed cryptanalysis experiment {exp_id} (mode={req.mode}, status={exp.status}).",
            details={"experiment_id": exp_id, "sha256": result["input_sha256"]},
        )
        result["experiment_id"] = exp_id
        result["interpretation"] = interpretation
    return result


def _build_crypto_interpretation(result: dict[str, Any]) -> str:
    r = result["results"]
    parts = [f"Input Shannon entropy is {r['randomness_assessment']['entropy_bits_per_byte']} bits/byte."]
    if r.get("detected_encodings"):
        parts.append(f"Top encoding candidate: {r['detected_encodings'][0]['encoding']} (confidence {r['detected_encodings'][0]['confidence']}).")
    if r.get("caesar", {}).get("best_candidate"):
        bc = r["caesar"]["best_candidate"]
        parts.append(f"Best Caesar shift candidate is {bc['encryption_shift']} (chi-squared={bc['chi_squared']}, round-trip verified={r['caesar']['independent_verification']['round_trip_reencrypt_exact_match']}).")
    if r.get("vigenere", {}).get("best_candidate"):
        bv = r["vigenere"]["best_candidate"]
        parts.append(f"Estimated Vigenere key '{bv['estimated_key']}' (length {bv['key_length']}).")
    if r.get("xor", {}).get("best_candidate"):
        bx = r["xor"]["best_candidate"]
        parts.append(f"Top single-byte XOR key {bx['key_byte_hex']} scored {bx['score']}.")
    if r.get("hash_identification"):
        parts.append(f"Input matches digest format: {r['hash_identification'][0]['algorithm']}.")
    return " ".join(parts)


@router.post("/cryptanalysis/hash-verify")
def crypto_hash_verify(req: HashVerifyRequest) -> dict[str, Any]:
    try:
        return verify_hash_integrity(req.content.encode("utf-8"), req.expected_hash, algorithm=req.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/cryptanalysis/modern/rsa")
def crypto_rsa_review(req: RSAReviewRequest) -> dict[str, Any]:
    return inspect_rsa_parameters(p=req.p, q=req.q, e=req.e, n=req.n, padding=req.padding)


@router.post("/cryptanalysis/modern/aes")
def crypto_aes_review(req: AESReviewRequest) -> dict[str, Any]:
    return inspect_aes_config(
        mode=req.mode,
        key_bits=req.key_bits,
        iv_nonce_bytes=req.iv_nonce_bytes,
        iv_reused=req.iv_reused,
        static_key_hardcoded=req.static_key_hardcoded,
        authenticated_tag_bits=req.authenticated_tag_bits,
    )


@router.post("/cryptanalysis/modern/ecc")
def crypto_ecc_review(req: ECCReviewRequest) -> dict[str, Any]:
    return inspect_ecc_config(curve=req.curve, signature_scheme=req.signature_scheme, nonce_source=req.nonce_source)


@router.post("/cryptanalysis/modern/kdf")
def crypto_kdf_review(req: KDFReviewRequest) -> dict[str, Any]:
    return inspect_kdf_config(
        algorithm=req.algorithm,
        iterations=req.iterations,
        salt_bytes=req.salt_bytes,
        scrypt_n=req.scrypt_n,
        scrypt_r=req.scrypt_r,
        scrypt_p=req.scrypt_p,
    )


@router.post("/cryptanalysis/modern/hmac")
def crypto_hmac_verify(req: HMACVerifyRequest) -> dict[str, Any]:
    try:
        return verify_hmac_signature(req.message, req.key, req.expected_hex, algorithm=req.algorithm)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/cryptanalysis/modern/certificate")
def crypto_cert_inspect(req: CertInspectRequest) -> dict[str, Any]:
    try:
        return inspect_pem_certificate(req.pem_text)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid PEM X.509 certificate: {exc}") from exc


@router.post("/cryptanalysis/modern/code-review")
def crypto_code_review(req: CodeReviewRequest) -> dict[str, Any]:
    return inspect_crypto_code_snippet(req.source_code)


@router.get("/experiments")
def list_experiments(module: str | None = None, db: Session = Depends(get_db)) -> dict[str, Any]:
    stmt = select(Experiment).order_by(desc(Experiment.created_at))
    if module:
        stmt = stmt.where(Experiment.module == module)
    items = db.scalars(stmt).all()
    return {
        "items": [
            {
                "id": e.id,
                "title": e.title,
                "module": e.module,
                "objective": e.objective,
                "input_artifact": e.input_artifact,
                "input_evidence_id": e.input_evidence_id,
                "methodology": e.methodology,
                "implementation_ref": e.implementation_ref,
                "config": e.config_json,
                "results": e.results_json,
                "verification": e.verification_json,
                "interpretation": e.interpretation,
                "limitations": e.limitations_json,
                "status": e.status,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in items
        ]
    }


# ---------------------------------------------------------------------------
# Module 2: Linux System Recovery & Verification
# ---------------------------------------------------------------------------


@router.post("/recovery/diagnose")
def recovery_diagnose(req: RecoveryDiagnoseRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    diag = parse_diagnostic_bundle(req.logs, distro=req.distro)
    rec_id = f"REC-{uuid.uuid4().hex[:8].upper()}"
    now = utc_now()
    rec = RecoveryAssessment(
        id=rec_id,
        title=req.title,
        distro=req.distro,
        reported_problem=req.reported_problem,
        initial_state_json=diag["initial_state"],
        diagnostic_findings_json=diag["diagnostic_findings"],
        root_causes_json=diag["root_causes"],
        recovery_plan_json=diag["recovery_plan"],
        approval_status="PENDING",
        approved_actions_json=[],
        execution_results_json=[],
        post_state_json={},
        verification_results_json={},
        remaining_issues_json=["Awaiting explicit authorization before executing recovery simulation."],
        recovery_status="INSUFFICIENT EVIDENCE",
        confidence="LOW",
        created_at=now,
        updated_at=now,
    )
    db.add(rec)
    db.commit()
    record_audit_event(
        db,
        event_type="RECOVERY_DIAGNOSED",
        component="linux_recovery",
        message=f"Diagnosed {rec_id}: {len(diag['diagnostic_findings'])} finding(s), {len(diag['recovery_plan'])} proposed action(s).",
        details={"recovery_id": rec_id, "distro": req.distro},
    )
    return _serialize_recovery(rec) | {"safety_notice": diag["safety_notice"], "error_samples": diag["error_samples"]}


@router.post("/recovery/{recovery_id}/execute")
def recovery_execute(recovery_id: str, req: RecoveryExecuteRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    rec = db.get(RecoveryAssessment, recovery_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Recovery assessment not found.")

    sim = execute_simulated_recovery(
        initial_state=rec.initial_state_json,
        findings=rec.diagnostic_findings_json,
        recovery_plan=rec.recovery_plan_json,
        approved_action_ids=req.approved_action_ids,
        observed_post_state=req.observed_post_state,
    )
    rec.approval_status = "APPROVED" if req.approved_action_ids else "REJECTED"
    rec.approved_actions_json = req.approved_action_ids
    rec.execution_results_json = sim["execution_results"]
    rec.post_state_json = sim["post_state"]
    rec.verification_results_json = sim["verification"] | {"before_after_diff": sim.get("before_after_diff", [])}
    rec.remaining_issues_json = sim["remaining_issues"]
    rec.recovery_status = sim["recovery_status"]
    rec.confidence = sim["confidence"]
    rec.updated_at = utc_now()
    db.commit()
    record_audit_event(
        db,
        event_type="RECOVERY_VERIFIED",
        component="linux_recovery",
        actor=req.operator,
        message=f"Simulated recovery {recovery_id} executed ({len(req.approved_action_ids)} approved actions): status={rec.recovery_status}.",
        details={"recovery_id": recovery_id, "status": rec.recovery_status},
    )
    return _serialize_recovery(rec)


@router.get("/recovery")
def list_recoveries(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(RecoveryAssessment).order_by(desc(RecoveryAssessment.created_at))).all()
    return {"items": [_serialize_recovery(r) for r in items]}


@router.get("/recovery/{recovery_id}")
def get_recovery(recovery_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    rec = db.get(RecoveryAssessment, recovery_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Recovery assessment not found.")
    return _serialize_recovery(rec)


def _serialize_recovery(rec: RecoveryAssessment) -> dict[str, Any]:
    return {
        "id": rec.id,
        "title": rec.title,
        "distro": rec.distro,
        "reported_problem": rec.reported_problem,
        "initial_state": rec.initial_state_json,
        "diagnostic_findings": rec.diagnostic_findings_json,
        "root_causes": rec.root_causes_json,
        "recovery_plan": rec.recovery_plan_json,
        "approval_status": rec.approval_status,
        "approved_actions": rec.approved_actions_json,
        "execution_results": rec.execution_results_json,
        "post_state": rec.post_state_json,
        "verification_results": rec.verification_results_json,
        "remaining_issues": rec.remaining_issues_json,
        "recovery_status": rec.recovery_status,
        "confidence": rec.confidence,
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
    }


# ---------------------------------------------------------------------------
# Module 3: Digital Forensic Reconstruction
# ---------------------------------------------------------------------------


@router.post("/forensics/reconstruct")
def forensics_reconstruct(req: ForensicCaseRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    artifacts: list[dict[str, Any]] = []
    evidence_records: list[dict[str, Any]] = []
    integrity_items: list[dict[str, Any]] = []

    for eid in req.evidence_ids:
        item = db.get(EvidenceItem, eid)
        if not item:
            raise HTTPException(status_code=404, detail=f"Evidence item '{eid}' not found.")
        ver = verify_evidence_integrity(db, eid, actor="forensics-engine")
        integrity_items.append(ver)
        content = read_evidence_text(db, eid, actor="forensics-engine", purpose=f"forensic case: {req.title}")
        artifacts.append({"evidence_id": item.id, "filename": item.filename, "source_type": item.source_type, "content": content})
        evidence_records.append(serialize_evidence(item))

    # Ingest any inline artifacts as real read-only evidence so integrity & custody are always tracked
    for idx, inline in enumerate(req.inline_artifacts, start=1):
        fname = inline.get("filename") or f"inline_log_{idx}.log"
        content_s = inline.get("content") or ""
        if not content_s.strip():
            continue
        item = ingest_evidence(
            db=db,
            filename=fname,
            content=content_s.encode("utf-8"),
            source_type=inline.get("source_type") or "forensic_log",
            actor="forensics-lab",
            notes=f"Acquired for case: {req.title}",
        )
        ver = verify_evidence_integrity(db, item.id, actor="forensics-engine")
        integrity_items.append(ver)
        artifacts.append({"evidence_id": item.id, "filename": item.filename, "source_type": item.source_type, "content": content_s})
        evidence_records.append(serialize_evidence(item))

    if not artifacts:
        raise HTTPException(status_code=400, detail="Provide at least one evidence_id or inline artifact.")

    recon = reconstruct_forensic_case(
        artifacts=artifacts,
        gap_threshold_minutes=req.gap_threshold_minutes,
        default_year=req.default_year,
        assume_tz=req.assume_tz,
    )
    case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
    integrity_summary = {
        "all_intact": all(i["integrity_ok"] for i in integrity_items),
        "total_verified": len(integrity_items),
        "items": integrity_items,
    }
    report_md = render_forensic_report_markdown(
        case_meta={
            "id": case_id,
            "title": req.title,
            "scope": req.scope,
            "generated_at": utc_now_iso(),
            "integrity_summary": integrity_summary,
        },
        evidence_items=evidence_records,
        recon=recon,
    )
    now = utc_now()
    fcase = ForensicCase(
        id=case_id,
        title=req.title,
        scope=req.scope,
        evidence_ids_json=[ev["id"] for ev in evidence_records],
        timeline_events_json=recon["timeline_events"],
        timeline_gaps_json=recon["timeline_gaps"],
        conflicting_timestamps_json=recon["conflicting_timestamps"],
        correlations_json=recon["correlations"],
        confirmed_findings_json=recon["confirmed_findings"],
        probable_findings_json=recon["probable_findings"],
        inconclusive_findings_json=recon["inconclusive_findings"],
        alternative_explanations_json=recon["alternative_explanations"],
        limitations_json=recon["limitations"],
        integrity_summary_json=integrity_summary,
        report_markdown=report_md,
        created_at=now,
        updated_at=now,
    )
    db.add(fcase)
    db.commit()
    record_audit_event(
        db,
        event_type="FORENSIC_CASE_CREATED",
        component="digital_forensics",
        message=f"Reconstructed case {case_id}: {recon['total_events']} events, {len(recon['correlations'])} correlations.",
        details={"case_id": case_id, "evidence_count": len(evidence_records)},
    )
    return _serialize_forensic(fcase) | {"event_type_counts": recon["event_type_counts"], "source_counts": recon["source_counts"]}


@router.get("/forensics/cases")
def list_forensic_cases(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(ForensicCase).order_by(desc(ForensicCase.created_at))).all()
    return {"items": [_serialize_forensic(c, compact=True) for c in items]}


@router.get("/forensics/cases/{case_id}")
def get_forensic_case(case_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    c = db.get(ForensicCase, case_id)
    if not c:
        raise HTTPException(status_code=404, detail="Forensic case not found.")
    return _serialize_forensic(c)


def _serialize_forensic(c: ForensicCase, compact: bool = False) -> dict[str, Any]:
    base = {
        "id": c.id,
        "title": c.title,
        "scope": c.scope,
        "evidence_ids": c.evidence_ids_json,
        "total_events": len(c.timeline_events_json or []),
        "correlation_count": len(c.correlations_json or []),
        "gap_count": len(c.timeline_gaps_json or []),
        "integrity_summary": c.integrity_summary_json,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "updated_at": c.updated_at.isoformat() if c.updated_at else None,
    }
    if compact:
        return base
    return base | {
        "timeline_events": c.timeline_events_json,
        "timeline_gaps": c.timeline_gaps_json,
        "conflicting_timestamps": c.conflicting_timestamps_json,
        "correlations": c.correlations_json,
        "confirmed_findings": c.confirmed_findings_json,
        "probable_findings": c.probable_findings_json,
        "inconclusive_findings": c.inconclusive_findings_json,
        "alternative_explanations": c.alternative_explanations_json,
        "limitations": c.limitations_json,
        "report_markdown": c.report_markdown,
    }


# ---------------------------------------------------------------------------
# Module 4: Sentinel Intelligence Engine (AI Orchestration)
# ---------------------------------------------------------------------------


@router.post("/agent/investigate")
def agent_investigate(req: AgentInvestigateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    artifacts: list[dict[str, Any]] = []
    for eid in req.evidence_ids:
        item = db.get(EvidenceItem, eid)
        if not item:
            raise HTTPException(status_code=404, detail=f"Evidence item '{eid}' not found.")
        content = read_evidence_text(db, eid, actor="sentinel-intelligence-engine", purpose=req.prompt[:120])
        artifacts.append(
            {
                "evidence_id": item.id,
                "filename": item.filename,
                "source_type": item.source_type,
                "content": content,
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
            }
        )

    result = run_sentinel_investigation(
        prompt=req.prompt,
        specialization=req.specialization,
        artifacts=artifacts,
        inline_input=req.inline_input,
    )
    now = utc_now()
    inv = Investigation(
        id=result["id"],
        title=result["title"],
        prompt=result["prompt"],
        objective=result["objective"],
        specialization=result["specialization"],
        status=result["status"],
        plan_json=result["plan"],
        evidence_ids_json=req.evidence_ids,
        analysis_json=result["analysis"],
        findings_json=result["findings"],
        verification_json=result["verification"],
        quality_control_json=result["quality_control"],
        reference_solution_json=result["reference_solution"],
        limitations_json=result["limitations"],
        report_markdown=result["report_markdown"],
        created_at=now,
        updated_at=now,
    )
    db.add(inv)
    db.commit()
    record_audit_event(
        db,
        event_type="INVESTIGATION_COMPLETED",
        component="sentinel_intelligence",
        message=f"Investigation {inv.id} ({inv.specialization}) finished with status={inv.status}.",
        details={"investigation_id": inv.id, "qc": result["quality_control"]["status"]},
    )
    return result


@router.get("/investigations")
def list_investigations(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(Investigation).order_by(desc(Investigation.created_at))).all()
    return {
        "items": [
            {
                "id": i.id,
                "title": i.title,
                "prompt": i.prompt,
                "specialization": i.specialization,
                "status": i.status,
                "verification": i.verification_json,
                "quality_control": i.quality_control_json,
                "created_at": i.created_at.isoformat() if i.created_at else None,
            }
            for i in items
        ]
    }


@router.get("/investigations/{inv_id}")
def get_investigation(inv_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    i = db.get(Investigation, inv_id)
    if not i:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    return {
        "id": i.id,
        "title": i.title,
        "prompt": i.prompt,
        "objective": i.objective,
        "specialization": i.specialization,
        "status": i.status,
        "plan": i.plan_json,
        "evidence_ids": i.evidence_ids_json,
        "analysis": i.analysis_json,
        "findings": i.findings_json,
        "verification": i.verification_json,
        "quality_control": i.quality_control_json,
        "reference_solution": i.reference_solution_json,
        "limitations": i.limitations_json,
        "report_markdown": i.report_markdown,
        "created_at": i.created_at.isoformat() if i.created_at else None,
    }


# ---------------------------------------------------------------------------
# Module 5: AI Output Evaluation Engine
# ---------------------------------------------------------------------------


@router.get("/evaluations/rubric")
def get_evaluation_rubric() -> dict[str, Any]:
    return {"weights": DEFAULT_WEIGHTS, "total": sum(DEFAULT_WEIGHTS.values())}


@router.post("/evaluations/run")
def run_evaluation(req: EvaluationRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    reference: dict[str, Any] = req.custom_reference or {}
    task_id = req.task_id
    if task_id:
        task = db.get(GeneratedTask, task_id)
        if not task:
            raise HTTPException(status_code=404, detail=f"Generated task '{task_id}' not found.")
        reference = task.reference_solution_json
    elif not reference:
        raise HTTPException(status_code=400, detail="Provide either task_id or custom_reference.")

    result = evaluate_solution(
        title=req.title,
        submitted_text=req.submitted_text,
        reference=reference,
        claimed_hashes=req.claimed_hashes,
        weights=req.custom_weights,
        submitted_by=req.submitted_by,
    )
    ev_rec = EvaluationRecord(
        id=result["id"],
        task_id=task_id,
        title=req.title,
        submitted_by=req.submitted_by,
        submitted_solution_json={"text": req.submitted_text, "claimed_hashes": req.claimed_hashes},
        reference_solution_json=reference,
        criterion_scores_json=result["criterion_scores"],
        total_score=result["total_score"],
        critical_errors_json=result["critical_errors"],
        missing_requirements_json=result["missing_requirements"],
        unsupported_conclusions_json=result["unsupported_conclusions"],
        incorrect_assumptions_json=result["incorrect_assumptions"],
        suggested_corrections_json=result["suggested_corrections"],
        checks_executed_json=result["checks_executed"],
        decision=result["decision"],
        created_at=utc_now(),
    )
    db.add(ev_rec)
    db.commit()
    record_audit_event(
        db,
        event_type="EVALUATION_COMPLETED",
        component="evaluation_engine",
        severity="WARNING" if result["decision"] == "REJECTED" else "INFO",
        message=f"Evaluated '{req.title}': {result['total_score']}/100 ({result['decision']}).",
        details={"evaluation_id": ev_rec.id, "task_id": task_id, "decision": result["decision"]},
    )
    return result | {"task_id": task_id}


@router.get("/evaluations")
def list_evaluations(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(EvaluationRecord).order_by(desc(EvaluationRecord.created_at))).all()
    return {
        "items": [
            {
                "id": e.id,
                "task_id": e.task_id,
                "title": e.title,
                "submitted_by": e.submitted_by,
                "total_score": e.total_score,
                "decision": e.decision,
                "criterion_scores": e.criterion_scores_json,
                "critical_errors": e.critical_errors_json,
                "missing_requirements": e.missing_requirements_json,
                "unsupported_conclusions": e.unsupported_conclusions_json,
                "incorrect_assumptions": e.incorrect_assumptions_json,
                "suggested_corrections": e.suggested_corrections_json,
                "checks_executed": e.checks_executed_json,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in items
        ]
    }


# ---------------------------------------------------------------------------
# Module 6: Cybersecurity Task Generator
# ---------------------------------------------------------------------------


@router.post("/tasks/generate")
def create_generated_task(req: TaskGenerateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        t = generate_task(specialization=req.specialization, difficulty=req.difficulty, seed=req.seed)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    row = GeneratedTask(
        id=t["id"],
        title=t["title"],
        difficulty=t["difficulty"],
        specialization=t["specialization"],
        seed=t["seed"],
        scenario=t["scenario"],
        initial_environment_json=t["initial_environment"],
        artifacts_json=t["artifacts"],
        problem_statement=t["problem_statement"],
        expected_outcome=t["expected_outcome"],
        reference_solution_json=t["reference_solution"],
        automated_tests_json=t["automated_tests"],
        acceptance_criteria_json=t["acceptance_criteria"],
        expected_evidence_json=t["expected_evidence"],
        evaluation_rubric_json=t["evaluation_rubric"],
        created_at=utc_now(),
    )
    db.add(row)
    db.commit()
    record_audit_event(
        db,
        event_type="TASK_GENERATED",
        component="task_generator",
        message=f"Generated {row.specialization} task {row.id} ({row.difficulty}, seed={row.seed}).",
        details={"task_id": row.id},
    )
    return t


@router.get("/tasks")
def list_tasks(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(GeneratedTask).order_by(desc(GeneratedTask.created_at))).all()
    return {
        "items": [
            {
                "id": t.id,
                "title": t.title,
                "difficulty": t.difficulty,
                "specialization": t.specialization,
                "seed": t.seed,
                "scenario": t.scenario,
                "initial_environment": t.initial_environment_json,
                "artifacts": t.artifacts_json,
                "problem_statement": t.problem_statement,
                "expected_outcome": t.expected_outcome,
                "reference_solution": t.reference_solution_json,
                "automated_tests": t.automated_tests_json,
                "acceptance_criteria": t.acceptance_criteria_json,
                "expected_evidence": t.expected_evidence_json,
                "evaluation_rubric": t.evaluation_rubric_json,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in items
        ]
    }


# ---------------------------------------------------------------------------
# Module 7: Python Security Toolkit
# ---------------------------------------------------------------------------


@router.get("/toolkit")
def list_toolkit_tools() -> dict[str, Any]:
    return {"tools": [{"id": k, **v} for k, v in TOOL_REGISTRY.items()]}


@router.post("/toolkit/execute")
def run_toolkit_tool(req: ToolkitExecuteRequest) -> dict[str, Any]:
    try:
        output = execute_toolkit_tool(req.tool_id, req.params)
        return {"tool_id": req.tool_id, "status": "OK", "output": output}
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ---------------------------------------------------------------------------
# Reporting & Exports
# ---------------------------------------------------------------------------


@router.post("/reports/generate")
def generate_report(req: ReportGenerateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    st = req.source_type.lower().strip()
    fmt = req.report_format.lower().strip()
    title = f"SENTINEL-X Report {req.source_id}"
    metadata_pairs: list[tuple[str, str]] = [("Source Type", st), ("Source ID", req.source_id)]
    md_body = ""
    raw_payload: Any = {}
    csv_events: list[dict[str, Any]] | None = None

    if st == "investigation":
        obj = db.get(Investigation, req.source_id)
        if not obj:
            raise HTTPException(status_code=404, detail="Investigation not found.")
        title = obj.title
        metadata_pairs.append(("Specialization", obj.specialization))
        metadata_pairs.append(("Status", obj.status))
        md_body = obj.report_markdown
        raw_payload = {"id": obj.id, "title": obj.title, "specialization": obj.specialization, "findings": obj.findings_json, "verification": obj.verification_json, "analysis": obj.analysis_json}
    elif st == "forensic_case":
        obj = db.get(ForensicCase, req.source_id)
        if not obj:
            raise HTTPException(status_code=404, detail="Forensic case not found.")
        title = obj.title
        metadata_pairs.append(("Events", str(len(obj.timeline_events_json or []))))
        metadata_pairs.append(("All Evidence Intact", str((obj.integrity_summary_json or {}).get("all_intact", False))))
        md_body = obj.report_markdown
        raw_payload = _serialize_forensic(obj)
        csv_events = obj.timeline_events_json or []
    elif st == "experiment":
        obj = db.get(Experiment, req.source_id)
        if not obj:
            raise HTTPException(status_code=404, detail="Experiment not found.")
        title = obj.title
        metadata_pairs.append(("Module", obj.module))
        metadata_pairs.append(("Status", obj.status))
        md_body = f"# {obj.title}\n\n## Objective\n{obj.objective}\n\n## Methodology\n{obj.methodology}\n\n## Interpretation\n{obj.interpretation}\n\n## Verification\n{json.dumps(obj.verification_json, indent=2)}\n\n## Limitations\n" + "\n".join(f"- {l}" for l in (obj.limitations_json or []))
        raw_payload = {"id": obj.id, "title": obj.title, "results": obj.results_json, "verification": obj.verification_json, "limitations": obj.limitations_json}
    elif st == "recovery":
        obj = db.get(RecoveryAssessment, req.source_id)
        if not obj:
            raise HTTPException(status_code=404, detail="Recovery assessment not found.")
        title = obj.title
        metadata_pairs.append(("Distro", obj.distro))
        metadata_pairs.append(("Recovery Status", obj.recovery_status))
        md_body = (
            f"# {obj.title}\n\n## Reported Problem\n{obj.reported_problem}\n\n"
            f"## Recovery Status\n{obj.recovery_status} (confidence: {obj.confidence})\n\n"
            f"## Detected Findings\n" + "\n".join(f"- [{f['rule_id']}] {f['title']}: {f['root_cause']}" for f in (obj.diagnostic_findings_json or []))
            + "\n\n## Remaining Issues\n" + ("\n".join(f"- {x}" for x in (obj.remaining_issues_json or [])) or "- None.")
        )
        raw_payload = _serialize_recovery(obj)
    elif st == "evaluation":
        obj = db.get(EvaluationRecord, req.source_id)
        if not obj:
            raise HTTPException(status_code=404, detail="Evaluation not found.")
        title = f"Evaluation: {obj.title}"
        metadata_pairs.append(("Score", f"{obj.total_score}/100"))
        metadata_pairs.append(("Decision", obj.decision))
        md_body = (
            f"# {title}\n\n## Decision\n{obj.decision} ({obj.total_score}/100)\n\n"
            f"## Critical Errors\n" + ("\n".join(f"- {x}" for x in (obj.critical_errors_json or [])) or "- None.")
            + "\n\n## Missing Requirements\n" + ("\n".join(f"- {x}" for x in (obj.missing_requirements_json or [])) or "- None.")
            + "\n\n## Suggested Corrections\n" + ("\n".join(f"- {x}" for x in (obj.suggested_corrections_json or [])) or "- None.")
        )
        raw_payload = {"id": obj.id, "score": obj.total_score, "decision": obj.decision, "criterion_scores": obj.criterion_scores_json, "critical_errors": obj.critical_errors_json}
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported source_type '{st}'.")

    if fmt == "pdf":
        content_bytes = build_pdf_bytes(title=title, report_id=f"PENDING", metadata_pairs=metadata_pairs, markdown_body=md_body)
    elif fmt == "md":
        content_bytes = md_body.encode("utf-8")
    elif fmt == "csv" and csv_events is not None:
        content_bytes = timeline_to_csv_bytes(csv_events)
    else:
        fmt = "json"
        content_bytes = json_bytes(raw_payload)

    saved = save_report_file(title=title, source_type=st, source_id=req.source_id, report_format=fmt, content_bytes=content_bytes)
    rec = ReportRecord(
        id=saved["report_id"],
        investigation_id=req.source_id if st == "investigation" else None,
        source_type=st,
        source_id=req.source_id,
        title=title,
        report_format=fmt,
        content_path=saved["content_path"],
        sha256=saved["sha256"],
        metadata_json={"size_bytes": saved["size_bytes"]},
        created_at=utc_now(),
    )
    db.add(rec)
    db.commit()
    return {
        "id": rec.id,
        "title": rec.title,
        "source_type": rec.source_type,
        "source_id": rec.source_id,
        "report_format": rec.report_format,
        "sha256": rec.sha256,
        "download_url": f"/api/reports/{rec.id}/download",
        "created_at": rec.created_at.isoformat() if rec.created_at else None,
    }


@router.get("/reports")
def list_reports(db: Session = Depends(get_db)) -> dict[str, Any]:
    items = db.scalars(select(ReportRecord).order_by(desc(ReportRecord.created_at))).all()
    return {
        "items": [
            {
                "id": r.id,
                "title": r.title,
                "source_type": r.source_type,
                "source_id": r.source_id,
                "report_format": r.report_format,
                "sha256": r.sha256,
                "metadata": r.metadata_json,
                "download_url": f"/api/reports/{r.id}/download",
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in items
        ]
    }


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db)):
    rec = db.get(ReportRecord, report_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Report not found.")
    path = Path(rec.content_path)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing from disk.")
    media_map = {
        "pdf": "application/pdf",
        "md": "text/markdown",
        "json": "application/json",
        "csv": "text/csv",
    }
    return FileResponse(path=path, filename=path.name, media_type=media_map.get(rec.report_format, "application/octet-stream"))
