"""Run all five SENTINEL-X acceptance demonstrations (A-E) offline from the CLI."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.cryptanalysis.engine import run_classical_analysis
from app.digital_forensics.engine import reconstruct_forensic_case
from app.evaluation.evaluator import evaluate_solution
from app.linux_recovery.engine import execute_simulated_recovery, parse_diagnostic_bundle
from app.task_generator.generator import generate_task


def main() -> None:
    print("=== SENTINEL-X ACCEPTANCE DEMONSTRATIONS (OFFLINE) ===\n")

    # Demo A: Cryptanalysis
    caesar_text = (ROOT / "sample_data/cryptanalysis/sample_caesar_shift7.txt").read_text(encoding="utf-8")
    res_a = run_classical_analysis(caesar_text, mode="caesar")
    best = res_a["results"]["caesar"]["best_candidate"]
    print("[DEMO A - CRYPTANALYSIS]")
    print(f"  Input SHA-256: {res_a['input_sha256']}")
    print(f"  Recovered shift: {best['encryption_shift']} | chi2: {best['chi_squared']}")
    print(f"  Plaintext: {best['plaintext'][:90]}...")
    print(f"  Verification: {res_a['verification_checks']}\n")

    # Demo B: Linux Recovery
    linux_log = (ROOT / "sample_data/linux_logs/ubuntu_nginx_failure_journal.log").read_text(encoding="utf-8")
    diag = parse_diagnostic_bundle(linux_log, distro="ubuntu")
    all_ids = [a["action_id"] for a in diag["recovery_plan"]]
    sim = execute_simulated_recovery(diag["initial_state"], diag["diagnostic_findings"], diag["recovery_plan"], all_ids)
    print("[DEMO B - LINUX RECOVERY]")
    print(f"  Faults detected: {[f['rule_id'] for f in diag['diagnostic_findings']]}")
    print(f"  Authorized actions simulated: {all_ids}")
    print(f"  Verification checks passed: {sim['verification']['passed_checks']}/{sim['verification']['total_checks']}")
    print(f"  Final Recovery Status: {sim['recovery_status']} (confidence={sim['confidence']})\n")

    # Demo C: Forensic Reconstruction
    forensic_dir = ROOT / "sample_data/forensic_cases"
    artifacts = []
    for p in sorted(forensic_dir.iterdir()):
        content = p.read_text(encoding="utf-8")
        artifacts.append(
            {
                "evidence_id": f"EVD-{p.stem.upper()}",
                "filename": p.name,
                "source_type": p.suffix.lstrip("."),
                "content": content,
                "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            }
        )
    recon = reconstruct_forensic_case(artifacts, gap_threshold_minutes=30, default_year=2026)
    print("[DEMO C - DIGITAL FORENSICS]")
    print(f"  Events reconstructed (UTC): {recon['total_events']}")
    print(f"  Timezone conflicts detected: {len(recon['conflicting_timestamps'])}")
    print(f"  Timeline gaps >= 30m: {len(recon['timeline_gaps'])}")
    print(f"  Correlations: {len(recon['correlations'])}")
    print(f"  Confirmed: {len(recon['confirmed_findings'])} | Probable: {len(recon['probable_findings'])} | Inconclusive: {len(recon['inconclusive_findings'])}\n")

    # Demo E: Deterministic Task Generator
    task = generate_task("cryptanalysis", "intermediate", seed=42)
    print("[DEMO E - TASK GENERATOR]")
    print(f"  Task ID: {task['id']} | Title: {task['title']}")
    print(f"  Artifact SHA-256: {task['artifacts'][0]['sha256']}\n")

    # Demo D: AI Output Evaluation
    ref = task["reference_solution"]
    candidate = (
        f"## Summary\nInput SHA-256: {ref['artifact_sha256']}\n"
        f"Methodology: Base64 decode, entropy/IoC, Python Caesar analysis.\n"
        f"Recovered plaintext: {ref['recovered_plaintext']}\n"
        f"Verification: Round-trip re-encryption matches input exactly.\n"
        f"Limitations & Assumptions: Classical cipher only; edge cases handled.\n"
    )
    eval_res = evaluate_solution("Demo D Candidate", candidate, ref, claimed_hashes=[ref["artifact_sha256"]])
    print("[DEMO D - AI OUTPUT EVALUATION]")
    print(f"  Score: {eval_res['total_score']}/{eval_res['max_score']} | Decision: {eval_res['decision']}")
    print(f"  Safety Gate Triggered: {eval_res['safety_gate_triggered']}")
    print(json.dumps(eval_res["criterion_scores"], indent=2))


if __name__ == "__main__":
    main()
