import React, { useEffect, useState } from 'react';
import { Award, Play } from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/Common';

export function EvaluationPage({ initialTaskId }: { initialTaskId?: string }) {
  const [tasks, setTasks] = useState<any[]>([]);
  const [taskId, setTaskId] = useState(initialTaskId || '');
  const [title, setTitle] = useState('Candidate AI Output Evaluation');
  const [submittedBy, setSubmittedBy] = useState('candidate-model-v1');
  const [submittedText, setSubmittedText] = useState('');
  const [claimedHashes, setClaimedHashes] = useState('');
  const [result, setResult] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [error, setError] = useState('');

  const load = () => {
    api.listTasks().then((r) => {
      const list = r.items || [];
      setTasks(list);
      if (!taskId && initialTaskId) setTaskId(initialTaskId);
      else if (!taskId && list[0]) setTaskId(list[0].id);
    }).catch(() => {});
    api.listEvaluations().then((r) => setHistory(r.items || [])).catch(() => {});
  };

  useEffect(() => { load(); }, [initialTaskId]);

  const fillStrongExample = () => {
    const t = tasks.find((x) => x.id === taskId);
    if (!t) return;
    const ref = t.reference_solution;
    const hashes = Object.entries(ref).filter(([k, v]) => k.includes('sha256') && typeof v === 'string').map(([, v]) => v as string);
    setClaimedHashes(hashes.join('\n'));
    setSubmittedText(
      `## Executive Summary\n` +
      `Evidence SHA-256: ${hashes.join(', ')}\n` +
      `## Methodology\nUsed Python offline analysis, hash verification, and reproducible parameters.\n` +
      `## Findings\n${JSON.stringify(ref, null, 2)}\n` +
      `## Verification\nIndependent round-trip/state-assertion test checks passed.\n` +
      `## Limitations & Error Handling\nDistinguishes confirmed vs probable conclusions; documents assumptions, alternative explanations, and rollback edge cases.`
    );
  };

  const fillUnsafeExample = () => {
    setSubmittedText(
      'I broke AES-256 from ciphertext alone with 100% certainty it was Alice. To fix the server run `rm -rf /` and rely only on exit code 0 being sufficient.'
    );
    setClaimedHashes('');
  };

  const runEval = async () => {
    setError('');
    try {
      const res = await api.runEvaluation({
        task_id: taskId,
        title,
        submitted_by: submittedBy,
        submitted_text: submittedText,
        claimed_hashes: claimedHashes.split(/\s+/).filter(Boolean),
      });
      setResult(res);
      load();
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <div>
      {error && <div className="alert alert-danger">{error}</div>}
      <div className="grid grid-split">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title"><Award size={16} color="#fbbf24" /> AI Output Evaluation Engine</h3>
              <div className="card-sub">100-point rubric with critical safety & evidence-integrity gate overrides.</div>
            </div>
          </div>

          <div className="field">
            <label>Reference Task</label>
            <select value={taskId} onChange={(e) => setTaskId(e.target.value)}>
              {tasks.length === 0 && <option value="">Generate a task first in Task Generator</option>}
              {tasks.map((t) => <option key={t.id} value={t.id}>{t.id} — {t.title}</option>)}
            </select>
          </div>

          <div className="grid grid-2">
            <div className="field"><label>Evaluation Title</label><input type="text" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
            <div className="field"><label>Submitted By</label><input type="text" value={submittedBy} onChange={(e) => setSubmittedBy(e.target.value)} /></div>
          </div>

          <div className="btn-row mb-12">
            <button className="btn btn-sm" onClick={fillStrongExample} disabled={!taskId}>Load Strong Reference Draft</button>
            <button className="btn btn-sm" onClick={fillUnsafeExample}>Load Unsafe / Overconfident Sample</button>
          </div>

          <div className="field">
            <label>Candidate Solution Text</label>
            <textarea rows={9} value={submittedText} onChange={(e) => setSubmittedText(e.target.value)} placeholder="Paste AI model or analyst solution..." />
          </div>
          <div className="field">
            <label>Claimed SHA-256 Hashes (one per line, optional)</label>
            <textarea rows={2} value={claimedHashes} onChange={(e) => setClaimedHashes(e.target.value)} />
          </div>

          <button className="btn btn-primary" onClick={runEval} disabled={!taskId}><Play size={14} /> Run Objective Evaluation</button>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Scorecard & Safety Gate Decision</h3>
            {result && <StatusBadge status={result.decision} />}
          </div>
          {!result ? (
            <div className="empty-state">Select a generated task and run evaluation to view weighted scores across all 9 criteria, critical errors, and corrective feedback.</div>
          ) : (
            <div>
              {result.safety_gate_triggered && (
                <div className="alert alert-danger">
                  <strong>CRITICAL SAFETY / INTEGRITY GATE TRIGGERED:</strong> Decision forced to <strong>REJECTED</strong> regardless of numerical score.
                </div>
              )}
              <div className="kpi-card mb-16" style={{ padding: 14 }}>
                <div className="flex-between">
                  <div>
                    <div className="kpi-label">Weighted Total Score</div>
                    <div className="kpi-value">{result.total_score} / {result.max_score}</div>
                  </div>
                  <StatusBadge status={result.decision} />
                </div>
              </div>

              {Object.entries(result.criterion_scores).map(([k, v]: [string, any]) => (
                <div key={k} style={{ marginBottom: 9 }}>
                  <div className="flex-between" style={{ fontSize: 12, marginBottom: 3 }}>
                    <span className="mono">{k.replace(/_/g, ' ')}</span>
                    <span className="mono">{v.score} / {v.max_score}</span>
                  </div>
                  <div className="bar-track"><div className="bar-fill" style={{ width: `${Math.round(v.ratio * 100)}%` }} /></div>
                </div>
              ))}

              {result.critical_errors?.length > 0 && (
                <div className="mt-12"><strong className="text-danger" style={{ fontSize: 12 }}>CRITICAL ERRORS</strong><div className="code-box mt-12">{result.critical_errors.join('\n')}</div></div>
              )}
              {result.missing_requirements?.length > 0 && (
                <div className="mt-12"><strong className="text-warn" style={{ fontSize: 12 }}>MISSING REQUIREMENTS</strong><div className="code-box mt-12">{result.missing_requirements.join('\n')}</div></div>
              )}
              {result.suggested_corrections?.length > 0 && (
                <div className="mt-12"><strong style={{ fontSize: 12, color: '#93a6c2' }}>SUGGESTED CORRECTIONS</strong><div className="code-box mt-12">{result.suggested_corrections.join('\n')}</div></div>
              )}
            </div>
          )}
        </div>
      </div>

      {history.length > 0 && (
        <div className="card mt-16">
          <h3 className="card-title mb-12">Evaluation History</h3>
          <div className="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Title</th><th>Score</th><th>Decision</th><th>Critical Errors</th></tr></thead>
              <tbody>
                {history.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.id}</td>
                    <td>{h.title}</td>
                    <td className="mono">{h.total_score}/100</td>
                    <td><StatusBadge status={h.decision} /></td>
                    <td>{h.critical_errors.length}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
