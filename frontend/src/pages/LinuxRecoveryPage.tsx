import React, { useEffect, useState } from 'react';
import { CheckCircle2, Play, ShieldAlert, TerminalSquare } from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/Common';

export function LinuxRecoveryPage() {
  const [samples, setSamples] = useState<any[]>([]);
  const [title, setTitle] = useState('Ubuntu Nginx Service Outage');
  const [distro, setDistro] = useState('ubuntu');
  const [reportedProblem, setReportedProblem] = useState('nginx.service fails to start and /health returns 502.');
  const [logs, setLogs] = useState('');
  const [assessment, setAssessment] = useState<any>(null);
  const [approvedIds, setApprovedIds] = useState<string[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const loadHistory = () => api.listRecoveries().then((r) => setHistory(r.items || [])).catch(() => {});

  useEffect(() => {
    api.samples().then((r) => {
      const list = r.samples?.linux_logs || [];
      setSamples(list);
      if (list[0]) setLogs(list[0].content);
    }).catch(() => {});
    loadHistory();
  }, []);

  const diagnose = async () => {
    setError('');
    setLoading(true);
    try {
      const res = await api.recoveryDiagnose({ title, distro, reported_problem: reportedProblem, logs });
      setAssessment(res);
      setApprovedIds([]);
      loadHistory();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const toggleAction = (id: string) => {
    setApprovedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const executeApproved = async () => {
    if (!assessment) return;
    setError('');
    setLoading(true);
    try {
      const res = await api.recoveryExecute(assessment.id, {
        approved_action_ids: approvedIds,
        operator: 'authorized-operator',
      });
      setAssessment(res);
      loadHistory();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="alert alert-warn">
        <strong>Safety Gate Active:</strong> Real host OS command execution is disabled. Proposed recovery steps execute strictly in an isolated state model after explicit operator authorization and rollback review.
      </div>
      {error && <div className="alert alert-danger">{error}</div>}

      <div className="grid grid-split">
        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title"><TerminalSquare size={16} color="#34d399" /> Linux Diagnostic Intake</h3>
              <div className="card-sub">Parse journalctl, dmesg, syslog, dpkg/apt, fstab, and service configuration exports.</div>
            </div>
          </div>

          <div className="btn-row mb-12">
            {samples.map((s) => (
              <button
                key={s.filename}
                className="btn btn-sm"
                onClick={() => {
                  setLogs(s.content);
                  setTitle(`Diagnostic: ${s.filename}`);
                  setDistro(s.filename.includes('debian') ? 'debian' : 'ubuntu');
                }}
              >
                Load {s.filename}
              </button>
            ))}
          </div>

          <div className="grid grid-2">
            <div className="field"><label>Assessment Title</label><input type="text" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
            <div className="field">
              <label>Distribution Profile</label>
              <select value={distro} onChange={(e) => setDistro(e.target.value)}>
                <option value="ubuntu">Ubuntu (22.04 / 24.04)</option>
                <option value="debian">Debian (12 / Bookworm)</option>
                <option value="generic-linux">Generic systemd Linux</option>
              </select>
            </div>
          </div>

          <div className="field"><label>Reported Problem</label><input type="text" value={reportedProblem} onChange={(e) => setReportedProblem(e.target.value)} /></div>
          <div className="field"><label>Diagnostic Log Export</label><textarea rows={9} value={logs} onChange={(e) => setLogs(e.target.value)} /></div>

          <button className="btn btn-primary" onClick={diagnose} disabled={loading}>
            <Play size={14} /> {loading ? 'Diagnosing...' : 'Diagnose & Generate Recovery Plan'}
          </button>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title"><ShieldAlert size={16} color="#fbbf24" /> Recovery Plan & State Verification</h3>
              {assessment && <div className="card-sub mono">{assessment.id} · Confidence: {assessment.confidence}</div>}
            </div>
            {assessment && <StatusBadge status={assessment.recovery_status} />}
          </div>

          {!assessment ? (
            <div className="empty-state">Submit Linux diagnostic logs to identify root causes, review rollback strategies, authorize recovery steps, and verify the post-recovery state.</div>
          ) : (
            <div>
              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#93a6c2' }}>DETECTED DIAGNOSTIC FINDINGS ({assessment.diagnostic_findings.length})</strong>
                <div className="mt-12">
                  {assessment.diagnostic_findings.map((f: any) => (
                    <div className="step-item" key={f.rule_id}>
                      <StatusBadge status={f.severity} />
                      <div>
                        <strong style={{ fontSize: 12.5 }}>{f.title}</strong>
                        <div className="muted">{f.root_cause} ({f.evidence_count} match(es))</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="mb-12">
                <div className="flex-between mb-12">
                  <strong style={{ fontSize: 12, color: '#93a6c2' }}>EXPLICIT AUTHORIZATION GATE ({approvedIds.length}/{assessment.recovery_plan.length} approved)</strong>
                  <button className="btn btn-sm" onClick={() => setApprovedIds(assessment.recovery_plan.map((a: any) => a.action_id))}>Approve All Safe</button>
                </div>
                {assessment.recovery_plan.map((a: any) => (
                  <label className="checkbox-row" key={a.action_id} style={{ cursor: 'pointer' }}>
                    <input type="checkbox" checked={approvedIds.includes(a.action_id)} onChange={() => toggleAction(a.action_id)} />
                    <div style={{ flex: 1 }}>
                      <div className="flex-between">
                        <strong style={{ fontSize: 12.5 }}>{a.action_id}: {a.step}</strong>
                        <StatusBadge status={a.safety_check?.safe_for_simulation ? 'OK' : 'CRITICAL'} />
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, color: '#38bdf8', margin: '3px 0' }}>$ {a.command}</div>
                      <div className="muted">Effect: {a.expected_effect}</div>
                      <div className="muted">Risk: {a.risk} · Rollback: {a.rollback_strategy}</div>
                    </div>
                  </label>
                ))}
                <button className="btn btn-ok mt-12" onClick={executeApproved} disabled={loading}>
                  <CheckCircle2 size={14} /> Execute Authorized Simulation & Verify State
                </button>
              </div>

              {assessment.verification_results?.details?.length > 0 && (
                <div className="mt-16">
                  <strong style={{ fontSize: 12, color: '#93a6c2' }}>
                    POST-RECOVERY VERIFICATION CHECKS ({assessment.verification_results.passed_checks}/{assessment.verification_results.total_checks} passed)
                  </strong>
                  <div className="table-wrap mt-12">
                    <table>
                      <thead><tr><th>Check</th><th>Expected</th><th>Actual</th><th>Result</th></tr></thead>
                      <tbody>
                        {assessment.verification_results.details.map((chk: any) => (
                          <tr key={chk.id}>
                            <td><div className="mono" style={{ fontSize: 11.5 }}>{chk.id}</div><div className="muted">{chk.description}</div></td>
                            <td className="mono">{String(chk.expected)}</td>
                            <td className="mono">{String(chk.actual)}</td>
                            <td><StatusBadge status={chk.passed ? 'PASS' : 'FAILED'} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {assessment.verification_results?.before_after_diff?.length > 0 && (
                <div className="mt-16">
                  <strong style={{ fontSize: 12, color: '#93a6c2' }}>BEFORE / AFTER STATE COMPARISON</strong>
                  <div className="table-wrap mt-12">
                    <table>
                      <thead><tr><th>State Field</th><th>Before</th><th>After</th></tr></thead>
                      <tbody>
                        {assessment.verification_results.before_after_diff.map((d: any) => (
                          <tr key={d.field}>
                            <td className="mono">{d.field}</td>
                            <td className="mono text-warn">{JSON.stringify(d.before)}</td>
                            <td className="mono text-ok">{JSON.stringify(d.after)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {history.length > 0 && (
        <div className="card mt-16">
          <h3 className="card-title mb-12">Assessment History</h3>
          <div className="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Title</th><th>Distro</th><th>Findings</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                {history.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.id}</td>
                    <td>{h.title}</td>
                    <td className="mono">{h.distro}</td>
                    <td>{h.diagnostic_findings.length}</td>
                    <td><StatusBadge status={h.recovery_status} /></td>
                    <td><button className="btn btn-sm" onClick={() => { setAssessment(h); setApprovedIds(h.approved_actions || []); }}>Open</button></td>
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
