import React, { useEffect, useState } from 'react';
import { Download, FileSearch, Play } from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/Common';

export function ForensicsPage() {
  const [title, setTitle] = useState('Multi-Source Web & Auth Incident Reconstruction');
  const [scope, setScope] = useState('Preserve read-only evidence, normalize timestamps to UTC, correlate IP/account activity, and classify findings strictly by evidence strength.');
  const [gapMinutes, setGapMinutes] = useState(30);
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [samples, setSamples] = useState<any[]>([]);
  const [useSamples, setUseSamples] = useState(true);
  const [caseData, setCaseData] = useState<any>(null);
  const [cases, setCases] = useState<any[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const refresh = () => {
    api.listEvidence().then((r) => setEvidenceList(r.items || [])).catch(() => {});
    api.listForensicCases().then((r) => setCases(r.items || [])).catch(() => {});
  };

  useEffect(() => {
    refresh();
    api.samples().then((r) => setSamples(r.samples?.forensic_cases || [])).catch(() => {});
  }, []);

  const toggleId = (id: string) => setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const runReconstruction = async () => {
    setError('');
    setLoading(true);
    try {
      const payload: any = {
        title,
        scope,
        evidence_ids: selectedIds,
        gap_threshold_minutes: gapMinutes,
        default_year: 2026,
        assume_tz: '+00:00',
      };
      if (useSamples && samples.length > 0) {
        payload.inline_artifacts = samples.map((s) => ({
          filename: s.filename,
          source_type: s.filename.includes('auth') ? 'auth_log' : s.filename.includes('access') ? 'web_log' : 'csv_events',
          content: s.content,
        }));
      }
      const res = await api.forensicsReconstruct(payload);
      setCaseData(res);
      refresh();
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const exportCase = async (fmt: string) => {
    if (!caseData?.id) return;
    try {
      const rpt = await api.generateReport('forensic_case', caseData.id, fmt);
      window.open(rpt.download_url, '_blank');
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
              <h3 className="card-title"><FileSearch size={16} color="#fbbf24" /> Digital Forensic Reconstruction</h3>
              <div className="card-sub">Ingests read-only logs, verifies SHA-256/512, normalizes UTC, correlates sources, and generates 14-section reports.</div>
            </div>
          </div>

          <div className="field"><label>Case Title</label><input type="text" value={title} onChange={(e) => setTitle(e.target.value)} /></div>
          <div className="field"><label>Investigation Scope</label><textarea rows={2} value={scope} onChange={(e) => setScope(e.target.value)} /></div>
          <div className="field"><label>Gap Detection Threshold (minutes)</label><input type="number" value={gapMinutes} onChange={(e) => setGapMinutes(Number(e.target.value))} /></div>

          <label className="checkbox-row" style={{ cursor: 'pointer' }}>
            <input type="checkbox" checked={useSamples} onChange={(e) => setUseSamples(e.target.checked)} />
            <div>
              <strong style={{ fontSize: 12.5 }}>Include synthetic multi-source sample case ({samples.length} files)</strong>
              <div className="muted">auth.log (UTC syslog) + access.log (+0200 CLF offset) + endpoint_events.csv</div>
            </div>
          </label>

          {evidenceList.length > 0 && (
            <div className="field">
              <label>Or Select Existing Preserved Evidence ({selectedIds.length} selected)</label>
              <div style={{ maxHeight: 150, overflowY: 'auto' }}>
                {evidenceList.map((ev) => (
                  <label className="checkbox-row" key={ev.id} style={{ cursor: 'pointer', marginBottom: 6 }}>
                    <input type="checkbox" checked={selectedIds.includes(ev.id)} onChange={() => toggleId(ev.id)} />
                    <span style={{ fontSize: 12 }}><strong className="mono">{ev.id}</strong> — {ev.filename}</span>
                  </label>
                ))}
              </div>
            </div>
          )}

          <button className="btn btn-primary" onClick={runReconstruction} disabled={loading}>
            <Play size={14} /> {loading ? 'Reconstructing Timeline...' : 'Reconstruct Forensic Case'}
          </button>

          {cases.length > 0 && (
            <div className="mt-16">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>PREVIOUS CASES</strong>
              <div className="table-wrap mt-12">
                <table>
                  <thead><tr><th>Case ID</th><th>Events</th><th>Correlations</th><th>Open</th></tr></thead>
                  <tbody>
                    {cases.map((c) => (
                      <tr key={c.id}>
                        <td className="mono">{c.id}</td>
                        <td>{c.total_events}</td>
                        <td>{c.correlation_count}</td>
                        <td><button className="btn btn-sm" onClick={() => api.getForensicCase(c.id).then(setCaseData)}>Load</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h3 className="card-title">Evidence-Backed Findings & Report</h3>
              {caseData && <div className="card-sub mono">{caseData.id} · {caseData.total_events} events · Integrity: {caseData.integrity_summary?.all_intact ? 'INTACT' : 'CHECK'}</div>}
            </div>
            {caseData && (
              <div className="btn-row">
                <button className="btn btn-sm" onClick={() => exportCase('pdf')}><Download size={12} /> PDF</button>
                <button className="btn btn-sm" onClick={() => exportCase('csv')}><Download size={12} /> CSV</button>
                <button className="btn btn-sm" onClick={() => exportCase('md')}><Download size={12} /> MD</button>
              </div>
            )}
          </div>

          {!caseData ? (
            <div className="empty-state">Reconstruct a forensic case to inspect UTC-normalized events, timezone conflicts, timeline gaps, cross-source correlations, and calibrated findings.</div>
          ) : (
            <div>
              {caseData.conflicting_timestamps?.length > 0 && (
                <div className="alert alert-warn">
                  <strong>Timezone Offset Difference Detected:</strong> {caseData.conflicting_timestamps[0].detail}
                </div>
              )}

              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#34d399' }}>CONFIRMED FINDINGS</strong>
                {caseData.confirmed_findings.map((f: any) => (
                  <div className="step-item mt-12" key={f.id}>
                    <StatusBadge status="CONFIRMED" />
                    <div><div>{f.statement}</div><div className="muted mono">Refs: {f.evidence_refs.join(', ')}</div></div>
                  </div>
                ))}
              </div>

              {caseData.probable_findings?.length > 0 && (
                <div className="mb-12">
                  <strong style={{ fontSize: 12, color: '#fbbf24' }}>PROBABLE FINDINGS</strong>
                  {caseData.probable_findings.map((f: any) => (
                    <div className="step-item mt-12" key={f.id}>
                      <StatusBadge status="PROBABLE" />
                      <div><div>{f.statement}</div><div className="muted">{f.basis}</div></div>
                    </div>
                  ))}
                </div>
              )}

              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#93a6c2' }}>CROSS-SOURCE CORRELATIONS ({caseData.correlations.length})</strong>
                {caseData.correlations.map((c: any, idx: number) => (
                  <div className="step-item mt-12" key={idx}>
                    <span className="badge badge-info">{c.indicator}</span>
                    <div>
                      <strong style={{ fontSize: 12 }}>{c.correlation_type}</strong> ({c.event_count} events)
                      <div className="muted">{c.note}</div>
                    </div>
                  </div>
                ))}
              </div>

              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#93a6c2' }}>14-SECTION FORENSIC REPORT</strong>
                <div className="code-box mt-12">{caseData.report_markdown}</div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
