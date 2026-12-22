import React, { useEffect, useState } from 'react';
import { Bot, Download, Play } from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/Common';

export function AgentPage() {
  const [prompt, setPrompt] = useState('Analyze this encoded ciphertext artifact, recover plaintext, and independently verify the output.');
  const [specialization, setSpecialization] = useState('auto');
  const [inlineInput, setInlineInput] = useState('');
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState<string[]>([]);
  const [samples, setSamples] = useState<any>(null);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api.listEvidence().then((r) => setEvidenceList(r.items || [])).catch(() => {});
    api.samples().then((r) => setSamples(r.samples)).catch(() => {});
  }, []);

  const toggleEvidence = (id: string) => {
    setSelectedEvidence((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const runAgent = async () => {
    setError('');
    setLoading(true);
    try {
      const res = await api.agentInvestigate({
        prompt,
        specialization,
        evidence_ids: selectedEvidence,
        inline_input: inlineInput,
      });
      setResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const exportReport = async (fmt: string) => {
    if (!result?.id) return;
    try {
      const rpt = await api.generateReport('investigation', result.id, fmt);
      window.open(rpt.download_url, '_blank');
    } catch (e: any) {
      setError(e.message);
    }
  };

  const loadSample = (spec: string) => {
    if (!samples) return;
    if (spec === 'cryptanalysis' && samples.cryptanalysis?.[1]) {
      setPrompt('Analyze this Caesar-shifted ciphertext, verify round-trip re-encryption, and document limitations.');
      setSpecialization('cryptanalysis');
      setInlineInput(samples.cryptanalysis[1].content);
    } else if (spec === 'linux_recovery' && samples.linux_logs?.[0]) {
      setPrompt('Diagnose Ubuntu nginx failure from journalctl export, generate reversible recovery plan, and verify post-recovery state.');
      setSpecialization('linux_recovery');
      setInlineInput(samples.linux_logs[0].content);
    } else if (spec === 'digital_forensics' && samples.forensic_cases?.[0]) {
      setPrompt('Reconstruct authentication timeline from auth.log, verify evidence hashes, and distinguish confirmed vs probable findings.');
      setSpecialization('digital_forensics');
      setInlineInput(samples.forensic_cases[0].content);
    }
  };

  return (
    <div className="grid grid-split">
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title"><Bot size={16} color="#60a5fa" /> Sentinel Intelligence Engine</h3>
            <div className="card-sub">Auditable 8-step investigation orchestrator running offline via deterministic Python engines.</div>
          </div>
          <span className="badge badge-info">Offline Deterministic</span>
        </div>

        <div className="btn-row mb-12">
          <button className="btn btn-sm" onClick={() => loadSample('cryptanalysis')}>Load Crypto Prompt</button>
          <button className="btn btn-sm" onClick={() => loadSample('linux_recovery')}>Load Recovery Prompt</button>
          <button className="btn btn-sm" onClick={() => loadSample('digital_forensics')}>Load Forensics Prompt</button>
        </div>

        <div className="field">
          <label>Technical Assignment / Investigation Request</label>
          <textarea rows={3} value={prompt} onChange={(e) => setPrompt(e.target.value)} />
        </div>

        <div className="field">
          <label>Specialization Routing</label>
          <select value={specialization} onChange={(e) => setSpecialization(e.target.value)}>
            <option value="auto">Auto-detect specialization</option>
            <option value="cryptanalysis">Cryptanalysis</option>
            <option value="linux_recovery">Linux System Recovery & Verification</option>
            <option value="digital_forensics">Digital Forensic Reconstruction</option>
          </select>
        </div>

        <div className="field">
          <label>Inline Artifact / Log / Ciphertext (optional)</label>
          <textarea rows={6} value={inlineInput} onChange={(e) => setInlineInput(e.target.value)} placeholder="Paste ciphertext, journalctl export, or log lines here..." />
        </div>

        {evidenceList.length > 0 && (
          <div className="field">
            <label>Attach Preserved Read-Only Evidence ({selectedEvidence.length} selected)</label>
            <div style={{ maxHeight: 150, overflowY: 'auto' }}>
              {evidenceList.map((ev) => (
                <label className="checkbox-row" key={ev.id} style={{ cursor: 'pointer', marginBottom: 6 }}>
                  <input type="checkbox" checked={selectedEvidence.includes(ev.id)} onChange={() => toggleEvidence(ev.id)} />
                  <span style={{ fontSize: 12 }}>
                    <strong className="mono">{ev.id}</strong> — {ev.filename} <span className="muted">({ev.size_bytes} B)</span>
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}

        {error && <div className="alert alert-danger">{error}</div>}
        <button className="btn btn-primary" onClick={runAgent} disabled={loading}>
          <Play size={14} /> {loading ? 'Executing 8-step workflow...' : 'Execute Investigation'}
        </button>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Execution Plan, Findings & Verification</h3>
            {result && <div className="card-sub mono">{result.id} · {result.specialization}</div>}
          </div>
          {result && (
            <div className="btn-row">
              <StatusBadge status={result.quality_control?.status} />
              <button className="btn btn-sm" onClick={() => exportReport('pdf')}><Download size={12} /> PDF</button>
              <button className="btn btn-sm" onClick={() => exportReport('md')}><Download size={12} /> MD</button>
            </div>
          )}
        </div>

        {!result ? (
          <div className="empty-state">Submit a cybersecurity task and artifact to view the auditable 8-step execution trace, evidence-backed findings, and verification checks.</div>
        ) : (
          <div>
            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>8-STEP WORKFLOW TRACE</strong>
              <div className="mt-12">
                {result.plan.map((s: any) => (
                  <div className="step-item" key={s.step}>
                    <div className="step-num">{s.step}</div>
                    <div style={{ flex: 1 }}>
                      <div className="flex-between">
                        <strong style={{ fontSize: 12 }}>{s.phase}</strong>
                        <StatusBadge status={s.status} />
                      </div>
                      <div className="muted">{s.justification}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>CONFIRMED FINDINGS</strong>
              <div className="code-box mt-12">
                {(result.findings.confirmed || []).length > 0 ? result.findings.confirmed.map((x: string) => `• ${x}`).join('\n') : 'None.'}
              </div>
            </div>

            {(result.findings.probable || []).length > 0 && (
              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#fbbf24' }}>PROBABLE FINDINGS</strong>
                <div className="code-box mt-12">{result.findings.probable.map((x: string) => `• ${x}`).join('\n')}</div>
              </div>
            )}

            {((result.findings.missing_evidence || []).length > 0 || (result.findings.inconclusive || []).length > 0) && (
              <div className="mb-12">
                <strong style={{ fontSize: 12, color: '#93a6c2' }}>MISSING EVIDENCE / INCONCLUSIVE</strong>
                <div className="code-box mt-12">
                  {[...(result.findings.missing_evidence || []), ...(result.findings.inconclusive || [])].map((x: string) => `• ${x}`).join('\n')}
                </div>
              </div>
            )}

            <div className="mb-12">
              <div className="flex-between mb-12">
                <strong style={{ fontSize: 12, color: '#93a6c2' }}>FINAL REPORT PREVIEW</strong>
                <StatusBadge status={result.verification?.overall_verified ? 'VERIFIED' : 'PARTIAL'} />
              </div>
              <div className="code-box">{result.report_markdown}</div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
