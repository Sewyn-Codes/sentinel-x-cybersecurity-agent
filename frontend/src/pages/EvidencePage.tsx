import React, { useEffect, useState } from 'react';
import { CheckCircle2, Download, ShieldCheck, Upload } from 'lucide-react';
import { api, downloadJson } from '../services/api';
import { fmtDate, StatusBadge } from '../components/Common';

export function EvidencePage() {
  const [items, setItems] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);
  const [sourceType, setSourceType] = useState('uploaded_artifact');
  const [notes, setNotes] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const load = () => api.listEvidence().then((r) => setItems(r.items || [])).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError('');
    setMessage('');
    try {
      const res = await api.uploadEvidenceFile(file, sourceType, notes);
      setMessage(`Ingested read-only evidence ${res.id} (SHA-256 verified post-write).`);
      setSelected(res);
      load();
    } catch (err: any) {
      setError(err.message);
    }
    e.target.value = '';
  };

  const inspectItem = async (id: string) => {
    setError('');
    try {
      setSelected(await api.getEvidence(id));
    } catch (e: any) {
      setError(e.message);
    }
  };

  const verifyItem = async (id: string) => {
    setError('');
    setMessage('');
    try {
      const res = await api.verifyEvidence(id);
      setMessage(`Verification for ${id}: ${res.status} (integrity_ok=${res.integrity_ok})`);
      load();
      inspectItem(id);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const exportManifest = async () => {
    try {
      const man = await api.evidenceManifest();
      downloadJson(`${man.manifest_id}.json`, man);
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <div>
      {error && <div className="alert alert-danger">{error}</div>}
      {message && <div className="alert alert-ok">{message}</div>}

      <div className="card mb-16">
        <div className="card-header">
          <div>
            <h3 className="card-title"><Upload size={16} color="#60a5fa" /> Read-Only Evidence Ingestion</h3>
            <div className="card-sub">Every uploaded file is hashed (SHA-256 & SHA-512), verified post-write, marked read-only, and tracked in a chain-of-custody ledger.</div>
          </div>
          <button className="btn btn-sm" onClick={exportManifest}><Download size={12} /> Export Verified Manifest</button>
        </div>
        <div className="grid grid-3" style={{ alignItems: 'end' }}>
          <div className="field" style={{ marginBottom: 0 }}>
            <label>Source Type</label>
            <select value={sourceType} onChange={(e) => setSourceType(e.target.value)}>
              <option value="uploaded_artifact">Uploaded Artifact</option>
              <option value="auth_log">Linux Auth Log</option>
              <option value="web_log">Web Access Log</option>
              <option value="system_log">System / Journal Log</option>
              <option value="ciphertext">Cryptographic Artifact</option>
              <option value="csv_events">CSV / JSON Event Dataset</option>
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label>Ingestion Notes</label>
            <input type="text" value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Acquisition source / ticket reference" />
          </div>
          <label className="btn btn-primary" style={{ cursor: 'pointer', height: 36 }}>
            <Upload size={14} /> Select File to Ingest
            <input type="file" onChange={handleUpload} style={{ display: 'none' }} />
          </label>
        </div>
      </div>

      <div className="grid grid-split">
        <div className="card">
          <h3 className="card-title mb-12">Preserved Evidence Repository ({items.length})</h3>
          {items.length === 0 ? (
            <div className="empty-state">No evidence items ingested yet. Upload a file or run the Forensic Reconstruction lab.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>ID</th><th>Filename</th><th>Size</th><th>Status</th><th>Actions</th></tr></thead>
                <tbody>
                  {items.map((it) => (
                    <tr key={it.id}>
                      <td className="mono">{it.id}</td>
                      <td>{it.filename}<div className="muted mono">{it.sha256.slice(0, 16)}…</div></td>
                      <td className="mono">{it.size_bytes} B</td>
                      <td><StatusBadge status={it.status} /></td>
                      <td>
                        <div className="btn-row">
                          <button className="btn btn-sm" onClick={() => inspectItem(it.id)}>Inspect</button>
                          <button className="btn btn-sm" onClick={() => verifyItem(it.id)}><ShieldCheck size={12} /> Verify</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h3 className="card-title mb-12">Evidence Metadata & Chain of Custody</h3>
          {!selected ? (
            <div className="empty-state">Select an evidence item to view SHA-256/SHA-512 hashes, metadata, and custody audit trail.</div>
          ) : (
            <div>
              <div className="flex-between mb-12">
                <strong className="mono">{selected.id} — {selected.filename}</strong>
                <StatusBadge status={selected.status} />
              </div>
              <div className="code-box mb-12">
                {`SHA-256:   ${selected.sha256}\nSHA-512:   ${selected.sha512}\nSize:      ${selected.size_bytes} bytes\nRead-Only: ${selected.read_only}\nAcquired:  ${fmtDate(selected.acquired_at)}\nVerified:  ${fmtDate(selected.last_verified_at)}`}
              </div>
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>CHAIN OF CUSTODY LOG</strong>
              <div className="mt-12">
                {(selected.custody_logs || []).map((log: any) => (
                  <div className="step-item" key={log.id}>
                    <CheckCircle2 size={15} color={log.integrity_ok === false ? '#ef4444' : '#34d399'} style={{ flexShrink: 0, marginTop: 2 }} />
                    <div style={{ flex: 1 }}>
                      <div className="flex-between">
                        <strong style={{ fontSize: 12 }}>{log.action} · {log.actor}</strong>
                        <span className="muted mono">{fmtDate(log.timestamp)}</span>
                      </div>
                      <div className="muted">{log.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
