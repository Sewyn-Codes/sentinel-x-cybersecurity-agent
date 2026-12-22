import React, { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { api } from '../services/api';
import { fmtDate } from '../components/Common';

export function ReportsPage() {
  const [reports, setReports] = useState<any[]>([]);
  const [error, setError] = useState('');

  const load = () => api.listReports().then((r) => setReports(r.items || [])).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h3 className="card-title"><FileText size={16} color="#60a5fa" /> Exported Technical Reports</h3>
          <div className="card-sub">Every generated PDF, Markdown, JSON, and CSV report is SHA-256 hashed and stored for reproducible review.</div>
        </div>
        <button className="btn btn-sm" onClick={load}>Refresh</button>
      </div>
      {error && <div className="alert alert-danger">{error}</div>}
      {reports.length === 0 ? (
        <div className="empty-state">No reports exported yet. Export PDF, Markdown, or CSV from the Agent, Forensics, or Timeline Explorer views.</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>Report ID</th><th>Title</th><th>Source</th><th>Format</th><th>SHA-256</th><th>Created</th><th>Download</th></tr></thead>
            <tbody>
              {reports.map((r) => (
                <tr key={r.id}>
                  <td className="mono">{r.id}</td>
                  <td>{r.title}</td>
                  <td className="mono">{r.source_type}: {r.source_id}</td>
                  <td><span className="badge badge-info">{r.report_format.toUpperCase()}</span></td>
                  <td className="mono muted">{r.sha256.slice(0, 16)}…</td>
                  <td className="mono">{fmtDate(r.created_at)}</td>
                  <td><a className="btn btn-sm" href={r.download_url} target="_blank" rel="noreferrer"><Download size={12} /> Download</a></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
