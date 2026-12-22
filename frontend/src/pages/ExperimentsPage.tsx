import React, { useEffect, useState } from 'react';
import { Download, History } from 'lucide-react';
import { api, downloadJson } from '../services/api';
import { fmtDate, StatusBadge } from '../components/Common';

export function ExperimentsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [selected, setSelected] = useState<any>(null);

  useEffect(() => {
    api.listExperiments().then((r) => setItems(r.items || [])).catch(() => {});
  }, []);

  return (
    <div className="grid grid-split">
      <div className="card">
        <h3 className="card-title mb-12"><History size={16} color="#38bdf8" /> Experiment History ({items.length})</h3>
        {items.length === 0 ? (
          <div className="empty-state">No experiments saved yet. Run an analysis in the Cryptanalysis Lab.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>ID</th><th>Title</th><th>Module</th><th>Status</th><th>Date</th></tr></thead>
              <tbody>
                {items.map((e) => (
                  <tr key={e.id} style={{ cursor: 'pointer' }} onClick={() => setSelected(e)}>
                    <td className="mono">{e.id}</td>
                    <td>{e.title}</td>
                    <td className="mono">{e.module}</td>
                    <td><StatusBadge status={e.status} /></td>
                    <td className="mono muted">{fmtDate(e.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Experiment Record</h3>
          {selected && <button className="btn btn-sm" onClick={() => downloadJson(`${selected.id}.json`, selected)}><Download size={12} /> Export</button>}
        </div>
        {!selected ? (
          <div className="empty-state">Select an experiment row to inspect methodology, verification results, interpretation, and limitations.</div>
        ) : (
          <div>
            <p><strong>Objective:</strong> {selected.objective}</p>
            <p><strong>Methodology:</strong> <span className="mono">{selected.methodology}</span></p>
            <p><strong>Interpretation:</strong> {selected.interpretation}</p>
            <strong style={{ fontSize: 12, color: '#93a6c2' }}>VERIFICATION</strong>
            <div className="code-box mt-12 mb-12">{JSON.stringify(selected.verification, null, 2)}</div>
            <strong style={{ fontSize: 12, color: '#93a6c2' }}>LIMITATIONS</strong>
            <div className="code-box mt-12">{(selected.limitations || []).join('\n')}</div>
          </div>
        )}
      </div>
    </div>
  );
}
