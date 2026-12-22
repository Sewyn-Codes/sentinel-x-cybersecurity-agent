import React, { useEffect, useState } from 'react';
import { Settings, ShieldCheck } from 'lucide-react';
import { api } from '../services/api';
import { fmtDate, StatusBadge } from '../components/Common';

export function SettingsPage() {
  const [cfg, setCfg] = useState<any>(null);
  const [logs, setLogs] = useState<any[]>([]);

  useEffect(() => {
    api.settings().then(setCfg).catch(() => {});
    api.auditLogs(60).then((r) => setLogs(r.items || [])).catch(() => {});
  }, []);

  return (
    <div className="grid grid-2">
      <div className="card">
        <h3 className="card-title mb-12"><Settings size={16} color="#60a5fa" /> Runtime & Safety Configuration</h3>
        {!cfg ? (
          <div className="empty-state">Loading settings...</div>
        ) : (
          <div>
            <div className="alert alert-ok">
              <ShieldCheck size={14} style={{ verticalAlign: 'middle', marginRight: 6 }} />
              <strong>Host Execution Safeguard:</strong> Real OS command execution is locked to <code>false</code>.
            </div>
            <div className="code-box">{JSON.stringify(cfg, null, 2)}</div>
            <div className="muted mt-12">
              Optional LLM integration can be enabled via <code>.env</code> variables (<code>SENTINEL_LLM_ENABLED</code>, <code>SENTINEL_LLM_API_KEY</code>). All core analytical, forensic, recovery, verification, and evaluation workflows operate 100% offline.
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="card-title mb-12">Security Audit Log ({logs.length})</h3>
        {logs.length === 0 ? (
          <div className="empty-state">No audit log records yet.</div>
        ) : (
          <div className="table-wrap" style={{ maxHeight: 460, overflowY: 'auto' }}>
            <table>
              <thead><tr><th>Time</th><th>Event</th><th>Message</th><th>Severity</th></tr></thead>
              <tbody>
                {logs.map((l) => (
                  <tr key={l.id}>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>{fmtDate(l.timestamp)}</td>
                    <td className="mono">{l.event_type}</td>
                    <td>{l.message}</td>
                    <td><StatusBadge status={l.severity} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
