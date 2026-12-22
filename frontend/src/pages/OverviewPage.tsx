import React, { useEffect, useState } from 'react';
import { Activity, CheckCircle2, ClipboardCheck, FileSearch, KeyRound, ShieldAlert, TerminalSquare, Wrench } from 'lucide-react';
import { api } from '../services/api';
import { fmtDate, KpiCard, StatusBadge } from '../components/Common';

export function OverviewPage({ onNavigate }: { onNavigate: (page: string) => void }) {
  const [data, setData] = useState<any>(null);
  const [error, setError] = useState('');

  const load = () => {
    api.overview().then(setData).catch((e) => setError(e.message));
  };

  useEffect(() => {
    load();
  }, []);

  if (error) return <div className="alert alert-danger">Failed to load dashboard overview: {error}</div>;
  if (!data) return <div className="empty-state">Loading live database metrics...</div>;

  const c = data.counts;
  return (
    <div>
      <div className="alert alert-info flex-between">
        <span>
          <strong>Offline-First Evidence-Based Mode:</strong> All dashboard counters below reflect live SQLite records. No synthetic or fabricated metrics are displayed.
        </span>
        <button className="btn btn-sm" onClick={load}>Refresh</button>
      </div>

      <div className="grid grid-4 mb-16">
        <KpiCard label="Total Investigations" value={c.total_investigations} foot="Sentinel Intelligence Engine" icon={<Activity size={15} color="#60a5fa" />} />
        <KpiCard label="Crypto Experiments" value={c.cryptanalysis_experiments} foot="Classical & statistical runs" icon={<KeyRound size={15} color="#38bdf8" />} />
        <KpiCard label="Recovery Assessments" value={c.recovery_assessments} foot="Ubuntu / Debian diagnostics" icon={<TerminalSquare size={15} color="#34d399" />} />
        <KpiCard label="Forensic Cases" value={c.forensic_cases} foot="UTC timeline reconstructions" icon={<FileSearch size={15} color="#fbbf24" />} />
      </div>

      <div className="grid grid-4 mb-16">
        <KpiCard label="Generated Tasks" value={c.generated_tasks} foot="Deterministic benchmarks" icon={<ClipboardCheck size={15} color="#60a5fa" />} />
        <KpiCard
          label="Verification Rate"
          value={data.verification_success_rate_pct !== null ? `${data.verification_success_rate_pct}%` : 'N/A'}
          foot="Verified / total runs"
          icon={<CheckCircle2 size={15} color="#34d399" />}
        />
        <KpiCard label="Pending Evaluations" value={c.pending_evaluations} foot={`${c.evaluations} completed`} icon={<ShieldAlert size={15} color="#fbbf24" />} />
        <KpiCard label="Preserved Evidence" value={c.evidence_items} foot={`${c.reports} exported report(s)`} icon={<Wrench size={15} color="#93a6c2" />} />
      </div>

      <div className="card mb-16">
        <div className="card-header">
          <div>
            <h3 className="card-title">Reproducible Demonstrations (A–E)</h3>
            <div className="card-sub">Jump directly into any specialization lab loaded with offline synthetic sample datasets.</div>
          </div>
        </div>
        <div className="btn-row">
          <button className="btn btn-primary" onClick={() => onNavigate('cryptanalysis')}>Demo A: Cryptanalysis Lab</button>
          <button className="btn" onClick={() => onNavigate('recovery')}>Demo B: Linux Recovery Lab</button>
          <button className="btn" onClick={() => onNavigate('forensics')}>Demo C: Forensic Reconstruction</button>
          <button className="btn" onClick={() => onNavigate('evaluation')}>Demo D: AI Output Evaluation</button>
          <button className="btn" onClick={() => onNavigate('tasks')}>Demo E: Task Generator</button>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Recent Audit Activity</h3>
          </div>
          {data.recent_activity.length === 0 ? (
            <div className="empty-state">No operations recorded yet. Run any lab demonstration to populate live audit history.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Time</th><th>Component</th><th>Event</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {data.recent_activity.map((log: any) => (
                    <tr key={log.id}>
                      <td className="mono" style={{ whiteSpace: 'nowrap' }}>{fmtDate(log.timestamp)}</td>
                      <td className="mono">{log.component}</td>
                      <td>{log.message}</td>
                      <td><StatusBadge status={log.severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Recent Investigations & Experiments</h3>
          </div>
          {data.recent_investigations.length === 0 && data.recent_experiments.length === 0 ? (
            <div className="empty-state">No persisted investigations or experiments yet.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>ID</th><th>Title</th><th>Type</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {data.recent_investigations.map((i: any) => (
                    <tr key={i.id}>
                      <td className="mono">{i.id}</td>
                      <td>{i.title}</td>
                      <td className="mono">{i.specialization}</td>
                      <td><StatusBadge status={i.status} /></td>
                    </tr>
                  ))}
                  {data.recent_experiments.map((e: any) => (
                    <tr key={e.id}>
                      <td className="mono">{e.id}</td>
                      <td>{e.title}</td>
                      <td className="mono">{e.module}</td>
                      <td><StatusBadge status={e.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
