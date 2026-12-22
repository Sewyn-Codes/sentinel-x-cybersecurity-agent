import React, { useEffect, useState } from 'react';
import { Clock, Download } from 'lucide-react';
import { api } from '../services/api';
import { StatusBadge } from '../components/Common';

export function TimelineExplorerPage() {
  const [cases, setCases] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [caseDetail, setCaseDetail] = useState<any>(null);
  const [eventFilter, setEventFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  useEffect(() => {
    api.listForensicCases().then((r) => {
      const list = r.items || [];
      setCases(list);
      if (list[0]) setSelectedId(list[0].id);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    api.getForensicCase(selectedId).then(setCaseDetail).catch(() => {});
  }, [selectedId]);

  const events: any[] = caseDetail?.timeline_events || [];
  const types = ['ALL', ...Array.from(new Set(events.map((e) => e.event_type)))];
  const filtered = events.filter((e) => {
    if (eventFilter !== 'ALL' && e.event_type !== eventFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return `${e.message} ${e.user || ''} ${e.ip || ''} ${e.source_file}`.toLowerCase().includes(q);
    }
    return true;
  });

  const exportCsv = async () => {
    if (!selectedId) return;
    const rpt = await api.generateReport('forensic_case', selectedId, 'csv');
    window.open(rpt.download_url, '_blank');
  };

  return (
    <div>
      <div className="card mb-16">
        <div className="card-header">
          <div>
            <h3 className="card-title"><Clock size={16} color="#38bdf8" /> UTC Timeline Explorer</h3>
            <div className="card-sub">Inspect chronologically normalized events, timezone offsets, and unobserved time gaps.</div>
          </div>
          {selectedId && <button className="btn btn-sm" onClick={exportCsv}><Download size={12} /> Export CSV Timeline</button>}
        </div>

        <div className="grid grid-3">
          <div className="field" style={{ marginBottom: 0 }}>
            <label>Forensic Case</label>
            <select value={selectedId} onChange={(e) => setSelectedId(e.target.value)}>
              {cases.length === 0 && <option value="">No reconstructed cases yet</option>}
              {cases.map((c) => <option key={c.id} value={c.id}>{c.id} — {c.title} ({c.total_events} events)</option>)}
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label>Event Type Filter</label>
            <select value={eventFilter} onChange={(e) => setEventFilter(e.target.value)}>
              {types.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div className="field" style={{ marginBottom: 0 }}>
            <label>Search (IP, User, Message, Source)</label>
            <input type="text" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="e.g. 198.51.100.42 or deploy" />
          </div>
        </div>
      </div>

      {caseDetail?.timeline_gaps?.length > 0 && (
        <div className="alert alert-warn">
          <strong>{caseDetail.timeline_gaps.length} Timeline Gap(s) Detected:</strong>{' '}
          {caseDetail.timeline_gaps.map((g: any, idx: number) => `${g.gap_minutes}m gap (${g.start_utc} → ${g.end_utc})`).join(' · ')}
        </div>
      )}

      <div className="card">
        <h3 className="card-title mb-12">Normalized Events ({filtered.length} / {events.length})</h3>
        {filtered.length === 0 ? (
          <div className="empty-state">No timeline events to display. Reconstruct a case in the Digital Forensics Lab first.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>UTC Timestamp</th>
                  <th>Raw / TZ</th>
                  <th>Source</th>
                  <th>Event Type</th>
                  <th>User / IP</th>
                  <th>Message</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ev, i) => (
                  <tr key={i}>
                    <td className="mono" style={{ whiteSpace: 'nowrap' }}>{ev.timestamp_utc.replace('T', ' ').replace('+00:00', 'Z')}</td>
                    <td className="mono muted" style={{ whiteSpace: 'nowrap' }}>{ev.timestamp_raw} ({ev.source_timezone})</td>
                    <td className="mono">{ev.source_file}:L{ev.source_line}</td>
                    <td><StatusBadge status={ev.event_type} /></td>
                    <td className="mono">{ev.user || '—'} / {ev.ip || '—'}</td>
                    <td style={{ maxWidth: 380, wordBreak: 'break-word' }}>{ev.message}</td>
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
