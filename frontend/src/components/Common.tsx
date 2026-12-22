import React from 'react';

export function StatusBadge({ status }: { status?: string | null }) {
  const s = (status || 'UNKNOWN').toUpperCase();
  let cls = 'badge-neutral';
  if (['VERIFIED', 'INTACT', 'PASS', 'PASSED', 'ACCEPTED', 'COMPLETED', 'OK', 'HEALTHY', 'CONFIRMED'].includes(s)) {
    cls = 'badge-ok';
  } else if (
    ['PARTIALLY VERIFIED', 'PARTIAL', 'MEDIUM', 'HIGH', 'PENDING', 'REQUIRES REVISION', 'ACCEPTED WITH MINOR ISSUES', 'PROBABLE', 'NEEDS_REVIEW', 'WARNING'].includes(s)
  ) {
    cls = 'badge-warn';
  } else if (['FAILED', 'TAMPERED', 'MISSING', 'REJECTED', 'CRITICAL', 'ERROR', 'BLOCKED_BY_SAFETY_POLICY'].includes(s)) {
    cls = 'badge-danger';
  } else if (['INFO', 'INSUFFICIENT EVIDENCE', 'INSUFFICIENT_EVIDENCE', 'SIMULATED_OK'].includes(s)) {
    cls = 'badge-info';
  }
  return <span className={`badge ${cls}`}>{status || 'UNKNOWN'}</span>;
}

export function KpiCard({ label, value, foot, icon }: { label: string; value: string | number; foot?: string; icon?: React.ReactNode }) {
  return (
    <div className="kpi-card">
      <div className="kpi-label">
        <span>{label}</span>
        {icon}
      </div>
      <div className="kpi-value">{value}</div>
      {foot && <div className="kpi-foot">{foot}</div>}
    </div>
  );
}

export function FrequencyChart({
  distribution,
}: {
  distribution: Array<{ letter: string; observed_pct: number; english_pct: number; count: number }>;
}) {
  const maxPct = Math.max(14, ...distribution.map((d) => Math.max(d.observed_pct, d.english_pct)));
  return (
    <div>
      <div className="freq-chart">
        {distribution.map((d) => (
          <div className="freq-col" key={d.letter} title={`${d.letter}: observed ${d.observed_pct}% (${d.count}) vs English ${d.english_pct}%`}>
            <div className="freq-bars">
              <div className="freq-obs" style={{ height: `${(d.observed_pct / maxPct) * 100}%` }} />
              <div className="freq-eng" style={{ height: `${(d.english_pct / maxPct) * 100}%` }} />
            </div>
            <div className="freq-lbl">{d.letter}</div>
          </div>
        ))}
      </div>
      <div className="muted mt-12" style={{ display: 'flex', gap: 16 }}>
        <span><span style={{ display: 'inline-block', width: 9, height: 9, background: '#3b82f6', marginRight: 5, borderRadius: 2 }} />Observed %</span>
        <span><span style={{ display: 'inline-block', width: 9, height: 9, background: 'rgba(148,163,184,0.45)', marginRight: 5, borderRadius: 2 }} />English baseline %</span>
      </div>
    </div>
  );
}

export function fmtDate(iso?: string | null) {
  if (!iso) return '—';
  return iso.replace('T', ' ').replace(/\.\d+/, '').replace('+00:00', ' UTC').replace('Z', ' UTC');
}
