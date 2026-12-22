import React, { useEffect, useState } from 'react';
import { Play, Wrench } from 'lucide-react';
import { api } from '../services/api';

export function ToolkitPage() {
  const [tools, setTools] = useState<any[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [paramsText, setParamsText] = useState('{}');
  const [output, setOutput] = useState<any>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.listToolkit().then((r) => {
      const list = r.tools || [];
      setTools(list);
      if (list[0]) {
        setSelectedId(list[0].id);
        setParamsText(JSON.stringify(list[0].sample_input, null, 2));
      }
    }).catch(() => {});
  }, []);

  const selectTool = (t: any) => {
    setSelectedId(t.id);
    setParamsText(JSON.stringify(t.sample_input, null, 2));
    setOutput(null);
    setError('');
  };

  const runTool = async () => {
    setError('');
    try {
      const parsed = JSON.parse(paramsText);
      const res = await api.executeTool(selectedId, parsed);
      setOutput(res);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const current = tools.find((t) => t.id === selectedId);

  return (
    <div className="grid grid-split">
      <div className="card">
        <h3 className="card-title mb-12"><Wrench size={16} color="#38bdf8" /> Modular Python Security Toolkit</h3>
        {tools.map((t) => (
          <div
            key={t.id}
            className="step-item"
            style={{
              cursor: 'pointer',
              borderColor: t.id === selectedId ? '#3b82f6' : undefined,
              background: t.id === selectedId ? 'rgba(59,130,246,0.1)' : undefined,
            }}
            onClick={() => selectTool(t)}
          >
            <div>
              <strong style={{ fontSize: 13 }}>{t.name}</strong>
              <div className="muted">{t.description}</div>
              <div className="muted mono" style={{ marginTop: 3 }}>id: {t.id}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">{current?.name || 'Select a Tool'}</h3>
            <div className="card-sub">Edit JSON input parameters and execute the real Python utility offline.</div>
          </div>
        </div>
        {error && <div className="alert alert-danger">{error}</div>}
        <div className="field">
          <label>Input Parameters (JSON)</label>
          <textarea rows={10} value={paramsText} onChange={(e) => setParamsText(e.target.value)} />
        </div>
        <button className="btn btn-primary" onClick={runTool} disabled={!selectedId}><Play size={14} /> Execute Utility</button>

        {output && (
          <div className="mt-16">
            <strong style={{ fontSize: 12, color: '#34d399' }}>EXECUTION OUTPUT</strong>
            <div className="code-box mt-12">{JSON.stringify(output, null, 2)}</div>
          </div>
        )}
      </div>
    </div>
  );
}
