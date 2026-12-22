import React, { useEffect, useState } from 'react';
import { ClipboardCheck, Download, Plus, Send } from 'lucide-react';
import { api, downloadJson } from '../services/api';
import { StatusBadge } from '../components/Common';

export function TaskGeneratorPage({ onSendToEval }: { onSendToEval: (taskId: string) => void }) {
  const [specialization, setSpecialization] = useState('cryptanalysis');
  const [difficulty, setDifficulty] = useState('intermediate');
  const [seed, setSeed] = useState(42);
  const [task, setTask] = useState<any>(null);
  const [tasks, setTasks] = useState<any[]>([]);
  const [error, setError] = useState('');

  const loadTasks = () => api.listTasks().then((r) => setTasks(r.items || [])).catch(() => {});
  useEffect(() => { loadTasks(); }, []);

  const generate = async () => {
    setError('');
    try {
      const res = await api.generateTask({ specialization, difficulty, seed });
      setTask(res);
      loadTasks();
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <div className="grid grid-split">
      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title"><ClipboardCheck size={16} color="#60a5fa" /> Deterministic Task Generator</h3>
            <div className="card-sub">Create reproducible offline cybersecurity assignments with synthetic artifacts, reference solutions, tests, and rubrics.</div>
          </div>
        </div>
        {error && <div className="alert alert-danger">{error}</div>}
        <div className="grid grid-3">
          <div className="field">
            <label>Specialization</label>
            <select value={specialization} onChange={(e) => setSpecialization(e.target.value)}>
              <option value="cryptanalysis">Cryptanalysis</option>
              <option value="linux_recovery">Linux Recovery</option>
              <option value="digital_forensics">Digital Forensics</option>
            </select>
          </div>
          <div className="field">
            <label>Difficulty</label>
            <select value={difficulty} onChange={(e) => setDifficulty(e.target.value)}>
              <option value="beginner">Beginner</option>
              <option value="intermediate">Intermediate</option>
              <option value="advanced">Advanced</option>
            </select>
          </div>
          <div className="field">
            <label>Deterministic Seed</label>
            <input type="number" value={seed} onChange={(e) => setSeed(Number(e.target.value))} />
          </div>
        </div>
        <button className="btn btn-primary" onClick={generate}><Plus size={14} /> Generate Reproducible Task</button>

        <div className="mt-16">
          <strong style={{ fontSize: 12, color: '#93a6c2' }}>GENERATED TASKS ({tasks.length})</strong>
          <div className="table-wrap mt-12">
            <table>
              <thead><tr><th>ID</th><th>Specialization</th><th>Level</th><th>Seed</th><th>Open</th></tr></thead>
              <tbody>
                {tasks.map((t) => (
                  <tr key={t.id}>
                    <td className="mono">{t.id}</td>
                    <td className="mono">{t.specialization}</td>
                    <td><StatusBadge status={t.difficulty} /></td>
                    <td className="mono">{t.seed}</td>
                    <td><button className="btn btn-sm" onClick={() => setTask(t)}>Inspect</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h3 className="card-title">Task Package Inspector</h3>
            {task && <div className="card-sub mono">{task.id}</div>}
          </div>
          {task && (
            <div className="btn-row">
              <button className="btn btn-sm btn-primary" onClick={() => onSendToEval(task.id)}><Send size={12} /> Evaluate Solution</button>
              <button className="btn btn-sm" onClick={() => downloadJson(`${task.id}.json`, task)}><Download size={12} /> JSON</button>
            </div>
          )}
        </div>
        {!task ? (
          <div className="empty-state">Generate or select a task to inspect its synthetic artifacts, reference solution, automated tests, and acceptance criteria.</div>
        ) : (
          <div>
            <h4 style={{ margin: '0 0 6px' }}>{task.title}</h4>
            <p className="muted" style={{ marginTop: 0 }}>{task.scenario}</p>

            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>PROBLEM STATEMENT</strong>
              <div className="code-box mt-12">{task.problem_statement}</div>
            </div>

            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>SYNTHETIC ARTIFACTS</strong>
              {task.artifacts.map((a: any) => (
                <div key={a.filename} className="mt-12">
                  <div className="muted mono">{a.filename} · SHA-256: {a.sha256}</div>
                  <div className="code-box" style={{ marginTop: 4 }}>{a.content}</div>
                </div>
              ))}
            </div>

            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#34d399' }}>REFERENCE SOLUTION</strong>
              <div className="code-box mt-12">{JSON.stringify(task.reference_solution, null, 2)}</div>
            </div>

            <div className="mb-12">
              <strong style={{ fontSize: 12, color: '#93a6c2' }}>ACCEPTANCE CRITERIA & TESTS</strong>
              <div className="code-box mt-12">
                {task.acceptance_criteria.map((c: any) => `[${c.required ? 'REQ' : 'OPT'}] ${c.id}: ${c.criterion}`).join('\n')}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
