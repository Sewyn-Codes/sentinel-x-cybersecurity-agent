import React, { useState } from 'react';
import {
  Award,
  Bot,
  ClipboardCheck,
  Clock,
  Database,
  FileSearch,
  FileText,
  History,
  KeyRound,
  LayoutDashboard,
  Settings,
  Shield,
  TerminalSquare,
  Wrench,
} from 'lucide-react';
import { OverviewPage } from './pages/OverviewPage';
import { AgentPage } from './pages/AgentPage';
import { CryptanalysisPage } from './pages/CryptanalysisPage';
import { LinuxRecoveryPage } from './pages/LinuxRecoveryPage';
import { ForensicsPage } from './pages/ForensicsPage';
import { EvidencePage } from './pages/EvidencePage';
import { TimelineExplorerPage } from './pages/TimelineExplorerPage';
import { TaskGeneratorPage } from './pages/TaskGeneratorPage';
import { EvaluationPage } from './pages/EvaluationPage';
import { ToolkitPage } from './pages/ToolkitPage';
import { ReportsPage } from './pages/ReportsPage';
import { ExperimentsPage } from './pages/ExperimentsPage';
import { SettingsPage } from './pages/SettingsPage';

type NavEntry = { id: string; label: string; group: string; icon: React.ReactNode };

const NAV_ITEMS: NavEntry[] = [
  { id: 'overview', label: 'Overview Dashboard', group: 'Core', icon: <LayoutDashboard size={16} /> },
  { id: 'agent', label: 'AI Security Agent', group: 'Core', icon: <Bot size={16} /> },
  { id: 'cryptanalysis', label: 'Cryptanalysis Lab', group: 'Specialization Labs', icon: <KeyRound size={16} /> },
  { id: 'recovery', label: 'Linux Recovery Lab', group: 'Specialization Labs', icon: <TerminalSquare size={16} /> },
  { id: 'forensics', label: 'Digital Forensics Lab', group: 'Specialization Labs', icon: <FileSearch size={16} /> },
  { id: 'evidence', label: 'Evidence Management', group: 'Investigation', icon: <Database size={16} /> },
  { id: 'timeline', label: 'Timeline Explorer', group: 'Investigation', icon: <Clock size={16} /> },
  { id: 'tasks', label: 'Task Generator', group: 'Evaluation & Tooling', icon: <ClipboardCheck size={16} /> },
  { id: 'evaluation', label: 'AI Evaluation', group: 'Evaluation & Tooling', icon: <Award size={16} /> },
  { id: 'toolkit', label: 'Python Toolkit', group: 'Evaluation & Tooling', icon: <Wrench size={16} /> },
  { id: 'reports', label: 'Reports', group: 'Records', icon: <FileText size={16} /> },
  { id: 'experiments', label: 'Experiment History', group: 'Records', icon: <History size={16} /> },
  { id: 'settings', label: 'System Settings', group: 'Records', icon: <Settings size={16} /> },
];

const GROUPS = ['Core', 'Specialization Labs', 'Investigation', 'Evaluation & Tooling', 'Records'];

export default function App() {
  const [page, setPage] = useState('overview');
  const [evalTaskId, setEvalTaskId] = useState<string | undefined>(undefined);

  const activeNav = NAV_ITEMS.find((n) => n.id === page) || NAV_ITEMS[0];

  const handleSendToEval = (taskId: string) => {
    setEvalTaskId(taskId);
    setPage('evaluation');
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-header">
          <div className="brand-mark"><Shield size={19} /></div>
          <div>
            <div className="brand-title">SENTINEL-X</div>
            <div className="brand-sub">Research · Recovery · Forensics</div>
          </div>
        </div>

        {GROUPS.map((group) => (
          <div className="nav-section" key={group}>
            <div className="nav-section-label">{group}</div>
            {NAV_ITEMS.filter((i) => i.group === group).map((item) => (
              <button
                key={item.id}
                className={`nav-item ${page === item.id ? 'active' : ''}`}
                onClick={() => setPage(item.id)}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            ))}
          </div>
        ))}

        <div className="sidebar-footer">
          <div>Intelligent Security Analysis.</div>
          <div>Evidence-Based Investigation.</div>
          <div>Verified Recovery.</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div>
            <div className="topbar-title">{activeNav.label}</div>
            <div className="topbar-sub">SENTINEL-X · AI Cybersecurity Research, Recovery & Forensics Agent</div>
          </div>
          <div className="topbar-badges">
            <span className="badge badge-ok">Offline Engines Ready</span>
            <span className="badge badge-info">Read-Only Evidence</span>
          </div>
        </header>

        <section className="content">
          {page === 'overview' && <OverviewPage onNavigate={setPage} />}
          {page === 'agent' && <AgentPage />}
          {page === 'cryptanalysis' && <CryptanalysisPage />}
          {page === 'recovery' && <LinuxRecoveryPage />}
          {page === 'forensics' && <ForensicsPage />}
          {page === 'evidence' && <EvidencePage />}
          {page === 'timeline' && <TimelineExplorerPage />}
          {page === 'tasks' && <TaskGeneratorPage onSendToEval={handleSendToEval} />}
          {page === 'evaluation' && <EvaluationPage initialTaskId={evalTaskId} />}
          {page === 'toolkit' && <ToolkitPage />}
          {page === 'reports' && <ReportsPage />}
          {page === 'experiments' && <ExperimentsPage />}
          {page === 'settings' && <SettingsPage />}
        </section>
      </main>
    </div>
  );
}
