const API_BASE = '/api';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const err = await res.json();
      detail = err.detail || JSON.stringify(err);
    } catch {
      detail = await res.text().catch(() => detail);
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

function postJson<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export const api = {
  health: () => request<any>('/health'),
  settings: () => request<any>('/settings'),
  overview: () => request<any>('/dashboard/overview'),
  auditLogs: (limit = 80) => request<any>(`/audit-logs?limit=${limit}`),
  samples: () => request<any>('/samples'),

  // Evidence
  listEvidence: () => request<any>('/evidence'),
  getEvidence: (id: string) => request<any>(`/evidence/${id}`),
  verifyEvidence: (id: string) => postJson<any>(`/evidence/${id}/verify`, {}),
  evidenceManifest: () => request<any>('/evidence/manifest'),
  uploadEvidenceFile: (file: File, sourceType = 'uploaded_artifact', notes = '') => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('source_type', sourceType);
    fd.append('actor', 'analyst-ui');
    fd.append('notes', notes);
    return request<any>('/evidence/upload', { method: 'POST', body: fd });
  },
  ingestEvidenceText: (payload: { filename: string; content: string; source_type?: string; notes?: string }) =>
    postJson<any>('/evidence/ingest-text', payload),

  // Cryptanalysis
  cryptoAnalyze: (payload: any) => postJson<any>('/cryptanalysis/analyze', payload),
  cryptoHashVerify: (payload: any) => postJson<any>('/cryptanalysis/hash-verify', payload),
  cryptoRSA: (payload: any) => postJson<any>('/cryptanalysis/modern/rsa', payload),
  cryptoAES: (payload: any) => postJson<any>('/cryptanalysis/modern/aes', payload),
  cryptoECC: (payload: any) => postJson<any>('/cryptanalysis/modern/ecc', payload),
  cryptoKDF: (payload: any) => postJson<any>('/cryptanalysis/modern/kdf', payload),
  cryptoHMAC: (payload: any) => postJson<any>('/cryptanalysis/modern/hmac', payload),
  cryptoCert: (payload: any) => postJson<any>('/cryptanalysis/modern/certificate', payload),
  cryptoCodeReview: (payload: any) => postJson<any>('/cryptanalysis/modern/code-review', payload),
  listExperiments: (module?: string) => request<any>(module ? `/experiments?module=${module}` : '/experiments'),

  // Linux Recovery
  recoveryDiagnose: (payload: any) => postJson<any>('/recovery/diagnose', payload),
  recoveryExecute: (id: string, payload: any) => postJson<any>(`/recovery/${id}/execute`, payload),
  listRecoveries: () => request<any>('/recovery'),
  getRecovery: (id: string) => request<any>(`/recovery/${id}`),

  // Digital Forensics
  forensicsReconstruct: (payload: any) => postJson<any>('/forensics/reconstruct', payload),
  listForensicCases: () => request<any>('/forensics/cases'),
  getForensicCase: (id: string) => request<any>(`/forensics/cases/${id}`),

  // AI Agent
  agentInvestigate: (payload: any) => postJson<any>('/agent/investigate', payload),
  listInvestigations: () => request<any>('/investigations'),
  getInvestigation: (id: string) => request<any>(`/investigations/${id}`),

  // Task Generator
  generateTask: (payload: any) => postJson<any>('/tasks/generate', payload),
  listTasks: () => request<any>('/tasks'),

  // Evaluation
  getRubric: () => request<any>('/evaluations/rubric'),
  runEvaluation: (payload: any) => postJson<any>('/evaluations/run', payload),
  listEvaluations: () => request<any>('/evaluations'),

  // Toolkit
  listToolkit: () => request<any>('/toolkit'),
  executeTool: (tool_id: string, params: Record<string, any>) => postJson<any>('/toolkit/execute', { tool_id, params }),

  // Reports
  generateReport: (source_type: string, source_id: string, report_format: string) =>
    postJson<any>('/reports/generate', { source_type, source_id, report_format }),
  listReports: () => request<any>('/reports'),
};

export function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
