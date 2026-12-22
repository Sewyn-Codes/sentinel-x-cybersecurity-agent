import React, { useEffect, useState } from 'react';
import { Download, KeyRound, Play, ShieldCheck } from 'lucide-react';
import { api, downloadJson } from '../services/api';
import { FrequencyChart, StatusBadge } from '../components/Common';

export function CryptanalysisPage() {
  const [tab, setTab] = useState<'classical' | 'modern' | 'code'>('classical');
  const [samples, setSamples] = useState<any[]>([]);
  const [title, setTitle] = useState('Classical Ciphertext Experiment');
  const [text, setText] = useState('');
  const [mode, setMode] = useState('auto');
  const [vigKey, setVigKey] = useState('');
  const [isHex, setIsHex] = useState(true);
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  // Modern crypto state
  const [modernType, setModernType] = useState<'rsa' | 'aes' | 'ecc' | 'kdf' | 'hmac' | 'cert'>('rsa');
  const [modernResult, setModernResult] = useState<any>(null);
  const [rsa, setRsa] = useState({ p: 61, q: 53, e: 17, padding: 'PKCS1v15' });
  const [aes, setAes] = useState({ mode: 'ECB', key_bits: 128, iv_nonce_bytes: 12, iv_reused: false, static_key_hardcoded: false });
  const [ecc, setEcc] = useState({ curve: 'P-256', signature_scheme: 'ECDSA-SHA256', nonce_source: 'REUSED' });
  const [kdf, setKdf] = useState({ algorithm: 'PBKDF2-HMAC-SHA256', iterations: 600000, salt_bytes: 16 });
  const [hmacIn, setHmacIn] = useState({ message: 'sentinel-x-vector', key: 'lab-key', expected_hex: '', algorithm: 'sha256' });
  const [pemText, setPemText] = useState('');

  // Code review
  const [codeSnippet, setCodeSnippet] = useState('');
  const [codeResult, setCodeResult] = useState<any>(null);

  useEffect(() => {
    api.samples().then((r) => {
      const list = r.samples?.cryptanalysis || [];
      setSamples(list);
      const caesarSample = list.find((s: any) => s.filename.includes('caesar'));
      if (caesarSample) setText(caesarSample.content.trim());
      const weakCode = list.find((s: any) => s.filename.includes('weak_crypto'));
      if (weakCode) setCodeSnippet(weakCode.content);
    }).catch(() => {});
  }, []);

  const runClassical = async () => {
    setError('');
    setLoading(true);
    try {
      const res = await api.cryptoAnalyze({
        title,
        text,
        mode,
        key: vigKey || null,
        is_hex: isHex,
        save_experiment: true,
      });
      setResult(res);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const runModern = async () => {
    setError('');
    try {
      let res;
      if (modernType === 'rsa') res = await api.cryptoRSA(rsa);
      else if (modernType === 'aes') res = await api.cryptoAES(aes);
      else if (modernType === 'ecc') res = await api.cryptoECC(ecc);
      else if (modernType === 'kdf') res = await api.cryptoKDF(kdf);
      else if (modernType === 'hmac') res = await api.cryptoHMAC(hmacIn);
      else res = await api.cryptoCert({ pem_text: pemText });
      setModernResult(res);
    } catch (e: any) {
      setError(e.message);
    }
  };

  const runCode = async () => {
    setError('');
    try {
      setCodeResult(await api.cryptoCodeReview({ source_code: codeSnippet }));
    } catch (e: any) {
      setError(e.message);
    }
  };

  return (
    <div>
      <div className="tabs">
        <button className={`tab-btn ${tab === 'classical' ? 'active' : ''}`} onClick={() => setTab('classical')}>Classical & Statistical Lab</button>
        <button className={`tab-btn ${tab === 'modern' ? 'active' : ''}`} onClick={() => setTab('modern')}>Modern Cryptography Review</button>
        <button className={`tab-btn ${tab === 'code' ? 'active' : ''}`} onClick={() => setTab('code')}>Implementation Static Inspector</button>
      </div>

      {error && <div className="alert alert-danger">{error}</div>}

      {tab === 'classical' && (
        <div className="grid grid-split">
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title"><KeyRound size={16} color="#38bdf8" /> Input Artifact & Configuration</h3>
                <div className="card-sub">Supports Caesar, Vigenère, substitution profile, single-byte XOR, Base64/Hex/Binary, and hash identification.</div>
              </div>
            </div>

            <div className="btn-row mb-12">
              {samples.filter((s) => !s.filename.endsWith('.py')).map((s) => (
                <button
                  key={s.filename}
                  className="btn btn-sm"
                  onClick={() => {
                    setText(s.content.trim());
                    setTitle(`Sample: ${s.filename}`);
                    setMode(s.filename.includes('xor') ? 'xor' : s.filename.includes('caesar') ? 'caesar' : 'auto');
                  }}
                >
                  Load {s.filename}
                </button>
              ))}
            </div>

            <div className="field">
              <label>Experiment Title</label>
              <input type="text" value={title} onChange={(e) => setTitle(e.target.value)} />
            </div>

            <div className="grid grid-2">
              <div className="field">
                <label>Analysis Mode</label>
                <select value={mode} onChange={(e) => setMode(e.target.value)}>
                  <option value="auto">Auto (Encoding + Statistical + Classical)</option>
                  <option value="caesar">Caesar Cipher Brute-Force</option>
                  <option value="vigenere">Vigenère Cipher (IoC / Known Key)</option>
                  <option value="substitution">Monoalphabetic Substitution Profile</option>
                  <option value="xor">Single-Byte XOR Analysis</option>
                  <option value="encoding">Encoding & Hash Detection Only</option>
                </select>
              </div>
              {mode === 'vigenere' && (
                <div className="field">
                  <label>Known Key (optional)</label>
                  <input type="text" value={vigKey} onChange={(e) => setVigKey(e.target.value)} placeholder="Leave blank for IoC estimation" />
                </div>
              )}
              {mode === 'xor' && (
                <div className="field">
                  <label>XOR Input Format</label>
                  <select value={isHex ? 'hex' : 'text'} onChange={(e) => setIsHex(e.target.value === 'hex')}>
                    <option value="hex">Hexadecimal bytes</option>
                    <option value="text">Raw UTF-8 text</option>
                  </select>
                </div>
              )}
            </div>

            <div className="field">
              <label>Ciphertext / Encoded Artifact / Hash Digest</label>
              <textarea rows={7} value={text} onChange={(e) => setText(e.target.value)} placeholder="Paste ciphertext, Base64, hex, binary, or hash..." />
            </div>

            <button className="btn btn-primary" onClick={runClassical} disabled={loading}>
              <Play size={14} /> {loading ? 'Analyzing...' : 'Run Analysis & Save Experiment'}
            </button>
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title"><ShieldCheck size={16} color="#34d399" /> Analytical Results & Verification</h3>
                {result?.experiment_id && <div className="card-sub mono">Saved as {result.experiment_id} · SHA-256: {result.input_sha256.slice(0, 16)}…</div>}
              </div>
              {result && (
                <button className="btn btn-sm" onClick={() => downloadJson(`${result.experiment_id || 'crypto'}.json`, result)}>
                  <Download size={12} /> Export JSON
                </button>
              )}
            </div>

            {!result ? (
              <div className="empty-state">Run an analysis to inspect entropy, Index of Coincidence, letter frequencies, candidate plaintexts, and independent round-trip verification.</div>
            ) : (
              <div>
                <div className="grid grid-3 mb-12">
                  <div className="kpi-card" style={{ padding: 12 }}>
                    <div className="kpi-label">Shannon Entropy</div>
                    <div className="kpi-value" style={{ fontSize: 19 }}>{result.results.randomness_assessment.entropy_bits_per_byte}</div>
                    <div className="kpi-foot">bits / byte (max 8.0)</div>
                  </div>
                  <div className="kpi-card" style={{ padding: 12 }}>
                    <div className="kpi-label">Index of Coincidence</div>
                    <div className="kpi-value" style={{ fontSize: 19 }}>{result.results.frequency_analysis.index_of_coincidence}</div>
                    <div className="kpi-foot">English ~ 0.0667</div>
                  </div>
                  <div className="kpi-card" style={{ padding: 12 }}>
                    <div className="kpi-label">Chi-Squared</div>
                    <div className="kpi-value" style={{ fontSize: 19 }}>{result.results.frequency_analysis.chi_squared_english ?? '—'}</div>
                    <div className="kpi-foot">Lower = closer to English</div>
                  </div>
                </div>

                <div className="mb-12">
                  {result.verification_checks.map((c: any) => (
                    <div className="flex-between" key={c.check} style={{ padding: '6px 10px', background: '#0c1423', borderRadius: 6, marginBottom: 5, border: '1px solid #1e2d44' }}>
                      <span className="mono" style={{ fontSize: 11.5 }}>{c.check}: <span className="muted">{c.detail}</span></span>
                      <StatusBadge status={c.status} />
                    </div>
                  ))}
                </div>

                {result.results.decoded_stage && (
                  <div className="mb-12">
                    <div className="card-sub mb-12"><strong>Decoded Outer Layer ({result.results.decoded_stage.encoding}):</strong></div>
                    <div className="code-box">{result.results.decoded_stage.decoded_text}</div>
                  </div>
                )}

                {result.results.caesar?.best_candidate && (
                  <div className="mb-12">
                    <div className="card-sub mb-12"><strong>Best Caesar Candidate (shift={result.results.caesar.best_candidate.encryption_shift}, χ²={result.results.caesar.best_candidate.chi_squared}):</strong></div>
                    <div className="code-box">{result.results.caesar.best_candidate.plaintext}</div>
                  </div>
                )}

                {result.results.vigenere?.best_candidate && (
                  <div className="mb-12">
                    <div className="card-sub mb-12"><strong>Best Vigenère Candidate (key={result.results.vigenere.best_candidate.estimated_key}):</strong></div>
                    <div className="code-box">{result.results.vigenere.best_candidate.plaintext}</div>
                  </div>
                )}

                {result.results.xor?.best_candidate && (
                  <div className="mb-12">
                    <div className="card-sub mb-12"><strong>Best Single-Byte XOR Candidate (key={result.results.xor.best_candidate.key_byte_hex}):</strong></div>
                    <div className="code-box">{result.results.xor.best_candidate.plaintext}</div>
                  </div>
                )}

                {result.results.hash_identification?.length > 0 && (
                  <div className="mb-12">
                    <div className="card-sub mb-12"><strong>Hash Format Matches:</strong></div>
                    <div className="code-box">{result.results.hash_identification.map((h: any) => `• ${h.algorithm} (${h.bit_length} bits)`).join('\n')}</div>
                  </div>
                )}

                <div className="mt-12">
                  <div className="card-sub mb-12"><strong>Letter Frequency Distribution vs English Baseline</strong></div>
                  <FrequencyChart distribution={result.results.frequency_analysis.distribution} />
                </div>

                <div className="alert alert-warn mt-16" style={{ marginBottom: 0 }}>
                  <strong>Limitations:</strong> {result.limitations.join(' ')}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'modern' && (
        <div className="grid grid-split">
          <div className="card">
            <h3 className="card-title mb-12">Modern Cryptographic Configuration Review</h3>
            <div className="field">
              <label>Review Module</label>
              <select value={modernType} onChange={(e) => { setModernType(e.target.value as any); setModernResult(null); }}>
                <option value="rsa">RSA Parameters & Padding</option>
                <option value="aes">AES Mode, Key Size & Nonce</option>
                <option value="ecc">ECC Curve & ECDSA Nonce</option>
                <option value="kdf">PBKDF2 / scrypt Configuration</option>
                <option value="hmac">HMAC Verification</option>
                <option value="cert">X.509 PEM Certificate Inspector</option>
              </select>
            </div>

            {modernType === 'rsa' && (
              <div className="grid grid-2">
                <div className="field"><label>Prime p (educational vector)</label><input type="number" value={rsa.p} onChange={(e) => setRsa({ ...rsa, p: Number(e.target.value) })} /></div>
                <div className="field"><label>Prime q (educational vector)</label><input type="number" value={rsa.q} onChange={(e) => setRsa({ ...rsa, q: Number(e.target.value) })} /></div>
                <div className="field"><label>Public exponent e</label><input type="number" value={rsa.e} onChange={(e) => setRsa({ ...rsa, e: Number(e.target.value) })} /></div>
                <div className="field">
                  <label>Padding Scheme</label>
                  <select value={rsa.padding} onChange={(e) => setRsa({ ...rsa, padding: e.target.value })}>
                    <option value="OAEP-SHA256">OAEP-SHA256</option>
                    <option value="PSS-SHA256">PSS-SHA256</option>
                    <option value="PKCS1v15">PKCS1v15 (legacy)</option>
                    <option value="NONE">NONE (textbook RSA)</option>
                  </select>
                </div>
              </div>
            )}

            {modernType === 'aes' && (
              <div>
                <div className="grid grid-3">
                  <div className="field"><label>Mode</label><select value={aes.mode} onChange={(e) => setAes({ ...aes, mode: e.target.value })}><option value="GCM">GCM</option><option value="CBC">CBC</option><option value="ECB">ECB</option><option value="CTR">CTR</option></select></div>
                  <div className="field"><label>Key Bits</label><select value={aes.key_bits} onChange={(e) => setAes({ ...aes, key_bits: Number(e.target.value) })}><option value={128}>128</option><option value={192}>192</option><option value={256}>256</option></select></div>
                  <div className="field"><label>IV/Nonce Bytes</label><input type="number" value={aes.iv_nonce_bytes} onChange={(e) => setAes({ ...aes, iv_nonce_bytes: Number(e.target.value) })} /></div>
                </div>
                <label className="checkbox-row"><input type="checkbox" checked={aes.iv_reused} onChange={(e) => setAes({ ...aes, iv_reused: e.target.checked })} /><span>IV / Nonce reused across messages</span></label>
                <label className="checkbox-row"><input type="checkbox" checked={aes.static_key_hardcoded} onChange={(e) => setAes({ ...aes, static_key_hardcoded: e.target.checked })} /><span>Static key hardcoded in source</span></label>
              </div>
            )}

            {modernType === 'ecc' && (
              <div className="grid grid-3">
                <div className="field"><label>Curve</label><select value={ecc.curve} onChange={(e) => setEcc({ ...ecc, curve: e.target.value })}><option value="P-256">P-256</option><option value="P-384">P-384</option><option value="Ed25519">Ed25519</option><option value="P-192">P-192 (weak)</option></select></div>
                <div className="field"><label>Scheme</label><input type="text" value={ecc.signature_scheme} onChange={(e) => setEcc({ ...ecc, signature_scheme: e.target.value })} /></div>
                <div className="field"><label>Nonce Source</label><select value={ecc.nonce_source} onChange={(e) => setEcc({ ...ecc, nonce_source: e.target.value })}><option value="RFC6979">RFC6979 (safe)</option><option value="CSPRNG">CSPRNG</option><option value="REUSED">REUSED (critical)</option></select></div>
              </div>
            )}

            {modernType === 'kdf' && (
              <div className="grid grid-3">
                <div className="field"><label>Algorithm</label><select value={kdf.algorithm} onChange={(e) => setKdf({ ...kdf, algorithm: e.target.value })}><option value="PBKDF2-HMAC-SHA256">PBKDF2-HMAC-SHA256</option><option value="scrypt">scrypt</option></select></div>
                <div className="field"><label>Iterations</label><input type="number" value={kdf.iterations} onChange={(e) => setKdf({ ...kdf, iterations: Number(e.target.value) })} /></div>
                <div className="field"><label>Salt Bytes</label><input type="number" value={kdf.salt_bytes} onChange={(e) => setKdf({ ...kdf, salt_bytes: Number(e.target.value) })} /></div>
              </div>
            )}

            {modernType === 'hmac' && (
              <div>
                <div className="field"><label>Message</label><input type="text" value={hmacIn.message} onChange={(e) => setHmacIn({ ...hmacIn, message: e.target.value })} /></div>
                <div className="field"><label>Key</label><input type="text" value={hmacIn.key} onChange={(e) => setHmacIn({ ...hmacIn, key: e.target.value })} /></div>
                <div className="field"><label>Expected HMAC Hex</label><input type="text" value={hmacIn.expected_hex} onChange={(e) => setHmacIn({ ...hmacIn, expected_hex: e.target.value })} placeholder="Leave blank to compute and inspect" /></div>
              </div>
            )}

            {modernType === 'cert' && (
              <div className="field"><label>PEM X.509 Certificate</label><textarea rows={8} value={pemText} onChange={(e) => setPemText(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----..." /></div>
            )}

            <button className="btn btn-primary" onClick={runModern}><Play size={14} /> Run Configuration Review</button>
          </div>

          <div className="card">
            <h3 className="card-title mb-12">Review Output</h3>
            {!modernResult ? (
              <div className="empty-state">Execute a modern cryptographic review to inspect mathematical validity, implementation weaknesses, and configuration baselines.</div>
            ) : (
              <div>
                {modernResult.passed_production_baseline !== undefined && (
                  <div className="mb-12">
                    Production Baseline: <StatusBadge status={modernResult.passed_production_baseline ? 'PASS' : 'FAILED'} />
                  </div>
                )}
                {modernResult.findings && modernResult.findings.map((f: any, idx: number) => (
                  <div className="step-item" key={idx}>
                    <StatusBadge status={f.severity} />
                    <div>
                      <strong style={{ fontSize: 12 }}>{f.category}</strong>
                      <div className="muted">{f.detail}</div>
                    </div>
                  </div>
                ))}
                <div className="code-box mt-12">{JSON.stringify(modernResult, null, 2)}</div>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'code' && (
        <div className="grid grid-split">
          <div className="card">
            <h3 className="card-title mb-12">Cryptographic Implementation Static Inspector</h3>
            <div className="field">
              <label>Python / Config Snippet</label>
              <textarea rows={14} value={codeSnippet} onChange={(e) => setCodeSnippet(e.target.value)} />
            </div>
            <button className="btn btn-primary" onClick={runCode}><Play size={14} /> Scan Snippet Offline</button>
          </div>
          <div className="card">
            <h3 className="card-title mb-12">Static Security Findings</h3>
            {!codeResult ? (
              <div className="empty-state">Click Scan Snippet Offline to flag ECB mode, legacy MD5/SHA-1, non-CSPRNG `random`, disabled TLS verify, or hardcoded keys.</div>
            ) : (
              <div>
                <div className="mb-12">Detected <strong>{codeResult.finding_count}</strong> finding(s) across {codeResult.lines_scanned} lines.</div>
                {codeResult.findings.map((f: any, i: number) => (
                  <div className="step-item" key={i}>
                    <StatusBadge status={f.severity} />
                    <div>
                      <div className="mono" style={{ fontSize: 12 }}>Line {f.line} · <strong>{f.rule_id}</strong></div>
                      <div>{f.detail}</div>
                      <div className="muted mono">{f.snippet}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
