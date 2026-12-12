import React, { useEffect, useState } from 'react';
import AlertTable from '../components/AlertTable.jsx';

export function ShadowApiPage({ data, onResolve }) {
  if (!data) return null;

  const downloadSpec = () => {
    const blob = new Blob([JSON.stringify(data.auto_generated_openapi, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinel_discovered_openapi.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="grid-cards">
        <div className="card">
          <div className="card-label">Official Endpoints</div>
          <div className="card-value" style={{ color: 'var(--green)' }}>{data.official_count}</div>
        </div>
        <div className="card">
          <div className="card-label">Shadow APIs Found</div>
          <div className="card-value" style={{ color: 'var(--red)' }}>{data.shadow_count}</div>
        </div>
        <div className="card">
          <div className="card-label">Deprecated Zombie APIs</div>
          <div className="card-value" style={{ color: 'var(--orange)' }}>{data.zombie_count}</div>
        </div>
      </div>

      <div className="panel">
        <h3>Undocumented Shadow &amp; Zombie Endpoints</h3>
        <table>
          <thead>
            <tr><th>Classification</th><th>Method</th><th>Path</th><th>Hits</th><th>Risk</th></tr>
          </thead>
          <tbody>
            {[...(data.shadow_endpoints || []), ...(data.zombie_endpoints || [])].map((ep) => (
              <tr key={ep.id}>
                <td><span className={`badge cls-${ep.classification}`}>{ep.classification}</span></td>
                <td><strong>{ep.method}</strong></td>
                <td>{ep.normalized_path}</td>
                <td>{ep.hit_count}</td>
                <td><span className={`badge sev-${ep.risk_level}`}>{ep.risk_level}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="panel">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <h3 style={{ margin: 0 }}>Auto-Generated OpenAPI 3.0.3 Schema (from Live Traffic)</h3>
          <button className="btn" onClick={downloadSpec}>Download OpenAPI JSON</button>
        </div>
        <pre className="code-box">{JSON.stringify(data.auto_generated_openapi, null, 2)}</pre>
      </div>

      <div className="panel">
        <h3>Shadow &amp; Zombie Alerts</h3>
        <AlertTable alerts={data.alerts || []} onResolve={onResolve} />
      </div>
    </div>
  );
}

export function ReportsPage({ data }) {
  if (!data) return null;

  const downloadReport = () => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'api_sentinel_vulnerability_report.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div>
      <div className="grid-cards">
        <div className="card">
          <div className="card-label">API Security Posture Score</div>
          <div className="card-value" style={{ color: data.security_posture_score >= 70 ? 'var(--green)' : 'var(--red)' }}>
            {data.security_posture_score}/100
          </div>
        </div>
        <div className="card">
          <div className="card-label">Total Requests Analyzed</div>
          <div className="card-value">{data.total_requests_analyzed}</div>
        </div>
        <div className="card">
          <div className="card-label">Total Vulnerabilities</div>
          <div className="card-value">{data.total_vulnerabilities}</div>
        </div>
      </div>

      <div className="panel">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <h3 style={{ margin: 0 }}>OWASP API Security Top 10 Mapping</h3>
          <button className="btn" onClick={downloadReport}>Export Report JSON</button>
        </div>
        <table>
          <thead>
            <tr><th>OWASP API Category</th><th>Findings</th><th>Top Severity</th></tr>
          </thead>
          <tbody>
            {(data.owasp_breakdown || []).map((row, idx) => (
              <tr key={idx}>
                <td>{row.owasp_category}</td>
                <td><strong>{row.count}</strong></td>
                <td><span className={`badge sev-${row.top_severity}`}>{row.top_severity}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function InventoryPage({ data }) {
  const items = data?.items || [];
  return (
    <div className="panel">
      <h3>Discovered API Endpoint Inventory ({items.length})</h3>
      <table>
        <thead>
          <tr><th>Status</th><th>Method</th><th>Endpoint</th><th>Hits</th><th>Risk</th><th>Inferred Response Fields</th></tr>
        </thead>
        <tbody>
          {items.map((ep) => (
            <tr key={ep.id}>
              <td><span className={`badge cls-${ep.classification}`}>{ep.classification}</span></td>
              <td><strong>{ep.method}</strong></td>
              <td>{ep.normalized_path}</td>
              <td>{ep.hit_count}</td>
              <td><span className={`badge sev-${ep.risk_level}`}>{ep.risk_level}</span></td>
              <td style={{ color: 'var(--muted)', fontSize: '0.78rem' }}>
                {Object.keys(ep.inferred_schema?.response_properties || {}).join(', ') || '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SecurityLogsPage({ data, onResolve }) {
  if (!data) return null;
  return (
    <div>
      <div className="panel">
        <h3>Active Enforcement Blocked Events</h3>
        {!(data.blocked_events || []).length ? (
          <p style={{ color: 'var(--muted)' }}>No requests blocked yet. Switch to Enforcement Mode in Settings to block attacks live.</p>
        ) : (
          <table>
            <thead>
              <tr><th>Time</th><th>Method</th><th>Path</th><th>Caller</th><th>Status</th><th>Reason</th></tr>
            </thead>
            <tbody>
              {data.blocked_events.map((b) => (
                <tr key={b.id}>
                  <td>{b.timestamp}</td>
                  <td><strong>{b.method}</strong></td>
                  <td>{b.raw_path}</td>
                  <td>{b.caller_id}</td>
                  <td>{b.status_code}</td>
                  <td>{b.block_reason}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="panel">
        <h3>Full Security Alert Audit Log</h3>
        <AlertTable alerts={data.alerts || []} onResolve={onResolve} />
      </div>
    </div>
  );
}

export function SettingsPage({ data, onSave }) {
  const [mode, setMode] = useState('monitor');
  const [rateLimit, setRateLimit] = useState(15);
  const [masking, setMasking] = useState(true);
  const [blockedUsersText, setBlockedUsersText] = useState('');
  const [blockedPathsText, setBlockedPathsText] = useState('');
  const [statusMsg, setStatusMsg] = useState('');

  useEffect(() => {
    if (data) {
      setMode(data.enforcement_mode || 'monitor');
      setRateLimit(data.rate_limit_rpm || 15);
      setMasking(Boolean(data.pii_masking_enabled));
      setBlockedUsersText((data.blocked_users || []).join(', '));
      setBlockedPathsText((data.blocked_paths || []).join(', '));
    }
  }, [data]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const parseCsv = (txt) => txt.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await onSave({
      enforcement_mode: mode,
      rate_limit_rpm: Number(rateLimit),
      pii_masking_enabled: masking,
      blocked_users: parseCsv(blockedUsersText),
      blocked_paths: parseCsv(blockedPathsText),
    });
    setStatusMsg(
      `Saved! Mode=${res.enforcement_mode}, RateLimit=${res.rate_limit_rpm} rpm, SidecarSynced=${res.sidecar_synced}`
    );
  };

  return (
    <div className="panel">
      <h3>Runtime Security Policy &amp; Sidecar Enforcement Settings</h3>
      {statusMsg && <div className="banner-ok">{statusMsg}</div>}
      <form className="form-grid" onSubmit={handleSubmit}>
        <div className="form-row">
          <label>Protection Mode (Week 3 Enforcement)</label>
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="monitor">Passive Monitoring Mode (Alert Only)</option>
            <option value="enforce">Active Enforcement Mode (Block BOPLA / BFLA / Rate Limits)</option>
          </select>
        </div>

        <div className="form-row">
          <label>Rate Limit Threshold (Requests per Minute)</label>
          <input
            type="number"
            min="1"
            max="1000"
            value={rateLimit}
            onChange={(e) => setRateLimit(e.target.value)}
          />
        </div>

        <div className="form-row">
          <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input
              type="checkbox"
              checked={masking}
              onChange={(e) => setMasking(e.target.checked)}
              style={{ width: 'auto' }}
            />
            Automatic PII Data Masking Enabled (Email, Cards, Phone, Tokens)
          </label>
        </div>

        <div className="form-row">
          <label>Blocked Users (comma-separated, e.g., user_999)</label>
          <input
            type="text"
            value={blockedUsersText}
            onChange={(e) => setBlockedUsersText(e.target.value)}
            placeholder="user_999"
          />
        </div>

        <div className="form-row">
          <label>Blocked Paths (comma-separated, e.g., /api/v2/internal/debug/config)</label>
          <input
            type="text"
            value={blockedPathsText}
            onChange={(e) => setBlockedPathsText(e.target.value)}
            placeholder="/api/v2/internal/debug/config"
          />
        </div>

        <div>
          <button className="btn" type="submit">Save &amp; Sync to Sidecar</button>
        </div>
      </form>
    </div>
  );
}
