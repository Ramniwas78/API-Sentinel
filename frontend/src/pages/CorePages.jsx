import React, { useState } from 'react';
import AlertTable from '../components/AlertTable.jsx';

export function OverviewPage({ data, onResolve }) {
  if (!data) return null;
  const types = Object.entries(data.alerts_by_type || {});
  return (
    <div>
      <div className="grid-cards">
        <div className="card">
          <div className="card-label">API Requests Analyzed</div>
          <div className="card-value">{data.total_requests}</div>
          <div className="card-sub">Localhost scope only</div>
        </div>
        <div className="card">
          <div className="card-label">Security Alerts</div>
          <div className="card-value" style={{ color: 'var(--red)' }}>{data.total_alerts}</div>
          <div className="card-sub">{data.open_alerts} open</div>
        </div>
        <div className="card">
          <div className="card-label">Blocked Requests</div>
          <div className="card-value" style={{ color: 'var(--orange)' }}>{data.blocked_requests}</div>
          <div className="card-sub">Mode: {data.enforcement_mode}</div>
        </div>
        <div className="card">
          <div className="card-label">PII Fields Masked</div>
          <div className="card-value" style={{ color: 'var(--green)' }}>{data.pii_fields_masked}</div>
          <div className="card-sub">Auto-redacted before UI</div>
        </div>
        <div className="card">
          <div className="card-label">Sidecar Avg Overhead</div>
          <div className="card-value" style={{ color: 'var(--accent)' }}>{data.avg_sidecar_overhead_ms} ms</div>
          <div className="card-sub">SLA target: &lt; 5.0 ms</div>
        </div>
      </div>

      <div className="grid-cards">
        <div className="panel">
          <h3>Threat Breakdown by Engine</h3>
          {types.length === 0 ? (
            <p style={{ color: 'var(--muted)' }}>No threats detected yet. Run a simulation above.</p>
          ) : (
            <table>
              <thead>
                <tr><th>Detection Type</th><th>Count</th></tr>
              </thead>
              <tbody>
                {types.map(([k, v]) => (
                  <tr key={k}><td>{k}</td><td><strong>{v}</strong></td></tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="panel">
          <h3>Caller Behavioral Risk Scores</h3>
          <table>
            <thead>
              <tr><th>Caller</th><th>Role</th><th>Requests</th><th>Alerts</th><th>Risk</th></tr>
            </thead>
            <tbody>
              {(data.caller_risk_profiles || []).map((p) => (
                <tr key={p.caller_id}>
                  <td>{p.caller_id}</td>
                  <td>{p.caller_role}</td>
                  <td>{p.total_requests}</td>
                  <td>{p.alert_count}</td>
                  <td><span className={`badge sev-${p.risk_level}`}>{p.risk_score}/100</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="panel">
        <h3>Recent Security Alerts</h3>
        <AlertTable alerts={data.recent_alerts || []} onResolve={onResolve} />
      </div>
    </div>
  );
}

export function LiveTrafficPage({ data, onFilterChange }) {
  const [selected, setSelected] = useState(null);
  const items = data?.items || [];

  return (
    <div>
      <div className="panel" style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <span style={{ color: 'var(--muted)', fontSize: '0.85rem' }}>Filter:</span>
        {['', 'GET', 'POST', 'PATCH', 'DELETE'].map((m) => (
          <button key={m || 'ALL'} className="btn btn-secondary" onClick={() => onFilterChange(m ? `?method=${m}` : '')}>
            {m || 'All Methods'}
          </button>
        ))}
        <button className="btn btn-secondary" onClick={() => onFilterChange('?blocked_only=true')}>
          Blocked Only
        </button>
      </div>

      <div className="panel">
        <h3>Captured HTTP/REST Traffic (PII Redacted)</h3>
        <table>
          <thead>
            <tr>
              <th>Method</th>
              <th>Raw Path</th>
              <th>Caller</th>
              <th>Status</th>
              <th>Overhead</th>
              <th>PII Masked</th>
              <th>Verdict</th>
              <th>Payload</th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={row.id}>
                <td><strong>{row.method}</strong></td>
                <td>{row.raw_path}</td>
                <td>{row.caller_id} <small style={{ color: 'var(--muted)' }}>({row.caller_role})</small></td>
                <td>{row.status_code}</td>
                <td>{row.sidecar_overhead_ms} ms</td>
                <td>{row.pii_redacted_count}</td>
                <td>
                  <span className={`badge ${row.blocked ? 'sev-CRITICAL' : 'sev-LOW'}`}>
                    {row.blocked ? 'BLOCKED' : 'ALLOWED'}
                  </span>
                </td>
                <td>
                  <button className="btn btn-secondary" onClick={() => setSelected(row)}>Inspect</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="panel">
          <h3>Masked Payload Inspector — #{selected.id} ({selected.method} {selected.raw_path})</h3>
          <pre className="code-box">
            {JSON.stringify(
              {
                headers: selected.request_headers,
                request_body: selected.request_body,
                response_body: selected.response_body,
                block_reason: selected.block_reason,
              },
              null,
              2
            )}
          </pre>
        </div>
      )}
    </div>
  );
}

export function BolaPage({ data, onResolve }) {
  if (!data) return null;
  return (
    <div>
      <div className="grid-cards">
        <div className="card">
          <div className="card-label">BOLA Alerts (API1)</div>
          <div className="card-value" style={{ color: 'var(--red)' }}>{data.total_bola_alerts}</div>
        </div>
        <div className="card">
          <div className="card-label">BOPLA Alerts (API3)</div>
          <div className="card-value" style={{ color: 'var(--orange)' }}>{data.total_bopla_alerts}</div>
        </div>
        <div className="card">
          <div className="card-label">Tracked Object Ownerships</div>
          <div className="card-value">{(data.user_object_map || []).length}</div>
        </div>
      </div>

      <div className="panel">
        <h3>BOLA &amp; Property-Level (BOPLA) Alerts</h3>
        <AlertTable alerts={data.alerts || []} onResolve={onResolve} />
      </div>

      <div className="panel">
        <h3>Learned User-to-Object Ownership Map</h3>
        <table>
          <thead>
            <tr><th>Owner (Caller ID)</th><th>Object Type</th><th>Object ID</th><th>Access Count</th></tr>
          </thead>
          <tbody>
            {(data.user_object_map || []).map((row, idx) => (
              <tr key={idx}>
                <td>{row.caller_id}</td>
                <td>{row.object_type}</td>
                <td>{row.object_id}</td>
                <td>{row.access_count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function BflaPage({ data, onResolve }) {
  if (!data) return null;
  return (
    <div>
      <div className="grid-cards">
        <div className="card">
          <div className="card-label">BFLA Alerts (API5:2023)</div>
          <div className="card-value" style={{ color: 'var(--red)' }}>{data.total_bfla_alerts}</div>
        </div>
        <div className="card">
          <div className="card-label">Enforced RBAC Rules</div>
          <div className="card-value">{(data.role_permission_matrix || []).length}</div>
        </div>
      </div>

      <div className="panel">
        <h3>BFLA Alerts (Unauthorized Function Calls)</h3>
        <AlertTable alerts={data.alerts || []} onResolve={onResolve} />
      </div>

      <div className="panel">
        <h3>Role-vs-Endpoint Permission Matrix (from Official OpenAPI)</h3>
        <table>
          <thead>
            <tr><th>Method</th><th>Endpoint</th><th>Allowed Roles</th><th>Description</th></tr>
          </thead>
          <tbody>
            {(data.role_permission_matrix || []).map((r, idx) => (
              <tr key={idx}>
                <td><strong>{r.method}</strong></td>
                <td>{r.path}</td>
                <td>{r.allowed_roles.join(', ')}</td>
                <td>{r.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
