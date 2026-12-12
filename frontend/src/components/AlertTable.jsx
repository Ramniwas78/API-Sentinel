import React from 'react';

export default function AlertTable({ alerts = [], onResolve }) {
  if (!alerts.length) {
    return <p style={{ color: 'var(--muted)' }}>No security alerts recorded for this view yet.</p>;
  }

  return (
    <table>
      <thead>
        <tr>
          <th>Type</th>
          <th>Severity</th>
          <th>OWASP Category</th>
          <th>Caller</th>
          <th>Endpoint / Object</th>
          <th>Risk</th>
          <th>Status</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        {alerts.map((a) => (
          <tr key={a.id}>
            <td><strong>{a.alert_type}</strong></td>
            <td>
              <span className={`badge sev-${a.severity}`}>{a.severity}</span>
            </td>
            <td>{a.owasp_category}</td>
            <td>{a.caller_id}</td>
            <td>
              <div>{a.endpoint}</div>
              {a.object_id && <small style={{ color: 'var(--muted)' }}>Object: {a.object_id}</small>}
              <div style={{ color: 'var(--muted)', fontSize: '0.78rem', marginTop: 4 }}>{a.description}</div>
            </td>
            <td>{a.risk_score}/100</td>
            <td>{a.status}</td>
            <td>
              {onResolve && a.status !== 'RESOLVED' ? (
                <button className="btn btn-secondary" onClick={() => onResolve(a.id)}>
                  Resolve
                </button>
              ) : (
                <span style={{ color: 'var(--muted)' }}>—</span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
