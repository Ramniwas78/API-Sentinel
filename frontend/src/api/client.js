const BASE_URL = 'http://127.0.0.1:8010';

async function request(path, options = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`HTTP ${res.status}: ${errText}`);
  }
  return res.json();
}

export const api = {
  getOverview: () => request('/api/v1/overview'),
  getTraffic: (params = '') => request(`/api/v1/traffic${params}`),
  getBola: () => request('/api/v1/bola'),
  getBfla: () => request('/api/v1/bfla'),
  getShadowApis: () => request('/api/v1/shadow-apis'),
  getInventory: () => request('/api/v1/inventory'),
  getReports: () => request('/api/v1/reports'),
  getLogs: () => request('/api/v1/logs'),
  getSettings: () => request('/api/v1/settings'),
  updateSettings: (payload) =>
    request('/api/v1/settings', { method: 'PUT', body: JSON.stringify(payload) }),
  resolveAlert: (alertId) =>
    request(`/api/v1/alerts/${alertId}/resolve`, { method: 'POST' }),
  runSimulation: (burst = 16) =>
    request(`/api/v1/simulate?burst=${burst}`, { method: 'POST' }),
};
