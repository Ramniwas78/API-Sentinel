import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api/client.js';
import { BflaPage, BolaPage, LiveTrafficPage, OverviewPage } from './pages/CorePages.jsx';
import {
  InventoryPage,
  ReportsPage,
  SecurityLogsPage,
  SettingsPage,
  ShadowApiPage,
} from './pages/DiscoveryAndOpsPages.jsx';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'traffic', label: 'Live API Traffic' },
  { id: 'bola', label: 'BOLA Detection' },
  { id: 'bfla', label: 'BFLA Detection' },
  { id: 'shadow', label: 'Shadow API Discovery' },
  { id: 'reports', label: 'Vulnerability Reports' },
  { id: 'inventory', label: 'API Endpoint Inventory' },
  { id: 'logs', label: 'Security Logs' },
  { id: 'settings', label: 'Settings' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('overview');
  const [data, setData] = useState({});
  const [trafficFilter, setTrafficFilter] = useState('');
  const [loading, setLoading] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [error, setError] = useState('');
  const [banner, setBanner] = useState('');

  const loadActiveView = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const overview = await api.getOverview();
      let viewData = null;
      if (activeTab === 'overview') viewData = overview;
      else if (activeTab === 'traffic') viewData = await api.getTraffic(trafficFilter);
      else if (activeTab === 'bola') viewData = await api.getBola();
      else if (activeTab === 'bfla') viewData = await api.getBfla();
      else if (activeTab === 'shadow') viewData = await api.getShadowApis();
      else if (activeTab === 'reports') viewData = await api.getReports();
      else if (activeTab === 'inventory') viewData = await api.getInventory();
      else if (activeTab === 'logs') viewData = await api.getLogs();
      else if (activeTab === 'settings') viewData = await api.getSettings();

      setData({ overview, viewData });
    } catch (err) {
      setError(`Backend unreachable on http://127.0.0.1:8010 (${err.message})`);
    } finally {
      setLoading(false);
    }
  }, [activeTab, trafficFilter]);

  useEffect(() => {
    loadActiveView();
    const timer = setInterval(loadActiveView, 6000);
    return () => clearInterval(timer);
  }, [loadActiveView]);

  const handleResolve = async (alertId) => {
    await api.resolveAlert(alertId);
    setBanner(`Alert #${alertId} marked as RESOLVED.`);
    await loadActiveView();
  };

  const handleSimulate = async () => {
    setSimulating(true);
    setBanner('');
    setError('');
    try {
      const res = await api.runSimulation(16);
      setBanner(`Localhost simulation complete: ${res.total_sent} requests sent through Sidecar.`);
      setTimeout(loadActiveView, 600);
    } catch (err) {
      setError(err.message);
    } finally {
      setSimulating(false);
    }
  };

  const handleSaveSettings = async (payload) => {
    const res = await api.updateSettings(payload);
    await loadActiveView();
    return res;
  };

  const currentMode = data.overview?.enforcement_mode || 'monitor';

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <h1>API SENTINEL</h1>
          <p>Runtime BOLA &amp; Shadow API SOC</p>
        </div>
        {TABS.map((tab) => (
          <button
            key={tab.id}
            className={`nav-btn ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </aside>

      <main className="main">
        <div className="topbar">
          <h2>{TABS.find((t) => t.id === activeTab)?.label}</h2>
          <div className="actions">
            <span className={currentMode === 'enforce' ? 'tag-enforce' : 'tag-monitor'}>
              {currentMode === 'enforce' ? 'ACTIVE ENFORCEMENT' : 'PASSIVE MONITOR'}
            </span>
            <button className="btn btn-secondary" onClick={loadActiveView} disabled={loading}>
              {loading ? 'Refreshing...' : 'Refresh'}
            </button>
            <button className="btn" onClick={handleSimulate} disabled={simulating}>
              {simulating ? 'Running Attack Sim...' : 'Run Local Lab Simulation'}
            </button>
          </div>
        </div>

        {error && <div className="banner-err">{error}</div>}
        {banner && <div className="banner-ok">{banner}</div>}

        {activeTab === 'overview' && <OverviewPage data={data.viewData} onResolve={handleResolve} />}
        {activeTab === 'traffic' && (
          <LiveTrafficPage data={data.viewData} onFilterChange={setTrafficFilter} />
        )}
        {activeTab === 'bola' && <BolaPage data={data.viewData} onResolve={handleResolve} />}
        {activeTab === 'bfla' && <BflaPage data={data.viewData} onResolve={handleResolve} />}
        {activeTab === 'shadow' && <ShadowApiPage data={data.viewData} onResolve={handleResolve} />}
        {activeTab === 'reports' && <ReportsPage data={data.viewData} />}
        {activeTab === 'inventory' && <InventoryPage data={data.viewData} />}
        {activeTab === 'logs' && <SecurityLogsPage data={data.viewData} onResolve={handleResolve} />}
        {activeTab === 'settings' && (
          <SettingsPage data={data.viewData} onSave={handleSaveSettings} />
        )}
      </main>
    </div>
  );
}
