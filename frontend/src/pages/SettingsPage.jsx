import React, { useState, useEffect } from 'react';
import { settingsService } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { LoadingSpinner } from '../components/LoadingSpinner';
import {
  Settings, Save, CheckCircle2, AlertTriangle, Sliders, Shield, Database, HardDrive
} from 'lucide-react';

export const SettingsPage = () => {
  const { role } = useAuth();
  const [settings, setSettings] = useState({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);

  const fetchSettings = async () => {
    try {
      const resp = await settingsService.getSettings();
      const map = {};
      resp.data.forEach((s) => {
        map[s.key] = s.value;
      });
      setSettings(map);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSettings();
  }, []);

  const handleSave = async (e) => {
    e.preventDefault();
    if (role !== 'ADMIN') {
      setMessage({ type: 'error', text: 'Administrative permissions are required to modify system settings.' });
      return;
    }
    setSaving(true);
    setMessage(null);
    try {
      for (const [k, v] of Object.entries(settings)) {
        await settingsService.updateSetting(k, { value: String(v) });
      }
      setMessage({ type: 'success', text: 'System configuration updated successfully.' });
    } catch (err) {
      setMessage({ type: 'error', text: 'Failed to update system configuration.' });
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return <LoadingSpinner label="Loading Platform Configuration..." />;
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <Settings className="w-5 h-5 text-cyan-400" />
            Platform Telemetry & Detection Heuristics Settings
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Configure anomaly thresholds, retention policies, and OpenSearch cluster indexing
          </p>
        </div>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertTriangle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-6">
        {/* Detection Thresholds Card */}
        <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400" /> Security Threat Detection Heuristics
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-300 font-medium mb-1">
                Port Scan Threshold (Unique Destination Ports)
              </label>
              <input
                type="number"
                value={settings.port_scan_threshold || '15'}
                onChange={(e) => setSettings({ ...settings, port_scan_threshold: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl p-2.5 text-white font-mono focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[11px] text-slate-500 mt-1 block">Number of distinct ports probed in time window</span>
            </div>

            <div>
              <label className="block text-slate-300 font-medium mb-1">
                SYN Flood Trigger Rate (SYN Packets / Sec)
              </label>
              <input
                type="number"
                value={settings.syn_flood_threshold || '100'}
                onChange={(e) => setSettings({ ...settings, syn_flood_threshold: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl p-2.5 text-white font-mono focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[11px] text-slate-500 mt-1 block">High-volume incomplete TCP connection burst threshold</span>
            </div>

            <div className="md:col-span-2">
              <label className="block text-slate-300 font-medium mb-1">
                Configurable High-Risk Ports (Comma Separated)
              </label>
              <input
                type="text"
                value={settings.suspicious_ports || '1337,31337,4444,5555,6667,8888,9999'}
                onChange={(e) => setSettings({ ...settings, suspicious_ports: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl p-2.5 text-white font-mono focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[11px] text-slate-500 mt-1 block">Backdoor listeners and IRC/trojan channels</span>
            </div>
          </div>
        </div>

        {/* Retention & Ingestion Card */}
        <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-cyan-400" /> Retention & PCAP Storage Lifecycle
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block text-slate-300 font-medium mb-1">
                Data Retention Horizon (Days)
              </label>
              <input
                type="number"
                value={settings.retention_days || '30'}
                onChange={(e) => setSettings({ ...settings, retention_days: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl p-2.5 text-white font-mono focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[11px] text-slate-500 mt-1 block">Automatic purge window for unpinned captures</span>
            </div>

            <div>
              <label className="block text-slate-300 font-medium mb-1">
                Max Ingestion File Size (MB)
              </label>
              <input
                type="number"
                value={settings.max_pcap_upload_mb || '500'}
                onChange={(e) => setSettings({ ...settings, max_pcap_upload_mb: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl p-2.5 text-white font-mono focus:outline-none focus:border-cyan-500"
              />
              <span className="text-[11px] text-slate-500 mt-1 block">Maximum upload payload constraint</span>
            </div>
          </div>
        </div>

        {role === 'ADMIN' ? (
          <button
            type="submit"
            disabled={saving}
            className="px-6 py-2.5 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs rounded-xl transition shadow-lg shadow-cyan-600/20 flex items-center gap-2 disabled:opacity-50"
          >
            <Save className="w-4 h-4" />
            {saving ? 'Saving...' : 'Apply System Configuration'}
          </button>
        ) : (
          <p className="text-xs text-slate-500 italic">Settings viewing mode: Log in as Administrator to edit configuration parameters.</p>
        )}
      </form>
    </div>
  );
};
