import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { alertService } from '../services/api';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatusBadge } from '../components/StatusBadge';
import { AlertNotesModal } from '../components/AlertNotesModal';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  ShieldAlert,
  Filter,
  CheckCircle,
  MessageSquare,
  Search,
  CheckCircle2,
  AlertCircle,
  ArrowRight,
  ExternalLink,
  RefreshCw
} from 'lucide-react';

export const SecurityAlertsPage = () => {
  const navigate = useNavigate();
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('');
  const [detectionType, setDetectionType] = useState('');
  const [status, setStatus] = useState('');
  const [selectedAlertForNotes, setSelectedAlertForNotes] = useState(null);
  const [message, setMessage] = useState(null);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const params = {
        severity: severity || undefined,
        detection_type: detectionType || undefined,
        status: status || undefined,
        limit: 100
      };
      const resp = await alertService.list(params);
      setAlerts(resp.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [severity, detectionType, status]);

  const handleUpdateStatus = async (alertId, newStatus) => {
    try {
      await alertService.updateStatus(alertId, {
        status: newStatus,
        resolution_notes: `Marked as ${newStatus} via SOC triage console.`
      });
      setMessage({ type: 'success', text: `Alert updated to ${newStatus}` });
      fetchAlerts();
    } catch (err) {
      setMessage({ type: 'error', text: 'Failed to update alert status.' });
    }
  };

  const handleInvestigateTraffic = (srcIp) => {
    navigate(`/search?q=source_ip:${srcIp}`);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-red-400" />
            Security Alert Management & Incident Triage
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Heuristic detection engine alerts, attack indicators, and analyst review workflows
          </p>
        </div>
        <button
          onClick={fetchAlerts}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-xs transition"
        >
          <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Refresh</span>
        </button>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertCircle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* Filter Bar */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-4 grid grid-cols-1 sm:grid-cols-4 gap-3">
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Severity</label>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="INFORMATIONAL">INFORMATIONAL</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Detection Rule</label>
          <select
            value={detectionType}
            onChange={(e) => setDetectionType(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Rules</option>
            <option value="PORT_SCAN">Port Scanning</option>
            <option value="SYN_FLOOD">SYN Flood</option>
            <option value="SUSPICIOUS_PORT_ACTIVITY">Suspicious Port Activity</option>
            <option value="SUSPICIOUS_IP_ACTIVITY">Threat Feed IP Activity</option>
            <option value="DNS_ANOMALY">DNS Tunneling / DGA</option>
            <option value="ICMP_ANOMALY">ICMP Anomaly / Sweep</option>
            <option value="CONNECTION_FAILURE_BURST">Connection Failure Burst</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Triage Status</label>
          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Statuses</option>
            <option value="NEW">NEW</option>
            <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
        </div>
        <div className="flex items-end">
          <button
            onClick={() => { setSeverity(''); setDetectionType(''); setStatus(''); }}
            className="w-full py-1.5 bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 rounded-lg text-xs transition"
          >
            Reset Filters
          </button>
        </div>
      </div>

      {/* Alerts Feed */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1f293d] flex items-center justify-between text-xs text-slate-400">
          <span>Active Threat Indicators ({alerts.length})</span>
          <span className="text-slate-500 text-[11px]">Click an alert to investigate correlated packets</span>
        </div>

        {loading ? (
          <LoadingSpinner label="Auditing Security Anomaly Log..." />
        ) : alerts.length === 0 ? (
          <EmptyState
            title="No alerts match criteria"
            description="The network capture stream shows zero active security alerts matching the current filter set."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">ALERT ID</th>
                  <th className="py-2.5 px-3">SEVERITY</th>
                  <th className="py-2.5 px-3">RULE / TYPE</th>
                  <th className="py-2.5 px-3">INCIDENT TITLE & SUMMARY</th>
                  <th className="py-2.5 px-3">HOSTS</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3 text-right">TRIAGE ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {alerts.map((a) => (
                  <tr key={a.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">{a.alert_id}</td>
                    <td className="py-3 px-3"><SeverityBadge severity={a.severity} /></td>
                    <td className="py-3 px-3 text-slate-300 font-semibold">{a.detection_type}</td>
                    <td className="py-3 px-3 max-w-sm">
                      <div className="font-sans font-semibold text-white">{a.title}</div>
                      <div className="text-slate-400 truncate mt-0.5 text-[11px]">{a.description}</div>
                    </td>
                    <td className="py-3 px-3 space-y-0.5">
                      <div><span className="text-slate-500">Src:</span> <span className="text-cyan-300">{a.src_ip || 'N/A'}</span></div>
                      {a.dst_ip && <div><span className="text-slate-500">Dst:</span> <span className="text-blue-300">{a.dst_ip}</span></div>}
                    </td>
                    <td className="py-3 px-3"><StatusBadge status={a.status} /></td>
                    <td className="py-3 px-3 text-right space-x-1.5 whitespace-nowrap">
                      {a.status === 'NEW' && (
                        <button
                          onClick={() => handleUpdateStatus(a.id, 'ACKNOWLEDGED')}
                          className="px-2 py-1 rounded bg-blue-600/20 hover:bg-blue-600 text-blue-300 hover:text-white border border-blue-500/30 text-[11px] transition"
                        >
                          Ack
                        </button>
                      )}
                      {a.status !== 'RESOLVED' && (
                        <button
                          onClick={() => handleUpdateStatus(a.id, 'RESOLVED')}
                          className="px-2 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600 text-emerald-300 hover:text-white border border-emerald-500/30 text-[11px] transition"
                        >
                          Resolve
                        </button>
                      )}
                      <button
                        onClick={() => setSelectedAlertForNotes(a)}
                        title="Add Analyst Notes"
                        className="p-1 rounded bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 hover:text-cyan-400 inline-block transition"
                      >
                        <MessageSquare className="w-3.5 h-3.5 inline" />
                      </button>
                      {a.src_ip && (
                        <button
                          onClick={() => handleInvestigateTraffic(a.src_ip)}
                          title="Search correlated traffic"
                          className="p-1 rounded bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 hover:text-cyan-400 inline-block transition"
                        >
                          <Search className="w-3.5 h-3.5 inline" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Notes Modal */}
      {selectedAlertForNotes && (
        <AlertNotesModal
          alert={selectedAlertForNotes}
          onClose={() => setSelectedAlertForNotes(null)}
          onNoteAdded={fetchAlerts}
        />
      )}
    </div>
  );
};
