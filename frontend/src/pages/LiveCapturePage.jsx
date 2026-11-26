import React, { useState, useEffect } from 'react';
import {
  captureService, interfaceService
} from '../services/api';
import { StatusBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import {
  Radio, Play, Square, Pause, PlayCircle, Shield, AlertTriangle, Clock, HardDrive, Cpu, CheckCircle2, Download, RefreshCw
} from 'lucide-react';

export const LiveCapturePage = () => {
  const [interfaces, setInterfaces] = useState([]);
  const [selectedInterface, setSelectedInterface] = useState('');
  const [sessionName, setSessionName] = useState('');
  const [captureStatus, setCaptureStatus] = useState({
    is_capturing: false,
    is_paused: false,
    packet_count: 0,
    byte_count: 0,
    duration_seconds: 0
  });
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [downloadingId, setDownloadingId] = useState(null);
  const [message, setMessage] = useState(null);

  const fetchData = async () => {
    try {
      const [ifRes, statRes, sessRes] = await Promise.all([
        interfaceService.list(),
        captureService.getStatus(),
        captureService.getSessions()
      ]);
      setInterfaces(ifRes.data);
      if (ifRes.data.length > 0 && !selectedInterface) {
        setSelectedInterface(ifRes.data[0].name);
      }
      setCaptureStatus(statRes.data);
      setSessions(sessRes.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(async () => {
      try {
        const statRes = await captureService.getStatus();
        setCaptureStatus(statRes.data);
      } catch (e) {}
    }, 2000);
    return () => clearInterval(interval);
  }, []);

  const handleStart = async (e) => {
    e.preventDefault();
    if (!selectedInterface) return;
    setActionLoading(true);
    setMessage(null);
    try {
      await captureService.start({
        interface: selectedInterface,
        name: sessionName || `Live Capture ${new Date().toLocaleTimeString()}`
      });
      setMessage({ type: 'success', text: `Capture successfully initiated on interface ${selectedInterface}` });
      fetchData();
    } catch (err) {
      setMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to start capture.' });
    } finally {
      setActionLoading(false);
    }
  };

  const handleStop = async () => {
    setActionLoading(true);
    try {
      await captureService.stop();
      setMessage({ type: 'info', text: 'Capture session terminated and PCAP flushed to disk.' });
      fetchData();
    } catch (err) {
      setMessage({ type: 'error', text: 'Failed to stop capture.' });
    } finally {
      setActionLoading(false);
    }
  };

  const handlePause = async () => {
    try {
      await captureService.pause();
      fetchData();
    } catch (err) {
      console.error(err);
    }
  };

  const handleResume = async () => {
    try {
      await captureService.resume();
      fetchData();
    } catch (err) {
      console.error(err);
    }
  };

  const handleDownloadSession = async (id, name) => {
    setDownloadingId(id);
    setMessage(null);
    try {
      await captureService.downloadSession(id, `${name || 'session'}.pcap`);
      setMessage({ type: 'success', text: `Downloaded session capture '${name}' successfully.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message || 'Failed to download session capture.' });
    } finally {
      setDownloadingId(null);
    }
  };

  const formatDuration = (sec) => {
    const s = Math.floor(sec || 0);
    const m = Math.floor(s / 60);
    const h = Math.floor(m / 60);
    return `${h.toString().padStart(2, '0')}:${(m % 60).toString().padStart(2, '0')}:${(s % 60).toString().padStart(2, '0')}`;
  };

  if (loading) {
    return <LoadingSpinner label="Detecting Network Interfaces & Telemetry..." />;
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d]">
        <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
          <Radio className="w-5 h-5 text-cyan-400" />
          Live Network Traffic Capture
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Full packet retention and metadata streaming from authorized network adapters
        </p>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' :
          message.type === 'info' ? 'bg-blue-500/10 border-blue-500/30 text-blue-400' :
          'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertTriangle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* Main Control Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Controls Column */}
        <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Radio className="w-4 h-4 text-cyan-400" /> Capture Engine Configuration
          </h2>

          <form onSubmit={handleStart} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Select Interface</label>
              <select
                disabled={captureStatus.is_capturing}
                value={selectedInterface}
                onChange={(e) => setSelectedInterface(e.target.value)}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500 disabled:opacity-50"
              >
                {interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.name} ({iface.ip_address || 'No IP'}) - {iface.description}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Session Label (Optional)</label>
              <input
                type="text"
                disabled={captureStatus.is_capturing}
                value={sessionName}
                onChange={(e) => setSessionName(e.target.value)}
                placeholder="e.g. SOC Lab Audit Zone 1"
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500 disabled:opacity-50"
              />
            </div>

            {/* Action Buttons */}
            <div className="pt-2">
              {!captureStatus.is_capturing ? (
                <button
                  type="submit"
                  disabled={actionLoading}
                  className="w-full py-2.5 bg-gradient-to-r from-emerald-600 to-cyan-600 hover:from-emerald-500 hover:to-cyan-500 text-white font-semibold text-xs rounded-xl transition flex items-center justify-center gap-2 shadow-lg shadow-emerald-600/20 disabled:opacity-50"
                >
                  <Play className="w-4 h-4 fill-current" />
                  {actionLoading ? 'Initializing Driver...' : 'Start Full Packet Capture'}
                </button>
              ) : (
                <div className="space-y-2">
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={handlePause}
                      className="flex-1 py-2 bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold rounded-xl flex items-center justify-center gap-1.5 transition"
                    >
                      <Pause className="w-3.5 h-3.5 fill-current" /> Pause
                    </button>
                    <button
                      type="button"
                      onClick={handleResume}
                      className="flex-1 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold rounded-xl flex items-center justify-center gap-1.5 transition"
                    >
                      <PlayCircle className="w-3.5 h-3.5" /> Resume
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={handleStop}
                    disabled={actionLoading}
                    className="w-full py-2.5 bg-red-600 hover:bg-red-500 text-white font-semibold text-xs rounded-xl transition flex items-center justify-center gap-2 shadow-lg shadow-red-600/20 disabled:opacity-50"
                  >
                    <Square className="w-4 h-4 fill-current" />
                    Stop & Flush Capture Session
                  </button>
                </div>
              )}
            </div>
          </form>

          {/* Legal / Isolation note */}
          <div className="pt-3 border-t border-[#1f293d] text-[11px] text-slate-500 leading-relaxed">
            <span className="font-semibold text-slate-400">Security Notice:</span> Packet capture requires explicit administrative authorization. Only traffic on explicitly selected lab adapters is ingested without payload decryption.
          </div>
        </div>

        {/* Live Telemetry Display */}
        <div className="lg:col-span-2 bg-[#111827] border border-[#1f293d] rounded-xl p-5 flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-[#1f293d] pb-4">
            <div>
              <h3 className="text-sm font-bold text-white uppercase tracking-wider">Active Telemetry Monitor</h3>
              <p className="text-xs text-slate-400">Live hardware buffer & packet stream stats</p>
            </div>
            <StatusBadge status={captureStatus.is_capturing ? 'RUNNING' : 'STOPPED'} />
          </div>

          <div className="grid grid-cols-3 gap-4 my-6">
            <div className="bg-[#161f30] border border-[#1f293d] p-4 rounded-xl text-center">
              <Clock className="w-5 h-5 text-cyan-400 mx-auto mb-1.5" />
              <p className="text-[11px] text-slate-400 uppercase font-bold">Elapsed Duration</p>
              <p className="text-xl font-mono font-bold text-white mt-1">
                {formatDuration(captureStatus.duration_seconds)}
              </p>
            </div>
            <div className="bg-[#161f30] border border-[#1f293d] p-4 rounded-xl text-center">
              <Cpu className="w-5 h-5 text-emerald-400 mx-auto mb-1.5" />
              <p className="text-[11px] text-slate-400 uppercase font-bold">Packets Ingested</p>
              <p className="text-xl font-mono font-bold text-emerald-400 mt-1">
                {captureStatus.packet_count.toLocaleString()}
              </p>
            </div>
            <div className="bg-[#161f30] border border-[#1f293d] p-4 rounded-xl text-center">
              <HardDrive className="w-5 h-5 text-purple-400 mx-auto mb-1.5" />
              <p className="text-[11px] text-slate-400 uppercase font-bold">Volume Retained</p>
              <p className="text-xl font-mono font-bold text-purple-300 mt-1">
                {(captureStatus.byte_count / (1024 * 1024)).toFixed(2)} MB
              </p>
            </div>
          </div>

          <div className="bg-[#0a0e17] border border-[#1f293d] rounded-lg p-3 text-xs font-mono text-slate-400 flex items-center justify-between">
            <span>Buffer Rotation Target: <strong className="text-cyan-400 font-semibold">{captureStatus.is_capturing ? 'data/pcaps/active_session.pcap' : 'Idle'}</strong></span>
            <span>Packet Storage: <strong className="text-emerald-400">100% Retained</strong></span>
          </div>
        </div>
      </div>

      {/* Capture Session History */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
        <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-4">Past Capture Sessions</h3>
        {sessions.length === 0 ? (
          <p className="text-xs text-slate-500 py-6 text-center font-mono">No capture sessions recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">SESSION ID</th>
                  <th className="py-2.5 px-3">NAME</th>
                  <th className="py-2.5 px-3">INTERFACE</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">PACKETS</th>
                  <th className="py-2.5 px-3">DURATION</th>
                  <th className="py-2.5 px-3">START TIME</th>
                  <th className="py-2.5 px-3 text-right">DOWNLOAD</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {sessions.map((sess) => (
                  <tr key={sess.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">{sess.session_id}</td>
                    <td className="py-3 px-3 text-white font-sans">{sess.name}</td>
                    <td className="py-3 px-3 text-slate-300">{sess.interface}</td>
                    <td className="py-3 px-3"><StatusBadge status={sess.status} /></td>
                    <td className="py-3 px-3 text-slate-200">{sess.packet_count.toLocaleString()}</td>
                    <td className="py-3 px-3 text-slate-400">{Math.round(sess.duration_seconds)}s</td>
                    <td className="py-3 px-3 text-slate-400">{new Date(sess.start_time).toLocaleString()}</td>
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => handleDownloadSession(sess.id, sess.session_id)}
                        disabled={downloadingId === sess.id}
                        className="px-2.5 py-1 rounded bg-[#161f30] hover:bg-cyan-600 hover:text-white border border-[#1f293d] text-cyan-400 text-[11px] transition inline-flex items-center gap-1 disabled:opacity-50"
                      >
                        {downloadingId === sess.id ? (
                          <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        <span>Download PCAP</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
