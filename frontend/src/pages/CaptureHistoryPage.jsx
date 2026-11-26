import React, { useState, useEffect } from 'react';
import { pcapService, captureService } from '../services/api';
import { StatusBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import {
  History, Download, HardDrive, Calendar, FileCode, Radio, Trash2, RefreshCw, AlertTriangle, CheckCircle2
} from 'lucide-react';

export const CaptureHistoryPage = () => {
  const [pcaps, setPcaps] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState('pcaps'); // 'pcaps' or 'live'
  const [downloadingKey, setDownloadingKey] = useState(null);
  const [message, setMessage] = useState(null);

  const fetchData = async () => {
    try {
      const [pRes, sRes] = await Promise.all([
        pcapService.listFiles(),
        captureService.getSessions()
      ]);
      setPcaps(pRes.data);
      setSessions(sRes.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadPcap = async (id, name) => {
    setDownloadingKey(`pcap_${id}`);
    setMessage(null);
    try {
      await pcapService.downloadFile(id, name);
      setMessage({ type: 'success', text: `Downloaded '${name}' successfully.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message || 'Failed to download PCAP file.' });
    } finally {
      setDownloadingKey(null);
    }
  };

  const handleDownloadSession = async (id, name) => {
    setDownloadingKey(`sess_${id}`);
    setMessage(null);
    try {
      await captureService.downloadSession(id, `${name}.pcap`);
      setMessage({ type: 'success', text: `Downloaded session capture '${name}' successfully.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message || 'Failed to download session PCAP.' });
    } finally {
      setDownloadingKey(null);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const totalPcapBytes = pcaps.reduce((acc, p) => acc + (p.file_size || 0), 0);
  const totalPackets = pcaps.reduce((acc, p) => acc + (p.packet_count || 0), 0) +
                       sessions.reduce((acc, s) => acc + (s.packet_count || 0), 0);

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-[#1f293d]">
        <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
          <History className="w-5 h-5 text-cyan-400" />
          Capture Session History & Long-Term Storage
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Audited log of raw packet capture files, retention lifecycle, and disk utilization
        </p>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' :
          'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertTriangle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* Storage Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-[#111827] border border-[#1f293d] p-4 rounded-xl">
          <p className="text-[11px] uppercase font-bold text-slate-400">Total Retained Volume</p>
          <p className="text-2xl font-mono font-bold text-cyan-400 mt-1">{formatBytes(totalPcapBytes)}</p>
          <p className="text-xs text-slate-500 mt-1">Raw PCAP storage pool</p>
        </div>
        <div className="bg-[#111827] border border-[#1f293d] p-4 rounded-xl">
          <p className="text-[11px] uppercase font-bold text-slate-400">Indexed Packet Footprint</p>
          <p className="text-2xl font-mono font-bold text-blue-400 mt-1">{totalPackets.toLocaleString()}</p>
          <p className="text-xs text-slate-500 mt-1">Metadata searchable records</p>
        </div>
        <div className="bg-[#111827] border border-[#1f293d] p-4 rounded-xl">
          <p className="text-[11px] uppercase font-bold text-slate-400">Retention Horizon</p>
          <p className="text-2xl font-mono font-bold text-purple-400 mt-1">30 Days</p>
          <p className="text-xs text-slate-500 mt-1">Auto-purge configured in Settings</p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-[#1f293d] gap-4">
        <button
          onClick={() => setTab('pcaps')}
          className={`pb-3 text-xs font-semibold flex items-center gap-2 border-b-2 transition ${
            tab === 'pcaps' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-white'
          }`}
        >
          <FileCode className="w-4 h-4" />
          Ingested PCAP Files ({pcaps.length})
        </button>
        <button
          onClick={() => setTab('live')}
          className={`pb-3 text-xs font-semibold flex items-center gap-2 border-b-2 transition ${
            tab === 'live' ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-white'
          }`}
        >
          <Radio className="w-4 h-4" />
          Live Capture Runs ({sessions.length})
        </button>
      </div>

      {/* Content Table */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        {loading ? (
          <LoadingSpinner label="Auditing Capture Archives..." />
        ) : tab === 'pcaps' ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">FILE ID</th>
                  <th className="py-2.5 px-3">FILENAME</th>
                  <th className="py-2.5 px-3">SIZE</th>
                  <th className="py-2.5 px-3">PACKET COUNT</th>
                  <th className="py-2.5 px-3">CHECKSUM</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">UPLOAD TIMESTAMP</th>
                  <th className="py-2.5 px-3 text-right">PCAP DOWNLOAD</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {pcaps.map((p) => (
                  <tr key={p.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">#{p.id}</td>
                    <td className="py-3 px-3 text-white font-sans">{p.original_name}</td>
                    <td className="py-3 px-3 text-slate-300">{formatBytes(p.file_size)}</td>
                    <td className="py-3 px-3 text-slate-200">{p.packet_count.toLocaleString()}</td>
                    <td className="py-3 px-3 text-slate-500 max-w-xs truncate">{p.file_hash.substring(0, 16)}...</td>
                    <td className="py-3 px-3"><StatusBadge status={p.status} /></td>
                    <td className="py-3 px-3 text-slate-400">{new Date(p.upload_time).toLocaleString()}</td>
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => handleDownloadPcap(p.id, p.original_name)}
                        disabled={downloadingKey === `pcap_${p.id}`}
                        className="px-2.5 py-1 rounded bg-[#161f30] hover:bg-cyan-600 hover:text-white border border-[#1f293d] text-cyan-400 text-[11px] transition inline-flex items-center gap-1 disabled:opacity-50"
                      >
                        {downloadingKey === `pcap_${p.id}` ? (
                          <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        <span>Download</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">SESSION ID</th>
                  <th className="py-2.5 px-3">NAME</th>
                  <th className="py-2.5 px-3">INTERFACE</th>
                  <th className="py-2.5 px-3">PACKETS</th>
                  <th className="py-2.5 px-3">BYTES</th>
                  <th className="py-2.5 px-3">DURATION</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">TIMESTAMP</th>
                  <th className="py-2.5 px-3 text-right">PCAP DOWNLOAD</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {sessions.map((s) => (
                  <tr key={s.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">{s.session_id}</td>
                    <td className="py-3 px-3 text-white font-sans">{s.name}</td>
                    <td className="py-3 px-3 text-slate-300">{s.interface}</td>
                    <td className="py-3 px-3 text-slate-200">{s.packet_count.toLocaleString()}</td>
                    <td className="py-3 px-3 text-slate-300">{formatBytes(s.byte_count)}</td>
                    <td className="py-3 px-3 text-slate-400">{Math.round(s.duration_seconds)}s</td>
                    <td className="py-3 px-3"><StatusBadge status={s.status} /></td>
                    <td className="py-3 px-3 text-slate-400">{new Date(s.start_time).toLocaleString()}</td>
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => handleDownloadSession(s.id, s.session_id)}
                        disabled={downloadingKey === `sess_${s.id}`}
                        className="px-2.5 py-1 rounded bg-[#161f30] hover:bg-cyan-600 hover:text-white border border-[#1f293d] text-cyan-400 text-[11px] transition inline-flex items-center gap-1 disabled:opacity-50"
                      >
                        {downloadingKey === `sess_${s.id}` ? (
                          <RefreshCw className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                        <span>Download</span>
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
