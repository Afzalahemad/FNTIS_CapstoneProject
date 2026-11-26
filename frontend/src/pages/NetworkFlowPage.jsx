import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { flowService } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  GitFork, Filter, Search, ArrowRight, ExternalLink, RefreshCw, BarChart2
} from 'lucide-react';

export const NetworkFlowPage = () => {
  const navigate = useNavigate();
  const [flows, setFlows] = useState([]);
  const [loading, setLoading] = useState(true);
  const [protocol, setProtocol] = useState('');
  const [srcIp, setSrcIp] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [port, setPort] = useState('');

  const fetchFlows = async () => {
    setLoading(true);
    try {
      const params = {
        protocol: protocol || undefined,
        src_ip: srcIp || undefined,
        dst_ip: dstIp || undefined,
        port: port ? parseInt(port) : undefined,
        limit: 100
      };
      const resp = await flowService.list(params);
      setFlows(resp.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFlows();
  }, []);

  const handleFilter = (e) => {
    e.preventDefault();
    fetchFlows();
  };

  const handleInvestigateFlow = (flow) => {
    // Navigate to Search with flow's endpoints
    navigate(`/search?q=source_ip:${flow.src_ip} AND destination_ip:${flow.dst_ip}`);
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <GitFork className="w-5 h-5 text-cyan-400" />
            Network Flow Analysis & Conversation Tracking
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Bidirectional 5-tuple session aggregation, throughput velocity, and flags profiling
          </p>
        </div>
        <button
          onClick={fetchFlows}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-xs transition"
        >
          <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filter Form */}
      <form onSubmit={handleFilter} className="bg-[#111827] border border-[#1f293d] rounded-xl p-4 grid grid-cols-1 sm:grid-cols-5 gap-3">
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Protocol</label>
          <input
            type="text"
            placeholder="e.g. TCP, UDP"
            value={protocol}
            onChange={(e) => setProtocol(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Source IP</label>
          <input
            type="text"
            placeholder="e.g. 192.168.1.10"
            value={srcIp}
            onChange={(e) => setSrcIp(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Dest IP</label>
          <input
            type="text"
            placeholder="e.g. 8.8.8.8"
            value={dstIp}
            onChange={(e) => setDstIp(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-400 mb-1">Port</label>
          <input
            type="number"
            placeholder="e.g. 443"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
        <div className="flex items-end">
          <button
            type="submit"
            className="w-full py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold transition"
          >
            Apply Flow Filter
          </button>
        </div>
      </form>

      {/* Flow Table */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1f293d] flex items-center justify-between text-xs text-slate-400">
          <span>Active Flow Sessions ({flows.length})</span>
          <span className="text-[11px] font-mono text-cyan-400">Aggregated by canonical 5-tuple</span>
        </div>

        {loading ? (
          <LoadingSpinner label="Calculating Network Conversations & Rates..." />
        ) : flows.length === 0 ? (
          <EmptyState
            title="No network flows tracked"
            description="Flows are generated automatically when packet captures are ingested or live captures run."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">SOURCE ENDPOINT</th>
                  <th className="py-2.5 px-3">DESTINATION ENDPOINT</th>
                  <th className="py-2.5 px-3">PROTO</th>
                  <th className="py-2.5 px-3">PACKETS</th>
                  <th className="py-2.5 px-3">BYTES</th>
                  <th className="py-2.5 px-3">DURATION</th>
                  <th className="py-2.5 px-3">THROUGHPUT</th>
                  <th className="py-2.5 px-3">TCP FLAGS</th>
                  <th className="py-2.5 px-3 text-right">QUERY</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {flows.map((fl) => (
                  <tr key={fl.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">
                      {fl.src_ip}:{fl.src_port || 0}
                    </td>
                    <td className="py-3 px-3 text-blue-400 font-bold">
                      {fl.dst_ip}:{fl.dst_port || 0}
                    </td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 border border-slate-700 text-slate-300">
                        {fl.protocol}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-white font-semibold">{fl.packet_count.toLocaleString()}</td>
                    <td className="py-3 px-3 text-slate-300">{formatBytes(fl.byte_count)}</td>
                    <td className="py-3 px-3 text-slate-400">{fl.duration_sec}s</td>
                    <td className="py-3 px-3 text-emerald-400">{fl.packets_per_sec} pkts/s</td>
                    <td className="py-3 px-3 text-amber-400">{fl.tcp_flags_summary || '-'}</td>
                    <td className="py-3 px-3 text-right">
                      <button
                        onClick={() => handleInvestigateFlow(fl)}
                        title="Query all packets in this conversation"
                        className="px-2.5 py-1 rounded bg-[#161f30] hover:bg-cyan-600 hover:text-white border border-[#1f293d] text-slate-400 text-[11px] transition inline-flex items-center gap-1"
                      >
                        <span>Packets</span>
                        <ArrowRight className="w-3 h-3" />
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
