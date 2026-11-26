import React, { useState, useEffect } from 'react';
import { packetService, pcapService } from '../services/api';
import { PacketDetailDrawer } from '../components/PacketDetailDrawer';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  Cpu, Filter, ChevronLeft, ChevronRight, Search, Eye, ArrowRight, RefreshCw
} from 'lucide-react';

export const PacketExplorerPage = () => {
  const [packets, setPackets] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [loading, setLoading] = useState(true);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [pcapFiles, setPcapFiles] = useState([]);

  // Filters
  const [filters, setFilters] = useState({
    protocol: '',
    src_ip: '',
    dst_ip: '',
    src_port: '',
    dst_port: '',
    pcap_file_id: ''
  });

  const fetchPcaps = async () => {
    try {
      const resp = await pcapService.listFiles();
      setPcapFiles(resp.data);
    } catch (err) {
      console.error(err);
    }
  };

  const fetchPackets = async () => {
    setLoading(true);
    try {
      const params = {
        page,
        page_size: pageSize,
        protocol: filters.protocol || undefined,
        src_ip: filters.src_ip || undefined,
        dst_ip: filters.dst_ip || undefined,
        src_port: filters.src_port ? parseInt(filters.src_port) : undefined,
        dst_port: filters.dst_port ? parseInt(filters.dst_port) : undefined,
        pcap_file_id: filters.pcap_file_id ? parseInt(filters.pcap_file_id) : undefined,
      };
      const resp = await packetService.list(params);
      setPackets(resp.data.results || []);
      setTotal(resp.data.total || 0);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPcaps();
  }, []);

  useEffect(() => {
    fetchPackets();
  }, [page, pageSize]);

  const handleApplyFilter = (e) => {
    e.preventDefault();
    setPage(1);
    fetchPackets();
  };

  const handleResetFilter = () => {
    setFilters({
      protocol: '',
      src_ip: '',
      dst_ip: '',
      src_port: '',
      dst_port: '',
      pcap_file_id: ''
    });
    setPage(1);
    setTimeout(fetchPackets, 50);
  };

  const handleOpenDetail = async (pkt) => {
    setSelectedPacket(pkt);
    // Optionally fetch deep layers & hex dump
    if (pkt.pcap_file_id) {
      try {
        const detailResp = await packetService.getDetail(pkt.pcap_file_id, pkt.packet_id);
        setSelectedPacket(detailResp.data);
      } catch (e) {
        // Fallback to existing metadata
      }
    }
  };

  const totalPages = Math.ceil(total / pageSize) || 1;

  const getProtocolColor = (proto) => {
    const p = String(proto).toUpperCase();
    if (p === 'TCP') return 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';
    if (p === 'UDP') return 'bg-blue-500/10 text-blue-400 border-blue-500/30';
    if (p === 'DNS') return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
    if (p === 'HTTP' || p === 'HTTPS' || p === 'TLS') return 'bg-purple-500/10 text-purple-400 border-purple-500/30';
    if (p === 'ICMP') return 'bg-amber-500/10 text-amber-400 border-amber-500/30';
    return 'bg-slate-500/10 text-slate-400 border-slate-500/30';
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-cyan-400" />
            Packet Explorer & Deep Packet Inspection
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Full packet inspection, decoded OSI layers, and raw network byte dumps
          </p>
        </div>
        <button
          onClick={fetchPackets}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-xs transition"
        >
          <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Refresh</span>
        </button>
      </div>

      {/* Filter Bar */}
      <form onSubmit={handleApplyFilter} className="bg-[#111827] border border-[#1f293d] rounded-xl p-4 space-y-3">
        <div className="flex items-center gap-2 text-xs font-bold text-slate-300 uppercase tracking-wider">
          <Filter className="w-4 h-4 text-cyan-400" />
          <span>Packet Filters</span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Protocol</label>
            <select
              value={filters.protocol}
              onChange={(e) => setFilters({ ...filters, protocol: e.target.value })}
              className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500"
            >
              <option value="">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="DNS">DNS</option>
              <option value="HTTP">HTTP</option>
              <option value="TLS">TLS</option>
              <option value="ICMP">ICMP</option>
            </select>
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Source IP</label>
            <input
              type="text"
              placeholder="e.g. 192.168.1.10"
              value={filters.src_ip}
              onChange={(e) => setFilters({ ...filters, src_ip: e.target.value })}
              className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Dest IP</label>
            <input
              type="text"
              placeholder="e.g. 8.8.8.8"
              value={filters.dst_ip}
              onChange={(e) => setFilters({ ...filters, dst_ip: e.target.value })}
              className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Dest Port</label>
            <input
              type="number"
              placeholder="e.g. 443"
              value={filters.dst_port}
              onChange={(e) => setFilters({ ...filters, dst_port: e.target.value })}
              className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <div>
            <label className="block text-[11px] text-slate-400 mb-1">Capture Archive</label>
            <select
              value={filters.pcap_file_id}
              onChange={(e) => setFilters({ ...filters, pcap_file_id: e.target.value })}
              className="w-full bg-[#161f30] border border-[#1f293d] rounded-lg px-2.5 py-1.5 text-xs text-white focus:outline-none focus:border-cyan-500"
            >
              <option value="">All PCAP Files</option>
              {pcapFiles.map((f) => (
                <option key={f.id} value={f.id}>#{f.id} - {f.original_name}</option>
              ))}
            </select>
          </div>
          <div className="flex items-end gap-2">
            <button
              type="submit"
              className="flex-1 py-1.5 bg-cyan-600 hover:bg-cyan-500 text-white rounded-lg text-xs font-semibold transition"
            >
              Filter
            </button>
            <button
              type="button"
              onClick={handleResetFilter}
              className="py-1.5 px-3 bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 rounded-lg text-xs transition"
            >
              Reset
            </button>
          </div>
        </div>
      </form>

      {/* Packet Table */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1f293d] flex items-center justify-between text-xs text-slate-400">
          <span>Showing {packets.length} of {total.toLocaleString()} captured packets</span>
          <div className="flex items-center gap-2">
            <span>Per Page:</span>
            <select
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}
              className="bg-[#161f30] border border-[#1f293d] rounded px-2 py-0.5 text-white"
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
            </select>
          </div>
        </div>

        {loading ? (
          <LoadingSpinner label="Extracting Indexed Packets..." />
        ) : packets.length === 0 ? (
          <EmptyState
            title="No packets found"
            description="Try adjusting your protocol or IP filters, or upload a PCAP file."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">#</th>
                  <th className="py-2.5 px-3">TIME</th>
                  <th className="py-2.5 px-3">SOURCE</th>
                  <th className="py-2.5 px-3">DESTINATION</th>
                  <th className="py-2.5 px-3">PROTOCOL</th>
                  <th className="py-2.5 px-3">LEN</th>
                  <th className="py-2.5 px-3">FLAGS</th>
                  <th className="py-2.5 px-3">SUMMARY / INFO</th>
                  <th className="py-2.5 px-3 text-right">INSPECT</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {packets.map((pkt) => (
                  <tr
                    key={`${pkt.pcap_file_id}_${pkt.packet_id}`}
                    onClick={() => handleOpenDetail(pkt)}
                    className="hover:bg-cyan-500/5 cursor-pointer transition group"
                  >
                    <td className="py-2.5 px-3 text-slate-400 font-bold">{pkt.packet_id}</td>
                    <td className="py-2.5 px-3 text-slate-500">{pkt.datetime_iso?.substring(11, 19)}</td>
                    <td className="py-2.5 px-3 text-cyan-300">
                      {pkt.src_ip || 'N/A'}{pkt.src_port ? `:${pkt.src_port}` : ''}
                    </td>
                    <td className="py-2.5 px-3 text-blue-300">
                      {pkt.dst_ip || 'N/A'}{pkt.dst_port ? `:${pkt.dst_port}` : ''}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${getProtocolColor(pkt.protocol)}`}>
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{pkt.packet_length} B</td>
                    <td className="py-2.5 px-3 text-amber-400">{pkt.tcp_flags || '-'}</td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-md truncate">{pkt.info || '-'}</td>
                    <td className="py-2.5 px-3 text-right">
                      <span className="p-1 rounded text-slate-400 group-hover:text-cyan-400">
                        <Eye className="w-4 h-4 inline" />
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Bar */}
        <div className="px-5 py-3 border-t border-[#1f293d] flex items-center justify-between text-xs text-slate-400">
          <span>Page {page} of {totalPages}</span>
          <div className="flex gap-2">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
              className="p-1.5 rounded bg-[#161f30] hover:bg-[#1f293d] disabled:opacity-40 border border-[#1f293d] text-white"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              disabled={page >= totalPages}
              className="p-1.5 rounded bg-[#161f30] hover:bg-[#1f293d] disabled:opacity-40 border border-[#1f293d] text-white"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Packet Inspection Slide-over Drawer */}
      {selectedPacket && (
        <PacketDetailDrawer
          packet={selectedPacket}
          onClose={() => setSelectedPacket(null)}
        />
      )}
    </div>
  );
};
