import React from 'react';
import { X, Layers, Cpu, Hash, Clock, ArrowRight, ShieldCheck } from 'lucide-react';

export const PacketDetailDrawer = ({ packet, onClose }) => {
  if (!packet) return null;

  return (
    <div className="fixed inset-y-0 right-0 z-50 w-full max-w-2xl bg-[#0d131f] border-l border-[#1f293d] shadow-2xl flex flex-col transform transition-transform duration-300 ease-in-out">
      {/* Header */}
      <div className="flex items-center justify-between px-6 py-4 border-b border-[#1f293d] bg-[#111827]">
        <div className="flex items-center space-x-3">
          <div className="p-2 bg-cyan-500/10 text-cyan-400 rounded-lg border border-cyan-500/20">
            <Cpu className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              Packet #{packet.packet_id}
              <span className="px-2 py-0.5 text-xs font-mono font-semibold bg-cyan-500/20 text-cyan-300 rounded border border-cyan-500/30">
                {packet.protocol}
              </span>
            </h2>
            <p className="text-xs text-slate-400 font-mono">Capture Time: {packet.datetime_iso}</p>
          </div>
        </div>
        <button
          onClick={onClose}
          className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      {/* Content */}
      <div className="flex-1 overflow-y-auto p-6 space-y-6">
        {/* Network 5-Tuple Overview */}
        <div className="bg-[#161f30] border border-[#1f293d] rounded-xl p-4">
          <div className="flex items-center justify-between">
            <div className="space-y-1">
              <span className="text-[10px] uppercase font-bold tracking-wider text-slate-400">Source</span>
              <p className="text-sm font-mono font-semibold text-cyan-400">{packet.src_ip || 'N/A'}</p>
              <p className="text-xs font-mono text-slate-400">Port: {packet.src_port || 'N/A'}</p>
              {packet.src_mac && <p className="text-[11px] font-mono text-slate-500">MAC: {packet.src_mac}</p>}
            </div>
            <div className="flex flex-col items-center px-4">
              <ArrowRight className="w-5 h-5 text-slate-500 my-1" />
              <span className="text-xs font-mono font-bold text-slate-300">{packet.packet_length} Bytes</span>
            </div>
            <div className="space-y-1 text-right">
              <span className="text-[10px] uppercase font-bold tracking-wider text-slate-400">Destination</span>
              <p className="text-sm font-mono font-semibold text-blue-400">{packet.dst_ip || 'N/A'}</p>
              <p className="text-xs font-mono text-slate-400">Port: {packet.dst_port || 'N/A'}</p>
              {packet.dst_mac && <p className="text-[11px] font-mono text-slate-500">MAC: {packet.dst_mac}</p>}
            </div>
          </div>
        </div>

        {/* Detailed Metadata Grid */}
        <div className="grid grid-cols-2 gap-3 text-xs font-mono">
          <div className="bg-[#111827] border border-[#1f293d] p-3 rounded-lg">
            <span className="text-slate-400 block text-[10px] uppercase">IP Version / TTL</span>
            <span className="font-semibold text-white">IPv{packet.ip_version || 4} | TTL: {packet.ttl || 'N/A'}</span>
          </div>
          <div className="bg-[#111827] border border-[#1f293d] p-3 rounded-lg">
            <span className="text-slate-400 block text-[10px] uppercase">TCP Flags</span>
            <span className="font-semibold text-amber-400">{packet.tcp_flags || 'N/A'}</span>
          </div>
          <div className="bg-[#111827] border border-[#1f293d] p-3 rounded-lg">
            <span className="text-slate-400 block text-[10px] uppercase">TCP Sequence / ACK</span>
            <span className="font-semibold text-slate-200">Seq={packet.tcp_seq ?? 'N/A'} Ack={packet.tcp_ack ?? 'N/A'}</span>
          </div>
          <div className="bg-[#111827] border border-[#1f293d] p-3 rounded-lg">
            <span className="text-slate-400 block text-[10px] uppercase">PCAP Reference</span>
            <span className="font-semibold text-slate-300">File ID #{packet.pcap_file_id || 'Live'}</span>
          </div>
        </div>

        {/* Protocol Specific Layer Data */}
        {(packet.dns_query || packet.http_method || packet.tls_sni) && (
          <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-4 space-y-2">
            <h4 className="text-xs uppercase font-bold text-cyan-400 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" /> Application Layer Metadata
            </h4>
            {packet.dns_query && (
              <div className="text-xs font-mono bg-[#0a0e17] p-2.5 rounded border border-[#1f293d]">
                <span className="text-slate-400">DNS Query: </span>
                <span className="text-emerald-400 font-semibold">{packet.dns_query}</span>
                {packet.dns_qtype && <span className="text-slate-500 ml-2">Type: {packet.dns_qtype}</span>}
              </div>
            )}
            {packet.http_method && (
              <div className="text-xs font-mono bg-[#0a0e17] p-2.5 rounded border border-[#1f293d]">
                <span className="text-slate-400">HTTP Request: </span>
                <span className="text-amber-400 font-bold">{packet.http_method}</span>{' '}
                <span className="text-slate-200">{packet.http_host}{packet.http_path}</span>
              </div>
            )}
            {packet.tls_sni && (
              <div className="text-xs font-mono bg-[#0a0e17] p-2.5 rounded border border-[#1f293d]">
                <span className="text-slate-400">TLS Handshake SNI: </span>
                <span className="text-cyan-300 font-semibold">{packet.tls_sni}</span>
              </div>
            )}
          </div>
        )}

        {/* Protocol Layers Decoded */}
        {packet.layers && packet.layers.length > 0 && (
          <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-4">
            <h4 className="text-xs uppercase font-bold text-slate-300 flex items-center gap-1.5 mb-2">
              <Layers className="w-4 h-4 text-cyan-400" /> Decoded Packet Layers
            </h4>
            <div className="flex flex-wrap gap-2">
              {packet.layers.map((layer, idx) => (
                <span key={idx} className="px-2.5 py-1 text-xs font-mono font-medium bg-[#161f30] text-slate-300 rounded border border-slate-700">
                  {idx + 1}. {layer}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Raw Hex & ASCII Dump */}
        <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-4">
          <div className="flex items-center justify-between mb-2">
            <h4 className="text-xs uppercase font-bold text-slate-300 flex items-center gap-1.5">
              <Hash className="w-4 h-4 text-cyan-400" /> Raw Packet Hex Dump
            </h4>
            <span className="text-[10px] font-mono text-slate-400">Network Byte Order</span>
          </div>
          <div className="bg-[#080c14] border border-[#1f293d] rounded p-3 font-mono text-xs text-cyan-300/90 leading-relaxed overflow-x-auto whitespace-pre-wrap break-all select-all">
            {packet.payload_hex_preview || 'Raw hex preview available upon packet extraction.'}
          </div>
        </div>
      </div>
    </div>
  );
};
