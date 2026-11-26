import React, { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { searchService, pcapService } from '../services/api';
import { PacketDetailDrawer } from '../components/PacketDetailDrawer';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  Search,
  Filter,
  History,
  Terminal,
  HelpCircle,
  Eye,
  ChevronLeft,
  ChevronRight,
  Database,
  Sparkles,
  Download
} from 'lucide-react';

export const AdvancedSearchPage = () => {
  const [searchParams] = useSearchParams();
  const [query, setQuery] = useState(searchParams.get('q') || '');
  const [results, setResults] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  const [searchHistory, setSearchHistory] = useState([]);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [showSyntaxGuide, setShowSyntaxGuide] = useState(false);
  const [searchDuration, setSearchDuration] = useState(0);

  // Structured filters
  const [structured, setStructured] = useState({
    protocol: '',
    source_ip: '',
    destination_ip: '',
    source_port: '',
    destination_port: '',
    min_length: '',
    max_length: '',
    tcp_flag: '',
    dns_query: ''
  });
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);

  const fetchHistory = async () => {
    try {
      const resp = await searchService.getHistory();
      setSearchHistory(resp.data);
    } catch (e) {}
  };

  const executeSearch = async (targetPage = 1, currentQuery = query) => {
    setLoading(true);
    const startTime = performance.now();
    try {
      const payload = {
        query: currentQuery || undefined,
        protocol: structured.protocol || undefined,
        source_ip: structured.source_ip || undefined,
        destination_ip: structured.destination_ip || undefined,
        source_port: structured.source_port ? parseInt(structured.source_port) : undefined,
        destination_port: structured.destination_port ? parseInt(structured.destination_port) : undefined,
        min_length: structured.min_length ? parseInt(structured.min_length) : undefined,
        max_length: structured.max_length ? parseInt(structured.max_length) : undefined,
        tcp_flag: structured.tcp_flag || undefined,
        dns_query: structured.dns_query || undefined,
        page: targetPage,
        page_size: pageSize
      };
      const resp = await searchService.searchPackets(payload);
      setResults(resp.data.results || []);
      setTotal(resp.data.total || 0);
      setPage(targetPage);
      fetchHistory();
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
      setSearchDuration(Math.round(performance.now() - startTime));
    }
  };

  useEffect(() => {
    fetchHistory();
    executeSearch(1, query);
  }, []);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    executeSearch(1, query);
  };

  const handleQuickQuery = (sample) => {
    setQuery(sample);
    executeSearch(1, sample);
  };

  const totalPages = Math.ceil(total / pageSize) || 1;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <Database className="w-5 h-5 text-cyan-400" />
            OpenSearch High-Speed Traffic Indexing & Query Engine
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            High-velocity DSL queries across parsed packet metadata, TCP flags, DNS queries, and flow identifiers
          </p>
        </div>
        <button
          onClick={() => setShowSyntaxGuide(!showSyntaxGuide)}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-cyan-400 text-xs transition"
        >
          <HelpCircle className="w-3.5 h-3.5" />
          <span>Query Syntax Guide</span>
        </button>
      </div>

      {/* Syntax Guide Dropdown Panel */}
      {showSyntaxGuide && (
        <div className="bg-[#111827] border border-cyan-500/30 rounded-xl p-5 shadow-2xl space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
              <Terminal className="w-4 h-4" /> OpenSearch Query Syntax Reference
            </h3>
            <button onClick={() => setShowSyntaxGuide(false)} className="text-xs text-slate-400 hover:text-white">Close</button>
          </div>
          <p className="text-xs text-slate-300">
            You can enter full Apache Lucene / OpenSearch query string syntax. Examples:
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono">
            <div className="p-2.5 bg-[#0d131f] rounded border border-[#1f293d]">
              <span className="text-slate-400 block text-[10px]">Filter by Source IP</span>
              <button onClick={() => handleQuickQuery('source_ip:192.168.1.10')} className="text-cyan-400 hover:underline">
                source_ip:192.168.1.10
              </button>
            </div>
            <div className="p-2.5 bg-[#0d131f] rounded border border-[#1f293d]">
              <span className="text-slate-400 block text-[10px]">Filter by Target Service Port</span>
              <button onClick={() => handleQuickQuery('destination_port:443')} className="text-cyan-400 hover:underline">
                destination_port:443
              </button>
            </div>
            <div className="p-2.5 bg-[#0d131f] rounded border border-[#1f293d]">
              <span className="text-slate-400 block text-[10px]">Filter Protocol with Port</span>
              <button onClick={() => handleQuickQuery('protocol:DNS AND destination_port:53')} className="text-cyan-400 hover:underline">
                protocol:DNS AND destination_port:53
              </button>
            </div>
            <div className="p-2.5 bg-[#0d131f] rounded border border-[#1f293d]">
              <span className="text-slate-400 block text-[10px]">Oversized Packet Length</span>
              <button onClick={() => handleQuickQuery('packet_length:greater_than_1000')} className="text-cyan-400 hover:underline">
                packet_length:greater_than_1000
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Search Bar & Quick Buttons */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-2xl p-5 space-y-4">
        <form onSubmit={handleSearchSubmit} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="w-5 h-5 text-cyan-400 absolute left-4 top-3.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. source_ip:192.168.1.50 AND protocol:TCP OR destination_port:443"
              className="w-full bg-[#0d131f] border border-[#1f293d] rounded-xl pl-12 pr-4 py-3 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono transition glow-cyan"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="px-6 py-3 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold text-sm rounded-xl transition shadow-lg shadow-cyan-600/25 flex items-center gap-2 disabled:opacity-50"
          >
            <Search className="w-4 h-4" />
            Execute Query
          </button>
          <button
            type="button"
            onClick={() => setShowAdvancedFilters(!showAdvancedFilters)}
            className={`px-4 py-3 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
              showAdvancedFilters ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-300' : 'bg-[#161f30] border-[#1f293d] text-slate-300 hover:bg-[#1f293d]'
            }`}
          >
            <Filter className="w-4 h-4" />
            Filters
          </button>
        </form>

        {/* Collapsible Structured Filter Panel */}
        {showAdvancedFilters && (
          <div className="pt-3 border-t border-[#1f293d] grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Protocol</label>
              <input
                type="text"
                placeholder="TCP, UDP, DNS"
                value={structured.protocol}
                onChange={(e) => setStructured({ ...structured, protocol: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Source IP</label>
              <input
                type="text"
                placeholder="192.168.1.10"
                value={structured.source_ip}
                onChange={(e) => setStructured({ ...structured, source_ip: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Target Port</label>
              <input
                type="number"
                placeholder="443"
                value={structured.destination_port}
                onChange={(e) => setStructured({ ...structured, destination_port: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">TCP Flags</label>
              <input
                type="text"
                placeholder="SYN, ACK, RST"
                value={structured.tcp_flag}
                onChange={(e) => setStructured({ ...structured, tcp_flag: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Min Length (Bytes)</label>
              <input
                type="number"
                placeholder="100"
                value={structured.min_length}
                onChange={(e) => setStructured({ ...structured, min_length: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">DNS Query Name</label>
              <input
                type="text"
                placeholder="example.com"
                value={structured.dns_query}
                onChange={(e) => setStructured({ ...structured, dns_query: e.target.value })}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded p-2 text-white font-mono"
              />
            </div>
          </div>
        )}

        {/* Search History Chips */}
        {searchHistory.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap pt-2 border-t border-[#1f293d]/60 text-xs">
            <span className="text-slate-500 font-mono flex items-center gap-1">
              <History className="w-3.5 h-3.5 text-cyan-400" /> Recent:
            </span>
            {searchHistory.slice(0, 5).map((h) => (
              <button
                key={h.id}
                onClick={() => handleQuickQuery(h.query)}
                className="px-2.5 py-1 rounded-full bg-[#161f30] hover:bg-cyan-500/10 hover:border-cyan-500/40 border border-[#1f293d] text-slate-300 font-mono text-[11px] transition"
              >
                {h.query} ({h.result_count})
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Results Section */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-[#1f293d] flex items-center justify-between text-xs text-slate-400">
          <div className="flex items-center gap-2">
            <span>Query Results:</span>
            <strong className="text-cyan-400 font-mono">{total.toLocaleString()} hits</strong>
            <span className="text-slate-500">({searchDuration} ms)</span>
          </div>
          <div className="flex items-center gap-2">
            <span>Page Size:</span>
            <select
              value={pageSize}
              onChange={(e) => { setPageSize(Number(e.target.value)); executeSearch(1); }}
              className="bg-[#161f30] border border-[#1f293d] rounded px-2 py-0.5 text-white"
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
            </select>
          </div>
        </div>

        {loading ? (
          <LoadingSpinner label="Searching OpenSearch Indices..." />
        ) : results.length === 0 ? (
          <EmptyState
            title="No matching packet records"
            description="No network traffic satisfied your query criteria. Try adjusting field syntax or removing filters."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="bg-[#161f30]/60 border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">PKT #</th>
                  <th className="py-2.5 px-3">TIMESTAMP</th>
                  <th className="py-2.5 px-3">SOURCE IP:PORT</th>
                  <th className="py-2.5 px-3">DESTINATION IP:PORT</th>
                  <th className="py-2.5 px-3">PROTO</th>
                  <th className="py-2.5 px-3">LEN</th>
                  <th className="py-2.5 px-3">FLAGS</th>
                  <th className="py-2.5 px-3">METADATA / DETAILS</th>
                  <th className="py-2.5 px-3 text-right">OFFSET</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {results.map((r) => (
                  <tr
                    key={`${r.pcap_file_id}_${r.packet_id}`}
                    onClick={() => setSelectedPacket(r)}
                    className="hover:bg-cyan-500/5 cursor-pointer transition group"
                  >
                    <td className="py-2.5 px-3 text-cyan-400 font-bold">#{r.packet_id}</td>
                    <td className="py-2.5 px-3 text-slate-500">{r.datetime_iso?.substring(11, 19)}</td>
                    <td className="py-2.5 px-3 text-slate-200">
                      {r.src_ip || 'N/A'}{r.src_port ? `:${r.src_port}` : ''}
                    </td>
                    <td className="py-2.5 px-3 text-blue-300">
                      {r.dst_ip || 'N/A'}{r.dst_port ? `:${r.dst_port}` : ''}
                    </td>
                    <td className="py-2.5 px-3">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                        {r.protocol}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">{r.packet_length} B</td>
                    <td className="py-2.5 px-3 text-amber-400">{r.tcp_flags || '-'}</td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-sm truncate">{r.info || r.dns_query || '-'}</td>
                    <td className="py-2.5 px-3 text-right text-slate-500 group-hover:text-cyan-400">
                      <Eye className="w-4 h-4 inline" />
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
              onClick={() => executeSearch(Math.max(1, page - 1))}
              disabled={page <= 1}
              className="p-1.5 rounded bg-[#161f30] hover:bg-[#1f293d] disabled:opacity-40 border border-[#1f293d] text-white"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <button
              onClick={() => executeSearch(Math.min(totalPages, page + 1))}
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
