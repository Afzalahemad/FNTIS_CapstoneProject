import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  analyticsService, alertService
} from '../services/api';
import { MetricCard } from '../components/MetricCard';
import { SeverityBadge } from '../components/SeverityBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  Activity,
  Cpu,
  GitFork,
  ShieldAlert,
  ArrowUpRight,
  RefreshCw,
  HardDrive,
  ExternalLink,
  UploadCloud,
  Network,
  Layers,
  Radio
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar
} from 'recharts';

const COLORS = ['#06b6d4', '#3b82f6', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#64748b'];

export const DashboardPage = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [overview, setOverview] = useState({
    total_packets: 0,
    total_bytes: 0,
    total_flows: 0,
    total_captures: 0,
    active_captures: 0,
    total_pcaps: 0,
    total_alerts: 0,
    critical_alerts: 0,
    high_alerts: 0
  });
  const [protocols, setProtocols] = useState([]);
  const [tcpVsUdp, setTcpVsUdp] = useState([]);
  const [ipVersions, setIpVersions] = useState([]);
  const [topIps, setTopIps] = useState({ top_sources: [], top_destinations: [], top_destination_ports: [] });
  const [timeline, setTimeline] = useState([]);
  const [sizeDistribution, setSizeDistribution] = useState([]);
  const [recentAlerts, setRecentAlerts] = useState([]);

  const fetchDashboardData = async () => {
    try {
      const [ovRes, protoRes, topRes, timeRes, sizeRes, alertRes] = await Promise.all([
        analyticsService.getOverview(),
        analyticsService.getProtocols(),
        analyticsService.getTopIps(),
        analyticsService.getTrafficTimeline(),
        analyticsService.getSizeDistribution(),
        alertService.list({ limit: 6 })
      ]);
      setOverview(ovRes.data);
      setProtocols(protoRes.data.protocols || []);
      setTcpVsUdp(protoRes.data.tcp_vs_udp || []);
      setIpVersions(protoRes.data.ip_versions || []);
      setTopIps(topRes.data);
      setTimeline(timeRes.data.timeline || []);
      setSizeDistribution(sizeRes.data || []);
      setRecentAlerts(alertRes.data);
    } catch (err) {
      console.error('Error loading dashboard analytics:', err);
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const interval = setInterval(fetchDashboardData, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleManualRefresh = () => {
    setRefreshing(true);
    fetchDashboardData();
  };

  if (loading) {
    return <LoadingSpinner label="Compiling SOC Traffic Intelligence..." />;
  }

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Header bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-2 border-b border-[#1f293d]">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <Activity className="w-5 h-5 text-cyan-400" />
            Security Analytics & Traffic Overview
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time full-capture metadata telemetry and heuristic anomaly monitoring
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={handleManualRefresh}
            disabled={refreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-xs transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => navigate('/upload')}
            className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs transition shadow-lg shadow-cyan-600/20"
          >
            <UploadCloud className="w-4 h-4" />
            <span>Ingest PCAP</span>
          </button>
        </div>
      </div>

      {/* KPI Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Indexed Packets"
          value={overview.total_packets.toLocaleString()}
          subtitle="Parsed and metadata indexed"
          icon={Cpu}
          color="cyan"
          badge={{ label: 'PCAP Files', value: overview.total_pcaps }}
        />
        <MetricCard
          title="Captured Volume"
          value={formatBytes(overview.total_bytes)}
          subtitle="Raw packet payload retained"
          icon={HardDrive}
          color="blue"
          badge={{
            label: 'Live Sessions',
            value: overview.active_captures > 0 ? `${overview.active_captures} Active` : `${overview.total_captures} Total`,
            color: overview.active_captures > 0 ? 'text-emerald-400' : 'text-slate-400'
          }}
        />
        <MetricCard
          title="Tracked Network Flows"
          value={overview.total_flows.toLocaleString()}
          subtitle="Bidirectional 5-tuple sessions"
          icon={GitFork}
          color="purple"
          badge={{ label: 'Protocols', value: protocols.length }}
        />
        <MetricCard
          title="Threat Indicators"
          value={overview.total_alerts}
          subtitle={`${overview.critical_alerts} Critical | ${overview.high_alerts} High`}
          icon={ShieldAlert}
          color={overview.critical_alerts > 0 ? 'red' : 'amber'}
          badge={{
            label: 'Action Required',
            value: overview.critical_alerts > 0 ? 'URGENT' : 'MONITORING',
            color: overview.critical_alerts > 0 ? 'text-red-400' : 'text-amber-400'
          }}
        />
      </div>

      {/* Empty State Prompt if zero traffic */}
      {overview.total_packets === 0 && (
        <EmptyState
          title="No Network Traffic Captured Yet"
          description="Begin by launching a Live Capture session or uploading a PCAP capture file."
          action={
            <div className="flex gap-3">
              <button
                onClick={() => navigate('/upload')}
                className="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold rounded-lg transition"
              >
                Upload PCAP File
              </button>
              <button
                onClick={() => navigate('/capture')}
                className="px-4 py-2 bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-white text-xs font-semibold rounded-lg transition"
              >
                Start Live Capture
              </button>
            </div>
          }
        />
      )}

      {/* Charts Grid */}
      {overview.total_packets > 0 && (
        <>
          {/* Row 1: Traffic Timeline & Protocol Composition */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Traffic Timeline Chart (2 Cols) */}
            <div className="lg:col-span-2 bg-[#111827] border border-[#1f293d] rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-bold text-white uppercase tracking-wider">Traffic Telemetry Timeline</h3>
                  <p className="text-xs text-slate-400">Packet throughput and security anomalies over time</p>
                </div>
                <span className="text-xs font-mono text-cyan-400 px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/20 flex items-center gap-1.5">
                  <Radio className="w-3 h-3 text-cyan-400 animate-pulse" />
                  Live Stream
                </span>
              </div>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timeline}>
                    <defs>
                      <linearGradient id="colorPkts" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.4} />
                        <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
                      </linearGradient>
                    </defs>
                    <XAxis dataKey="timestamp" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                      itemStyle={{ color: '#06b6d4' }}
                    />
                    <Area type="monotone" dataKey="packets" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#colorPkts)" name="Packets" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Protocol Distribution Donut (1 Col) */}
            <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 flex flex-col">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-1">Protocol Composition</h3>
              <p className="text-xs text-slate-400 mb-4">Traffic ratio categorized by layer</p>
              <div className="flex-1 h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={protocols}
                      cx="50%"
                      cy="50%"
                      innerRadius={50}
                      outerRadius={75}
                      paddingAngle={4}
                      dataKey="value"
                    >
                      {protocols.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              {/* Legend List */}
              <div className="grid grid-cols-2 gap-2 text-xs pt-2 border-t border-[#1f293d]">
                {protocols.slice(0, 4).map((p, idx) => (
                  <div key={p.name} className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: COLORS[idx % COLORS.length] }} />
                    <span className="text-slate-300 font-mono text-[11px] truncate">{p.name}: {p.percentage}%</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Row 2: Packet Size Distribution & Protocol Ratios */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Packet Size Distribution Histogram (2 Cols) */}
            <div className="lg:col-span-2 bg-[#111827] border border-[#1f293d] rounded-xl p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h3 className="text-sm font-bold text-white uppercase tracking-wider">Packet Size Distribution</h3>
                  <p className="text-xs text-slate-400">Payload length categorization across captured packets</p>
                </div>
                <span className="text-xs font-mono text-slate-400">Byte Range Histogram</span>
              </div>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={sizeDistribution}>
                    <XAxis dataKey="name" stroke="#64748b" fontSize={11} />
                    <YAxis stroke="#64748b" fontSize={11} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                    />
                    <Bar dataKey="value" fill="#8b5cf6" radius={[4, 4, 0, 0]} name="Packets" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Protocol & IP Version Ratios (1 Col) */}
            <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 flex flex-col justify-between">
              <div>
                <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-1">Traffic Ratios</h3>
                <p className="text-xs text-slate-400 mb-4">Transport and network layer comparisons</p>

                {/* TCP vs UDP */}
                <div className="mb-5 bg-[#0d131f] border border-[#1f293d] rounded-lg p-3.5">
                  <div className="flex justify-between items-center text-xs mb-2">
                    <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                      <Network className="w-3.5 h-3.5 text-cyan-400" />
                      TCP vs. UDP
                    </span>
                    <span className="text-cyan-400 font-mono text-[11px]">
                      {tcpVsUdp[0]?.percentage || 0}% / {tcpVsUdp[1]?.percentage || 0}%
                    </span>
                  </div>
                  <div className="w-full bg-[#161f30] rounded-full h-2.5 overflow-hidden flex">
                    <div
                      className="bg-cyan-500 h-2.5 transition-all"
                      style={{ width: `${tcpVsUdp[0]?.percentage || 50}%` }}
                      title={`TCP: ${tcpVsUdp[0]?.value || 0} pkts`}
                    />
                    <div
                      className="bg-blue-500 h-2.5 transition-all"
                      style={{ width: `${tcpVsUdp[1]?.percentage || 50}%` }}
                      title={`UDP: ${tcpVsUdp[1]?.value || 0} pkts`}
                    />
                  </div>
                  <div className="flex justify-between text-[10px] text-slate-400 font-mono mt-1.5">
                    <span>TCP: {(tcpVsUdp[0]?.value || 0).toLocaleString()}</span>
                    <span>UDP: {(tcpVsUdp[1]?.value || 0).toLocaleString()}</span>
                  </div>
                </div>

                {/* IPv4 vs IPv6 */}
                <div className="bg-[#0d131f] border border-[#1f293d] rounded-lg p-3.5">
                  <div className="flex justify-between items-center text-xs mb-2">
                    <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                      <Layers className="w-3.5 h-3.5 text-purple-400" />
                      IPv4 vs. IPv6
                    </span>
                    <span className="text-purple-400 font-mono text-[11px]">
                      {ipVersions[0]?.percentage || 0}% / {ipVersions[1]?.percentage || 0}%
                    </span>
                  </div>
                  <div className="w-full bg-[#161f30] rounded-full h-2.5 overflow-hidden flex">
                    <div
                      className="bg-purple-500 h-2.5 transition-all"
                      style={{ width: `${ipVersions[0]?.percentage || 95}%` }}
                      title={`IPv4: ${ipVersions[0]?.value || 0} pkts`}
                    />
                    <div
                      className="bg-emerald-500 h-2.5 transition-all"
                      style={{ width: `${ipVersions[1]?.percentage || 5}%` }}
                      title={`IPv6: ${ipVersions[1]?.value || 0} pkts`}
                    />
                  </div>
                  <div className="flex justify-between text-[10px] text-slate-400 font-mono mt-1.5">
                    <span>IPv4: {(ipVersions[0]?.value || 0).toLocaleString()}</span>
                    <span>IPv6: {(ipVersions[1]?.value || 0).toLocaleString()}</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Row 3: Top Sources, Top Destinations, & Top Target Ports */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Top Source IPs */}
            <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-1">Top Talking Sources</h3>
              <p className="text-xs text-slate-400 mb-4">Origin IP addresses by packet count</p>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topIps.top_sources.slice(0, 5)} layout="vertical">
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="name" stroke="#64748b" fontSize={11} width={85} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                    />
                    <Bar dataKey="value" fill="#3b82f6" radius={[0, 4, 4, 0]} name="Packets" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Top Destination IPs */}
            <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-1">Top Destination Targets</h3>
              <p className="text-xs text-slate-400 mb-4">Destination IP addresses by traffic</p>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topIps.top_destinations.slice(0, 5)} layout="vertical">
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="name" stroke="#64748b" fontSize={11} width={85} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                    />
                    <Bar dataKey="value" fill="#10b981" radius={[0, 4, 4, 0]} name="Packets" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Top Target Destination Ports */}
            <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider mb-1">Target Service Ports</h3>
              <p className="text-xs text-slate-400 mb-4">Service ports receiving connections</p>
              <div className="h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={topIps.top_destination_ports.slice(0, 5)} layout="vertical">
                    <XAxis type="number" stroke="#64748b" fontSize={11} />
                    <YAxis type="category" dataKey="name" stroke="#64748b" fontSize={11} width={75} />
                    <Tooltip
                      contentStyle={{ backgroundColor: '#0d131f', borderColor: '#1f293d', borderRadius: '8px' }}
                    />
                    <Bar dataKey="value" fill="#06b6d4" radius={[0, 4, 4, 0]} name="Packets" />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Row 4: Recent Security Alerts Feed */}
          <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">Recent Security Detections</h3>
                <p className="text-xs text-slate-400">Heuristic threat indicators flagged across active captures</p>
              </div>
              <button
                onClick={() => navigate('/alerts')}
                className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 font-semibold"
              >
                <span>View All Alerts</span>
                <ArrowUpRight className="w-4 h-4" />
              </button>
            </div>

            {recentAlerts.length === 0 ? (
              <p className="text-xs text-slate-500 py-6 text-center font-mono">No security alerts logged. Network traffic baseline normal.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-[#1f293d] text-slate-400">
                      <th className="py-2.5 px-3">ALERT ID</th>
                      <th className="py-2.5 px-3">SEVERITY</th>
                      <th className="py-2.5 px-3">DETECTION TYPE</th>
                      <th className="py-2.5 px-3">SOURCE IP</th>
                      <th className="py-2.5 px-3">DESCRIPTION</th>
                      <th className="py-2.5 px-3 text-right">ACTION</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1f293d]/60">
                    {recentAlerts.map((a) => (
                      <tr key={a.id} className="hover:bg-[#161f30]/60 transition">
                        <td className="py-3 px-3 text-cyan-400 font-bold">{a.alert_id}</td>
                        <td className="py-3 px-3"><SeverityBadge severity={a.severity} /></td>
                        <td className="py-3 px-3 text-slate-300">{a.detection_type}</td>
                        <td className="py-3 px-3 text-slate-200">{a.src_ip || 'N/A'}</td>
                        <td className="py-3 px-3 text-slate-400 max-w-xs truncate">{a.description}</td>
                        <td className="py-3 px-3 text-right">
                          <button
                            onClick={() => navigate('/alerts')}
                            className="text-cyan-400 hover:text-cyan-300 p-1"
                          >
                            <ExternalLink className="w-3.5 h-3.5 inline" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
};
