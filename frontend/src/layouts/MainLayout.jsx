import React, { useState, useEffect } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { captureService, alertService } from '../services/api';
import {
  LayoutDashboard,
  Radio,
  UploadCloud,
  Cpu,
  GitFork,
  Search,
  ShieldAlert,
  History,
  FileText,
  Users,
  Settings,
  User,
  LogOut,
  Activity,
  Menu,
  X
} from 'lucide-react';

export const MainLayout = () => {
  const { user, role, logout } = useAuth();
  const navigate = useNavigate();
  const [captureStatus, setCaptureStatus] = useState({ is_capturing: false, packet_count: 0, duration_seconds: 0 });
  const [criticalAlertCount, setCriticalAlertCount] = useState(0);
  const [mobileOpen, setMobileOpen] = useState(false);

  // Poll capture status and active alerts periodically
  useEffect(() => {
    const fetchStatus = async () => {
      try {
        const resp = await captureService.getStatus();
        setCaptureStatus(resp.data);
      } catch (err) {
        // Silently ignore background polling error
      }
    };

    const fetchAlerts = async () => {
      try {
        const resp = await alertService.list({ severity: 'CRITICAL', limit: 10 });
        setCriticalAlertCount(resp.data.length);
      } catch (err) {
        // Silently ignore
      }
    };

    fetchStatus();
    fetchAlerts();
    const interval = setInterval(() => {
      fetchStatus();
      fetchAlerts();
    }, 4000);
    return () => clearInterval(interval);
  }, []);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  const navItems = [
    { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/capture', label: 'Live Capture', icon: Radio, highlight: captureStatus.is_capturing },
    { to: '/upload', label: 'PCAP Upload', icon: UploadCloud },
    { to: '/packets', label: 'Packet Explorer', icon: Cpu },
    { to: '/flows', label: 'Network Flows', icon: GitFork },
    { to: '/search', label: 'Advanced Search', icon: Search },
    { to: '/alerts', label: 'Security Alerts', icon: ShieldAlert, badge: criticalAlertCount > 0 ? criticalAlertCount : null },
    { to: '/history', label: 'Capture History', icon: History },
    { to: '/reports', label: 'Security Reports', icon: FileText },
    ...(role === 'ADMIN' ? [{ to: '/users', label: 'User Management', icon: Users }] : []),
    { to: '/settings', label: 'Settings', icon: Settings },
    { to: '/profile', label: 'Analyst Profile', icon: User },
  ];

  return (
    <div className="flex h-screen bg-[#0a0e17] text-slate-100 overflow-hidden font-sans">
      {/* Sidebar */}
      <aside className={`fixed inset-y-0 left-0 z-40 w-64 bg-[#0d131f] border-r border-[#1f293d] flex flex-col transition-transform duration-200 md:static md:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        {/* Brand */}
        <div className="h-16 flex items-center justify-between px-6 border-b border-[#1f293d] bg-[#111827]">
          <div className="flex items-center space-x-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-cyan-600 to-blue-500 flex items-center justify-center text-white shadow-lg shadow-cyan-500/20">
              <Activity className="w-5 h-5" />
            </div>
            <div>
              <span className="font-bold text-base tracking-wider text-white">NetPulse</span>
              <span className="text-[10px] block font-mono text-cyan-400 font-semibold tracking-widest uppercase">SOC ANALYTICS</span>
            </div>
          </div>
          <button onClick={() => setMobileOpen(false)} className="md:hidden text-slate-400">
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center justify-between px-3.5 py-2.5 rounded-xl text-xs font-medium transition-all ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 glow-cyan'
                      : 'text-slate-400 hover:text-white hover:bg-[#161f30]'
                  }`
                }
              >
                <div className="flex items-center space-x-3">
                  <Icon className="w-4 h-4 flex-shrink-0" />
                  <span>{item.label}</span>
                </div>
                {item.highlight && (
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                )}
                {item.badge && (
                  <span className="px-2 py-0.5 text-[10px] font-bold rounded-full bg-red-500/20 text-red-400 border border-red-500/30">
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>

        {/* Footer User Info */}
        <div className="p-4 border-t border-[#1f293d] bg-[#111827]">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-3 overflow-hidden">
              <div className="w-8 h-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center font-bold text-xs text-cyan-400">
                {user?.username?.substring(0, 2).toUpperCase() || 'OP'}
              </div>
              <div className="overflow-hidden">
                <p className="text-xs font-semibold text-white truncate">{user?.full_name || user?.username}</p>
                <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-wider">{role}</span>
              </div>
            </div>
            <button
              onClick={handleLogout}
              title="Logout"
              className="p-1.5 rounded-lg text-slate-400 hover:text-red-400 hover:bg-slate-800 transition"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Top Header */}
        <header className="h-16 bg-[#0d131f]/90 backdrop-blur border-b border-[#1f293d] px-6 flex items-center justify-between z-10">
          <div className="flex items-center space-x-4">
            <button
              onClick={() => setMobileOpen(true)}
              className="md:hidden p-2 rounded-lg text-slate-400 hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center space-x-2 text-xs text-slate-400">
              <span className="text-slate-500">System:</span>
              <span className="text-cyan-400 font-mono font-semibold">NetPulse v1.0 SOC Core</span>
            </div>
          </div>

          <div className="flex items-center space-x-4">
            {/* Live Capture Status Badge */}
            {captureStatus.is_capturing ? (
              <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                <span>CAPTURING: {captureStatus.packet_count} pkts ({Math.round(captureStatus.duration_seconds)}s)</span>
              </div>
            ) : (
              <div className="hidden sm:flex items-center gap-2 px-3 py-1 rounded-full bg-slate-800/60 border border-slate-700/60 text-slate-400 text-xs font-mono">
                <span className="w-2 h-2 rounded-full bg-slate-500" />
                <span>SNIFFER IDLE</span>
              </div>
            )}

            {/* Quick search shortcut button */}
            <button
              onClick={() => navigate('/search')}
              className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#161f30] border border-[#1f293d] hover:border-cyan-500/50 text-slate-400 hover:text-slate-200 text-xs transition"
            >
              <Search className="w-3.5 h-3.5 text-cyan-400" />
              <span>Query traffic...</span>
              <kbd className="px-1.5 py-0.5 text-[10px] font-mono bg-[#111827] rounded text-slate-400 border border-slate-700">Ctrl+K</kbd>
            </button>
          </div>
        </header>

        {/* Page Content Outlet */}
        <main className="flex-1 overflow-y-auto p-6 bg-[#0a0e17]">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
