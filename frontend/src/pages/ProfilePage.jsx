import React from 'react';
import { useAuth } from '../context/AuthContext';
import { User, Shield, KeyRound, Mail, Calendar, CheckCircle2 } from 'lucide-react';

export const ProfilePage = () => {
  const { user, role } = useAuth();

  const permissions = {
    ADMIN: ['Full Packet Capture', 'Upload & Delete PCAPs', 'Live OpenSearch Querying', 'Alert Acknowledgment & Resolution', 'User & Access Administration', 'Retention Policy & Threshold Config'],
    ANALYST: ['Full Packet Capture', 'Upload PCAPs', 'Live OpenSearch Querying', 'Alert Acknowledgment & Resolution', 'Analyst Triage Notes', 'Export PDF/CSV Reports'],
    VIEWER: ['Dashboard Telemetry Access', 'View Flow Analysis', 'View Alerts', 'Export PDF/CSV Reports']
  };

  const userPerms = permissions[role] || permissions.VIEWER;

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="pb-2 border-b border-[#1f293d]">
        <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
          <User className="w-5 h-5 text-cyan-400" />
          Operator Security Profile
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Authenticated credentials, operational clearance, and role capabilities
        </p>
      </div>

      {/* Profile Card */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-2xl p-6 relative overflow-hidden">
        <div className="flex items-center space-x-4">
          <div className="w-16 h-16 rounded-2xl bg-gradient-to-tr from-cyan-600 to-blue-600 flex items-center justify-center font-bold text-xl text-white shadow-lg shadow-cyan-500/20">
            {user?.username?.substring(0, 2).toUpperCase() || 'OP'}
          </div>
          <div>
            <h2 className="text-lg font-bold text-white">{user?.full_name || user?.username}</h2>
            <p className="text-xs font-mono text-cyan-400 font-semibold">{user?.email}</p>
            <div className="flex items-center gap-2 mt-2">
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-bold bg-cyan-500/10 text-cyan-300 border border-cyan-500/30">
                CLEARANCE: {role}
              </span>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono text-emerald-400 bg-emerald-500/10 border border-emerald-500/30">
                ACTIVE
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Permissions Breakdown */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
        <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
          <Shield className="w-4 h-4 text-cyan-400" /> Authorized Role Capabilities ({role})
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
          {userPerms.map((perm, idx) => (
            <div key={idx} className="flex items-center gap-2 p-2.5 bg-[#161f30] rounded-lg border border-[#1f293d] text-slate-300 font-medium">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
              <span>{perm}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Session Metadata */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-3 text-xs font-mono">
        <h3 className="text-sm font-bold text-white uppercase tracking-wider font-sans mb-1">Session Security Telemetry</h3>
        <div className="flex justify-between py-2 border-b border-[#1f293d]">
          <span className="text-slate-400">Authentication Method:</span>
          <span className="text-slate-200">HMAC-SHA256 Signed JWT Token</span>
        </div>
        <div className="flex justify-between py-2 border-b border-[#1f293d]">
          <span className="text-slate-400">Account Created:</span>
          <span className="text-slate-200">{user?.created_at ? new Date(user.created_at).toLocaleString() : 'System Seed'}</span>
        </div>
        <div className="flex justify-between py-2">
          <span className="text-slate-400">Last Interactive Session:</span>
          <span className="text-slate-200">{user?.last_login ? new Date(user.last_login).toLocaleString() : 'Current Session'}</span>
        </div>
      </div>
    </div>
  );
};
