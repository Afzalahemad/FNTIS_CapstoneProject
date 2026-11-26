import React from 'react';

export const MetricCard = ({ title, value, subtitle, icon: Icon, color = 'cyan', badge }) => {
  const colorMap = {
    cyan: 'border-cyan-500/30 text-cyan-400 bg-cyan-500/10',
    blue: 'border-blue-500/30 text-blue-400 bg-blue-500/10',
    red: 'border-red-500/30 text-red-400 bg-red-500/10',
    amber: 'border-amber-500/30 text-amber-400 bg-amber-500/10',
    emerald: 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10',
    purple: 'border-purple-500/30 text-purple-400 bg-purple-500/10'
  };

  return (
    <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 hover:border-slate-700 transition-all duration-200 relative overflow-hidden group">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400 mb-1">{title}</p>
          <h3 className="text-2xl font-bold text-white tracking-tight font-mono">{value}</h3>
          {subtitle && (
            <p className="text-xs text-slate-500 mt-1">{subtitle}</p>
          )}
        </div>
        <div className={`p-3 rounded-lg border ${colorMap[color] || colorMap.cyan}`}>
          {Icon && <Icon className="w-5 h-5" />}
        </div>
      </div>
      {badge && (
        <div className="mt-3 pt-3 border-t border-[#1f293d]/60 flex items-center justify-between text-xs">
          <span className="text-slate-400">{badge.label}</span>
          <span className={`font-semibold ${badge.color || 'text-cyan-400'}`}>{badge.value}</span>
        </div>
      )}
    </div>
  );
};
