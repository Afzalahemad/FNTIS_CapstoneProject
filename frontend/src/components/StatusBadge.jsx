import React from 'react';

export const StatusBadge = ({ status }) => {
  const s = String(status || '').toUpperCase();
  
  const map = {
    RUNNING: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30 animate-pulse',
    STARTING: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    PAUSED: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
    STOPPED: 'bg-slate-500/10 text-slate-400 border-slate-500/30',
    COMPLETED: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
    PROCESSING: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30 animate-pulse',
    PENDING: 'bg-blue-500/10 text-blue-400 border-blue-500/30',
    FAILED: 'bg-red-500/10 text-red-400 border-red-500/30',
    UPLOADED: 'bg-purple-500/10 text-purple-400 border-purple-500/30'
  };

  const style = map[s] || 'bg-slate-500/10 text-slate-400 border-slate-500/30';

  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${style}`}>
      <span className="w-1.5 h-1.5 rounded-full mr-1.5 bg-current" />
      {s}
    </span>
  );
};
