import React from 'react';

export const SeverityBadge = ({ severity }) => {
  const s = String(severity || '').toUpperCase();

  const map = {
    CRITICAL: 'bg-red-500/20 text-red-400 border-red-500/40 glow-danger',
    HIGH: 'bg-orange-500/20 text-orange-400 border-orange-500/40',
    MEDIUM: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
    LOW: 'bg-blue-500/20 text-blue-400 border-blue-500/40',
    INFORMATIONAL: 'bg-slate-500/20 text-slate-400 border-slate-500/40'
  };

  const style = map[s] || map.INFORMATIONAL;

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${style}`}>
      {s}
    </span>
  );
};
