import React from 'react';
import { Loader2 } from 'lucide-react';

export const LoadingSpinner = ({ label = "Loading data..." }) => {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-slate-400">
      <Loader2 className="w-8 h-8 text-cyan-400 animate-spin mb-3" />
      <p className="text-xs font-mono uppercase tracking-wider">{label}</p>
    </div>
  );
};
