import React from 'react';
import { ShieldAlert } from 'lucide-react';

export const EmptyState = ({ title = "No data found", description = "No records matched your search or filter criteria.", icon: Icon = ShieldAlert, action }) => {
  return (
    <div className="flex flex-col items-center justify-center py-12 px-4 text-center bg-[#111827]/40 rounded-xl border border-dashed border-[#1f293d]">
      <div className="p-3 bg-[#161f30] rounded-full border border-slate-700/60 text-slate-400 mb-3">
        <Icon className="w-8 h-8" />
      </div>
      <h3 className="text-base font-semibold text-slate-200">{title}</h3>
      <p className="text-sm text-slate-400 max-w-sm mt-1">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
};
