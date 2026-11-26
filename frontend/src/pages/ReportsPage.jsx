import React, { useState, useEffect } from 'react';
import { reportService, pcapService } from '../services/api';
import { LoadingSpinner } from '../components/LoadingSpinner';
import {
  FileText, Download, CheckCircle2, AlertTriangle, FileCode, Printer, ShieldCheck, RefreshCw
} from 'lucide-react';

export const ReportsPage = () => {
  const [pcaps, setPcaps] = useState([]);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [reportTitle, setReportTitle] = useState('Executive Network Security Intelligence Report');
  const [reportFormat, setReportFormat] = useState('pdf');
  const [selectedPcap, setSelectedPcap] = useState('');
  const [generatedReport, setGeneratedReport] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    const loadReportData = async () => {
      try {
        const [sumRes, pcapRes] = await Promise.all([
          reportService.getSummary(),
          pcapService.listFiles()
        ]);
        setSummary(sumRes.data);
        setPcaps(pcapRes.data);
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    loadReportData();
  }, []);

  const handleGenerate = async (e) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    setGeneratedReport(null);

    try {
      const resp = await reportService.generate({
        title: reportTitle,
        format: reportFormat,
        pcap_file_id: selectedPcap ? parseInt(selectedPcap) : undefined
      });
      setGeneratedReport(resp.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to generate security report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownloadReport = async (filename) => {
    setDownloading(true);
    try {
      await reportService.downloadReport(filename);
    } catch (err) {
      setError(err.message || 'Failed to download report document.');
    } finally {
      setDownloading(false);
    }
  };

  if (loading) {
    return <LoadingSpinner label="Compiling Security Audit Summary..." />;
  }

  return (
    <div className="space-y-6">
      <div className="pb-2 border-b border-[#1f293d]">
        <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
          <FileText className="w-5 h-5 text-cyan-400" />
          Security Analytics & Audit Report Generator
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Publish certified compliance and executive incident triage reports in PDF and CSV format
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Report Configuration Column */}
        <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <Printer className="w-4 h-4 text-cyan-400" /> Report Specification
          </h2>

          <form onSubmit={handleGenerate} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Report Heading</label>
              <input
                type="text"
                required
                value={reportTitle}
                onChange={(e) => setReportTitle(e.target.value)}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Export Format</label>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => setReportFormat('pdf')}
                  className={`py-2 px-3 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition ${
                    reportFormat === 'pdf' ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300' : 'bg-[#161f30] border-[#1f293d] text-slate-400'
                  }`}
                >
                  <FileText className="w-4 h-4" /> PDF Document
                </button>
                <button
                  type="button"
                  onClick={() => setReportFormat('csv')}
                  className={`py-2 px-3 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition ${
                    reportFormat === 'csv' ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300' : 'bg-[#161f30] border-[#1f293d] text-slate-400'
                  }`}
                >
                  <FileCode className="w-4 h-4" /> CSV Dataset
                </button>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Scope Capture File</label>
              <select
                value={selectedPcap}
                onChange={(e) => setSelectedPcap(e.target.value)}
                className="w-full bg-[#161f30] border border-[#1f293d] rounded-xl px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500"
              >
                <option value="">Full Aggregated Network Telemetry (All Files)</option>
                {pcaps.map((p) => (
                  <option key={p.id} value={p.id}>PCAP #{p.id} - {p.original_name}</option>
                ))}
              </select>
            </div>

            <button
              type="submit"
              disabled={generating}
              className="w-full py-2.5 bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold text-xs rounded-xl transition shadow-lg shadow-cyan-600/20 disabled:opacity-50 flex items-center justify-center gap-2"
            >
              <ShieldCheck className="w-4 h-4" />
              {generating ? 'Generating Document...' : 'Compile & Export Report'}
            </button>
          </form>

          {/* Generated Result Notification */}
          {generatedReport && (
            <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-xl space-y-2 mt-4">
              <div className="flex items-center gap-2 text-xs font-bold text-emerald-400">
                <CheckCircle2 className="w-4 h-4" />
                {generatedReport.message}
              </div>
              <p className="text-xs text-slate-300 font-mono truncate">{generatedReport.filename}</p>
              <button
                type="button"
                onClick={() => handleDownloadReport(generatedReport.filename)}
                disabled={downloading}
                className="w-full py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold rounded-lg flex items-center justify-center gap-2 transition disabled:opacity-50"
              >
                {downloading ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <Download className="w-4 h-4" />
                )}
                <span>{downloading ? 'Downloading Report...' : 'Download Certified Report'}</span>
              </button>
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-xl text-red-400 text-xs flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </div>

        {/* Live Report Preview Telemetry */}
        <div className="lg:col-span-2 bg-[#111827] border border-[#1f293d] rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Report Telemetry Preview</h3>
          <p className="text-xs text-slate-400">Key metrics that will be compiled into the published audit file</p>

          {summary && (
            <div className="space-y-4 pt-2">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
                <div className="p-3 bg-[#161f30] rounded-lg border border-[#1f293d]">
                  <span className="text-slate-400 block text-[10px] uppercase">Packets Analyzed</span>
                  <span className="text-base font-bold text-white">{summary.overview?.total_packets.toLocaleString()}</span>
                </div>
                <div className="p-3 bg-[#161f30] rounded-lg border border-[#1f293d]">
                  <span className="text-slate-400 block text-[10px] uppercase">Conversations</span>
                  <span className="text-base font-bold text-cyan-400">{summary.overview?.total_flows.toLocaleString()}</span>
                </div>
                <div className="p-3 bg-[#161f30] rounded-lg border border-[#1f293d]">
                  <span className="text-slate-400 block text-[10px] uppercase">Alert Incidents</span>
                  <span className="text-base font-bold text-amber-400">{summary.overview?.total_alerts}</span>
                </div>
                <div className="p-3 bg-[#161f30] rounded-lg border border-[#1f293d]">
                  <span className="text-slate-400 block text-[10px] uppercase">Critical Alerts</span>
                  <span className="text-base font-bold text-red-400">{summary.overview?.critical_alerts}</span>
                </div>
              </div>

              {/* Protocol breakdown preview */}
              <div className="bg-[#161f30] p-4 rounded-xl border border-[#1f293d]">
                <h4 className="text-xs font-bold text-slate-300 uppercase mb-2">Protocol Distribution Snapshot</h4>
                <div className="flex flex-wrap gap-2 text-xs font-mono">
                  {summary.protocols?.protocols?.map((p) => (
                    <span key={p.name} className="px-2.5 py-1 rounded bg-[#0d131f] border border-slate-700 text-slate-200">
                      {p.name}: <strong className="text-cyan-400">{p.percentage}%</strong> ({p.value} pkts)
                    </span>
                  ))}
                </div>
              </div>

              {/* Top Source IPs snapshot */}
              <div className="bg-[#161f30] p-4 rounded-xl border border-[#1f293d]">
                <h4 className="text-xs font-bold text-slate-300 uppercase mb-2">Top Communicating Source Endpoints</h4>
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  {summary.top_ips?.top_sources?.slice(0, 6).map((ip) => (
                    <div key={ip.name} className="flex justify-between p-2 bg-[#0d131f] rounded border border-slate-700/60">
                      <span className="text-cyan-300">{ip.name}</span>
                      <span className="text-slate-400">{ip.value} pkts</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
