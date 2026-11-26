import React, { useState, useEffect, useRef } from 'react';
import { pcapService } from '../services/api';
import { StatusBadge } from '../components/StatusBadge';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { EmptyState } from '../components/EmptyState';
import {
  UploadCloud,
  FileCode,
  CheckCircle2,
  AlertTriangle,
  Download,
  Trash2,
  HardDrive,
  RefreshCw,
  Cpu,
  Layers,
  Sparkles
} from 'lucide-react';

export const PcapUploadPage = () => {
  const [files, setFiles] = useState([]);
  const [loading, setLoading] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [message, setMessage] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [downloadingId, setDownloadingId] = useState(null);
  const fileInputRef = useRef(null);

  const fetchFiles = async () => {
    try {
      const resp = await pcapService.listFiles();
      setFiles(resp.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFiles();
    const interval = setInterval(fetchFiles, 4000);
    return () => clearInterval(interval);
  }, []);

  const handleUpload = async (fileObj) => {
    if (!fileObj) return;

    // Check extension
    const ext = fileObj.name.substring(fileObj.name.lastIndexOf('.')).toLowerCase();
    if (!['.pcap', '.pcapng', '.cap'].includes(ext)) {
      setMessage({ type: 'error', text: 'Invalid file format. Only .pcap, .pcapng, and .cap files are accepted.' });
      return;
    }

    const formData = new FormData();
    formData.append('file', fileObj);

    setUploading(true);
    setUploadProgress(0);
    setMessage(null);

    try {
      await pcapService.upload(formData, (progressEvent) => {
        const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
        setUploadProgress(percent);
      });
      setMessage({
        type: 'success',
        text: `Successfully uploaded '${fileObj.name}'. Background metadata extraction and OpenSearch indexing initiated.`
      });
      fetchFiles();
    } catch (err) {
      setMessage({
        type: 'error',
        text: err.response?.data?.detail || 'Failed to upload PCAP file.'
      });
    } finally {
      setUploading(false);
      setUploadProgress(0);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDelete = async (id, name) => {
    if (!window.confirm(`Are you sure you want to delete PCAP file '${name}' and its indexed traffic metadata?`)) {
      return;
    }
    try {
      await pcapService.deleteFile(id);
      setMessage({ type: 'info', text: `PCAP file '${name}' deleted successfully.` });
      fetchFiles();
    } catch (err) {
      setMessage({ type: 'error', text: err.response?.data?.detail || 'Failed to delete PCAP file.' });
    }
  };

  const handleDownload = async (id, originalName) => {
    setDownloadingId(id);
    setMessage(null);
    try {
      await pcapService.downloadFile(id, originalName);
      setMessage({ type: 'success', text: `Downloaded '${originalName}' successfully.` });
    } catch (err) {
      setMessage({ type: 'error', text: err.message || 'Failed to download PCAP file.' });
    } finally {
      setDownloadingId(null);
    }
  };

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleUpload(e.dataTransfer.files[0]);
    }
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="pb-2 border-b border-[#1f293d] flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-white flex items-center gap-2.5">
            <UploadCloud className="w-5 h-5 text-cyan-400" />
            PCAP File Ingestion & Storage Management
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Secure offline capture ingestion, checksum deduplication, and asynchronous indexing
          </p>
        </div>
        <button
          onClick={fetchFiles}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#161f30] hover:bg-[#1f293d] border border-[#1f293d] text-slate-300 text-xs transition"
        >
          <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Refresh</span>
        </button>
      </div>

      {message && (
        <div className={`p-3.5 rounded-xl text-xs flex items-center gap-2 border ${
          message.type === 'error' ? 'bg-red-500/10 border-red-500/30 text-red-400' :
          message.type === 'info' ? 'bg-blue-500/10 border-blue-500/30 text-blue-400' :
          'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
        }`}>
          {message.type === 'error' ? <AlertTriangle className="w-4 h-4 flex-shrink-0" /> : <CheckCircle2 className="w-4 h-4 flex-shrink-0" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* Upload Drag & Drop Box */}
      <div
        onDragEnter={handleDrag}
        onDragLeave={handleDrag}
        onDragOver={handleDrag}
        onDrop={handleDrop}
        className={`bg-[#111827] border-2 border-dashed rounded-2xl p-8 text-center transition-all ${
          dragActive ? 'border-cyan-500 bg-cyan-500/5 glow-cyan' : 'border-[#1f293d] hover:border-slate-600'
        }`}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".pcap,.pcapng,.cap"
          onChange={(e) => handleUpload(e.target.files[0])}
          className="hidden"
          id="pcap-upload-input"
        />
        <div className="w-14 h-14 rounded-2xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 flex items-center justify-center mx-auto mb-3">
          <UploadCloud className="w-7 h-7" />
        </div>
        <h3 className="text-base font-bold text-white mb-1">Upload PCAP / PCAPNG Network Captures</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto mb-4">
          Drag and drop packet capture files here, or browse your local system. Supports PCAP, PCAPNG, and CAP up to 500MB.
        </p>
        <button
          onClick={() => fileInputRef.current && fileInputRef.current.click()}
          disabled={uploading}
          className="px-5 py-2.5 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs rounded-xl transition shadow-lg shadow-cyan-600/20 disabled:opacity-50"
        >
          {uploading ? 'Transferring File...' : 'Browse Local Files'}
        </button>

        {/* Upload Progress Bar */}
        {uploading && (
          <div className="max-w-md mx-auto mt-6">
            <div className="flex justify-between text-xs font-mono text-cyan-400 mb-1">
              <span>Uploading capture stream...</span>
              <span>{uploadProgress}%</span>
            </div>
            <div className="w-full h-2 bg-[#161f30] rounded-full overflow-hidden border border-[#1f293d]">
              <div
                className="h-full bg-cyan-500 transition-all duration-200"
                style={{ width: `${uploadProgress}%` }}
              />
            </div>
          </div>
        )}
      </div>

      {/* Ingested Captures List */}
      <div className="bg-[#111827] border border-[#1f293d] rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-bold text-white uppercase tracking-wider">Stored Capture Files</h3>
            <p className="text-xs text-slate-400">PCAP storage and background extraction worker status</p>
          </div>
          <span className="text-xs font-mono text-slate-400">Total: {files.length} Captures</span>
        </div>

        {loading ? (
          <LoadingSpinner label="Loading Ingested PCAP Archives..." />
        ) : files.length === 0 ? (
          <EmptyState
            title="No PCAP files ingested"
            description="Use the upload box above to ingest network packet captures for parsing, flow generation, and threat analysis."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-[#1f293d] text-slate-400">
                  <th className="py-2.5 px-3">FILE ID</th>
                  <th className="py-2.5 px-3">NAME</th>
                  <th className="py-2.5 px-3">SIZE</th>
                  <th className="py-2.5 px-3">PACKETS</th>
                  <th className="py-2.5 px-3">STATUS</th>
                  <th className="py-2.5 px-3">CHECKSUM (SHA-256)</th>
                  <th className="py-2.5 px-3">UPLOAD DATE</th>
                  <th className="py-2.5 px-3 text-right">ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f293d]/60">
                {files.map((f) => (
                  <tr key={f.id} className="hover:bg-[#161f30]/60 transition">
                    <td className="py-3 px-3 text-cyan-400 font-bold">#{f.id}</td>
                    <td className="py-3 px-3 text-white font-sans font-medium flex items-center gap-2">
                      <FileCode className="w-4 h-4 text-slate-500" />
                      <span>{f.original_name}</span>
                    </td>
                    <td className="py-3 px-3 text-slate-300">{formatBytes(f.file_size)}</td>
                    <td className="py-3 px-3 text-slate-200">{f.packet_count.toLocaleString()}</td>
                    <td className="py-3 px-3"><StatusBadge status={f.status} /></td>
                    <td className="py-3 px-3 text-slate-500 max-w-xs truncate" title={f.file_hash}>
                      {f.file_hash.substring(0, 16)}...
                    </td>
                    <td className="py-3 px-3 text-slate-400">{new Date(f.upload_time).toLocaleString()}</td>
                    <td className="py-3 px-3 text-right space-x-2">
                      <button
                        onClick={() => handleDownload(f.id, f.original_name)}
                        disabled={downloadingId === f.id}
                        title="Download Original PCAP"
                        className="p-1.5 text-slate-400 hover:text-cyan-400 inline-block transition disabled:opacity-50"
                      >
                        {downloadingId === f.id ? (
                          <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
                        ) : (
                          <Download className="w-4 h-4" />
                        )}
                      </button>
                      <button
                        onClick={() => handleDelete(f.id, f.original_name)}
                        title="Delete PCAP and Indexed Metadata"
                        className="p-1.5 text-slate-400 hover:text-red-400 inline-block transition"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
