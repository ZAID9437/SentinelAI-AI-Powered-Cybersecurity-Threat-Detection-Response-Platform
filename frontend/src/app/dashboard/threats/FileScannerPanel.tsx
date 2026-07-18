import React, { useState, useEffect, useRef } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, ShieldAlert,
  ShieldCheck, Globe, HelpCircle, Copy, AlertOctagon, ExternalLink,
  ChevronRight, FileText, Check, Database, Upload, File, FolderOpen,
  Archive, Lock, ShieldX
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

// Styled reusable classes matching Sentinel AI design system
const inputCls = "w-full h-10 px-3.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const selectCls = "w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-350 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

const CHART_COLORS = ["#10B981", "#EF4444", "#F59E0B", "#3B82F6", "#8B5CF6", "#EC4899"];

export default function FileScannerPanel() {
  const { token } = useAuth();
  const fileInputRef = useRef<HTMLInputElement>(null);
  
  // Scans history & metrics states
  const [history, setHistory] = useState<any[]>([]);
  const [stats, setStats] = useState<any>({
    total: 0, safe: 0, malware: 0, quarantined: 0, infected: 0, accuracy: 99, trend: []
  });
  const [loading, setLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Form values
  const [fileName, setFileName] = useState("");
  const [fileSize, setFileSize] = useState("");
  const [fileType, setFileType] = useState("application/octet-stream");

  // Latest Scan result details to display
  const [activeResult, setActiveResult] = useState<any | null>(null);

  // Filters & table state
  const [searchQuery, setSearchQuery] = useState("");
  const [filterThreat, setFilterThreat] = useState("All");
  const [activeDropdownId, setActiveDropdownId] = useState<string | null>(null);

  // Modal Report detail
  const [selectedReport, setSelectedReport] = useState<any | null>(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const loadData = async () => {
    try {
      setLoading(true);
      const [histRes, statsRes] = await Promise.all([
        fetch(`${API_BASE}/api/file-scanner/history`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/file-scanner/stats`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (histRes.ok && statsRes.ok) {
        setHistory(await histRes.json());
        setStats(await statsRes.json());
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) loadData();
  }, [token]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      setFileName(file.name);
      setFileType(file.type || "application/octet-stream");
      setFileSize(file.size.toString());
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) {
      setFileName(file.name);
      setFileType(file.type || "application/octet-stream");
      setFileSize(file.size.toString());
    }
  };

  // Submit scan
  const handleFileScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!fileName) return showAlert("Please enter a file name to simulate scanning.", "error");

    try {
      setScanLoading(true);
      setActiveResult(null);

      const parsedSize = parseInt(fileSize) || Math.floor(Math.random() * 8000000) + 12000;

      const res = await fetch(`${API_BASE}/api/file-scanner/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          file_name: fileName,
          file_size: parsedSize,
          file_type: fileType
        })
      });

      if (res.ok) {
        const payload = await res.json();
        setActiveResult(payload);
        showAlert(`File analyzed. Threat status: ${payload.scan_result.toUpperCase()}`, "success");
        
        // Reset forms
        setFileName("");
        setFileSize("");
        setFileType("application/octet-stream");
        loadData();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Scanning process failed.", "error");
      }
    } catch (err: any) {
      showAlert(err.message, "error");
    } finally {
      setScanLoading(false);
    }
  };

  const handleQuarantineFile = async (id: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/file-scanner/quarantine/${id}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("File successfully quarantined.", "success");
        if (activeResult?.id === id) {
          setActiveResult({ ...activeResult, quarantine_status: "quarantined" });
        }
        loadData();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Quarantine failed.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleDeleteScan = async (id: number) => {
    if (!confirm("Permanently delete this file scan record?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/file-scanner/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("File scan record removed.", "success");
        if (activeResult?.id === id) setActiveResult(null);
        loadData();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Deletion failed.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleCopyHash = (scan: any) => {
    navigator.clipboard.writeText(scan.file_hash_sha256 || "");
    showAlert("SHA256 Hash copied.", "success");
  };

  // Filters computed
  const filteredScans = history.filter((s: any) => {
    const matchesSearch = s.file_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (s.threat_type && s.threat_type.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (s.file_hash_sha256 && s.file_hash_sha256.includes(searchQuery));

    const matchesThreat = filterThreat === "All" || s.threat_type === filterThreat;

    return matchesSearch && matchesThreat;
  });

  const totalPages = Math.ceil(filteredScans.length / itemsPerPage) || 1;
  const paginatedScans = filteredScans.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  // Compute charts data
  const threatCategoriesData = Array.from(new Set(history.map(s => s.threat_type || "None"))).map(type => ({
    name: type,
    value: history.filter(s => s.threat_type === type).length
  })).filter(x => x.value > 0);

  const safeVsMalwareData = [
    { name: "Safe", value: stats.safe },
    { name: "Malware", value: stats.malware },
    { name: "Suspicious", value: history.filter(s => s.scan_result === 'suspicious').length }
  ].filter(x => x.value > 0);

  const riskDistributionData = [
    { name: "0-25 (Safe)", count: history.filter(s => s.risk_score <= 25).length },
    { name: "26-50 (Med)", count: history.filter(s => s.risk_score > 25 && s.risk_score <= 50).length },
    { name: "51-75 (High)", count: history.filter(s => s.risk_score > 50 && s.risk_score <= 75).length },
    { name: "76-100 (Crit)", count: history.filter(s => s.risk_score > 75).length }
  ];

  const trendChartData = stats.trend && stats.trend.length > 0 ? stats.trend.map((t: any) => ({
    name: t.date,
    Scans: t.count
  })) : history.slice(0, 10).reverse().map((h: any) => ({
    name: new Date(h.scan_time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    Scans: history.filter((x: any) => new Date(x.scan_time) <= new Date(h.scan_time)).length
  }));

  const exportCSV = () => {
    const csvHeaders = ["File Name", "Type", "Size (bytes)", "SHA256 Hash", "MD5 Hash", "Threat Category", "Risk Score", "Confidence", "Quarantine Status", "Uploaded By", "Scan Time"];
    const csvRows = filteredScans.map((s: any) => [
      s.file_name,
      s.file_type || "—",
      s.file_size,
      s.file_hash_sha256 || "—",
      s.file_hash_md5 || "—",
      s.threat_type || "None",
      s.risk_score,
      s.ai_confidence,
      s.quarantine_status,
      s.uploaded_by || "—",
      new Date(s.scan_time).toLocaleString()
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "file_scan_history.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">AI Malware & File Scanner</h1>
          <p className="text-xs text-slate-400 mt-1">Deep binary threat scanning, sandbox validation, hidden macro analysis, and cryptographic hash verification.</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={exportCSV} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export Logs
          </button>
          <button onClick={loadData} className={btnPrimary + " flex items-center gap-1.5"}>
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {alertMsg && (
        <div className={`p-4 rounded-xl border text-xs font-mono ${alertMsg.type === "success" ? "bg-emerald-500/10 text-emerald-450 border-emerald-500/20" : "bg-red-500/10 text-red-400 border-red-500/20"}`}>
          {alertMsg.text}
        </div>
      )}

      {/* 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          { label: "Scanned Files", val: stats.total, color: "text-blue-450 font-bold" },
          { label: "Safe Files", val: stats.safe, color: "text-emerald-450 font-bold" },
          { label: "Malware Detected", val: stats.malware, color: "text-red-400 font-bold" },
          { label: "Quarantined Files", val: stats.quarantined, color: "text-orange-455 font-bold" },
          { label: "Infected Files", val: stats.infected, color: "text-yellow-450 font-bold" },
          { label: "AI Detection Accuracy", val: `${stats.accuracy}%`, color: "text-purple-455 font-bold" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-455 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">Detection Analytics</p>
          </div>
        ))}
      </div>

      {/* Main Row: upload form + results */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Upload Form */}
        <div className="lg:col-span-2 space-y-6">
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
              <Upload className="w-4 h-4 text-cyan-400" /> Upload File Target for Analysis
            </h3>
            
            <form onSubmit={handleFileScan} className="space-y-4">
              <div 
                onDragOver={e => e.preventDefault()}
                onDrop={handleDrop}
                onClick={() => fileInputRef.current?.click()}
                className="border border-dashed border-slate-800 bg-slate-900/50 rounded-xl p-8 text-center space-y-2 hover:border-cyan-500/50 transition-colors cursor-pointer"
              >
                <File className="w-10 h-10 text-slate-600 mx-auto animate-pulse" />
                <p className="text-xs font-bold text-slate-300">Drag & drop files here or <span className="text-cyan-400 underline decoration-dashed underline-offset-4">Browse Files</span></p>
                <p className="text-[10px] text-slate-550">Maximum upload payload size: 100 MB</p>
                <input 
                  type="file"
                  ref={fileInputRef}
                  onChange={handleFileChange}
                  style={{ display: "none" }}
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">File Name</label>
                  <input
                    value={fileName}
                    onChange={e => setFileName(e.target.value)}
                    placeholder="setup.exe or invoice.pdf"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">File Type</label>
                  <select value={fileType} onChange={e => setFileType(e.target.value)} className={selectCls}>
                    <option value="application/octet-stream">application/octet-stream</option>
                    <option value="application/pdf">application/pdf</option>
                    <option value="application/x-msdownload">application/x-msdownload (exe)</option>
                    <option value="text/javascript">text/javascript</option>
                    <option value="application/zip">application/zip</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">File Size (Bytes)</label>
                  <input
                    value={fileSize}
                    onChange={e => setFileSize(e.target.value)}
                    placeholder="125430"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                </div>
              </div>

              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={scanLoading}
                  className="px-6 h-9 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                >
                  {scanLoading ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Scanning File Binary...
                    </>
                  ) : (
                    <>
                      <Shield className="w-3.5 h-3.5" /> Start Malware Scan
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => { setFileName(""); setFileSize(""); setFileType("application/octet-stream"); }}
                  className={btnSecondary}
                >
                  Clear Form
                </button>
              </div>
            </form>
          </div>

          {/* Flow indicators */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-3">
            <h3 className="text-[10px] font-bold text-slate-450 uppercase tracking-wider">⚡ AI Malware Scanner Pipeline</h3>
            <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-slate-400">
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Upload File</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">File Validation</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Hash Generation</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">AI Malware Analysis</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-cyan-400 border-cyan-500/20">Assess Risk Score</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Report Generated</span>
            </div>
          </div>
        </div>

        {/* Right Column: AI Analysis Result Display */}
        <div>
          {activeResult ? (
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
              <div className="flex justify-between items-center border-b border-slate-850 pb-3">
                <div className="flex items-center gap-1.5">
                  <ShieldAlert className={`w-5 h-5 ${activeResult.scan_result === 'safe' ? 'text-emerald-450' : activeResult.scan_result === 'suspicious' ? 'text-yellow-450' : 'text-red-400'}`} />
                  <h3 className="text-sm font-bold text-white">AI Malware Analysis</h3>
                </div>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                  activeResult.scan_result === 'safe' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                  activeResult.scan_result === 'suspicious' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                  'bg-red-500/10 text-red-400 border-red-500/20'
                }`}>
                  {activeResult.scan_result === 'safe' ? "SAFE" : activeResult.scan_result === 'suspicious' ? "SUSPICIOUS" : "MALWARE DETECTED"}
                </span>
              </div>

              {/* Progress Risk score */}
              <div className="text-center space-y-2 py-2">
                <div className="relative inline-flex items-center justify-center">
                  <div className="w-24 h-24 rounded-full border-4 border-slate-800 flex flex-col justify-center items-center">
                    <p className={`text-2xl font-bold font-mono ${
                      activeResult.risk_score <= 25 ? 'text-emerald-400' :
                      activeResult.risk_score <= 50 ? 'text-yellow-400' :
                      activeResult.risk_score <= 75 ? 'text-orange-400' : 'text-red-400'
                    }`}>{activeResult.risk_score}%</p>
                    <p className="text-[8px] text-slate-500 uppercase tracking-wider font-bold">Threat Index</p>
                  </div>
                </div>
                <p className="text-xs text-slate-350 font-semibold">{activeResult.file_name}</p>
              </div>

              <div className="space-y-2.5 text-xs">
                {[
                  { label: "SHA256 Hash", val: activeResult.file_hash_sha256 ? activeResult.file_hash_sha256.slice(0, 16) + "..." : "—" },
                  { label: "MD5 Hash", val: activeResult.file_hash_md5 ? activeResult.file_hash_md5.slice(0, 16) + "..." : "—" },
                  { label: "Classifier Model", val: "MalwareClassifier V3" },
                  { label: "AI Confidence Predict", val: `${activeResult.ai_confidence}%` },
                  { label: "Threat Category", val: activeResult.threat_type || "None" },
                  { label: "Quarantine Status", val: activeResult.quarantine_status.toUpperCase() }
                ].map((item, idx) => (
                  <div key={idx} className="flex justify-between items-center border-b border-slate-850 pb-1.5">
                    <span className="text-slate-450">{item.label}</span>
                    <span className="font-bold text-white font-mono">{item.val}</span>
                  </div>
                ))}
              </div>

              {/* Security actions on threat */}
              {activeResult.scan_result !== "safe" && (
                <div className="space-y-2 pt-2">
                  {activeResult.quarantine_status !== "quarantined" ? (
                    <button
                      onClick={() => handleQuarantineFile(activeResult.id)}
                      className="w-full h-9 rounded-lg bg-orange-600 hover:bg-orange-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                    >
                      <ShieldX className="w-3.5 h-3.5" /> Quarantine Infected File
                    </button>
                  ) : (
                    <div className="p-3 text-center rounded-lg bg-orange-500/10 border border-orange-500/20 text-orange-450 text-[11px] font-mono">
                      🔒 File Quarantined and Isolated.
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-[#0F172A] text-slate-500 font-mono text-xs h-full flex flex-col justify-center items-center space-y-3 min-h-[300px]">
              <File className="w-8 h-8 text-slate-600 animate-pulse" />
              <span>Awaiting binary payload input to analyze threat vector.</span>
            </div>
          )}
        </div>
      </div>

      {/* Directory Search & Table */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3.5 top-3 w-4 h-4 text-slate-500" />
            <input
              value={searchQuery}
              onChange={e => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              placeholder="Search file name, SHA256 hashes, threats..."
              className={inputCls + " pl-10 h-10"}
            />
          </div>
          <div className="grid grid-cols-2 md:flex gap-3">
            <div>
              <select value={filterThreat} onChange={e => { setFilterThreat(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Threat Types</option>
                <option value="None">None</option>
                <option value="Trojan">Trojan</option>
                <option value="Suspicious Script">Suspicious Script</option>
                <option value="Macro Malware">Macro Malware</option>
                <option value="Android Exploit">Android Exploit</option>
              </select>
            </div>
            <button
              onClick={() => { setSearchQuery(""); setFilterThreat("All"); setCurrentPage(1); }}
              className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-350 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono"
            >
              Reset Filter
            </button>
          </div>
        </div>

        {/* Table */}
        <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[200px]">
          {loading ? (
            <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
          ) : paginatedScans.length === 0 ? (
            <div className="py-20 text-center text-slate-500 font-mono text-xs">No file scans history matches filters.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                    <th className="py-3 px-4">File Name</th>
                    <th className="py-3 px-4">Type</th>
                    <th className="py-3 px-4">Size (Bytes)</th>
                    <th className="py-3 px-4">Threat</th>
                    <th className="py-3 px-4">Risk Score</th>
                    <th className="py-3 px-4">Confidence</th>
                    <th className="py-3 px-4">Quarantine</th>
                    <th className="py-3 px-4">Result</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-transparent">
                  {paginatedScans.map(s => (
                    <tr key={s.id} className="hover:bg-slate-800/25 transition-colors group">
                      <td className="py-3.5 px-4 font-semibold text-white max-w-sm truncate">
                        <div>
                          <p>{s.file_name}</p>
                          <p className="text-[10px] font-normal text-slate-500 mt-0.5 font-mono">{s.file_hash_sha256 ? s.file_hash_sha256.slice(0, 24) + "..." : "—"}</p>
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-450 text-[10px]">{s.file_type}</td>
                      <td className="py-3.5 px-4 font-mono text-slate-400">{s.file_size.toLocaleString()} B</td>
                      <td className="py-3.5 px-4 font-mono text-slate-400">{s.threat_type || "None"}</td>
                      <td className="py-3.5 px-4">
                        <span className={`font-mono font-bold ${
                          s.risk_score <= 25 ? 'text-emerald-450' :
                          s.risk_score <= 50 ? 'text-yellow-450' :
                          s.risk_score <= 75 ? 'text-orange-450' : 'text-red-400'
                        }`}>{s.risk_score}%</span>
                      </td>
                      <td className="py-3.5 px-4 text-slate-400 font-mono">{s.ai_confidence}%</td>
                      <td className="py-3.5 px-4 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                          s.quarantine_status === 'quarantined' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/20' : 'text-slate-500'
                        }`}>
                          {s.quarantine_status.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                          s.scan_result === 'safe' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                          s.scan_result === 'suspicious' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                          'bg-red-500/10 text-red-400 border-red-500/20'
                        }`}>
                          {s.scan_result.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right relative">
                        <div className="inline-block text-left">
                          <button onClick={() => setActiveDropdownId(activeDropdownId === `file-${s.id}` ? null : `file-${s.id}`)}
                            className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                            <MoreVertical className="w-4 h-4" />
                          </button>
                          {activeDropdownId === `file-${s.id}` && (
                            <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs">
                              <button onClick={() => { setSelectedReport(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Eye className="w-3.5 h-3.5" /> View Report</button>
                              <button onClick={() => { handleCopyHash(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Copy className="w-3.5 h-3.5" /> Copy Hash</button>
                              {s.scan_result !== "safe" && s.quarantine_status !== "quarantined" && (
                                <button onClick={() => { handleQuarantineFile(s.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-orange-500/10 text-orange-400 flex items-center gap-2 cursor-pointer text-left"><Lock className="w-3.5 h-3.5" /> Quarantine File</button>
                              )}
                              <hr className="border-slate-800 my-1" />
                              <button onClick={() => { handleDeleteScan(s.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer text-left"><Trash className="w-3.5 h-3.5" /> Delete Scan</button>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Directory Pagination */}
        {filteredScans.length > itemsPerPage && (
          <div className="flex items-center justify-between text-xs text-slate-455 font-mono">
            <span>Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, filteredScans.length)} of {filteredScans.length} Scans</span>
            <div className="flex gap-1.5">
              <button disabled={currentPage === 1} onClick={() => setCurrentPage(currentPage - 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Previous</button>
              {Array.from({ length: totalPages }, (_, i) => (
                <button key={i} onClick={() => setCurrentPage(i + 1)} className={`w-8 h-8 rounded-lg cursor-pointer border ${currentPage === i + 1 ? "bg-blue-600 text-white border-blue-500" : "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"}`}>{i + 1}</button>
              ))}
              <button disabled={currentPage === totalPages} onClick={() => setCurrentPage(currentPage + 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Next</button>
            </div>
          </div>
        )}
      </div>

      {/* Analytics block */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Chart A: Line daily scan trend */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Daily File Scans Trend</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Line type="monotone" dataKey="Scans" stroke="#EC4899" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Chart B: Donut Threat Categories */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Detected Malware Categories</h3>
          <div className="h-48">
            {threatCategoriesData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={threatCategoriesData} cx="50%" cy="50%" innerRadius={35} outerRadius={55} paddingAngle={2} dataKey="value" nameKey="name" label={({ name }) => name}>
                    {threatCategoriesData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No malware detected.</div>
            )}
          </div>
        </div>

        {/* Chart C: Bar Risk distribution */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Risk Score Distribution</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskDistributionData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Bar dataKey="count" fill="#8B5CF6" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>

      {/* Details modal popup */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-cyan-400">
                <Database className="w-4 h-4" />
                <h2 className="text-sm font-bold text-white font-sans">Malware Security Report</h2>
              </div>
              <button onClick={() => setSelectedReport(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            
            <div className="space-y-3 py-1">
              {[
                { label: "File Name", val: selectedReport.file_name },
                { label: "MIME Type", val: selectedReport.file_type || "—" },
                { label: "File Size", val: `${(selectedReport.file_size / 1024).toFixed(1)} KB` },
                {
                  label: "Risk Index",
                  val: (
                    <span className={`font-bold ${
                      selectedReport.risk_score <= 25 ? 'text-emerald-450' :
                      selectedReport.risk_score <= 50 ? 'text-yellow-450' :
                      selectedReport.risk_score <= 75 ? 'text-orange-450' : 'text-red-400'
                    }`}>{selectedReport.risk_score}% Risk</span>
                  )
                },
                { label: "AI Confidence Predict", val: `${selectedReport.ai_confidence}%` },
                { label: "Malware Family", val: selectedReport.threat_type || "None" },
                { label: "SHA256 Hash", val: selectedReport.file_hash_sha256 || "—" },
                { label: "MD5 Hash", val: selectedReport.file_hash_md5 || "—" },
                { label: "Quarantine Status", val: selectedReport.quarantine_status.toUpperCase() },
                { label: "Scan Timestamp", val: new Date(selectedReport.scan_time).toLocaleString() }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2">
                  <span className="text-slate-455 font-semibold font-sans pr-4">{item.label}</span>
                  <span className="text-white font-bold text-right font-mono max-w-[200px] break-words">{item.val}</span>
                </div>
              ))}
            </div>

            <div className="flex justify-end pt-2">
              <button onClick={() => setSelectedReport(null)} className={btnSecondary}>Close</button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
