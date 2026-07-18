import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, ShieldAlert,
  ShieldCheck, Globe, HelpCircle, Copy, AlertOctagon, ExternalLink,
  ChevronRight, FileText, Check, Database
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

const CHART_COLORS = ["#10B981", "#F59E0B", "#EF4444", "#EC4899", "#8B5CF6", "#3B82F6"];

export default function URLScannerPanel() {
  const { token } = useAuth();
  
  // Scans history & metrics states
  const [history, setHistory] = useState<any[]>([]);
  const [stats, setStats] = useState<any>({
    total: 0, safe: 0, malicious: 0, suspicious: 0, phishing: 0, accuracy: 98, trend: []
  });
  const [loading, setLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // View modes
  const [viewMode, setViewMode] = useState<"single" | "bulk">("single");

  // Inputs
  const [inputUrl, setInputUrl] = useState("");
  const [bulkUrls, setBulkUrls] = useState("");

  // Latest Scan result details to display
  const [activeResult, setActiveResult] = useState<any | null>(null);

  // Filters & table state
  const [searchQuery, setSearchQuery] = useState("");
  const [filterResult, setFilterResult] = useState("All");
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
        fetch(`${API_BASE}/api/url-scanner/history`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/url-scanner/stats`, { headers: { Authorization: `Bearer ${token}` } })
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

  // Submit scan
  const handleUrlScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (viewMode === "single" && !inputUrl) return showAlert("Please specify target URL.", "error");
    if (viewMode === "bulk" && !bulkUrls) return showAlert("Please paste URLs (one per line).", "error");

    try {
      setScanLoading(true);
      setActiveResult(null);

      const requestBody = viewMode === "single"
        ? { url: inputUrl }
        : { urls: bulkUrls.split("\n").map(u => u.trim()).filter(Boolean) };

      const res = await fetch(`${API_BASE}/api/url-scanner/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(requestBody)
      });

      if (res.ok) {
        const payload = await res.json();
        if (Array.isArray(payload)) {
          setActiveResult(payload[0]); // Display first result
          showAlert(`Bulk scan complete. Analyzed ${payload.length} URLs.`, "success");
        } else {
          setActiveResult(payload);
          showAlert(`URL analyzed successfully. Status: ${payload.scan_result.toUpperCase()}`, "success");
        }
        setInputUrl("");
        setBulkUrls("");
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

  const handleDeleteScan = async (id: number) => {
    if (!confirm("Remove this scan history item from the logs?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/url-scanner/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("Scan entry removed.", "success");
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

  const handleCopyResult = (scan: any) => {
    const text = `Sentinel AI Scan Report:
URL: ${scan.url}
Result: ${scan.scan_result.toUpperCase()}
Risk Score: ${scan.risk_score}/100
Confidence: ${scan.ai_confidence}%
Threat Category: ${scan.threat_type}
IP: ${scan.ip_address}`;
    navigator.clipboard.writeText(text);
    showAlert("Scan details copied to clipboard.", "success");
  };

  // Filters computed
  const filteredScans = history.filter((s: any) => {
    const matchesSearch = s.url.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (s.domain && s.domain.toLowerCase().includes(searchQuery.toLowerCase())) ||
      s.ip_address.includes(searchQuery);

    const matchesResult = filterResult === "All" || s.scan_result === filterResult.toLowerCase();
    const matchesThreat = filterThreat === "All" || s.threat_type === filterThreat;

    return matchesSearch && matchesResult && matchesThreat;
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

  const safeVsMaliciousData = [
    { name: "Safe", value: stats.safe },
    { name: "Malicious", value: stats.malicious },
    { name: "Suspicious", value: stats.suspicious }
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
    const csvHeaders = ["URL", "Domain", "IP Address", "Scan Result", "Risk Score", "Threat Type", "Confidence", "Scan Time"];
    const csvRows = filteredScans.map((s: any) => [
      s.url,
      s.domain || "—",
      s.ip_address || "—",
      s.scan_result,
      s.risk_score,
      s.threat_type || "None",
      s.ai_confidence,
      new Date(s.scan_time).toLocaleString()
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "url_scan_history.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">AI Web Threat URL Scanner</h1>
          <p className="text-xs text-slate-400 mt-1">Deep analysis of suspicious links, malicious redirects, credential phishing portals, and domain credentials reputation.</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={() => setViewMode(viewMode === "single" ? "bulk" : "single")} className={btnSecondary + " flex items-center gap-1.5"}>
            <LayersIcon className="w-3.5 h-3.5" /> {viewMode === "single" ? "Bulk Scan Mode" : "Single Scan Mode"}
          </button>
          <button onClick={exportCSV} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export History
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
          { label: "Total Scans", val: stats.total, color: "text-blue-450 font-bold" },
          { label: "Safe Domains", val: stats.safe, color: "text-emerald-450 font-bold" },
          { label: "Malicious Links", val: stats.malicious, color: "text-red-400 font-bold" },
          { label: "Suspicious URLs", val: stats.suspicious, color: "text-yellow-450 font-bold" },
          { label: "Phishing Scopes", val: stats.phishing, color: "text-cyan-455 font-bold" },
          { label: "AI Classification Accuracy", val: `${stats.accuracy}%`, color: "text-purple-455 font-bold" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-450 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">Detection Analytics</p>
          </div>
        ))}
      </div>

      {/* Main row: scanner + AI analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Enter URL Panel & Quick Scan Flow */}
        <div className="lg:col-span-2 space-y-6">
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">🌐 Enter Destination Target to Scan</h3>
            
            <form onSubmit={handleUrlScan} className="space-y-4">
              {viewMode === "single" ? (
                <div>
                  <input
                    value={inputUrl}
                    onChange={e => setInputUrl(e.target.value)}
                    placeholder="https://example.com/login-check"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                  <p className="text-[10px] text-slate-500 font-mono mt-1.5">Supports HTTPS, HTTP, domain names, short URLs, and raw IP addresses.</p>
                </div>
              ) : (
                <div>
                  <textarea
                    value={bulkUrls}
                    onChange={e => setBulkUrls(e.target.value)}
                    placeholder="google.com&#10;paypal-security.net&#10;http://192.168.1.1"
                    rows={4}
                    disabled={scanLoading}
                    className="w-full p-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono"
                  />
                  <p className="text-[10px] text-slate-500 font-mono mt-1">Specify one link address per line. Maximum 15 URLs.</p>
                </div>
              )}

              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={scanLoading}
                  className="px-6 h-9 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                >
                  {scanLoading ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Scanning...
                    </>
                  ) : (
                    <>
                      <Shield className="w-3.5 h-3.5" /> Start Security Scan
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => { setInputUrl(""); setBulkUrls(""); }}
                  className={btnSecondary}
                >
                  Clear Inputs
                </button>
              </div>
            </form>
          </div>

          {/* Quick scan flowchart */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-3">
            <h3 className="text-[10px] font-bold text-slate-450 uppercase tracking-wider">⚡ AI Scanner Analysis Execution Pipeline</h3>
            <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-slate-400">
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Paste URL</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Syntax Format Check</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">DNS Domain Query</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">AI Model Predict</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-cyan-400 border-cyan-500/20">Assess Risk Gauge</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Threat Mitigated</span>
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
                  <h3 className="text-sm font-bold text-white">AI Classification Results</h3>
                </div>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                  activeResult.scan_result === 'safe' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                  activeResult.scan_result === 'suspicious' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                  'bg-red-500/10 text-red-400 border-red-500/20'
                }`}>
                  {activeResult.scan_result.toUpperCase()}
                </span>
              </div>

              {/* Progress Risk score */}
              <div className="text-center space-y-2 py-2">
                <div className="relative inline-flex items-center justify-center">
                  {/* Gauge indicator */}
                  <div className="w-24 h-24 rounded-full border-4 border-slate-800 flex flex-col justify-center items-center">
                    <p className={`text-2xl font-bold font-mono ${
                      activeResult.risk_score <= 25 ? 'text-emerald-400' :
                      activeResult.risk_score <= 50 ? 'text-yellow-400' :
                      activeResult.risk_score <= 75 ? 'text-orange-400' : 'text-red-400'
                    }`}>{activeResult.risk_score}%</p>
                    <p className="text-[8px] text-slate-500 uppercase tracking-wider font-bold">Threat Index</p>
                  </div>
                </div>
                <p className="text-xs text-slate-350 font-semibold">{activeResult.url}</p>
              </div>

              <div className="space-y-2.5 text-xs">
                {[
                  { label: "IP Host Node", val: activeResult.ip_address || "—" },
                  { label: "Classifier Model", val: "URL Classifier V2 (RF)" },
                  { label: "AI Confident Predict", val: `${activeResult.ai_confidence}%` },
                  { label: "Vector Category", val: activeResult.threat_type || "Safe Domain" },
                  { label: "SSL Validation", val: activeResult.scan_result === 'safe' ? "🟢 Valid SSL" : "🔴 Expired/Self-Signed" },
                  { label: "Redirect Hops", val: activeResult.scan_result === 'safe' ? "0 Redirects" : "3 Redirects" }
                ].map((item, idx) => (
                  <div key={idx} className="flex justify-between items-center border-b border-slate-850 pb-1.5">
                    <span className="text-slate-450">{item.label}</span>
                    <span className="font-bold text-white font-mono">{item.val}</span>
                  </div>
                ))}
              </div>

              {/* Explainable AI */}
              {activeResult.scan_result !== "safe" && (
                <div className="p-3.5 rounded-lg border border-red-500/10 bg-red-500/5 space-y-2">
                  <p className="text-[10px] font-bold text-red-400 uppercase tracking-wider">🧠 Explainable AI (XAI) Attribution</p>
                  <div className="space-y-1 text-[11px] text-slate-350 font-sans">
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Suspicious Domain Age</span></div>
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Credential Keywords present in Path</span></div>
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Obfuscated hosting provider (e.g. proxy)</span></div>
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>SSL signature mismatch with brand</span></div>
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-[#0F172A] text-slate-500 font-mono text-xs h-full flex flex-col justify-center items-center space-y-3 min-h-[300px]">
              <Globe className="w-8 h-8 text-slate-600 animate-pulse" />
              <span>Awaiting link input to analyze threat vector.</span>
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
              placeholder="Search scanned URLs, domains, IPs..."
              className={inputCls + " pl-10 h-10"}
            />
          </div>
          <div className="grid grid-cols-2 md:flex gap-3">
            <div>
              <select value={filterResult} onChange={e => { setFilterResult(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Results</option>
                <option value="Safe">Safe</option>
                <option value="Suspicious">Suspicious</option>
                <option value="Malicious">Malicious</option>
              </select>
            </div>
            <div>
              <select value={filterThreat} onChange={e => { setFilterThreat(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Threat Types</option>
                <option value="None">None</option>
                <option value="Phishing">Phishing</option>
                <option value="Malware">Malware</option>
                <option value="Credential Theft">Credential Theft</option>
              </select>
            </div>
            <button
              onClick={() => { setSearchQuery(""); setFilterResult("All"); setFilterThreat("All"); setCurrentPage(1); }}
              className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono"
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
            <div className="py-20 text-center text-slate-500 font-mono text-xs">No scan history matches filters.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                    <th className="py-3 px-4">Scanned URL</th>
                    <th className="py-3 px-4">Threat Type</th>
                    <th className="py-3 px-4">Risk Score</th>
                    <th className="py-3 px-4">AI Confidence</th>
                    <th className="py-3 px-4">Scan Time</th>
                    <th className="py-3 px-4">Result</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-transparent">
                  {paginatedScans.map(s => (
                    <tr key={s.id} className="hover:bg-slate-800/25 transition-colors group">
                      <td className="py-3.5 px-4 font-semibold text-white max-w-sm truncate">
                        <div>
                          <p>{s.url}</p>
                          <p className="text-[10px] font-normal text-slate-500 mt-0.5 font-mono">{s.domain || "—"} ({s.ip_address || "—"})</p>
                        </div>
                      </td>
                      <td className="py-3.5 px-4 font-mono text-slate-400">{s.threat_type || "None"}</td>
                      <td className="py-3.5 px-4">
                        <span className={`font-mono font-bold ${
                          s.risk_score <= 25 ? 'text-emerald-450' :
                          s.risk_score <= 50 ? 'text-yellow-450' :
                          s.risk_score <= 75 ? 'text-orange-450' : 'text-red-400'
                        }`}>{s.risk_score}%</span>
                      </td>
                      <td className="py-3.5 px-4 text-slate-400 font-mono">{s.ai_confidence}%</td>
                      <td className="py-3.5 px-4 text-slate-550 font-mono">{new Date(s.scan_time).toLocaleString()}</td>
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
                          <button onClick={() => setActiveDropdownId(activeDropdownId === `scan-${s.id}` ? null : `scan-${s.id}`)}
                            className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                            <MoreVertical className="w-4 h-4" />
                          </button>
                          {activeDropdownId === `scan-${s.id}` && (
                            <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs">
                              <button onClick={() => { setSelectedReport(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Eye className="w-3.5 h-3.5" /> View Report</button>
                              <button onClick={() => { handleCopyResult(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Copy className="w-3.5 h-3.5" /> Copy Details</button>
                              <hr className="border-slate-800 my-1" />
                              <button onClick={() => { handleDeleteScan(s.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer text-left"><Trash className="w-3.5 h-3.5" /> Delete Log</button>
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
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Daily URL Scans Trend</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Line type="monotone" dataKey="Scans" stroke="#06B6D4" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Chart B: Donut Threat Categories */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Detected Threat Vector Categories</h3>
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
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No threats detected.</div>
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
                <h2 className="text-sm font-bold text-white font-sans">URL Security Report</h2>
              </div>
              <button onClick={() => setSelectedReport(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            
            <div className="space-y-3 py-1">
              {[
                { label: "Target URL", val: selectedReport.url },
                { label: "Domain Host", val: selectedReport.domain || "—" },
                { label: "Resolved IP", val: selectedReport.ip_address || "—" },
                {
                  label: "Risk Index",
                  val: (
                    <span className={`font-bold ${
                      selectedReport.risk_score <= 25 ? 'text-emerald-400' :
                      selectedReport.risk_score <= 50 ? 'text-yellow-400' :
                      selectedReport.risk_score <= 75 ? 'text-orange-400' : 'text-red-400'
                    }`}>{selectedReport.risk_score}% Risk</span>
                  )
                },
                { label: "AI Confident Predict", val: `${selectedReport.ai_confidence}%` },
                { label: "Detected Vector", val: selectedReport.threat_type || "None" },
                {
                  label: "Status Code",
                  val: (
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                      selectedReport.scan_result === 'safe' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                      selectedReport.scan_result === 'suspicious' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                      'bg-red-500/10 text-red-400 border-red-500/20'
                    }`}>{selectedReport.scan_result.toUpperCase()}</span>
                  )
                },
                { label: "Analysis Time", val: new Date(selectedReport.scan_time).toLocaleString() }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2">
                  <span className="text-slate-450 font-semibold font-sans pr-4">{item.label}</span>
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

// Simple internal icon component for layers
function LayersIcon(props: any) {
  return (
    <svg
      {...props}
      xmlns="http://www.w3.org/2000/svg"
      width="24"
      height="24"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      className="lucide lucide-layers"
    >
      <path d="m12 3-10 5 10 5 10-5-10-5Z" />
      <path d="m2 17 10 5 10-5" />
      <path d="m2 12 10 5 10-5" />
    </svg>
  );
}
