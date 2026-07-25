import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  ShieldAlert, ShieldCheck, ShieldX, AlertOctagon, AlertTriangle, Clock,
  RefreshCw, Download, Filter, Search, Eye, CheckCircle, Trash2, X,
  ChevronLeft, ChevronRight, Activity, Terminal, ArrowUpRight, Cpu,
  FileSpreadsheet, Sparkles, Send, Layers, BarChart2, PieChart as PieIcon,
  Check, Play, ArrowRight, Shield, Globe, Lock
} from "lucide-react";
import {
  AreaChart, Area, LineChart, Line, BarChart, Bar, PieChart, Pie, Cell,
  ResponsiveContainer, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend
} from "recharts";

interface ThreatRecord {
  id: string;
  db_id: number;
  table_source: string;
  threat_name: string;
  threat_type: string;
  source: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Safe" | "Info";
  risk_score: number;
  ai_confidence: number;
  detected_time: string;
  status: "Blocked" | "Quarantined" | "Resolved" | "Pending" | "Active" | "Safe" | "Under Review";
  recommended_action: string;
  affected_resource: string;
  details: string;
}

interface SummaryStats {
  total: number;
  critical: number;
  highRisk: number;
  resolved: number;
  pending: number;
  blocked: number;
}

interface AIAnalysis {
  mostCommonThreat: string;
  highestRiskThreat: string;
  latestPrediction: string;
  securityRecommendation: string;
  futureRiskLevel: string;
}

const CATEGORY_COLORS = ["#3B82F6", "#EF4444", "#F59E0B", "#10B981", "#8B5CF6", "#EC4899"];

export default function MyThreatHistory({ handleTabClick }: { handleTabClick?: (tab: string) => void }) {
  const { token } = useAuth();

  // Primary Data States
  const [threats, setThreats] = useState<ThreatRecord[]>([]);
  const [summary, setSummary] = useState<SummaryStats>({
    total: 0, critical: 0, highRisk: 0, resolved: 0, pending: 0, blocked: 0
  });
  const [chartsData, setChartsData] = useState<any>({
    threatTrend: [], threatCategories: [], severityDistribution: []
  });
  const [aiAnalysis, setAiAnalysis] = useState<AIAnalysis>({
    mostCommonThreat: "Loading...",
    highestRiskThreat: "Loading...",
    latestPrediction: "Loading...",
    securityRecommendation: "Loading...",
    futureRiskLevel: "Loading..."
  });

  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [toastMessage, setToastMessage] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Search & Filter States
  const [showFilterPanel, setShowFilterPanel] = useState<boolean>(true);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [filterType, setFilterType] = useState<string>("all");
  const [filterSeverity, setFilterSeverity] = useState<string>("all");
  const [filterStatus, setFilterStatus] = useState<string>("all");
  const [filterSource, setFilterSource] = useState<string>("all");
  const [filterDateRange, setFilterDateRange] = useState<string>("all");

  // Selected Threat Drawer
  const [selectedThreat, setSelectedThreat] = useState<ThreatRecord | null>(null);
  const [showDrawer, setShowDrawer] = useState<boolean>(false);
  const [showExportModal, setShowExportModal] = useState<boolean>(false);

  // Pagination
  const [currentPage, setCurrentPage] = useState<number>(1);
  const itemsPerPage = 8;

  // Auto Refresh Interval (15s)
  useEffect(() => {
    fetchThreatHistory();
    const interval = setInterval(() => {
      fetchThreatHistory(true);
    }, 15000);
    return () => clearInterval(interval);
  }, [token]);

  const showToast = (text: string, type: "success" | "error" = "success") => {
    setToastMessage({ text, type });
    setTimeout(() => setToastMessage(null), 4000);
  };

  const fetchThreatHistory = async (isBackground = false) => {
    if (!token) return;
    if (!isBackground) setLoading(true);
    setRefreshing(true);

    try {
      const queryParams = new URLSearchParams();
      if (searchQuery) queryParams.append("search", searchQuery);
      if (filterType !== "all") queryParams.append("threat_type", filterType);
      if (filterSeverity !== "all") queryParams.append("severity", filterSeverity);
      if (filterStatus !== "all") queryParams.append("status", filterStatus);
      if (filterSource !== "all") queryParams.append("source", filterSource);
      if (filterDateRange !== "all") queryParams.append("date_range", filterDateRange);

      const res = await fetch(`${API_BASE}/api/user-threat-history?${queryParams.toString()}`, {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        const data = await res.json();
        setThreats(data.threats || []);
        setSummary(data.summary || { total: 0, critical: 0, highRisk: 0, resolved: 0, pending: 0, blocked: 0 });
        setChartsData(data.charts || { threatTrend: [], threatCategories: [], severityDistribution: [] });
        if (data.aiAnalysis) setAiAnalysis(data.aiAnalysis);
      } else {
        showToast("Failed to fetch threat history from security gateway.", "error");
      }
    } catch (err: any) {
      showToast(`Network error: ${err.message}`, "error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  const handleApplyFilters = () => {
    fetchThreatHistory();
    setCurrentPage(1);
    showToast("Filters applied successfully.");
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterType("all");
    setFilterSeverity("all");
    setFilterStatus("all");
    setFilterSource("all");
    setFilterDateRange("all");
    setTimeout(() => {
      fetchThreatHistory();
      setCurrentPage(1);
      showToast("Filters reset to default.");
    }, 50);
  };

  const handleUpdateStatus = async (threatId: string, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/user-threat-history/${threatId}/status`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });

      if (res.ok) {
        showToast(`Threat ${threatId} status updated to ${newStatus}.`);
        fetchThreatHistory(true);
        if (selectedThreat && selectedThreat.id === threatId) {
          setSelectedThreat(prev => prev ? { ...prev, status: newStatus as any } : null);
        }
      } else {
        showToast("Failed to update threat status.", "error");
      }
    } catch (err: any) {
      showToast(`Error updating status: ${err.message}`, "error");
    }
  };

  const handleRescanThreat = async (threatId: string) => {
    try {
      showToast(`Initiating automated AI re-scan for threat ${threatId}...`);
      const res = await fetch(`${API_BASE}/api/user-threat-history/${threatId}/rescan`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        showToast(`Re-scan completed for ${threatId}. Telemetry updated.`);
        fetchThreatHistory(true);
      } else {
        showToast("Failed to perform re-scan.", "error");
      }
    } catch (err: any) {
      showToast(`Re-scan error: ${err.message}`, "error");
    }
  };

  const handleDeleteThreat = async (threatId: string) => {
    if (!window.confirm("Are you sure you want to remove this threat record from your history?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/user-threat-history/${threatId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        showToast(`Threat record ${threatId} deleted successfully.`);
        if (showDrawer && selectedThreat?.id === threatId) setShowDrawer(false);
        fetchThreatHistory();
      } else {
        showToast("Failed to delete threat record.", "error");
      }
    } catch (err: any) {
      showToast(`Delete error: ${err.message}`, "error");
    }
  };

  const handleExport = (format: "pdf" | "excel" | "csv") => {
    if (format === "csv") {
      window.open(`${API_BASE}/api/user-threat-history/export/csv?token=${token}`, "_blank");
      showToast("Downloading Threat History CSV export...");
    } else if (format === "excel") {
      window.open(`${API_BASE}/api/user-threat-history/export/csv?token=${token}`, "_blank");
      showToast("Downloading Excel compatible CSV export...");
    } else {
      window.open(`${API_BASE}/api/user-threat-reports?token=${token}`, "_blank");
      showToast("Generating PDF Threat Report...");
    }
    setShowExportModal(false);
  };

  // Pagination Logic
  const totalPages = Math.ceil(threats.length / itemsPerPage) || 1;
  const paginatedThreats = threats.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);

  const getSeverityBadge = (severity: string) => {
    switch (severity) {
      case "Critical":
        return "bg-red-500/10 text-red-400 border-red-500/30";
      case "High":
        return "bg-orange-500/10 text-orange-400 border-orange-500/30";
      case "Medium":
        return "bg-amber-500/10 text-amber-400 border-amber-500/30";
      case "Low":
        return "bg-blue-500/10 text-blue-400 border-blue-500/30";
      default:
        return "bg-emerald-500/10 text-emerald-400 border-emerald-500/30";
    }
  };

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "Blocked":
        return "bg-red-500/15 text-red-400 border-red-500/30";
      case "Quarantined":
        return "bg-purple-500/15 text-purple-400 border-purple-500/30";
      case "Resolved":
      case "Safe":
        return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
      case "Under Review":
      case "Pending":
        return "bg-amber-500/15 text-amber-400 border-amber-500/30";
      default:
        return "bg-slate-800 text-slate-300 border-slate-700";
    }
  };

  return (
    <div className="space-y-6 font-sans text-slate-100 select-none pb-12">

      {/* TOAST NOTIFICATION */}
      {toastMessage && (
        <div className={`fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl border shadow-2xl flex items-center gap-3 backdrop-blur-md animate-in fade-in slide-in-from-bottom-5 font-mono text-xs ${
          toastMessage.type === "error" ? "bg-red-950/90 border-red-500/50 text-red-200" : "bg-emerald-950/90 border-emerald-500/50 text-emerald-200"
        }`}>
          {toastMessage.type === "error" ? <AlertOctagon className="w-4 h-4 text-red-400 shrink-0" /> : <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />}
          <span>{toastMessage.text}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-[#0F172A] p-6 rounded-2xl border border-[#334155]/60 shadow-xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-blue-600/5 rounded-full blur-3xl pointer-events-none" />
        
        <div>
          <div className="text-xs font-mono text-slate-400 flex items-center gap-2">
            <span>Dashboard</span>
            <span className="text-slate-600">/</span>
            <span>Security Center</span>
            <span className="text-slate-600">/</span>
            <span className="text-cyan-400 font-semibold">My Threat History</span>
          </div>
          <h1 className="text-2xl font-black text-white tracking-wide mt-1.5 flex items-center gap-3 font-mono">
            <ShieldAlert className="w-7 h-7 text-cyan-400" />
            MY THREAT HISTORY
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-xl">
            Personal Threat Investigation Center — monitor, filter, analyze, and resolve all threat indicators detected across your account.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => fetchThreatHistory()}
            disabled={refreshing}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-white text-xs font-mono font-semibold transition-all cursor-pointer disabled:opacity-50"
            title="Refresh threat history data"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`} />
            <span>{refreshing ? "Updating..." : "Refresh"}</span>
          </button>

          <button
            onClick={() => setShowExportModal(true)}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-mono font-semibold shadow-[0_0_15px_rgba(37,99,235,0.3)] transition-all cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export History</span>
          </button>

          <button
            onClick={() => setShowFilterPanel(!showFilterPanel)}
            className={`flex items-center gap-2 px-3.5 py-2 rounded-xl border text-xs font-mono font-semibold transition-all cursor-pointer ${
              showFilterPanel ? "bg-cyan-500/15 border-cyan-500/40 text-cyan-300" : "bg-slate-800/80 border-slate-700 text-slate-300 hover:text-white"
            }`}
          >
            <Filter className="w-3.5 h-3.5" />
            <span>Filter</span>
          </button>
        </div>
      </div>

      {/* 📊 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        
        {/* Card 1: Total Threats */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-slate-700 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Total Threats</span>
            <div className="p-2 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-white font-mono mt-2">{summary.total}</div>
          <span className="text-[10px] text-slate-500 font-mono">Scanned across account</span>
        </div>

        {/* Card 2: Critical Threats */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-red-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Critical Threats</span>
            <div className="p-2 rounded-lg bg-red-500/10 text-red-400 border border-red-500/20">
              <AlertOctagon className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-red-400 font-mono mt-2">{summary.critical}</div>
          <span className="text-[10px] text-red-400/70 font-mono">Risk score ≥ 80</span>
        </div>

        {/* Card 3: High Risk */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-orange-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">High Risk</span>
            <div className="p-2 rounded-lg bg-orange-500/10 text-orange-400 border border-orange-500/20">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-orange-400 font-mono mt-2">{summary.highRisk}</div>
          <span className="text-[10px] text-orange-400/70 font-mono">Risk score 60 - 79</span>
        </div>

        {/* Card 4: Resolved Threats */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-emerald-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Resolved</span>
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <CheckCircle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-emerald-400 font-mono mt-2">{summary.resolved}</div>
          <span className="text-[10px] text-emerald-400/70 font-mono">Mitigated & cleared</span>
        </div>

        {/* Card 5: Pending Threats */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-amber-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Pending</span>
            <div className="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
              <Clock className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-amber-400 font-mono mt-2">{summary.pending}</div>
          <span className="text-[10px] text-amber-400/70 font-mono">Awaiting user review</span>
        </div>

        {/* Card 6: Blocked Threats */}
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-purple-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Blocked</span>
            <div className="p-2 rounded-lg bg-purple-500/10 text-purple-400 border border-purple-500/20">
              <ShieldX className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-purple-400 font-mono mt-2">{summary.blocked}</div>
          <span className="text-[10px] text-purple-400/70 font-mono">Quarantined / Firewalled</span>
        </div>

      </div>

      {/* 🔍 3) SEARCH & FILTER PANEL */}
      {showFilterPanel && (
        <div className="bg-[#0F172A] p-5 rounded-2xl border border-slate-800 space-y-4 shadow-lg">
          <div className="flex items-center justify-between border-b border-slate-850 pb-3">
            <div className="text-xs font-mono font-bold text-slate-300 flex items-center gap-2">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>SEARCH & ADVANCED THREAT FILTERS</span>
            </div>
            <span className="text-[10px] font-mono text-slate-500">Showing {threats.length} matching threat records</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            
            {/* Search Input */}
            <div className="space-y-1 lg:col-span-2">
              <label className="text-[10px] font-mono text-slate-400 uppercase font-bold">Search Threat...</label>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                <input
                  type="text"
                  placeholder="Threat name, URL, Email, File..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full h-9 pl-9 pr-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white placeholder-slate-500 focus:border-cyan-500 outline-none transition-colors"
                />
              </div>
            </div>

            {/* Threat Type */}
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase font-bold">Threat Type</label>
              <select
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="all">Threat Type ▼ (All)</option>
                <option value="Phishing">Phishing</option>
                <option value="Malware">Malware</option>
                <option value="Credential Theft">Credential Theft</option>
                <option value="Spam">Spam</option>
                <option value="Trojan">Trojan</option>
                <option value="Spoofing">Spoofing</option>
                <option value="Suspicious Script">Suspicious Script</option>
              </select>
            </div>

            {/* Severity */}
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase font-bold">Severity</label>
              <select
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="all">Severity ▼ (All)</option>
                <option value="Critical">🔴 Critical</option>
                <option value="High">🟠 High</option>
                <option value="Medium">🟡 Medium</option>
                <option value="Low">🔵 Low</option>
                <option value="Safe">🟢 Safe / Info</option>
              </select>
            </div>

            {/* Status */}
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase font-bold">Status</label>
              <select
                value={filterStatus}
                onChange={(e) => setFilterStatus(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="all">Status ▼ (All)</option>
                <option value="Blocked">Blocked</option>
                <option value="Quarantined">Quarantined</option>
                <option value="Resolved">Resolved</option>
                <option value="Pending">Pending</option>
                <option value="Under Review">Under Review</option>
              </select>
            </div>

            {/* Scan Source */}
            <div className="space-y-1">
              <label className="text-[10px] font-mono text-slate-400 uppercase font-bold">Source</label>
              <select
                value={filterSource}
                onChange={(e) => setFilterSource(e.target.value)}
                className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white outline-none focus:border-cyan-500 cursor-pointer"
              >
                <option value="all">Source ▼ (All)</option>
                <option value="URL Scanner">URL Scanner</option>
                <option value="Email Scanner">Email Scanner</option>
                <option value="File Scanner">File Scanner</option>
                <option value="SOC Core">SOC Core</option>
              </select>
            </div>

          </div>

          <div className="flex items-center justify-between pt-2 border-t border-slate-850">
            <div className="flex items-center gap-2">
              <span className="text-[10px] font-mono text-slate-500">Date Range Filter:</span>
              {["all", "today", "7days", "30days"].map((d) => (
                <button
                  key={d}
                  onClick={() => setFilterDateRange(d)}
                  className={`px-2.5 py-1 rounded text-[10px] font-mono transition-colors cursor-pointer ${
                    filterDateRange === d ? "bg-blue-600 text-white font-bold" : "bg-slate-900 text-slate-400 hover:text-white"
                  }`}
                >
                  {d === "all" ? "All Time" : d === "today" ? "Today" : d === "7days" ? "Last 7 Days" : "Last 30 Days"}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={handleResetFilters}
                className="px-4 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono transition-colors cursor-pointer"
              >
                Reset
              </button>
              <button
                onClick={handleApplyFilters}
                className="px-5 h-8 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-bold shadow-md transition-colors cursor-pointer"
              >
                Apply Filters
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 📋 4) THREAT TABLE */}
      <div className="bg-[#0F172A] rounded-2xl border border-slate-800 shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-850 flex justify-between items-center">
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white font-mono uppercase tracking-wider">Detected Personal Threat Records</h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Page {currentPage} of {totalPages} ({threats.length} Total)
          </span>
        </div>

        {loading ? (
          <div className="py-20 text-center space-y-3 font-mono">
            <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
            <p className="text-xs text-slate-400">Querying threat records from security node engine...</p>
          </div>
        ) : paginatedThreats.length === 0 ? (
          <div className="py-20 text-center space-y-3 font-mono">
            <ShieldCheck className="w-12 h-12 text-emerald-400 mx-auto opacity-70" />
            <h4 className="text-sm font-bold text-white uppercase">No Security Threats Found</h4>
            <p className="text-xs text-slate-400 max-w-sm mx-auto">No threat indicators match your search or filter parameters for this account.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-slate-900/80 text-slate-400 font-mono text-[10px] uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="px-6 py-3.5">Threat Name</th>
                  <th className="px-4 py-3.5">Type</th>
                  <th className="px-4 py-3.5">Source</th>
                  <th className="px-4 py-3.5">Severity</th>
                  <th className="px-4 py-3.5">Risk Score</th>
                  <th className="px-4 py-3.5">Detected Date</th>
                  <th className="px-4 py-3.5">Status</th>
                  <th className="px-6 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 font-sans">
                {paginatedThreats.map((threat) => (
                  <tr key={threat.id} className="hover:bg-slate-900/50 transition-colors">
                    
                    {/* Threat Name */}
                    <td className="px-6 py-4">
                      <div className="font-bold text-white font-mono text-xs max-w-xs truncate" title={threat.threat_name}>
                        {threat.threat_name}
                      </div>
                      <div className="text-[10px] text-slate-500 font-mono truncate max-w-xs">{threat.affected_resource}</div>
                    </td>

                    {/* Threat Type */}
                    <td className="px-4 py-4 font-mono font-medium text-slate-200">
                      {threat.threat_type}
                    </td>

                    {/* Source */}
                    <td className="px-4 py-4">
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-cyan-300">
                        {threat.source}
                      </span>
                    </td>

                    {/* Severity */}
                    <td className="px-4 py-4">
                      <span className={`px-2.5 py-1 rounded-full text-[10px] font-mono font-bold border ${getSeverityBadge(threat.severity)}`}>
                        {threat.severity}
                      </span>
                    </td>

                    {/* Risk Score */}
                    <td className="px-4 py-4">
                      <div className="flex items-center gap-2">
                        <div className="w-16 h-1.5 rounded-full bg-slate-800 overflow-hidden relative">
                          <div
                            className={`h-full rounded-full ${
                              threat.risk_score >= 80 ? "bg-red-500" : threat.risk_score >= 60 ? "bg-orange-500" : threat.risk_score >= 30 ? "bg-amber-500" : "bg-emerald-500"
                            }`}
                            style={{ width: `${threat.risk_score}%` }}
                          />
                        </div>
                        <span className="font-mono text-xs font-bold text-white">{threat.risk_score}/100</span>
                      </div>
                    </td>

                    {/* Detected Date */}
                    <td className="px-4 py-4 font-mono text-[11px] text-slate-400">
                      {new Date(threat.detected_time).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                    </td>

                    {/* Status */}
                    <td className="px-4 py-4">
                      <span className={`px-2.5 py-1 rounded-md text-[10px] font-mono font-bold border ${getStatusBadge(threat.status)}`}>
                        {threat.status}
                      </span>
                    </td>

                    {/* Actions */}
                    <td className="px-6 py-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => { setSelectedThreat(threat); setShowDrawer(true); }}
                          className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 transition-colors cursor-pointer"
                          title="View Details"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleRescanThreat(threat.id)}
                          className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-blue-400 transition-colors cursor-pointer"
                          title="Re-Scan"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleUpdateStatus(threat.id, "Resolved")}
                          className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-emerald-400 transition-colors cursor-pointer"
                          title="Mark as Reviewed / Resolved"
                        >
                          <CheckCircle className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleDeleteThreat(threat.id)}
                          className="p-1.5 rounded-lg bg-slate-800 hover:bg-red-500/20 text-slate-400 hover:text-red-400 transition-colors cursor-pointer"
                          title="Delete Record"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>

                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Table Pagination */}
        <div className="px-6 py-3.5 bg-slate-900/60 border-t border-slate-850 flex items-center justify-between font-mono text-xs text-slate-400">
          <div>
            Showing <span className="text-white font-bold">{Math.min(threats.length, (currentPage - 1) * itemsPerPage + 1)}</span> to{" "}
            <span className="text-white font-bold">{Math.min(threats.length, currentPage * itemsPerPage)}</span> of{" "}
            <span className="text-white font-bold">{threats.length}</span> threats
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
              disabled={currentPage === 1}
              className="p-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white disabled:opacity-40 transition-colors cursor-pointer"
            >
              <ChevronLeft className="w-4 h-4" />
            </button>
            <span>Page {currentPage} of {totalPages}</span>
            <button
              onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
              disabled={currentPage === totalPages}
              className="p-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white disabled:opacity-40 transition-colors cursor-pointer"
            >
              <ChevronRight className="w-4 h-4" />
            </button>
          </div>
        </div>

      </div>

      {/* 🚨 5) THREAT DETAILS DRAWER */}
      {showDrawer && selectedThreat && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex justify-end animate-in fade-in duration-200">
          <div className="w-full max-w-xl bg-[#0F172A] border-l border-[#334155] h-full flex flex-col justify-between overflow-y-auto shadow-2xl p-6 font-sans">
            
            <div className="space-y-6">
              {/* Drawer Header */}
              <div className="flex justify-between items-start border-b border-slate-850 pb-4">
                <div>
                  <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-bold">Threat Details Inspection</span>
                  <h2 className="text-lg font-black text-white font-mono mt-0.5 flex items-center gap-2">
                    <ShieldAlert className="w-5 h-5 text-red-400" />
                    {selectedThreat.threat_name}
                  </h2>
                </div>
                <button
                  onClick={() => setShowDrawer(false)}
                  className="p-1.5 rounded-lg bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Key Details Grid */}
              <div className="grid grid-cols-2 gap-3 font-mono text-xs">
                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">Threat ID</span>
                  <div className="text-slate-200 font-bold mt-0.5">{selectedThreat.id}</div>
                </div>

                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">Threat Type</span>
                  <div className="text-cyan-400 font-bold mt-0.5">{selectedThreat.threat_type}</div>
                </div>

                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">Risk Score</span>
                  <div className="text-red-400 font-bold mt-0.5">{selectedThreat.risk_score} / 100</div>
                </div>

                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">AI Confidence</span>
                  <div className="text-emerald-400 font-bold mt-0.5">{selectedThreat.ai_confidence}%</div>
                </div>

                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">Detection Source</span>
                  <div className="text-slate-200 font-bold mt-0.5">{selectedThreat.source}</div>
                </div>

                <div className="p-3 rounded-xl bg-slate-900 border border-slate-850">
                  <span className="text-[10px] text-slate-500 uppercase">Status</span>
                  <div className="mt-0.5">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getStatusBadge(selectedThreat.status)}`}>
                      {selectedThreat.status}
                    </span>
                  </div>
                </div>
              </div>

              {/* Description & Resource */}
              <div className="space-y-3">
                <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800">
                  <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Affected Resource & Payload</span>
                  <p className="text-xs text-slate-200 font-mono mt-1 leading-relaxed">
                    {selectedThreat.affected_resource || selectedThreat.threat_name}
                  </p>
                  <p className="text-[11px] text-slate-400 font-sans mt-2">
                    {selectedThreat.details}
                  </p>
                </div>

                <div className="p-4 rounded-xl bg-blue-950/20 border border-blue-500/20">
                  <span className="text-[10px] font-mono text-cyan-400 font-bold uppercase flex items-center gap-1.5">
                    <Sparkles className="w-3.5 h-3.5" /> AI Recommended Action
                  </span>
                  <p className="text-xs text-slate-200 mt-1 font-mono">
                    {selectedThreat.recommended_action}
                  </p>
                </div>
              </div>

              {/* 📜 8) THREAT TIMELINE */}
              <div className="space-y-3">
                <span className="text-xs font-mono text-slate-300 font-bold uppercase tracking-wider block">Threat Incident Lifecycle</span>
                <div className="pl-4 border-l-2 border-cyan-500/30 space-y-4 font-mono text-xs">
                  
                  <div className="relative pl-4">
                    <span className="absolute -left-[21px] top-0 w-2.5 h-2.5 rounded-full bg-cyan-400 ring-4 ring-slate-900" />
                    <div className="text-slate-200 font-bold">Threat Detected</div>
                    <div className="text-[10px] text-slate-500">{new Date(selectedThreat.detected_time).toLocaleString()}</div>
                  </div>

                  <div className="relative pl-4">
                    <span className="absolute -left-[21px] top-0 w-2.5 h-2.5 rounded-full bg-blue-400 ring-4 ring-slate-900" />
                    <div className="text-slate-200 font-bold">AI Predictive Analysis Completed</div>
                    <div className="text-[10px] text-slate-400">Scikit-learn Model Confidence: {selectedThreat.ai_confidence}%</div>
                  </div>

                  <div className="relative pl-4">
                    <span className="absolute -left-[21px] top-0 w-2.5 h-2.5 rounded-full bg-purple-400 ring-4 ring-slate-900" />
                    <div className="text-slate-200 font-bold">Threat Mitigation Triggered</div>
                    <div className="text-[10px] text-slate-400">Status applied: {selectedThreat.status}</div>
                  </div>

                  <div className="relative pl-4">
                    <span className="absolute -left-[21px] top-0 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-4 ring-slate-900" />
                    <div className="text-slate-200 font-bold">User Incident Review</div>
                    <div className="text-[10px] text-slate-400">Logged under user session key</div>
                  </div>

                </div>
              </div>

            </div>

            {/* Drawer Action Buttons */}
            <div className="pt-6 border-t border-slate-850 flex items-center justify-between gap-3 mt-6">
              <button
                onClick={() => handleRescanThreat(selectedThreat.id)}
                className="flex-1 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-blue-400 font-mono text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-2"
              >
                <RefreshCw className="w-3.5 h-3.5" /> Re-Scan
              </button>

              <button
                onClick={() => handleExport("pdf")}
                className="flex-1 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-mono text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-2 shadow-md"
              >
                <Download className="w-3.5 h-3.5" /> Download Report
              </button>

              <button
                onClick={() => handleUpdateStatus(selectedThreat.id, "Resolved")}
                className="flex-1 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-mono text-xs font-bold transition-colors cursor-pointer flex items-center justify-center gap-2 shadow-md"
              >
                <CheckCircle className="w-3.5 h-3.5" /> Mark Reviewed
              </button>
            </div>

          </div>
        </div>
      )}

      {/* 📈 6) THREAT ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Threat Trend Chart */}
        <div className="bg-[#0F172A] p-5 rounded-2xl border border-slate-800 shadow-xl space-y-4">
          <div className="flex justify-between items-center border-b border-slate-850 pb-3">
            <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" /> Threat Trend (7 Days)
            </span>
            <span className="text-[10px] font-mono text-slate-500">Line Chart</span>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartsData.threatTrend || []}>
                <defs>
                  <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748B" tick={{ fontSize: 10 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#334155", borderRadius: 8, fontSize: 11 }} />
                <Area type="monotone" dataKey="threats" stroke="#3B82F6" fillOpacity={1} fill="url(#colorThreats)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Categories Donut Chart */}
        <div className="bg-[#0F172A] p-5 rounded-2xl border border-slate-800 shadow-xl space-y-4">
          <div className="flex justify-between items-center border-b border-slate-850 pb-3">
            <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
              <PieIcon className="w-4 h-4 text-cyan-400" /> Threat Categories
            </span>
            <span className="text-[10px] font-mono text-slate-500">Donut Chart</span>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartsData.threatCategories && chartsData.threatCategories.length > 0 ? chartsData.threatCategories : [{ name: "Safe", value: 1 }]}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {(chartsData.threatCategories || []).map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={CATEGORY_COLORS[index % CATEGORY_COLORS.length]} />
                  ))}
                </Pie>
                <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#334155", borderRadius: 8, fontSize: 11 }} />
                <Legend wrapperStyle={{ fontSize: 10, color: "#94A3B8" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Distribution Bar Chart */}
        <div className="bg-[#0F172A] p-5 rounded-2xl border border-slate-800 shadow-xl space-y-4">
          <div className="flex justify-between items-center border-b border-slate-850 pb-3">
            <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
              <BarChart2 className="w-4 h-4 text-cyan-400" /> Severity Distribution
            </span>
            <span className="text-[10px] font-mono text-slate-500">Bar Chart</span>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartsData.severityDistribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#64748B" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748B" tick={{ fontSize: 10 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#334155", borderRadius: 8, fontSize: 11 }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {(chartsData.severityDistribution || []).map((entry: any, index: number) => (
                    <Cell key={`cell-sev-${index}`} fill={entry.fill || "#3B82F6"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>

      {/* 🤖 7) AI ANALYSIS CARDS */}
      <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 space-y-4 shadow-xl relative overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-850 pb-3">
          <div className="flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-cyan-400 animate-pulse" />
            <h3 className="text-sm font-bold text-white font-mono uppercase tracking-wider">AI Predictive Analysis & Security Insights</h3>
          </div>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
            Scikit-Learn ML Core Active
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          
          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase font-bold">Most Common Threat</span>
            <div className="text-xs font-mono font-bold text-white truncate">{aiAnalysis.mostCommonThreat}</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase font-bold">Highest Risk Threat</span>
            <div className="text-xs font-mono font-bold text-red-400 truncate" title={aiAnalysis.highestRiskThreat}>{aiAnalysis.highestRiskThreat}</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase font-bold">Latest AI Prediction</span>
            <div className="text-xs font-mono font-bold text-cyan-400 truncate" title={aiAnalysis.latestPrediction}>{aiAnalysis.latestPrediction}</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase font-bold">Security Recommendation</span>
            <div className="text-xs font-mono font-bold text-emerald-400 truncate" title={aiAnalysis.securityRecommendation}>{aiAnalysis.securityRecommendation}</div>
          </div>

          <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase font-bold">Future Risk Forecast</span>
            <div className="text-xs font-mono font-bold text-purple-400 truncate">{aiAnalysis.futureRiskLevel}</div>
          </div>

        </div>
      </div>

      {/* ⚡ 10) QUICK ACTIONS */}
      <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 space-y-4 shadow-xl">
        <div className="flex items-center gap-2 border-b border-slate-850 pb-3">
          <Terminal className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-bold text-white font-mono uppercase tracking-wider">Quick Actions & SOC Operations</h3>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          
          <button
            onClick={() => handleTabClick && handleTabClick("url-scanner")}
            className="p-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between text-cyan-400 mb-1">
              <Globe className="w-4 h-4" />
              <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 transition-colors" />
            </div>
            <div className="text-xs font-mono font-bold text-white">Run URL Scan</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">Analyze web link</div>
          </button>

          <button
            onClick={() => handleTabClick && handleTabClick("email-scanner")}
            className="p-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between text-blue-400 mb-1">
              <Send className="w-4 h-4" />
              <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-blue-400 transition-colors" />
            </div>
            <div className="text-xs font-mono font-bold text-white">Run Email Scan</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">Check email headers</div>
          </button>

          <button
            onClick={() => handleTabClick && handleTabClick("file-scanner")}
            className="p-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between text-purple-400 mb-1">
              <FileSpreadsheet className="w-4 h-4" />
              <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-purple-400 transition-colors" />
            </div>
            <div className="text-xs font-mono font-bold text-white">Run File Scan</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">Scan binary file</div>
          </button>

          <button
            onClick={() => handleTabClick && handleTabClick("security-recommendations")}
            className="p-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between text-emerald-400 mb-1">
              <Shield className="w-4 h-4" />
              <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-emerald-400 transition-colors" />
            </div>
            <div className="text-xs font-mono font-bold text-white">Security Checklist</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">View recommendations</div>
          </button>

          <button
            onClick={() => handleTabClick && handleTabClick("ai")}
            className="p-3.5 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-cyan-500/40 text-left transition-all cursor-pointer group"
          >
            <div className="flex items-center justify-between text-amber-400 mb-1">
              <Cpu className="w-4 h-4" />
              <ArrowUpRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-amber-400 transition-colors" />
            </div>
            <div className="text-xs font-mono font-bold text-white">Open AI Dashboard</div>
            <div className="text-[10px] text-slate-500 font-mono mt-0.5">Model telemetry</div>
          </button>

        </div>
      </div>

      {/* 📤 EXPORT MODAL */}
      {showExportModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center border-b border-slate-850 pb-3">
              <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
                <Download className="w-4 h-4 text-cyan-400" /> Export Personal Threat Records
              </h3>
              <button onClick={() => setShowExportModal(false)} className="p-1 rounded text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-400 font-sans">
              Choose your preferred report export format. The report will contain all threat indicators, risk metrics, and mitigation logs.
            </p>

            <div className="space-y-2 font-mono">
              <button
                onClick={() => handleExport("pdf")}
                className="w-full p-3 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 text-left flex items-center justify-between text-xs text-white cursor-pointer transition-colors"
              >
                <div className="flex items-center gap-3">
                  <span className="p-2 rounded bg-red-500/10 text-red-400">PDF</span>
                  <div>
                    <div className="font-bold">Download PDF Report</div>
                    <div className="text-[10px] text-slate-500">Formatted executive summary document</div>
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-500" />
              </button>

              <button
                onClick={() => handleExport("excel")}
                className="w-full p-3 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 text-left flex items-center justify-between text-xs text-white cursor-pointer transition-colors"
              >
                <div className="flex items-center gap-3">
                  <span className="p-2 rounded bg-emerald-500/10 text-emerald-400">XLS</span>
                  <div>
                    <div className="font-bold">Download Excel Sheet</div>
                    <div className="text-[10px] text-slate-500">Spreadsheet table of threat data</div>
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-500" />
              </button>

              <button
                onClick={() => handleExport("csv")}
                className="w-full p-3 rounded-xl bg-slate-900 hover:bg-slate-850 border border-slate-800 text-left flex items-center justify-between text-xs text-white cursor-pointer transition-colors"
              >
                <div className="flex items-center gap-3">
                  <span className="p-2 rounded bg-blue-500/10 text-blue-400">CSV</span>
                  <div>
                    <div className="font-bold">Download Raw CSV File</div>
                    <div className="text-[10px] text-slate-500">Plain text comma-separated values</div>
                  </div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-500" />
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
