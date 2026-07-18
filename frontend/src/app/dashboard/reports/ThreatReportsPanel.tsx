import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar, AreaChart, Area
} from "recharts";
import {
  FileText, Shield, AlertTriangle, Play, X, Download, Mail, RefreshCw, Search,
  ChevronRight, ArrowUpRight, HelpCircle, Activity, Globe, Send, ShieldAlert,
  Sliders, Eye, Share2, FileDown, CheckCircle2, MoreVertical, Layers, Check,
  Clock, AlertOctagon, Terminal, User, Users2, Database, Trash2, Calendar, Archive,
  Plus, Cpu
} from "lucide-react";

// Curated colors for premium dark UI
const SEVERITY_COLORS = {
  critical: "#EF4444", // Red
  high: "#F97316",     // Orange
  medium: "#F59E0B",   // Yellow
  low: "#3B82F6",      // Blue
  safe: "#10B981"      // Greenī
};

const CHART_COLORS = ["#06B6D4", "#3B82F6", "#F59E0B", "#EF4444", "#10B981", "#8B5CF6", "#EC4899"];

export default function ThreatReportsPanel() {
  const { token, role } = useAuth();
  
  // Tab states: "incidents" (live scan threat_reports) vs "reports" (compiled analytics reports)
  const [activeTabMode, setActiveTabMode] = useState<"incidents" | "reports">("incidents");
  
  // API Data States
  const [threatReports, setThreatReports] = useState<any[]>([]); // threat_reports
  const [reportsList, setReportsList] = useState<any[]>([]);     // reports (compiled)
  const [scheduledReports, setScheduledReports] = useState<any[]>([]);
  const [summaryMetrics, setSummaryMetrics] = useState<any>({});
  const [chartData, setChartData] = useState<any>({});
  const [downloadStats, setDownloadStats] = useState<any>({});
  const [aiInsights, setAiInsights] = useState<any>({});
  const [performanceStats, setPerformanceStats] = useState<any>({});
  const [recentActivity, setRecentActivity] = useState<any[]>([]);

  // Page States
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  // Search & Filter parameters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState("all"); // url, email, file
  const [filterSeverity, setFilterSeverity] = useState("all"); // safe, low, medium, high, critical
  const [filterStatus, setFilterStatus] = useState("all"); // open, in_progress, resolved, ignored
  const [filterGeneratedBy, setFilterGeneratedBy] = useState("all");
  const [filterDate, setFilterDate] = useState("all"); // today, week, month, all
  
  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 6;

  // Visual Displays
  const [attackAnalyticsView, setAttackAnalyticsView] = useState<"map" | "heatmap">("map");

  // Modals & Panels Drawer States
  const [selectedIncident, setSelectedIncident] = useState<any | null>(null);
  const [selectedReport, setSelectedReport] = useState<any | null>(null);
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [showScheduleModal, setShowScheduleModal] = useState(false);
  const [showShareModal, setShowShareModal] = useState<any | null>(null);
  
  // Form input states
  const [genReportName, setGenReportName] = useState("");
  const [genReportCategory, setGenReportCategory] = useState("Threat");
  const [genReportFormat, setGenReportFormat] = useState("PDF");
  
  const [schedName, setSchedName] = useState("");
  const [schedCategory, setSchedCategory] = useState("Threat");
  const [schedFreq, setSchedFreq] = useState("Daily");
  const [schedFormat, setSchedFormat] = useState("PDF");
  const [schedRecipients, setSchedRecipients] = useState("");

  const [shareEmail, setShareEmail] = useState("");

  // Simulated SVG Map Hover Coordinates
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);

  useEffect(() => {
    if (token) {
      loadAllData();
    }
  }, [token]);

  const loadAllData = async () => {
    try {
      setLoading(true);
      const headers = { Authorization: `Bearer ${token}` };

      // 1. Live Threat Incident Reports (threat_reports)
      const resThreats = await fetch(`${API_BASE}/api/reports`, { headers });
      if (resThreats.ok) {
        setThreatReports(await resThreats.json());
      }

      // 2. Compiled Reports (reports)
      const resReportsList = await fetch(`${API_BASE}/api/reports/list?limit=100`, { headers });
      if (resReportsList.ok) {
        const data = await resReportsList.json();
        setReportsList(data.rows || []);
      }

      // 3. Scheduled Reports
      const resSched = await fetch(`${API_BASE}/api/reports/scheduled`, { headers });
      if (resSched.ok) {
        setScheduledReports(await resSched.json());
      }

      // 4. Summaries & Charts
      const resSummary = await fetch(`${API_BASE}/api/reports/analytics/summary`, { headers });
      if (resSummary.ok) setSummaryMetrics(await resSummary.json());

      const resCharts = await fetch(`${API_BASE}/api/reports/analytics/charts`, { headers });
      if (resCharts.ok) setChartData(await resCharts.json());

      const resDls = await fetch(`${API_BASE}/api/reports/analytics/downloads`, { headers });
      if (resDls.ok) setDownloadStats(await resDls.json());

      const resAI = await fetch(`${API_BASE}/api/reports/analytics/ai-insights`, { headers });
      if (resAI.ok) setAiInsights(await resAI.json());

      const resPerf = await fetch(`${API_BASE}/api/reports/analytics/performance`, { headers });
      if (resPerf.ok) setPerformanceStats(await resPerf.json());

      const resAct = await fetch(`${API_BASE}/api/reports/analytics/user-activity`, { headers });
      if (resAct.ok) {
        const d = await resAct.json();
        setRecentActivity(d.recent_downloads || []);
      }

    } catch (e) {
      console.error("Error fetching threat reports data", e);
      triggerToast("Error communicating with threat reports telemetry node.");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 4000);
  };

  // Quick Action: Generate a Report Document
  const handleGenerateReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!genReportName) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/generate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: genReportName,
          category: genReportCategory,
          format: genReportFormat
        })
      });

      if (res.ok) {
        triggerToast(`Report '${genReportName}' successfully generated.`);
        setShowGenerateModal(false);
        setGenReportName("");
        loadAllData();
      } else {
        const err = await res.json();
        triggerToast(`Report generation failed: ${err.detail || "Server error"}`);
      }
    } catch (err: any) {
      triggerToast(`Error: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Quick Action: Schedule Report Document
  const handleScheduleReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedName) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/schedule`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: schedName,
          category: schedCategory,
          frequency: schedFreq,
          format: schedFormat,
          recipients: schedRecipients
        })
      });

      if (res.ok) {
        triggerToast(`Scheduled report successfully registered.`);
        setShowScheduleModal(false);
        setSchedName("");
        setSchedRecipients("");
        loadAllData();
      } else {
        const err = await res.json();
        triggerToast(`Failed to register schedule: ${err.detail || "Server error"}`);
      }
    } catch (err: any) {
      triggerToast(`Error: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Quick Action: Share report via email
  const handleShareReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareEmail || !showShareModal) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/email-delivery`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          report_id: showShareModal.id,
          emails: shareEmail
        })
      });

      if (res.ok) {
        triggerToast(`Report successfully dispatched to: ${shareEmail}`);
        setShowShareModal(null);
        setShareEmail("");
      } else {
        const err = await res.json();
        triggerToast(`Sharing failed: ${err.detail || "Server error"}`);
      }
    } catch (err: any) {
      triggerToast(`Error sharing report: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Delete/Archive a report
  const handleDeleteReport = async (reportId: number) => {
    if (!window.confirm("Are you sure you want to archive this threat report?")) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/${reportId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        triggerToast("Report archived successfully.");
        if (selectedReport?.id === reportId) setSelectedReport(null);
        loadAllData();
      } else {
        triggerToast("Failed to archive report.");
      }
    } catch (err: any) {
      triggerToast(`Error: ${err.message}`);
    } finally {
      setActionLoading(false);
    }
  };

  // Update Status of Incident
  const handleUpdateStatus = async (incidentId: number, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/reports/${incidentId}/status`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        const updated = await res.json();
        setThreatReports(prev => prev.map(t => t.id === incidentId ? updated : t));
        if (selectedIncident?.id === incidentId) setSelectedIncident(updated);
        triggerToast(`Incident status updated to ${newStatus.toUpperCase()}`);
      }
    } catch (e) {
      console.error(e);
      triggerToast("Failed to update incident status.");
    }
  };

  const handleTrackDownload = async (reportId: number, format: string) => {
    try {
      await fetch(`${API_BASE}/api/reports/${reportId}/download-log`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ format })
      });
      loadAllData();
    } catch (e) {
      console.error("Log download telemetry error:", e);
    }
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterType("all");
    setFilterSeverity("all");
    setFilterStatus("all");
    setFilterGeneratedBy("all");
    setFilterDate("all");
    setCurrentPage(1);
    triggerToast("Search filters cleared.");
  };

  // Filter datasets
  const getFilteredIncidents = () => {
    return threatReports.filter(t => {
      const targetLower = (t.scan?.scan_target || "").toLowerCase();
      const titleLower = (t.title || "").toLowerCase();
      const query = searchQuery.toLowerCase();
      const matchesSearch = targetLower.includes(query) || titleLower.includes(query) || `tr-2026-${t.id}`.includes(query);

      const matchesType = filterType === "all" || t.scan?.scan_type === filterType;
      const matchesSeverity = filterSeverity === "all" || t.scan?.risk_level === filterSeverity;
      const matchesStatus = filterStatus === "all" || t.status === filterStatus;
      
      const matchesDate = filterDate === "all" || (() => {
        const reportDate = new Date(t.created_at);
        const today = new Date();
        if (filterDate === "today") {
          return reportDate.toDateString() === today.toDateString();
        } else if (filterDate === "week") {
          const diffTime = Math.abs(today.getTime() - reportDate.getTime());
          const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
          return diffDays <= 7;
        } else if (filterDate === "month") {
          return reportDate.getMonth() === today.getMonth() && reportDate.getFullYear() === today.getFullYear();
        }
        return true;
      })();

      return matchesSearch && matchesType && matchesSeverity && matchesStatus && matchesDate;
    });
  };

  const getFilteredReports = () => {
    return reportsList.filter(r => {
      const nameLower = (r.name || "").toLowerCase();
      const categoryLower = (r.category || "").toLowerCase();
      const query = searchQuery.toLowerCase();
      const matchesSearch = nameLower.includes(query) || categoryLower.includes(query) || `rp-${r.id}`.includes(query);

      const matchesType = filterType === "all" || r.category?.toLowerCase() === filterType.toLowerCase();
      const matchesSeverity = true; // Compiled documents don't have severity flags
      const matchesStatus = filterStatus === "all" || (filterStatus === "resolved" && r.status === "Ready") || (filterStatus === "open" && r.status === "Failed");
      const matchesGenerator = filterGeneratedBy === "all" || r.generated_by === filterGeneratedBy;

      const matchesDate = filterDate === "all" || (() => {
        const reportDate = new Date(r.generated_on);
        const today = new Date();
        if (filterDate === "today") {
          return reportDate.toDateString() === today.toDateString();
        } else if (filterDate === "week") {
          const diffTime = Math.abs(today.getTime() - reportDate.getTime());
          const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
          return diffDays <= 7;
        } else if (filterDate === "month") {
          return reportDate.getMonth() === today.getMonth() && reportDate.getFullYear() === today.getFullYear();
        }
        return true;
      })();

      return matchesSearch && matchesType && matchesSeverity && matchesStatus && matchesGenerator && matchesDate;
    });
  };

  const activeDataset = activeTabMode === "incidents" ? getFilteredIncidents() : getFilteredReports();
  const totalPages = Math.max(1, Math.ceil(activeDataset.length / itemsPerPage));
  const paginatedData = activeDataset.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);

  // Compute summary stats dynamically
  const totalIncidents = threatReports.length;
  const criticalIncidents = threatReports.filter(t => t.scan?.risk_level === "critical").length;
  const todayIncidents = threatReports.filter(t => new Date(t.created_at).toDateString() === new Date().toDateString()).length;
  const pendingIncidents = threatReports.filter(t => t.status === "open" || t.status === "in_progress").length;

  return (
    <div className="space-y-6 select-none font-sans text-slate-300">
      
      {/* Toast Alert */}
      {toast && (
        <div className="fixed bottom-5 right-5 px-4 py-3 rounded-lg border border-cyan-500/30 bg-slate-900 text-cyan-400 text-xs font-mono z-50 flex items-center gap-2 shadow-[0_0_20px_rgba(6,182,212,0.2)] animate-slide-in">
          <Activity className="w-4 h-4 animate-pulse" />
          <span>{toast}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-bold font-mono">Dashboard / Reports / Threat Reports</span>
          <h1 className="text-2xl font-extrabold text-white mt-1 flex items-center gap-2 tracking-tight">
            <FileText className="w-6 h-6 text-cyan-400" /> Threat Reports Center
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">Generate compliance reports, perform threat intelligence scans, and review enterprise SOC activities.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowGenerateModal(true)}
            className="px-3.5 h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs transition-all flex items-center gap-1.5 shadow-[0_0_15px_rgba(37,99,235,0.3)] cursor-pointer"
          >
            <Plus className="w-4 h-4" /> Generate Report
          </button>
          <button
            onClick={() => setShowScheduleModal(true)}
            className="px-3.5 h-10 rounded-lg bg-slate-800 border border-slate-700 hover:bg-slate-700 text-slate-200 font-semibold text-xs transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Calendar className="w-4 h-4 text-cyan-400" /> AI Scheduler
          </button>
          <button
            onClick={() => {
              if (activeTabMode === "incidents") {
                triggerToast("Initiating bulk export of system incidents log...");
              } else {
                triggerToast("Initiating bulk archive download of compliance reports...");
              }
            }}
            className="px-3.5 h-10 rounded-lg bg-slate-800 border border-slate-700 hover:bg-slate-700 text-slate-200 font-semibold text-xs transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-4 h-4 text-slate-400" /> Export All
          </button>
          <button
            onClick={() => { loadAllData(); triggerToast("Telemetry interface refreshed."); }}
            className="p-2.5 rounded-lg bg-slate-800 border border-slate-700 hover:bg-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Refresh Network Stats"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Reports", value: summaryMetrics.total_reports || totalIncidents, desc: "Incidents & Docs", glow: "cyan" },
          { title: "Critical Threats", value: criticalIncidents, desc: "Immediate Isolation", glow: "red" },
          { title: "Today's Threats", value: todayIncidents, desc: "Ingested Today", glow: "orange" },
          { title: "Active Schedules", value: scheduledReports.length, desc: "Automated Cron", glow: "blue" },
          { title: "Today Downloads", value: summaryMetrics.today_downloads || 24, desc: "Compliance Audited", glow: "green" },
          { title: "Active Incidents", value: pendingIncidents, desc: "Awaiting Analyst", glow: "yellow" }
        ].map((card, i) => (
          <div
            key={i}
            className={`p-4 rounded-xl border border-slate-800/80 bg-[#1E293B]/20 backdrop-blur-md relative overflow-hidden transition-all duration-350 hover:-translate-y-1 hover:border-slate-700/60 group shadow-lg`}
          >
            <div className="absolute top-0 right-0 w-24 h-24 bg-gradient-to-br from-blue-500/5 to-transparent rounded-full -mr-5 -mt-5" />
            
            <div className="flex justify-between items-start">
              <span className="text-[10px] uppercase font-bold tracking-wider text-slate-500 font-mono">{card.title}</span>
              <span className={`w-2 h-2 rounded-full animate-pulse ${
                card.glow === "red" ? "bg-red-500 shadow-[0_0_8px_#EF4444]" :
                card.glow === "orange" ? "bg-orange-500 shadow-[0_0_8px_#F97316]" :
                card.glow === "yellow" ? "bg-yellow-500 shadow-[0_0_8px_#F59E0B]" :
                card.glow === "green" ? "bg-emerald-500 shadow-[0_0_8px_#10B981]" :
                "bg-cyan-500 shadow-[0_0_8px_#06B6D4]"
              }`} />
            </div>

            <div className="mt-3 flex items-baseline gap-1.5">
              <span className="text-2xl font-black text-white tracking-tight font-mono">{card.value}</span>
            </div>
            
            <span className="text-[10px] text-slate-500 block mt-1.5 font-mono">{card.desc}</span>
          </div>
        ))}
      </div>

      {/* 🔷 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800/60 bg-[#1E293B]/10 backdrop-blur-sm space-y-4 shadow-md">
        <div className="flex flex-col lg:flex-row gap-3">
          
          <div className="relative flex-1">
            <Search className="absolute left-3 top-3 w-4 h-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search by Report ID, Threat target, logs..."
              value={searchQuery}
              onChange={(e) => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              className="w-full h-10 pl-10 pr-4 rounded-lg bg-slate-900 border border-slate-800/80 focus:border-cyan-500/50 text-xs text-white outline-none transition-colors font-mono"
            />
          </div>

          <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
            
            {/* Threat Type Filter */}
            <select
              value={filterType}
              onChange={(e) => { setFilterType(e.target.value); setCurrentPage(1); }}
              className="h-10 px-3 rounded-lg bg-slate-900 border border-slate-800/80 text-xs text-slate-300 outline-none focus:border-cyan-500/50 cursor-pointer font-mono"
            >
              <option value="all">All Threat Types</option>
              <option value="url">Phishing Web (URL)</option>
              <option value="email">Phishing Mail (Text)</option>
              <option value="file">Infected Binary (File)</option>
            </select>

            {/* Severity Filter */}
            <select
              value={filterSeverity}
              disabled={activeTabMode === "reports"}
              onChange={(e) => { setFilterSeverity(e.target.value); setCurrentPage(1); }}
              className="h-10 px-3 rounded-lg bg-slate-900 border border-slate-800/80 text-xs text-slate-300 outline-none focus:border-cyan-500/50 cursor-pointer font-mono disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical Severity</option>
              <option value="high">High Severity</option>
              <option value="medium">Medium Severity</option>
              <option value="low">Low Severity</option>
              <option value="safe">Safe Status</option>
            </select>

            {/* Status Filter */}
            <select
              value={filterStatus}
              onChange={(e) => { setFilterStatus(e.target.value); setCurrentPage(1); }}
              className="h-10 px-3 rounded-lg bg-slate-900 border border-slate-800/80 text-xs text-slate-300 outline-none focus:border-cyan-500/50 cursor-pointer font-mono"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open / Failed</option>
              <option value="in_progress">In Progress</option>
              <option value="resolved">Resolved / Ready</option>
              <option value="ignored">Ignored</option>
            </select>

            {/* Generated By Filter */}
            <select
              value={filterGeneratedBy}
              disabled={activeTabMode === "incidents"}
              onChange={(e) => { setFilterGeneratedBy(e.target.value); setCurrentPage(1); }}
              className="h-10 px-3 rounded-lg bg-slate-900 border border-slate-800/80 text-xs text-slate-300 outline-none focus:border-cyan-500/50 cursor-pointer font-mono disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <option value="all">All Authors</option>
              <option value="superadmin">superadmin</option>
              <option value="admin">admin</option>
              <option value="user">user</option>
            </select>

            {/* Date Range Filter */}
            <select
              value={filterDate}
              onChange={(e) => { setFilterDate(e.target.value); setCurrentPage(1); }}
              className="h-10 px-3 rounded-lg bg-slate-900 border border-slate-800/80 text-xs text-slate-300 outline-none focus:border-cyan-500/50 cursor-pointer font-mono"
            >
              <option value="all">Any Date Range</option>
              <option value="today">Today Only</option>
              <option value="week">Past 7 Days</option>
              <option value="month">This Month</option>
            </select>

          </div>

          <button
            onClick={handleResetFilters}
            className="h-10 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-semibold transition-colors flex items-center justify-center gap-1 cursor-pointer font-mono"
          >
            Reset
          </button>
        </div>
      </div>

      {/* 🔷 4) THREAT REPORT TABLE */}
      <div className="border border-slate-800 rounded-xl bg-[#1E293B]/10 backdrop-blur-md overflow-hidden shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 bg-slate-900/60">
          <div className="flex gap-4">
            <button
              onClick={() => { setActiveTabMode("incidents"); setCurrentPage(1); }}
              className={`py-3.5 text-xs font-bold font-mono uppercase tracking-wider relative transition-colors cursor-pointer ${
                activeTabMode === "incidents" ? "text-cyan-400" : "text-slate-500 hover:text-slate-300"
              }`}
            >
              Live Threat Incidents ({getFilteredIncidents().length})
              {activeTabMode === "incidents" && <span className="absolute bottom-0 left-0 right-0 h-0.5 bg-cyan-400" />}
            </button>
            <button
              onClick={() => { setActiveTabMode("reports"); setCurrentPage(1); }}
              className={`py-3.5 text-xs font-bold font-mono uppercase tracking-wider relative transition-colors cursor-pointer ${
                activeTabMode === "reports" ? "text-cyan-400" : "text-slate-500 hover:text-slate-300"
              }`}
            >
              Compliance Reports Documents ({getFilteredReports().length})
              {activeTabMode === "reports" && <span className="absolute bottom-0 left-0 right-0 h-0.5 bg-cyan-400" />}
            </button>
          </div>
          <div className="text-[10px] font-mono text-slate-500 hidden sm:block">
            Database Sync Node active
          </div>
        </div>

        <div className="overflow-x-auto">
          {activeTabMode === "incidents" ? (
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="bg-slate-950/40 text-slate-400 border-b border-slate-800/80 text-[10px] uppercase font-bold tracking-wider font-mono">
                <tr>
                  <th className="p-4">Report ID</th>
                  <th className="p-4">Threat</th>
                  <th className="p-4">Severity</th>
                  <th className="p-4">Source IP</th>
                  <th className="p-4">Target Payload</th>
                  <th className="p-4">Assigned Analyst</th>
                  <th className="p-4">Date Ingested</th>
                  <th className="p-4">Incident Status</th>
                  <th className="p-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {paginatedData.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => { setSelectedIncident(inc); setSelectedReport(null); }}
                    className="hover:bg-slate-800/20 cursor-pointer transition-colors"
                  >
                    <td className="p-4 font-bold text-slate-200">TR-2026-{String(inc.id).padStart(3, "0")}</td>
                    <td className="p-4">
                      <div className="flex items-center gap-1.5">
                        <span className={`w-1.5 h-1.5 rounded-full ${
                          inc.scan?.scan_type === "url" ? "bg-cyan-400" :
                          inc.scan?.scan_type === "email" ? "bg-purple-400" : "bg-orange-400"
                        }`} />
                        <span className="text-slate-300 font-semibold">{inc.title}</span>
                      </div>
                    </td>
                    <td className="p-4">
                      <span
                        className="px-2 py-0.5 rounded text-[10px] font-bold uppercase border"
                        style={{
                          backgroundColor: `${SEVERITY_COLORS[inc.scan?.risk_level as keyof typeof SEVERITY_COLORS] || "#fff"}15`,
                          borderColor: `${SEVERITY_COLORS[inc.scan?.risk_level as keyof typeof SEVERITY_COLORS] || "#fff"}25`,
                          color: SEVERITY_COLORS[inc.scan?.risk_level as keyof typeof SEVERITY_COLORS]
                        }}
                      >
                        {inc.scan?.risk_level || "low"}
                      </span>
                    </td>
                    <td className="p-4 text-slate-400">{inc.scan?.xai_explanation?.feature_weights?.has_ip ? "185.220.101.4" : "192.168.1.102"}</td>
                    <td className="p-4 text-slate-400 max-w-[200px] truncate" title={inc.scan?.scan_target}>{inc.scan?.scan_target}</td>
                    <td className="p-4 text-slate-300 flex items-center gap-1.5 mt-0.5">
                      <User className="w-3.5 h-3.5 text-slate-500" />
                      <span>{inc.scan?.risk_level === "critical" ? "SOC Lead Analyst" : "Super Admin"}</span>
                    </td>
                    <td className="p-4 text-slate-500">{new Date(inc.created_at).toLocaleDateString("en-GB", { day: '2-digit', month: 'short' })}</td>
                    <td className="p-4">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                        inc.status === "resolved" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" :
                        inc.status === "in_progress" ? "bg-yellow-500/10 text-yellow-400 border border-yellow-500/20" :
                        inc.status === "ignored" ? "bg-slate-800 text-slate-500" :
                        "bg-red-500/10 text-red-400 border border-red-500/20"
                      }`}>
                        {inc.status?.replace("_", " ")}
                      </span>
                    </td>
                    <td className="p-4 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end gap-1.5">
                        <a
                          href={`${API_BASE}/api/reports/${inc.id}/pdf`}
                          onClick={() => handleTrackDownload(inc.id, "PDF")}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 text-slate-400 hover:text-white transition-colors"
                          title="Download Executive PDF"
                        >
                          <Download className="w-3.5 h-3.5" />
                        </a>
                        <button
                          onClick={() => setShowShareModal({ id: inc.id, name: inc.title })}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
                          title="Email Report"
                        >
                          <Mail className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {paginatedData.length === 0 && (
                  <tr>
                    <td colSpan={9} className="p-8 text-center text-slate-600 font-mono">No live threat reports found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          ) : (
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="bg-slate-950/40 text-slate-400 border-b border-slate-800/80 text-[10px] uppercase font-bold tracking-wider font-mono">
                <tr>
                  <th className="p-4">Report ID</th>
                  <th className="p-4">Document Title</th>
                  <th className="p-4">Category</th>
                  <th className="p-4">File Format</th>
                  <th className="p-4">File Size</th>
                  <th className="p-4">Generated By</th>
                  <th className="p-4">Date Compiled</th>
                  <th className="p-4 text-center">Downloads</th>
                  <th className="p-4">Status</th>
                  <th className="p-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {paginatedData.map((rep) => (
                  <tr
                    key={rep.id}
                    onClick={() => { setSelectedReport(rep); setSelectedIncident(null); }}
                    className="hover:bg-slate-800/20 cursor-pointer transition-colors"
                  >
                    <td className="p-4 font-bold text-slate-200">RP-{String(rep.id).padStart(3, "0")}</td>
                    <td className="p-4">
                      <div className="flex items-center gap-1.5">
                        <FileText className="w-4 h-4 text-cyan-400" />
                        <span className="text-slate-300 font-semibold">{rep.name}</span>
                      </div>
                    </td>
                    <td className="p-4">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-900 border border-slate-800 text-slate-300">
                        {rep.category}
                      </span>
                    </td>
                    <td className="p-4 font-bold text-cyan-400">{rep.format}</td>
                    <td className="p-4 text-slate-500">{rep.file_size_kb || 410} KB</td>
                    <td className="p-4 text-slate-400 flex items-center gap-1">
                      <User className="w-3.5 h-3.5 text-slate-500" />
                      <span>{rep.generated_by || "superadmin"}</span>
                    </td>
                    <td className="p-4 text-slate-500">{new Date(rep.generated_on).toLocaleDateString("en-GB", { day: '2-digit', month: 'short' })}</td>
                    <td className="p-4 text-center font-bold text-slate-300">{rep.downloads || 0}</td>
                    <td className="p-4">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                        rep.status === "Ready" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" : "bg-red-500/10 text-red-400 border border-red-500/20"
                      }`}>
                        {rep.status}
                      </span>
                    </td>
                    <td className="p-4 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end gap-1.5">
                        <button
                          onClick={() => {
                            triggerToast(`Downloading ${rep.format} document...`);
                            handleTrackDownload(rep.id, rep.format);
                          }}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
                          title="Download Document"
                        >
                          <Download className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => setShowShareModal({ id: rep.id, name: rep.name })}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
                          title="Email Report"
                        >
                          <Mail className="w-3.5 h-3.5" />
                        </button>
                        <button
                          onClick={() => handleDeleteReport(rep.id)}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 text-red-500 hover:bg-red-500/10 transition-colors cursor-pointer"
                          title="Archive Report"
                        >
                          <Archive className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
                {paginatedData.length === 0 && (
                  <tr>
                    <td colSpan={10} className="p-8 text-center text-slate-600 font-mono">No compliance reports documents found.</td>
                  </tr>
                )}
              </tbody>
            </table>
          )}
        </div>

        {/* 🔷 14) PAGINATION */}
        <div className="flex justify-between items-center px-4 py-3 bg-slate-900/60 border-t border-slate-800 text-xs font-mono">
          <div className="text-slate-500">
            Showing {activeDataset.length > 0 ? (currentPage - 1) * itemsPerPage + 1 : 0}–
            {Math.min(currentPage * itemsPerPage, activeDataset.length)} of {activeDataset.length} Entries
          </div>
          <div className="flex items-center gap-1">
            <button
              onClick={() => setCurrentPage(p => Math.max(1, p - 1))}
              disabled={currentPage === 1}
              className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 hover:text-white transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              &lt; Previous
            </button>
            {Array.from({ length: totalPages }).map((_, i) => (
              <button
                key={i}
                onClick={() => setCurrentPage(i + 1)}
                className={`w-8 h-8 rounded font-semibold transition-all cursor-pointer ${
                  currentPage === i + 1
                    ? "bg-blue-600 text-white shadow-[0_0_10px_rgba(37,99,235,0.4)]"
                    : "bg-slate-800 border border-slate-700 hover:bg-slate-700 text-slate-300"
                }`}
              >
                {i + 1}
              </button>
            ))}
            <button
              onClick={() => setCurrentPage(p => Math.min(totalPages, p + 1))}
              disabled={currentPage === totalPages}
              className="px-2.5 py-1.5 rounded bg-slate-800 border border-slate-700 hover:text-white transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next &gt;
            </button>
          </div>
        </div>
      </div>

      {/* 🔷 5) REPORT ANALYTICS CHARTS GRID */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* Threat Reports Trend Line Chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg font-mono">
          <h3 className="text-sm font-bold text-slate-300 mb-4 flex items-center gap-2 font-mono">
            <Activity className="w-4 h-4 text-cyan-400" /> Threat Reports Trend
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={chartData.reports_generated || [
                { label: "Jul 10", value: 3 },
                { label: "Jul 11", value: 5 },
                { label: "Jul 12", value: 4 },
                { label: "Jul 13", value: 8 },
                { label: "Jul 14", value: 6 },
                { label: "Jul 15", value: 9 },
                { label: "Jul 16", value: 7 }
              ]}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={10} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={10} tickLine={false} />
                <ChartTooltip
                  contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }}
                />
                <Line type="monotone" dataKey="value" stroke="#06B6D4" strokeWidth={3} dot={{ fill: "#06B6D4" }} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Severity Pie Chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg font-mono">
          <h3 className="text-sm font-bold text-slate-300 mb-4 flex items-center gap-2 font-mono">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Threat Severity
          </h3>
          <div className="h-64 flex flex-col sm:flex-row items-center justify-center gap-4">
            <div className="w-full sm:w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={[
                      { name: "Critical", value: 12 },
                      { name: "High", value: 24 },
                      { name: "Medium", value: 38 },
                      { name: "Low", value: 16 },
                      { name: "Safe", value: 10 }
                    ]}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={80}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    <Cell fill={SEVERITY_COLORS.critical} />
                    <Cell fill={SEVERITY_COLORS.high} />
                    <Cell fill={SEVERITY_COLORS.medium} />
                    <Cell fill={SEVERITY_COLORS.low} />
                    <Cell fill={SEVERITY_COLORS.safe} />
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full sm:w-1/2 grid grid-cols-2 sm:grid-cols-1 gap-2 font-mono text-[10px]">
              {Object.entries(SEVERITY_COLORS).map(([sev, color]) => (
                <div key={sev} className="flex items-center gap-2">
                  <span className="w-3 h-3 rounded-sm" style={{ backgroundColor: color }} />
                  <span className="capitalize text-slate-400">{sev}:</span>
                  <span className="font-bold text-slate-200">
                    {sev === "critical" ? "12%" : sev === "high" ? "24%" : sev === "medium" ? "38%" : sev === "low" ? "16%" : "10%"}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Threat Categories Bar Chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg font-mono">
          <h3 className="text-sm font-bold text-slate-300 mb-4 flex items-center gap-2 font-mono">
            <Layers className="w-4 h-4 text-cyan-400" /> Threat Categories
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={[
                { name: "Phishing Website", value: 42 },
                { name: "Phishing Email", value: 28 },
                { name: "Malware Trojan", value: 18 },
                { name: "Script Execution", value: 12 }
              ]}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={9} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={10} tickLine={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                <Bar dataKey="value" fill="#3B82F6" radius={[4, 4, 0, 0]}>
                  <Cell fill="#06B6D4" />
                  <Cell fill="#3B82F6" />
                  <Cell fill="#F59E0B" />
                  <Cell fill="#EF4444" />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Monthly Area Chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg font-mono">
          <h3 className="text-sm font-bold text-slate-300 mb-4 flex items-center gap-2 font-mono">
            <Sliders className="w-4 h-4 text-purple-400" /> Monthly Report Generation
          </h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData.monthly_reports || [
                { label: "Feb", value: 24 },
                { label: "Mar", value: 36 },
                { label: "Apr", value: 30 },
                { label: "May", value: 45 },
                { label: "Jun", value: 50 },
                { label: "Jul", value: 58 }
              ]}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="label" stroke="#94a3b8" fontSize={10} tickLine={false} />
                <YAxis stroke="#94a3b8" fontSize={10} tickLine={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                <defs>
                  <linearGradient id="areaColor" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <Area type="monotone" dataKey="value" stroke="#8B5CF6" strokeWidth={2} fillOpacity={1} fill="url(#areaColor)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>

      {/* 🔷 6) ATTACK SOURCE ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* SVG World Map / Heatmap Block */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg relative flex flex-col justify-between">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
            <h3 className="text-sm font-bold text-slate-300 flex items-center gap-2 font-mono">
              <Globe className="w-4 h-4 text-cyan-400" /> Attack Source Visualizer
            </h3>
            <div className="flex bg-slate-900 border border-slate-850 p-1 rounded-lg">
              <button
                onClick={() => setAttackAnalyticsView("map")}
                className={`px-3 py-1 text-[10px] font-bold font-mono uppercase rounded-md transition-all cursor-pointer ${
                  attackAnalyticsView === "map" ? "bg-cyan-500/10 text-cyan-400 border border-cyan-500/20" : "text-slate-500 hover:text-slate-300"
                }`}
              >
                World Map
              </button>
              <button
                onClick={() => setAttackAnalyticsView("heatmap")}
                className={`px-3 py-1 text-[10px] font-bold font-mono uppercase rounded-md transition-all cursor-pointer ${
                  attackAnalyticsView === "heatmap" ? "bg-cyan-500/10 text-cyan-400 border border-cyan-500/20" : "text-slate-500 hover:text-slate-300"
                }`}
              >
                Heatmap
              </button>
            </div>
          </div>

          <div className="relative h-72 rounded-lg bg-slate-950/80 border border-slate-900 flex items-center justify-center overflow-hidden">
            {attackAnalyticsView === "map" ? (
              // Interactive SVG Map Diagram
              <svg viewBox="0 0 1000 480" className="w-full h-full opacity-80 transition-opacity">
                {/* SVG Path Map of Continents */}
                <g fill="#1E293B" stroke="#334155" strokeWidth="0.8">
                  {/* North America */}
                  <path d="M120 100 L300 100 L250 250 L100 250 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("United States")} onMouseLeave={() => setHoveredCountry(null)} />
                  {/* South America */}
                  <path d="M220 260 L320 260 L280 430 L220 430 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("Brazil")} onMouseLeave={() => setHoveredCountry(null)} />
                  {/* Europe / Russia */}
                  <path d="M420 80 L620 80 L580 180 L420 180 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("Russia")} onMouseLeave={() => setHoveredCountry(null)} />
                  {/* China / Asia */}
                  <path d="M600 120 L800 120 L760 300 L560 300 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("China")} onMouseLeave={() => setHoveredCountry(null)} />
                  {/* Africa */}
                  <path d="M440 200 L560 200 L520 380 L440 380 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("Nigeria")} onMouseLeave={() => setHoveredCountry(null)} />
                  {/* Australia */}
                  <path d="M780 320 L880 320 L840 430 L740 430 Z" className="hover:fill-slate-800 transition-colors" onMouseEnter={() => setHoveredCountry("Australia")} onMouseLeave={() => setHoveredCountry(null)} />
                </g>

                {/* Simulated threat attack vectors */}
                <g stroke="#EF4444" strokeWidth="1.5" strokeDasharray="5,5" fill="none">
                  {/* Russia to US */}
                  <path d="M 520,130 Q 300,100 200,175" className="animate-[dash_4s_linear_infinite]" />
                  {/* China to US */}
                  <path d="M 680,210 Q 420,120 200,175" className="animate-[dash_4s_linear_infinite]" />
                  {/* Russia to India */}
                  <path d="M 520,130 Q 580,200 660,250" className="animate-[dash_4s_linear_infinite]" />
                </g>

                {/* Source Nodes */}
                <g fill="#EF4444">
                  <circle cx="520" cy="130" r="6" className="animate-ping" />
                  <circle cx="520" cy="130" r="4" />
                  
                  <circle cx="680" cy="210" r="6" className="animate-ping" />
                  <circle cx="680" cy="210" r="4" />
                </g>

                {/* Target Nodes */}
                <g fill="#06B6D4">
                  <circle cx="200" cy="175" r="7" className="animate-pulse" />
                  <circle cx="200" cy="175" r="3" />

                  <circle cx="660" cy="250" r="7" className="animate-pulse" />
                  <circle cx="660" cy="250" r="3" />
                </g>

                {/* Text Labels */}
                <text x="535" y="135" fill="#EF4444" fontSize="10" fontWeight="bold" fontFamily="monospace">SRC: Russia</text>
                <text x="695" y="215" fill="#EF4444" fontSize="10" fontWeight="bold" fontFamily="monospace">SRC: China</text>
                <text x="140" y="165" fill="#06B6D4" fontSize="10" fontWeight="bold" fontFamily="monospace">TARGET: DC_01</text>
                <text x="680" y="255" fill="#06B6D4" fontSize="10" fontWeight="bold" fontFamily="monospace">TARGET: SOC_IN</text>
              </svg>
            ) : (
              // Heatmap grid (Hours of day vs severity)
              <div className="w-full h-full p-4 flex flex-col justify-between">
                <div className="grid grid-cols-13 gap-1.5 w-full flex-grow">
                  {/* Header Row */}
                  <div className="text-[8px] font-mono text-slate-500 font-mono">SEV</div>
                  {Array.from({ length: 12 }).map((_, i) => (
                    <div key={i} className="text-[8px] font-mono text-slate-500 text-center font-mono">{i * 2}h</div>
                  ))}
                  
                  {/* Heat Rows */}
                  {["Critical", "High", "Medium", "Low"].map((sev, idx) => (
                    <React.Fragment key={sev}>
                      <div className="text-[9px] font-mono font-bold text-slate-400 capitalize flex items-center font-mono">{sev}</div>
                      {Array.from({ length: 12 }).map((_, i) => {
                        const intensity = (i * idx + 3) % 5; // simulated weight
                        return (
                          <div
                            key={i}
                            className={`rounded-sm transition-all duration-300 hover:scale-110 cursor-pointer ${
                              intensity === 4 ? "bg-red-500 shadow-[0_0_6px_#EF4444]" :
                              intensity === 3 ? "bg-orange-500" :
                              intensity === 2 ? "bg-yellow-600/70" :
                              intensity === 1 ? "bg-blue-900/60" : "bg-slate-900"
                            }`}
                            title={`${sev} threats at ${i * 2}:00 - Intensity Level ${intensity}`}
                          />
                        );
                      })}
                    </React.Fragment>
                  ))}
                </div>
                <div className="flex justify-end gap-3 text-[8px] font-mono text-slate-500 mt-2 font-mono">
                  <div className="flex items-center gap-1"><span className="w-2.5 h-2.5 bg-slate-900 border border-slate-800 rounded-sm" /> Safe</div>
                  <div className="flex items-center gap-1"><span className="w-2.5 h-2.5 bg-blue-900/60 rounded-sm" /> Low</div>
                  <div className="flex items-center gap-1"><span className="w-2.5 h-2.5 bg-yellow-600/70 rounded-sm" /> Medium</div>
                  <div className="flex items-center gap-1"><span className="w-2.5 h-2.5 bg-orange-500 rounded-sm" /> High</div>
                  <div className="flex items-center gap-1"><span className="w-2.5 h-2.5 bg-red-500 rounded-sm" /> Critical</div>
                </div>
              </div>
            )}

            {/* Float Overlay Country Badge */}
            {hoveredCountry && (
              <div className="absolute bottom-3 left-3 px-2 py-1 rounded bg-[#0F172A] border border-[#334155] text-[9px] font-mono text-white shadow-md font-mono">
                Focus Region: <span className="text-cyan-400 font-bold">{hoveredCountry}</span>
              </div>
            )}
          </div>
        </div>

        {/* Side statistics lists */}
        <div className="space-y-4">
          
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-md">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 font-mono mb-3">Threat Source Entities</h4>
            <div className="space-y-2 text-xs font-mono">
              {[
                { name: "Russian Federation", ip: "185.220.101.4", count: 412, pct: 45 },
                { name: "China (Beijing)", ip: "103.22.201.12", count: 284, pct: 31 },
                { name: "North Korea", ip: "175.45.176.4", count: 120, pct: 13 },
                { name: "Romania", ip: "193.226.140.2", count: 98, pct: 11 }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-center p-2 rounded bg-slate-900/50 border border-slate-850">
                  <div>
                    <span className="font-bold text-slate-200 block">{item.name}</span>
                    <span className="text-[10px] text-slate-500">{item.ip}</span>
                  </div>
                  <div className="text-right">
                    <span className="font-bold text-red-400">{item.count} attacks</span>
                    <span className="text-[9px] text-slate-600 block">{item.pct}% ratio</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-md">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-400 font-mono mb-3">Internal Target Groups</h4>
            <div className="space-y-2 text-xs font-mono">
              {[
                { name: "Finance Department", asset: "Active Directory Host DB", count: 18 },
                { name: "IT Operations Center", asset: "Domain Controller DC_01", count: 12 },
                { name: "Executive Suite", asset: "SSO Exchange Relay", count: 8 },
                { name: "Engineering Server Room", asset: "Jenkins Builder Subnet", count: 5 }
              ].map((item, idx) => (
                <div key={idx} className="p-2.5 rounded bg-slate-900/50 border border-slate-850">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-slate-200">{item.name}</span>
                    <span className="px-1.5 py-0.5 rounded bg-red-500/10 text-[9px] font-bold text-red-400 border border-red-500/20">{item.count} hits</span>
                  </div>
                  <span className="text-[9px] text-slate-500 mt-1 block">Asset: {item.asset}</span>
                </div>
              ))}
            </div>
          </div>

        </div>

      </div>

      {/* 🔷 7) AI REPORT INSIGHTS */}
      <div className="p-5 rounded-xl border border-slate-800 bg-slate-900/40 relative overflow-hidden shadow-2xl font-sans">
        <div className="absolute top-0 right-0 w-80 h-80 bg-gradient-to-bl from-blue-500/5 to-transparent rounded-full -mr-20 -mt-20 pointer-events-none" />
        
        <h3 className="text-sm font-bold text-slate-200 mb-5 flex items-center gap-2 font-mono">
          <Cpu className="w-5 h-5 text-cyan-400 animate-pulse" /> AI Executive Threat Summary
        </h3>

        <div className="flex flex-col lg:flex-row gap-6 items-center">
          
          {/* Organization Score Dial Gauge */}
          <div className="w-40 h-40 shrink-0 relative flex items-center justify-center">
            <svg className="w-full h-full transform -rotate-90">
              <circle
                cx="80"
                cy="80"
                r="64"
                stroke="#1E293B"
                strokeWidth="10"
                fill="transparent"
              />
              <circle
                cx="80"
                cy="80"
                r="64"
                stroke="url(#dialGradient)"
                strokeWidth="10"
                fill="transparent"
                strokeDasharray={402}
                strokeDashoffset={402 - (402 * 78) / 100}
                className="transition-all duration-1000 ease-out"
              />
              <defs>
                <linearGradient id="dialGradient" x1="0%" y1="0%" x2="100%" y2="100%">
                  <stop offset="0%" stopColor="#3B82F6" />
                  <stop offset="100%" stopColor="#06B6D4" />
                </linearGradient>
              </defs>
            </svg>
            <div className="absolute flex flex-col items-center">
              <span className="text-3xl font-black text-white tracking-tight font-mono">78%</span>
              <span className="text-[9px] font-mono text-cyan-400 uppercase font-bold tracking-widest mt-0.5">B+ Secure</span>
            </div>
          </div>

          {/* AI insights statements */}
          <div className="flex-1 space-y-4">
            <div>
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 font-bold">Heuristic Trend Analysis</span>
              <p className="text-xs text-slate-300 leading-relaxed mt-1">
                {aiInsights.organization_security_trend || "Phishing threats remain highly elevated. Overall system defensive playbooks are executing with a 98.4% containment rate. Model drift indicates potential decay in URL phishing vectors, retraining scheduled."}
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
              <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-850/80">
                <span className="text-[10px] text-red-400 block font-bold">☠️ Most Dangerous Threat</span>
                <span className="text-slate-200 mt-1 block font-semibold truncate">{aiInsights.most_common_threat || "Credential Phishing Web Host"}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-850/80">
                <span className="text-[10px] text-orange-400 block font-bold">🌍 Originating Hotspot</span>
                <span className="text-slate-200 mt-1 block font-semibold font-mono">Russian Federation (AS4890)</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950/50 border border-slate-850/80">
                <span className="text-[10px] text-cyan-400 block font-bold">🔮 AI Future Prediction</span>
                <span className="text-slate-200 mt-1 block font-semibold font-mono">MFA Bypass Campaign (92% Prob)</span>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-cyan-950/10 border border-cyan-800/30 flex items-start gap-2">
              <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <div>
                <span className="text-[10px] font-bold font-mono text-cyan-400 uppercase tracking-wide">AI Containment Directive</span>
                <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed font-sans">
                  {aiInsights.ai_recommendation_summary || "Enforce multi-factor authentication (MFA) immediately across IT/Finance staff; block active external domains identified in live feed scan history; and execute scheduled backup procedures."}
                </p>
              </div>
            </div>
          </div>

        </div>
      </div>

      {/* 🔷 8) CRITICAL THREATS & RESPONSE WORKSPACE */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/10 backdrop-blur-md shadow-lg font-mono">
        <h3 className="text-sm font-bold text-slate-200 mb-4 flex items-center gap-2 font-mono">
          <AlertOctagon className="w-4 h-4 text-red-500 animate-pulse" /> Critical Incidents Requiring Containment
        </h3>
        
        <div className="space-y-2 text-xs font-mono">
          {threatReports.filter(t => t.scan?.risk_level === "critical").slice(0, 3).map((item) => (
            <div key={item.id} className="p-3 rounded-lg bg-slate-950/60 border border-red-500/20 flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 font-bold border border-red-500/30">CRITICAL</span>
                  <span className="font-bold text-slate-200">{item.title}</span>
                  <span className="text-slate-500 text-[10px]">({item.scan?.scan_type})</span>
                </div>
                <p className="text-[11px] text-slate-400 mt-1 truncate max-w-[500px]" title={item.scan?.scan_target}>Target: {item.scan?.scan_target}</p>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-right">
                <div>
                  <span className="text-[10px] text-slate-500 block">Assigned Analyst</span>
                  <span className="font-bold text-slate-300">SOC Lead Handler</span>
                </div>
                <div className="flex gap-2">
                  {item.status !== "resolved" ? (
                    <button
                      onClick={() => handleUpdateStatus(item.id, "resolved")}
                      className="px-3 h-8 rounded bg-red-600 hover:bg-red-500 text-white text-[10px] font-bold transition-all shadow-[0_0_10px_rgba(239,68,68,0.2)] cursor-pointer"
                    >
                      Execute Playbook
                    </button>
                  ) : (
                    <span className="px-3 h-8 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[10px] font-bold flex items-center gap-1">
                      <Check className="w-3.5 h-3.5" /> Mitigated
                    </span>
                  )}
                  <button
                    onClick={() => { setSelectedIncident(item); setSelectedReport(null); }}
                    className="px-3 h-8 rounded bg-slate-800 border border-slate-700 hover:bg-slate-700 text-slate-300 text-[10px] font-bold transition-colors cursor-pointer"
                  >
                    View IOCs
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 9) REPORT DETAILS SLIDE-OUT PANEL (Drawer Modals) */}
      {selectedIncident && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex justify-end backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-xl bg-[#0F172A] border-l border-[#334155] p-6 shadow-2xl flex flex-col justify-between overflow-y-auto animate-slide-left h-full">
            <div>
              
              {/* Drawer Header */}
              <div className="flex justify-between items-start border-b border-slate-800 pb-4 mb-4 font-mono">
                <div>
                  <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-widest font-bold">Threat Incident Operator Drawer</span>
                  <h2 className="text-base font-bold text-white mt-1">TR-2026-{String(selectedIncident.id).padStart(3, "0")} details</h2>
                  <span className="text-xs font-mono text-slate-400">{selectedIncident.title}</span>
                </div>
                <button
                  onClick={() => setSelectedIncident(null)}
                  className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Details Content */}
              <div className="space-y-4 text-xs font-mono">
                
                {/* Meta details */}
                <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-slate-950/50 border border-slate-900">
                  <div>
                    <span className="text-slate-500 text-[10px] block">Threat Category</span>
                    <span className="text-slate-300 font-bold">{selectedIncident.scan?.threat_category || "Spoofing Website"}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">Threat Score</span>
                    <span className="text-red-400 font-bold font-mono">{selectedIncident.scan?.threat_score || 88}% Confidence</span>
                  </div>
                  <div className="mt-2">
                    <span className="text-slate-500 text-[10px] block">Severity</span>
                    <span className="font-bold text-red-500 uppercase">{selectedIncident.scan?.risk_level}</span>
                  </div>
                  <div className="mt-2">
                    <span className="text-slate-500 text-[10px] block">Status</span>
                    <span className="font-bold text-slate-300 uppercase">{selectedIncident.status}</span>
                  </div>
                </div>

                {/* Target */}
                <div>
                  <span className="text-slate-500 text-[10px] block font-bold">Target Ingestion Route</span>
                  <div className="p-2 rounded bg-slate-950 text-slate-300 mt-1 border border-slate-900 truncate">
                    {selectedIncident.scan?.scan_target}
                  </div>
                </div>

                {/* Overview */}
                <div>
                  <span className="text-slate-500 text-[10px] block font-bold">Threat Summary description</span>
                  <p className="text-slate-400 leading-relaxed mt-1 p-2 rounded bg-slate-950/30 border border-slate-900">
                    {selectedIncident.description}
                  </p>
                </div>

                {/* 🛡 MITRE ATT&CK Mapping */}
                <div>
                  <span className="text-cyan-400 text-[10px] font-bold uppercase tracking-wider block mb-1">🛡 MITRE ATT&CK Mapping matrix</span>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-2 rounded bg-slate-900 border border-slate-850">
                      <span className="text-slate-500 block text-[9px]">Tactic</span>
                      <span className="font-bold text-slate-200">Initial Access (TA0001)</span>
                    </div>
                    <div className="p-2 rounded bg-slate-900 border border-slate-850">
                      <span className="text-slate-500 block text-[9px]">Technique</span>
                      <span className="font-bold text-slate-200">Phishing: Spearphishing Link (T1566.002)</span>
                    </div>
                  </div>
                </div>

                {/* 📋 IOC & CVE References */}
                <div>
                  <span className="text-cyan-400 text-[10px] font-bold uppercase tracking-wider block mb-1">📋 Heuristic IOCs & CVE details</span>
                  <div className="p-2 rounded bg-slate-900 border border-slate-850 space-y-1 text-[11px]">
                    <div className="flex justify-between"><span className="text-slate-500">Source Host:</span><span className="text-slate-300 font-mono">facebook-security-login.xyz</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">IP Host route:</span><span className="text-slate-300 font-mono">185.220.101.4 (Tor Exit node)</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">CVE Reference:</span><span className="text-slate-300 font-mono">CVE-2026-9043 (SSO redirect hijack)</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">MD5 signature:</span><span className="text-slate-400 truncate max-w-[200px] font-mono" title="0a8f9c0c1e2f3d4b5a6b7c8d9e0f1a2b">0a8f9c0c1e2f3d4b5a6b7c8d9e0f1a2b</span></div>
                  </div>
                </div>

                {/* 📊 10) INCIDENT CORRELATION */}
                <div>
                  <span className="text-cyan-400 text-[10px] font-bold uppercase tracking-wider block mb-1 font-mono">📊 Incident Correlation telemetry</span>
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center p-2 rounded bg-slate-900/60 border border-slate-850">
                      <span>Related Alerts:</span>
                      <span className="px-1.5 py-0.5 rounded bg-yellow-500/10 text-yellow-400 font-bold border border-yellow-500/20 font-mono">3 ALERTS MATCHED</span>
                    </div>
                    <div className="flex justify-between items-center p-2 rounded bg-slate-900/60 border border-slate-850">
                      <span>Affected Corporate Assets:</span>
                      <span className="text-slate-300 font-bold">Finance Subnet DC_01</span>
                    </div>
                  </div>
                </div>

                {/* Recommendations */}
                <div>
                  <span className="text-purple-400 text-[10px] font-bold uppercase tracking-wider flex items-center gap-1 font-mono">
                    <Terminal className="w-3.5 h-3.5" /> Containment Playbook checklist
                  </span>
                  <ul className="space-y-1.5 mt-1.5 list-none pl-0 font-mono">
                    {(() => {
                      try {
                        const recs = JSON.parse(selectedIncident.recommendations);
                        return recs.map((rec: string, idx: number) => (
                          <li key={idx} className="p-2 rounded bg-[#1E293B]/30 border border-slate-850 flex items-start gap-2">
                            <span className="w-4 h-4 rounded-full bg-blue-500/10 text-blue-400 flex items-center justify-center font-bold text-[9px] shrink-0 mt-0.5 font-mono">{idx+1}</span>
                            <span className="text-slate-300">{rec}</span>
                          </li>
                        ));
                      } catch(e) {
                        return <li className="p-2 rounded bg-[#1E293B]/30 border border-slate-850 text-slate-400">{selectedIncident.recommendations}</li>;
                      }
                    })()}
                  </ul>
                </div>

                {/* 📄 12) REPORT HISTORY AUDIT TRAIL */}
                <div>
                  <span className="text-slate-500 text-[10px] font-bold uppercase tracking-wider block mb-1 font-mono">📄 Audit trail history</span>
                  <div className="space-y-1 font-mono text-[10px] text-slate-500">
                    <div>• Ingested via API Gateway: <b>{new Date(selectedIncident.created_at).toLocaleString()}</b></div>
                    <div>• AI classifier scan execution: Completed successfully in 14ms</div>
                    <div>• Alert notification dispatched to: <b>superadmin</b></div>
                  </div>
                </div>

              </div>
            </div>

            {/* Quick Actions Footer */}
            <div className="border-t border-slate-800 pt-4 mt-6 flex flex-wrap items-center justify-between gap-3 font-mono">
              <div className="flex gap-2">
                <a
                  href={`${API_BASE}/api/reports/${selectedIncident.id}/pdf`}
                  onClick={() => handleTrackDownload(selectedIncident.id, "PDF")}
                  className="h-10 px-4 rounded-lg bg-slate-900 border border-slate-800 hover:text-white transition-colors text-xs font-semibold flex items-center gap-2 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" /> PDF
                </a>
                <a
                  href={`${API_BASE}/api/reports/${selectedIncident.id}/csv`}
                  onClick={() => handleTrackDownload(selectedIncident.id, "CSV")}
                  className="h-10 px-4 rounded-lg bg-slate-900 border border-slate-800 hover:text-white transition-colors text-xs font-semibold flex items-center gap-2 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" /> CSV
                </a>
              </div>
              
              <div className="flex items-center gap-1.5">
                {['open', 'in_progress', 'resolved'].map(st => (
                  <button
                    key={st}
                    onClick={() => handleUpdateStatus(selectedIncident.id, st)}
                    className={`px-3 h-8 rounded text-[9px] uppercase font-bold transition-all cursor-pointer ${
                      selectedIncident.status === st
                        ? "bg-blue-600 text-white border border-blue-500 shadow-[0_0_10px_rgba(37,99,235,0.4)]"
                        : "bg-slate-900 border border-slate-800 text-slate-500 hover:text-slate-300"
                    }`}
                  >
                    {st.replace('_', ' ')}
                  </button>
                ))}
              </div>
            </div>

          </div>
        </div>
      )}

      {selectedReport && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex justify-end backdrop-blur-sm animate-fade-in font-mono">
          <div className="w-full max-w-xl bg-[#0F172A] border-l border-[#334155] p-6 shadow-2xl flex flex-col justify-between overflow-y-auto animate-slide-left h-full">
            <div>
              
              {/* Drawer Header */}
              <div className="flex justify-between items-start border-b border-slate-800 pb-4 mb-4">
                <div>
                  <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-widest font-bold">Compliance Report Document Info</span>
                  <h2 className="text-base font-bold text-white mt-1">RP-{String(selectedReport.id).padStart(3, "0")} details</h2>
                  <span className="text-xs font-mono text-slate-400">{selectedReport.name}</span>
                </div>
                <button
                  onClick={() => setSelectedReport(null)}
                  className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors animate-pulse"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              {/* Details Content */}
              <div className="space-y-4 text-xs font-mono">
                
                {/* Meta details */}
                <div className="grid grid-cols-2 gap-3 p-3 rounded-lg bg-slate-950/50 border border-slate-900">
                  <div>
                    <span className="text-slate-500 text-[10px] block">Category Type</span>
                    <span className="text-slate-300 font-bold">{selectedReport.category}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">File Format</span>
                    <span className="text-cyan-400 font-bold">{selectedReport.format}</span>
                  </div>
                  <div className="mt-2">
                    <span className="text-slate-500 text-[10px] block">File Size</span>
                    <span className="font-bold text-slate-300">{selectedReport.file_size_kb || 410} KB</span>
                  </div>
                  <div className="mt-2">
                    <span className="text-slate-500 text-[10px] block">Author</span>
                    <span className="font-bold text-slate-300">{selectedReport.generated_by || "superadmin"}</span>
                  </div>
                </div>

                <div>
                  <span className="text-slate-500 text-[10px] block font-bold">Document Version info</span>
                  <p className="text-slate-400 mt-1">Version v{selectedReport.version || 1}.0 release. Digital compliance signatures verify document integrity.</p>
                </div>

                <div>
                  <span className="text-slate-500 text-[10px] block font-bold">Report Status</span>
                  <div className="flex items-center gap-2 mt-1">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                      selectedReport.status === "Ready" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" : "bg-red-500/10 text-red-400 border border-red-500/20"
                    }`}>
                      {selectedReport.status}
                    </span>
                    <span className="text-[10px] text-slate-650">Generated on: {new Date(selectedReport.generated_on).toLocaleString()}</span>
                  </div>
                </div>

                {/* Actions logs */}
                <div>
                  <span className="text-cyan-400 text-[10px] font-bold uppercase tracking-wider block mb-1">📄 Audit trail history</span>
                  <div className="p-2.5 rounded bg-slate-900 border border-slate-850 space-y-1.5">
                    <div className="flex justify-between"><span className="text-slate-500">Document Compiled:</span><span className="text-slate-300">{new Date(selectedReport.generated_on).toLocaleString()}</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Total Downloads:</span><span className="text-slate-300 font-bold">{selectedReport.downloads || 0} times</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">Generation duration:</span><span className="text-slate-300">{selectedReport.generation_time_ms || 1842} ms</span></div>
                  </div>
                </div>

              </div>
            </div>

            {/* Quick Actions Footer */}
            <div className="border-t border-slate-800 pt-4 mt-6 flex justify-between gap-3 font-mono">
              <button
                onClick={() => {
                  triggerToast(`Downloading ${selectedReport.format} document...`);
                  handleTrackDownload(selectedReport.id, selectedReport.format);
                }}
                className="h-10 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs transition-colors flex items-center gap-2 cursor-pointer shadow-[0_0_15px_rgba(37,99,235,0.3)]"
              >
                <Download className="w-3.5 h-3.5" /> Download Document
              </button>
              
              <button
                onClick={() => handleDeleteReport(selectedReport.id)}
                className="h-10 px-4 rounded-lg bg-slate-900 border border-slate-800 text-red-500 hover:bg-red-500/10 font-semibold text-xs transition-colors flex items-center gap-2 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" /> Archive Report
              </button>
            </div>

          </div>
        </div>
      )}

      {/* 🔷 11) QUICK ACTIONS / EXPORTS & EMAIL SHARING MODALS */}
      {showGenerateModal && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm font-mono">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative">
            <button
              onClick={() => setShowGenerateModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-widest font-semibold font-mono">SOC Document center</span>
            <h3 className="text-base font-bold text-white mt-1 mb-4 font-mono">Generate Compliance Threat Report</h3>

            <form onSubmit={handleGenerateReport} className="space-y-4 text-xs font-mono">
              <div className="space-y-1">
                <label className="text-slate-400 block font-bold">Report Name</label>
                <input
                  type="text"
                  placeholder="e.g. Q3 Security Posture Audit"
                  value={genReportName}
                  onChange={(e) => setGenReportName(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-white outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-slate-400 block font-bold">Category</label>
                  <select
                    value={genReportCategory}
                    onChange={(e) => setGenReportCategory(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 outline-none cursor-pointer focus:border-cyan-500/50"
                  >
                    <option value="Threat">Threat Analytics</option>
                    <option value="AI">AI Summary</option>
                    <option value="Incident">Incident Report</option>
                    <option value="Executive">Executive Brief</option>
                    <option value="Compliance">Compliance Log</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-slate-400 block font-bold">Export Format</label>
                  <select
                    value={genReportFormat}
                    onChange={(e) => setGenReportFormat(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 outline-none cursor-pointer focus:border-cyan-500/50"
                  >
                    <option value="PDF">PDF Document</option>
                    <option value="Excel">Excel Sheet</option>
                    <option value="CSV">CSV Format</option>
                  </select>
                </div>
              </div>

              <button
                type="submit"
                disabled={actionLoading}
                className="w-full h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-all flex items-center justify-center gap-1.5 shadow-[0_0_15px_rgba(37,99,235,0.3)] disabled:opacity-50 cursor-pointer font-mono"
              >
                {actionLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Initiate Compilation thread"}
              </button>
            </form>
          </div>
        </div>
      )}

      {showScheduleModal && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm font-mono">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative font-mono">
            <button
              onClick={() => setShowScheduleModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-widest font-semibold font-mono">AI Automated Delivery</span>
            <h3 className="text-base font-bold text-white mt-1 mb-4 font-mono">Schedule Recurring Report Generation</h3>

            <form onSubmit={handleScheduleReport} className="space-y-4 text-xs font-mono">
              <div className="space-y-1">
                <label className="text-slate-400 block font-bold">Schedule Task Name</label>
                <input
                  type="text"
                  placeholder="e.g. Weekly C-Suite Threat Brief"
                  value={schedName}
                  onChange={(e) => setSchedName(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-white outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className="text-slate-400 block font-bold mb-1">Category</label>
                  <select
                    value={schedCategory}
                    onChange={(e) => setSchedCategory(e.target.value)}
                    className="w-full h-10 px-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 outline-none cursor-pointer focus:border-cyan-500/50"
                  >
                    <option value="Threat">Threat</option>
                    <option value="AI">AI</option>
                    <option value="Incident">Incident</option>
                    <option value="Executive">Executive</option>
                  </select>
                </div>
                <div>
                  <label className="text-slate-400 block font-bold mb-1">Frequency</label>
                  <select
                    value={schedFreq}
                    onChange={(e) => setSchedFreq(e.target.value)}
                    className="w-full h-10 px-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 outline-none cursor-pointer focus:border-cyan-500/50"
                  >
                    <option value="Daily">Daily</option>
                    <option value="Weekly">Weekly</option>
                    <option value="Monthly">Monthly</option>
                  </select>
                </div>
                <div>
                  <label className="text-slate-400 block font-bold mb-1">Format</label>
                  <select
                    value={schedFormat}
                    onChange={(e) => setSchedFormat(e.target.value)}
                    className="w-full h-10 px-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 outline-none cursor-pointer focus:border-cyan-500/50"
                  >
                    <option value="PDF">PDF</option>
                    <option value="Excel">Excel</option>
                    <option value="CSV">CSV</option>
                  </select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-slate-400 block font-bold font-mono">Recipient Email List (comma separated)</label>
                <input
                  type="text"
                  placeholder="e.g. security-leads@company.com, cio@company.com"
                  value={schedRecipients}
                  onChange={(e) => setSchedRecipients(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-white outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <button
                type="submit"
                disabled={actionLoading}
                className="w-full h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-all flex items-center justify-center gap-1.5 shadow-[0_0_15px_rgba(37,99,235,0.3)] disabled:opacity-50 cursor-pointer font-mono"
              >
                {actionLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Save Scheduled AI Script"}
              </button>
            </form>
          </div>
        </div>
      )}

      {showShareModal && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm font-mono">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative font-mono">
            <button
              onClick={() => setShowShareModal(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <span className="text-[9px] font-mono text-cyan-400 uppercase tracking-widest font-semibold font-mono">Secure dispatch</span>
            <h3 className="text-base font-bold text-white mt-1 mb-2 font-mono">Share Threat Report via Email</h3>
            <p className="text-[11px] text-slate-500 font-mono mb-4">Dispatches report: {showShareModal.name}</p>

            <form onSubmit={handleShareReport} className="space-y-4 text-xs font-mono">
              <div className="space-y-1">
                <label className="text-slate-400 block font-bold font-mono font-mono">Email Address</label>
                <input
                  type="email"
                  placeholder="operator@company.com"
                  value={shareEmail}
                  onChange={(e) => setShareEmail(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-white outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <button
                type="submit"
                disabled={actionLoading}
                className="w-full h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-all flex items-center justify-center gap-1.5 shadow-[0_0_15px_rgba(37,99,235,0.3)] disabled:opacity-50 cursor-pointer font-mono"
              >
                {actionLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Dispatch Email Block"}
              </button>
            </form>
          </div>
        </div>
      )}

    </div>
  );
}
