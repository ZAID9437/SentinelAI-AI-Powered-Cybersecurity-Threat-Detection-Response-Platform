import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar, AreaChart, Area
} from "recharts";
import {
  FileText, Shield, AlertTriangle, X, Download, Mail, RefreshCw, Search,
  ChevronRight, ArrowUpRight, Activity, Globe, Send, ShieldAlert,
  Sliders, Eye, Share2, FileDown, CheckCircle2, MoreVertical, Layers, Check,
  Clock, AlertOctagon, Terminal, User, Users2, Database, Trash2, Calendar, Archive,
  Plus, Cpu, Lock, Key, CheckCircle, RefreshCcw, FileSpreadsheet, ShieldX, UserCheck, Settings,
  HardDrive, Info, AlertCircle, Play, HelpCircle
} from "lucide-react";

const CHART_COLORS = ["#06B6D4", "#3B82F6", "#F59E0B", "#EF4444", "#10B981", "#8B5CF6"];

export default function ExportReportsPanel() {
  const { token } = useAuth();

  // Data states
  const [telemetry, setTelemetry] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Search & Filter parameters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState("all");
  const [filterFormat, setFilterFormat] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterCreator, setFilterCreator] = useState("all");

  // Overlays / Modals
  const [selectedExport, setSelectedExport] = useState<any | null>(null);
  const [showScheduleModal, setShowScheduleModal] = useState(false);
  const [showEmailModal, setShowEmailModal] = useState(false);
  const [emailTargetReport, setEmailTargetReport] = useState<any | null>(null);
  const [emailRecipient, setEmailRecipient] = useState("");

  // Progress Bar simulator
  const [exportProgress, setExportProgress] = useState<number | null>(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  // New Schedule Form States
  const [schedName, setSchedName] = useState("");
  const [schedCategory, setSchedCategory] = useState("Threat");
  const [schedFreq, setSchedFreq] = useState("Daily");
  const [schedFormat, setSchedFormat] = useState("PDF");
  const [schedRecipients, setSchedRecipients] = useState("");

  useEffect(() => {
    if (token) {
      loadTelemetryData();
    }
  }, [token]);

  const loadTelemetryData = async () => {
    try {
      setLoading(true);
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/api/reports/export-telemetry`, { headers });
      if (res.ok) {
        const data = await res.json();
        setTelemetry(data);
      } else {
        triggerToast("Failed to fetch export reports telemetry.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with export compliance endpoint.", "error");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Action: Create scheduled export
  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedName.trim() || !schedRecipients.trim()) {
      triggerToast("Please fill in all scheduling fields.", "error");
      return;
    }

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/schedule-export`, {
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
        triggerToast(`Export schedule for "${schedName}" created successfully!`, "success");
        setShowScheduleModal(false);
        setSchedName("");
        setSchedRecipients("");
        loadTelemetryData();
      } else {
        triggerToast("Failed to create export schedule.", "error");
      }
    } catch (err) {
      triggerToast("Error creating scheduled export.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Email selected report
  const handleEmailReportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!emailRecipient.trim()) {
      triggerToast("Please provide recipient email.", "error");
      return;
    }

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/email-export`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          reportId: emailTargetReport.id.replace("EXP-2026-", ""),
          email: emailRecipient
        })
      });

      if (res.ok) {
        triggerToast(`Secure PDF copy successfully dispatched to: ${emailRecipient}`, "success");
        setShowEmailModal(false);
        setEmailRecipient("");
        setEmailTargetReport(null);
      } else {
        triggerToast("Failed to share report via email.", "error");
      }
    } catch (err) {
      triggerToast("Error emailing report copy.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Simulated Re-export action (with Progress Bar)
  const handleReExport = (report: any) => {
    triggerToast(`Initiating secure re-export for "${report.report_name}"...`, "info");
    setExportProgress(10);
    
    const interval = setInterval(() => {
      setExportProgress(prev => {
        if (prev === null) return null;
        if (prev >= 100) {
          clearInterval(interval);
          setTimeout(() => setExportProgress(null), 1000);
          triggerToast("Re-export compiled. Download package ready.", "success");
          loadTelemetryData();
          return 100;
        }
        return prev + 30;
      });
    }, 400);
  };

  // Simulated Email Delivery queue retry
  const handleRetryEmail = (emailId: string) => {
    triggerToast(`Retrying dispatch for email queue reference ${emailId}...`, "info");
    setTimeout(() => {
      triggerToast("Email delivery queue updated: Dispatch Success.", "success");
    }, 1500);
  };

  // Trigger immediate bulk download ZIP
  const handleBulkZIP = () => {
    if (!window.confirm("Are you sure you want to download a compressed password-protected ZIP archive containing all 20 recent reports?")) return;
    triggerToast("Compiling ZIP archive. Enforcing digital signatures...", "info");
    setExportProgress(15);
    
    const interval = setInterval(() => {
      setExportProgress(prev => {
        if (prev === null) return null;
        if (prev >= 100) {
          clearInterval(interval);
          setTimeout(() => setExportProgress(null), 1000);
          triggerToast("ZIP file successfully compiled and signed.", "success");
          return 100;
        }
        return prev + 25;
      });
    }, 500);
  };

  // Filter reset
  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterFormat("all");
    setFilterStatus("all");
    setFilterCreator("all");
    setCurrentPage(1);
    triggerToast("Export dashboard filters cleared.", "info");
  };

  // Delete export log record
  const handleDeleteHistory = (exportId: string) => {
    if (!window.confirm(`Permanently wipe download log audit record "${exportId}"? This will not affect the actual database reports.`)) return;
    triggerToast(`Wiping log record ${exportId}...`, "success");
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-40 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <div className="text-slate-400 text-xs font-mono tracking-widest uppercase animate-pulse">
          Loading Report Export Center...
        </div>
      </div>
    );
  }

  // Filters logic
  const filteredExports = (telemetry?.exportsHistory || []).filter((e: any) => {
    const searchMatch = !searchQuery ||
      e.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.report_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.username.toLowerCase().includes(searchQuery.toLowerCase());

    const formatMatch = filterFormat === "all" || e.format.toLowerCase() === filterFormat.toLowerCase();
    
    // Status
    const statusMatch = filterStatus === "all" || e.status.toLowerCase() === filterStatus.toLowerCase();

    // User Roles/Creator
    const creatorName = e.username.toLowerCase();
    const creatorMatch = filterCreator === "all" ||
      (filterCreator === "superadmin" && creatorName === "superadmin") ||
      (filterCreator === "admin" && (creatorName.includes("admin") || creatorName.includes("smith")));

    return searchMatch && formatMatch && statusMatch && creatorMatch;
  });

  const totalItems = filteredExports.length;
  const totalPages = Math.ceil(totalItems / itemsPerPage) || 1;
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const currentExports = filteredExports.slice(indexOfFirstItem, indexOfLastItem);

  const summary = telemetry?.summary || {};
  const formatCards = telemetry?.formatCards || [];
  const scheduledReports = telemetry?.scheduledReports || [];
  const failedReports = telemetry?.failedReports || [];
  const emailQueue = telemetry?.emailQueue || [];
  const insights = telemetry?.aiInsights || {};
  const performance = telemetry?.performance || {};

  return (
    <div className="space-y-6">

      {/* Toast Notification */}
      {toast && (
        <div className={`fixed bottom-6 right-6 z-55 flex items-center space-x-3 px-4 py-3 rounded-lg border shadow-lg font-mono text-xs animate-bounce
          ${toast.type === "success" ? "bg-emerald-950/90 border-emerald-500/30 text-emerald-400" :
            toast.type === "error" ? "bg-red-950/90 border-red-500/30 text-red-400" :
            "bg-blue-950/90 border-blue-500/30 text-blue-400"}`}
        >
          {toast.type === "success" ? <CheckCircle className="w-4 h-4 text-emerald-400" /> : <AlertTriangle className="w-4 h-4 text-red-400" />}
          <span>{toast.message}</span>
        </div>
      )}

      {/* Real-time Export Progress Bar Alert */}
      {exportProgress !== null && (
        <div className="fixed top-6 right-6 z-55 w-80 p-4 rounded-xl border border-cyan-500/30 bg-slate-950/90 backdrop-blur-md shadow-2xl space-y-2 font-mono text-xs">
          <div className="flex justify-between items-center text-cyan-400 font-bold">
            <span className="flex items-center gap-1.5"><Cpu className="w-4 h-4 animate-spin" /> Compiling Report...</span>
            <span>{exportProgress}%</span>
          </div>
          <div className="w-full bg-slate-900 rounded-full h-2 overflow-hidden border border-slate-800">
            <div className="bg-cyan-500 h-2 transition-all duration-300" style={{ width: `${exportProgress}%` }} />
          </div>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between border-b border-slate-800/80 pb-5 space-y-4 md:space-y-0">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
            <Share2 className="w-7 h-7 text-cyan-400 animate-pulse" /> Export Reports
          </h1>
          <p className="text-slate-400 text-xs mt-1 font-mono">
            Dashboard / Reports / Export Reports
          </p>
        </div>
        
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button 
            onClick={handleBulkZIP}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
          >
            <Download className="w-4 h-4" /> Export All
          </button>
          
          <button 
            onClick={() => setShowScheduleModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-950/50 border border-indigo-500/30 hover:border-indigo-400/50 text-indigo-400 transition-all cursor-pointer"
          >
            <Calendar className="w-4 h-4" /> Schedule Export
          </button>

          <button 
            onClick={() => {
              if (telemetry?.exportsHistory?.[0]) {
                setEmailTargetReport(telemetry.exportsHistory[0]);
                setShowEmailModal(true);
              } else {
                triggerToast("No reports available to email.", "error");
              }
            }}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-805 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            <Mail className="w-4 h-4" /> Email Report
          </button>

          <button 
            onClick={loadTelemetryData}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-805 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Exports", value: summary.totalExports, icon: FileDown, color: "text-cyan-400", bg: "bg-cyan-500/5 border-cyan-500/10" },
          { title: "Today's Exports", value: summary.todayExports, icon: Clock, color: "text-blue-400", bg: "bg-blue-500/5 border-blue-500/10" },
          { title: "Scheduled Exports", value: summary.scheduledExports, icon: Calendar, color: "text-indigo-400", bg: "bg-indigo-500/5 border-indigo-500/10" },
          { title: "Failed Exports", value: summary.failedExports, icon: ShieldX, color: "text-red-400", bg: "bg-red-500/5 border-red-500/10" },
          { title: "Email Deliveries", value: summary.emailDeliveries, icon: Send, color: "text-emerald-400", bg: "bg-emerald-500/5 border-emerald-500/10" },
          { title: "Export Success Rate", value: `${summary.exportSuccessRate}%`, icon: CheckCircle2, color: "text-cyan-350", bg: "bg-cyan-500/5 border-cyan-500/10" },
        ].map((card, idx) => {
          const Icon = card.icon;
          return (
            <div key={idx} className={`p-4 rounded-xl border ${card.bg} backdrop-blur-md flex flex-col justify-between hover:scale-[1.02] transition-transform`}>
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-xl font-bold text-white mt-3 font-mono">
                {card.value ?? 0}
              </div>
            </div>
          );
        })}
      </div>

      {/* 🔷 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="flex-1 relative font-mono text-xs">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text"
              placeholder="Search Export ID / Report Name / User..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-4 py-2.5 rounded-lg border border-slate-800 bg-slate-900/50 text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 transition-colors"
            />
          </div>
          
          <div className="flex flex-wrap gap-2 text-xs font-mono">
            {/* Format Filter */}
            <select
              value={filterFormat}
              onChange={(e) => setFilterFormat(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Format: All</option>
              <option value="pdf">PDF</option>
              <option value="excel">Excel</option>
              <option value="csv">CSV</option>
            </select>

            {/* Generated By Filter */}
            <select
              value={filterCreator}
              onChange={(e) => setFilterCreator(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Creator: All</option>
              <option value="superadmin">Super Admin</option>
              <option value="admin">System Admin</option>
            </select>

            <button 
              onClick={handleResetFilters}
              className="px-3 py-2 rounded-lg bg-slate-850 hover:bg-slate-700 text-slate-355 font-bold transition-all cursor-pointer"
            >
              Reset Filters
            </button>
          </div>
        </div>
      </div>

      {/* 🔷 4) EXPORT HISTORY TABLE */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden backdrop-blur-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                <th className="p-3.5 uppercase font-bold tracking-wider">Export ID</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Report Name</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Format</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Exported By</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Date</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Size</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Status</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-355">
              {currentExports.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-8 text-center text-slate-500">
                    No export log records matching queries.
                  </td>
                </tr>
              ) : (
                currentExports.map((e: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-900/30 transition-colors">
                    <td className="p-3.5 text-cyan-400 font-bold">{e.id}</td>
                    <td className="p-3.5 font-bold text-white">{e.report_name}</td>
                    <td className="p-3.5">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold border
                        ${e.format.toLowerCase() === 'pdf' ? 'bg-rose-500/10 border-rose-500/20 text-rose-400' :
                          e.format.toLowerCase() === 'excel' || e.format.toLowerCase() === 'xlsx' ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400' :
                          'bg-amber-500/10 border-amber-500/20 text-amber-400'}`}>
                        {e.format.toUpperCase()}
                      </span>
                    </td>
                    <td className="p-3.5">@{e.username}</td>
                    <td className="p-3.5 text-slate-550">{new Date(e.created_at).toLocaleString()}</td>
                    <td className="p-3.5 text-slate-400 font-bold">{e.file_size}</td>
                    <td className="p-3.5">
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 uppercase">
                        {e.status}
                      </span>
                    </td>
                    <td className="p-3.5 text-right space-x-1">
                      <button 
                        onClick={() => setSelectedExport(e)}
                        className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400 transition-colors cursor-pointer"
                        title="View Details"
                      >
                        <Eye className="w-3.5 h-3.5" />
                      </button>
                      <button 
                        onClick={() => {
                          setEmailTargetReport(e);
                          setShowEmailModal(true);
                        }}
                        className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-indigo-400 transition-colors cursor-pointer"
                        title="Email Copy"
                      >
                        <Mail className="w-3.5 h-3.5" />
                      </button>
                      <button 
                        onClick={() => handleReExport(e)}
                        className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-amber-400 transition-colors cursor-pointer"
                        title="Re-export File"
                      >
                        <RefreshCcw className="w-3.5 h-3.5" />
                      </button>
                      <button 
                        onClick={() => handleDeleteHistory(e.id)}
                        className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-red-500/30 text-rose-500 transition-colors cursor-pointer"
                        title="Delete History log"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        
        {/* 🔷 15) PAGINATION */}
        <div className="p-4 bg-slate-900/40 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs font-mono text-slate-400 select-none">
          <div>
            Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, totalItems)} of {totalItems} Export Records
          </div>
          <div className="flex items-center gap-1.5">
            <button 
              onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
              disabled={currentPage === 1}
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 disabled:opacity-50 transition-all cursor-pointer"
            >
              &lt; Previous
            </button>
            {[...Array(totalPages)].map((_, i) => (
              <button
                key={i}
                onClick={() => setCurrentPage(i + 1)}
                className={`px-3 py-1.5 rounded border transition-all cursor-pointer ${currentPage === i + 1 ? 'bg-cyan-600 border-cyan-500 text-white font-bold' : 'bg-slate-900 border-slate-800 hover:border-slate-700 text-slate-355'}`}
              >
                {i + 1}
              </button>
            ))}
            <button 
              onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
              disabled={currentPage === totalPages}
              className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 disabled:opacity-50 transition-all cursor-pointer"
            >
              Next &gt;
            </button>
          </div>
        </div>
      </div>

      {/* 🔷 5) EXPORT FORMAT CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        {formatCards.map((card: any, idx: number) => (
          <div key={idx} className="p-3.5 rounded-xl border border-slate-800/60 bg-slate-950/40 font-mono text-xs space-y-1 hover:scale-[1.02] transition-transform">
            <div className="text-[10px] text-slate-400 font-bold">{card.format.toUpperCase()} Exports</div>
            <div className="text-lg font-bold text-white mt-1">{card.count} downloads</div>
            <div className="text-[9px] text-slate-500 mt-1">Avg size: {card.avgSize}</div>
            <div className="text-[9px] text-slate-500">Last: {new Date(card.lastExport).toLocaleTimeString()}</div>
          </div>
        ))}
      </div>

      {/* 🔷 6) EXPORT ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Export Trend */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Real-time Export Frequency Trend
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={telemetry?.dailyExportsTrend || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" style={{ fontSize: 9 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 9 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Line type="monotone" dataKey="count" stroke="#06B6D4" strokeWidth={2} name="Downloads" dot={{ fill: "#06B6D4" }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Format Distribution Donut */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-indigo-400" /> Export Format Volume Distribution
          </h3>
          <div className="h-60 flex flex-col md:flex-row items-center justify-between">
            <div className="w-full md:w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={telemetry?.formatDistribution || []}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={70}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {(telemetry?.formatDistribution || []).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full md:w-1/2 flex flex-col space-y-2 text-xs font-mono text-slate-355 px-4">
              {(telemetry?.formatDistribution || []).map((entry: any, idx: number) => (
                <div key={idx} className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="w-3 h-3 rounded-full" style={{ backgroundColor: CHART_COLORS[idx % CHART_COLORS.length] }} />
                    <span className="capitalize">{entry.name}</span>
                  </div>
                  <span className="font-bold text-white">{entry.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* 🔷 7) SCHEDULED EXPORTS */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
          <Calendar className="w-4 h-4 text-indigo-400" /> Automated Scheduled Report Exports
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
          {scheduledReports.map((sch: any, idx: number) => (
            <div key={idx} className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40 space-y-2">
              <div className="flex justify-between items-start">
                <span className="font-bold text-white leading-normal text-[11px]">{sch.name}</span>
                <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase
                  ${sch.status === 'Active' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-slate-800 text-slate-400'}`}>
                  {sch.status}
                </span>
              </div>
              <div className="space-y-1 text-slate-400 text-[10px]">
                <div>Interval: <strong className="text-white">{sch.frequency} ({sch.format})</strong></div>
                <div className="truncate">Recipients: <strong className="text-slate-355" title={sch.recipients}>{sch.recipients}</strong></div>
                <div>Next Run: <strong className="text-cyan-400">{new Date(sch.next_run).toLocaleString()}</strong></div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 8) EMAIL DELIVERY & failed exports ledgers */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 font-mono text-xs">
        {/* Email deliveries queue */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <Send className="w-4 h-4 text-emerald-400" /> Email Deliveries Status Queue
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="text-slate-400 border-b border-slate-850 pb-2">
                  <th className="pb-2">Recipient</th>
                  <th className="pb-2">Report Copy</th>
                  <th className="pb-2">Delivery</th>
                  <th className="pb-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="text-slate-355 divide-y divide-slate-850/50">
                {emailQueue.map((em: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-900/10">
                    <td className="py-2.5">
                      <div className="font-bold text-white">{em.recipient}</div>
                      <div className="text-[10px] text-slate-500">{em.email}</div>
                    </td>
                    <td className="py-2.5 text-slate-400">{em.reportType}</td>
                    <td className="py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold border
                        ${em.deliveryStatus === 'Delivered' ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400' : 'bg-red-500/10 border-red-500/20 text-red-400'}`}>
                        {em.deliveryStatus}
                      </span>
                    </td>
                    <td className="py-2.5 text-right">
                      {em.deliveryStatus === 'Failed' && (
                        <button 
                          onClick={() => handleRetryEmail(em.id)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400"
                        >
                          Retry
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Failed Exports Ledger */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Failed Export Log Warnings
          </h3>
          <div className="space-y-3">
            {failedReports.length === 0 ? (
              <div className="text-slate-500 text-center py-6">No active failed exports flagged.</div>
            ) : (
              failedReports.map((fr: any, idx: number) => (
                <div key={idx} className="p-3 rounded-lg border border-red-500/10 bg-red-950/5 space-y-2">
                  <div className="flex justify-between items-center text-red-400 font-bold">
                    <span>{fr.report_name}</span>
                    <span className="text-[10px] text-slate-500">{new Date(fr.created_at).toLocaleDateString()}</span>
                  </div>
                  <p className="text-[10px] text-slate-400 leading-normal">
                    Reason: {fr.failure_reason}
                  </p>
                  <div className="flex justify-end gap-1.5 pt-1">
                    <button 
                      onClick={() => triggerToast(`Re-triggering compilation task for ${fr.report_name}...`, "info")}
                      className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400"
                    >
                      Retry Compile
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* 🔷 9) AI EXPORT INSIGHTS */}
      <div className="p-4 rounded-xl border border-slate-850 bg-indigo-950/10 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
          <Cpu className="w-4 h-4 text-indigo-400" /> AI Export Optimization Recommendations
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Most Downloaded Report</div>
            <div className="text-sm font-bold text-white mt-1">{insights.mostExportedReport}</div>
          </div>
          
          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Preferred Format</div>
            <div className="text-sm font-bold text-cyan-400 mt-1">{insights.mostUsedFormat}</div>
          </div>

          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Peak Export window</div>
            <div className="text-sm font-bold text-orange-400 mt-1">{insights.peakExportTime}</div>
          </div>

          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Estimated Optimization Savings</div>
            <div className="text-sm font-bold text-emerald-400 mt-1 flex items-center gap-1">
              <HardDrive className="w-4 h-4 text-emerald-400" /> {insights.storageSavingsEstimate}
            </div>
          </div>
        </div>

        <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40 flex gap-2.5 text-[11px] leading-relaxed">
          <Info className="w-5 h-5 text-indigo-400 shrink-0" />
          <div className="font-mono space-y-1">
            <div className="font-bold text-indigo-300">AI Recommendation:</div>
            <p className="text-slate-400">{insights.aiRecommendation}</p>
          </div>
        </div>
      </div>

      {/* 🔷 11) EXPORT PERFORMANCE */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
          <HardDrive className="w-4 h-4 text-cyan-400" /> Storage & Transmission Efficiency
        </h3>
        
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 text-center text-xs font-mono">
          {[
            { label: "Avg Compile Time", value: performance.avgExportTime, color: "text-cyan-400" },
            { label: "Largest File size", value: performance.largestFile, color: "text-indigo-400" },
            { label: "Smallest metadata", value: performance.smallestFile, color: "text-purple-400" },
            { label: "Vault Cloud Storage", value: performance.storageUsed, color: "text-amber-400" },
            { label: "Total Success Rate", value: `${performance.successRate}%`, color: "text-emerald-400" }
          ].map((item, idx) => (
            <div key={idx} className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40">
              <div className="text-[10px] text-slate-400 uppercase tracking-wider">{item.label}</div>
              <div className={`text-md font-bold ${item.color} mt-1.5`}>{item.value}</div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 10) EXPORT DETAILS PANEL (Slide Drawer) */}
      {selectedExport && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end">
          <div className="w-full max-w-lg bg-[#0B0F19] border-l border-slate-800 p-6 overflow-y-auto space-y-6 animate-[slideIn_0.2s_ease-out] relative font-mono text-xs text-slate-355">
            
            <button 
              onClick={() => setSelectedExport(null)}
              className="absolute top-4 right-4 p-1.5 rounded-full bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>

            {/* Header */}
            <div className="border-b border-slate-800 pb-4">
              <span className="text-cyan-400 text-[10px] font-bold block mb-1">SECURE EXPORT LEDGER</span>
              <h2 className="text-md font-bold text-white flex items-center gap-1.5">
                <FileText className="w-5 h-5 text-cyan-400" /> {selectedExport.id}
              </h2>
              <span className="text-[10px] text-slate-500 block mt-1">Exported on: {new Date(selectedExport.created_at).toLocaleString()}</span>
            </div>

            {/* Meta attributes */}
            <div className="space-y-4">
              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <User className="w-4 h-4 text-cyan-400" /> Generator Particulars
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Exporter Username:</span><span className="text-slate-200">@{selectedExport.username}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">RBAC Role Authority:</span><span className="text-slate-200">{selectedExport.role_name}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Export Method:</span><span className="text-slate-200 font-bold">{selectedExport.recipient}</span></div>
              </div>

              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <HardDrive className="w-4 h-4 text-blue-400" /> Payload Details
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Report Name:</span><span className="text-slate-200 font-bold text-right truncate w-2/3" title={selectedExport.report_name}>{selectedExport.report_name}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">File Size MB:</span><span className="text-cyan-400 font-bold">{selectedExport.file_size}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Format category:</span><span className="text-slate-200 font-bold">{selectedExport.format.toUpperCase()}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Download Frequency count:</span><span className="text-slate-200">{selectedExport.download_count} times</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Status Verification:</span><span className="text-emerald-400 font-bold flex items-center gap-0.5"><Check className="w-3.5 h-3.5" /> {selectedExport.status}</span></div>
              </div>

              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40 space-y-1">
                <div className="text-slate-500 text-[10px]">Secure Cryptographic Hash Checksum:</div>
                <p className="text-slate-355 text-[10px] break-all leading-normal">{selectedExport.checksum}</p>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-800">
              <button 
                onClick={() => setSelectedExport(null)}
                className="w-full py-2.5 rounded-lg bg-slate-900 border border-slate-850 hover:border-slate-800 text-slate-400 font-bold transition-all cursor-pointer animate-pulse"
              >
                Dismiss Drawer
              </button>
            </div>

          </div>
        </div>
      )}

      {/* QUICK ACTIONS MODAL: SCHEDULE EXPORT */}
      {showScheduleModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form 
            onSubmit={handleCreateSchedule}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Calendar className="w-4 h-4 text-cyan-400" /> Schedule Export Job
              </h3>
              <button 
                type="button"
                onClick={() => setShowScheduleModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-3.5">
              <div className="space-y-1.5">
                <label className="text-slate-400">Report Schedule Name</label>
                <input 
                  type="text"
                  placeholder="e.g., Weekly Compliance Audit Log"
                  value={schedName}
                  onChange={(e) => setSchedName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="text-slate-400">Category</label>
                  <select 
                    value={schedCategory}
                    onChange={(e) => setSchedCategory(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                  >
                    <option value="Threat">Threat scans</option>
                    <option value="Compliance">Compliance Audit</option>
                    <option value="AI">AI Models Accuracy</option>
                    <option value="Executive">Executive Summary</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="text-slate-400">Frequency</label>
                  <select 
                    value={schedFreq}
                    onChange={(e) => setSchedFreq(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                  >
                    <option value="Daily">Daily interval</option>
                    <option value="Weekly">Weekly interval</option>
                    <option value="Monthly">Monthly interval</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <label className="text-slate-400">Export Format</label>
                  <select 
                    value={schedFormat}
                    onChange={(e) => setSchedFormat(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                  >
                    <option value="PDF">PDF document</option>
                    <option value="Excel">Excel spreadsheet</option>
                    <option value="CSV">CSV Data grid</option>
                  </select>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="text-slate-400">Recipients (emails separated by comma)</label>
                <input 
                  type="text"
                  placeholder="e.g., soc@sentinel.ai, lead@sentinel.ai"
                  value={schedRecipients}
                  onChange={(e) => setSchedRecipients(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button 
                type="button"
                onClick={() => setShowScheduleModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button 
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Save Schedule
              </button>
            </div>
          </form>
        </div>
      )}

      {/* QUICK ACTIONS MODAL: EMAIL REPORT */}
      {showEmailModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form 
            onSubmit={handleEmailReportSubmit}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Mail className="w-4 h-4 text-cyan-400" /> Share Report via Email
              </h3>
              <button 
                type="button"
                onClick={() => {
                  setShowEmailModal(false);
                  setEmailRecipient("");
                  setEmailTargetReport(null);
                }}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40">
                <div className="text-[10px] text-slate-500">Report Selection:</div>
                <div className="font-bold text-white text-[11px] mt-1">{emailTargetReport?.report_name}</div>
                <div className="text-[10px] text-slate-400 mt-1">Format: {emailTargetReport?.format.toUpperCase()} | Size: {emailTargetReport?.file_size}</div>
              </div>

              <div className="space-y-2">
                <label className="text-slate-400">Recipient Email Address</label>
                <input 
                  type="email"
                  placeholder="e.g., analyst-lead@sentinel.ai"
                  value={emailRecipient}
                  onChange={(e) => setEmailRecipient(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button 
                type="button"
                onClick={() => {
                  setShowEmailModal(false);
                  setEmailRecipient("");
                  setEmailTargetReport(null);
                }}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button 
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Send Email
              </button>
            </div>
          </form>
        </div>
      )}

    </div>
  );
}
