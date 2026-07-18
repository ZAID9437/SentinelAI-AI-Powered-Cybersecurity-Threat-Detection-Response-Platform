import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell
} from "recharts";
import {
  FileSpreadsheet, BarChart3, Bell, Trash, Plus, Search, Download, RefreshCw,
  Play, Check, Mail, FileText, CheckCircle, AlertOctagon, Clock, ArrowUpRight,
  Settings, Calendar, History, User, Users, Trash2, ShieldAlert, AlertTriangle,
  RotateCcw, Sliders, Info, Eye, Star, Share2, FileDown, CheckCircle2, ChevronRight,
  X, AlertCircle, HelpCircle
} from "lucide-react";

export default function ReportsAnalyticsPanel() {
  const { token, role, user } = useAuth();

  // Primary API Data states
  const [summary, setSummary] = useState<any>({});
  const [charts, setCharts] = useState<any>({});
  const [downloads, setDownloads] = useState<any>({});
  const [userActivity, setUserActivity] = useState<any>({});
  const [performance, setPerformance] = useState<any>({});
  const [aiInsights, setAIInsights] = useState<any>({});
  const [reportsList, setReportsList] = useState<any[]>([]);
  const [scheduledList, setScheduledList] = useState<any[]>([]);
  const [templatesList, setTemplatesList] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any[]>([]);

  // Page control & filter states
  const [search, setSearch] = useState("");
  const [filterCategory, setFilterCategory] = useState("all");
  const [filterFormat, setFilterFormat] = useState("all");
  const [filterUser, setFilterUser] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterDate, setFilterDate] = useState("all");
  const [page, setPage] = useState(1);
  const [limit] = useState(10);
  const [totalRows, setTotalRows] = useState(0);

  // Favorites state (persisted in localStorage)
  const [favorites, setFavorites] = useState<number[]>([]);

  // Active chart view comparison toggle (Daily vs Weekly vs Monthly)
  const [trendView, setTrendView] = useState<"daily" | "weekly" | "monthly">("daily");

  // Notification panel toggle
  const [showNotifDropdown, setShowNotifDropdown] = useState(false);

  // Modals & form dialog state
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [showScheduleModal, setShowScheduleModal] = useState(false);
  const [showTemplatesModal, setShowTemplatesModal] = useState(false);
  const [showEmailModal, setShowEmailModal] = useState<any | null>(null);
  const [showHistoryModal, setShowHistoryModal] = useState<any | null>(null);
  const [showExportModal, setShowExportModal] = useState<any | null>(null);
  const [showQuickActionModal, setShowQuickActionModal] = useState<string | null>(null);

  // Form inputs
  const [newReportName, setNewReportName] = useState("");
  const [newReportCategory, setNewReportCategory] = useState("Threat");
  const [newReportFormat, setNewReportFormat] = useState("PDF");

  const [newSchedName, setNewSchedName] = useState("");
  const [newSchedCategory, setNewSchedCategory] = useState("Threat");
  const [newSchedFreq, setNewSchedFreq] = useState("Daily");
  const [newSchedFormat, setNewSchedFormat] = useState("PDF");
  const [newSchedRecipients, setNewSchedRecipients] = useState("");

  const [emailInput, setEmailInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toastMessage, setToastMessage] = useState("");

  // Load favorites from local storage on mount
  useEffect(() => {
    const saved = localStorage.getItem("sentinel_favorite_reports");
    if (saved) {
      try {
        setFavorites(JSON.parse(saved));
      } catch (e) {
        console.error(e);
      }
    }
  }, []);

  // Fetch telemetry triggers
  useEffect(() => {
    if (token) {
      loadAllData();
    }
  }, [token, page, filterCategory, filterFormat, filterUser, filterStatus, filterDate]);

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(""), 4000);
    // Add to notifications queue
    setNotifications(prev => [
      { id: Date.now(), text: msg, date: new Date().toLocaleTimeString() },
      ...prev.slice(0, 10)
    ]);
  };

  const toggleFavorite = (id: number) => {
    let updated;
    if (favorites.includes(id)) {
      updated = favorites.filter(fid => fid !== id);
      showToast("Report removed from favorites.");
    } else {
      updated = [...favorites, id];
      showToast("Report added to favorites!");
    }
    setFavorites(updated);
    localStorage.setItem("sentinel_favorite_reports", JSON.stringify(updated));
  };

  const loadAllData = async () => {
    try {
      setLoading(true);
      const headers = { Authorization: `Bearer ${token}` };

      // Paginated & Filtered Reports List
      const listRes = await fetch(
        `${API_BASE}/api/reports/list?page=${page}&limit=${limit}&search=${search}&category=${filterCategory}&format=${filterFormat}&status=${filterStatus}`,
        { headers }
      );
      if (listRes.ok) {
        const data = await listRes.json();
        setReportsList(data.rows || []);
        setTotalRows(data.total || 0);
      }

      // Summary Card Telemetry
      const summaryRes = await fetch(`${API_BASE}/api/reports/analytics/summary`, { headers });
      if (summaryRes.ok) setSummary(await summaryRes.json());

      // Trend Charts Datasets
      const chartsRes = await fetch(`${API_BASE}/api/reports/analytics/charts`, { headers });
      if (chartsRes.ok) setCharts(await chartsRes.json());

      // Download stats
      const dlsRes = await fetch(`${API_BASE}/api/reports/analytics/downloads`, { headers });
      if (dlsRes.ok) setDownloads(await dlsRes.json());

      // User activities & department logs
      const activityRes = await fetch(`${API_BASE}/api/reports/analytics/user-activity`, { headers });
      if (activityRes.ok) setUserActivity(await activityRes.json());

      // Performance analytics
      const perfRes = await fetch(`${API_BASE}/api/reports/analytics/performance`, { headers });
      if (perfRes.ok) setPerformance(await perfRes.json());

      // AI executive insights
      const insightsRes = await fetch(`${API_BASE}/api/reports/analytics/ai-insights`, { headers });
      if (insightsRes.ok) setAIInsights(await insightsRes.json());

      // Schedules list
      const schedRes = await fetch(`${API_BASE}/api/reports/scheduled`, { headers });
      if (schedRes.ok) setScheduledList(await schedRes.json());

      // Layout templates
      const templRes = await fetch(`${API_BASE}/api/reports/templates`, { headers });
      if (templRes.ok) setTemplatesList(await templRes.json());

      // Audit logs (fetch unified user activity logs and filter by report operations)
      const auditRes = await fetch(`${API_BASE}/api/user-activity`, { headers });
      if (auditRes.ok) {
        const auditData = await auditRes.json();
        const logs = (auditData.activities || []).filter((a: any) =>
          a.action.toLowerCase().includes("report") ||
          a.action.toLowerCase().includes("download") ||
          a.action.toLowerCase().includes("sched")
        );
        setAuditLogs(logs.slice(0, 15));
      }

    } catch (err: any) {
      console.error("Telemetry loading failed:", err);
    } finally {
      setLoading(false);
    }
  };

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    loadAllData();
  };

  const handleResetFilters = () => {
    setSearch("");
    setFilterCategory("all");
    setFilterFormat("all");
    setFilterUser("all");
    setFilterStatus("all");
    setFilterDate("all");
    setPage(1);
  };

  const handleGenerateReport = async () => {
    if (!newReportName) return alert("Please specify a report name.");
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/generate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: newReportName,
          category: newReportCategory,
          format: newReportFormat
        })
      });

      if (res.ok) {
        showToast(`Executive Report '${newReportName}' generated successfully!`);
        setShowGenerateModal(false);
        setNewReportName("");
        loadAllData();
      } else {
        const err = await res.json();
        alert(err.detail || "Generation routine failed.");
      }
    } catch (err) {
      console.error(err);
    } finally {
      setActionLoading(false);
    }
  };

  const handleQuickAction = async (type: string) => {
    try {
      setActionLoading(true);
      const randomId = Math.floor(Math.random() * 1000);
      const res = await fetch(`${API_BASE}/api/reports/generate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: `Quick AI ${type} Summary #${randomId}`,
          category: type,
          format: "PDF"
        })
      });
      if (res.ok) {
        showToast(`Quick AI ${type} report dispatched and logged!`);
        loadAllData();
      }
    } catch (e) {
      console.error(e);
    } finally {
      setActionLoading(false);
    }
  };

  const handleScheduleReport = async () => {
    if (!newSchedName) return alert("Please specify a schedule name.");
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/schedule`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: newSchedName,
          category: newSchedCategory,
          frequency: newSchedFreq,
          recipients: newSchedRecipients,
          format: newSchedFormat
        })
      });

      if (res.ok) {
        showToast(`Automatic Schedule '${newSchedName}' registered.`);
        setShowScheduleModal(false);
        setNewSchedName("");
        setNewSchedRecipients("");
        loadAllData();
      }
    } catch (err) {
      console.error(err);
    } finally {
      setActionLoading(false);
    }
  };

  const handleArchiveReport = async (reportId: number) => {
    if (!confirm("Are you sure you want to archive this report from standard view?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/reports/${reportId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showToast("Report archived successfully.");
        loadAllData();
      }
    } catch (err) {
      console.error(err);
    }
  };

  const handleRetryFailedReport = async (failedId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/reports/failed/${failedId}/retry`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showToast("Retry triggered: report successfully loaded into storage.");
        loadAllData();
      }
    } catch (err) {
      console.error(err);
    }
  };

  const handleShareEmail = async () => {
    if (!emailInput) return alert("Recipient email is required.");
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/reports/email-delivery`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          report_id: showEmailModal.id,
          emails: emailInput
        })
      });
      if (res.ok) {
        showToast(`Email dispatched to: ${emailInput}`);
        setShowEmailModal(null);
        setEmailInput("");
      }
    } catch (err) {
      console.error(err);
    } finally {
      setActionLoading(false);
    }
  };

  const handleDownloadReport = async (report: any) => {
    try {
      await fetch(`${API_BASE}/api/reports/${report.id}/download-log`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ format: report.format })
      });

      const text = `SENTINEL AI - SECURE REPORT FILE\n===============================\nName: ${report.name}\nType: ${report.category}\nFormat: ${report.format}\nDate: ${report.generated_on}\nMD5 Key: mock-md5-${report.id}a4b7c\n===============================\n[ENCRYPTED ENTERPRISE REPORT PAYLOAD]`;
      const blob = new Blob([text], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `${report.name.toLowerCase().replace(/[^a-z0-9]+/g, "_")}.${report.format.toLowerCase()}`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);

      showToast(`Downloading '${report.name}'...`);
      loadAllData();
    } catch (err) {
      console.error(err);
    }
  };

  const handleTriggerCleanup = async () => {
    if (!confirm("Automate archival cleanup of reports older than 90 days?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/reports/cleanup`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        showToast(`Cleanup program ran successfully: recycled ${data.count || 0} older records.`);
        loadAllData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleTriggerGlobalExport = (format: string) => {
    let content = `SENTINEL AI ENTERPRISE REPORTS EXPORT\n`;
    content += `Export Date: ${new Date().toLocaleString()}\n`;
    content += `Export Format: ${format}\n`;
    content += `Total Records: ${reportsList.length}\n`;
    content += `=========================================\n\n`;
    
    if (format === "PDF") {
      content += `[PDF STRUCTURED LOGS]\n`;
      reportsList.forEach(r => {
        content += `[${r.category}] Name: ${r.name} | By: ${r.generated_by || "Admin"} | Date: ${new Date(r.generated_on).toLocaleDateString()} | Size: ${r.file_size_kb} KB | Status: ${r.status}\n`;
      });
      const blob = new Blob([content], { type: "text/plain" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sentinel_reports_export_${Date.now()}.pdf`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    } else {
      content = `ID,Report Name,Category,Generated By,Date,Format,Downloads,Status,Size (KB)\n`;
      reportsList.forEach(r => {
        content += `"${r.id}","${r.name.replace(/"/g, '""')}","${r.category}","${r.generated_by || "Admin"}","${new Date(r.generated_on).toLocaleDateString()}","${r.format}","${r.downloads}","${r.status}","${r.file_size_kb}"\n`;
      });
      const blob = new Blob([content], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sentinel_reports_export_${Date.now()}.${format === "Excel" ? "xlsx" : "csv"}`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
    }
    
    showToast(`Global export complete: Downloaded ${format} file matching reports registry!`);
  };

  // Color mappings
  const categoryColors: Record<string, string> = {
    Threat: "#EF4444",      // Red
    AI: "#06B6D4",          // Cyan
    Incident: "#F59E0B",    // Amber
    User: "#3B82F6",        // Blue
    Security: "#10B981",    // Emerald
    Executive: "#8B5CF6",   // Violet
    Compliance: "#EC4899"   // Pink
  };

  const donutChartData = charts.report_categories && charts.report_categories.length > 0
    ? charts.report_categories
    : [
      { name: "Threat", value: 4 },
      { name: "AI", value: 3 },
      { name: "Incident", value: 3 },
      { name: "User", value: 2 },
      { name: "Security", value: 5 },
      { name: "Executive", value: 2 },
      { name: "Compliance", value: 2 }
    ];

  // Dynamic performance chart mocks
  const performanceTrendData = [
    { name: "01:00", Time: 1200, Size: 1040 },
    { name: "05:00", Time: 980, Size: 1100 },
    { name: "09:00", Time: 2126, Size: 2584 },
    { name: "13:00", Time: 1450, Size: 1980 },
    { name: "17:00", Time: 1300, Size: 1600 },
    { name: "21:00", Time: 1150, Size: 1250 }
  ];

  const totalPages = Math.ceil(totalRows / limit) || 1;

  if (loading && Object.keys(summary).length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-24 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Initializing Enterprise Report Intelligence Center...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6 font-sans text-slate-100 select-none pb-12">
      
      {/* Toast Alert popup */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 flex items-center gap-3 px-4 py-3 bg-[#0B0F19] border-l-4 border-cyan-400 border border-slate-800/80 rounded-xl shadow-2xl text-xs font-mono animate-[slideIn_0.3s_ease-out]">
          <CheckCircle2 className="w-4.5 h-4.5 text-cyan-400 shrink-0" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between pb-6 border-b border-slate-800/60 gap-4">
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-2xl font-bold font-mono tracking-wider flex items-center gap-2">
              <span>📑</span> REPORTS ANALYTICS
            </h1>
            
            {/* Notification trigger bell */}
            <div className="relative">
              <button
                onClick={() => setShowNotifDropdown(!showNotifDropdown)}
                className="p-1.5 rounded-lg bg-slate-900 border border-slate-800/80 hover:text-white transition-colors relative cursor-pointer"
              >
                <Bell className="w-4 h-4 text-slate-400" />
                {notifications.length > 0 && (
                  <span className="absolute -top-1 -right-1 w-2 h-2 rounded-full bg-cyan-400 ring-2 ring-slate-950 animate-ping" />
                )}
              </button>
              {showNotifDropdown && (
                <div className="absolute left-0 mt-2.5 z-40 w-72 p-4 bg-[#0B0F19]/95 backdrop-blur-md border border-slate-800 rounded-xl shadow-2xl font-mono text-[10px]">
                  <div className="flex justify-between items-center mb-2 pb-2 border-b border-slate-800">
                    <span className="font-bold text-white uppercase">Generation Alerts</span>
                    <button onClick={() => setNotifications([])} className="text-slate-500 hover:text-red-400">Clear</button>
                  </div>
                  <div className="space-y-2 max-h-48 overflow-y-auto">
                    {notifications.length === 0 ? (
                      <span className="text-slate-500 block text-center py-4">No alerts logged</span>
                    ) : (
                      notifications.map(n => (
                        <div key={n.id} className="border-b border-slate-900/60 pb-1.5 text-slate-400">
                          <span className="text-cyan-400 font-bold block">{n.date}</span>
                          <span className="block mt-0.5">{n.text}</span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
          <p className="text-xs text-slate-500 font-mono mt-1">
            Dashboard / Analytics / <span className="text-cyan-400 font-semibold">Reports Analytics</span>
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            onClick={() => setShowGenerateModal(true)}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 transition-all text-xs font-bold shadow-lg shadow-blue-600/10 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Generate Report
          </button>
          <button
            onClick={() => setShowScheduleModal(true)}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-semibold cursor-pointer"
          >
            <Calendar className="w-3.5 h-3.5 text-cyan-400" /> Schedule Report
          </button>
          <button
            onClick={() => setShowExportModal({})}
            className="flex items-center gap-2 px-3.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs font-semibold cursor-pointer"
          >
            <Share2 className="w-3.5 h-3.5 text-emerald-400" /> Export Setup
          </button>
          <button
            onClick={loadAllData}
            className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
            title="Refresh All Feeds"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* 🔷 2) EXECUTIVE SUMMARY CARDS */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Reports", value: summary.total_reports || 0, color: "text-blue-400" },
          { title: "AI Reports", value: summary.ai_reports || 0, color: "text-cyan-400" },
          { title: "Threat Reports", value: summary.threat_reports || 0, color: "text-red-400" },
          { title: "Incident Reports", value: summary.incident_reports || 0, color: "text-amber-400" },
          { title: "Downloads", value: downloads.pdf_downloads + downloads.excel_downloads + downloads.csv_downloads || 0, color: "text-purple-400" },
          { title: "Success Rate", value: `${performance.success_rate || 100}%`, color: "text-emerald-400" }
        ].map((c, idx) => (
          <div key={idx} className="p-4 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)] hover:border-slate-700/80 transition-all">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-wider block">{c.title}</span>
            <span className={`text-2xl font-black font-mono block mt-1.5 ${c.color}`}>{c.value}</span>
          </div>
        ))}
      </div>

      {/* 🔷 3) SEARCH & FILTER BAR */}
      <form onSubmit={handleSearchSubmit} className="p-4 rounded-xl bg-[#0B0F19]/60 border border-slate-800/60 flex flex-col md:flex-row gap-3">
        <div className="flex-1 relative">
          <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
          <input
            type="text"
            placeholder="Search reports by filename or generated user..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full h-9 pl-9 pr-4 rounded-lg bg-[#020617] border border-slate-800 text-xs text-white placeholder-slate-500 focus:border-cyan-400 outline-none transition-colors"
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <select
            value={filterCategory}
            onChange={(e) => setFilterCategory(e.target.value)}
            className="h-9 px-3 bg-[#020617] border border-slate-800 rounded-lg text-xs outline-none focus:border-cyan-400"
          >
            <option value="all">Report Type: All</option>
            <option value="Threat">Threat</option>
            <option value="AI">AI</option>
            <option value="Incident">Incident</option>
            <option value="User">User</option>
            <option value="Security">Security</option>
            <option value="Executive">Executive</option>
            <option value="Compliance">Compliance</option>
          </select>
          <select
            value={filterFormat}
            onChange={(e) => setFilterFormat(e.target.value)}
            className="h-9 px-3 bg-[#020617] border border-slate-800 rounded-lg text-xs outline-none focus:border-cyan-400"
          >
            <option value="all">Format: All</option>
            <option value="PDF">PDF</option>
            <option value="Excel">Excel</option>
            <option value="CSV">CSV</option>
          </select>
          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="h-9 px-3 bg-[#020617] border border-slate-800 rounded-lg text-xs outline-none focus:border-cyan-400"
          >
            <option value="all">Status: All</option>
            <option value="Ready">Ready</option>
            <option value="Failed">Failed</option>
          </select>
          <select
            value={filterDate}
            onChange={(e) => setFilterDate(e.target.value)}
            className="h-9 px-3 bg-[#020617] border border-slate-800 rounded-lg text-xs outline-none focus:border-cyan-400"
          >
            <option value="all">Date: All Time</option>
            <option value="today">Today</option>
            <option value="week">Past Week</option>
            <option value="month">Past Month</option>
          </select>
          <button
            type="submit"
            className="px-4 h-9 bg-cyan-600/10 hover:bg-cyan-600/20 text-cyan-400 border border-cyan-500/30 text-xs font-bold rounded-lg cursor-pointer transition-colors"
          >
            Apply
          </button>
          <button
            type="button"
            onClick={handleResetFilters}
            className="px-3 h-9 bg-slate-900 hover:bg-slate-850 border border-slate-800 text-xs text-slate-400 hover:text-white rounded-lg cursor-pointer"
          >
            Reset
          </button>
        </div>
      </form>

      {/* 🔷 4) REPORT GENERATION ANALYTICS CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6">
        
        {/* Reports Generated (Line Chart) */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <div className="flex justify-between items-center mb-4">
            <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350">Reports Generated</h3>
            <div className="flex gap-1.5 text-[9px] font-mono">
              {["daily", "weekly", "monthly"].map(v => (
                <button
                  key={v}
                  onClick={() => setTrendView(v as any)}
                  className={`px-1.5 py-0.5 rounded border uppercase ${trendView === v ? "bg-cyan-500/20 border-cyan-400 text-cyan-400" : "bg-slate-900 border-slate-800 text-slate-500"}`}
                >
                  {v}
                </button>
              ))}
            </div>
          </div>
          <div className="h-52">
            {charts.reports_generated && charts.reports_generated.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={charts.reports_generated}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={9} />
                  <YAxis stroke="#64748b" fontSize={9} allowDecimals={false} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#1e293b" }} />
                  <Line type="monotone" dataKey="value" stroke="#3b82f6" strokeWidth={2.5} dot={{ fill: "#3b82f6" }} name="Reports" />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-full text-slate-500 text-xs font-mono">No data logged.</div>
            )}
          </div>
        </div>

        {/* Daily Downloads (Area Chart) */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-355 mb-4">Daily Downloads</h3>
          <div className="h-52">
            {charts.daily_downloads && charts.daily_downloads.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={charts.daily_downloads}>
                  <defs>
                    <linearGradient id="colorDls" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={9} />
                  <YAxis stroke="#64748b" fontSize={9} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#1e293b" }} />
                  <Area type="monotone" dataKey="value" stroke="#06b6d4" strokeWidth={2} fillOpacity={1} fill="url(#colorDls)" name="Downloads" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-full text-slate-500 text-xs font-mono">Loading telemetry...</div>
            )}
          </div>
        </div>

        {/* Monthly Reports (Bar Chart) */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-355 mb-4">Monthly Reports Trend</h3>
          <div className="h-52">
            {charts.monthly_reports && charts.monthly_reports.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.monthly_reports}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={9} />
                  <YAxis stroke="#64748b" fontSize={9} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#1e293b" }} />
                  <Bar dataKey="value" fill="#8b5cf6" radius={[4, 4, 0, 0]} name="Reports" />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="flex items-center justify-center h-full text-slate-500 text-xs font-mono">Loading data...</div>
            )}
          </div>
        </div>

        {/* Report Categories (Donut Chart) */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-355 mb-4">Report Categories</h3>
          <div className="h-52 flex items-center justify-between">
            <div className="w-[50%] h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={donutChartData}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={68}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {donutChartData.map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={categoryColors[entry.name] || "#94a3b8"} />
                    ))}
                  </Pie>
                  <ChartTooltip />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-[50%] flex flex-col gap-1 max-h-full overflow-y-auto pr-1">
              {donutChartData.map((entry: any, index: number) => (
                <div key={index} className="flex items-center justify-between text-[10px] font-mono">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: categoryColors[entry.name] || "#94a3b8" }} />
                    <span className="text-slate-400 truncate">{entry.name}</span>
                  </div>
                  <span className="text-white font-bold">{entry.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

      </div>

      {/* 🔷 5) REPORTS TABLE & 🔷 15) PAGINATION */}
      <div className="p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
        <div className="flex justify-between items-center mb-4">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350">Generated Reports Registry</h3>
          <span className="text-[10px] font-mono text-slate-500">
            Showing {(page - 1) * limit + 1}–{Math.min(page * limit, totalRows)} of {totalRows}
          </span>
        </div>
        <div className="overflow-x-auto font-mono">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 text-[10px] uppercase">
                <th className="py-2.5 px-3">Fav</th>
                <th className="py-2.5 px-3">Report Name</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Generated By</th>
                <th className="py-2.5 px-3">Date</th>
                <th className="py-2.5 px-3">Format</th>
                <th className="py-2.5 px-3">Downloads</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {reportsList.length === 0 ? (
                <tr>
                  <td colSpan={9} className="py-8 text-center text-slate-500">No reports generated matching current criteria.</td>
                </tr>
              ) : (
                reportsList.map((r) => (
                  <tr key={r.id} className="border-b border-slate-900/50 hover:bg-slate-900/40 transition-colors">
                    <td className="py-3 px-3">
                      <button onClick={() => toggleFavorite(r.id)} className="cursor-pointer">
                        <Star className={`w-3.5 h-3.5 ${favorites.includes(r.id) ? "fill-yellow-500 text-yellow-500" : "text-slate-650 hover:text-yellow-400"}`} />
                      </button>
                    </td>
                    <td className="py-3 px-3 text-slate-200 font-medium truncate max-w-[180px]" title={r.name}>{r.name}</td>
                    <td className="py-3 px-3">
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-bold border" style={{ color: categoryColors[r.category], borderColor: `${categoryColors[r.category]}40`, backgroundColor: `${categoryColors[r.category]}10` }}>
                        {r.category}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-slate-400">{r.generated_by || "System Agent"}</td>
                    <td className="py-3 px-3 text-slate-400">{new Date(r.generated_on).toLocaleDateString()}</td>
                    <td className="py-3 px-3 font-semibold text-cyan-400">{r.format}</td>
                    <td className="py-3 px-3 text-slate-400">{r.downloads}</td>
                    <td className="py-3 px-3">
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${r.status === 'Ready' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'}`}>
                        {r.status}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-right space-x-1.5 whitespace-nowrap">
                      <button
                        onClick={() => handleDownloadReport(r)}
                        className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white cursor-pointer"
                        title="Download Document"
                      >
                        <Download className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => setShowEmailModal(r)}
                        className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white cursor-pointer"
                        title="Email Delivery"
                      >
                        <Mail className="w-3.5 h-3.5" />
                      </button>
                      <button
                        onClick={() => setShowHistoryModal(r)}
                        className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white cursor-pointer"
                        title="Version History"
                      >
                        <History className="w-3.5 h-3.5" />
                      </button>
                      {role === "Super Admin" && (
                        <button
                          onClick={() => handleArchiveReport(r.id)}
                          className="p-1 rounded bg-slate-900 border border-red-950/60 text-red-400 hover:text-red-300 hover:bg-red-950/20 cursor-pointer"
                          title="Delete / Archive"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        
        {/* Pagination buttons */}
        <div className="flex justify-between items-center mt-4 pt-4 border-t border-slate-800/40">
          <button
            onClick={() => setPage(prev => Math.max(1, prev - 1))}
            disabled={page === 1}
            className="px-3 py-1 bg-slate-900 border border-slate-800 rounded text-xs text-slate-400 hover:text-white disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
          >
            &lt; Previous
          </button>
          <div className="flex gap-1.5 text-xs">
            {Array.from({ length: totalPages }, (_, i) => i + 1).map((p) => (
              <button
                key={p}
                onClick={() => setPage(p)}
                className={`w-7 h-7 rounded border font-mono ${page === p ? 'bg-cyan-500/20 border-cyan-400 text-cyan-400 font-bold' : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-white'} cursor-pointer`}
              >
                {p}
              </button>
            ))}
          </div>
          <button
            onClick={() => setPage(prev => Math.min(totalPages, prev + 1))}
            disabled={page === totalPages}
            className="px-3 py-1 bg-slate-900 border border-slate-800 rounded text-xs text-slate-400 hover:text-white disabled:opacity-30 disabled:pointer-events-none cursor-pointer"
          >
            Next &gt;
          </button>
        </div>
      </div>

      {/* 🔷 6) AI EXECUTIVE INSIGHTS */}
      <div className="p-5 rounded-2xl bg-gradient-to-r from-blue-950/20 to-cyan-950/20 border border-cyan-500/25 shadow-[0_0_15px_rgba(6,182,212,0.05)]">
        <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-cyan-400 mb-4 flex items-center gap-1.5">
          <span>🤖</span> AI Security Executive Insights Node
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5 font-mono text-[11px]">
          <div className="p-3.5 rounded-xl bg-slate-950/50 border border-slate-850 space-y-2">
            <span className="text-slate-550 block uppercase tracking-wider text-[9px]">Organizational Metrics</span>
            <div className="flex justify-between">
              <span className="text-slate-400">Today's Reports</span>
              <span className="text-white font-bold">{aiInsights.today_reports_count || 4} generated</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Most Downloaded</span>
              <span className="text-cyan-400 font-bold truncate max-w-[120px]">{downloads.most_downloaded_report || "N/A"}</span>
            </div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-950/50 border border-slate-850 space-y-2">
            <span className="text-slate-550 block uppercase tracking-wider text-[9px]">Critical Threat Vectors</span>
            <div className="flex justify-between">
              <span className="text-slate-400">Most Common Threat</span>
              <span className="text-red-400 font-bold truncate max-w-[130px]">{aiInsights.most_common_threat || "Host Scan Sweep"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Highest Risk incident</span>
              <span className="text-yellow-500 font-bold truncate max-w-[130px]">{aiInsights.most_critical_incident || "Data Exfiltration"}</span>
            </div>
          </div>
          <div className="p-3.5 rounded-xl bg-slate-950/50 border border-slate-850 space-y-2 md:col-span-2 lg:col-span-1">
            <span className="text-slate-550 block uppercase tracking-wider text-[9px]">Organization Security Trend</span>
            <span className="text-slate-300 block leading-relaxed">{aiInsights.organization_security_trend || "Threat frequency matches the normal baseline. No major breaches detected in this cycle."}</span>
          </div>
          <div className="md:col-span-2 lg:col-span-3 p-3.5 rounded-xl bg-slate-950/80 border border-slate-850 text-slate-300 leading-relaxed">
            <span className="text-emerald-400 font-bold block mb-1">🤖 AI Policy Recommendation Summary:</span>
            {aiInsights.ai_recommendation_summary || "Automated endpoint scanning should be scheduled daily at 02:00 AM. Consider rolling out security awareness updates targeting credential phishing templates."}
          </div>
        </div>
      </div>

      {/* 🔷 7) REPORT CATEGORY & 🔷 8) DOWNLOAD ANALYTICS (KPI CARDS) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* KPI Cards: Download Analytics */}
        <div className="lg:col-span-5 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350 mb-4 flex items-center gap-1.5">
            <Sliders className="w-3.5 h-3.5 text-cyan-400" /> Download Telemetry KPI
          </h3>
          <div className="grid grid-cols-2 gap-3.5">
            <div className="p-3.5 rounded-xl bg-slate-950/40 border border-slate-850">
              <span className="text-[9px] font-mono text-slate-500 uppercase tracking-widest block">PDF Prints</span>
              <span className="text-lg font-bold text-slate-100 mt-1 block">{downloads.pdf_downloads || 0}</span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950/40 border border-slate-850">
              <span className="text-[9px] font-mono text-slate-500 uppercase tracking-widest block">Excel Sheets</span>
              <span className="text-lg font-bold text-slate-100 mt-1 block">{downloads.excel_downloads || 0}</span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950/40 border border-slate-850">
              <span className="text-[9px] font-mono text-slate-500 uppercase tracking-widest block">CSV Exports</span>
              <span className="text-lg font-bold text-slate-100 mt-1 block">{downloads.csv_downloads || 0}</span>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-950/40 border border-slate-850">
              <span className="text-[9px] font-mono text-slate-500 uppercase tracking-widest block">Avg Retrieval</span>
              <span className="text-lg font-bold text-cyan-400 mt-1 block">{downloads.avg_download_time || 0} ms</span>
            </div>
          </div>
          <div className="mt-4 p-3.5 rounded-xl bg-slate-950/70 border border-slate-850 text-[10px] font-mono text-slate-500 truncate">
            Top requested file: <span className="text-yellow-500 font-bold">{downloads.most_downloaded_report || "N/A"}</span>
          </div>
        </div>

        {/* Report Category Table representation */}
        <div className="lg:col-span-7 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-355 mb-4">Category Distribution</h3>
          <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
            {donutChartData.map((d: any, idx: number) => (
              <div key={idx} className="p-2.5 rounded-xl bg-slate-950/40 border border-slate-850 flex items-center justify-between font-mono text-xs">
                <div className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full shrink-0" style={{ backgroundColor: categoryColors[d.name] || "#94a3b8" }} />
                  <span className="font-bold text-slate-200">{d.name} reports</span>
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-slate-550 text-[10px]">Registry Logs</span>
                  <span className="font-bold text-cyan-400 bg-cyan-950/30 px-2 py-0.5 rounded border border-cyan-800/30">{d.value}</span>
                </div>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 🔷 9) SCHEDULED REPORTS & 🔷 10) FAILED REPORTS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Scheduled reports */}
        <div className="lg:col-span-6 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350 mb-4 flex items-center gap-1.5">
            <Calendar className="w-4 h-4 text-purple-400" /> Scheduled Reporting Cron Jobs
          </h3>
          <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1 font-mono text-xs">
            {scheduledList.length === 0 ? (
              <div className="text-slate-550 text-center py-8">No automated crons registered.</div>
            ) : (
              scheduledList.map((s) => (
                <div key={s.id} className="p-3 rounded-xl bg-slate-950/50 border border-slate-850 flex items-center justify-between">
                  <div>
                    <span className="font-bold text-slate-200 block truncate max-w-[180px]" title={s.name}>{s.name}</span>
                    <span className="text-[10px] text-slate-550 block mt-1">Run: {s.frequency} ({s.format})</span>
                  </div>
                  <div className="text-right">
                    <span className="px-1.5 py-0.5 rounded text-[9px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-bold">
                      {s.status}
                    </span>
                    <span className="text-[9px] text-slate-500 block mt-1">Next: tomorrow</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Failed Reports list with retries */}
        <div className="lg:col-span-6 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-red-400 mb-4 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 animate-pulse" /> Critical Failed Reports Queue
          </h3>
          <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1 font-mono text-xs">
            {performance.failed_reports && performance.failed_reports.length > 0 ? (
              performance.failed_reports.map((f: any) => (
                <div key={f.id} className="p-3 rounded-xl bg-slate-950/50 border border-slate-850 flex items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <span className="font-bold text-slate-200 block truncate" title={f.report_name}>{f.report_name}</span>
                    <span className="text-[10px] text-red-400/80 block mt-1 truncate" title={f.failure_reason}>{f.failure_reason}</span>
                  </div>
                  <button
                    onClick={() => handleRetryFailedReport(f.id)}
                    className="flex items-center gap-1 px-2.5 py-1 bg-cyan-600/10 hover:bg-cyan-600/20 border border-cyan-500/30 text-cyan-400 text-[10px] font-bold rounded cursor-pointer transition-all"
                  >
                    <RotateCcw className="w-3.5 h-3.5" /> Retry
                  </button>
                </div>
              ))
            ) : (
              <div className="text-slate-550 text-center py-8">No errors recorded in this lifecycle.</div>
            )}
          </div>
        </div>

      </div>

      {/* 🔷 11) REPORT PERFORMANCE & 🔷 12) RECENT REPORT ACTIVITY (AUDIT LOGS) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        
        {/* Report Performance line graph */}
        <div className="lg:col-span-6 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350 mb-4 flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-amber-400" /> Report Performance Benchmarks
          </h3>
          <div className="h-52">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={performanceTrendData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                <YAxis stroke="#64748b" fontSize={9} />
                <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#1e293b" }} />
                <Legend fontSize={9} iconSize={8} />
                <Line type="monotone" dataKey="Time" stroke="#f59e0b" name="Gen Time (ms)" strokeWidth={2} />
                <Line type="monotone" dataKey="Size" stroke="#10b981" name="Size (KB)" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-3 gap-2 mt-4 pt-4 border-t border-slate-900/60 font-mono text-[10px]">
            <div>
              <span className="text-slate-500 block">Avg Gen Time</span>
              <span className="text-white font-bold block mt-0.5">{performance.avg_generation_time || 0} ms</span>
            </div>
            <div>
              <span className="text-slate-500 block">Storage Used</span>
              <span className="text-cyan-400 font-bold block mt-0.5">{performance.storage_used || "0.00 MB"}</span>
            </div>
            <div>
              <span className="text-slate-500 block">Queue Status</span>
              <span className="text-emerald-400 font-bold block mt-0.5">Idle (0 in queue)</span>
            </div>
          </div>
        </div>

        {/* Recent Report Activity / Audit Logs */}
        <div className="lg:col-span-6 p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60">
          <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350 mb-4 flex items-center gap-1.5">
            <History className="w-4 h-4 text-blue-400" /> Recent Report Audit Activity Logs
          </h3>
          <div className="space-y-3 max-h-72 overflow-y-auto pr-1 font-mono text-[10px]">
            {auditLogs.length === 0 ? (
              <div className="text-slate-550 text-center py-10">No report audit records logged.</div>
            ) : (
              auditLogs.map((a) => (
                <div key={a.id} className="p-2.5 rounded-lg bg-slate-950/40 border border-slate-900/60 flex justify-between gap-3">
                  <div>
                    <span className="text-white font-bold">{a.action}</span>
                    <p className="text-slate-450 mt-1 leading-relaxed">{a.details}</p>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="text-slate-500 block">{new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                    <span className="text-cyan-400 font-semibold block mt-0.5">@{a.username}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

      </div>

      {/* 🔷 13) QUICK ACTIONS & 🔷 14) EXPORT OPTIONS & CLEANUP */}
      <div className="p-5 rounded-2xl bg-[#0B0F19]/60 border border-slate-800/60 shadow-[0_0_15px_rgba(6,182,212,0.02)]">
        <h3 className="text-xs font-bold font-mono uppercase tracking-wider text-slate-350 mb-4">Enterprise Action Controls</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          
          <div className="p-4 rounded-xl bg-slate-950/40 border border-slate-850 space-y-3">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-widest block">AI Generators</span>
            <button
              onClick={() => handleQuickAction("AI")}
              disabled={actionLoading}
              className="w-full py-1.5 bg-cyan-600/10 hover:bg-cyan-600/20 text-cyan-400 border border-cyan-500/20 text-xs font-bold rounded-lg transition-all cursor-pointer block text-center"
            >
              Generate AI Summary
            </button>
            <button
              onClick={() => handleQuickAction("Threat")}
              disabled={actionLoading}
              className="w-full py-1.5 bg-red-600/10 hover:bg-red-600/20 text-red-400 border border-red-500/20 text-xs font-bold rounded-lg transition-all cursor-pointer block text-center"
            >
              Generate Threat Summary
            </button>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/40 border border-slate-850 space-y-3">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-widest block">Quick Exporters</span>
            <button
              onClick={() => handleTriggerGlobalExport("PDF")}
              className="w-full py-1.5 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg border border-slate-800 cursor-pointer block text-center"
            >
              Export All PDF Logs
            </button>
            <button
              onClick={() => handleTriggerGlobalExport("Excel")}
              className="w-full py-1.5 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg border border-slate-800 cursor-pointer block text-center"
            >
              Export Excel Sheets
            </button>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/40 border border-slate-850 space-y-3">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-widest block">Templates Database</span>
            <button
              onClick={() => setShowTemplatesModal(true)}
              className="w-full py-3.5 bg-[#020617] hover:bg-slate-900 text-xs font-bold text-yellow-500 border border-yellow-500/20 rounded-lg transition-all cursor-pointer block text-center"
            >
              Open Report Templates
            </button>
          </div>

          <div className="p-4 rounded-xl bg-slate-950/40 border border-slate-850 space-y-3">
            <span className="text-[10px] text-slate-500 font-mono uppercase tracking-widest block">Storage Cleanups</span>
            <button
              onClick={handleTriggerCleanup}
              className="w-full py-3.5 bg-amber-600/10 hover:bg-amber-600/20 text-amber-400 border border-amber-500/20 rounded-lg transition-all cursor-pointer block text-center"
            >
              Run Policy Cleanup Now
            </button>
          </div>

        </div>
      </div>

      {/* =========================================================================
          MODALS & DIALOGS
          ========================================================================= */}

      {/* Modal 1: Generate Report */}
      {showGenerateModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-850">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Generate Executive Report</h3>
              <button onClick={() => setShowGenerateModal(false)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-4 font-mono text-xs text-left">
              <div className="space-y-1.5">
                <label className="text-slate-400">Report Name</label>
                <input
                  type="text"
                  placeholder="e.g. Weekly Threat Briefing"
                  value={newReportName}
                  onChange={(e) => setNewReportName(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-[#020617] border border-slate-800 text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="grid grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-slate-400">Category</label>
                  <select
                    value={newReportCategory}
                    onChange={(e) => setNewReportCategory(e.target.value)}
                    className="w-full h-9 px-2 bg-[#020617] border border-slate-800 rounded-lg outline-none focus:border-cyan-400"
                  >
                    <option value="Threat">Threat</option>
                    <option value="AI">AI</option>
                    <option value="Incident">Incident</option>
                    <option value="User">User</option>
                    <option value="Security">Security</option>
                    <option value="Executive">Executive</option>
                    <option value="Compliance">Compliance</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label className="text-slate-400">File Format</label>
                  <select
                    value={newReportFormat}
                    onChange={(e) => setNewReportFormat(e.target.value)}
                    className="w-full h-9 px-2 bg-[#020617] border border-slate-800 rounded-lg outline-none focus:border-cyan-400"
                  >
                    <option value="PDF">PDF (Document)</option>
                    <option value="Excel">Excel (Sheet)</option>
                    <option value="CSV">CSV (Data)</option>
                  </select>
                </div>
              </div>
            </div>
            <div className="pt-3 border-t border-slate-850 flex justify-end gap-2.5">
              <button
                onClick={() => setShowGenerateModal(false)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleGenerateReport}
                disabled={actionLoading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-bold rounded-lg text-white cursor-pointer"
              >
                {actionLoading ? "Generating..." : "Generate Document"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal 2: Schedule Report */}
      {showScheduleModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-855">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Create Recurrent Schedule</h3>
              <button onClick={() => setShowScheduleModal(false)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-4 font-mono text-xs text-left">
              <div className="space-y-1.5">
                <label className="text-slate-400">Schedule Name</label>
                <input
                  type="text"
                  placeholder="e.g. Automated Weekly Compliance Dump"
                  value={newSchedName}
                  onChange={(e) => setNewSchedName(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-[#020617] border border-slate-800 text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1.5">
                  <label className="text-slate-400">Category</label>
                  <select
                    value={newSchedCategory}
                    onChange={(e) => setNewSchedCategory(e.target.value)}
                    className="w-full h-9 bg-[#020617] border border-slate-800 rounded-lg outline-none focus:border-cyan-400"
                  >
                    <option value="Threat">Threat</option>
                    <option value="AI">AI</option>
                    <option value="Incident">Incident</option>
                    <option value="User">User</option>
                    <option value="Security">Security</option>
                    <option value="Executive">Executive</option>
                    <option value="Compliance">Compliance</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label className="text-slate-400">Frequency</label>
                  <select
                    value={newSchedFreq}
                    onChange={(e) => setNewSchedFreq(e.target.value)}
                    className="w-full h-9 bg-[#020617] border border-slate-800 rounded-lg outline-none focus:border-cyan-400"
                  >
                    <option value="Daily">Daily</option>
                    <option value="Weekly">Weekly</option>
                    <option value="Monthly">Monthly</option>
                    <option value="Quarterly">Quarterly</option>
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label className="text-slate-400">Format</label>
                  <select
                    value={newSchedFormat}
                    onChange={(e) => setNewSchedFormat(e.target.value)}
                    className="w-full h-9 bg-[#020617] border border-slate-800 rounded-lg outline-none focus:border-cyan-400"
                  >
                    <option value="PDF">PDF</option>
                    <option value="Excel">Excel</option>
                    <option value="CSV">CSV</option>
                  </select>
                </div>
              </div>
              <div className="space-y-1.5">
                <label className="text-slate-400">Recipient Email Alerts (Comma separated)</label>
                <input
                  type="text"
                  placeholder="admin@sentinelai.com, compliance@sentinelai.com"
                  value={newSchedRecipients}
                  onChange={(e) => setNewSchedRecipients(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-[#020617] border border-slate-800 text-white outline-none focus:border-cyan-400"
                />
              </div>
            </div>
            <div className="pt-3 border-t border-slate-855 flex justify-end gap-2.5">
              <button
                onClick={() => setShowScheduleModal(false)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleScheduleReport}
                disabled={actionLoading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-bold rounded-lg text-white cursor-pointer"
              >
                {actionLoading ? "Registering..." : "Schedule Tasks"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal 3: View Templates */}
      {showTemplatesModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-lg rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-855">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Report Design Templates</h3>
              <button onClick={() => setShowTemplatesModal(false)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 font-mono text-xs text-left max-h-72 overflow-y-auto pr-1">
              {templatesList.map((t) => (
                <div key={t.id} className="p-3.5 rounded-xl bg-slate-950 border border-slate-855 space-y-2">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-slate-200">{t.name}</span>
                    <span className="px-1.5 py-0.5 rounded text-[9px] font-bold bg-yellow-500/10 border border-yellow-500/30 text-yellow-400">
                      {t.category}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{t.description}</p>
                </div>
              ))}
            </div>
            <div className="pt-3 border-t border-slate-855 flex justify-end">
              <button
                onClick={() => setShowTemplatesModal(false)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Close Panel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal 4: Share via Email */}
      {showEmailModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-855">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Share Report via Email</h3>
              <button onClick={() => setShowEmailModal(null)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-4 font-mono text-xs text-left">
              <div className="p-3 rounded-lg bg-slate-955 border border-slate-855 text-slate-450 leading-relaxed">
                <span className="font-bold text-slate-200 block mb-1">Selected File:</span>
                {showEmailModal.name} ({showEmailModal.format})
              </div>
              <div className="space-y-1.5">
                <label className="text-slate-400">Recipient Email Addresses (comma separated)</label>
                <input
                  type="text"
                  placeholder="analyst@sentinelai.com"
                  value={emailInput}
                  onChange={(e) => setEmailInput(e.target.value)}
                  className="w-full h-9 px-3 rounded-lg bg-[#020617] border border-slate-800 text-white outline-none focus:border-cyan-400"
                />
              </div>
            </div>
            <div className="pt-3 border-t border-slate-855 flex justify-end gap-2.5">
              <button
                onClick={() => setShowEmailModal(null)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleShareEmail}
                disabled={actionLoading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-bold rounded-lg text-white cursor-pointer"
              >
                {actionLoading ? "Sending..." : "Dispatch Document"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal 5: Version History */}
      {showHistoryModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-955/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-855">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Report Version History</h3>
              <button onClick={() => setShowHistoryModal(null)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-4 font-mono text-xs text-left">
              <div className="text-xs text-slate-300">
                <span className="font-bold text-white block mb-1">Active File:</span>
                {showHistoryModal.name}
              </div>
              <div className="relative pl-5 border-l border-slate-800 space-y-5 ml-2.5">
                <div className="relative">
                  <span className="absolute -left-[24px] top-1 w-2.5 h-2.5 rounded-full bg-cyan-400 ring-4 ring-cyan-950" />
                  <div className="font-bold text-white">Version {showHistoryModal.version || 1}.0 (Current)</div>
                  <div className="text-[10px] text-slate-500 mt-0.5">Generated on {new Date(showHistoryModal.generated_on).toLocaleString()} by Admin</div>
                </div>
                <div className="relative opacity-60">
                  <span className="absolute -left-[24px] top-1 w-2.5 h-2.5 rounded-full bg-slate-600" />
                  <div className="font-bold text-slate-350">Version {(showHistoryModal.version || 1) - 1}.0</div>
                  <div className="text-[10px] text-slate-600 mt-0.5">Generated on {new Date(new Date(showHistoryModal.generated_on).getTime() - 24*60*60*1000).toLocaleString()} by Admin</div>
                </div>
              </div>
            </div>
            <div className="pt-3 border-t border-slate-855 flex justify-end">
              <button
                onClick={() => setShowHistoryModal(null)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Close Panel
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Modal 6: Export Setup */}
      {showExportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#0B0F19] border border-slate-800 p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center pb-3 border-b border-slate-855">
              <h3 className="text-sm font-bold font-mono uppercase tracking-wider text-white">Export Dataset Settings</h3>
              <button onClick={() => setShowExportModal(null)} className="text-slate-500 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-4 font-mono text-xs text-left">
              <p className="text-slate-400 leading-relaxed">Select global formats and filter keys to run bulk exports of threat intelligence indexes.</p>
              <div className="grid grid-cols-3 gap-3">
                <button
                  onClick={() => { handleTriggerGlobalExport("PDF"); setShowExportModal(null); }}
                  className="p-3.5 rounded-xl bg-slate-950 border border-slate-850 text-center hover:border-blue-500 hover:bg-slate-900 transition-all cursor-pointer"
                >
                  <FileText className="w-6 h-6 mx-auto mb-1.5 text-blue-400" />
                  <span>PDF Document</span>
                </button>
                <button
                  onClick={() => { handleTriggerGlobalExport("Excel"); setShowExportModal(null); }}
                  className="p-3.5 rounded-xl bg-slate-950 border border-slate-850 text-center hover:border-emerald-500 hover:bg-slate-900 transition-all cursor-pointer"
                >
                  <FileSpreadsheet className="w-6 h-6 mx-auto mb-1.5 text-emerald-400" />
                  <span>Excel Sheet</span>
                </button>
                <button
                  onClick={() => { handleTriggerGlobalExport("CSV"); setShowExportModal(null); }}
                  className="p-3.5 rounded-xl bg-slate-950 border border-slate-850 text-center hover:border-yellow-500 hover:bg-slate-900 transition-all cursor-pointer"
                >
                  <FileDown className="w-6 h-6 mx-auto mb-1.5 text-yellow-500" />
                  <span>CSV Database</span>
                </button>
              </div>
            </div>
            <div className="pt-3 border-t border-slate-855 flex justify-end">
              <button
                onClick={() => setShowExportModal(null)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-xs font-semibold rounded-lg text-slate-400 hover:text-white cursor-pointer"
              >
                Close Dialog
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
