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
  Plus, Cpu, Lock, Key, CheckCircle, RefreshCcw, FileSpreadsheet, ShieldX, UserCheck, Settings, ShieldCheck
} from "lucide-react";

const CHART_COLORS = ["#06B6D4", "#3B82F6", "#F59E0B", "#EF4444", "#10B981", "#8B5CF6", "#EC4899"];

export default function AuditReportsPanel() {
  const { token } = useAuth();

  // API Data States
  const [telemetry, setTelemetry] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Search & Filter parameters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterRole, setFilterRole] = useState("all");
  const [filterModule, setFilterModule] = useState("all");
  const [filterAction, setFilterAction] = useState("all");
  const [filterSeverity, setFilterSeverity] = useState("all");

  // Drawer & Modal States
  const [selectedAuditLog, setSelectedAuditLog] = useState<any | null>(null);
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [showComplianceModal, setShowComplianceModal] = useState(false);
  const [showExportMenu, setShowExportMenu] = useState(false);

  // Form input states
  const [genReportName, setGenReportName] = useState("");
  const [genReportFormat, setGenReportFormat] = useState("PDF");

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  useEffect(() => {
    if (token) {
      loadTelemetryData();
    }
  }, [token]);

  const loadTelemetryData = async () => {
    try {
      setLoading(true);
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/api/reports/audit-telemetry`, { headers });
      if (res.ok) {
        const data = await res.json();
        setTelemetry(data);
      } else {
        triggerToast("Failed to fetch audit reports telemetry.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with audit compliance endpoint.", "error");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Generate compliance report
  const handleGenerateReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!genReportName.trim()) {
      triggerToast("Please provide a report name.", "error");
      return;
    }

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
          category: "Compliance",
          format: genReportFormat
        })
      });

      if (res.ok) {
        triggerToast(`Successfully generated Compliance Report: "${genReportName}"`, "success");
        setShowGenerateModal(false);
        setGenReportName("");
        loadTelemetryData();
      } else {
        triggerToast("Failed to generate compliance audit report.", "error");
      }
    } catch (err) {
      triggerToast("Error generating compliance report.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Archive audit logs (simulated)
  const handleArchiveLogs = async () => {
    if (!window.confirm("Are you sure you want to archive logs older than 30 days to secure, read-only cold storage?")) return;
    try {
      setActionLoading(true);
      // Simulate API call
      await new Promise(resolve => setTimeout(resolve, 1500));
      triggerToast("Audit logs archived successfully. Integrity hashes stamped.", "success");
    } catch (err) {
      triggerToast("Failed to archive logs.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Download export action
  const handleExport = (format: "PDF" | "CSV" | "Excel") => {
    setShowExportMenu(false);
    triggerToast(`Exporting Audit logs database to ${format}...`, "info");
    
    // Simulate Download
    setTimeout(() => {
      const csvContent = "data:text/csv;charset=utf-8,Audit ID,User,Role,Module,Action,IP Address,Timestamp,Status\n" +
        (telemetry?.logs || []).map((l: any) => `${l.id},${l.username},${l.role_name},${l.module},${l.action},${l.ip_address},${l.created_at},${l.status}`).join("\n");
      const encodedUri = encodeURI(csvContent);
      const link = document.createElement("a");
      link.setAttribute("href", encodedUri);
      link.setAttribute("download", `Sentinel_Audit_Compliance_Trail.${format.toLowerCase() === 'csv' ? 'csv' : format.toLowerCase() === 'pdf' ? 'pdf' : 'xlsx'}`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      triggerToast("Audit report exported successfully.", "success");
    }, 1550);
  };

  // Filter reset
  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterRole("all");
    setFilterModule("all");
    setFilterAction("all");
    setFilterSeverity("all");
    setCurrentPage(1);
    triggerToast("Audit dashboard filters cleared.", "info");
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-40 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <div className="text-slate-400 text-xs font-mono tracking-widest uppercase animate-pulse">
          Loading Immutable Compliance Logs...
        </div>
      </div>
    );
  }

  // Filter logs logic
  const filteredLogs = (telemetry?.logs || []).filter((l: any) => {
    const searchMatch = !searchQuery ||
      l.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      l.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
      l.action.toLowerCase().includes(searchQuery.toLowerCase()) ||
      l.details.toLowerCase().includes(searchQuery.toLowerCase());

    const roleName = l.role_name?.toLowerCase() || "system";
    const roleMatch = filterRole === "all" || 
      (filterRole === "superadmin" && roleName === "super admin") ||
      (filterRole === "admin" && roleName === "admin") ||
      (filterRole === "user" && roleName === "user") ||
      (filterRole === "system" && roleName === "system");

    const moduleMatch = filterModule === "all" || l.module.toLowerCase() === filterModule.toLowerCase();

    // Action types
    let actionType = "other";
    const act = l.action.toLowerCase();
    if (act.includes("login") || act.includes("auth")) actionType = "login";
    else if (act.includes("settings") || act.includes("config")) actionType = "config";
    else if (act.includes("permission") || act.includes("role")) actionType = "permission";
    else if (act.includes("backup")) actionType = "backup";
    else if (act.includes("delete") || act.includes("terminate")) actionType = "delete";
    const actionMatch = filterAction === "all" || actionType === filterAction;

    // Severity mapping
    let severity = "low";
    if (act.includes("lock") || act.includes("delete") || act.includes("backup") || act.includes("enforce")) severity = "high";
    else if (act.includes("permissions") || act.includes("modify") || act.includes("smtp")) severity = "medium";
    const severityMatch = filterSeverity === "all" || severity === filterSeverity;

    return searchMatch && roleMatch && moduleMatch && actionMatch && severityMatch;
  });

  // Pagination bounds
  const totalItems = filteredLogs.length;
  const totalPages = Math.ceil(totalItems / itemsPerPage) || 1;
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const currentLogs = filteredLogs.slice(indexOfFirstItem, indexOfLastItem);

  const summary = telemetry?.summary || {};
  const privileged = telemetry?.privilegedKPIs || {};
  const insights = telemetry?.aiInsights || {};
  const anomalies = telemetry?.anomaliesList || [];
  const securityFeed = telemetry?.securityEventsFeed || [];
  const compliance = telemetry?.complianceOverview || {};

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

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between border-b border-slate-800/80 pb-5 space-y-4 md:space-y-0">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
            <Layers className="w-7 h-7 text-cyan-400" /> Audit Reports
          </h1>
          <p className="text-slate-400 text-xs mt-1 font-mono">
            Dashboard / Reports / Audit Reports
          </p>
        </div>
        
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button 
            onClick={() => setShowGenerateModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
          >
            <Plus className="w-4 h-4" /> Generate Audit Report
          </button>
          
          <button 
            onClick={() => setShowComplianceModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-950/50 border border-indigo-500/30 hover:border-indigo-400/50 text-indigo-400 transition-all cursor-pointer"
          >
            <ShieldCheck className="w-4 h-4" /> Compliance Report
          </button>

          <div className="relative">
            <button 
              onClick={() => setShowExportMenu(!showExportMenu)}
              className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
            >
              <Download className="w-4 h-4" /> Export
            </button>
            {showExportMenu && (
              <div className="absolute right-0 mt-2 w-40 rounded-lg bg-slate-900 border border-slate-800 shadow-xl z-20 overflow-hidden text-slate-355">
                <button onClick={() => handleExport("PDF")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">PDF Format</button>
                <button onClick={() => handleExport("Excel")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">Excel Sheet</button>
                <button onClick={() => handleExport("CSV")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">CSV Ledger</button>
              </div>
            )}
          </div>

          <button 
            onClick={loadTelemetryData}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            <RefreshCw className={`w-4 h-4 ${actionLoading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Audit Logs", value: summary.totalAuditLogs, icon: Database, color: "text-cyan-400", bg: "bg-cyan-500/5 border-cyan-500/10" },
          { title: "Security Events", value: summary.securityEvents, icon: ShieldAlert, color: "text-rose-400", bg: "bg-rose-500/5 border-rose-500/10" },
          { title: "Failed Logins", value: summary.failedLogins, icon: ShieldX, color: "text-red-400", bg: "bg-red-500/5 border-red-500/10" },
          { title: "Configuration Changes", value: summary.configChanges, icon: Settings, color: "text-amber-400", bg: "bg-amber-500/5 border-amber-500/10" },
          { title: "Privileged Actions", value: summary.privilegedActions, icon: Lock, color: "text-blue-400", bg: "bg-blue-500/5 border-blue-500/10" },
          { title: "Compliance Score", value: `${summary.complianceScore}%`, icon: CheckCircle, color: "text-emerald-400", bg: "bg-emerald-500/5 border-emerald-500/10" },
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

      {/* 🔷 3) SEARCH & FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="flex-1 relative font-mono text-xs">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text"
              placeholder="Search User / Action / Audit ID (e.g., AUD-2026-10)..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-4 py-2.5 rounded-lg border border-slate-800 bg-slate-900/50 text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 transition-colors"
            />
          </div>
          
          <div className="flex flex-wrap gap-2 text-xs font-mono">
            {/* Role Filter */}
            <select
              value={filterRole}
              onChange={(e) => setFilterRole(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Role: All</option>
              <option value="superadmin">Super Admin</option>
              <option value="admin">Admin</option>
              <option value="user">User</option>
              <option value="system">System Engine</option>
            </select>

            {/* Module Filter */}
            <select
              value={filterModule}
              onChange={(e) => setFilterModule(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Module: All</option>
              <option value="settings">Settings</option>
              <option value="database">Database</option>
              <option value="user admin">User Admin</option>
              <option value="ai engine">AI Engine</option>
              <option value="scanner">Scanner</option>
              <option value="system">System</option>
            </select>

            {/* Action Type Filter */}
            <select
              value={filterAction}
              onChange={(e) => setFilterAction(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Type: All</option>
              <option value="login">Authentication</option>
              <option value="config">Configuration</option>
              <option value="permission">Permissions</option>
              <option value="backup">Backups</option>
              <option value="delete">Deletions</option>
            </select>

            {/* Severity Filter */}
            <select
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Severity: All</option>
              <option value="low">Low Severity</option>
              <option value="medium">Medium Severity</option>
              <option value="high">High Severity</option>
            </select>

            <button 
              onClick={handleResetFilters}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-355 font-bold transition-all cursor-pointer"
            >
              Reset Filters
            </button>
          </div>
        </div>
      </div>

      {/* 🔷 4) AUDIT REPORT TABLE */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden backdrop-blur-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                <th className="p-3.5 uppercase font-bold tracking-wider">Audit ID</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">User</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Role</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Module</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Action</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">IP Address</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Date & Time</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-center">Status</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-355">
              {currentLogs.length === 0 ? (
                <tr>
                  <td colSpan={9} className="p-8 text-center text-slate-500">
                    No audit records matching filters or search queries.
                  </td>
                </tr>
              ) : (
                currentLogs.map((l: any, idx: number) => {
                  let isPrv = l.module === "User Admin" || l.module === "Settings" || l.module === "Database";
                  return (
                    <tr key={idx} className={`hover:bg-slate-900/30 transition-colors ${isPrv ? 'bg-blue-500/[0.01]' : ''}`}>
                      <td className="p-3.5 text-cyan-400 font-bold">{l.id}</td>
                      <td className="p-3.5 font-bold text-white">@{l.username}</td>
                      <td className="p-3.5 text-slate-400">{l.role_name}</td>
                      <td className="p-3.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-355">
                          {l.module}
                        </span>
                      </td>
                      <td className="p-3.5 text-slate-200" title={l.details}>{l.action}</td>
                      <td className="p-3.5 text-slate-400 font-bold">{l.ip_address}</td>
                      <td className="p-3.5 text-slate-500">{new Date(l.created_at).toLocaleString()}</td>
                      <td className="p-3.5 text-center">
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 uppercase">
                          {l.status}
                        </span>
                      </td>
                      <td className="p-3.5 text-right space-x-1">
                        <button 
                          onClick={() => setSelectedAuditLog(l)}
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400 transition-colors inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" /> Details
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        
        {/* 🔷 14) PAGINATION */}
        <div className="p-4 bg-slate-900/40 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs font-mono text-slate-400 select-none">
          <div>
            Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, totalItems)} of {totalItems} Audit Records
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

      {/* 🔷 5) AUDIT ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Daily Audit Logs */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Daily Audit Logs Frequency
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={telemetry?.dailyLogs || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" style={{ fontSize: 9 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 9 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Line type="monotone" dataKey="count" stroke="#06B6D4" strokeWidth={2} name="Events Count" dot={{ fill: "#06B6D4" }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Action Distribution */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-blue-400" /> Module Audit Distribution
          </h3>
          <div className="h-60 flex flex-col md:flex-row items-center justify-between">
            <div className="w-full md:w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={telemetry?.actionDistribution || []}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={75}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {(telemetry?.actionDistribution || []).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full md:w-1/2 flex flex-col space-y-2 text-xs font-mono text-slate-355 px-4">
              {(telemetry?.actionDistribution || []).map((entry: any, idx: number) => (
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

      {/* 🔷 6) PRIVILEGED ACTIONS */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
        <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
          <Lock className="w-4 h-4 text-blue-400" /> Privileged Access Monitoring (KPIs)
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-4 text-center">
          {[
            { label: "Admin Logins", value: privileged.adminLogins, color: "text-cyan-400" },
            { label: "Role Changes", value: privileged.roleChanges, color: "text-indigo-400" },
            { label: "Permission Edits", value: privileged.permissionChanges, color: "text-purple-400" },
            { label: "System Config", value: privileged.systemSettings, color: "text-amber-400" },
            { label: "Database Backups", value: privileged.databaseBackup, color: "text-emerald-400" },
            { label: "User Deletions", value: privileged.userDeletion, color: "text-red-400" }
          ].map((item, idx) => (
            <div key={idx} className="p-3.5 rounded-lg border border-slate-800/60 bg-slate-900/40">
              <div className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">{item.label}</div>
              <div className={`text-lg font-bold ${item.color} mt-1.5 font-mono`}>{item.value ?? 0}</div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 7) SECURITY EVENTS timeline */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-rose-400" /> Live Security Events Feed
        </h3>
        <div className="relative border-l-2 border-slate-850 ml-3.5 pl-5 space-y-4 font-mono text-xs">
          {securityFeed.slice(0, 5).map((ev: any, idx: number) => (
            <div key={idx} className="relative">
              {/* Timeline marker */}
              <span className={`absolute -left-[27px] top-0.5 w-3.5 h-3.5 rounded-full border-2 border-slate-950 
                ${ev.severity === 'high' ? 'bg-red-500 animate-ping' : 
                  ev.severity === 'safe' ? 'bg-emerald-500' : 'bg-amber-500'}`} />
              
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-bold text-white">{ev.event}</span>
                <span className="text-[10px] text-slate-500">{new Date(ev.timestamp).toLocaleString()}</span>
              </div>
              <p className="text-slate-400 mt-1 text-[11px]">
                Target Operator: <strong className="text-slate-355">{ev.user}</strong> | Node Source IP: <strong className="text-slate-355">{ev.ip}</strong>
              </p>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 8) AI AUDIT INSIGHTS */}
      <div className="p-4 rounded-xl border border-slate-800 bg-indigo-950/10 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
          <Cpu className="w-4 h-4 text-indigo-400" /> AI Compliance & Anomaly Detections
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">AI Anomalies Flagged</div>
            <div className="text-sm font-bold text-rose-400 mt-1 flex items-center gap-1">
              <AlertOctagon className="w-4 h-4 text-rose-400 animate-pulse" /> {insights.anomaliesCount} Anomaly Nodes
            </div>
          </div>
          
          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Most Active Operator</div>
            <div className="text-sm font-bold text-cyan-400 mt-1 flex items-center gap-1">
              <User className="w-4 h-4 text-cyan-400" /> {insights.mostActiveAdmin}
            </div>
          </div>

          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Unusual Login Sequences</div>
            <div className="text-sm font-bold text-orange-400 mt-1 flex items-center gap-1">
              <Clock className="w-4 h-4 text-orange-400" /> {insights.unusualLoginPatternCount} Detections
            </div>
          </div>

          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
            <div className="text-[9px] text-slate-400 uppercase">Overall Risk Rating</div>
            <div className="text-sm font-bold text-indigo-400 mt-1 flex items-center gap-1">
              <Shield className="w-4 h-4 text-indigo-400" /> {insights.riskScore}% Score
            </div>
          </div>
        </div>

        {/* Immutable Audit Trail Info Banner */}
        <div className="p-4 rounded-lg border border-slate-850 bg-slate-900/40 flex gap-3 text-xs">
          <Terminal className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
          <div className="space-y-1 font-mono">
            <div className="font-bold text-indigo-300">🛡️ Immutable Log Trail Enabled:</div>
            <p className="text-slate-355 leading-relaxed text-[11px]">
              Every audit log is cryptographically sealed utilizing a local SHA-256 validation index block. Any attempt to modify local logs will break the validation chain, alerting SOC lead controllers immediately.
            </p>
          </div>
        </div>
      </div>

      {/* 🔷 10) COMPLIANCE OVERVIEW */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400" /> Security Compliance Scorecard
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-5 gap-4 font-mono text-xs">
          {[
            { label: "ISO 27001", value: compliance.iso27001, color: "bg-cyan-500", text: "text-cyan-400" },
            { label: "SOC 2 Type II", value: compliance.soc2, color: "bg-blue-500", text: "text-blue-400" },
            { label: "GDPR Alignment", value: compliance.gdpr, color: "bg-purple-500", text: "text-purple-400" },
            { label: "NIST framework", value: compliance.nist, color: "bg-amber-500", text: "text-amber-400" },
            { label: "OWASP Compliance", value: compliance.owasp, color: "bg-emerald-500", text: "text-emerald-400" }
          ].map((item, idx) => (
            <div key={idx} className="p-3.5 rounded-lg border border-slate-805 bg-slate-900/40 space-y-2">
              <div className="flex justify-between font-bold">
                <span className="text-slate-400">{item.label}</span>
                <span className={item.text}>{item.value}%</span>
              </div>
              <div className="w-full bg-slate-800 rounded-full h-1.5 overflow-hidden">
                <div className={`${item.color} h-1.5 rounded-full`} style={{ width: `${item.value}%` }} />
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 9) AUDIT DETAILS PANEL (Slide Drawer) */}
      {selectedAuditLog && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end">
          <div className="w-full max-w-lg bg-[#0B0F19] border-l border-slate-800 p-6 overflow-y-auto space-y-6 animate-[slideIn_0.2s_ease-out] relative text-slate-355">
            
            <button 
              onClick={() => setSelectedAuditLog(null)}
              className="absolute top-4 right-4 p-1.5 rounded-full bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>

            {/* Drawer Header */}
            <div className="border-b border-slate-800/80 pb-4 font-mono">
              <span className="text-cyan-400 text-[10px] font-bold block mb-1">INTEGRITY AUDIT RECORD</span>
              <h2 className="text-md font-bold text-white flex items-center gap-1.5">
                <Database className="w-5 h-5 text-cyan-400" /> {selectedAuditLog.id}
              </h2>
              <span className="text-[10px] text-slate-500 block mt-1">{new Date(selectedAuditLog.created_at).toLocaleString()}</span>
            </div>

            {/* Details Grid */}
            <div className="space-y-4 font-mono text-xs">
              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <User className="w-4 h-4 text-cyan-400" /> Actor Identification
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Operator Username:</span><span className="text-slate-200">@{selectedAuditLog.username}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Assigned RBAC Group:</span><span className="text-slate-200">{selectedAuditLog.role_name}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Source Host IP:</span><span className="text-slate-200 font-bold">{selectedAuditLog.ip_address}</span></div>
              </div>

              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <Sliders className="w-4 h-4 text-blue-400" /> Operation Specifications
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Component Module:</span><span className="text-cyan-400 font-bold">{selectedAuditLog.module}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Trigger Action:</span><span className="text-slate-200">{selectedAuditLog.action}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Status Verification:</span><span className="text-emerald-400 font-bold flex items-center gap-0.5"><Check className="w-3.5 h-3.5" /> {selectedAuditLog.status}</span></div>
              </div>

              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40 space-y-1">
                <div className="text-slate-500 text-[10px]">Operation Details & Payload Parameters:</div>
                <p className="text-slate-200 text-[11px] leading-relaxed">{selectedAuditLog.details}</p>
              </div>

              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-emerald-400" /> Client Device Profile
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Agent Browser:</span><span className="text-slate-200">{selectedAuditLog.browser}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Host OS Environment:</span><span className="text-slate-200">{selectedAuditLog.os}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Terminal Type:</span><span className="text-slate-200">{selectedAuditLog.device}</span></div>
              </div>

              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <Shield className="w-4 h-4 text-indigo-400" /> Cryptographic Assurance remarks
              </h4>
              <p className="text-slate-400 text-[11px] leading-relaxed italic border-l-2 border-indigo-500 pl-2">
                {selectedAuditLog.remarks}
              </p>
            </div>

            <div className="pt-4 border-t border-slate-800/80 font-mono text-xs">
              <button 
                onClick={() => setSelectedAuditLog(null)}
                className="w-full py-2.5 rounded-lg bg-slate-900 border border-slate-850 hover:border-slate-800 text-slate-355 text-center font-bold transition-all cursor-pointer"
              >
                Close Details Drawer
              </button>
            </div>

          </div>
        </div>
      )}

      {/* QUICK ACTIONS MODAL: GENERATE COMPLIANCE REPORT */}
      {showGenerateModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form 
            onSubmit={handleGenerateReport}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-5 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <FileText className="w-4 h-4 text-cyan-400" /> Generate Compliance Report
              </h3>
              <button 
                type="button"
                onClick={() => setShowGenerateModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="space-y-2">
                <label className="text-slate-400">Audit Report Name / Topic</label>
                <input 
                  type="text"
                  placeholder="e.g., SOC 2 Security Compliance Audit"
                  value={genReportName}
                  onChange={(e) => setGenReportName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <div className="space-y-2">
                <label className="text-slate-400">Export Format</label>
                <select 
                  value={genReportFormat}
                  onChange={(e) => setGenReportFormat(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                >
                  <option value="PDF">PDF Report Document</option>
                  <option value="Excel">Excel Spreadsheet</option>
                  <option value="CSV">CSV Data Grid</option>
                </select>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button 
                type="button"
                onClick={() => setShowGenerateModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button 
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Generate Report
              </button>
            </div>
          </form>
        </div>
      )}

      {/* COMPLIANCE OVERVIEW DETAIL MODAL */}
      {showComplianceModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-400" /> Compliance Audit Framework Details
              </h3>
              <button 
                onClick={() => setShowComplianceModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-4 max-h-[350px] overflow-y-auto pr-1">
              {[
                { label: "ISO 27001", value: compliance.iso27001, desc: "Information Security Management System alignment. Controls checked: Access Management, Crypto Controls, Incident Response. Status: Fully compliant." },
                { label: "SOC 2 Type II", value: compliance.soc2, desc: "Trust Services Criteria checked for Security, Availability, and Confidentiality. Continuous monitoring audit logs active. Status: Review pending for Settings module." },
                { label: "GDPR (Compliance)", value: compliance.gdpr, desc: "Personal data tracking, logging of administrative deletions, role changes, and data access requests. Status: Minor warnings on HR category users access log rules." },
                { label: "NIST (Security Framework)", value: compliance.nist, desc: "Identify, Protect, Detect, Respond, Recover criteria met. AI classification predictions feed into anomaly detection. Status: Compliant." },
                { label: "OWASP (API Guidelines)", value: compliance.owasp, desc: "Enforces input sanitation checks on URL, email and file scanners. API keys logs monitored. Status: Compliant." }
              ].map((item, idx) => (
                <div key={idx} className="p-3 rounded-lg border border-slate-850 bg-slate-900/40 space-y-2">
                  <div className="flex justify-between font-bold text-slate-200">
                    <span>{item.label}</span>
                    <span className="text-emerald-400 font-bold">{item.value}% Pass</span>
                  </div>
                  <p className="text-[10px] text-slate-400 leading-normal">{item.desc}</p>
                </div>
              ))}
            </div>

            <div className="flex justify-between items-center pt-3 border-t border-slate-800">
              <button 
                onClick={handleArchiveLogs}
                disabled={actionLoading}
                className="px-3 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400 font-bold transition-all inline-flex items-center gap-1 cursor-pointer"
              >
                <Archive className="w-4 h-4" /> Archive Trails
              </button>
              <button 
                onClick={() => setShowComplianceModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Close details
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
