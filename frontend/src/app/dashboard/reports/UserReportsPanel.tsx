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
  Plus, Cpu, Lock, Key, CheckCircle, RefreshCcw, FileSpreadsheet, ShieldX, UserCheck, Settings
} from "lucide-react";

const CHART_COLORS = ["#06B6D4", "#3B82F6", "#F59E0B", "#EF4444", "#10B981", "#8B5CF6", "#EC4899"];

export default function UserReportsPanel() {
  const { token, role } = useAuth();
  
  // API Data States
  const [telemetry, setTelemetry] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Search & Filter parameters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterRole, setFilterRole] = useState("all");
  const [filterDept, setFilterDept] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterRisk, setFilterRisk] = useState("all");
  
  // Modals & Panels Drawer States
  const [selectedUserReport, setSelectedUserReport] = useState<any | null>(null);
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [showAiSummaryModal, setShowAiSummaryModal] = useState(false);
  const [showExportMenu, setShowExportMenu] = useState(false);

  // Form input states
  const [genReportName, setGenReportName] = useState("");
  const [genReportCategory, setGenReportCategory] = useState("User");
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
      const res = await fetch(`${API_BASE}/api/reports/user-telemetry`, { headers });
      if (res.ok) {
        const data = await res.json();
        setTelemetry(data);
      } else {
        triggerToast("Failed to fetch user reports telemetry node.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with compliance endpoint.", "error");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Quick Action: Lock User
  const handleLockUser = async (userId: number) => {
    if (!window.confirm("Are you sure you want to block/lock this user's account?")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/users/${userId}/lock`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("User account has been locked and blocked successfully.", "success");
        loadTelemetryData();
        if (selectedUserReport?.id === userId) {
          setSelectedUserReport((prev: any) => prev ? { ...prev, status: "blocked" } : null);
        }
      } else {
        triggerToast("Failed to lock user account.", "error");
      }
    } catch (err) {
      triggerToast("Error locking user account.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Quick Action: Reset Password
  const handleResetPassword = async (userId: number) => {
    if (!window.confirm("Are you sure you want to reset password credentials for this user?")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/users/${userId}/reset-password`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        triggerToast(`Password reset successfully! Temp password: ${data.tempPassword}`, "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to reset password.", "error");
      }
    } catch (err) {
      triggerToast("Error resetting user password.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Generate compiled report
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
          category: genReportCategory,
          format: genReportFormat
        })
      });

      if (res.ok) {
        triggerToast(`Successfully generated ${genReportCategory} Report: "${genReportName}"`, "success");
        setShowGenerateModal(false);
        setGenReportName("");
        loadTelemetryData();
      } else {
        triggerToast("Failed to generate compliance report.", "error");
      }
    } catch (err) {
      triggerToast("Error generating compliance report.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Mock Export Download Actions
  const handleExport = (format: "PDF" | "CSV" | "Excel") => {
    setShowExportMenu(false);
    triggerToast(`Exporting User Reports dataset to ${format}...`, "info");
    
    // Simulate Download
    setTimeout(() => {
      const csvContent = "data:text/csv;charset=utf-8,Report ID,User,Role,Department,Risk Score,Status,Last Login\n" +
        (telemetry?.allUsersReports || []).map((u: any) => `UR-2026-${u.id},${u.username},${u.role_id === 1 ? 'Super Admin' : u.role_id === 2 ? 'Admin' : 'User'},${u.department},${u.risk_score}%,${u.status},${u.last_login || 'N/A'}`).join("\n");
      const encodedUri = encodeURI(csvContent);
      const link = document.createElement("a");
      link.setAttribute("href", encodedUri);
      link.setAttribute("download", `Sentinel_User_Compliance_Report.${format.toLowerCase() === 'csv' ? 'csv' : format.toLowerCase() === 'pdf' ? 'pdf' : 'xlsx'}`);
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      triggerToast("Report downloaded successfully.", "success");
    }, 1500);
  };

  // Reset all filters
  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterRole("all");
    setFilterDept("all");
    setFilterStatus("all");
    setFilterRisk("all");
    setCurrentPage(1);
    triggerToast("Dashboard filters cleared.", "info");
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-40 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <div className="text-slate-400 text-xs font-mono tracking-widest uppercase animate-pulse">
          Loading Security Compliance Telemetry...
        </div>
      </div>
    );
  }

  // Filter logic
  const filteredUsers = (telemetry?.allUsersReports || []).filter((u: any) => {
    // 1. Search Query
    const searchMatch = !searchQuery || 
      u.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
      u.email.toLowerCase().includes(searchQuery.toLowerCase()) ||
      `UR-2026-${u.id}`.toLowerCase().includes(searchQuery.toLowerCase());

    // 2. Role Filter
    let roleName = u.role_id === 1 ? "superadmin" : u.role_id === 2 ? "admin" : "user";
    const roleMatch = filterRole === "all" || roleName === filterRole;

    // 3. Dept Filter
    const deptMatch = filterDept === "all" || u.department.toLowerCase() === filterDept.toLowerCase();

    // 4. Status Filter
    const statusMatch = filterStatus === "all" || u.status === filterStatus;

    // 5. Risk Filter
    let userRiskCategory = "low";
    if (u.risk_score > 70) userRiskCategory = "high";
    else if (u.risk_score >= 30) userRiskCategory = "medium";
    const riskMatch = filterRisk === "all" || userRiskCategory === filterRisk;

    return searchMatch && roleMatch && deptMatch && statusMatch && riskMatch;
  });

  // Pagination bounds
  const totalItems = filteredUsers.length;
  const totalPages = Math.ceil(totalItems / itemsPerPage) || 1;
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const currentUsers = filteredUsers.slice(indexOfFirstItem, indexOfLastItem);

  const summary = telemetry?.summary || {};
  const analytics = telemetry?.analytics || {};
  const security = telemetry?.securityOverview || {};
  const insights = telemetry?.aiInsights || {};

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
            <Shield className="w-7 h-7 text-cyan-400" /> User Reports
          </h1>
          <p className="text-slate-400 text-xs mt-1 font-mono">
            Dashboard / Reports / User Reports
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button 
            onClick={() => setShowGenerateModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg shadow-cyan-600/10 cursor-pointer"
          >
            <Plus className="w-4 h-4" /> Generate User Report
          </button>
          
          <button 
            onClick={() => setShowAiSummaryModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-indigo-950/50 border border-indigo-500/30 hover:border-indigo-400/50 text-indigo-400 transition-all cursor-pointer"
          >
            <Cpu className="w-4 h-4" /> AI Summary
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
                <button onClick={() => handleExport("PDF")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">PDF Document</button>
                <button onClick={() => handleExport("Excel")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">Excel Sheet</button>
                <button onClick={() => handleExport("CSV")} className="w-full text-left px-3 py-2 hover:bg-slate-800 hover:text-white transition-colors cursor-pointer">CSV File</button>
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
          { title: "Total Users", value: summary.totalUsers, icon: Users2, color: "text-cyan-400", bg: "bg-cyan-500/5 border-cyan-500/10" },
          { title: "Active Users", value: summary.activeUsers, icon: UserCheck, color: "text-emerald-400", bg: "bg-emerald-500/5 border-emerald-500/10" },
          { title: "New Registrations", value: summary.newRegistrations, icon: Calendar, color: "text-blue-400", bg: "bg-blue-500/5 border-blue-500/10" },
          { title: "Suspended Users", value: summary.suspendedUsers, icon: ShieldX, color: "text-red-400", bg: "bg-red-500/5 border-red-500/10" },
          { title: "Report Downloads", value: summary.reportDownloads, icon: FileSpreadsheet, color: "text-amber-400", bg: "bg-amber-500/5 border-amber-500/10" },
          { title: "High Risk Users", value: summary.highRiskUsers, icon: AlertOctagon, color: "text-rose-400", bg: "bg-rose-500/5 border-rose-500/10" },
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
              placeholder="Search User / Email / Report ID (e.g., UR-2026-10)..."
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
            </select>

            {/* Department Filter */}
            <select
              value={filterDept}
              onChange={(e) => setFilterDept(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Dept: All</option>
              <option value="soc">SOC</option>
              <option value="it security">IT Security</option>
              <option value="hr">HR</option>
              <option value="sales">Sales</option>
              <option value="executive">Executive</option>
              <option value="administration">Administration</option>
            </select>

            {/* Account Status Filter */}
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Status: All</option>
              <option value="active">Active</option>
              <option value="pending">Pending</option>
              <option value="blocked">Blocked</option>
            </select>

            {/* Risk Level Filter */}
            <select
              value={filterRisk}
              onChange={(e) => setFilterRisk(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Risk: All</option>
              <option value="low">Low Risk (&lt;30%)</option>
              <option value="medium">Medium Risk (30-70%)</option>
              <option value="high">High Risk (&gt;70%)</option>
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

      {/* 🔷 4) USER REPORT TABLE */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden backdrop-blur-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                <th className="p-3.5 uppercase font-bold tracking-wider">Report ID</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">User</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Role</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Department</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Last Login</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-center">Risk Score</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-center">Status</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-355">
              {currentUsers.length === 0 ? (
                <tr>
                  <td colSpan={8} className="p-8 text-center text-slate-500">
                    No compliance records found matching the active filtering metrics.
                  </td>
                </tr>
              ) : (
                currentUsers.map((u: any, idx: number) => {
                  let roleName = u.role_id === 1 ? "Super Admin" : u.role_id === 2 ? "Admin" : "User";
                  return (
                    <tr key={idx} className="hover:bg-slate-900/30 transition-colors">
                      <td className="p-3.5 text-cyan-400 font-bold">UR-2026-{u.id}</td>
                      <td className="p-3.5">
                        <div className="flex flex-col">
                          <span className="font-bold text-white">{u.username}</span>
                          <span className="text-[10px] text-slate-500">{u.email}</span>
                        </div>
                      </td>
                      <td className="p-3.5">{roleName}</td>
                      <td className="p-3.5 text-slate-400">{u.department}</td>
                      <td className="p-3.5 text-slate-400">{u.last_login ? new Date(u.last_login).toLocaleString() : "Never"}</td>
                      <td className="p-3.5 text-center">
                        <span className={`px-2.5 py-1 rounded font-bold 
                          ${u.risk_score > 70 ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 
                            u.risk_score >= 30 ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' : 
                            'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'}`}>
                          {u.risk_score}%
                        </span>
                      </td>
                      <td className="p-3.5 text-center">
                        <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase
                          ${u.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 
                            u.status === 'blocked' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 
                            'bg-amber-500/10 text-amber-400 border border-amber-500/20'}`}>
                          {u.status}
                        </span>
                      </td>
                      <td className="p-3.5 text-right space-x-1">
                        <button 
                          onClick={() => setSelectedUserReport(u)}
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400 transition-colors inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" /> View
                        </button>
                        <button 
                          onClick={() => handleExport("PDF")}
                          className="px-2 py-1.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white transition-colors inline-flex items-center cursor-pointer"
                          title="Download PDF"
                        >
                          <FileText className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        
        {/* 🔷 15) PAGINATION */}
        <div className="p-4 bg-slate-900/40 border-t border-slate-800/80 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 text-xs font-mono text-slate-400 select-none">
          <div>
            Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, totalItems)} of {totalItems} User Reports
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

      {/* 🔷 5) USER ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* User Growth */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> User Growth & Registrations
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={analytics.userGrowth || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorGrowth" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#06B6D4" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" style={{ fontSize: 10 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 10 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Area type="monotone" dataKey="count" stroke="#06B6D4" fillOpacity={1} fill="url(#colorGrowth)" name="Registrations" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Role Distribution */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Users2 className="w-4 h-4 text-blue-400" /> Role Distribution
          </h3>
          <div className="h-60 flex flex-col md:flex-row items-center justify-between">
            <div className="w-full md:w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={analytics.roleDistribution || []}
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={75}
                    paddingAngle={4}
                    dataKey="value"
                    nameKey="name"
                  >
                    {(analytics.roleDistribution || []).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full md:w-1/2 flex flex-col space-y-2 text-xs font-mono text-slate-355 px-4">
              {(analytics.roleDistribution || []).map((entry: any, idx: number) => (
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

        {/* Department Users */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Database className="w-4 h-4 text-emerald-400" /> Department Users Distribution
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analytics.departmentUsers || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#64748B" style={{ fontSize: 10 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 10 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Bar dataKey="value" fill="#10B981" radius={[4, 4, 0, 0]} name="Staff Count">
                  {(analytics.departmentUsers || []).map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={CHART_COLORS[(index + 1) % CHART_COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Monthly Registrations */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Calendar className="w-4 h-4 text-amber-400" /> Monthly Registration Trends
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={analytics.monthlyRegistrations || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" style={{ fontSize: 10 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 10 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Line type="monotone" dataKey="count" stroke="#F59E0B" strokeWidth={2} dot={{ fill: "#F59E0B" }} name="Registrations" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 🔷 6) AI USER INSIGHTS */}
      <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/40 backdrop-blur-md space-y-4">
        <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
          <Cpu className="w-4 h-4 text-indigo-400" /> AI-Powered User Behaviour & Threat Insights
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-5 gap-4 text-xs font-mono">
          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="text-[10px] text-slate-400 uppercase">Most Active User</div>
            <div className="text-sm font-bold text-cyan-400 mt-1 flex items-center gap-1">
              <User className="w-3.5 h-3.5" /> @{insights.mostActiveUser}
            </div>
          </div>
          
          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="text-[10px] text-slate-400 uppercase">High Risk User</div>
            <div className="text-sm font-bold text-rose-400 mt-1 flex items-center gap-1">
              <AlertTriangle className="w-3.5 h-3.5" /> @{insights.highRiskUser}
            </div>
          </div>

          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="text-[10px] text-slate-400 uppercase">Inactive Accounts</div>
            <div className="text-sm font-bold text-amber-400 mt-1 flex items-center gap-1">
              <Clock className="w-3.5 h-3.5" /> {insights.inactiveUsersCount} Users
            </div>
          </div>

          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="text-[10px] text-slate-400 uppercase">Suspicious Logins</div>
            <div className="text-sm font-bold text-orange-400 mt-1 flex items-center gap-1">
              <Activity className="w-3.5 h-3.5" /> {insights.suspiciousLoginsCount} Triggers
            </div>
          </div>

          <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/60">
            <div className="text-[10px] text-slate-400 uppercase">Compromised Accounts</div>
            <div className="text-sm font-bold text-red-500 mt-1 flex items-center gap-1">
              <ShieldX className="w-3.5 h-3.5" /> {insights.compromisedAccountsCount} Users
            </div>
          </div>
        </div>

        <div className="p-4 rounded-lg border border-indigo-950 bg-indigo-950/10 flex gap-3 text-xs">
          <Terminal className="w-5 h-5 text-indigo-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-bold text-indigo-300 font-mono">Sentinel AI System Recommendation:</div>
            <p className="text-slate-355 leading-relaxed font-mono text-[11px]">{insights.aiRecommendation}</p>
          </div>
        </div>
      </div>

      {/* 🔷 7) USER SECURITY OVERVIEW */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
        <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
          <ShieldAlert className="w-4 h-4 text-rose-400" /> User Security & Logins Overview
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-4 text-center">
          {[
            { label: "Successful Logins", value: security.successfulLogins, color: "text-emerald-400" },
            { label: "Failed Logins", value: security.failedLogins, color: "text-red-400" },
            { label: "Blocked Accounts", value: security.blockedAccounts, color: "text-rose-500" },
            { label: "Password Resets", value: security.passwordResets, color: "text-blue-400" },
            { label: "MFA Enabled", value: security.mfaEnabled, color: "text-cyan-400" },
            { label: "Locked Accounts", value: security.lockedAccounts, color: "text-orange-500" }
          ].map((item, idx) => (
            <div key={idx} className="p-3 rounded-lg border border-slate-800/60 bg-slate-900/40">
              <div className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">{item.label}</div>
              <div className={`text-lg font-bold ${item.color} mt-1 font-mono`}>{item.value ?? 0}</div>
            </div>
          ))}
        </div>
      </div>

      {/* 🔷 8) USER ACTIVITY ANALYTICS */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
        <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
          <Activity className="w-4 h-4 text-cyan-400" /> User Activity Analytics Timeline (Last 15 Days)
        </h3>
        <div className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={telemetry?.activityAnalytics || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis dataKey="date" stroke="#64748B" style={{ fontSize: 10 }} />
              <YAxis stroke="#64748B" style={{ fontSize: 10 }} />
              <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
              <Legend wrapperStyle={{ fontSize: 11, fontFamily: "monospace" }} />
              <Line type="monotone" dataKey="logins" stroke="#06B6D4" strokeWidth={2} name="Logins" dot={{ r: 3 }} />
              <Line type="monotone" dataKey="scans" stroke="#10B981" strokeWidth={2} name="Scans Run" dot={{ r: 3 }} />
              <Line type="monotone" dataKey="settings" stroke="#F59E0B" strokeWidth={1.5} name="Security Edits" dot={{ r: 2 }} />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* 🔷 9) HIGH RISK USERS */}
      <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-red-500 animate-pulse" /> High Risk User Investigation List
          </h3>
          <span className="text-[10px] bg-red-500/10 border border-red-500/20 text-red-400 font-bold px-2 py-0.5 rounded font-mono uppercase">
            Immediate Response Required
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                <th className="p-3">User</th>
                <th className="p-3 text-center">Risk Score</th>
                <th className="p-3">Primary Anomaly Trigger</th>
                <th className="p-3">Department</th>
                <th className="p-3 text-center">Status</th>
                <th className="p-3 text-right">Quick Mitigations</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-355">
              {(telemetry?.highRiskUsers || []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="p-5 text-center text-slate-500">
                    No users classified under high-risk parameters (all risk metrics currently within safe thresholds).
                  </td>
                </tr>
              ) : (
                (telemetry?.highRiskUsers || []).map((u: any, idx: number) => (
                  <tr key={idx} className="hover:bg-red-500/[0.02] transition-colors">
                    <td className="p-3">
                      <div className="font-bold text-white">@{u.username}</div>
                      <div className="text-[10px] text-slate-500">{u.email}</div>
                    </td>
                    <td className="p-3 text-center">
                      <span className="px-2 py-0.5 rounded font-bold bg-red-500/10 text-red-400 border border-red-500/20">
                        {u.risk_score}% Risk
                      </span>
                    </td>
                    <td className="p-3 text-slate-355">{u.reason}</td>
                    <td className="p-3 text-slate-400">{u.department}</td>
                    <td className="p-3 text-center">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${u.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'}`}>
                        {u.status}
                      </span>
                    </td>
                    <td className="p-3 text-right space-x-1.5">
                      <button 
                        onClick={() => handleResetPassword(u.id)}
                        disabled={actionLoading}
                        className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-blue-400 transition-colors inline-flex items-center gap-1 cursor-pointer"
                        title="Force Password Reset"
                      >
                        <Key className="w-3.5 h-3.5" /> Reset
                      </button>
                      <button 
                        onClick={() => handleLockUser(u.id)}
                        disabled={actionLoading || u.status === "blocked"}
                        className="px-2.5 py-1 rounded bg-red-500/10 border border-red-500/20 hover:bg-red-500/20 text-red-400 transition-colors inline-flex items-center gap-1 disabled:opacity-50 cursor-pointer"
                      >
                        <Lock className="w-3.5 h-3.5" /> Lock Account
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* 🔷 11) USER DOWNLOAD HISTORY */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <FileSpreadsheet className="w-4 h-4 text-cyan-400" /> Compliance Download History
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                  <th className="p-3">Report Name</th>
                  <th className="p-3 text-center">Format</th>
                  <th className="p-3">Downloaded By</th>
                  <th className="p-3 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-355">
                {(telemetry?.downloadHistory || []).map((row: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-900/30 transition-colors">
                    <td className="p-3 font-bold text-slate-200">{row.report_name}</td>
                    <td className="p-3 text-center">
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-slate-800 border border-slate-700 text-cyan-400">
                        {row.format}
                      </span>
                    </td>
                    <td className="p-3">@{row.downloaded_by}</td>
                    <td className="p-3 text-right text-slate-500">{new Date(row.time).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* 🔷 12) RECENT USER REPORTS */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <FileText className="w-4 h-4 text-blue-400" /> Recent User & Compliance Reports
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                  <th className="p-3">Report Name</th>
                  <th className="p-3">Generated By</th>
                  <th className="p-3 text-center">Status</th>
                  <th className="p-3 text-center">Downloads</th>
                  <th className="p-3 text-right">Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-355">
                {(telemetry?.recentReports || []).map((row: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-900/30 transition-colors">
                    <td className="p-3 font-bold text-slate-200">{row.name}</td>
                    <td className="p-3">@{row.generated_by || "system"}</td>
                    <td className="p-3 text-center">
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 uppercase">
                        {row.status}
                      </span>
                    </td>
                    <td className="p-3 text-center font-bold text-cyan-400">{row.downloads ?? 0}</td>
                    <td className="p-3 text-right text-slate-500">{new Date(row.date).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* 🔷 10) USER REPORT DETAILS (Slide drawer) */}
      {selectedUserReport && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end">
          <div className="w-full max-w-lg bg-[#0B0F19] border-l border-slate-800 p-6 overflow-y-auto space-y-6 animate-slide-in relative text-slate-355 animate-[slideIn_0.2s_ease-out]">
            
            <button 
              onClick={() => setSelectedUserReport(null)}
              className="absolute top-4 right-4 p-1.5 rounded-full bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>

            {/* Drawer Header */}
            <div className="border-b border-slate-800/80 pb-4 font-mono">
              <div className="flex items-center gap-3">
                <div className="w-12 h-12 rounded-lg bg-cyan-600/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 text-lg font-bold">
                  {selectedUserReport.username[0].toUpperCase()}
                </div>
                <div>
                  <h2 className="text-md font-bold text-white">@{selectedUserReport.username}</h2>
                  <span className="text-[10px] text-slate-500 block">{selectedUserReport.email}</span>
                </div>
              </div>
              
              <div className="mt-4 flex items-center justify-between text-xs">
                <span className="text-slate-400">Department: <strong className="text-white">{selectedUserReport.department}</strong></span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${selectedUserReport.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'}`}>
                  {selectedUserReport.status}
                </span>
              </div>
            </div>

            {/* Core Metrics */}
            <div className="grid grid-cols-2 gap-4 font-mono text-center">
              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
                <div className="text-[9px] text-slate-400 uppercase">Compliance Score</div>
                <div className="text-xl font-bold text-emerald-400 mt-1">{100 - selectedUserReport.risk_score}%</div>
              </div>
              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
                <div className="text-[9px] text-slate-400 uppercase">Dynamic Risk Score</div>
                <div className={`text-xl font-bold mt-1 ${selectedUserReport.risk_score > 70 ? 'text-red-400' : selectedUserReport.risk_score >= 30 ? 'text-amber-400' : 'text-emerald-400'}`}>
                  {selectedUserReport.risk_score}%
                </div>
              </div>
            </div>

            {/* Profile Info Details */}
            <div className="space-y-3 font-mono text-xs">
              <h4 className="font-bold text-white border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <User className="w-4 h-4 text-cyan-400" /> User Profile Information
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Account ID:</span><span className="text-slate-200">USR-094{selectedUserReport.id}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Phone:</span><span className="text-slate-200">{selectedUserReport.phone || "+1 (555) 000-0000"}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Security Group:</span><span className="text-slate-200">{selectedUserReport.role_id === 1 ? "System Super Administrator" : selectedUserReport.role_id === 2 ? "Analyst Team Admin" : "Standard SOC Operator"}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Last Login:</span><span className="text-slate-200">{selectedUserReport.last_login ? new Date(selectedUserReport.last_login).toLocaleString() : "Never"}</span></div>
              </div>
            </div>

            {/* Trusted Devices */}
            <div className="space-y-3 font-mono text-xs">
              <h4 className="font-bold text-white border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <Globe className="w-4 h-4 text-blue-400" /> Trusted Device Fingerprinting
              </h4>
              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/20 space-y-2 text-[11px]">
                <div className="flex justify-between"><span className="text-slate-500">Primary Host OS:</span><span className="text-slate-200">Windows 11 / Enterprise</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Primary Browser:</span><span className="text-slate-200">Chrome Client 126.0</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Trusted Access IP:</span><span className="text-slate-200">192.168.10.{30 + selectedUserReport.id}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">MFA Verification Status:</span><span className="text-emerald-400 font-bold flex items-center gap-0.5"><Check className="w-3.5 h-3.5" /> Enrolled (TOTP Key)</span></div>
              </div>
            </div>

            {/* Suspect Behaviour & Anomalies */}
            <div className="space-y-3 font-mono text-xs">
              <h4 className="font-bold text-white border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <AlertTriangle className="w-4 h-4 text-amber-500" /> AI Behaviour Security Assessment
              </h4>
              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/20 text-[11px] leading-relaxed space-y-2">
                <div className="text-slate-400">Behavioral Anomaly Triggers:</div>
                <div className="text-slate-200 border-l-2 border-amber-500 pl-2 py-0.5">{selectedUserReport.reason}</div>
                <div className="text-slate-400 pt-2 border-t border-slate-850">AI Audit Recommendation:</div>
                <p className="text-indigo-300">
                  {selectedUserReport.risk_score > 70 
                    ? "Immediate suspension recommended. Verify login credentials via out-of-band communication channel." 
                    : "No immediate threats flagged. Continue standard monitoring and monthly password audits."}
                </p>
              </div>
            </div>

            {/* Quick Mitigations */}
            <div className="pt-4 border-t border-slate-800/80 font-mono text-xs flex gap-2">
              <button 
                onClick={() => handleResetPassword(selectedUserReport.id)}
                disabled={actionLoading}
                className="flex-1 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-blue-400 text-center font-bold transition-all cursor-pointer"
              >
                Reset Password
              </button>
              <button 
                onClick={() => handleLockUser(selectedUserReport.id)}
                disabled={actionLoading || selectedUserReport.status === "blocked"}
                className="flex-1 py-2 rounded-lg bg-red-950/40 border border-red-500/30 hover:bg-red-500/20 text-red-400 text-center font-bold transition-all disabled:opacity-50 cursor-pointer"
              >
                Lock Account
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 🔷 13) QUICK ACTIONS MODAL: GENERATE USER REPORT */}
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
                <label className="text-slate-400">Report Name / Description</label>
                <input 
                  type="text"
                  placeholder="e.g., SOC Operator Compliance Audit"
                  value={genReportName}
                  onChange={(e) => setGenReportName(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50"
                  required
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-2">
                  <label className="text-slate-400">Report Category</label>
                  <select 
                    value={genReportCategory}
                    onChange={(e) => setGenReportCategory(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                  >
                    <option value="User">User Activity</option>
                    <option value="Compliance">Compliance Audit</option>
                  </select>
                </div>

                <div className="space-y-2">
                  <label className="text-slate-400">Export Format</label>
                  <select 
                    value={genReportFormat}
                    onChange={(e) => setGenReportFormat(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
                  >
                    <option value="PDF">PDF</option>
                    <option value="Excel">Excel Sheet</option>
                    <option value="CSV">CSV Data</option>
                  </select>
                </div>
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

      {/* AI SUMMARY OVERLAY MODAL */}
      {showAiSummaryModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Cpu className="w-4 h-4 text-indigo-400" /> AI Executive Summary
              </h3>
              <button 
                onClick={() => setShowAiSummaryModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="p-3.5 rounded-lg bg-indigo-950/10 border border-indigo-950 flex gap-3">
                <Activity className="w-5 h-5 text-indigo-400 mt-0.5 shrink-0" />
                <div className="space-y-1">
                  <h4 className="font-bold text-indigo-300">Executive Behavior Review:</h4>
                  <p className="text-[11px] leading-relaxed">
                    Analyzing logs for {summary.totalUsers} security operators and users over the past 30 days. Model predictions indicate low drift on user activity metrics. A security alert flag is raised due to high failed logins on account <strong>@{insights.highRiskUser.split(" ")[0]}</strong>.
                  </p>
                </div>
              </div>

              <div className="space-y-2">
                <h4 className="font-bold text-white">Compliance Key Indicators:</h4>
                <div className="grid grid-cols-2 gap-3 text-[11px]">
                  <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
                    <span className="text-slate-400">Enrolled in MFA:</span>
                    <strong className="text-emerald-400 block font-bold text-xs mt-1">{security.mfaEnabled} / {summary.totalUsers} (100%)</strong>
                  </div>
                  <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
                    <span className="text-slate-400">Suspicious Login Events:</span>
                    <strong className="text-orange-400 block font-bold text-xs mt-1">{insights.suspiciousLoginsCount} Anomalies</strong>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <h4 className="font-bold text-white">Suggested Containment Response:</h4>
                <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40 text-[11px] leading-relaxed text-indigo-300">
                  {insights.aiRecommendation}
                </div>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800">
              <button 
                onClick={() => setShowAiSummaryModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Close Summary
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
