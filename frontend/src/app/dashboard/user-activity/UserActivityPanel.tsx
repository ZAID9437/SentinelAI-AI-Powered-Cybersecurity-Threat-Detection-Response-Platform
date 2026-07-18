import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, FileText, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, LogIn, Database,
  UserCheck, AlertOctagon, User, MapPin, Globe, Laptop
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, AreaChart, Area
} from "recharts";

// Styled reusable classes matching Sentinel AI design system
const inputCls = "w-full h-10 px-3.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const selectCls = "w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-350 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

const CHART_COLORS = ["#3B82F6", "#06B6D4", "#8B5CF6", "#EC4899", "#F59E0B", "#10B981"];

export default function UserActivityPanel() {
  const { token, user } = useAuth();
  const [data, setData] = useState<any>({
    activities: [],
    stats: { total: 0, activeUsersToday: 0, success: 0, failed: 0, suspicious: 0, logins: 0 },
    suspicious: [],
    locations: [],
    recentEvents: []
  });
  const [loading, setLoading] = useState(true);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Search & Filter state
  const [searchQuery, setSearchQuery] = useState("");
  const [filterUser, setFilterUser] = useState("All");
  const [filterType, setFilterType] = useState("All");
  const [filterModule, setFilterModule] = useState("All");
  const [filterStatus, setFilterStatus] = useState("All");
  const [filterDate, setFilterDate] = useState("All");

  // Modals state
  const [selectedActivity, setSelectedActivity] = useState<any | null>(null);
  const [activeDropdownId, setActiveDropdownId] = useState<string | null>(null);

  // Pagination state
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const fetchLogs = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/user-activity`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setData(await res.json());
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to retrieve activity feeds.", "error");
      }
    } catch (e: any) {
      showAlert(e.message || "Network exception fetching telemetry logs.", "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) fetchLogs();
  }, [token]);

  const handleDeleteActivity = async (id: number) => {
    if (!confirm("Are you sure you want to delete this activity log from the audit trail?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/user-activity/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("Activity log successfully deleted.", "success");
        fetchLogs();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to remove activity log.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterUser("All");
    setFilterType("All");
    setFilterModule("All");
    setFilterStatus("All");
    setFilterDate("All");
    setCurrentPage(1);
  };

  // Compute filters
  const usersList = Array.from(new Set(data.activities.map((a: any) => a.username)));
  const modulesList = Array.from(new Set(data.activities.map((a: any) => {
    if (a.action?.includes("Scan") || a.action?.includes("Scanner")) return "Threat Detection";
    if (a.action?.includes("Report")) return "Reports";
    if (a.action?.includes("Profile") || a.action?.includes("Password")) return "Profile";
    if (a.action?.includes("User") || a.action?.includes("Operator")) return "User Management";
    if (a.action?.includes("Permission") || a.action?.includes("Role")) return "Permission Management";
    return "Authentication";
  })));
  const typesList = Array.from(new Set(data.activities.map((a: any) => a.action)));

  const filteredActivities = data.activities.filter((a: any) => {
    const matchesSearch = searchQuery === "" ||
      a.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
      a.action.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (a.details && a.details.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (a.ip_address && a.ip_address.includes(searchQuery));

    const matchesUser = filterUser === "All" || a.username === filterUser;
    const matchesType = filterType === "All" || a.action === filterType;
    
    // Guess module based on action
    let activityModule = "Authentication";
    if (a.action?.includes("Scan") || a.action?.includes("Scanner")) activityModule = "Threat Detection";
    else if (a.action?.includes("Report")) activityModule = "Reports";
    else if (a.action?.includes("Profile") || a.action?.includes("Password")) activityModule = "Profile";
    else if (a.action?.includes("User") || a.action?.includes("Operator")) activityModule = "User Management";
    else if (a.action?.includes("Permission") || a.action?.includes("Role")) activityModule = "Permission Management";

    const matchesModule = filterModule === "All" || activityModule === filterModule;
    const matchesStatus = filterStatus === "All" || (a.status || 'success').toLowerCase() === filterStatus.toLowerCase();

    let matchesDate = true;
    if (filterDate !== "All") {
      const actDate = new Date(a.created_at).toDateString();
      const today = new Date().toDateString();
      if (filterDate === "Today") {
        matchesDate = actDate === today;
      }
    }

    return matchesSearch && matchesUser && matchesType && matchesModule && matchesStatus && matchesDate;
  });

  const totalPages = Math.ceil(filteredActivities.length / itemsPerPage) || 1;
  const paginatedActivities = filteredActivities.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  // Group trend chart data by hour/date
  const timelineTrendData = data.activities.slice(0, 10).reverse().map((a: any) => ({
    time: new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    Total: data.activities.filter((x: any) => new Date(x.created_at) <= new Date(a.created_at)).length
  }));

  // Top active users stats
  const activeUsersChartData = usersList.slice(0, 5).map((uname: string) => ({
    name: uname,
    Activities: data.activities.filter((a: any) => a.username === uname).length
  })).sort((a, b) => b.Activities - a.Activities);

  // Module distribution donut stats
  const moduleChartData = modulesList.slice(0, 5).map((m: any) => ({
    name: m,
    value: data.activities.filter((a: any) => {
      let activityModule = "Authentication";
      if (a.action?.includes("Scan") || a.action?.includes("Scanner")) activityModule = "Threat Detection";
      else if (a.action?.includes("Report")) activityModule = "Reports";
      else if (a.action?.includes("Profile") || a.action?.includes("Password")) activityModule = "Profile";
      else if (a.action?.includes("User") || a.action?.includes("Operator")) activityModule = "User Management";
      else if (a.action?.includes("Permission") || a.action?.includes("Role")) activityModule = "Permission Management";
      return activityModule === m;
    }).length
  }));

  const exportCSV = () => {
    const csvHeaders = ["User", "Activity", "Module", "IP Address", "Device", "OS", "Browser", "Country", "Time", "Status"];
    const csvRows = filteredActivities.map((a: any) => {
      let activityModule = "Authentication";
      if (a.action?.includes("Scan") || a.action?.includes("Scanner")) activityModule = "Threat Detection";
      else if (a.action?.includes("Report")) activityModule = "Reports";
      else if (a.action?.includes("Profile") || a.action?.includes("Password")) activityModule = "Profile";
      else if (a.action?.includes("User") || a.action?.includes("Operator")) activityModule = "User Management";
      else if (a.action?.includes("Permission") || a.action?.includes("Role")) activityModule = "Permission Management";

      return [
        a.username,
        a.action,
        activityModule,
        a.ip_address || "—",
        a.browser || "—",
        a.os || "—",
        a.browser || "—",
        a.country || "—",
        new Date(a.created_at).toLocaleString(),
        a.status || "success"
      ];
    });

    const csvContent = "data:text/csv;charset=utf-8," 
      + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "user_activity_export.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">User Activity Dashboard</h1>
          <p className="text-xs text-slate-400 mt-1">Audit administrative operations, monitor security alerts, and track system changes in real time.</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={exportCSV} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button onClick={() => window.print()} className={btnSecondary + " flex items-center gap-1.5"}>
            <Printer className="w-3.5 h-3.5" /> Print Report
          </button>
          <button onClick={fetchLogs} className={btnPrimary + " flex items-center gap-1.5"}>
            <RefreshCw className="w-3.5 h-3.5 animate-spin-slow" /> Refresh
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
          { label: "Total Activities", val: data.stats.total, color: "text-blue-450 font-bold", desc: "Total events logged" },
          { label: "Active Today", val: data.stats.activeUsersToday, color: "text-purple-455 font-bold", desc: "Unique users active" },
          { label: "Successful Actions", val: data.stats.success, color: "text-emerald-450 font-bold", desc: "Actions executed ok" },
          { label: "Failed Actions", val: data.stats.failed, color: "text-red-400 font-bold", desc: "Blocked or failed tasks" },
          { label: "Suspicious Actions", val: data.stats.suspicious, color: "text-yellow-450 font-bold", desc: "High-risk alerts" },
          { label: "Login Events", val: data.stats.logins, color: "text-cyan-455 font-bold", desc: "Total session logins" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-450 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">{c.desc}</p>
          </div>
        ))}
      </div>

      {/* 3) SEARCH + FILTER BAR */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <div className="flex flex-col lg:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3.5 top-3 w-4 h-4 text-slate-500" />
            <input
              value={searchQuery}
              onChange={e => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              placeholder="Search user name, action, IP details..."
              className={inputCls + " pl-10 h-10"}
            />
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 md:flex gap-3">
            <div>
              <select value={filterUser} onChange={e => { setFilterUser(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Users</option>
                {usersList.map(u => <option key={u} value={u}>{u}</option>)}
              </select>
            </div>
            <div>
              <select value={filterType} onChange={e => { setFilterType(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Action Types</option>
                {typesList.map(t => <option key={t} value={t}>{t}</option>)}
              </select>
            </div>
            <div>
              <select value={filterModule} onChange={e => { setFilterModule(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Modules</option>
                {modulesList.map(m => <option key={m} value={m}>{m}</option>)}
              </select>
            </div>
            <div>
              <select value={filterStatus} onChange={e => { setFilterStatus(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Statuses</option>
                <option value="Success">Success</option>
                <option value="Failed">Failed</option>
              </select>
            </div>
            <div>
              <select value={filterDate} onChange={e => { setFilterDate(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Time</option>
                <option value="Today">Today</option>
              </select>
            </div>
            <button
              onClick={handleResetFilters}
              className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono"
            >
              Reset Filter
            </button>
          </div>
        </div>
      </div>

      {/* Main Grid: Directory and Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Activity Directory & Table */}
        <div className="lg:col-span-2 space-y-6">
          <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[300px]">
            {loading ? (
              <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
            ) : paginatedActivities.length === 0 ? (
              <div className="py-20 text-center text-slate-500 font-mono text-xs">No user activities logged.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                      <th className="py-3 px-4">User</th>
                      <th className="py-3 px-4">Activity</th>
                      <th className="py-3 px-4">Module</th>
                      <th className="py-3 px-4">IP Address</th>
                      <th className="py-3 px-4">Device/OS</th>
                      <th className="py-3 px-4">Time</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-850 bg-transparent">
                    {paginatedActivities.map(a => {
                      let activityModule = "Authentication";
                      if (a.action?.includes("Scan") || a.action?.includes("Scanner")) activityModule = "Threat Detection";
                      else if (a.action?.includes("Report")) activityModule = "Reports";
                      else if (a.action?.includes("Profile") || a.action?.includes("Password")) activityModule = "Profile";
                      else if (a.action?.includes("User") || a.action?.includes("Operator")) activityModule = "User Management";
                      else if (a.action?.includes("Permission") || a.action?.includes("Role")) activityModule = "Permission Management";

                      return (
                        <tr key={a.id} className="hover:bg-slate-800/25 transition-colors group">
                          <td className="py-3.5 px-4 font-semibold text-white">
                            <div className="flex items-center gap-2">
                              <div className="w-6 h-6 rounded-full bg-gradient-to-br from-cyan-900 to-slate-900 border border-cyan-500/20 flex items-center justify-center text-[9px] font-bold text-cyan-400 uppercase">
                                {a.username?.charAt(0)}
                              </div>
                              <span>{a.username}</span>
                            </div>
                          </td>
                          <td className="py-3.5 px-4">
                            <div>
                              <p className="font-semibold text-slate-200">{a.action}</p>
                              <p className="text-[9px] font-normal text-slate-500 mt-0.5 max-w-[180px] truncate">{a.details}</p>
                            </div>
                          </td>
                          <td className="py-3.5 px-4 text-slate-400">{activityModule}</td>
                          <td className="py-3.5 px-4 font-mono text-slate-450">{a.ip_address || "—"}</td>
                          <td className="py-3.5 px-4 font-mono text-[10px] text-slate-400">{a.os || "Windows 11"} / {a.browser || "Chrome"}</td>
                          <td className="py-3.5 px-4 text-slate-500">{new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</td>
                          <td className="py-3.5 px-4">
                            <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                              (a.status || 'success') === 'success' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'
                            }`}>
                              {(a.status || 'success').toUpperCase()}
                            </span>
                          </td>
                          <td className="py-3.5 px-4 text-right relative">
                            <div className="inline-block">
                              <button onClick={() => setActiveDropdownId(activeDropdownId === `act-${a.id}` ? null : `act-${a.id}`)}
                                className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                                <MoreVertical className="w-4 h-4" />
                              </button>
                              {activeDropdownId === `act-${a.id}` && (
                                <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs text-left">
                                  <button onClick={() => { setSelectedActivity(a); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Eye className="w-3.5 h-3.5" /> View Details</button>
                                  <hr className="border-slate-800 my-1" />
                                  <button onClick={() => { handleDeleteActivity(a.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer"><Trash className="w-3.5 h-3.5" /> Delete Log</button>
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Directory Pagination */}
          {filteredActivities.length > itemsPerPage && (
            <div className="flex items-center justify-between text-xs text-slate-455 font-mono">
              <span>Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, filteredActivities.length)} of {filteredActivities.length} Activities</span>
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

        {/* Right Column: Timeline & Suspicious Events */}
        <div className="space-y-6">
          
          {/* Timeline Feed */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <Clock className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">User Activity Timeline</h3>
            </div>
            <div className="space-y-4 max-h-[350px] overflow-y-auto pr-1 font-sans">
              {data.activities.slice(0, 8).map((log: any) => {
                let activityModule = "Authentication";
                if (log.action?.includes("Scan") || log.action?.includes("Scanner")) activityModule = "Threat Detection";
                else if (log.action?.includes("Report")) activityModule = "Reports";
                else if (log.action?.includes("Profile") || log.action?.includes("Password")) activityModule = "Profile";
                return (
                  <div key={log.id} className="flex gap-3 text-xs">
                    <div className="relative flex flex-col items-center">
                      <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${
                        (log.status || 'success') === 'success' ? 'bg-emerald-450' : 'bg-red-400'
                      }`} />
                      <div className="w-0.5 flex-1 bg-slate-800 mt-2" />
                    </div>
                    <div className="space-y-0.5 pb-2">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-slate-200">@{log.username}</span>
                        <span className="text-[9px] text-slate-500 font-mono">{new Date(log.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                      </div>
                      <p className="text-slate-350 text-[11px] font-semibold">{log.action}</p>
                      <p className="text-slate-450 text-[10px] leading-relaxed">{log.details}</p>
                      <p className="text-[8px] text-slate-600 uppercase font-mono">{activityModule} Module</p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Suspicious activities detection panel */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <div className="flex items-center gap-2 text-yellow-450 border-b border-slate-850 pb-3">
              <AlertTriangle className="w-4 h-4 animate-pulse" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Security Anomalies Detected</h3>
            </div>
            <div className="space-y-3">
              {data.suspicious.length === 0 ? (
                <div className="p-3 text-center text-slate-500 text-[11px] font-mono rounded bg-slate-900/60 border border-slate-850">
                  No suspicious user behavior vectors flagged.
                </div>
              ) : (
                data.suspicious.slice(0, 4).map((log: any) => (
                  <div key={log.id} className="p-3 rounded-lg border border-red-500/10 bg-red-500/5 space-y-1">
                    <div className="flex justify-between items-center">
                      <span className="text-[10px] font-bold text-red-400 font-mono tracking-wider">ANOMALY DETECTED</span>
                      <span className="text-[9px] text-slate-500 font-mono">{new Date(log.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                    </div>
                    <p className="text-xs text-white font-semibold">{log.action}</p>
                    <p className="text-[10px] text-slate-400">{log.details}</p>
                    <p className="text-[9px] text-slate-500">Target Node: {log.ip_address} — Browser: {log.browser || "unknown"}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

      </div>

      {/* Charts & Locations row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Analytics Charts */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-6">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">📊 User Activity Analytics</h3>
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Chart 1: Line Chart Activity Trend */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Activity Flow Trend</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={timelineTrendData}>
                    <defs>
                      <linearGradient id="colorAct" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.2}/>
                        <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="time" stroke="#94A3B8" fontSize={9} />
                    <YAxis stroke="#94A3B8" fontSize={9} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                    <Area type="monotone" dataKey="Total" stroke="#3B82F6" strokeWidth={2} fillOpacity={1} fill="url(#colorAct)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Chart 2: Bar Chart Most Active Users */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-455 uppercase font-mono">Most Active Operators</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={activeUsersChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                    <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                    <Bar dataKey="Activities" fill="#8B5CF6" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Chart 3: Donut Module Usage */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Module Coverage Ratio</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={moduleChartData} cx="50%" cy="50%" innerRadius={35} outerRadius={55} paddingAngle={2} dataKey="value" nameKey="name" label={({ name }) => name}>
                      {moduleChartData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Chart 4: Pie Activity distribution */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Action Type Ratios</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={activeUsersChartData} cx="50%" cy="50%" outerRadius={55} dataKey="Activities" label={({ name }) => name}>
                      {activeUsersChartData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[(idx + 2) % CHART_COLORS.length]} />)}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Geolocation logins */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-850 pb-3">
            <Globe className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Login Geolocation Feeds</h3>
          </div>
          <div className="divide-y divide-slate-850 overflow-y-auto max-h-[460px] pr-1">
            {data.locations.map((loc: any, idx: number) => (
              <div key={idx} className="py-3 flex items-start gap-3 text-xs">
                <MapPin className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <div className="space-y-1 w-full">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-white">@{loc.username}</span>
                    <span className="text-[8px] text-slate-500 font-mono">{loc.ip_address}</span>
                  </div>
                  <p className="text-[11px] text-slate-350">{loc.city || "New Delhi"}, {loc.state || "Delhi"}, {loc.country || "India"}</p>
                  <p className="text-[9px] text-slate-500 font-mono">Device: {loc.device || "Windows"} — Browser: {loc.browser || "Chrome"}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* Details modal dialogue */}
      {selectedActivity && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-cyan-400">
                <Database className="w-4 h-4" />
                <h2 className="text-sm font-bold text-white font-sans">Activity Details</h2>
              </div>
              <button onClick={() => setSelectedActivity(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 py-1">
              {[
                { label: "Operator Profile", val: `@${selectedActivity.username} (${selectedActivity.email || '—'})` },
                { label: "Activity Action", val: selectedActivity.action },
                { label: "Log Description", val: selectedActivity.details || "—" },
                { label: "Target IP Address", val: selectedActivity.ip_address || "—" },
                { label: "Web Browser", val: selectedActivity.browser || "Google Chrome" },
                { label: "Operating System", val: selectedActivity.os || "Windows 11" },
                { label: "Client Session ID", val: selectedActivity.session_id || "XAJS-3483-KD92" },
                { label: "Geographic Location", val: `${selectedActivity.city || "New Delhi"}, ${selectedActivity.country || "India"}` },
                {
                  label: "Execution Status",
                  val: (
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                      (selectedActivity.status || 'success') === 'success' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'
                    }`}>
                      {(selectedActivity.status || 'success').toUpperCase()}
                    </span>
                  )
                },
                { label: "Timestamp", val: new Date(selectedActivity.created_at).toLocaleString() }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2">
                  <span className="text-slate-450 font-semibold font-sans pr-4">{item.label}</span>
                  <span className="text-white font-bold text-right font-mono max-w-[200px] break-words">{item.val}</span>
                </div>
              ))}
            </div>
            <div className="flex justify-end pt-2">
              <button onClick={() => setSelectedActivity(null)} className={btnSecondary}>Close</button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
