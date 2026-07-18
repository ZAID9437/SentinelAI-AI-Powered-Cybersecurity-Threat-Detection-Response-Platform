import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, FileText, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, LogIn, Database,
  UserCheck, AlertOctagon, User, MapPin, Globe, Laptop, Ban, PowerOff
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, AreaChart, Area
} from "recharts";

// Styled reusable classes matching Sentinel AI design system
const inputCls = "w-full h-10 px-3.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const selectCls = "w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-355 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

const CHART_COLORS = ["#3B82F6", "#10B981", "#EF4444", "#EC4899", "#F59E0B", "#8B5CF6"];

export default function LoginHistoryPanel() {
  const { token } = useAuth();
  const [data, setData] = useState<any>({
    logins: [],
    stats: { total: 0, success: 0, failed: 0, activeSessions: 0, suspicious: 0, newDevices: 0 },
    suspicious: [],
    activeSessionsList: []
  });
  const [loading, setLoading] = useState(true);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Filters State
  const [searchQuery, setSearchQuery] = useState("");
  const [filterUser, setFilterUser] = useState("All");
  const [filterStatus, setFilterStatus] = useState("All");
  const [filterDevice, setFilterDevice] = useState("All");
  const [filterBrowser, setFilterBrowser] = useState("All");
  const [filterOS, setFilterOS] = useState("All");
  const [filterCountry, setFilterCountry] = useState("All");
  const [filterDate, setFilterDate] = useState("All");

  // Show only active sessions filter flag
  const [showOnlyActive, setShowOnlyActive] = useState(false);

  // Modals state
  const [selectedLogin, setSelectedLogin] = useState<any | null>(null);
  const [activeDropdownId, setActiveDropdownId] = useState<string | null>(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 10;

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const fetchHistory = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/login-history`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setData(await res.json());
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to load logins log history.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) fetchHistory();
  }, [token]);

  const handleForceLogout = async (id: number) => {
    if (!confirm("Are you sure you want to terminate this user's active session?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/login-history/force-logout`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ id })
      });
      if (res.ok) {
        showAlert("Active session successfully terminated.", "success");
        fetchHistory();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to terminate session.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleBlockUser = async (userId: number) => {
    if (!confirm("Are you sure you want to completely block this user's account?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/login-history/block-user`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ user_id: userId })
      });
      if (res.ok) {
        showAlert("User account has been blocked.", "success");
        fetchHistory();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to block user account.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleDeleteRecord = async (id: number) => {
    if (!confirm("Delete this login record from audit database?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/login-history/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("Log record successfully deleted.", "success");
        fetchHistory();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to delete log.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterUser("All");
    setFilterStatus("All");
    setFilterDevice("All");
    setFilterBrowser("All");
    setFilterOS("All");
    setFilterCountry("All");
    setFilterDate("All");
    setShowOnlyActive(false);
    setCurrentPage(1);
  };

  // Get filter lists
  const usersList = Array.from(new Set(data.logins.map((lh: any) => lh.username)));
  const devicesList = Array.from(new Set(data.logins.map((lh: any) => lh.device_type || "Laptop")));
  const browsersList = Array.from(new Set(data.logins.map((lh: any) => lh.browser || "Chrome")));
  const osList = Array.from(new Set(data.logins.map((lh: any) => lh.operating_system || "Windows 11")));
  const countriesList = Array.from(new Set(data.logins.map((lh: any) => lh.country || "India")));

  const filteredLogins = data.logins.filter((lh: any) => {
    const matchesSearch = searchQuery === "" ||
      lh.username.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (lh.email && lh.email.toLowerCase().includes(searchQuery.toLowerCase())) ||
      lh.ip_address.includes(searchQuery);

    const matchesUser = filterUser === "All" || lh.username === filterUser;
    const matchesStatus = filterStatus === "All" || (lh.status || 'success').toLowerCase() === filterStatus.toLowerCase();
    const matchesDevice = filterDevice === "All" || (lh.device_type || 'Laptop') === filterDevice;
    const matchesBrowser = filterBrowser === "All" || (lh.browser || 'Chrome') === filterBrowser;
    const matchesOS = filterOS === "All" || (lh.operating_system || 'Windows 11') === filterOS;
    const matchesCountry = filterCountry === "All" || (lh.country || 'India') === filterCountry;

    let matchesDate = true;
    if (filterDate !== "All") {
      const logDate = new Date(lh.login_time).toDateString();
      const today = new Date().toDateString();
      if (filterDate === "Today") {
        matchesDate = logDate === today;
      }
    }

    const matchesActive = !showOnlyActive || (lh.logout_time === null && lh.status === "success");

    return matchesSearch && matchesUser && matchesStatus && matchesDevice && matchesBrowser && matchesOS && matchesCountry && matchesDate && matchesActive;
  });

  const totalPages = Math.ceil(filteredLogins.length / itemsPerPage) || 1;
  const paginatedLogins = filteredLogins.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  // Exporters
  const exportLogCSV = () => {
    const csvHeaders = ["User", "Email", "Login Time", "Logout Time", "Duration (Min)", "IP Address", "Device", "Browser", "OS", "Country", "Status", "Suspicious"];
    const csvRows = filteredLogins.map((lh: any) => [
      lh.username,
      lh.email || "—",
      new Date(lh.login_time).toLocaleString(),
      lh.logout_time ? new Date(lh.logout_time).toLocaleString() : "Active Session",
      lh.session_duration || "—",
      lh.ip_address,
      lh.device_type || "Laptop",
      lh.browser || "Chrome",
      lh.operating_system || "Windows 11",
      lh.country || "India",
      lh.status || "success",
      lh.is_suspicious ? "Yes" : "No"
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "login_history_export.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Recharts Trends computations
  const trendData = data.logins.slice(0, 10).reverse().map((lh: any) => ({
    time: new Date(lh.login_time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    Logins: data.logins.filter((x: any) => new Date(x.login_time) <= new Date(lh.login_time)).length
  }));

  const ratioData = [
    { name: "Success", value: data.stats.success },
    { name: "Failed", value: data.stats.failed }
  ];

  const deviceDistributionData = devicesList.map((d: string) => ({
    name: d,
    value: data.logins.filter((lh: any) => (lh.device_type || 'Laptop') === d).length
  }));

  const browserAnalyticsData = browsersList.map((b: string) => ({
    name: b,
    value: data.logins.filter((lh: any) => (lh.browser || 'Chrome') === b).length
  }));

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Login History Logs</h1>
          <p className="text-xs text-slate-400 mt-1">Monitor authentication requests, active user sessions, failed credential hits, and connection geolocations.</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => { setShowOnlyActive(!showOnlyActive); setCurrentPage(1); }}
            className={`${showOnlyActive ? 'bg-emerald-600 text-white' : 'bg-slate-850 text-slate-355'} h-9 px-4 rounded-lg border border-slate-800 hover:opacity-90 font-semibold text-xs flex items-center justify-center gap-1.5 transition-all cursor-pointer`}
          >
            <Shield className="w-3.5 h-3.5" /> {showOnlyActive ? "Showing Active" : "Active Sessions Only"}
          </button>
          <button onClick={exportLogCSV} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export Logs
          </button>
          <button onClick={fetchHistory} className={btnPrimary + " flex items-center gap-1.5"}>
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
          { label: "Total Logins", val: data.stats.total, color: "text-blue-450 font-bold" },
          { label: "Successful Logins", val: data.stats.success, color: "text-emerald-450 font-bold" },
          { label: "Failed Logins", val: data.stats.failed, color: "text-red-400 font-bold" },
          { label: "Active Sessions", val: data.stats.activeSessions, color: "text-purple-455 font-bold" },
          { label: "Suspicious Logins", val: data.stats.suspicious, color: "text-yellow-450 font-bold" },
          { label: "New Devices", val: data.stats.newDevices, color: "text-cyan-455 font-bold" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-450 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">Operational Index</p>
          </div>
        ))}
      </div>

      {/* 3) SEARCH & FILTER BAR */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <div className="flex flex-col lg:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3.5 top-3 w-4 h-4 text-slate-500" />
            <input
              value={searchQuery}
              onChange={e => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              placeholder="Search username, email, IP address..."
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
              <select value={filterStatus} onChange={e => { setFilterStatus(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Statuses</option>
                <option value="Success">Success</option>
                <option value="Failed">Failed</option>
              </select>
            </div>
            <div>
              <select value={filterDevice} onChange={e => { setFilterDevice(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Devices</option>
                {devicesList.map(d => <option key={d} value={d}>{d}</option>)}
              </select>
            </div>
            <div>
              <select value={filterBrowser} onChange={e => { setFilterBrowser(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Browsers</option>
                {browsersList.map(b => <option key={b} value={b}>{b}</option>)}
              </select>
            </div>
            <div>
              <select value={filterOS} onChange={e => { setFilterOS(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All OS Models</option>
                {osList.map(os => <option key={os} value={os}>{os}</option>)}
              </select>
            </div>
            <div>
              <select value={filterCountry} onChange={e => { setFilterCountry(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Countries</option>
                {countriesList.map(c => <option key={c} value={c}>{c}</option>)}
              </select>
            </div>
            <button
              onClick={handleResetFilters}
              className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono whitespace-nowrap"
            >
              Reset Filter
            </button>
          </div>
        </div>
      </div>

      {/* Main Panel Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Left Column: Login History Table */}
        <div className="lg:col-span-2 space-y-6">
          <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[300px]">
            {loading ? (
              <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
            ) : paginatedLogins.length === 0 ? (
              <div className="py-20 text-center text-slate-500 font-mono text-xs">No matching login records found.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                      <th className="py-3 px-4">User</th>
                      <th className="py-3 px-4">Email</th>
                      <th className="py-3 px-4">Login Time</th>
                      <th className="py-3 px-4">IP Address</th>
                      <th className="py-3 px-4">Device/OS</th>
                      <th className="py-3 px-4">Browser</th>
                      <th className="py-3 px-4">Country</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-850 bg-transparent">
                    {paginatedLogins.map(lh => (
                      <tr key={lh.id} className="hover:bg-slate-800/25 transition-colors group">
                        <td className="py-3.5 px-4 font-semibold text-white">
                          <div className="flex items-center gap-2">
                            <div className="w-6 h-6 rounded-full bg-slate-900 border border-slate-700 flex items-center justify-center text-[9px] font-bold text-slate-300 uppercase">
                              {lh.username?.charAt(0)}
                            </div>
                            <span>{lh.username}</span>
                          </div>
                        </td>
                        <td className="py-3.5 px-4 text-slate-400">{lh.email || "—"}</td>
                        <td className="py-3.5 px-4 text-slate-400 font-mono text-[11px]">{new Date(lh.login_time).toLocaleString()}</td>
                        <td className="py-3.5 px-4 font-mono text-slate-450">{lh.ip_address}</td>
                        <td className="py-3.5 px-4 text-slate-400 font-mono text-[10px]">{(lh.device_type || "Laptop")} / {(lh.operating_system || "Windows 11")}</td>
                        <td className="py-3.5 px-4 text-slate-450 font-mono text-[10px]">{lh.browser || "Chrome"}</td>
                        <td className="py-3.5 px-4 text-slate-350">{lh.country || "India"}</td>
                        <td className="py-3.5 px-4">
                          <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                            lh.status === 'success' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'
                          }`}>
                            {lh.status === 'success' ? '🟢 SUCCESS' : '🔴 FAILED'}
                          </span>
                        </td>
                        <td className="py-3.5 px-4 text-right relative">
                          <div className="inline-block">
                            <button onClick={() => setActiveDropdownId(activeDropdownId === `lh-${lh.id}` ? null : `lh-${lh.id}`)}
                              className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                              <MoreVertical className="w-4 h-4" />
                            </button>
                            {activeDropdownId === `lh-${lh.id}` && (
                              <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs text-left">
                                <button onClick={() => { setSelectedLogin(lh); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Eye className="w-3.5 h-3.5" /> View Details</button>
                                {lh.logout_time === null && lh.status === "success" && (
                                  <button onClick={() => { handleForceLogout(lh.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer"><PowerOff className="w-3.5 h-3.5" /> Force Logout</button>
                                )}
                                <button onClick={() => { handleBlockUser(lh.user_id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-450 flex items-center gap-2 cursor-pointer"><Ban className="w-3.5 h-3.5" /> Block Account</button>
                                <hr className="border-slate-800 my-1" />
                                <button onClick={() => { handleDeleteRecord(lh.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-450 flex items-center gap-2 cursor-pointer"><Trash className="w-3.5 h-3.5" /> Delete Log</button>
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
          {filteredLogins.length > itemsPerPage && (
            <div className="flex items-center justify-between text-xs text-slate-455 font-mono">
              <span>Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, filteredLogins.length)} of {filteredLogins.length} Logs</span>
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

        {/* Right Column: Suspicious Events & Locations */}
        <div className="space-y-6">
          
          {/* Suspicious Logins list */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <div className="flex items-center gap-2 text-yellow-450 border-b border-slate-800 pb-3">
              <AlertTriangle className="w-4 h-4 animate-pulse" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Anomalous Login Alerts</h3>
            </div>
            <div className="space-y-3">
              {data.suspicious.length === 0 ? (
                <div className="p-3 text-center text-slate-500 text-[11px] font-mono rounded bg-slate-900/60 border border-slate-850">
                  No flagged credential abuse attempts detected.
                </div>
              ) : (
                data.suspicious.slice(0, 4).map((lh: any) => (
                  <div key={lh.id} className="p-3 rounded-lg border border-red-500/10 bg-red-500/5 space-y-1 text-xs">
                    <div className="flex justify-between items-center">
                      <span className="text-[10px] font-bold text-red-400 font-mono uppercase tracking-wider">SUSPICIOUS AUTH</span>
                      <span className="text-[9px] text-slate-500 font-mono">{new Date(lh.login_time).toLocaleTimeString()}</span>
                    </div>
                    <p className="text-white font-semibold">@{lh.username} ({lh.email})</p>
                    <p className="text-slate-450 text-[10px]">Method: {lh.login_method || "credentials"} — Status: Failed Attempt</p>
                    <p className="text-[9px] text-slate-500">Source IP: {lh.ip_address} — Browser: {lh.browser || "unknown"}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Active Sessions Panel */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
              <Clock className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Current Active Sessions</h3>
            </div>
            <div className="space-y-3 max-h-[300px] overflow-y-auto pr-1">
              {data.activeSessionsList.length === 0 ? (
                <div className="text-center py-6 text-slate-500 text-xs font-mono">No active user sessions found.</div>
              ) : (
                data.activeSessionsList.slice(0, 5).map((session: any) => (
                  <div key={session.id} className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                    <div className="flex justify-between items-center">
                      <span className="font-bold text-white">@{session.username}</span>
                      <button onClick={() => handleForceLogout(session.id)} className="px-2 py-0.5 rounded bg-red-500/10 text-red-400 hover:bg-red-500/20 text-[9px] font-bold border border-red-500/20 cursor-pointer">Force Logout</button>
                    </div>
                    <p className="text-[10px] text-slate-450">Login IP: {session.ip_address} — {session.browser}</p>
                    <p className="text-[9px] text-slate-500">Duration: Active since {new Date(session.login_time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

      </div>

      {/* Analytics row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Analytics Charts */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-6">
          <div className="border-b border-slate-800 pb-3">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">📊 Authentication Metrics & Trends</h3>
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Chart 1: Line Chart Login Trend */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Daily Login Trend</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={trendData}>
                    <defs>
                      <linearGradient id="colorLog" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#10B981" stopOpacity={0.2}/>
                        <stop offset="95%" stopColor="#10B981" stopOpacity={0.0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="time" stroke="#94A3B8" fontSize={9} />
                    <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                    <Area type="monotone" dataKey="Logins" stroke="#10B981" strokeWidth={2} fillOpacity={1} fill="url(#colorLog)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Chart 2: Success vs Failed bar */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Successful vs Failed Logs</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={ratioData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                    <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                    <Bar dataKey="value" fill="#EF4444" radius={[3, 3, 0, 0]}>
                      <Cell fill="#10B981" />
                      <Cell fill="#EF4444" />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Chart 3: Device Distribution Donut */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Device Model Distribution</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={deviceDistributionData} cx="50%" cy="50%" innerRadius={35} outerRadius={55} paddingAngle={2} dataKey="value" nameKey="name" label={({ name }) => name}>
                      {deviceDistributionData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Chart 4: Browser Usage Pie */}
            <div className="space-y-2">
              <h4 className="text-[10px] text-slate-450 uppercase font-mono">Browser Usage Ratio</h4>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={browserAnalyticsData} cx="50%" cy="50%" outerRadius={55} dataKey="value" nameKey="name" label={({ name }) => name}>
                      {browserAnalyticsData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[(idx + 2) % CHART_COLORS.length]} />)}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>

        {/* Right Column: Location lists */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-850 pb-3">
            <Globe className="w-4 h-4 text-cyan-400" />
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Recent Login Locations</h3>
          </div>
          <div className="divide-y divide-slate-850 overflow-y-auto max-h-[460px] pr-1">
            {data.logins.filter((x: any) => x.status === "success").slice(0, 10).map((loc: any, idx: number) => (
              <div key={idx} className="py-3 flex items-start gap-3 text-xs">
                <MapPin className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <div className="space-y-1 w-full">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-white">@{loc.username}</span>
                    <span className="text-[9px] text-slate-500 font-mono">{loc.ip_address}</span>
                  </div>
                  <p className="text-[11px] text-slate-350">{loc.city || "Ahmedabad"}, {loc.country || "India"}</p>
                  <p className="text-[9px] text-slate-500 font-mono">Device: {loc.device_type || "Laptop"} — Browser: {loc.browser || "Chrome"}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* Details modal dialogue */}
      {selectedLogin && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-cyan-455">
                <Database className="w-4 h-4" />
                <h2 className="text-sm font-bold text-white font-sans">Login Details</h2>
              </div>
              <button onClick={() => setSelectedLogin(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 py-1">
              {[
                { label: "User Name", val: `@${selectedLogin.username}` },
                { label: "Email Address", val: selectedLogin.email || "—" },
                { label: "Login Time", val: new Date(selectedLogin.login_time).toLocaleString() },
                { label: "Logout Time", val: selectedLogin.logout_time ? new Date(selectedLogin.logout_time).toLocaleString() : "Active Session" },
                { label: "Session Duration", val: selectedLogin.session_duration ? `${selectedLogin.session_duration} Minutes` : "Active" },
                { label: "IP Address", val: selectedLogin.ip_address },
                { label: "Country", val: selectedLogin.country || "India" },
                { label: "City", val: selectedLogin.city || "Ahmedabad" },
                { label: "Web Browser", val: selectedLogin.browser || "Chrome" },
                { label: "Operating System", val: selectedLogin.operating_system || "Windows 11" },
                { label: "Device Model", val: selectedLogin.device_type || "Laptop" },
                {
                  label: "Session Status",
                  val: (
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                      selectedLogin.status === 'success' ? 'bg-emerald-500/10 text-emerald-450 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'
                    }`}>
                      {selectedLogin.status?.toUpperCase() || 'SUCCESS'}
                    </span>
                  )
                },
                { label: "Session ID", val: selectedLogin.session_id || "—" }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2">
                  <span className="text-slate-450 font-semibold font-sans pr-4">{item.label}</span>
                  <span className="text-white font-bold text-right font-mono max-w-[200px] break-words">{item.val}</span>
                </div>
              ))}
            </div>
            <div className="flex justify-end pt-2">
              <button onClick={() => setSelectedLogin(null)} className={btnSecondary}>Close</button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
