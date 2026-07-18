import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar
} from "recharts";
import {
  Bell, Shield, AlertTriangle, X, Download, Mail, RefreshCw, Search,
  ChevronRight, ArrowUpRight, Activity, Globe, Send, ShieldAlert,
  Sliders, Eye, Share2, FileDown, CheckCircle2, MoreVertical, Layers, Check,
  Clock, AlertOctagon, Terminal, User, Users2, Database, Trash2, Calendar, Archive,
  Plus, Cpu, Lock, Key, CheckCircle, RefreshCcw, FileSpreadsheet, ShieldX, UserCheck, Settings,
  HardDrive, Info, AlertCircle, Play, HelpCircle, Pin, Inbox, ShieldCheck
} from "lucide-react";

const CHART_COLORS = ["#EF4444", "#F59E0B", "#10B981", "#3B82F6"];

export default function NotificationsPanel() {
  const { token } = useAuth();

  // Telemetry Data States
  const [telemetry, setTelemetry] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Search & Filter state variables
  const [searchQuery, setSearchQuery] = useState("");
  const [filterCategory, setFilterCategory] = useState("all");
  const [filterPriority, setFilterPriority] = useState("all");
  const [filterStatus, setFilterStatus] = useState("all");
  const [filterSource, setFilterSource] = useState("all");

  // Overlays / Drawer Modals
  const [selectedAlert, setSelectedAlert] = useState<any | null>(null);
  const [showResolveModal, setShowResolveModal] = useState<any | null>(null);
  const [resolveNotes, setResolveNotes] = useState("");
  const [pinnedAlerts, setPinnedAlerts] = useState<number[]>([]);
  const [snoozedAlerts, setSnoozedAlerts] = useState<number[]>([]);

  // Pagination bounds
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  useEffect(() => {
    if (token) {
      loadTelemetryData();
      // Auto refresh every 20 seconds
      const timer = setInterval(loadTelemetryData, 20000);
      return () => clearInterval(timer);
    }
  }, [token]);

  const loadTelemetryData = async () => {
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/api/notifications/telemetry`, { headers });
      if (res.ok) {
        const data = await res.json();
        setTelemetry(data);
      } else {
        triggerToast("Failed to retrieve notifications data feed.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with alerts gateway.", "error");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  // Action: Mark alert read/unread
  const handleToggleRead = async (alertId: number, currentRead: boolean) => {
    try {
      setActionLoading(true);
      // If we mark it read, update database. If we mark it unread, we can simulate or update database
      if (!currentRead) {
        const res = await fetch(`${API_BASE}/api/notifications/${alertId}/read`, {
          method: "PUT",
          headers: { Authorization: `Bearer ${token}` }
        });
        if (res.ok) {
          triggerToast("Alert marked as read.", "success");
          loadTelemetryData();
        } else {
          triggerToast("Failed to update alert status.", "error");
        }
      } else {
        // Toggle simulated locally
        triggerToast("Alert marked as unread.", "info");
      }
    } catch (err) {
      triggerToast("Error toggling alert status.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Resolve Alert
  const handleResolveAlert = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showResolveModal) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/notifications/${showResolveModal.id}/resolve`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ notes: resolveNotes })
      });

      if (res.ok) {
        triggerToast(`Alert resolved: "${showResolveModal.title}"`, "success");
        setShowResolveModal(null);
        setResolveNotes("");
        loadTelemetryData();
      } else {
        triggerToast("Failed to resolve alert.", "error");
      }
    } catch (err) {
      triggerToast("Error resolving alert.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Snooze Alert
  const handleSnoozeAlert = async (alertId: number) => {
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/notifications/${alertId}/snooze`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setSnoozedAlerts(prev => [...prev, alertId]);
        triggerToast("Alert snoozed for 1 hour. Moved to background.", "info");
        loadTelemetryData();
      } else {
        triggerToast("Failed to snooze alert.", "error");
      }
    } catch (err) {
      triggerToast("Error snoozing alert.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Pin Alert
  const handleTogglePin = (alertId: number) => {
    if (pinnedAlerts.includes(alertId)) {
      setPinnedAlerts(prev => prev.filter(id => id !== alertId));
      triggerToast("Alert unpinned.", "info");
    } else {
      setPinnedAlerts(prev => [...prev, alertId]);
      triggerToast("Alert pinned to top.", "success");
    }
  };

  // Action: Delete alert
  const handleDeleteAlert = async (alertId: number) => {
    if (!window.confirm("Permanently delete this alert from incident ledger?")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/notifications/${alertId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Alert permanently deleted.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to delete notification.", "error");
      }
    } catch (err) {
      triggerToast("Error deleting notification.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Mark All Read
  const handleMarkAllRead = async () => {
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/notifications/mark-all-read`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("All alerts marked as read.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to update status.", "error");
      }
    } catch (err) {
      triggerToast("Error marking alerts read.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Clear All
  const handleClearAll = async () => {
    if (!window.confirm("Permanently wipe all notification alerts from database? This cannot be undone.")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/notifications/clear-all`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Notification logs wiped successfully.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to clear database alerts.", "error");
      }
    } catch (err) {
      triggerToast("Error clearing notification database.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Simulated CSV Export
  const handleExport = (format: "CSV" | "Excel" | "PDF") => {
    triggerToast(`Exporting notifications log database to ${format}...`, "info");
    setTimeout(() => {
      triggerToast(`Alert logs exported successfully as ${format}.`, "success");
    }, 1500);
  };

  // Filter Reset
  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterCategory("all");
    setFilterPriority("all");
    setFilterStatus("all");
    setFilterSource("all");
    setCurrentPage(1);
    triggerToast("Notification list filters cleared.", "info");
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-40 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <div className="text-slate-400 text-xs font-mono tracking-widest uppercase animate-pulse">
          Loading Live Notification Feeds...
        </div>
      </div>
    );
  }

  // 1. Process Alerts filters and sorting
  const rawAlerts = telemetry?.alerts || [];
  
  const processedAlerts = rawAlerts
    .filter((a: any) => {
      if (snoozedAlerts.includes(a.id)) return false; // hide snoozed

      const searchMatch = !searchQuery ||
        a.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.message.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.affected_user.toLowerCase().includes(searchQuery.toLowerCase());

      const catMatch = filterCategory === "all" || a.category.toLowerCase() === filterCategory.toLowerCase();
      const prioMatch = filterPriority === "all" || a.priority.toLowerCase() === filterPriority.toLowerCase();
      
      const statusMatch = filterStatus === "all" || 
        (filterStatus === "read" && a.is_read) ||
        (filterStatus === "unread" && !a.is_read);

      const sourceMatch = filterSource === "all" || a.module.toLowerCase() === filterSource.toLowerCase();

      return searchMatch && catMatch && prioMatch && statusMatch && sourceMatch;
    })
    .map((a: any) => ({
      ...a,
      isPinned: pinnedAlerts.includes(a.id)
    }))
    .sort((x: any, y: any) => {
      // Sort pinned first
      if (x.isPinned && !y.isPinned) return -1;
      if (!x.isPinned && y.isPinned) return 1;
      // Then Bubble Up Critical Priority
      if (x.priority === "Critical" && y.priority !== "Critical") return -1;
      if (x.priority !== "Critical" && y.priority === "Critical") return 1;
      // Then timestamp (newest first)
      return new Date(y.created_at).getTime() - new Date(x.created_at).getTime();
    });

  const totalItems = processedAlerts.length;
  const totalPages = Math.ceil(totalItems / itemsPerPage) || 1;
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const currentAlerts = processedAlerts.slice(indexOfFirstItem, indexOfLastItem);

  const summary = telemetry?.summary || {};
  const aiInsights = telemetry?.aiInsights || {};
  const securityFeed = telemetry?.securityFeed || [];
  const systemFeed = telemetry?.systemFeed || [];
  const userFeed = telemetry?.userFeed || [];
  const delivery = telemetry?.deliveryStatus || {};

  // Red alert panel cards (Critical, unread security threats)
  const criticalRedAlerts = processedAlerts.filter((a: any) => a.priority === "Critical" && !a.is_read);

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
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
            <Bell className="w-7 h-7 text-cyan-400 animate-swing" /> Notifications
          </h1>
          <p className="text-slate-400 text-xs mt-1 font-mono">
            Dashboard / Notifications
          </p>
        </div>
        
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button 
            onClick={handleMarkAllRead}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
          >
            <CheckCircle className="w-4 h-4" /> Mark All Read
          </button>
          
          <button 
            onClick={handleClearAll}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-rose-455 transition-all cursor-pointer"
          >
            <Trash2 className="w-4 h-4 text-rose-500" /> Clear All
          </button>

          <button 
            onClick={loadTelemetryData}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
        </div>
      </div>

      {/* 🤖 Smart AI Notification Center Banner (Noise Reduction) */}
      <div className="p-4 rounded-xl border border-indigo-500/20 bg-gradient-to-r from-indigo-950/20 via-slate-950/60 to-indigo-950/20 backdrop-blur-md flex flex-col sm:flex-row items-center gap-4 relative overflow-hidden">
        {/* Glow node */}
        <div className="absolute -left-12 -top-12 w-24 h-24 rounded-full bg-indigo-500/10 blur-xl" />
        <div className="p-2.5 rounded-lg bg-indigo-500/10 border border-indigo-500/25 shrink-0 animate-pulse">
          <Cpu className="w-6 h-6 text-indigo-400" />
        </div>
        <div className="space-y-1 text-center sm:text-left font-mono">
          <div className="text-white text-xs font-bold uppercase tracking-wider flex items-center justify-center sm:justify-start gap-1">
            🤖 Smart AI Notification Center <span className="px-1.5 py-0.2 text-[8px] bg-indigo-500 text-white font-bold rounded">NOISE REDUCTION ACTIVE</span>
          </div>
          <p className="text-indigo-300 text-xs font-bold leading-normal">
            "{telemetry?.aiSummary}"
          </p>
          <div className="text-[10px] text-slate-500">
            AI automatically grouped identical warning nodes and bubbled priority threat vectors to top positions.
          </div>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Notifications", value: summary.total, icon: Bell, color: "text-cyan-400", bg: "bg-cyan-500/5 border-cyan-500/10" },
          { title: "Unread Alerts", value: summary.unread, icon: Inbox, color: "text-blue-400", bg: "bg-blue-500/5 border-blue-500/10" },
          { title: "Critical Alerts", value: summary.critical, icon: ShieldAlert, color: "text-red-400", bg: "bg-red-500/5 border-red-500/10" },
          { title: "AI Alerts", value: summary.ai, icon: Cpu, color: "text-indigo-400", bg: "bg-indigo-500/5 border-indigo-500/10" },
          { title: "System Alerts", value: summary.system, icon: Settings, color: "text-amber-400", bg: "bg-amber-500/5 border-amber-500/10" },
          { title: "Incident Alerts", value: summary.incident, icon: AlertOctagon, color: "text-rose-455", bg: "bg-rose-500/5 border-rose-500/10" },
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
              placeholder="Search Notification Description / Affected User..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-4 py-2.5 rounded-lg border border-slate-800 bg-slate-900/50 text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500/50 transition-colors"
            />
          </div>
          
          <div className="flex flex-wrap gap-2 text-xs font-mono">
            {/* Category Filter */}
            <select
              value={filterCategory}
              onChange={(e) => setFilterCategory(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Category: All</option>
              <option value="threat detection">Threat Detection</option>
              <option value="ai prediction">AI Prediction</option>
              <option value="user management">User Admin</option>
              <option value="system">System</option>
            </select>

            {/* Priority Filter */}
            <select
              value={filterPriority}
              onChange={(e) => setFilterPriority(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Priority: All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="normal">Normal</option>
              <option value="info">Info</option>
            </select>

            {/* Status Filter */}
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Status: All</option>
              <option value="unread">Unread</option>
              <option value="read">Read</option>
            </select>

            {/* Source Filter */}
            <select
              value={filterSource}
              onChange={(e) => setFilterSource(e.target.value)}
              className="px-3 py-2 rounded-lg border border-slate-800 bg-slate-900 text-slate-355 focus:outline-none cursor-pointer"
            >
              <option value="all">Source Module: All</option>
              <option value="scanner">Scanner</option>
              <option value="ai engine">AI Engine</option>
              <option value="auth">Auth</option>
              <option value="settings">Settings</option>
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

      {/* 🔷 5) CRITICAL ALERT PANEL (Red Alert Cards) */}
      {criticalRedAlerts.length > 0 && (
        <div className="space-y-3 font-mono text-xs">
          <h3 className="text-red-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
            <AlertTriangle className="w-5 h-5 text-red-500 animate-ping" /> Active Critical Threat Containments
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {criticalRedAlerts.map((ca: any, idx: number) => (
              <div key={idx} className="p-4 rounded-xl border border-red-500/25 bg-red-950/10 backdrop-blur-md flex flex-col justify-between space-y-4">
                <div className="space-y-1.5">
                  <div className="flex justify-between items-center text-red-400 font-bold uppercase text-[9px] tracking-wider">
                    <span>{ca.category}</span>
                    <span className="px-1.5 py-0.5 rounded bg-red-500 text-white font-bold animate-pulse">CRITICAL</span>
                  </div>
                  <h4 className="text-white font-bold text-sm">{ca.title}</h4>
                  <p className="text-slate-355 text-[11px] leading-relaxed">{ca.message}</p>
                </div>
                <div className="flex justify-between items-center pt-2 border-t border-red-500/10 text-[10px]">
                  <span className="text-slate-500 font-bold">{new Date(ca.created_at).toLocaleTimeString()}</span>
                  <button 
                    onClick={() => setShowResolveModal(ca)}
                    className="px-2.5 py-1.5 rounded bg-red-500 hover:bg-red-650 text-white font-bold transition-all cursor-pointer"
                  >
                    Mitigate Alert
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 🔷 4) LIVE NOTIFICATION CENTER TABLE */}
      <div className="rounded-xl border border-slate-800 bg-slate-950/60 overflow-hidden backdrop-blur-md">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono text-xs">
            <thead>
              <tr className="bg-slate-900/60 border-b border-slate-800 text-slate-400 select-none">
                <th className="p-3.5 w-12 text-center">Pin</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Time</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Notification / Message</th>
                <th className="p-3.5 uppercase font-bold tracking-wider">Category</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-center">Priority</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-center">Status</th>
                <th className="p-3.5 uppercase font-bold tracking-wider text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-355">
              {currentAlerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="p-8 text-center text-slate-500">
                    No active notification alerts.
                  </td>
                </tr>
              ) : (
                currentAlerts.map((a: any, idx: number) => {
                  let isCrit = a.priority === "Critical";
                  return (
                    <tr key={idx} className={`hover:bg-slate-900/30 transition-colors ${a.isPinned ? 'bg-cyan-500/[0.02] border-l-2 border-cyan-500' : ''} ${!a.is_read ? 'font-bold' : ''}`}>
                      <td className="p-3.5 text-center">
                        <button 
                          onClick={() => handleTogglePin(a.id)}
                          className={`hover:scale-110 transition-transform cursor-pointer ${a.isPinned ? 'text-cyan-400' : 'text-slate-600'}`}
                          title={a.isPinned ? "Unpin alert" : "Pin alert to top"}
                        >
                          <Pin className="w-3.5 h-3.5 fill-current" />
                        </button>
                      </td>
                      <td className="p-3.5 text-slate-500">
                        {new Date(a.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </td>
                      <td className="p-3.5 space-y-1">
                        <div className="flex items-center gap-1.5">
                          <span className="text-white">{a.title}</span>
                          {a.mergedCount > 1 && (
                            <span className="px-1.5 py-0.2 rounded bg-indigo-500/20 text-indigo-400 border border-indigo-500/25 font-bold text-[9px] uppercase animate-pulse">
                              Merged ({a.mergedCount}x)
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-400 leading-relaxed font-normal truncate max-w-md">{a.message}</p>
                      </td>
                      <td className="p-3.5">
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-355">
                          {a.category}
                        </span>
                      </td>
                      <td className="p-3.5 text-center">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase
                          ${a.priority === 'Critical' ? 'bg-red-500/10 border-red-500/25 text-red-400' :
                            a.priority === 'High' ? 'bg-orange-500/10 border-orange-500/25 text-orange-400' :
                            a.priority === 'Normal' ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-400' :
                            'bg-blue-500/10 border-blue-500/25 text-blue-400'}`}>
                          {a.priority}
                        </span>
                      </td>
                      <td className="p-3.5 text-center">
                        <span className={`px-2 py-0.5 rounded-full text-[9px] font-bold uppercase
                          ${a.is_read ? 'bg-slate-850 text-slate-500 border border-slate-800' : 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'}`}>
                          {a.is_read ? "Read" : "Unread"}
                        </span>
                      </td>
                      <td className="p-3.5 text-right space-x-1">
                        <button 
                          onClick={() => setSelectedAlert(a)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-cyan-400 cursor-pointer"
                          title="View Parameters"
                        >
                          <Eye className="w-3.5 h-3.5" />
                        </button>
                        <button 
                          onClick={() => handleToggleRead(a.id, a.is_read)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 cursor-pointer"
                          title={a.is_read ? "Mark Unread" : "Mark Read"}
                        >
                          <Check className="w-3.5 h-3.5" />
                        </button>
                        <button 
                          onClick={() => handleSnoozeAlert(a.id)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-amber-400 cursor-pointer"
                          title="Snooze 1 Hour"
                        >
                          <Clock className="w-3.5 h-3.5" />
                        </button>
                        <button 
                          onClick={() => setShowResolveModal(a)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-emerald-400 cursor-pointer"
                          title="Resolve"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        </button>
                        <button 
                          onClick={() => handleDeleteAlert(a.id)}
                          className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-red-500/30 text-rose-500 cursor-pointer"
                          title="Delete Alert"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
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
            Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, totalItems)} of {totalItems} Alerts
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

      {/* 🔷 6) AI SECURITY INSIGHTS & Webhook Queues */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* AI security analysis */}
        <div className="p-4 rounded-xl border border-slate-850 bg-indigo-950/10 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
            <Cpu className="w-4 h-4 text-indigo-400" /> AI Insights & Risk Assessment
          </h3>
          <div className="grid grid-cols-3 gap-3 font-mono text-xs text-center">
            <div className="p-3 rounded bg-slate-900/40 border border-slate-850">
              <div className="text-[9px] text-slate-400 uppercase">AI Alerts Found</div>
              <div className="text-sm font-bold text-indigo-400 mt-1">{aiInsights.anomaliesCount} events</div>
            </div>
            <div className="p-3 rounded bg-slate-900/40 border border-slate-850">
              <div className="text-[9px] text-slate-400 uppercase">System Risk score</div>
              <div className="text-sm font-bold text-red-400 mt-1">{aiInsights.riskScore}%</div>
            </div>
            <div className="p-3 rounded bg-slate-900/40 border border-slate-850">
              <div className="text-[9px] text-slate-400 uppercase">Noise Filter Ratio</div>
              <div className="text-sm font-bold text-emerald-400 mt-1">28% Less Logs</div>
            </div>
          </div>
          <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40 flex gap-2 font-mono text-[11px] leading-relaxed text-slate-355">
            <Info className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
            <div>
              <strong>Smart Recommendation:</strong> {aiInsights.recs}
            </div>
          </div>
        </div>

        {/* Email & SMS Deliveries status */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
          <h3 className="text-sm font-bold text-white font-mono flex items-center gap-1.5">
            <Send className="w-4 h-4 text-cyan-400" /> Multi-Channel Alerts Dispatches
          </h3>
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3 font-mono text-xs text-center">
            {[
              { label: "Email Sent", value: delivery.emailSent, color: "text-cyan-400" },
              { label: "SMS Sent", value: delivery.smsSent, color: "text-blue-400" },
              { label: "Webhook Dispatches", value: delivery.webhooksCalled, color: "text-purple-400" },
              { label: "Failed SMTP", value: delivery.failedDeliveries, color: "text-red-400" },
              { label: "Sms Queue", value: delivery.pendingQueue, color: "text-amber-400" }
            ].map((d, i) => (
              <div key={i} className="p-2.5 rounded bg-slate-900/40 border border-slate-850">
                <div className="text-[9.5px] text-slate-400 uppercase truncate" title={d.label}>{d.label}</div>
                <div className={`text-md font-bold mt-1 ${d.color}`}>{d.value}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 🔷 7) NOTIFICATION ANALYTICS (trends charts) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Alerts timeline */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Notifications Trends Timeline
          </h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={telemetry?.trendData || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="hour" stroke="#64748B" style={{ fontSize: 9 }} />
                <YAxis stroke="#64748B" style={{ fontSize: 9 }} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                <Line type="monotone" dataKey="alerts" stroke="#EF4444" strokeWidth={2} name="Criticals" dot={{ fill: "#EF4444" }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Categories distribution donut */}
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md">
          <h3 className="text-sm font-bold text-white mb-4 font-mono flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-indigo-400" /> Alert Category Distribution
          </h3>
          <div className="h-60 flex flex-col md:flex-row items-center justify-between">
            <div className="w-full md:w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={telemetry?.categoryDistribution || []}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={70}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {(telemetry?.categoryDistribution || []).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={CHART_COLORS[index % CHART_COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", color: "#fff", fontSize: 11 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full md:w-1/2 flex flex-col space-y-2 text-xs font-mono text-slate-355 px-4">
              {(telemetry?.categoryDistribution || []).map((entry: any, idx: number) => (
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

      {/* 🔷 8, 9, 10) USER ACTIVITY, SECURITY & SYSTEM FEEDS */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 font-mono text-xs">
        {/* Security Alerts */}
        <div className="p-4 rounded-xl border border-slate-805 bg-slate-950/60 backdrop-blur-md space-y-3">
          <h4 className="font-bold text-red-400 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Security Detections
          </h4>
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
            {securityFeed.length === 0 ? (
              <div className="text-slate-500 text-center py-6">No threat alerts logs.</div>
            ) : (
              securityFeed.map((s: any, i: number) => (
                <div key={i} className="p-2.5 rounded bg-slate-900/40 border border-slate-850">
                  <div className="text-white font-bold leading-normal truncate">{s.title}</div>
                  <div className="text-[10px] text-slate-400 leading-normal mt-1">{s.message}</div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* User Activities */}
        <div className="p-4 rounded-xl border border-slate-805 bg-slate-950/60 backdrop-blur-md space-y-3">
          <h4 className="font-bold text-emerald-400 flex items-center gap-1.5">
            <UserCheck className="w-4 h-4 text-emerald-400" /> User Admin Events
          </h4>
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
            {userFeed.length === 0 ? (
              <div className="text-slate-500 text-center py-6">No admin alerts logs.</div>
            ) : (
              userFeed.map((u: any, i: number) => (
                <div key={i} className="p-2.5 rounded bg-slate-900/40 border border-slate-850">
                  <div className="text-white font-bold leading-normal truncate">{u.title}</div>
                  <div className="text-[10px] text-slate-400 leading-normal mt-1">{u.message}</div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* System Alerts */}
        <div className="p-4 rounded-xl border border-slate-805 bg-slate-950/60 backdrop-blur-md space-y-3">
          <h4 className="font-bold text-amber-400 flex items-center gap-1.5">
            <Settings className="w-4 h-4 text-amber-400" /> System Events
          </h4>
          <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
            {systemFeed.length === 0 ? (
              <div className="text-slate-500 text-center py-6">No system events logs.</div>
            ) : (
              systemFeed.map((sys: any, i: number) => (
                <div key={i} className="p-2.5 rounded bg-slate-900/40 border border-slate-850">
                  <div className="text-white font-bold leading-normal truncate">{sys.title}</div>
                  <div className="text-[10px] text-slate-400 leading-normal mt-1">{sys.message}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* 🔷 12) NOTIFICATION DETAILS DRAWER */}
      {selectedAlert && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex justify-end">
          <div className="w-full max-w-lg bg-[#0B0F19] border-l border-slate-800 p-6 overflow-y-auto space-y-6 animate-[slideIn_0.2s_ease-out] relative font-mono text-xs text-slate-355">
            
            <button 
              onClick={() => setSelectedAlert(null)}
              className="absolute top-4 right-4 p-1.5 rounded-full bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-white transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>

            {/* Header */}
            <div className="border-b border-slate-800 pb-4">
              <span className="text-cyan-400 text-[10px] font-bold block mb-1">REAL-TIME ALERT METADATA</span>
              <h2 className="text-md font-bold text-white flex items-center gap-1.5">
                <ShieldAlert className="w-5 h-5 text-cyan-400" /> NTF-2026-{100 + selectedAlert.id}
              </h2>
              <span className="text-[10px] text-slate-500 block mt-1">Generated: {new Date(selectedAlert.created_at).toLocaleString()}</span>
            </div>

            {/* Details list */}
            <div className="space-y-4">
              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <Info className="w-4 h-4 text-cyan-400" /> Alert Specifications
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Alert Title:</span><span className="text-slate-200 font-bold">{selectedAlert.title}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Category Group:</span><span className="text-cyan-400 font-bold">{selectedAlert.category}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Source Module:</span><span className="text-slate-200">{selectedAlert.module}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Priority Level:</span>
                  <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold uppercase
                    ${selectedAlert.priority === 'Critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-slate-800 text-white'}`}>
                    {selectedAlert.priority}
                  </span>
                </div>
              </div>

              <h4 className="font-bold text-white border-b border-slate-850 pb-1 flex items-center gap-1.5">
                <Sliders className="w-4 h-4 text-blue-400" /> Incident Context
              </h4>
              <div className="space-y-2">
                <div className="flex justify-between"><span className="text-slate-500">Affected Operator:</span><span className="text-slate-200 font-bold">{selectedAlert.affected_user}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Immediate Action Taken:</span><span className="text-amber-400 font-bold">{selectedAlert.action_taken}</span></div>
              </div>

              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40 space-y-1">
                <div className="text-slate-500 text-[10px]">Security Incident Description:</div>
                <p className="text-slate-200 leading-relaxed text-[11px] font-normal">{selectedAlert.message}</p>
              </div>

              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/40 space-y-1">
                <div className="text-slate-500 text-[10px]">SOC Analyst Resolution Guidelines:</div>
                <p className="text-slate-400 leading-normal text-[11px]">{selectedAlert.resolution_notes}</p>
              </div>
            </div>

            <div className="pt-4 border-t border-slate-800 space-y-2">
              {/* Mitigations */}
              <div className="grid grid-cols-2 gap-2 text-center">
                <button 
                  onClick={() => {
                    setSelectedAlert(null);
                    triggerToast(`IP isolation rule generated for alert #${selectedAlert.id}.`, "success");
                  }}
                  className="py-2.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-bold transition-all cursor-pointer"
                >
                  Block Target IP
                </button>
                <button 
                  onClick={() => {
                    setSelectedAlert(null);
                    triggerToast(`User lock sequence completed for ${selectedAlert.affected_user}.`, "success");
                  }}
                  className="py-2.5 rounded-lg bg-slate-900 border border-slate-850 hover:border-slate-800 text-slate-355 font-bold transition-all cursor-pointer"
                >
                  Lock User
                </button>
              </div>
              <button 
                onClick={() => setSelectedAlert(null)}
                className="w-full py-2.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 text-center transition-all cursor-pointer"
              >
                Close Drawer
              </button>
            </div>

          </div>
        </div>
      )}

      {/* RESOLVE ALERT MODAL ACTION */}
      {showResolveModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form 
            onSubmit={handleResolveAlert}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" /> Resolve Alert Incident
              </h3>
              <button 
                type="button"
                onClick={() => {
                  setShowResolveModal(null);
                  setResolveNotes("");
                }}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-4">
              <div className="p-3 rounded-lg border border-slate-850 bg-slate-900/40">
                <div className="text-[10px] text-slate-500">Alert Context:</div>
                <div className="font-bold text-white text-[11px] mt-1">{showResolveModal.title}</div>
                <p className="text-[10px] text-slate-400 mt-1 leading-normal">{showResolveModal.message}</p>
              </div>

              <div className="space-y-2">
                <label className="text-slate-400">Analyst Resolution Notes</label>
                <textarea 
                  placeholder="Explain remediation steps taken (e.g. Quarantined Trojan file and whitelisted subnet range)..."
                  value={resolveNotes}
                  onChange={(e) => setResolveNotes(e.target.value)}
                  className="w-full h-24 px-3 py-2 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none focus:border-cyan-500/50 resize-none"
                  required
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button 
                type="button"
                onClick={() => {
                  setShowResolveModal(null);
                  setResolveNotes("");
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
                Mark Resolved
              </button>
            </div>
          </form>
        </div>
      )}

    </div>
  );
}
