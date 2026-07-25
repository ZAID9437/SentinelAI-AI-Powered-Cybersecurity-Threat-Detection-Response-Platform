import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  BarChart, Bar, LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer
} from "recharts";
import {
  Users, ShieldAlert, ShieldCheck, ShieldX, Activity, RefreshCw, Cpu, Database,
  Settings as SettingsIcon, Search, Download, Trash, Plus, CheckCircle,
  Terminal, Shield, Eye, HelpCircle, Upload, Check, AlertTriangle, Play, X,
  ArrowUpRight, Globe, Sparkles, Send, HardDrive, Bell, Clock, AlertOctagon,
  Lock, Settings, Users2, ShieldAlert as ShieldIcon, MoreVertical, Edit, Mail,
  FileText, Key, Printer
} from "lucide-react";

export default function AdminOperationsDashboard() {
  const { token, user } = useAuth();
  
  // Dashboard Queues & Stats State
  const [stats, setStats] = useState<any>(null);
  const [priorityActions, setPriorityActions] = useState<any>(null);
  const [liveQueue, setLiveQueue] = useState<any[]>([]);
  const [userReview, setUserReview] = useState<any>(null);
  const [supportData, setSupportData] = useState<any>(null);
  const [incidentData, setIncidentData] = useState<any>(null);
  const [assignedTasks, setAssignedTasks] = useState<any[]>([]);
  const [recentActivity, setRecentActivity] = useState<any[]>([]);
  
  // Charts Analytics State
  const [charts, setCharts] = useState<any>(null);
  
  // UI Control State
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);
  const [activeFilterCard, setActiveFilterCard] = useState<string | null>(null);

  // Toast Helper
  const showToast = (message: string, type: "success" | "error" = "success") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  // Fetch Dashboard Summary & Tables
  const loadDashboardSummary = async (showPulse = false) => {
    try {
      if (showPulse) setRefreshing(true);
      const res = await fetch(`${API_BASE}/api/admin/operations/summary`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setStats(data.stats);
        setPriorityActions(data.priorityActions);
        setLiveQueue(data.liveSecurityQueue || []);
        setUserReview(data.userReviewPanel);
        setSupportData(data.supportOverview);
        setIncidentData(data.incidentOverview);
        setAssignedTasks(data.assignedTasks || []);
        setRecentActivity(data.recentActivity || []);
      } else {
        throw new Error("Failed to load operations metrics.");
      }
    } catch (err: any) {
      console.error(err);
      showToast(err.message || "Error contacting security gateway.", "error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  // Fetch Chart Analytics
  const loadChartsData = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/charts`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setCharts(data);
      }
    } catch (err) {
      console.error("Error loading analytics charts:", err);
    }
  };

  // Load Everything on Mount & Set up Polling
  useEffect(() => {
    if (token) {
      loadDashboardSummary();
      loadChartsData();

      // Real-time automatic polling every 10 seconds
      const timer = setInterval(() => {
        loadDashboardSummary(true);
      }, 10000);

      return () => clearInterval(timer);
    }
  }, [token]);

  // Handle Task Action (Accept, Complete, Reassign)
  const handleTaskAction = async (taskId: number, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/tasks/${taskId}/status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        showToast(`Task successfully updated to: ${newStatus}`);
        loadDashboardSummary();
      } else {
        const errData = await res.json();
        showToast(errData.detail || "Error updating task status.", "error");
      }
    } catch (err) {
      showToast("Network error executing task action.", "error");
    }
  };

  // Handle Threat Review Action (Resolve, Ignore, Investigate)
  const handleThreatAction = async (threatId: number, action: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/threats/${threatId}/action`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ action })
      });
      if (res.ok) {
        showToast(`Threat log containment action: ${action} successfully processed.`);
        loadDashboardSummary();
      } else {
        const errData = await res.json();
        showToast(errData.detail || "Error executing threat action.", "error");
      }
    } catch (err) {
      showToast("Network error executing threat containment.", "error");
    }
  };

  // Handle User Review Action (Approve, Suspend)
  const handleUserReview = async (userId: number, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/users/${userId}/status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        showToast(`User registration status updated to: ${newStatus}`);
        loadDashboardSummary();
      } else {
        const errData = await res.json();
        showToast(errData.detail || "Error updating user status.", "error");
      }
    } catch (err) {
      showToast("Network error executing user status change.", "error");
    }
  };

  // Handle Incident status update
  const handleIncidentStatus = async (incidentId: number, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/incidents/${incidentId}/status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        showToast(`Incident status updated to: ${newStatus}`);
        loadDashboardSummary();
      } else {
        const errData = await res.json();
        showToast(errData.detail || "Error updating incident.", "error");
      }
    } catch (err) {
      showToast("Network error executing incident status change.", "error");
    }
  };

  // Handle Export Summary Report
  const handleExportSummary = async () => {
    try {
      showToast("Compiling security operations checklist... Download starting.");
      window.open(`${API_BASE}/api/admin/operations/export?token=${token}`, "_blank");
    } catch (err) {
      showToast("Error generating CSV summary export.", "error");
    }
  };

  // Redirection dispatcher helper
  const handleRedirect = (tabId: string) => {
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Decrypting SOC operational telemetry stream...</p>
      </div>
    );
  }

  // Curated color map for Donut charts
  const COLORS = ["#3b82f6", "#10b981", "#ef4444", "#a855f7", "#f59e0b"];

  return (
    <div className="space-y-6 relative text-slate-200">
      
      {/* Toast Notification HUD */}
      {toast && (
        <div className={`fixed bottom-5 right-5 px-4 py-3 rounded-lg border shadow-2xl z-50 transition-all font-mono text-xs flex items-center gap-2 ${
          toast.type === "success" ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400" : "bg-red-500/10 border-red-500/30 text-red-400"
        }`}>
          {toast.type === "success" ? <CheckCircle className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
          <span>{toast.message}</span>
        </div>
      )}

      {/* 🔷 1. PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
        <div>
          <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / Operations Dashboard</div>
          <h1 className="text-2xl font-bold text-slate-100 mt-1">Operations Dashboard</h1>
          <div className="flex items-center gap-4 mt-2 font-mono text-[10px] text-slate-400">
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" /> SOC Status: <b className="text-emerald-400">Operational</b></span>
            <span>•</span>
            <span>Shift: <b className="text-blue-400">Morning SOC Lead</b></span>
            <span>•</span>
            <span>System Date: <b>{new Date().toLocaleDateString()}</b></span>
            {refreshing && <span className="text-cyan-400 animate-pulse">(Auto-Sync Active)</span>}
          </div>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadDashboardSummary(true)}
            disabled={refreshing}
            className="h-9 px-3.5 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} /> Refresh
          </button>
          <button
            onClick={handleExportSummary}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Export Summary
          </button>
        </div>
      </div>

      {/* 📊 2. OPERATIONS SUMMARY */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { key: "assignedTasks", title: "Assigned Tasks", val: stats?.assignedTasks, desc: "Pending checklist jobs", icon: Cpu, color: "text-blue-400", filter: "tasks" },
          { key: "pendingIncidents", title: "Pending Incidents", val: stats?.pendingIncidents, desc: "Active network blockages", icon: ShieldAlert, color: "text-red-400", filter: "incidents" },
          { key: "openSupportTickets", title: "Open Tickets", val: stats?.openSupportTickets, desc: "Customer help tickets", icon: Mail, color: "text-purple-400", filter: "tickets" },
          { key: "pendingUserReviews", title: "Pending Reviews", val: stats?.pendingUserReviews, desc: "KYC approvals waiting", icon: Users, color: "text-amber-400", filter: "reviews" },
          { key: "threatsWaitingReview", title: "Threats to Review", val: stats?.threatsWaitingReview, desc: "Malicious scans logged", icon: AlertTriangle, color: "text-orange-400", filter: "threats" },
          { key: "resolvedToday", title: "Resolved Today", val: stats?.resolvedToday, desc: "SOC incident targets hit", icon: ShieldCheck, color: "text-emerald-400", filter: "resolved" }
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.key}
              onClick={() => setActiveFilterCard(activeFilterCard === card.filter ? null : card.filter)}
              className={`p-4 rounded-xl border cursor-pointer transition-all duration-300 ${
                activeFilterCard === card.filter 
                  ? "bg-slate-800/80 border-cyan-500 scale-102 shadow-[0_0_15px_rgba(34,211,238,0.15)]" 
                  : "border-slate-800 bg-[#1E293B]/40 hover:border-slate-700 glass-panel"
              }`}
            >
              <div className="flex justify-between items-start mb-2">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-2xl font-mono font-bold text-slate-100">{card.val ?? 0}</div>
              <p className="text-[9px] text-slate-400 mt-1">{card.desc}</p>
            </div>
          );
        })}
      </div>

      {/* 🚨 3. PRIORITY ACTIONS */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
          <ShieldIcon className="w-4 h-4 text-rose-500 animate-pulse" /> Critical Priority Triage Feed
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {/* Incidents priority */}
          <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 space-y-3">
            <h4 className="text-xs font-bold text-red-400 flex items-center gap-1"><AlertOctagon className="w-3.5 h-3.5" /> Critical Incidents</h4>
            <div className="space-y-2 min-h-24 max-h-48 overflow-y-auto font-mono text-[10px]">
              {priorityActions?.criticalIncidents?.map((inc: any) => (
                <div key={inc.id} className="p-2 border-b border-slate-900 flex justify-between items-center hover:bg-slate-900/40 rounded transition">
                  <div className="truncate max-w-[150px]">
                    <span className="text-slate-200 font-bold">{inc.incident_id}</span>
                    <p className="text-slate-400 text-[9px] truncate">{inc.title}</p>
                  </div>
                  <button onClick={() => handleIncidentStatus(inc.id, "Resolved")} className="px-2 py-0.5 rounded bg-emerald-600/20 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-600 hover:text-white transition">Resolve</button>
                </div>
              ))}
              {(!priorityActions?.criticalIncidents || priorityActions.criticalIncidents.length === 0) && (
                <div className="text-slate-600 text-center py-6">No critical incidents registered.</div>
              )}
            </div>
          </div>

          {/* Tickets priority */}
          <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 space-y-3">
            <h4 className="text-xs font-bold text-purple-400 flex items-center gap-1"><Mail className="w-3.5 h-3.5" /> High Priority Support</h4>
            <div className="space-y-2 min-h-24 max-h-48 overflow-y-auto font-mono text-[10px]">
              {priorityActions?.highPriorityTickets?.map((t: any) => (
                <div key={t.id} className="p-2 border-b border-slate-900 flex justify-between items-center hover:bg-slate-900/40 rounded transition">
                  <div className="truncate max-w-[150px]">
                    <span className="text-slate-200 font-bold">{t.ticket_id}</span>
                    <p className="text-slate-400 text-[9px] truncate">{t.subject}</p>
                  </div>
                  <button onClick={() => handleRedirect("admin-support")} className="px-2 py-0.5 rounded bg-purple-600/20 text-purple-400 border border-purple-500/20 hover:bg-purple-600 hover:text-white transition">Triage</button>
                </div>
              ))}
              {(!priorityActions?.highPriorityTickets || priorityActions.highPriorityTickets.length === 0) && (
                <div className="text-slate-600 text-center py-6">No high priority tickets open.</div>
              )}
            </div>
          </div>

          {/* Verification waiting */}
          <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 space-y-3">
            <h4 className="text-xs font-bold text-amber-400 flex items-center gap-1"><Users className="w-3.5 h-3.5" /> Users Verification</h4>
            <div className="space-y-2 min-h-24 max-h-48 overflow-y-auto font-mono text-[10px]">
              {priorityActions?.usersWaitingVerification?.map((u: any) => (
                <div key={u.id} className="p-2 border-b border-slate-900 flex justify-between items-center hover:bg-slate-900/40 rounded transition">
                  <div className="truncate max-w-[130px]">
                    <span className="text-slate-200 font-bold">{u.username}</span>
                    <p className="text-slate-400 text-[9px] truncate">{u.email}</p>
                  </div>
                  <div className="flex gap-1.5">
                    <button onClick={() => handleUserReview(u.id, "active")} className="px-1.5 py-0.5 rounded bg-emerald-600/20 text-emerald-400 hover:bg-emerald-600 hover:text-white transition">Approve</button>
                    <button onClick={() => handleUserReview(u.id, "blocked")} className="px-1.5 py-0.5 rounded bg-red-600/20 text-red-400 hover:bg-red-600 hover:text-white transition">Block</button>
                  </div>
                </div>
              ))}
              {(!priorityActions?.usersWaitingVerification || priorityActions.usersWaitingVerification.length === 0) && (
                <div className="text-slate-600 text-center py-6">No users waiting review.</div>
              )}
            </div>
          </div>
        </div>

        {/* Suspicious Logs Breakdown */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-800/60 pt-4">
          {[
            { title: "Suspicious Files", data: priorityActions?.suspiciousFiles, color: "text-purple-400" },
            { title: "Suspicious Emails", data: priorityActions?.suspiciousEmails, color: "text-blue-400" },
            { title: "Suspicious URLs", data: priorityActions?.suspiciousUrls, color: "text-cyan-400" }
          ].map((item, idx) => (
            <div key={idx} className="p-3 bg-slate-950/20 border border-slate-800/50 rounded-xl space-y-2 text-[10px] font-mono">
              <span className={`font-bold ${item.color}`}>{item.title}</span>
              <div className="space-y-1 max-h-36 overflow-y-auto text-slate-400">
                {item.data?.map((f: any) => (
                  <div key={f.id} className="flex justify-between py-1 border-b border-slate-900/60">
                    <span className="truncate max-w-[140px] text-slate-300">{f.threat_name}</span>
                    <span className="text-red-400 font-bold">{f.risk_score}%</span>
                  </div>
                ))}
                {(!item.data || item.data.length === 0) && <div className="text-slate-600 py-3 text-center">Clean scan records.</div>}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 🛡️ 4. LIVE SECURITY QUEUE */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
        <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 justify-between">
          <span className="flex items-center gap-2"><Activity className="w-4 h-4 text-cyan-400" /> Live Threat Operations Monitor</span>
          <span className="text-[10px] text-slate-500 font-mono">Real-Time Threat Vector Feed</span>
        </h3>
        
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="text-[10px] text-slate-500 uppercase font-semibold border-b border-slate-800">
              <tr>
                <th className="pb-2">Threat Vector</th>
                <th className="pb-2">Type</th>
                <th className="pb-2">Source / Sender</th>
                <th className="pb-2">Risk</th>
                <th className="pb-2">Severity</th>
                <th className="pb-2">Detected</th>
                <th className="pb-2">Status</th>
                <th className="pb-2 text-right">Containment Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {liveQueue.map((threat) => (
                <tr key={threat.id} className="hover:bg-slate-800/10 transition">
                  <td className="py-2.5 text-slate-200 truncate max-w-[150px] font-bold">{threat.threat_name}</td>
                  <td className="py-2.5 text-blue-400 uppercase text-[9px]">{threat.threat_type}</td>
                  <td className="py-2.5 text-slate-300 truncate max-w-[140px]">{threat.detected_by || "System"}</td>
                  <td className="py-2.5 font-bold text-slate-100">{threat.risk_score}%</td>
                  <td className="py-2.5">
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold border ${
                      threat.severity === "Critical" ? "bg-red-500/10 text-red-400 border-red-500/20 animate-pulse" :
                      threat.severity === "High" ? "bg-orange-500/10 text-orange-400 border-orange-500/20" :
                      threat.severity === "Medium" ? "bg-yellow-500/10 text-yellow-400 border-yellow-500/20" :
                      "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
                    }`}>{threat.severity}</span>
                  </td>
                  <td className="py-2.5 text-slate-400 text-[10px]">{new Date(threat.detected_time).toLocaleTimeString()}</td>
                  <td className="py-2.5">
                    <span className={`text-[9px] font-bold ${
                      threat.status === "Resolved" ? "text-emerald-400" :
                      threat.status === "Blocked" ? "text-red-400" :
                      "text-amber-400 animate-pulse"
                    }`}>{threat.status}</span>
                  </td>
                  <td className="py-2.5 text-right space-x-1.5">
                    <button onClick={() => handleThreatAction(threat.id, "Investigate")} className="px-2 py-0.5 rounded bg-blue-600/10 hover:bg-blue-600 text-blue-400 hover:text-white border border-blue-500/20 transition cursor-pointer text-[9px]">Investigate</button>
                    <button onClick={() => handleThreatAction(threat.id, "Resolve")} className="px-2 py-0.5 rounded bg-emerald-600/10 hover:bg-emerald-600 text-emerald-400 hover:text-white border border-emerald-500/20 transition cursor-pointer text-[9px]">Resolve</button>
                  </td>
                </tr>
              ))}
              {liveQueue.length === 0 && (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-600 font-mono">No security threat logs found.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* 👥 5. USER REVIEW PANEL */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Users2 className="w-4 h-4 text-amber-400" /> Identity Operations Control Panel
          </h3>
          
          <div className="space-y-3 font-mono text-xs">
            <div className="border-b border-slate-800 pb-2">
              <span className="text-[10px] text-slate-500 font-bold uppercase">Pending Registration Approvals</span>
            </div>
            {userReview?.pendingUsers?.map((u: any) => (
              <div key={u.id} className="p-3 bg-slate-950/20 border border-slate-800/60 rounded-xl flex justify-between items-center">
                <div>
                  <span className="font-bold text-slate-200">{u.username}</span>
                  <p className="text-[10px] text-slate-500">{u.email}</p>
                </div>
                <div className="space-x-1.5">
                  <button onClick={() => handleUserReview(u.id, "active")} className="px-2 py-1 rounded bg-emerald-600 text-white font-bold transition text-[10px] cursor-pointer">Approve</button>
                  <button onClick={() => handleUserReview(u.id, "blocked")} className="px-2 py-1 rounded bg-slate-800 hover:bg-red-600 text-slate-400 hover:text-white font-bold transition text-[10px] cursor-pointer">Suspend</button>
                </div>
              </div>
            ))}
            {(!userReview?.pendingUsers || userReview.pendingUsers.length === 0) && (
              <div className="text-center py-4 text-slate-600 text-[10px]">No pending users in verification queue.</div>
            )}

            <div className="border-b border-slate-800 pt-2 pb-2">
              <span className="text-[10px] text-slate-500 font-bold uppercase">Blocked Accounts / Failed Attempts</span>
            </div>
            <div className="space-y-1.5 text-[10px]">
              {userReview?.suspiciousLogins?.map((sl: any, idx: number) => (
                <div key={idx} className="flex justify-between py-1.5 border-b border-slate-900 text-slate-400 hover:text-slate-200">
                  <span>Username: <b>{sl.username}</b> (IP: {sl.ip_address || "Unknown"})</span>
                  <span className="text-red-400 font-bold">Failed Login</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* 🎫 6. SUPPORT OVERVIEW */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Mail className="w-4 h-4 text-purple-400" /> Active SOC Support Cases
          </h3>
          
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="text-[10px] text-slate-500 uppercase font-semibold border-b border-slate-800">
                <tr>
                  <th className="pb-2">Case ID</th>
                  <th className="pb-2">Subject</th>
                  <th className="pb-2">Priority</th>
                  <th className="pb-2">Status</th>
                  <th className="pb-2">Assigned Agent</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {supportData?.recentTickets?.slice(0, 6).map((ticket: any) => (
                  <tr key={ticket.id} className="hover:bg-slate-800/10">
                    <td className="py-2 text-[10px] text-purple-400 font-bold">{ticket.ticket_id}</td>
                    <td className="py-2 text-slate-200 truncate max-w-[130px]">{ticket.subject}</td>
                    <td className="py-2">
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold border ${
                        ticket.priority === "Critical" ? "bg-red-500/10 text-red-400 border-red-500/20" :
                        ticket.priority === "High" ? "bg-orange-500/10 text-orange-400 border-orange-500/20" :
                        "bg-blue-500/10 text-blue-400 border-blue-500/20"
                      }`}>{ticket.priority}</span>
                    </td>
                    <td className="py-2 text-slate-300">{ticket.status}</td>
                    <td className="py-2 text-slate-500 text-[10px] truncate max-w-[100px]">{ticket.assigned_agent}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* ⚠️ 7. INCIDENT OVERVIEW */}
        <div className="lg:col-span-1 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <AlertOctagon className="w-4 h-4 text-red-500" /> Active Incidents
          </h3>
          
          <div className="space-y-3 font-mono text-[10px]">
            {incidentData?.recentIncidents?.slice(0, 4).map((inc: any) => (
              <div key={inc.id} className="p-3 bg-slate-950/20 border border-slate-800/50 rounded-xl space-y-2">
                <div className="flex justify-between items-center">
                  <span className="font-bold text-slate-100">{inc.incident_id}</span>
                  <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                    inc.status === "Active" ? "bg-red-500/10 text-red-400" :
                    inc.status === "Escalated" ? "bg-orange-500/10 text-orange-400" :
                    "bg-emerald-500/10 text-emerald-400"
                  }`}>{inc.status}</span>
                </div>
                <h4 className="text-slate-300 font-bold">{inc.title}</h4>
                <p className="text-slate-400 leading-relaxed">{inc.description}</p>
                <div className="flex justify-between items-center text-[9px] pt-1">
                  <span className="text-slate-500">Severity: <b>{inc.severity}</b></span>
                  <div className="space-x-1.5">
                    {inc.status !== "Resolved" && (
                      <button onClick={() => handleIncidentStatus(inc.id, "Resolved")} className="px-2 py-0.5 rounded bg-emerald-600 text-white transition font-bold cursor-pointer">Resolve</button>
                    )}
                    {inc.status === "Active" && (
                      <button onClick={() => handleIncidentStatus(inc.id, "Escalated")} className="px-2 py-0.5 rounded bg-amber-600 text-white transition font-bold cursor-pointer">Escalate</button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 📈 8. OPERATIONS ANALYTICS */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-6">
          <h3 className="text-sm font-bold text-slate-200">Operations Analytics Trends</h3>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Threat Trend Bar Chart */}
            <div className="space-y-2">
              <span className="text-[10px] text-slate-500 font-bold uppercase font-mono">Threat Trend (6 Months)</span>
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={charts?.threatTrend || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                    <XAxis dataKey="month" stroke="#94a3b8" fontSize={9} />
                    <YAxis stroke="#94a3b8" fontSize={9} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                    <Bar dataKey="threats" fill="#ef4444" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Tickets Trend Line Chart */}
            <div className="space-y-2">
              <span className="text-[10px] text-slate-500 font-bold uppercase font-mono">Support Tickets Trend</span>
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={charts?.ticketTrend || []}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                    <XAxis dataKey="month" stroke="#94a3b8" fontSize={9} />
                    <YAxis stroke="#94a3b8" fontSize={9} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                    <Line type="monotone" dataKey="tickets" stroke="#a855f7" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Incident Category Pie */}
          <div className="border-t border-slate-800/60 pt-4 flex flex-col md:flex-row items-center gap-6 justify-around">
            <div className="space-y-1 text-center md:text-left">
              <span className="text-[10px] text-slate-500 font-bold uppercase font-mono">Threat Classification Ratio</span>
              <p className="text-xs text-slate-400 max-w-xs leading-relaxed">Percentage attribution of detected network threat classifications from machine learning detectors.</p>
            </div>
            <div className="h-28 w-44">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={charts?.incidentCategories || []}
                    cx="50%"
                    cy="50%"
                    innerRadius={20}
                    outerRadius={40}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {(charts?.incidentCategories || []).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="grid grid-cols-2 gap-2 text-[9px] font-mono">
              {(charts?.incidentCategories || []).map((entry: any, index: number) => (
                <div key={index} className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: COLORS[index % COLORS.length] }} />
                  <span className="text-slate-400 capitalize">{entry.name}:</span>
                  <span className="text-slate-200 font-bold">{entry.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* 📋 9. MY ASSIGNED TASKS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-blue-400" /> My Assigned SOC Operations Tasks
          </h3>
          
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="text-[10px] text-slate-500 uppercase font-semibold border-b border-slate-800">
                <tr>
                  <th className="pb-2">Task Details</th>
                  <th className="pb-2">Priority</th>
                  <th className="pb-2">Due Date</th>
                  <th className="pb-2">Status</th>
                  <th className="pb-2 text-right">Job Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {assignedTasks.map((task) => (
                  <tr key={task.id} className="hover:bg-slate-800/10">
                    <td className="py-2.5 text-slate-200 truncate max-w-[180px] font-semibold">{task.task_name}</td>
                    <td className="py-2.5">
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold border ${
                        task.priority === "Critical" ? "bg-red-500/10 text-red-400 border-red-500/20" :
                        task.priority === "High" ? "bg-orange-500/10 text-orange-400 border-orange-500/20" :
                        task.priority === "Medium" ? "bg-yellow-500/10 text-yellow-400 border-yellow-500/20" :
                        "bg-blue-500/10 text-blue-400 border-blue-500/20"
                      }`}>{task.priority}</span>
                    </td>
                    <td className="py-2.5 text-slate-400 text-[10px]">{new Date(task.due_date).toLocaleDateString()}</td>
                    <td className="py-2.5">
                      <span className={`text-[9px] font-bold ${
                        task.status === "Completed" ? "text-emerald-400" :
                        task.status === "In Progress" ? "text-cyan-400" :
                        task.status === "Escalated" ? "text-red-450" :
                        "text-slate-400"
                      }`}>{task.status}</span>
                    </td>
                    <td className="py-2.5 text-right space-x-1.5">
                      {task.status === "Open" && (
                        <button onClick={() => handleTaskAction(task.id, "In Progress")} className="px-2 py-0.5 rounded bg-cyan-600/20 text-cyan-400 border border-cyan-500/20 hover:bg-cyan-600 hover:text-white transition cursor-pointer text-[9px]">Accept</button>
                      )}
                      {task.status === "In Progress" && (
                        <button onClick={() => handleTaskAction(task.id, "Completed")} className="px-2 py-0.5 rounded bg-emerald-600/20 text-emerald-400 border border-emerald-500/20 hover:bg-emerald-600 hover:text-white transition cursor-pointer text-[9px]">Complete</button>
                      )}
                      {task.status !== "Completed" && task.status !== "Escalated" && (
                        <button onClick={() => handleTaskAction(task.id, "Escalated")} className="px-2 py-0.5 rounded bg-red-600/10 hover:bg-red-650 text-red-400 hover:text-white border border-red-500/20 transition cursor-pointer text-[9px]">Escalate</button>
                      )}
                    </td>
                  </tr>
                ))}
                {assignedTasks.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-600 font-mono">No tasks assigned to this administrative profile.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* 🔔 10. RECENT ACTIVITY */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Clock className="w-4 h-4 text-cyan-400" /> Recent Security Action Audit Log
          </h3>
          
          <div className="space-y-3 font-mono text-[10px] max-h-60 overflow-y-auto pr-1">
            {recentActivity.map((log: any) => (
              <div key={log.id} className="p-2 border-b border-slate-900 flex justify-between items-start hover:bg-slate-900/10">
                <div className="space-y-1">
                  <span className="font-bold text-slate-300">{log.action}</span>
                  <p className="text-slate-500 text-[9px] leading-relaxed">{log.details}</p>
                </div>
                <div className="text-right text-slate-500">
                  <span>{new Date(log.created_at).toLocaleTimeString()}</span>
                  <p className="text-[9px]">{log.username || "System"}</p>
                </div>
              </div>
            ))}
            {recentActivity.length === 0 && (
              <div className="text-slate-600 py-10 text-center">No logs generated.</div>
            )}
          </div>
        </div>
      </div>

      {/* ⚡ 11. QUICK ACTIONS */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">SOC Agent Hotkeys</h3>
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: "Review Threat Log", tab: "live-feed", color: "text-red-400", icon: ShieldAlert },
            { label: "Open Help Ticket", tab: "admin-support", color: "text-purple-400", icon: Mail },
            { label: "Investigate Incident", tab: "scan-history", color: "text-orange-400", icon: AlertTriangle },
            { label: "Verify User Accounts", tab: "users", color: "text-amber-400", icon: Users },
            { label: "System Diagnostics", tab: "system-health", color: "text-cyan-400", icon: Cpu },
            { label: "Security Analytics", tab: "threat-analytics", color: "text-emerald-400", icon: Activity }
          ].map((act, idx) => {
            const Icon = act.icon;
            return (
              <button
                key={idx}
                onClick={() => handleRedirect(act.tab)}
                className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102 hover:shadow-[0_0_10px_rgba(59,130,246,0.05)]"
              >
                <Icon className={`w-5 h-5 ${act.color}`} />
                <span className="font-mono text-[9px] text-center">{act.label}</span>
              </button>
            );
          })}
        </div>
      </div>
      
    </div>
  );
}
