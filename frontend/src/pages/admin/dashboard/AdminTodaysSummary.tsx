import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  BarChart, Bar, LineChart, Line, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer
} from "recharts";
import {
  Users, ShieldAlert, ShieldCheck, ShieldX, Activity, RefreshCw, Cpu, Database,
  Download, CheckCircle, Shield, Eye, HelpCircle, Check, AlertTriangle, X,
  ArrowUpRight, Clock, AlertOctagon, Mail, FileText, Key, Printer, FileSpreadsheet,
  ArrowRight, ShieldAlert as ShieldIcon
} from "lucide-react";

export default function AdminTodaysSummary() {
  const { token, user } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);

  // Toast Helper
  const showToast = (message: string, type: "success" | "error" = "success") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  // Fetch Daily Summary Data
  const loadDailySummary = async (showPulse = false) => {
    try {
      if (showPulse) setRefreshing(true);
      const res = await fetch(`${API_BASE}/api/admin/operations/daily-summary`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const json = await res.json();
        setData(json);
      } else {
        throw new Error("Failed to load today's operational summary.");
      }
    } catch (err: any) {
      console.error(err);
      showToast(err.message || "Error contacting security gateway.", "error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  // Poll daily summary data every 60 seconds
  useEffect(() => {
    if (token) {
      loadDailySummary();
      const timer = setInterval(() => {
        loadDailySummary(true);
      }, 60000);
      return () => clearInterval(timer);
    }
  }, [token]);

  // Handle Export File (PDF or Excel)
  const handleExport = (format: "pdf" | "excel") => {
    try {
      const url = `${API_BASE}/api/admin/operations/export-daily-summary?format=${format}&token=${token}`;
      window.open(url, "_blank");
      showToast(`Exporting today's summary as ${format.toUpperCase()}...`);
    } catch (err) {
      showToast("Error exporting report.", "error");
    }
  };

  // Switch SPA Tabs via custom dispatch event
  const handleRedirect = (tabId: string) => {
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  // Handle Quick Incident Resolution Demo
  const handleIncidentResolve = async (incidentIdStr: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/admin/operations/incidents/${incidentIdStr}/status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: "Resolved" })
      });
      if (res.ok) {
        showToast(`Incident ${incidentIdStr} marked as Resolved.`);
        loadDailySummary();
      } else {
        const errData = await res.json();
        showToast(errData.detail || "Error resolving incident.", "error");
      }
    } catch (err) {
      showToast("Network error resolving incident.", "error");
    }
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Decrypting today's executive operational summary...</p>
      </div>
    );
  }

  const COLORS = ["#3b82f6", "#10b981", "#ef4444", "#a855f7", "#f59e0b"];

  return (
    <div className="space-y-6 relative text-slate-200">
      {/* Toast HUD */}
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
          <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / Today's Summary</div>
          <h1 className="text-2xl font-bold text-slate-100 mt-1">Today's Summary</h1>
          <div className="flex items-center gap-4 mt-2 font-mono text-[10px] text-slate-400">
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" /> Current Shift: <b className="text-emerald-400">{data?.shift}</b></span>
            <span>•</span>
            <span>Date: <b className="text-blue-400">{data?.date}</b></span>
            <span>•</span>
            <span>Last Updated: <b>{data?.lastUpdated}</b></span>
            {refreshing && <span className="text-cyan-400 animate-pulse">(Auto-Sync Active)</span>}
          </div>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={() => loadDailySummary(true)}
            disabled={refreshing}
            className="h-9 px-3.5 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} /> Refresh
          </button>
          <button
            onClick={() => handleExport("pdf")}
            className="h-9 px-3.5 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <Printer className="w-3.5 h-3.5 text-cyan-400" /> Export PDF
          </button>
          <button
            onClick={() => handleExport("excel")}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" /> Export Excel
          </button>
        </div>
      </div>

      {/* 📊 2. TODAY'S KPI CARDS */}
      <div className="grid grid-cols-1 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          { key: "threatsReviewed", title: "Threats Reviewed", val: data?.kpis?.threatsReviewed, desc: "Scans mitigated", icon: ShieldCheck, color: "text-emerald-400", redirect: "live-feed" },
          { key: "incidentsResolved", title: "Incidents Resolved", val: data?.kpis?.incidentsResolved, desc: "Incidents completed", icon: ShieldX, color: "text-red-400", redirect: "dashboard" },
          { key: "ticketsClosed", title: "Tickets Closed", val: data?.kpis?.ticketsClosed, desc: "Support queries closed", icon: Mail, color: "text-purple-400", redirect: "admin-support" },
          { key: "usersVerified", title: "Users Verified", val: data?.kpis?.usersVerified, desc: "SOC credentials verified", icon: Users, color: "text-cyan-400", redirect: "users" },
          { key: "investigations", title: "Investigations Completed", val: data?.kpis?.investigationsCompleted, desc: "Threat vectors fully resolved", icon: Cpu, color: "text-amber-400", redirect: "xai-engine" },
          { key: "avgResponse", title: "Avg Response Time", val: data?.kpis?.avgResponseTime, desc: "Time to trigger actions", icon: Clock, color: "text-blue-400", redirect: "live-feed" }
        ].map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.key}
              onClick={() => handleRedirect(card.redirect)}
              className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 hover:border-slate-700 cursor-pointer transition-all duration-300 hover:scale-102 glass-panel"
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

      {/* 🚨 3. TODAY'S HIGHLIGHTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Triage Column */}
        <div className="lg:col-span-2 space-y-6">
          <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
              <ShieldIcon className="w-4 h-4 text-rose-500 animate-pulse" /> Today's Critical Operations Highlights
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 space-y-3">
                <h4 className="text-xs font-bold text-red-400 flex items-center gap-1"><AlertOctagon className="w-3.5 h-3.5" /> Highest Risk Incident</h4>
                {data?.highlights?.highestRiskIncident ? (
                  <div className="space-y-2 font-mono text-[10px]">
                    <div className="flex justify-between items-center bg-slate-900/60 p-2.5 rounded border border-slate-800">
                      <div>
                        <span className="text-slate-200 font-bold">{data.highlights.highestRiskIncident.id}</span>
                        <p className="text-slate-400 text-[9px] mt-0.5 truncate max-w-[170px]">{data.highlights.highestRiskIncident.title}</p>
                      </div>
                      <button
                        onClick={() => handleIncidentResolve(data.highlights.highestRiskIncident.id)}
                        className="px-2 py-1 rounded bg-red-500/10 text-red-400 border border-red-500/20 hover:bg-red-500 hover:text-white transition-all text-[9px] font-bold"
                      >
                        Resolve
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 py-4 text-center">No critical incidents registered today.</p>
                )}
              </div>

              <div className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 space-y-3">
                <h4 className="text-xs font-bold text-purple-400 flex items-center gap-1"><Mail className="w-3.5 h-3.5" /> Top Priority Ticket</h4>
                {data?.highlights?.topPriorityTicket ? (
                  <div className="space-y-2 font-mono text-[10px]">
                    <div className="flex justify-between items-center bg-slate-900/60 p-2.5 rounded border border-slate-800">
                      <div>
                        <span className="text-slate-200 font-bold">{data.highlights.topPriorityTicket.id}</span>
                        <p className="text-slate-400 text-[9px] mt-0.5 truncate max-w-[170px]">{data.highlights.topPriorityTicket.subject}</p>
                      </div>
                      <button
                        onClick={() => handleRedirect("admin-support")}
                        className="px-2 py-1 rounded bg-purple-500/10 text-purple-400 border border-purple-500/20 hover:bg-purple-600 hover:text-white transition-all text-[9px] font-bold"
                      >
                        Triage
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="text-xs text-slate-500 py-4 text-center">No open critical support tickets.</p>
                )}
              </div>
            </div>
          </div>

          {/* 🛡️ 4. TODAY'S SECURITY SUMMARY */}
          <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
              <Database className="w-4 h-4 text-cyan-400" /> Today's Security Threat Classifications
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500">
                    <th className="py-2.5 font-bold uppercase">Threat Type</th>
                    <th className="py-2.5 font-bold uppercase text-center">Detected</th>
                    <th className="py-2.5 font-bold uppercase text-center text-emerald-400">Resolved</th>
                    <th className="py-2.5 font-bold uppercase text-center text-amber-400">Pending</th>
                    <th className="py-2.5 font-bold uppercase text-center text-red-400">Blocked</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 text-slate-300">
                  {data?.securitySummary?.map((row: any) => (
                    <tr key={row.type} className="hover:bg-slate-900/30 transition">
                      <td className="py-3 font-semibold text-slate-200">{row.type}</td>
                      <td className="py-3 text-center">{row.detected}</td>
                      <td className="py-3 text-center text-emerald-400">{row.resolved}</td>
                      <td className="py-3 text-center text-amber-400">{row.pending}</td>
                      <td className="py-3 text-center text-red-400">{row.blocked}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Highlights Side Panel */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-5">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-amber-500 animate-pulse" /> Operational Highlights
          </h3>
          <div className="space-y-4 font-mono text-xs">
            {[
              { label: "Critical Threats Logged", val: data?.highlights?.criticalThreats, desc: "Severe threats tracked today", icon: ShieldAlert, color: "text-red-400" },
              { label: "Most Active SOC Analyst", val: data?.highlights?.mostActiveUser, desc: "Team activity driver", icon: Users, color: "text-cyan-400" },
              { label: "Fastest Attack Mitigation", val: data?.highlights?.fastestResolution, desc: "Playbook response duration", icon: Clock, color: "text-emerald-400" },
              { label: "Pending Critical Items", val: data?.highlights?.pendingCriticalItems, desc: "Triage backlog count", icon: AlertTriangle, color: "text-amber-400" }
            ].map((h, i) => {
              const Icon = h.icon;
              return (
                <div key={i} className="p-3 bg-slate-950/40 rounded-xl border border-slate-900 flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-slate-900 border border-slate-800">
                    <Icon className={`w-4 h-4 ${h.color}`} />
                  </div>
                  <div>
                    <span className="text-[10px] text-slate-500 block uppercase tracking-wider">{h.label}</span>
                    <span className="font-bold text-slate-200">{h.val}</span>
                    <p className="text-[9px] text-slate-400 font-sans">{h.desc}</p>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* 👥 5. USER ACTIVITY SUMMARY */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
          <Users className="w-4 h-4 text-cyan-400" /> Operator & User Accounts Activity
        </h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {[
            { label: "New Registrations Today", val: data?.userActivity?.newUsers, desc: "Operator records created", color: "border-blue-500/20 text-blue-400" },
            { label: "Accounts Verified Today", val: data?.userActivity?.verifiedUsers, desc: "KYC verifications approved", color: "border-emerald-500/20 text-emerald-400" },
            { label: "Locked Accounts (Blocked)", val: data?.userActivity?.lockedAccounts, desc: "Brute-force security locks", color: "border-red-500/20 text-red-400" },
            { label: "Suspicious Logins Detected", val: data?.userActivity?.suspiciousLogins, desc: "Failed password attempts", color: "border-orange-500/20 text-orange-400" },
            { label: "Password Reset Requests", val: data?.userActivity?.passwordResets, desc: "SMTP recovery tokens", color: "border-purple-500/20 text-purple-400" }
          ].map((act, idx) => (
            <div key={idx} className={`p-4 bg-slate-950/40 rounded-xl border border-slate-900 text-center ${act.color}`}>
              <div className="text-2xl font-bold font-mono">{act.val ?? 0}</div>
              <span className="text-[10px] text-slate-400 font-bold block mt-1 uppercase tracking-wide leading-tight">{act.label}</span>
              <p className="text-[9px] text-slate-500 mt-1 font-sans">{act.desc}</p>
            </div>
          ))}
        </div>
      </div>

      {/* 🎫 6. SUPPORT SUMMARY & ⚠️ 7. INCIDENT SUMMARY */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Support Section */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <div className="flex justify-between items-center">
            <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
              <Mail className="w-4 h-4 text-purple-400" /> Today's Support Summary
            </h3>
            <button onClick={() => handleRedirect("admin-support")} className="text-[10px] font-mono text-purple-400 hover:text-purple-300 flex items-center gap-0.5">
              Manage Tickets <ArrowRight className="w-3 h-3" />
            </button>
          </div>
          <div className="grid grid-cols-4 gap-3">
            {[
              { label: "New Tickets", val: data?.supportSummary?.newTickets, color: "text-blue-400" },
              { label: "Resolved Today", val: data?.supportSummary?.resolvedTickets, color: "text-emerald-400" },
              { label: "Pending Issues", val: data?.supportSummary?.pendingTickets, color: "text-amber-400" },
              { label: "Avg Resolution", val: data?.supportSummary?.avgResolutionTime, color: "text-purple-400" }
            ].map((ticket, i) => (
              <div key={i} className="p-2.5 bg-slate-950/40 rounded-xl border border-slate-900 text-center">
                <div className={`text-base font-bold font-mono ${ticket.color}`}>{ticket.val ?? 0}</div>
                <span className="text-[9px] text-slate-400 font-bold block mt-0.5 leading-tight">{ticket.label}</span>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto pt-2">
            <table className="w-full text-left border-collapse text-[10px] font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2 font-bold uppercase">Ticket ID</th>
                  <th className="py-2 font-bold uppercase">Subject</th>
                  <th className="py-2 font-bold uppercase text-center">Priority</th>
                  <th className="py-2 font-bold uppercase text-center">Status</th>
                  <th className="py-2 font-bold uppercase text-right">Owner</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {data?.supportSummary?.recentTickets?.map((t: any) => (
                  <tr key={t.id} className="hover:bg-slate-900/30 transition">
                    <td className="py-2 font-bold text-slate-200">{t.id}</td>
                    <td className="py-2 max-w-[150px] truncate">{t.subject}</td>
                    <td className="py-2 text-center">
                      <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                        t.priority === "Critical" ? "bg-red-500/10 text-red-400 border border-red-500/20" :
                        t.priority === "High" ? "bg-orange-500/10 text-orange-400 border border-orange-500/20" :
                        "bg-slate-800 text-slate-400"
                      }`}>{t.priority}</span>
                    </td>
                    <td className="py-2 text-center text-slate-400">{t.status}</td>
                    <td className="py-2 text-right text-slate-400 truncate max-w-[80px]">{t.assignedAdmin}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Incidents Section */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-rose-500 animate-pulse" /> Incident Response Timeline
          </h3>
          <div className="grid grid-cols-4 gap-3">
            {[
              { label: "New Incidents", val: data?.incidentSummary?.newIncidents, color: "text-blue-400" },
              { label: "Resolved", val: data?.incidentSummary?.resolved, color: "text-emerald-400" },
              { label: "Escalated", val: data?.incidentSummary?.escalated, color: "text-orange-400" },
              { label: "Critical Items", val: data?.incidentSummary?.critical, color: "text-red-400" }
            ].map((inc, i) => (
              <div key={i} className="p-2.5 bg-slate-950/40 rounded-xl border border-slate-900 text-center">
                <div className={`text-base font-bold font-mono ${inc.color}`}>{inc.val ?? 0}</div>
                <span className="text-[9px] text-slate-400 font-bold block mt-0.5 leading-tight">{inc.label}</span>
              </div>
            ))}
          </div>

          {/* Timeline workflow */}
          <div className="relative pl-6 space-y-4 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
            {data?.incidentSummary?.timeline?.map((step: any, idx: number) => (
              <div key={idx} className="relative flex items-start gap-4 text-[10px]">
                <div className={`absolute -left-5 w-2 h-2 rounded-full border ${
                  idx === 0 ? "bg-red-500 border-red-400" :
                  idx === data.incidentSummary.timeline.length - 1 ? "bg-emerald-500 border-emerald-400" :
                  "bg-slate-900 border-slate-700"
                }`} />
                <span className="font-mono text-slate-500 font-bold">{step.time}</span>
                <span className="font-mono text-slate-300 font-semibold">{step.event}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 📈 8. TODAY'S ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Distribution Donut Chart */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Threat Distribution</h4>
          <div className="h-64 relative flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data?.analytics?.threatDistribution}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={5}
                  dataKey="value"
                >
                  {data?.analytics?.threatDistribution?.map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                  ))}
                </Pie>
                <ChartTooltip
                  contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "8px" }}
                  itemStyle={{ color: "#fff", fontSize: "10px" }}
                />
                <Legend formatter={(value) => <span className="text-[10px] font-mono text-slate-400">{value}</span>} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Hourly Threat Activity Line Chart */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Hourly Threat Ingestion</h4>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data?.analytics?.hourlyActivity}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155/30" />
                <XAxis dataKey="hour" stroke="#64748b" style={{ fontSize: "9px", fontFamily: "monospace" }} />
                <YAxis stroke="#64748b" style={{ fontSize: "9px", fontFamily: "monospace" }} />
                <ChartTooltip
                  contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "8px" }}
                  itemStyle={{ color: "#fff", fontSize: "10px" }}
                />
                <Line type="monotone" dataKey="count" stroke="#22d3ee" strokeWidth={2} dot={{ fill: "#06b6d4" }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Ticket Status Bar Chart */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Support Ticket Status</h4>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.analytics?.ticketStatus}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155/30" />
                <XAxis dataKey="status" stroke="#64748b" style={{ fontSize: "9px", fontFamily: "monospace" }} />
                <YAxis stroke="#64748b" style={{ fontSize: "9px", fontFamily: "monospace" }} />
                <ChartTooltip
                  contentStyle={{ backgroundColor: "#0f172a", border: "1px solid #334155", borderRadius: "8px" }}
                  itemStyle={{ color: "#fff", fontSize: "10px" }}
                />
                <Bar dataKey="count" fill="#a855f7" radius={[4, 4, 0, 0]}>
                  {data?.analytics?.ticketStatus?.map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={COLORS[(index + 2) % COLORS.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 📋 9. TEAM PERFORMANCE & 🔔 10. TODAY'S EVENTS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Team Performance Table */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Users className="w-4 h-4 text-cyan-400" /> Team Performance (Admin Subnet)
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2.5 font-bold uppercase">Admin Name</th>
                  <th className="py-2.5 font-bold uppercase text-center">Assigned</th>
                  <th className="py-2.5 font-bold uppercase text-center text-emerald-400">Completed</th>
                  <th className="py-2.5 font-bold uppercase text-center text-amber-400">Pending</th>
                  <th className="py-2.5 font-bold uppercase text-right">Avg Response</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 text-slate-300">
                {data?.teamPerformance?.map((row: any) => (
                  <tr key={row.name} className="hover:bg-slate-900/30 transition">
                    <td className="py-3 font-semibold text-slate-200">{row.name}</td>
                    <td className="py-3 text-center">{row.assigned}</td>
                    <td className="py-3 text-center text-emerald-400">{row.completed}</td>
                    <td className="py-3 text-center text-amber-400">{row.pending}</td>
                    <td className="py-3 text-right text-slate-400">{row.avgResponse}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Today's Events Timeline */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5">
            <Clock className="w-4 h-4 text-cyan-400" /> Today's Event Ledger Feed
          </h3>
          <div className="space-y-3 font-mono text-[10px] max-h-60 overflow-y-auto pr-1">
            {data?.events?.map((evt: any, i: number) => (
              <div key={i} className="flex justify-between items-center p-2 bg-slate-950/40 rounded border border-slate-900 hover:border-slate-800 transition">
                <div className="flex items-center gap-2">
                  <span className={`w-1.5 h-1.5 rounded-full ${
                    evt.type === "critical" ? "bg-red-500 animate-ping" :
                    evt.type === "success" ? "bg-emerald-400" :
                    evt.type === "warning" ? "bg-yellow-400" :
                    "bg-cyan-400"
                  }`} />
                  <span className="text-slate-300 font-semibold">{evt.event}</span>
                </div>
                <span className="text-slate-500 font-bold">{evt.time}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ⚡ 11. QUICK ACTIONS */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Quick Actions Control</h3>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: "Open Threat Queue", tab: "live-feed", icon: ShieldAlert, color: "hover:bg-red-500/10 hover:border-red-500/30 text-slate-300" },
            { label: "Open Incident Center", tab: "dashboard", icon: ShieldX, color: "hover:bg-rose-500/10 hover:border-rose-500/30 text-slate-300" },
            { label: "View Support Tickets", tab: "admin-support", icon: Mail, color: "hover:bg-purple-500/10 hover:border-purple-500/30 text-slate-300" },
            { label: "Review User KYC", tab: "users", icon: Users, color: "hover:bg-cyan-500/10 hover:border-cyan-500/30 text-slate-300" },
            { label: "Generate Daily Report", action: () => handleExport("pdf"), icon: FileText, color: "hover:bg-blue-500/10 hover:border-blue-500/30 text-slate-300 cursor-pointer" },
            { label: "Refresh Summary", action: () => loadDailySummary(true), icon: RefreshCw, color: "hover:bg-emerald-500/10 hover:border-emerald-500/30 text-slate-300 cursor-pointer" }
          ].map((act, idx) => (
            <button
              key={idx}
              onClick={act.action ? act.action : () => handleRedirect(act.tab!)}
              className={`p-3 rounded-xl border border-slate-855 bg-[#1E293B]/20 text-center flex flex-col items-center justify-center gap-1.5 transition-all text-[10px] font-bold ${act.color} cursor-pointer`}
            >
              <act.icon className="w-4 h-4 text-cyan-400" />
              <span>{act.label}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
