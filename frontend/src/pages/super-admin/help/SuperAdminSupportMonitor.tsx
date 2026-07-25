import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  ShieldCheck, BarChart3, TrendingUp, Users, ShieldAlert, Clock,
  Award, AlertTriangle, CheckCircle2, RefreshCw, FileText, Settings,
  Zap, Lock, Eye, ArrowUpRight, Check, Activity, Globe
} from "lucide-react";

interface SupportTicket {
  id: number;
  ticket_id: string;
  user_name?: string;
  category: string;
  subject: string;
  priority: string;
  status: string;
  assigned_agent: string;
  created_at: string;
}

export default function SuperAdminSupportMonitor() {
  const { token } = useAuth();

  const [loading, setLoading] = useState(false);
  const [tickets, setTickets] = useState<SupportTicket[]>([]);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  useEffect(() => {
    fetchSuperAdminSupportMetrics();
  }, [token]);

  const fetchSuperAdminSupportMetrics = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/support/tickets`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.tickets) setTickets(data.tickets);
      }
    } catch (e) {
      console.error("Super Admin metrics fetch error:", e);
    } finally {
      setLoading(false);
    }
  };

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const escalatedTickets = tickets.filter(
    (t) => t.priority === "Critical" || t.status === "Open"
  );

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8 text-slate-200 select-none">
      
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl bg-violet-950 border border-violet-500/50 text-violet-300 text-xs font-mono font-bold shadow-2xl flex items-center gap-2 animate-bounce">
          <CheckCircle2 className="w-5 h-5 text-violet-400" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* 🔷 SUPER ADMIN HEADER */}
      <div className="relative overflow-hidden rounded-2xl border border-violet-500/30 bg-gradient-to-r from-slate-950 via-[#0F172A] to-purple-950 p-8 shadow-2xl">
        <div className="absolute -right-16 -top-16 w-64 h-64 bg-purple-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-mono text-purple-400 mb-2">
              <span>Super Admin Portal</span>
              <span>/</span>
              <span className="text-white font-bold">Support Performance & SLA Governance</span>
            </div>
            <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
              <ShieldCheck className="w-8 h-8 text-purple-400 animate-pulse" />
              Global Support Telemetry & SLA Monitor
            </h1>
            <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
              Super Admin oversight center. Monitor support team agent performance, global SLA compliance, escalated high-severity incidents, and system-wide support configurations.
            </p>
          </div>

          <div className="flex items-center space-x-3 font-mono text-xs">
            <span className="px-3.5 py-2 rounded-xl border border-purple-500/40 bg-purple-500/10 text-purple-300 font-bold flex items-center gap-2">
              <Crown className="w-4 h-4 text-amber-400" /> SUPER ADMIN AUDIT MODE
            </span>
          </div>
        </div>
      </div>

      {/* 👑 SUPER ADMIN METRIC OVERVIEW */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 font-mono">
        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/70 flex items-center justify-between">
          <div>
            <span className="text-[11px] text-slate-400 uppercase font-semibold">Overall SLA Compliance</span>
            <div className="text-2xl font-extrabold text-emerald-400 mt-1">98.8%</div>
            <span className="text-[10px] text-emerald-400">Target &gt; 95%</span>
          </div>
          <div className="p-3 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            <TrendingUp className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/70 flex items-center justify-between">
          <div>
            <span className="text-[11px] text-slate-400 uppercase font-semibold">Avg Resolution Speed</span>
            <div className="text-2xl font-extrabold text-cyan-400 mt-1">1.4 Hours</div>
            <span className="text-[10px] text-cyan-400">Tier-2 Benchmark</span>
          </div>
          <div className="p-3 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
            <Clock className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/70 flex items-center justify-between">
          <div>
            <span className="text-[11px] text-slate-400 uppercase font-semibold">Escalated Incidents</span>
            <div className="text-2xl font-extrabold text-rose-400 mt-1">{escalatedTickets.length} Active</div>
            <span className="text-[10px] text-rose-400">Requires Admin Action</span>
          </div>
          <div className="p-3 rounded-xl bg-rose-500/10 text-rose-400 border border-rose-500/20">
            <ShieldAlert className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/70 flex items-center justify-between">
          <div>
            <span className="text-[11px] text-slate-400 uppercase font-semibold">Avg CSAT Rating</span>
            <div className="text-2xl font-extrabold text-amber-400 mt-1">4.92 / 5.0</div>
            <span className="text-[10px] text-amber-400">Based on 142 Reviews</span>
          </div>
          <div className="p-3 rounded-xl bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <Award className="w-6 h-6" />
          </div>
        </div>
      </div>

      {/* 👨💼 ADMIN SUPPORT PERFORMANCE SCOREBOARD */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4 font-mono text-xs">
        <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center justify-between">
          <span className="flex items-center gap-2">
            <Users className="w-5 h-5 text-purple-400" /> Support Admin Performance Scoreboard
          </span>
          <span className="text-xs text-purple-400 font-normal">Super Admin Oversight</span>
        </h2>

        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
              <tr>
                <th className="p-3">Support Admin Agent</th>
                <th className="p-3">Assigned Role</th>
                <th className="p-3">Resolved Tickets</th>
                <th className="p-3">Avg Response Time</th>
                <th className="p-3">CSAT Rating</th>
                <th className="p-3">SLA Compliance</th>
                <th className="p-3 text-right">Admin Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {[
                { name: "SOC Tier 2 Specialist", role: "Tier-2 Incident Handler", resolved: 48, avgTime: "11 Mins", csat: "4.95 / 5.0", sla: "99.2%", status: "🟢 Active Shift" },
                { name: "Admin Marcus", role: "SOC Operations Lead", resolved: 34, avgTime: "14 Mins", csat: "4.88 / 5.0", sla: "98.1%", status: "🟢 Active Shift" },
                { name: "Admin Maya", role: "AppSec Vulnerability Eng.", resolved: 29, avgTime: "16 Mins", csat: "4.90 / 5.0", sla: "97.8%", status: "🟢 Active Shift" },
                { name: "Admin David", role: "Threat Intel Analyst", resolved: 22, avgTime: "18 Mins", csat: "4.85 / 5.0", sla: "96.5%", status: "🟡 Standby" }
              ].map((a) => (
                <tr key={a.name} className="hover:bg-slate-800/40">
                  <td className="p-3 font-bold text-white">{a.name}</td>
                  <td className="p-3 text-slate-400">{a.role}</td>
                  <td className="p-3 text-emerald-400 font-bold">{a.resolved} Cases</td>
                  <td className="p-3 text-cyan-400 font-bold">{a.avgTime}</td>
                  <td className="p-3 text-amber-400 font-bold">{a.csat}</td>
                  <td className="p-3 text-emerald-400 font-bold">{a.sla}</td>
                  <td className="p-3 text-right font-bold text-emerald-400">{a.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 🚨 ESCALATED CRITICAL TICKETS QUEUE */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4 font-mono text-xs">
        <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center justify-between">
          <span className="flex items-center gap-2 text-rose-400">
            <ShieldAlert className="w-5 h-5 animate-pulse" /> Escalated & High Severity Tickets Queue
          </span>
          <span className="text-xs text-rose-400">{escalatedTickets.length} Escalations Pending</span>
        </h2>

        <div className="space-y-3">
          {escalatedTickets.length > 0 ? (
            escalatedTickets.map((t) => (
              <div key={t.id} className="p-4 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between">
                <div className="space-y-1">
                  <div className="flex items-center space-x-2">
                    <span className="font-bold text-rose-400">{t.ticket_id}</span>
                    <span className="text-slate-400">•</span>
                    <span className="text-white font-semibold font-sans">{t.subject}</span>
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Category: {t.category} | Assigned Admin: {t.assigned_agent}
                  </div>
                </div>

                <div className="flex items-center space-x-3">
                  <button
                    onClick={() => showToast(`Reassigned ticket #${t.ticket_id} to SOC Lead Admin Marcus`)}
                    className="px-3 py-1.5 rounded-lg bg-purple-600/20 text-purple-300 border border-purple-500/40 hover:bg-purple-600/30 font-bold transition cursor-pointer"
                  >
                    Reassign Admin
                  </button>
                </div>
              </div>
            ))
          ) : (
            <div className="p-6 text-center text-slate-500">
              No critical escalated tickets currently pending.
            </div>
          )}
        </div>
      </div>

      {/* ⚙️ GLOBAL SUPPORT SYSTEM CONFIGURATION (SUPER ADMIN ONLY) */}
      <div className="p-8 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-6 font-mono text-xs">
        <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center gap-2 border-b border-slate-800 pb-4">
          <Settings className="w-5 h-5 text-purple-400" /> Super Admin Global Support SLA Policy
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="space-y-2">
            <label className="font-bold text-slate-300 block">Critical Ticket SLA Target (Mins)</label>
            <input type="number" defaultValue={15} className="w-full h-10 px-3 rounded-xl bg-slate-950 border border-slate-700 text-white" />
          </div>

          <div className="space-y-2">
            <label className="font-bold text-slate-300 block">High Priority SLA Target (Hours)</label>
            <input type="number" defaultValue={1} className="w-full h-10 px-3 rounded-xl bg-slate-950 border border-slate-700 text-white" />
          </div>

          <div className="space-y-2">
            <label className="font-bold text-slate-300 block">Auto-Escalation Timeout (Hours)</label>
            <input type="number" defaultValue={4} className="w-full h-10 px-3 rounded-xl bg-slate-950 border border-slate-700 text-white" />
          </div>
        </div>

        <button
          onClick={() => showToast("Global Support SLA policies saved by Super Admin.")}
          className="px-6 py-3 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-bold transition cursor-pointer"
        >
          Save Global Support Policies
        </button>
      </div>

    </div>
  );
}

function Crown(props: any) {
  return (
    <svg {...props} xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M11.562 3.266a.5.5 0 0 1 .876 0L15.39 8.87a1 1 0 0 0 1.516.294L21.1 5.5a.5.5 0 0 1 .77.534L19.8 18.5a2 2 0 0 1-1.97 1.5H6.17a2 2 0 0 1-1.97-1.5L2.13 6.034a.5.5 0 0 1 .77-.534l4.194 3.664a1 1 0 0 0 1.516-.294z" />
    </svg>
  );
}
