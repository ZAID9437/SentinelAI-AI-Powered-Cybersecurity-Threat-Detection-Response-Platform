import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  LifeBuoy, MessageSquare, Bug, BarChart3, BookOpen, Settings as SettingsIcon,
  Shield, AlertTriangle, CheckCircle2, Clock, User, Users, Search, Filter,
  Send, Paperclip, Download, RefreshCw, X, Star, FileText, ChevronRight,
  TrendingUp, Activity, Lock, Plus, Trash2, Edit3, ShieldAlert, Cpu, Laptop,
  Check, ArrowRight, CornerDownRight, Zap, Bell, CheckSquare
} from "lucide-react";

interface TicketMessage {
  id: number;
  ticket_id: string;
  sender_type: "user" | "agent" | "system";
  sender_name: string;
  message: string;
  attachment_url?: string;
  attachment_name?: string;
  created_at: string;
}

interface SupportTicket {
  id: number;
  ticket_id: string;
  user_id: number;
  user_email?: string;
  user_name?: string;
  category: string;
  subject: string;
  priority: "Low" | "Medium" | "High" | "Critical";
  description: string;
  preferred_contact: "Email" | "Phone" | "In-App";
  status: "Open" | "Assigned" | "In Progress" | "Waiting User" | "Resolved" | "Closed";
  assigned_agent: string;
  internal_notes?: string;
  created_at: string;
  updated_at: string;
  messages?: TicketMessage[];
  rating?: number;
}

interface ProblemReport {
  id: number;
  report_id: string;
  user_id: number;
  user_name?: string;
  title: string;
  category: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  description: string;
  expected_behavior?: string;
  actual_behavior?: string;
  steps_to_reproduce?: string;
  status: "Submitted" | "Assigned" | "Investigating" | "Fix In Progress" | "Waiting for User" | "Resolved" | "Closed";
  assigned_engineer: string;
  diagnostics?: any;
  created_at: string;
  updated_at: string;
  comments?: any[];
}

export default function AdminSupportManagement() {
  const { token, user } = useAuth();

  // Active Sub-Tab
  const [subTab, setSubTab] = useState<
    "dashboard" | "tickets" | "reports" | "analytics" | "kb" | "settings"
  >("dashboard");

  const [loading, setLoading] = useState(false);
  const [tickets, setTickets] = useState<SupportTicket[]>([]);
  const [reports, setReports] = useState<ProblemReport[]>([]);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Search & Filter state
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("All");
  const [priorityFilter, setPriorityFilter] = useState("All");
  const [categoryFilter, setCategoryFilter] = useState("All");

  // Selected Item Modal
  const [selectedTicket, setSelectedTicket] = useState<SupportTicket | null>(null);
  const [replyMessage, setReplyMessage] = useState("");
  const [internalNoteInput, setInternalNoteInput] = useState("");
  const [replyFile, setReplyFile] = useState<File | null>(null);
  const [sendingReply, setSendingReply] = useState(false);

  // Selected Problem Report Modal
  const [selectedReport, setSelectedReport] = useState<ProblemReport | null>(null);
  const [reportReply, setReportReply] = useState("");

  // KB Form Modal
  const [showFaqModal, setShowFaqModal] = useState(false);
  const [newFaqQuestion, setNewFaqQuestion] = useState("");
  const [newFaqAnswer, setNewFaqAnswer] = useState("");
  const [newFaqCategory, setNewFaqCategory] = useState("Getting Started");
  const [faqsList, setFaqsList] = useState<any[]>([
    { id: 1, question: "How do I scan a URL for malicious payloads?", category: "Threat Detection", answer: "Navigate to Threat Detection -> URL Scanner, enter the target URL, and click Scan URL." },
    { id: 2, question: "What is the maximum file size for malware inspection?", category: "Threat Detection", answer: "Sentinel AI supports file payloads up to 100 MB." },
    { id: 3, question: "How do I enable Multi-Factor Authentication (MFA)?", category: "Authentication", answer: "Open Profile -> Security Credentials and toggle MFA." }
  ]);

  // Support Agents List
  const supportAdminsList = [
    "SOC Tier 2 Specialist",
    "Admin Marcus (SOC Lead)",
    "Admin Maya (AppSec)",
    "Admin David (Threat Intel)",
    "Unassigned Queue"
  ];

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  useEffect(() => {
    fetchAdminSupportData();
  }, [token]);

  const fetchAdminSupportData = async () => {
    setLoading(true);
    try {
      // Fetch Tickets
      const ticketRes = await fetch(`${API_BASE}/api/support/tickets`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (ticketRes.ok) {
        const data = await ticketRes.json();
        if (data.tickets) setTickets(data.tickets);
      }

      // Fetch Reports
      const reportRes = await fetch(`${API_BASE}/api/reports/all`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (reportRes.ok) {
        const repData = await reportRes.json();
        if (repData.reports) setReports(repData.reports);
      }
    } catch (e) {
      console.error("Admin support data fetch error:", e);
    } finally {
      setLoading(false);
    }
  };

  const handleAdminReplyTicket = async () => {
    if (!selectedTicket || !replyMessage.trim()) return;
    setSendingReply(true);

    try {
      const formData = new FormData();
      formData.append("message", replyMessage);
      if (replyFile) formData.append("attachment", replyFile);

      await fetch(`${API_BASE}/api/support/tickets/${selectedTicket.ticket_id}/reply`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });

      const newMsg: TicketMessage = {
        id: Date.now(),
        ticket_id: selectedTicket.ticket_id,
        sender_type: "agent",
        sender_name: user?.username || "SOC Support Admin",
        message: replyMessage,
        attachment_name: replyFile ? replyFile.name : undefined,
        created_at: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })
      };

      const updatedMsgs = [...(selectedTicket.messages || []), newMsg];
      const updatedTicket: SupportTicket = {
        ...selectedTicket,
        messages: updatedMsgs,
        status: "In Progress"
      };

      setSelectedTicket(updatedTicket);
      setTickets((prev) => prev.map((t) => (t.ticket_id === selectedTicket.ticket_id ? updatedTicket : t)));
      setReplyMessage("");
      setReplyFile(null);
      showToast(`Admin reply sent to user for #${selectedTicket.ticket_id}`);
    } catch (e) {
      console.error(e);
    } finally {
      setSendingReply(false);
    }
  };

  const handleChangeTicketStatus = async (ticketId: string, newStatus: SupportTicket["status"]) => {
    setTickets((prev) =>
      prev.map((t) => (t.ticket_id === ticketId ? { ...t, status: newStatus } : t))
    );
    if (selectedTicket && selectedTicket.ticket_id === ticketId) {
      setSelectedTicket((prev) => (prev ? { ...prev, status: newStatus } : null));
    }
    showToast(`Ticket #${ticketId} status updated to ${newStatus}`);
  };

  const handleChangeTicketPriority = (ticketId: string, newPriority: SupportTicket["priority"]) => {
    setTickets((prev) =>
      prev.map((t) => (t.ticket_id === ticketId ? { ...t, priority: newPriority } : t))
    );
    if (selectedTicket && selectedTicket.ticket_id === ticketId) {
      setSelectedTicket((prev) => (prev ? { ...prev, priority: newPriority } : null));
    }
    showToast(`Ticket #${ticketId} priority set to ${newPriority}`);
  };

  const handleAssignAgent = (ticketId: string, agentName: string) => {
    setTickets((prev) =>
      prev.map((t) => (t.ticket_id === ticketId ? { ...t, assigned_agent: agentName } : t))
    );
    if (selectedTicket && selectedTicket.ticket_id === ticketId) {
      setSelectedTicket((prev) => (prev ? { ...prev, assigned_agent: agentName } : null));
    }
    showToast(`Assigned ticket #${ticketId} to ${agentName}`);
  };

  const handleSaveInternalNote = () => {
    if (!selectedTicket || !internalNoteInput.trim()) return;
    const updated = { ...selectedTicket, internal_notes: internalNoteInput };
    setSelectedTicket(updated);
    setTickets((prev) => prev.map((t) => (t.ticket_id === selectedTicket.ticket_id ? updated : t)));
    showToast("Internal admin note saved.");
  };

  const handleAddFaq = () => {
    if (!newFaqQuestion.trim() || !newFaqAnswer.trim()) return;
    const newEntry = {
      id: Date.now(),
      question: newFaqQuestion,
      answer: newFaqAnswer,
      category: newFaqCategory
    };
    setFaqsList((prev) => [newEntry, ...prev]);
    setShowFaqModal(false);
    setNewFaqQuestion("");
    setNewFaqAnswer("");
    showToast("New FAQ published to Knowledge Base & User FAQs!");
  };

  // Filtered Tickets
  const filteredTickets = tickets.filter((t) => {
    const matchesSearch =
      !searchQuery ||
      t.ticket_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      t.subject.toLowerCase().includes(searchQuery.toLowerCase()) ||
      t.category.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesStatus = statusFilter === "All" || t.status === statusFilter;
    const matchesPriority = priorityFilter === "All" || t.priority === priorityFilter;
    const matchesCategory = categoryFilter === "All" || t.category === categoryFilter;
    return matchesSearch && matchesStatus && matchesPriority && matchesCategory;
  });

  // Calculate Metrics
  const openCount = tickets.filter((t) => ["Open", "Assigned", "In Progress"].includes(t.status)).length;
  const pendingCount = tickets.filter((t) => t.status === "Waiting User").length;
  const highPriorityCount = tickets.filter((t) => t.priority === "High" || t.priority === "Critical").length;
  const criticalCount = tickets.filter((t) => t.priority === "Critical").length;
  const resolvedToday = tickets.filter((t) => t.status === "Resolved").length;
  const closedCount = tickets.filter((t) => t.status === "Closed").length;

  const getPriorityBadge = (p: string) => {
    switch (p) {
      case "Critical": return "bg-rose-500/20 text-rose-400 border-rose-500/40 font-bold animate-pulse";
      case "High": return "bg-amber-500/20 text-amber-400 border-amber-500/40 font-bold";
      case "Medium": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 font-bold";
      default: return "bg-slate-800 text-slate-400 border-slate-700";
    }
  };

  const getStatusBadge = (s: string) => {
    switch (s) {
      case "Open": return "bg-blue-500/20 text-blue-400 border-blue-500/40 font-bold";
      case "Assigned": return "bg-violet-500/20 text-violet-400 border-violet-500/40";
      case "In Progress": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 animate-pulse font-bold";
      case "Waiting User": return "bg-amber-500/20 text-amber-400 border-amber-500/40";
      case "Resolved": return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40 font-bold";
      case "Closed": return "bg-slate-800 text-slate-400 border-slate-700";
      default: return "bg-slate-800 text-slate-400 border-slate-700";
    }
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-8 text-slate-200 select-none">
      
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl bg-blue-950 border border-blue-500/50 text-blue-300 text-xs font-mono font-bold shadow-2xl flex items-center gap-2 animate-bounce">
          <CheckCircle2 className="w-5 h-5 text-blue-400" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* 🔷 HEADER BANNER */}
      <div className="relative overflow-hidden rounded-2xl border border-blue-500/20 bg-gradient-to-r from-slate-950 via-[#0F172A] to-slate-900 p-8 shadow-2xl">
        <div className="absolute -right-16 -top-16 w-64 h-64 bg-blue-500/10 rounded-full blur-3xl pointer-events-none" />

        <div className="relative z-10 flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-mono text-blue-400 mb-2">
              <span>Admin Panel</span>
              <span>/</span>
              <span className="text-white font-bold">Help & Support Management</span>
            </div>
            <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
              <LifeBuoy className="w-8 h-8 text-blue-400 animate-pulse" />
              Support Operations Command Center
            </h1>
            <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
              Manage user support tickets, triage bug reports, assign specialist support admins, publish knowledge base FAQs, and enforce SLA response benchmarks.
            </p>
          </div>

          <div className="flex items-center space-x-3 font-mono text-xs">
            <span className="px-3 py-1.5 rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-400 font-bold">
              ROLE: 👨💼 SUPPORT ADMIN
            </span>
          </div>
        </div>

        {/* Navigation Sub-Tabs */}
        <div className="flex items-center space-x-2 border-t border-slate-800 pt-6 mt-6 overflow-x-auto">
          {[
            { id: "dashboard", label: "Support Dashboard", icon: BarChart3 },
            { id: "tickets", label: `Support Tickets (${tickets.length})`, icon: MessageSquare },
            { id: "reports", label: `Problem Reports (${reports.length})`, icon: Bug },
            { id: "analytics", label: "Ticket Analytics", icon: TrendingUp },
            { id: "kb", label: "Knowledge Base", icon: BookOpen },
            { id: "settings", label: "Support Settings", icon: SettingsIcon }
          ].map((tab) => {
            const Icon = tab.icon;
            const isActive = subTab === tab.id;
            return (
              <button
                key={tab.id}
                onClick={() => setSubTab(tab.id as any)}
                className={`px-4 py-2.5 rounded-xl font-mono text-xs font-bold transition flex items-center gap-2 cursor-pointer whitespace-nowrap ${
                  isActive
                    ? "bg-gradient-to-r from-blue-600 to-cyan-600 text-white border-2 border-cyan-300 shadow-lg shadow-blue-500/20 scale-[1.02]"
                    : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:bg-slate-800"
                }`}
              >
                <Icon className={`w-4 h-4 ${isActive ? "text-cyan-300" : "text-slate-400"}`} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 1. SUPPORT DASHBOARD */}
      {subTab === "dashboard" && (
        <div className="space-y-8">
          {/* Summary Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Open Tickets</span>
              <div className="text-2xl font-extrabold text-white font-mono">{openCount}</div>
              <span className="text-[10px] text-blue-400 font-mono">Triage Active</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Pending User</span>
              <div className="text-2xl font-extrabold text-amber-400 font-mono">{pendingCount}</div>
              <span className="text-[10px] text-amber-400 font-mono">Awaiting Reply</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">High Priority</span>
              <div className="text-2xl font-extrabold text-amber-400 font-mono">{highPriorityCount}</div>
              <span className="text-[10px] text-amber-400 font-mono">Fast Track</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Critical Alerts</span>
              <div className="text-2xl font-extrabold text-rose-400 font-mono">{criticalCount}</div>
              <span className="text-[10px] text-rose-400 font-mono">SOC Escalated</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Avg Response</span>
              <div className="text-xl font-extrabold text-cyan-400 font-mono">14.2m</div>
              <span className="text-[10px] text-cyan-400 font-mono">SLA Target &lt;15m</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Resolved Today</span>
              <div className="text-2xl font-extrabold text-emerald-400 font-mono">{resolvedToday}</div>
              <span className="text-[10px] text-emerald-400 font-mono">Closed & Verified</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Closed Tickets</span>
              <div className="text-2xl font-extrabold text-slate-400 font-mono">{closedCount}</div>
              <span className="text-[10px] text-slate-500 font-mono">Archived Cases</span>
            </div>

            <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-1">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Active Agents</span>
              <div className="text-2xl font-extrabold text-violet-400 font-mono">4 Online</div>
              <span className="text-[10px] text-violet-400 font-mono">Tier-2 Shift</span>
            </div>
          </div>

          {/* Quick Recent Activity & Triage Feed */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4">
              <h3 className="text-sm font-bold text-white font-mono uppercase tracking-wider flex items-center justify-between">
                <span className="flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" /> Recent Inbound Support Tickets
                </span>
                <button onClick={() => setSubTab("tickets")} className="text-xs text-blue-400 hover:underline">View All →</button>
              </h3>

              <div className="space-y-3 font-mono text-xs">
                {tickets.slice(0, 4).map((t) => (
                  <div
                    key={t.id}
                    onClick={() => { setSelectedTicket(t); setSubTab("tickets"); }}
                    className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/50 transition cursor-pointer flex items-center justify-between"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center space-x-2">
                        <span className="font-bold text-cyan-400">{t.ticket_id}</span>
                        <span className="text-slate-400">•</span>
                        <span className="text-white font-semibold font-sans">{t.subject}</span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Category: {t.category} | Assigned: {t.assigned_agent}
                      </div>
                    </div>
                    <div className="flex items-center space-x-2">
                      <span className={`px-2.5 py-0.5 rounded-full border text-[10px] ${getPriorityBadge(t.priority)}`}>{t.priority}</span>
                      <span className={`px-2.5 py-0.5 rounded-full border text-[10px] ${getStatusBadge(t.status)}`}>{t.status}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Support Agent Roster */}
            <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4 font-mono text-xs">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <Users className="w-4 h-4 text-emerald-400" /> Support Team Roster
              </h3>

              <div className="space-y-3">
                {[
                  { name: "SOC Tier 2 Specialist", status: "🟢 Online", active: "4 Tickets" },
                  { name: "Admin Marcus (SOC Lead)", status: "🟢 Online", active: "2 Tickets" },
                  { name: "Admin Maya (AppSec)", status: "🟢 Online", active: "3 Tickets" },
                  { name: "Admin David (Threat Intel)", status: "🟡 Away", active: "1 Ticket" }
                ].map((a) => (
                  <div key={a.name} className="p-3 rounded-xl bg-slate-950 border border-slate-850 flex items-center justify-between">
                    <div>
                      <div className="font-bold text-white">{a.name}</div>
                      <span className="text-[10px] text-slate-500">{a.active}</span>
                    </div>
                    <span className="text-[10px] text-emerald-400 font-bold">{a.status}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 2. SUPPORT TICKETS MANAGEMENT TABLE */}
      {subTab === "tickets" && (
        <div className="space-y-6">
          {/* Filter Bar */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-wrap items-center justify-between gap-4 font-mono text-xs">
            <div className="flex items-center space-x-3 flex-1 min-w-[280px]">
              <Search className="w-4 h-4 text-slate-400" />
              <input
                type="text"
                placeholder="Search Ticket ID, User, or Subject..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex items-center space-x-3">
              <div className="flex items-center space-x-1.5">
                <span className="text-slate-400">Status:</span>
                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-cyan-500"
                >
                  <option value="All">All Statuses</option>
                  <option value="Open">Open</option>
                  <option value="Assigned">Assigned</option>
                  <option value="In Progress">In Progress</option>
                  <option value="Waiting User">Waiting User</option>
                  <option value="Resolved">Resolved</option>
                  <option value="Closed">Closed</option>
                </select>
              </div>

              <div className="flex items-center space-x-1.5">
                <span className="text-slate-400">Priority:</span>
                <select
                  value={priorityFilter}
                  onChange={(e) => setPriorityFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-cyan-500"
                >
                  <option value="All">All Priorities</option>
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>
            </div>
          </div>

          {/* Tickets Table */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/80 overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono select-none">
                <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                  <tr>
                    <th className="p-4">Ticket ID</th>
                    <th className="p-4">Subject</th>
                    <th className="p-4">Category</th>
                    <th className="p-4">Priority</th>
                    <th className="p-4">Assigned Admin</th>
                    <th className="p-4">Status</th>
                    <th className="p-4">Created Date</th>
                    <th className="p-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {filteredTickets.map((t) => (
                    <tr key={t.id} className="hover:bg-slate-800/40 transition">
                      <td className="p-4 font-bold text-cyan-400">{t.ticket_id}</td>
                      <td className="p-4 max-w-xs truncate text-white font-semibold font-sans">{t.subject}</td>
                      <td className="p-4 text-slate-300">{t.category}</td>
                      <td className="p-4">
                        <span className={`px-2.5 py-1 rounded-full border text-[10px] ${getPriorityBadge(t.priority)}`}>
                          {t.priority}
                        </span>
                      </td>
                      <td className="p-4 text-slate-300">{t.assigned_agent}</td>
                      <td className="p-4">
                        <span className={`px-2.5 py-1 rounded-full border text-[10px] ${getStatusBadge(t.status)}`}>
                          {t.status}
                        </span>
                      </td>
                      <td className="p-4 text-slate-400">{t.created_at}</td>
                      <td className="p-4 text-right space-x-2">
                        <button
                          onClick={() => setSelectedTicket(t)}
                          className="px-3 py-1.5 rounded-lg bg-blue-600/20 text-blue-400 border border-blue-500/40 hover:bg-blue-600/30 font-bold transition cursor-pointer"
                        >
                          Manage & Reply
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 3. PROBLEM REPORTS MANAGEMENT */}
      {subTab === "reports" && (
        <div className="space-y-6">
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between font-mono text-xs">
            <span className="font-bold text-white flex items-center gap-2">
              <Bug className="w-4 h-4 text-amber-400" /> All User Bug & Incident Reports
            </span>
            <span className="text-slate-400">{reports.length} Total Incident Logs</span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {reports.map((r) => (
              <div key={r.id} className="p-5 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-3 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <div className="flex items-center space-x-2">
                    <span className="font-bold text-amber-400">{r.report_id}</span>
                    <span className="text-slate-400">•</span>
                    <span className="text-slate-300">{r.category}</span>
                  </div>
                  <span className={`px-2.5 py-0.5 rounded-full border text-[10px] ${getStatusBadge(r.status)}`}>
                    {r.status}
                  </span>
                </div>

                <h3 className="text-sm font-bold text-white font-sans">{r.title}</h3>
                <p className="text-slate-400 text-[11px] line-clamp-2 leading-relaxed">{r.description}</p>

                {r.diagnostics && (
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-850 text-[10px] text-slate-400 flex items-center justify-between">
                    <span>OS: {r.diagnostics.os}</span>
                    <span>Browser: {r.diagnostics.browser}</span>
                    <span>TZ: {r.diagnostics.timezone}</span>
                  </div>
                )}

                <div className="flex items-center justify-between pt-2 border-t border-slate-800">
                  <span className="text-[10px] text-slate-500">Reported: {r.created_at}</span>
                  <button
                    onClick={() => showToast(`Investigating report #${r.report_id}`)}
                    className="px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-300 border border-amber-500/40 hover:bg-amber-500/30 font-bold transition cursor-pointer"
                  >
                    Investigate Bug
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. TICKET ANALYTICS */}
      {subTab === "analytics" && (
        <div className="space-y-6 font-mono text-xs">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-cyan-400" /> Category Breakdown
              </h3>
              <div className="space-y-3">
                {[
                  { name: "Technical Issue", pct: "42%", count: "18 tickets" },
                  { name: "Authentication", pct: "25%", count: "11 tickets" },
                  { name: "Threat Detection", pct: "18%", count: "8 tickets" },
                  { name: "Reports", pct: "15%", count: "6 tickets" }
                ].map((c) => (
                  <div key={c.name} className="space-y-1">
                    <div className="flex justify-between text-slate-300">
                      <span>{c.name}</span>
                      <span className="text-cyan-400 font-bold">{c.pct}</span>
                    </div>
                    <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                      <div className="h-full bg-cyan-500" style={{ width: c.pct }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <Clock className="w-4 h-4 text-emerald-400" /> SLA Response Performance
              </h3>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-850 space-y-3">
                <div className="flex justify-between">
                  <span className="text-slate-400">First Response SLA:</span>
                  <strong className="text-emerald-400">98.4% Compliant</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Average Resolution Time:</span>
                  <strong className="text-white">1.8 Hours</strong>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Customer CSAT Score:</span>
                  <strong className="text-amber-400">4.9 / 5.0 Stars</strong>
                </div>
              </div>
            </div>

            <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-4">
              <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <Shield className="w-4 h-4 text-violet-400" /> Resolution Velocity
              </h3>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-850 space-y-2">
                <span className="text-slate-400 block">First Contact Resolution (FCR)</span>
                <div className="text-3xl font-extrabold text-violet-400">86.5%</div>
                <p className="text-[10px] text-slate-500">86% of issues resolved on first response without re-opening.</p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 9. KNOWLEDGE BASE MANAGEMENT */}
      {subTab === "kb" && (
        <div className="space-y-6 font-mono text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-white uppercase tracking-wider flex items-center gap-2">
              <BookOpen className="w-5 h-5 text-cyan-400" /> Knowledge Base & FAQ Publisher
            </h2>
            <button
              onClick={() => setShowFaqModal(true)}
              className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition flex items-center gap-2 cursor-pointer shadow-lg shadow-cyan-500/20"
            >
              <Plus className="w-4 h-4" />
              <span>Publish New FAQ</span>
            </button>
          </div>

          <div className="space-y-3">
            {faqsList.map((faq) => (
              <div key={faq.id} className="p-5 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="px-2.5 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 font-bold text-[10px]">
                    {faq.category}
                  </span>
                  <button
                    onClick={() => {
                      setFaqsList((prev) => prev.filter((f) => f.id !== faq.id));
                      showToast("FAQ removed from Knowledge Base.");
                    }}
                    className="text-slate-500 hover:text-rose-400 p-1 cursor-pointer"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
                <h3 className="text-sm font-bold text-white font-sans">{faq.question}</h3>
                <p className="text-slate-400 text-xs leading-relaxed font-sans">{faq.answer}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 10. SUPPORT SETTINGS */}
      {subTab === "settings" && (
        <div className="p-8 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-6 font-mono text-xs">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider flex items-center gap-2 border-b border-slate-800 pb-4">
            <SettingsIcon className="w-5 h-5 text-cyan-400" /> Support Desk Operations Settings
          </h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <label className="font-bold text-slate-300 block">Target SLA Response Time (Minutes)</label>
              <input type="number" defaultValue={15} className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white" />
            </div>

            <div className="space-y-2">
              <label className="font-bold text-slate-300 block">Default Ticket Assignment Mode</label>
              <select className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white">
                <option value="auto">Auto Round-Robin to Online Admins</option>
                <option value="manual">Manual Assignment Queue</option>
              </select>
            </div>
          </div>

          <button
            onClick={() => showToast("Support Settings updated successfully.")}
            className="px-6 py-3 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-bold transition cursor-pointer"
          >
            Save Operations Settings
          </button>
        </div>
      )}

      {/* 4 & 5. TICKET DETAILS & REPLY MODAL */}
      {selectedTicket && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-4xl max-h-[90vh] rounded-2xl border border-cyan-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative flex flex-col justify-between">
            <div className="flex items-center justify-between border-b border-slate-800 pb-4 font-mono text-xs">
              <div>
                <div className="flex items-center space-x-3">
                  <span className="text-lg font-bold text-cyan-400">{selectedTicket.ticket_id}</span>
                  <span className={`px-2.5 py-0.5 rounded-full border ${getStatusBadge(selectedTicket.status)}`}>
                    {selectedTicket.status}
                  </span>
                  <span className={`px-2.5 py-0.5 rounded-full border ${getPriorityBadge(selectedTicket.priority)}`}>
                    {selectedTicket.priority} Priority
                  </span>
                </div>
                <h3 className="text-sm font-bold text-white mt-1 font-sans">{selectedTicket.subject}</h3>
              </div>
              <button onClick={() => setSelectedTicket(null)} className="text-slate-400 hover:text-white p-1 cursor-pointer">
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* Control Bar: Change Status, Priority, Assignee */}
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-xs">
              <div>
                <span className="text-[10px] text-slate-500 block mb-1">Status Workflow:</span>
                <select
                  value={selectedTicket.status}
                  onChange={(e) => handleChangeTicketStatus(selectedTicket.ticket_id, e.target.value as any)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-white font-bold focus:outline-none"
                >
                  {["Open", "Assigned", "In Progress", "Waiting User", "Resolved", "Closed"].map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>

              <div>
                <span className="text-[10px] text-slate-500 block mb-1">Priority:</span>
                <select
                  value={selectedTicket.priority}
                  onChange={(e) => handleChangeTicketPriority(selectedTicket.ticket_id, e.target.value as any)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-white font-bold focus:outline-none"
                >
                  {["Low", "Medium", "High", "Critical"].map((p) => (
                    <option key={p} value={p}>{p}</option>
                  ))}
                </select>
              </div>

              <div>
                <span className="text-[10px] text-slate-500 block mb-1">Assigned Admin:</span>
                <select
                  value={selectedTicket.assigned_agent}
                  onChange={(e) => handleAssignAgent(selectedTicket.ticket_id, e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-white font-bold focus:outline-none"
                >
                  {supportAdminsList.map((a) => (
                    <option key={a} value={a}>{a}</option>
                  ))}
                </select>
              </div>
            </div>

            {/* Conversation Log */}
            <div className="flex-1 overflow-y-auto space-y-4 p-4 rounded-xl bg-slate-950 border border-slate-800 max-h-72 scrollbar-thin">
              {selectedTicket.messages && selectedTicket.messages.length > 0 ? (
                selectedTicket.messages.map((m) => {
                  const isAgent = m.sender_type === "agent";
                  return (
                    <div key={m.id} className={`flex flex-col ${isAgent ? "items-end" : "items-start"}`}>
                      <div className="flex items-center space-x-2 text-[10px] font-mono text-slate-400 mb-1">
                        <span className={`font-bold ${isAgent ? "text-cyan-400" : "text-amber-400"}`}>{m.sender_name}</span>
                        <span>•</span>
                        <span>{m.created_at}</span>
                      </div>
                      <div className={`p-4 rounded-xl max-w-xl text-xs leading-relaxed ${
                        isAgent ? "bg-cyan-950/70 border border-cyan-500/30 text-slate-100 rounded-br-none" : "bg-slate-900 border border-slate-700 text-slate-200 rounded-bl-none"
                      }`}>
                        {m.message}
                      </div>
                    </div>
                  );
                })
              ) : (
                <div className="p-8 text-center text-slate-500 text-xs font-mono">No messages yet.</div>
              )}
            </div>

            {/* Admin Reply & Internal Notes */}
            <div className="space-y-3 pt-2 font-mono text-xs">
              <textarea
                rows={2}
                placeholder="Type official admin reply to user..."
                value={replyMessage}
                onChange={(e) => setReplyMessage(e.target.value)}
                className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />

              <div className="flex items-center justify-between">
                <label className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs font-mono font-bold cursor-pointer flex items-center gap-1.5">
                  <Paperclip className="w-3.5 h-3.5 text-cyan-400" />
                  <span>{replyFile ? replyFile.name : "Attach File"}</span>
                  <input type="file" className="hidden" onChange={(e) => e.target.files && setReplyFile(e.target.files[0])} />
                </label>

                <button
                  onClick={handleAdminReplyTicket}
                  disabled={sendingReply || !replyMessage.trim()}
                  className="px-6 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white font-bold flex items-center gap-2 cursor-pointer disabled:opacity-50"
                >
                  {sendingReply ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
                  <span>Send Admin Reply</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Publish FAQ Modal */}
      {showFaqModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md font-mono text-xs">
          <div className="w-full max-w-lg rounded-2xl border border-cyan-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative">
            <button onClick={() => setShowFaqModal(false)} className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer">
              <X className="w-5 h-5" />
            </button>

            <h3 className="text-base font-bold text-white uppercase tracking-wider">Publish New Knowledge Base FAQ</h3>

            <div className="space-y-3">
              <div>
                <label className="text-slate-300 block mb-1">Category</label>
                <input
                  type="text"
                  value={newFaqCategory}
                  onChange={(e) => setNewFaqCategory(e.target.value)}
                  className="w-full h-10 px-3 rounded-xl bg-slate-950 border border-slate-700 text-white"
                />
              </div>

              <div>
                <label className="text-slate-300 block mb-1">Question Title *</label>
                <input
                  type="text"
                  placeholder="e.g. How do I clear scanner cache?"
                  value={newFaqQuestion}
                  onChange={(e) => setNewFaqQuestion(e.target.value)}
                  className="w-full h-10 px-3 rounded-xl bg-slate-950 border border-slate-700 text-white"
                />
              </div>

              <div>
                <label className="text-slate-300 block mb-1">Answer / Solution *</label>
                <textarea
                  rows={4}
                  placeholder="Detailed resolution instructions..."
                  value={newFaqAnswer}
                  onChange={(e) => setNewFaqAnswer(e.target.value)}
                  className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white"
                />
              </div>
            </div>

            <button
              onClick={handleAddFaq}
              className="w-full py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold uppercase tracking-wider cursor-pointer"
            >
              Publish FAQ
            </button>
          </div>
        </div>
      )}

    </div>
  );
}
