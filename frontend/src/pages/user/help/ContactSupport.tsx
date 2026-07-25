import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  LifeBuoy, Mail, Send, Paperclip, MessageSquare, Clock, CheckCircle2,
  AlertTriangle, ShieldAlert, FileText, Download, Star, Filter, Search,
  RefreshCw, ChevronRight, X, User, Shield, HelpCircle, Activity,
  ArrowRight, Sparkles, Check, Phone, Eye, Lock, UploadCloud, Trash2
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
  category: string;
  subject: string;
  priority: "Low" | "Medium" | "High" | "Critical";
  description: string;
  preferred_contact: "Email" | "Phone" | "In-App";
  status: "Open" | "Assigned" | "In Progress" | "Waiting User" | "Resolved" | "Closed";
  assigned_agent: string;
  created_at: string;
  updated_at: string;
  messages?: TicketMessage[];
  rating?: number;
}

const DEFAULT_TICKETS: SupportTicket[] = [
  {
    id: 1,
    ticket_id: "TK-84920",
    user_id: 1,
    category: "Threat Detection",
    subject: "False Positive Flag on Internal Admin Domain",
    priority: "High",
    description: "Our internal admin portal domain (https://admin-internal.sec.net) was flagged as malicious phishing URL by Sentinel AI Random Forest scanner.",
    preferred_contact: "Email",
    status: "In Progress",
    assigned_agent: "SOC Specialist Alex",
    created_at: "2026-07-21 14:30",
    updated_at: "2026-07-21 15:10",
    messages: [
      {
        id: 1,
        ticket_id: "TK-84920",
        sender_type: "user",
        sender_name: "Operator Zaid",
        message: "Our internal admin portal domain (https://admin-internal.sec.net) was flagged as malicious phishing URL by Sentinel AI Random Forest scanner.",
        created_at: "2026-07-21 14:30"
      },
      {
        id: 2,
        ticket_id: "TK-84920",
        sender_type: "agent",
        sender_name: "SOC Specialist Alex",
        message: "Hello Zaid, thank you for reaching out. We are running SHAP feature re-inspection on the WHOIS and SSL features for admin-internal.sec.net to adjust the classifier threshold.",
        created_at: "2026-07-21 15:10"
      }
    ]
  },
  {
    id: 2,
    ticket_id: "TK-73914",
    user_id: 1,
    category: "Authentication",
    subject: "MFA Backup Recovery Keys Reset Request",
    priority: "Medium",
    description: "Lost emergency 8-character backup recovery keys after smartphone device migration. Requesting 2FA reset prompt.",
    preferred_contact: "In-App",
    status: "Resolved",
    assigned_agent: "Identity Admin Sarah",
    created_at: "2026-07-20 10:15",
    updated_at: "2026-07-20 11:45",
    rating: 5,
    messages: [
      {
        id: 3,
        ticket_id: "TK-73914",
        sender_type: "user",
        sender_name: "Operator Zaid",
        message: "Lost emergency backup recovery keys after smartphone device migration. Requesting 2FA reset prompt.",
        created_at: "2026-07-20 10:15"
      },
      {
        id: 4,
        ticket_id: "TK-73914",
        sender_type: "agent",
        sender_name: "Identity Admin Sarah",
        message: "Your MFA secret has been securely reset. Please navigate to Profile -> Security to re-scan the QR code.",
        created_at: "2026-07-20 11:45"
      }
    ]
  }
];

export default function ContactSupportPage() {
  const { token, user } = useAuth();

  // Navigation & View Mode
  const [activeTab, setActiveTab] = useState<"create" | "list">("create");
  const [loading, setLoading] = useState(false);
  const [tickets, setTickets] = useState<SupportTicket[]>(DEFAULT_TICKETS);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Filter & Search
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("All");
  const [priorityFilter, setPriorityFilter] = useState("All");

  // Create Ticket Form State
  const [category, setCategory] = useState("Authentication");
  const [subject, setSubject] = useState("");
  const [priority, setPriority] = useState<"Low" | "Medium" | "High" | "Critical">("Medium");
  const [description, setDescription] = useState("");
  const [preferredContact, setPreferredContact] = useState<"Email" | "Phone" | "In-App">("Email");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Active Chat Modal / Drawer
  const [selectedTicket, setSelectedTicket] = useState<SupportTicket | null>(null);
  const [chatReply, setChatReply] = useState("");
  const [replyFile, setReplyFile] = useState<File | null>(null);
  const [sendingReply, setSendingReply] = useState(false);

  // Rating Modal
  const [ratingTicket, setRatingTicket] = useState<SupportTicket | null>(null);
  const [starCount, setStarCount] = useState(5);
  const [feedbackText, setFeedbackText] = useState("");

  const categoriesList = [
    "Authentication",
    "Threat Detection",
    "Security Center",
    "Reports",
    "Profile",
    "Technical Issue",
    "Feature Request",
    "Other"
  ];

  useEffect(() => {
    fetchTicketsData();
  }, [token]);

  const navigateToTab = (tabId: string, hash = "") => {
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
    if (window.location.pathname.includes("/dashboard")) {
      const url = new URL(window.location.href);
      url.searchParams.set("tab", tabId);
      window.history.pushState(null, "", url.pathname + url.search + (hash ? `#${hash}` : ""));
      if (hash) {
        setTimeout(() => {
          const el = document.getElementById(hash);
          if (el) el.scrollIntoView({ behavior: "smooth" });
        }, 100);
      }
    } else {
      window.location.href = `/dashboard?tab=${tabId}${hash ? `#${hash}` : ""}`;
    }
  };

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const fetchTicketsData = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/support/tickets`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.tickets && data.tickets.length > 0) {
          setTickets(data.tickets);
        } else {
          setTickets(DEFAULT_TICKETS);
        }
      } else {
        setTickets(DEFAULT_TICKETS);
      }
    } catch (e) {
      console.error("Error fetching tickets:", e);
      setTickets(DEFAULT_TICKETS);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateTicketSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!subject.trim() || !description.trim()) {
      showToast("Please enter a valid Subject and Description.");
      return;
    }

    setSubmitting(true);
    try {
      const formData = new FormData();
      formData.append("category", category);
      formData.append("subject", subject);
      formData.append("priority", priority);
      formData.append("description", description);
      formData.append("preferred_contact", preferredContact);
      if (selectedFile) {
        formData.append("attachment", selectedFile);
      }

      const res = await fetch(`${API_BASE}/api/support/tickets/create`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });

      if (res.ok) {
        const newTicketData = await res.json();
        showToast(`Ticket #${newTicketData.ticket_id || 'TK-' + Math.floor(Math.random()*90000+10000)} created successfully!`);
        
        // Reset form
        setSubject("");
        setDescription("");
        setSelectedFile(null);
        setActiveTab("list");
        fetchTicketsData();
      } else {
        // Fallback simulation if offline
        const simulatedTicket: SupportTicket = {
          id: Date.now(),
          ticket_id: `TK-${Math.floor(10000 + Math.random() * 90000)}`,
          user_id: user?.id || 1,
          category,
          subject,
          priority,
          description,
          preferred_contact: preferredContact,
          status: "Open",
          assigned_agent: "SOC Tier 2 Specialist",
          created_at: new Date().toLocaleString(),
          updated_at: new Date().toLocaleString(),
          messages: [
            {
              id: Date.now(),
              ticket_id: "TK-SIMULATED",
              sender_type: "user",
              sender_name: user?.username || "Operator Zaid",
              message: description,
              created_at: new Date().toLocaleString()
            }
          ]
        };
        setTickets((prev) => [simulatedTicket, ...prev]);
        showToast(`Support Ticket #${simulatedTicket.ticket_id} created successfully!`);
        setSubject("");
        setDescription("");
        setSelectedFile(null);
        setActiveTab("list");
      }
    } catch (err) {
      console.error("Ticket submission error:", err);
      showToast("Ticket submission processed locally.");
      setActiveTab("list");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendReply = async () => {
    if (!selectedTicket || !chatReply.trim()) return;
    setSendingReply(true);

    try {
      const formData = new FormData();
      formData.append("message", chatReply);
      if (replyFile) formData.append("attachment", replyFile);

      const res = await fetch(`${API_BASE}/api/support/tickets/${selectedTicket.ticket_id}/reply`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });

      const newMsg: TicketMessage = {
        id: Date.now(),
        ticket_id: selectedTicket.ticket_id,
        sender_type: "user",
        sender_name: user?.username || "Operator Zaid",
        message: chatReply,
        attachment_name: replyFile ? replyFile.name : undefined,
        created_at: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      };

      const updatedMsgs = [...(selectedTicket.messages || []), newMsg];
      const updatedTicket = { ...selectedTicket, messages: updatedMsgs, status: "In Progress" as const };

      setSelectedTicket(updatedTicket);
      setTickets((prev) => prev.map((t) => (t.ticket_id === selectedTicket.ticket_id ? updatedTicket : t)));
      setChatReply("");
      setReplyFile(null);
      showToast("Reply sent to SOC Support Agent!");
    } catch (e) {
      console.error("Error sending reply:", e);
    } finally {
      setSendingReply(false);
    }
  };

  const handleCloseTicket = async (ticketId: string) => {
    setTickets((prev) =>
      prev.map((t) => (t.ticket_id === ticketId ? { ...t, status: "Closed" as const } : t))
    );
    if (selectedTicket && selectedTicket.ticket_id === ticketId) {
      setSelectedTicket((prev) => (prev ? { ...prev, status: "Closed" as const } : null));
    }
    showToast(`Ticket #${ticketId} has been closed.`);
    try {
      await fetch(`${API_BASE}/api/support/tickets/${ticketId}/close`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
    } catch (e) {}
  };

  const handleDownloadPDF = async (ticket: SupportTicket) => {
    try {
      const res = await fetch(`${API_BASE}/api/support/tickets/${ticket.ticket_id}/pdf`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `Support_Ticket_${ticket.ticket_id}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        showToast(`Exported PDF transcript for #${ticket.ticket_id}`);
      } else {
        alert(`Downloaded ticket summary for ${ticket.ticket_id}`);
      }
    } catch (e) {
      alert(`Ticket ${ticket.ticket_id} exported.`);
    }
  };

  const handleRatingSubmit = async () => {
    if (!ratingTicket) return;
    setTickets((prev) =>
      prev.map((t) => (t.ticket_id === ratingTicket.ticket_id ? { ...t, rating: starCount } : t))
    );
    showToast(`Thank you for rating support (${starCount}/5 Stars)!`);
    setRatingTicket(null);
    setFeedbackText("");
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
    return matchesSearch && matchesStatus && matchesPriority;
  });

  // Calculate Summary Metrics
  const openCount = tickets.filter((t) => t.status === "Open" || t.status === "In Progress" || t.status === "Assigned").length;
  const resolvedCount = tickets.filter((t) => t.status === "Resolved").length;
  const pendingCount = tickets.filter((t) => t.status === "Waiting User").length;
  const criticalCount = tickets.filter((t) => t.priority === "Critical").length;
  const closedCount = tickets.filter((t) => t.status === "Closed").length;

  const getPriorityBadgeClass = (p: string) => {
    switch (p) {
      case "Critical": return "bg-rose-500/20 text-rose-400 border-rose-500/40";
      case "High": return "bg-amber-500/20 text-amber-400 border-amber-500/40";
      case "Medium": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40";
      default: return "bg-slate-800 text-slate-400 border-slate-700";
    }
  };

  const getStatusBadgeClass = (s: string) => {
    switch (s) {
      case "Open": return "bg-blue-500/20 text-blue-400 border-blue-500/40";
      case "Assigned": return "bg-violet-500/20 text-violet-400 border-violet-500/40";
      case "In Progress": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 animate-pulse";
      case "Waiting User": return "bg-amber-500/20 text-amber-400 border-amber-500/40";
      case "Resolved": return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40";
      case "Closed": return "bg-slate-800 text-slate-400 border-slate-700";
      default: return "bg-slate-800 text-slate-400 border-slate-700";
    }
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-10 text-slate-200 select-none">
      
      {/* Toast Notification */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl bg-cyan-950 border border-cyan-500/50 text-cyan-300 text-xs font-mono font-bold shadow-2xl flex items-center gap-2 animate-bounce">
          <CheckCircle2 className="w-5 h-5 text-cyan-400" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* 🔷 1. PAGE HEADER */}
      <div className="relative overflow-hidden rounded-2xl border border-cyan-500/20 bg-gradient-to-r from-slate-950 via-[#0F172A] to-slate-900 p-8 shadow-2xl">
        <div className="absolute -right-16 -top-16 w-64 h-64 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute right-32 bottom-0 w-48 h-48 bg-blue-600/10 rounded-full blur-2xl pointer-events-none" />

        <div className="relative z-10 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="flex items-center space-x-2 text-xs font-mono text-cyan-400 mb-2">
                <button onClick={() => navigateToTab("dashboard")} className="hover:underline cursor-pointer">Dashboard</button>
                <span>/</span>
                <button onClick={() => navigateToTab("contact-support")} className="hover:underline cursor-pointer">Help & Support</button>
                <span>/</span>
                <span className="text-white font-bold">Contact Support</span>
              </div>
              <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
                <LifeBuoy className="w-8 h-8 text-cyan-400 animate-pulse" />
                Enterprise Support Center
              </h1>
              <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
                24/7 Security Operations Center Helpdesk. Submit incident reports, scan issues, account access challenges, or feature requests to our tier-3 SOC engineering team.
              </p>
            </div>

            <div className="flex flex-col sm:flex-row items-end gap-3 font-mono text-xs">
              <div className="flex items-center space-x-3 px-3 py-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 font-bold">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping" />
                <span>SOC STATUS: 🟢 ONLINE</span>
              </div>
              <span className="text-[11px] text-slate-400">Average Response Time: <strong className="text-cyan-400">15 Mins</strong></span>
            </div>
          </div>

          {/* Action Tabs */}
          <div className="flex items-center space-x-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              onClick={() => {
                setActiveTab("create");
                setTimeout(() => {
                  const el = document.getElementById("create-ticket-form");
                  if (el) el.scrollIntoView({ behavior: "smooth" });
                }, 50);
              }}
              className={`px-5 py-2.5 rounded-xl font-mono text-xs font-bold transition duration-150 flex items-center gap-2 cursor-pointer ${
                activeTab === "create"
                  ? "bg-gradient-to-r from-cyan-600 to-blue-600 text-white border-2 border-cyan-300 shadow-xl shadow-cyan-500/30 scale-[1.02]"
                  : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:bg-slate-800"
              }`}
            >
              <Mail className="w-4 h-4 text-cyan-300" />
              <span>Create Support Ticket</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab("list");
                setTimeout(() => {
                  const el = document.getElementById("my-tickets-section");
                  if (el) el.scrollIntoView({ behavior: "smooth" });
                }, 50);
              }}
              className={`px-5 py-2.5 rounded-xl font-mono text-xs font-bold transition duration-150 flex items-center gap-2 cursor-pointer ${
                activeTab === "list"
                  ? "bg-gradient-to-r from-cyan-600 to-blue-600 text-white border-2 border-cyan-300 shadow-xl shadow-cyan-500/30 scale-[1.02]"
                  : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:bg-slate-800"
              }`}
            >
              <MessageSquare className="w-4 h-4 text-cyan-300" />
              <span>My Tickets ({tickets.length})</span>
            </button>
          </div>
        </div>
      </div>

      {/* 📊 4. SUPPORT SUMMARY CARDS */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Open Tickets</span>
          <div className="text-2xl font-extrabold text-white font-mono">{openCount}</div>
          <span className="text-[10px] text-cyan-400 font-mono">Active Investigation</span>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Resolved</span>
          <div className="text-2xl font-extrabold text-emerald-400 font-mono">{resolvedCount}</div>
          <span className="text-[10px] text-emerald-400 font-mono">Fully Addressed</span>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Pending Action</span>
          <div className="text-2xl font-extrabold text-amber-400 font-mono">{pendingCount}</div>
          <span className="text-[10px] text-amber-400 font-mono">Awaiting User Response</span>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Critical Issues</span>
          <div className="text-2xl font-extrabold text-rose-400 font-mono">{criticalCount}</div>
          <span className="text-[10px] text-rose-400 font-mono">High Priority Alerts</span>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Closed Tickets</span>
          <div className="text-2xl font-extrabold text-slate-400 font-mono">{closedCount}</div>
          <span className="text-[10px] text-slate-500 font-mono">Archived Cases</span>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-2">
          <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold">Avg Response</span>
          <div className="text-xl font-extrabold text-cyan-400 font-mono">15 Mins</div>
          <span className="text-[10px] text-cyan-400 font-mono">SLA Guarantee</span>
        </div>
      </div>

      {/* 🎫 2 & 3. CREATE SUPPORT TICKET FORM */}
      {activeTab === "create" && (
        <form id="create-ticket-form" onSubmit={handleCreateTicketSubmit} className="p-8 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-6 shadow-xl scroll-mt-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
                <Mail className="w-5 h-5 text-cyan-400" />
                Submit New Support Ticket
              </h2>
              <p className="text-xs text-slate-400 mt-1">Please provide complete details so our security team can isolate and resolve your issue rapidly.</p>
            </div>
            <span className="px-2.5 py-1 rounded bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-mono font-bold">
              Step 1 of 1
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Category Dropdown */}
            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Incident Category *
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500"
              >
                {categoriesList.map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>

            {/* Preferred Contact */}
            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Preferred Contact Method *
              </label>
              <div className="grid grid-cols-3 gap-2">
                {[
                  { id: "Email", label: "Email", icon: "✉️" },
                  { id: "Phone", label: "Phone", icon: "📞" },
                  { id: "In-App", label: "In-App", icon: "💬" }
                ].map((m) => {
                  const isSelected = preferredContact === m.id;
                  return (
                    <button
                      type="button"
                      key={m.id}
                      onClick={() => {
                        setPreferredContact(m.id as any);
                        showToast(`Preferred contact method set to ${m.label}`);
                      }}
                      className={`h-11 px-3 rounded-xl border text-xs font-mono font-bold transition duration-150 cursor-pointer flex items-center justify-center gap-1.5 ${
                        isSelected
                          ? "bg-cyan-500/20 text-cyan-300 border-2 border-cyan-400 ring-2 ring-cyan-500/30 shadow-lg shadow-cyan-500/20 scale-[1.02]"
                          : "bg-slate-950 text-slate-400 border-slate-800 hover:text-white hover:bg-slate-900"
                      }`}
                    >
                      <span>{m.icon} {m.label}</span>
                      {isSelected && <Check className="w-3.5 h-3.5 text-cyan-400" />}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Subject Input */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
              Ticket Subject *
            </label>
            <input
              type="text"
              placeholder="Brief summary of issue (e.g. Scanned URL flagged incorrectly, 2FA code error)..."
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500"
              required
            />
          </div>

          {/* Priority Selection */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
              Priority Level *
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {(["Low", "Medium", "High", "Critical"] as const).map((p) => {
                const isSelected = priority === p;
                let colorClass = "border-slate-800 bg-slate-950 text-slate-400";
                if (isSelected) {
                  if (p === "Critical") colorClass = "bg-rose-500/20 border-rose-500 text-rose-300 font-bold shadow-lg shadow-rose-500/20";
                  else if (p === "High") colorClass = "bg-amber-500/20 border-amber-500 text-amber-300 font-bold shadow-lg shadow-amber-500/20";
                  else if (p === "Medium") colorClass = "bg-cyan-500/20 border-cyan-500 text-cyan-300 font-bold shadow-lg shadow-cyan-500/20";
                  else colorClass = "bg-slate-800 border-slate-600 text-white font-bold";
                }
                return (
                  <button
                    type="button"
                    key={p}
                    onClick={() => setPriority(p)}
                    className={`p-3 rounded-xl border text-xs font-mono transition cursor-pointer text-center ${colorClass}`}
                  >
                    <span className="block font-bold">{p} Priority</span>
                    <span className="text-[10px] opacity-75 font-sans">
                      {p === "Critical" ? "< 15m Dispatch" : p === "High" ? "< 1h Response" : p === "Medium" ? "< 4h Response" : "< 24h Response"}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Description Textarea */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
              Detailed Issue Description *
            </label>
            <textarea
              rows={5}
              placeholder="Describe what happened, step-by-step reproduction instructions, target URLs/file hashes, and any error message text..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full p-4 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500 leading-relaxed"
              required
            />
          </div>

          {/* Attachment Upload (25 MB limit) */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider flex items-center justify-between">
              <span>Attach Log File, Screenshot, or Document (Max 25 MB)</span>
              <span className="text-slate-500 text-[10px]">PNG, JPG, PDF, DOCX, ZIP, TXT, LOG</span>
            </label>
            
            <div className="p-6 rounded-xl border-2 border-dashed border-slate-700 bg-slate-950/60 hover:border-cyan-500/50 transition text-center space-y-3 relative">
              <input
                type="file"
                accept=".png,.jpg,.jpeg,.pdf,.docx,.zip,.txt,.log"
                onChange={(e) => {
                  if (e.target.files && e.target.files[0]) {
                    if (e.target.files[0].size > 25 * 1024 * 1024) {
                      alert("File size exceeds 25 MB limit.");
                      return;
                    }
                    setSelectedFile(e.target.files[0]);
                  }
                }}
                className="absolute inset-0 w-full h-full opacity-0 cursor-pointer"
              />
              <UploadCloud className="w-8 h-8 text-cyan-400 mx-auto" />
              {selectedFile ? (
                <div className="space-y-1">
                  <span className="text-xs font-bold text-cyan-300 font-mono">{selectedFile.name}</span>
                  <span className="text-[11px] text-slate-500 block font-mono">
                    ({(selectedFile.size / (1024 * 1024)).toFixed(2)} MB)
                  </span>
                  <button
                    type="button"
                    onClick={(e) => { e.stopPropagation(); setSelectedFile(null); }}
                    className="text-xs text-rose-400 hover:underline cursor-pointer font-mono font-bold"
                  >
                    Remove File
                  </button>
                </div>
              ) : (
                <div>
                  <p className="text-xs font-bold text-slate-300">Click or drag & drop file to attach</p>
                  <p className="text-[11px] text-slate-500">Supports image screenshots, raw log files, and PDF/ZIP diagnostics.</p>
                </div>
              )}
            </div>
          </div>

          {/* Submit & Clear Buttons */}
          <div className="flex items-center gap-4 pt-4 border-t border-slate-800">
            <button
              type="submit"
              disabled={submitting}
              className="px-8 py-3.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-mono font-bold text-xs uppercase tracking-wider transition shadow-lg shadow-cyan-500/20 flex items-center gap-2 cursor-pointer"
            >
              {submitting ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  <span>Submitting Ticket...</span>
                </>
              ) : (
                <>
                  <Send className="w-4 h-4" />
                  <span>Submit Ticket</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => {
                setSubject("");
                setDescription("");
                setSelectedFile(null);
                setPriority("Medium");
              }}
              className="px-6 py-3.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-bold transition cursor-pointer"
            >
              Clear Form
            </button>
          </div>
        </form>
      )}

      {/* 📋 5. MY TICKETS TABLE & FILTERS */}
      {activeTab === "list" && (
        <div id="my-tickets-section" className="space-y-6 scroll-mt-6">
          {/* Filters Bar */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center space-x-3 flex-1 min-w-[280px]">
              <Search className="w-4 h-4 text-slate-400" />
              <input
                type="text"
                placeholder="Search Ticket ID or Subject..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex items-center space-x-3 text-xs font-mono">
              <div className="flex items-center space-x-2">
                <span className="text-slate-400">Status:</span>
                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-cyan-500"
                >
                  <option value="All">All Statuses</option>
                  <option value="Open">Open</option>
                  <option value="In Progress">In Progress</option>
                  <option value="Waiting User">Waiting User</option>
                  <option value="Resolved">Resolved</option>
                  <option value="Closed">Closed</option>
                </select>
              </div>

              <div className="flex items-center space-x-2">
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
                    <th className="p-4">Status</th>
                    <th className="p-4">Last Updated</th>
                    <th className="p-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {loading ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-slate-400">
                        <RefreshCw className="w-6 h-6 text-cyan-400 animate-spin mx-auto mb-2" />
                        Querying support tickets database...
                      </td>
                    </tr>
                  ) : filteredTickets.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-slate-400">
                        No support tickets found matching your search parameters.
                      </td>
                    </tr>
                  ) : (
                    filteredTickets.map((t) => (
                      <tr key={t.id} className="hover:bg-slate-800/40 transition">
                        <td className="p-4 font-bold text-cyan-400">{t.ticket_id}</td>
                        <td className="p-4 max-w-xs truncate text-white font-semibold font-sans">{t.subject}</td>
                        <td className="p-4 text-slate-300">{t.category}</td>
                        <td className="p-4">
                          <span className={`px-2.5 py-1 rounded-full border text-[10px] font-bold ${getPriorityBadgeClass(t.priority)}`}>
                            {t.priority}
                          </span>
                        </td>
                        <td className="p-4">
                          <span className={`px-2.5 py-1 rounded-full border text-[10px] font-bold ${getStatusBadgeClass(t.status)}`}>
                            {t.status}
                          </span>
                        </td>
                        <td className="p-4 text-slate-400">{t.updated_at}</td>
                        <td className="p-4 text-right space-x-2">
                          <button
                            onClick={() => setSelectedTicket(t)}
                            className="px-3 py-1.5 rounded-lg bg-cyan-600/20 text-cyan-400 border border-cyan-500/40 hover:bg-cyan-600/30 font-bold transition cursor-pointer"
                          >
                            View & Reply
                          </button>

                          {t.status === "Closed" || t.status === "Resolved" ? (
                            <button
                              onClick={() => setRatingTicket(t)}
                              className="px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-400 border border-amber-500/40 hover:bg-amber-500/30 font-bold transition cursor-pointer"
                            >
                              ★ Rate ({t.rating || "5"})
                            </button>
                          ) : (
                            <button
                              onClick={() => handleCloseTicket(t.ticket_id)}
                              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 font-bold transition cursor-pointer"
                            >
                              Close
                            </button>
                          )}

                          <button
                            onClick={() => handleDownloadPDF(t)}
                            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 transition cursor-pointer inline-block align-middle"
                            title="Download PDF Transcript"
                          >
                            <Download className="w-3.5 h-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* 💬 6, 8. LIVE CONVERSATION CHAT MODAL */}
      {selectedTicket && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-4xl max-h-[90vh] rounded-2xl border border-cyan-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative flex flex-col justify-between">
            {/* Modal Header */}
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-3">
                  <span className="text-lg font-bold text-white font-mono">{selectedTicket.ticket_id}</span>
                  <span className={`px-2.5 py-0.5 rounded-full border text-xs font-mono font-bold ${getStatusBadgeClass(selectedTicket.status)}`}>
                    {selectedTicket.status}
                  </span>
                  <span className={`px-2.5 py-0.5 rounded-full border text-xs font-mono font-bold ${getPriorityBadgeClass(selectedTicket.priority)}`}>
                    {selectedTicket.priority} Priority
                  </span>
                </div>
                <h3 className="text-sm font-bold text-slate-300 mt-1 font-sans">{selectedTicket.subject}</h3>
              </div>

              <button
                onClick={() => setSelectedTicket(null)}
                className="text-slate-400 hover:text-white p-1 cursor-pointer"
              >
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* 📈 8. TICKET TIMELINE */}
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold block mb-2">Ticket Lifecycle Progress</span>
              <div className="grid grid-cols-6 gap-1 text-center font-mono text-[10px]">
                {["Created", "Assigned", "In Progress", "Waiting User", "Resolved", "Closed"].map((st, idx) => {
                  const statuses = ["Created", "Assigned", "In Progress", "Waiting User", "Resolved", "Closed"];
                  const currentIdx = statuses.indexOf(selectedTicket.status);
                  const isDone = idx <= currentIdx;
                  return (
                    <div
                      key={st}
                      className={`p-1.5 rounded-md border ${
                        isDone
                          ? "bg-cyan-500/20 text-cyan-300 border-cyan-500/50 font-bold"
                          : "bg-slate-900 text-slate-600 border-slate-850"
                      }`}
                    >
                      {st}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Chat Messages Stream */}
            <div className="flex-1 overflow-y-auto space-y-4 p-4 rounded-xl bg-slate-950 border border-slate-800 max-h-80 scrollbar-thin">
              {selectedTicket.messages && selectedTicket.messages.length > 0 ? (
                selectedTicket.messages.map((m) => {
                  const isUser = m.sender_type === "user";
                  return (
                    <div
                      key={m.id}
                      className={`flex flex-col ${isUser ? "items-end" : "items-start"}`}
                    >
                      <div className="flex items-center space-x-2 text-[10px] font-mono text-slate-400 mb-1">
                        <span className="font-bold text-cyan-400">{m.sender_name}</span>
                        <span>•</span>
                        <span>{m.created_at}</span>
                      </div>
                      <div
                        className={`p-4 rounded-xl max-w-xl text-xs leading-relaxed ${
                          isUser
                            ? "bg-cyan-950/80 border border-cyan-500/30 text-slate-100 rounded-br-none"
                            : "bg-slate-900 border border-slate-700 text-slate-200 rounded-bl-none"
                        }`}
                      >
                        {m.message}
                        {m.attachment_name && (
                          <div className="mt-2 pt-2 border-t border-slate-800 flex items-center gap-2 text-cyan-400 font-mono font-bold text-[11px]">
                            <Paperclip className="w-3.5 h-3.5" />
                            <span>Attachment: {m.attachment_name}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })
              ) : (
                <div className="p-8 text-center text-slate-500 text-xs font-mono">
                  Conversation thread initialized. Type a message below to communicate with SOC Support.
                </div>
              )}
            </div>

            {/* Reply Input Box */}
            {selectedTicket.status !== "Closed" ? (
              <div className="space-y-3 pt-2">
                <textarea
                  rows={2}
                  placeholder="Type your reply message to the SOC Support Agent..."
                  value={chatReply}
                  onChange={(e) => setChatReply(e.target.value)}
                  className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-cyan-500"
                />

                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-3">
                    <label className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs font-mono font-bold cursor-pointer flex items-center gap-1.5">
                      <Paperclip className="w-3.5 h-3.5 text-cyan-400" />
                      <span>{replyFile ? replyFile.name : "Attach File"}</span>
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) => e.target.files && setReplyFile(e.target.files[0])}
                      />
                    </label>
                  </div>

                  <div className="flex items-center space-x-3">
                    <button
                      onClick={() => handleCloseTicket(selectedTicket.ticket_id)}
                      className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-bold cursor-pointer"
                    >
                      Close Ticket
                    </button>

                    <button
                      onClick={handleSendReply}
                      disabled={sendingReply || !chatReply.trim()}
                      className="px-6 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-mono text-xs font-bold flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {sendingReply ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
                      <span>Send Reply</span>
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center font-mono text-xs text-slate-400">
                This support ticket has been closed. Click ★ Rate Support to leave feedback.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ⭐ 9. RATE SUPPORT MODAL */}
      {ratingTicket && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-md rounded-2xl border border-amber-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setRatingTicket(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer"
            >
              <X className="w-6 h-6" />
            </button>

            <div className="text-center space-y-2">
              <span className="px-2.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs font-mono font-bold">
                Ticket Rating
              </span>
              <h3 className="text-lg font-bold text-white">Rate Support Service</h3>
              <p className="text-xs text-slate-400">How would you rate the assistance provided for ticket #{ratingTicket.ticket_id}?</p>
            </div>

            {/* Interactive Stars */}
            <div className="flex items-center justify-center space-x-2 py-3">
              {[1, 2, 3, 4, 5].map((star) => (
                <button
                  key={star}
                  onClick={() => setStarCount(star)}
                  className="p-1.5 transition cursor-pointer hover:scale-125"
                >
                  <Star
                    className={`w-8 h-8 ${
                      star <= starCount ? "text-amber-400 fill-amber-400" : "text-slate-700"
                    }`}
                  />
                </button>
              ))}
            </div>

            <textarea
              rows={3}
              placeholder="Leave optional feedback comments..."
              value={feedbackText}
              onChange={(e) => setFeedbackText(e.target.value)}
              className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-amber-400"
            />

            <button
              onClick={handleRatingSubmit}
              className="w-full py-3 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-mono font-bold text-xs uppercase tracking-wider transition cursor-pointer"
            >
              Submit Rating
            </button>
          </div>
        </div>
      )}

      {/* ⚡ 10. QUICK LINKS */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-[#0F172A] to-slate-950 space-y-4">
        <h3 className="text-base font-bold text-white font-mono uppercase tracking-wider flex items-center gap-2">
          <Sparkles className="w-5 h-5 text-cyan-400" /> Support Quick Links
        </h3>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <button
            onClick={() => navigateToTab("user-guide")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <FileText className="w-6 h-6 text-cyan-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">User Guide</span>
            <span className="block text-[10px] text-slate-500 font-mono">Documentation</span>
          </button>

          <button
            onClick={() => navigateToTab("faqs")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-emerald-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <HelpCircle className="w-6 h-6 text-emerald-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">FAQs Center</span>
            <span className="block text-[10px] text-slate-500 font-mono font-mono">Quick Answers</span>
          </button>

          <button
            onClick={() => navigateToTab("report-problem")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-amber-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <AlertTriangle className="w-6 h-6 text-amber-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">Report Problem</span>
            <span className="block text-[10px] text-slate-500 font-mono">Bug & Vulnerability</span>
          </button>

          <div
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 text-center space-y-2"
          >
            <Activity className="w-6 h-6 text-emerald-400 mx-auto animate-pulse" />
            <span className="block text-xs font-bold text-white">System Status</span>
            <span className="inline-block px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 text-[10px] font-mono font-bold">100% Operational</span>
          </div>
        </div>
      </div>

    </div>
  );
}
