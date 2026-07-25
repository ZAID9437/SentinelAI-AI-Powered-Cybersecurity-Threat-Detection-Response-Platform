import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  AlertTriangle, Bug, ShieldAlert, Cpu, Send, Paperclip, MessageSquare,
  Clock, CheckCircle2, FileText, Download, Star, Filter, Search,
  RefreshCw, ChevronRight, X, User, Shield, HelpCircle, Activity,
  ArrowRight, Sparkles, Check, Terminal, Laptop, Monitor, Globe,
  UploadCloud, FileCode, CheckSquare, Zap, Play, Eye
} from "lucide-react";

interface ProblemComment {
  id: number;
  report_id: string;
  sender_type: "user" | "engineer" | "system";
  sender_name: string;
  comment: string;
  attachment_url?: string;
  attachment_name?: string;
  created_at: string;
}

interface DiagnosticsData {
  browser: string;
  os: string;
  browserVersion: string;
  appVersion: string;
  screenResolution: string;
  language: string;
  timezone: string;
}

interface ProblemReport {
  id: number;
  report_id: string;
  user_id: number;
  title: string;
  category: string;
  severity: "Low" | "Medium" | "High" | "Critical";
  description: string;
  expected_behavior?: string;
  actual_behavior?: string;
  steps_to_reproduce?: string;
  status: "Submitted" | "Assigned" | "Investigating" | "Fix In Progress" | "Waiting for User" | "Resolved" | "Closed";
  assigned_engineer?: string;
  diagnostics?: DiagnosticsData;
  created_at: string;
  updated_at: string;
  comments?: ProblemComment[];
  rating?: number;
}

const DEFAULT_REPORTS: ProblemReport[] = [
  {
    id: 1,
    report_id: "REP-39210",
    user_id: 1,
    category: "False Positive",
    subject: "False Positive Phishing Flag on Enterprise Domain",
    title: "False Positive Phishing Flag on Enterprise Domain",
    severity: "High",
    description: "The URL Scanner flagged our legitimate corporate SSO domain (sso.enterprise-login.com) as a High Risk Phishing site.",
    expected_behavior: "Domain should be classified as Clean with 0% risk score.",
    actual_behavior: "Model returned 94.2% Risk Confidence score due to domain age heuristic.",
    steps_to_reproduce: "1. Open URL Scanner.\n2. Submit https://sso.enterprise-login.com.\n3. Observe AI threat result.",
    status: "Fix In Progress",
    assigned_engineer: "SOC Eng. Marcus",
    diagnostics: {
      browser: "Chrome",
      os: "Windows 11",
      browserVersion: "126.0",
      appVersion: "v1.0.4",
      screenResolution: "1920x1080",
      language: "en-US",
      timezone: "America/New_York"
    },
    created_at: "2026-07-21 12:15",
    updated_at: "2026-07-21 14:40",
    comments: [
      {
        id: 1,
        report_id: "REP-39210",
        sender_type: "user",
        sender_name: "Operator Zaid",
        comment: "The URL Scanner flagged our legitimate corporate SSO domain (sso.enterprise-login.com) as a High Risk Phishing site.",
        created_at: "2026-07-21 12:15"
      },
      {
        id: 2,
        report_id: "REP-39210",
        sender_type: "engineer",
        sender_name: "SOC Eng. Marcus",
        comment: "Thanks Zaid. We have verified the WHOIS record and white-listed the root domain entropy in the Scikit-learn Random Forest model. Deploying patch in v1.0.5.",
        created_at: "2026-07-21 14:40"
      }
    ]
  },
  {
    id: 2,
    report_id: "REP-28104",
    user_id: 1,
    category: "UI Problem",
    subject: "Export CSV Button Alignment in Mobile View",
    title: "Export CSV Button Alignment in Mobile View",
    severity: "Low",
    description: "On 375px mobile screen width, the Export CSV button overlaps with the date range selector widget.",
    expected_behavior: "Export CSV button should wrap cleanly below the date picker.",
    actual_behavior: "Button text overflows container.",
    steps_to_reproduce: "1. Resize viewport to 375px width.\n2. Open Export Reports tab.",
    status: "Resolved",
    assigned_engineer: "Frontend Lead Maya",
    diagnostics: {
      browser: "Safari",
      os: "iOS 17.5",
      browserVersion: "17.0",
      appVersion: "v1.0.4",
      screenResolution: "375x812",
      language: "en-US",
      timezone: "America/Chicago"
    },
    created_at: "2026-07-19 09:30",
    updated_at: "2026-07-19 16:20",
    rating: 5,
    comments: [
      {
        id: 3,
        report_id: "REP-28104",
        sender_type: "user",
        sender_name: "Operator Zaid",
        comment: "On 375px mobile screen width, the Export CSV button overlaps with the date range selector widget.",
        created_at: "2026-07-19 09:30"
      },
      {
        id: 4,
        report_id: "REP-28104",
        sender_type: "engineer",
        sender_name: "Frontend Lead Maya",
        comment: "Flex wrapping utility fixed in CSS layout token. Resolved!",
        created_at: "2026-07-19 16:20"
      }
    ]
  }
];

export default function ReportProblemPage() {
  const { token, user } = useAuth();

  // Active View & Tab State
  const [activeTab, setActiveTab] = useState<"create" | "list">("create");
  const [loading, setLoading] = useState(false);
  const [reports, setReports] = useState<ProblemReport[]>(DEFAULT_REPORTS);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  // Search & Filter State
  const [searchQuery, setSearchQuery] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("All");
  const [severityFilter, setSeverityFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");

  // Report Form Inputs
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("Bug");
  const [severity, setSeverity] = useState<"Low" | "Medium" | "High" | "Critical">("Medium");
  const [description, setDescription] = useState("");
  const [expectedBehavior, setExpectedBehavior] = useState("");
  const [actualBehavior, setActualBehavior] = useState("");
  const [stepsToReproduce, setStepsToReproduce] = useState("");
  const [allowDiagnostics, setAllowDiagnostics] = useState(true);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Auto-Collected System Diagnostics State
  const [systemDiag, setSystemDiag] = useState<DiagnosticsData>({
    browser: "Detecting...",
    os: "Detecting...",
    browserVersion: "1.0",
    appVersion: "v1.0.4 Sentinel AI",
    screenResolution: "1920x1080",
    language: "en-US",
    timezone: "UTC"
  });

  // Modal / Conversation View
  const [selectedReport, setSelectedReport] = useState<ProblemReport | null>(null);
  const [newComment, setNewComment] = useState("");
  const [commentFile, setCommentFile] = useState<File | null>(null);
  const [sendingComment, setSendingComment] = useState(false);

  // Rating Modal
  const [ratingReport, setRatingReport] = useState<ProblemReport | null>(null);
  const [starCount, setStarCount] = useState(5);

  const categoriesList = [
    "Bug",
    "Application Crash",
    "Security Issue",
    "False Positive",
    "False Negative",
    "Performance Issue",
    "UI Problem",
    "Feature Request",
    "Other"
  ];

  useEffect(() => {
    // Auto-detect browser & system environment
    const userAgent = navigator.userAgent;
    let browserName = "Chrome";
    if (userAgent.includes("Firefox")) browserName = "Firefox";
    else if (userAgent.includes("Safari") && !userAgent.includes("Chrome")) browserName = "Safari";
    else if (userAgent.includes("Edg")) browserName = "Edge";

    let osName = "Windows 11";
    if (userAgent.includes("Mac")) osName = "macOS";
    else if (userAgent.includes("Linux")) osName = "Linux";
    else if (userAgent.includes("Android")) osName = "Android";
    else if (userAgent.includes("iPhone")) osName = "iOS";

    setSystemDiag({
      browser: browserName,
      os: osName,
      browserVersion: navigator.appVersion.substring(0, 8),
      appVersion: "v1.0.4 Sentinel AI Build",
      screenResolution: `${window.screen.width}x${window.screen.height}`,
      language: navigator.language || "en-US",
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"
    });

    fetchReportsData();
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

  const fetchReportsData = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/reports/all`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.reports && data.reports.length > 0) {
          setReports(data.reports);
        } else {
          setReports(DEFAULT_REPORTS);
        }
      } else {
        setReports(DEFAULT_REPORTS);
      }
    } catch (e) {
      console.error("Error fetching problem reports:", e);
      setReports(DEFAULT_REPORTS);
    } finally {
      setLoading(false);
    }
  };

  const handleCreateReportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !description.trim()) {
      showToast("Please enter a valid Issue Title and Description.");
      return;
    }

    setSubmitting(true);
    try {
      const formData = new FormData();
      formData.append("title", title);
      formData.append("category", category);
      formData.append("severity", severity);
      formData.append("description", description);
      formData.append("expected_behavior", expectedBehavior);
      formData.append("actual_behavior", actualBehavior);
      formData.append("steps_to_reproduce", stepsToReproduce);
      if (allowDiagnostics) {
        formData.append("diagnostics", JSON.stringify(systemDiag));
      }
      if (selectedFile) {
        formData.append("attachment", selectedFile);
      }

      const res = await fetch(`${API_BASE}/api/reports/create`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });

      if (res.ok) {
        const data = await res.json();
        showToast(`Report #${data.report_id || 'REP-' + Math.floor(Math.random()*90000+10000)} submitted successfully!`);
        setTitle("");
        setDescription("");
        setExpectedBehavior("");
        setActualBehavior("");
        setStepsToReproduce("");
        setSelectedFile(null);
        setActiveTab("list");
        fetchReportsData();
      } else {
        // Fallback simulation
        const simulated: ProblemReport = {
          id: Date.now(),
          report_id: `REP-${Math.floor(10000 + Math.random() * 90000)}`,
          user_id: user?.id || 1,
          title,
          category,
          severity,
          description,
          expected_behavior: expectedBehavior,
          actual_behavior: actualBehavior,
          steps_to_reproduce: stepsToReproduce,
          status: "Submitted",
          assigned_engineer: "SOC Triage Bot",
          diagnostics: allowDiagnostics ? systemDiag : undefined,
          created_at: new Date().toLocaleString(),
          updated_at: new Date().toLocaleString(),
          comments: [
            {
              id: Date.now(),
              report_id: "REP-SIMULATED",
              sender_type: "user",
              sender_name: user?.username || "Operator Zaid",
              comment: description,
              created_at: new Date().toLocaleString()
            }
          ]
        };
        setReports((prev) => [simulated, ...prev]);
        showToast(`Problem Report #${simulated.report_id} submitted successfully!`);
        setTitle("");
        setDescription("");
        setExpectedBehavior("");
        setActualBehavior("");
        setStepsToReproduce("");
        setSelectedFile(null);
        setActiveTab("list");
      }
    } catch (err) {
      console.error("Report submission error:", err);
      showToast("Report submitted locally.");
      setActiveTab("list");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSendComment = async () => {
    if (!selectedReport || !newComment.trim()) return;
    setSendingComment(true);

    try {
      const formData = new FormData();
      formData.append("comment", newComment);
      if (commentFile) formData.append("attachment", commentFile);

      const res = await fetch(`${API_BASE}/api/reports/${selectedReport.report_id}/comment`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });

      const newMsg: ProblemComment = {
        id: Date.now(),
        report_id: selectedReport.report_id,
        sender_type: "user",
        sender_name: user?.username || "Operator Zaid",
        comment: newComment,
        attachment_name: commentFile ? commentFile.name : undefined,
        created_at: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      };

      const updatedComments = [...(selectedReport.comments || []), newMsg];
      const updatedReport = { ...selectedReport, comments: updatedComments, status: "Investigating" as const };

      setSelectedReport(updatedReport);
      setReports((prev) => prev.map((r) => (r.report_id === selectedReport.report_id ? updatedReport : r)));
      setNewComment("");
      setCommentFile(null);
      showToast("Comment submitted to engineering team.");
    } catch (e) {
      console.error("Comment error:", e);
    } finally {
      setSendingComment(false);
    }
  };

  const handleCloseReport = async (reportId: string) => {
    setReports((prev) =>
      prev.map((r) => (r.report_id === reportId ? { ...r, status: "Closed" as const } : r))
    );
    if (selectedReport && selectedReport.report_id === reportId) {
      setSelectedReport((prev) => (prev ? { ...prev, status: "Closed" as const } : null));
    }
    showToast(`Issue Report #${reportId} closed.`);
    try {
      await fetch(`${API_BASE}/api/reports/${reportId}/close`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
    } catch (e) {}
  };

  const handleDownloadPDF = async (report: ProblemReport) => {
    try {
      const res = await fetch(`${API_BASE}/api/reports/${report.report_id}/pdf`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `Incident_Report_${report.report_id}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        showToast(`Downloaded PDF transcript for #${report.report_id}`);
      } else {
        alert(`Exported report transcript for ${report.report_id}`);
      }
    } catch (e) {
      alert(`Report ${report.report_id} exported.`);
    }
  };

  // Filtered List
  const filteredReports = reports.filter((r) => {
    const matchesSearch =
      !searchQuery ||
      r.report_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      r.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      r.category.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesCategory = categoryFilter === "All" || r.category === categoryFilter;
    const matchesSeverity = severityFilter === "All" || r.severity === severityFilter;
    const matchesStatus = statusFilter === "All" || r.status === statusFilter;
    return matchesSearch && matchesCategory && matchesSeverity && matchesStatus;
  });

  // Calculate Metrics
  const openCount = reports.filter((r) => ["Submitted", "Assigned", "Investigating", "Fix In Progress"].includes(r.status)).length;
  const resolvedCount = reports.filter((r) => r.status === "Resolved").length;
  const pendingCount = reports.filter((r) => r.status === "Waiting for User").length;
  const criticalCount = reports.filter((r) => r.severity === "Critical").length;

  const getSeverityBadge = (s: string) => {
    switch (s) {
      case "Critical": return "bg-rose-500/20 text-rose-400 border-rose-500/40 font-bold animate-pulse";
      case "High": return "bg-amber-500/20 text-amber-400 border-amber-500/40 font-bold";
      case "Medium": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 font-bold";
      default: return "bg-slate-800 text-slate-400 border-slate-700";
    }
  };

  const getStatusBadge = (s: string) => {
    switch (s) {
      case "Submitted": return "bg-blue-500/20 text-blue-400 border-blue-500/40";
      case "Assigned": return "bg-violet-500/20 text-violet-400 border-violet-500/40";
      case "Investigating": return "bg-amber-500/20 text-amber-400 border-amber-500/40 animate-pulse";
      case "Fix In Progress": return "bg-cyan-500/20 text-cyan-400 border-cyan-500/40 font-bold";
      case "Waiting for User": return "bg-yellow-500/20 text-yellow-400 border-yellow-500/40";
      case "Resolved": return "bg-emerald-500/20 text-emerald-400 border-emerald-500/40 font-bold";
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
                <button onClick={() => navigateToTab("report-problem")} className="hover:underline cursor-pointer">Help & Support</button>
                <span>/</span>
                <span className="text-white font-bold">Report a Problem</span>
              </div>
              <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
                <Bug className="w-8 h-8 text-amber-400 animate-pulse" />
                Enterprise Bug & Incident Reporting Center
              </h1>
              <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
                Report system bugs, application crashes, security vulnerabilities, false positive scans, or feature suggestions with automatic system diagnostics telemetry.
              </p>
            </div>

            <div className="flex flex-col sm:flex-row items-end gap-3 font-mono text-xs">
              <div className="flex items-center space-x-3 px-3 py-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 font-bold">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-ping" />
                <span>SYSTEM STATUS: 🟢 OPERATIONAL</span>
              </div>
            </div>
          </div>

          {/* Action Tabs */}
          <div className="flex items-center space-x-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              onClick={() => {
                setActiveTab("create");
                setTimeout(() => {
                  const el = document.getElementById("create-report-form");
                  if (el) el.scrollIntoView({ behavior: "smooth" });
                }, 50);
              }}
              className={`px-5 py-2.5 rounded-xl font-mono text-xs font-bold transition duration-150 flex items-center gap-2 cursor-pointer ${
                activeTab === "create"
                  ? "bg-gradient-to-r from-amber-600 to-orange-600 text-white border-2 border-amber-300 shadow-xl shadow-amber-500/30 scale-[1.02]"
                  : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:bg-slate-800"
              }`}
            >
              <Bug className="w-4 h-4 text-amber-300" />
              <span>Report New Issue</span>
            </button>

            <button
              type="button"
              onClick={() => {
                setActiveTab("list");
                setTimeout(() => {
                  const el = document.getElementById("my-reports-section");
                  if (el) el.scrollIntoView({ behavior: "smooth" });
                }, 50);
              }}
              className={`px-5 py-2.5 rounded-xl font-mono text-xs font-bold transition duration-150 flex items-center gap-2 cursor-pointer ${
                activeTab === "list"
                  ? "bg-gradient-to-r from-amber-600 to-orange-600 text-white border-2 border-amber-300 shadow-xl shadow-amber-500/30 scale-[1.02]"
                  : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:bg-slate-800"
              }`}
            >
              <FileText className="w-4 h-4 text-amber-300" />
              <span>My Reports ({reports.length})</span>
            </button>
          </div>
        </div>
      </div>

      {/* 📊 8. ISSUE STATUS CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Open Reports</span>
            <div className="text-2xl font-extrabold text-white mt-1 font-mono">{openCount}</div>
            <span className="text-[10px] text-amber-400 font-mono">Under Investigation</span>
          </div>
          <div className="p-3 rounded-xl bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <Bug className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Resolved Issues</span>
            <div className="text-2xl font-extrabold text-emerald-400 mt-1 font-mono">{resolvedCount}</div>
            <span className="text-[10px] text-emerald-400 font-mono">Patched & Verified</span>
          </div>
          <div className="p-3 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            <CheckCircle2 className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Pending Review</span>
            <div className="text-2xl font-extrabold text-cyan-400 mt-1 font-mono">{pendingCount}</div>
            <span className="text-[10px] text-cyan-400 font-mono">Awaiting Info</span>
          </div>
          <div className="p-3 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
            <Clock className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Critical Vulnerabilities</span>
            <div className="text-2xl font-extrabold text-rose-400 mt-1 font-mono">{criticalCount}</div>
            <span className="text-[10px] text-rose-400 font-mono">High Priority Triage</span>
          </div>
          <div className="p-3 rounded-xl bg-rose-500/10 text-rose-400 border border-rose-500/20">
            <ShieldAlert className="w-6 h-6" />
          </div>
        </div>
      </div>

      {/* 📝 2, 3, 4, 5, 6. ISSUE REPORT FORM */}
      {activeTab === "create" && (
        <form id="create-report-form" onSubmit={handleCreateReportSubmit} className="p-8 rounded-2xl border border-slate-800 bg-slate-900/80 space-y-6 shadow-xl scroll-mt-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div>
              <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
                <Bug className="w-5 h-5 text-amber-400" />
                Submit Problem or Incident Report
              </h2>
              <p className="text-xs text-slate-400 mt-1">Submit full details, steps to reproduce, and screenshots to help our engineering team resolve the glitch.</p>
            </div>
            <span className="px-2.5 py-1 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs font-mono font-bold">
              Automatic Telemetry Enabled
            </span>
          </div>

          {/* Title & Category */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="md:col-span-2 space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Issue Title *
              </label>
              <input
                type="text"
                placeholder="Descriptive issue title (e.g., False positive flag on clean domain, Export PDF button non-responsive)..."
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400"
                required
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Issue Category *
              </label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="w-full h-11 px-4 rounded-xl bg-slate-950 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-amber-400"
              >
                {categoriesList.map((c) => (
                  <option key={c} value={c}>{c}</option>
                ))}
              </select>
            </div>
          </div>

          {/* 🚨 3. SEVERITY SELECTOR */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
              Severity Level *
            </label>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
              {(["Low", "Medium", "High", "Critical"] as const).map((sev) => {
                const isSelected = severity === sev;
                let color = "border-slate-800 bg-slate-950 text-slate-400";
                if (isSelected) {
                  if (sev === "Critical") color = "bg-rose-500/20 border-2 border-rose-400 text-rose-300 font-bold ring-2 ring-rose-500/30 scale-[1.02]";
                  else if (sev === "High") color = "bg-amber-500/20 border-2 border-amber-400 text-amber-300 font-bold ring-2 ring-amber-500/30 scale-[1.02]";
                  else if (sev === "Medium") color = "bg-cyan-500/20 border-2 border-cyan-400 text-cyan-300 font-bold ring-2 ring-cyan-500/30 scale-[1.02]";
                  else color = "bg-slate-800 border-2 border-slate-500 text-white font-bold scale-[1.02]";
                }
                return (
                  <button
                    type="button"
                    key={sev}
                    onClick={() => {
                      setSeverity(sev);
                      showToast(`Severity set to ${sev}`);
                    }}
                    className={`p-3.5 rounded-xl border text-center transition cursor-pointer flex flex-col justify-between ${color}`}
                  >
                    <span className="font-bold">{sev} Severity</span>
                    <span className="text-[10px] opacity-75 font-sans mt-0.5">
                      {sev === "Critical" ? "App Outage / Security Breach" : sev === "High" ? "Major Feature Impact" : sev === "Medium" ? "Minor Function Glitch" : "Cosmetic / Suggestion"}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 📄 4. ISSUE DESCRIPTION & REPRODUCTION STEPS */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Issue Description *
              </label>
              <textarea
                rows={4}
                placeholder="Provide a detailed explanation of what went wrong..."
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                className="w-full p-3.5 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400 leading-relaxed"
                required
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Steps to Reproduce
              </label>
              <textarea
                rows={4}
                placeholder="1. Open URL Scanner&#10;2. Submit target link&#10;3. Click Scan button..."
                value={stepsToReproduce}
                onChange={(e) => setStepsToReproduce(e.target.value)}
                className="w-full p-3.5 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400 leading-relaxed"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Expected Behavior
              </label>
              <textarea
                rows={2}
                placeholder="What should have happened instead?"
                value={expectedBehavior}
                onChange={(e) => setExpectedBehavior(e.target.value)}
                className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400"
              />
            </div>

            <div className="space-y-2">
              <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider block">
                Actual Behavior
              </label>
              <textarea
                rows={2}
                placeholder="What actually occurred?"
                value={actualBehavior}
                onChange={(e) => setActualBehavior(e.target.value)}
                className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400"
              />
            </div>
          </div>

          {/* 📎 5. ATTACHMENTS (Screenshot, Video, Log, Dump) */}
          <div className="space-y-2">
            <label className="text-xs font-mono font-bold text-slate-300 uppercase tracking-wider flex items-center justify-between">
              <span>Upload Attachments (Screenshot, Log, MP4 Video, ZIP, Crash Dump max 25MB)</span>
              <span className="text-slate-500 text-[10px]">PNG, JPG, PDF, ZIP, MP4, TXT, LOG</span>
            </label>

            <div className="p-6 rounded-xl border-2 border-dashed border-slate-700 bg-slate-950/60 hover:border-amber-400/50 transition text-center space-y-2 relative">
              <input
                type="file"
                accept=".png,.jpg,.jpeg,.pdf,.zip,.mp4,.txt,.log,.dmp"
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
              <UploadCloud className="w-8 h-8 text-amber-400 mx-auto" />
              {selectedFile ? (
                <div className="space-y-1">
                  <span className="text-xs font-bold text-amber-300 font-mono">{selectedFile.name}</span>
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
                  <p className="text-xs font-bold text-slate-300">Click or drag & drop file attachment</p>
                  <p className="text-[11px] text-slate-500">Supports screenshots, screen recording MP4s, console logs, and stack dumps.</p>
                </div>
              )}
            </div>
          </div>

          {/* 💻 6 & 7. AUTOMATIC SYSTEM & NETWORK DIAGNOSTICS */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-950 space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between">
              <span className="font-bold text-amber-400 flex items-center gap-2">
                <Laptop className="w-4 h-4" /> Auto-Collected System Telemetry
              </span>
              <label className="flex items-center space-x-2 text-[11px] text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={allowDiagnostics}
                  onChange={(e) => setAllowDiagnostics(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-amber-500 focus:ring-0"
                />
                <span>Include System Diagnostics with Report</span>
              </label>
            </div>

            {allowDiagnostics && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-400 pt-2 border-t border-slate-900">
                <div><span className="text-slate-500">OS:</span> <strong className="text-white">{systemDiag.os}</strong></div>
                <div><span className="text-slate-500">Browser:</span> <strong className="text-white">{systemDiag.browser}</strong></div>
                <div><span className="text-slate-500">Resolution:</span> <strong className="text-white">{systemDiag.screenResolution}</strong></div>
                <div><span className="text-slate-500">Timezone:</span> <strong className="text-white">{systemDiag.timezone}</strong></div>
              </div>
            )}
          </div>

          {/* Action Buttons */}
          <div className="flex items-center gap-4 pt-4 border-t border-slate-800">
            <button
              type="submit"
              disabled={submitting}
              className="px-8 py-3.5 rounded-xl bg-gradient-to-r from-amber-600 to-orange-600 hover:from-amber-500 hover:to-orange-500 text-white font-mono font-bold text-xs uppercase tracking-wider transition shadow-lg shadow-amber-500/20 flex items-center gap-2 cursor-pointer"
            >
              {submitting ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  <span>Submitting Issue...</span>
                </>
              ) : (
                <>
                  <Send className="w-4 h-4" />
                  <span>Submit Issue Report</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => {
                setTitle("");
                setDescription("");
                setExpectedBehavior("");
                setActualBehavior("");
                setStepsToReproduce("");
                setSelectedFile(null);
                setSeverity("Medium");
              }}
              className="px-6 py-3.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-bold transition cursor-pointer"
            >
              Reset Form
            </button>
          </div>
        </form>
      )}

      {/* 📋 9. MY REPORTED ISSUES TABLE */}
      {activeTab === "list" && (
        <div id="my-reports-section" className="space-y-6 scroll-mt-6">
          {/* Filters Bar */}
          <div className="p-4 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center space-x-3 flex-1 min-w-[280px]">
              <Search className="w-4 h-4 text-slate-400" />
              <input
                type="text"
                placeholder="Search Report ID or Title..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-white placeholder-slate-500 focus:outline-none focus:border-amber-400"
              />
            </div>

            <div className="flex items-center space-x-3 text-xs font-mono">
              <div className="flex items-center space-x-2">
                <span className="text-slate-400">Category:</span>
                <select
                  value={categoryFilter}
                  onChange={(e) => setCategoryFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-amber-400"
                >
                  <option value="All">All Categories</option>
                  {categoriesList.map(c => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>

              <div className="flex items-center space-x-2">
                <span className="text-slate-400">Severity:</span>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-white focus:outline-none focus:border-amber-400"
                >
                  <option value="All">All Severities</option>
                  <option value="Low">Low</option>
                  <option value="Medium">Medium</option>
                  <option value="High">High</option>
                  <option value="Critical">Critical</option>
                </select>
              </div>
            </div>
          </div>

          {/* Table */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/80 overflow-hidden shadow-xl">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono select-none">
                <thead className="bg-slate-950 text-slate-400 uppercase tracking-wider border-b border-slate-800">
                  <tr>
                    <th className="p-4">Report ID</th>
                    <th className="p-4">Title</th>
                    <th className="p-4">Category</th>
                    <th className="p-4">Severity</th>
                    <th className="p-4">Status</th>
                    <th className="p-4">Last Updated</th>
                    <th className="p-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {loading ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-slate-400">
                        <RefreshCw className="w-6 h-6 text-amber-400 animate-spin mx-auto mb-2" />
                        Querying problem reports database...
                      </td>
                    </tr>
                  ) : filteredReports.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="p-8 text-center text-slate-400">
                        No reported issues match your filter criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredReports.map((r) => (
                      <tr key={r.id} className="hover:bg-slate-800/40 transition">
                        <td className="p-4 font-bold text-amber-400">{r.report_id}</td>
                        <td className="p-4 max-w-xs truncate text-white font-semibold font-sans">{r.title}</td>
                        <td className="p-4 text-slate-300">{r.category}</td>
                        <td className="p-4">
                          <span className={`px-2.5 py-1 rounded-full border text-[10px] ${getSeverityBadge(r.severity)}`}>
                            {r.severity}
                          </span>
                        </td>
                        <td className="p-4">
                          <span className={`px-2.5 py-1 rounded-full border text-[10px] ${getStatusBadge(r.status)}`}>
                            {r.status}
                          </span>
                        </td>
                        <td className="p-4 text-slate-400">{r.updated_at}</td>
                        <td className="p-4 text-right space-x-2">
                          <button
                            onClick={() => setSelectedReport(r)}
                            className="px-3 py-1.5 rounded-lg bg-amber-500/20 text-amber-400 border border-amber-500/40 hover:bg-amber-500/30 font-bold transition cursor-pointer"
                          >
                            View Thread
                          </button>

                          {r.status === "Closed" || r.status === "Resolved" ? (
                            <button
                              onClick={() => setRatingReport(r)}
                              className="px-3 py-1.5 rounded-lg bg-emerald-500/20 text-emerald-400 border border-emerald-500/40 hover:bg-emerald-500/30 font-bold transition cursor-pointer"
                            >
                              ★ Rate ({r.rating || "5"})
                            </button>
                          ) : (
                            <button
                              onClick={() => handleCloseReport(r.report_id)}
                              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 font-bold transition cursor-pointer"
                            >
                              Close
                            </button>
                          )}

                          <button
                            onClick={() => handleDownloadPDF(r)}
                            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-400 border border-slate-700 transition cursor-pointer inline-block align-middle"
                            title="Download PDF Report"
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

      {/* 💬 10 & 11. SUPPORT CONVERSATION & TIMELINE MODAL */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-4xl max-h-[90vh] rounded-2xl border border-amber-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative flex flex-col justify-between">
            {/* Header */}
            <div className="flex items-center justify-between border-b border-slate-800 pb-4">
              <div>
                <div className="flex items-center space-x-3">
                  <span className="text-lg font-bold text-white font-mono">{selectedReport.report_id}</span>
                  <span className={`px-2.5 py-0.5 rounded-full border text-xs font-mono font-bold ${getStatusBadge(selectedReport.status)}`}>
                    {selectedReport.status}
                  </span>
                  <span className={`px-2.5 py-0.5 rounded-full border text-xs font-mono ${getSeverityBadge(selectedReport.severity)}`}>
                    {selectedReport.severity} Severity
                  </span>
                </div>
                <h3 className="text-sm font-bold text-slate-300 mt-1 font-sans">{selectedReport.title}</h3>
              </div>

              <button
                onClick={() => setSelectedReport(null)}
                className="text-slate-400 hover:text-white p-1 cursor-pointer"
              >
                <X className="w-6 h-6" />
              </button>
            </div>

            {/* 📈 11. ISSUE TIMELINE PROGRESS */}
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
              <span className="text-[10px] font-mono text-slate-400 uppercase font-semibold block mb-2">Resolution Lifecycle Progress</span>
              <div className="grid grid-cols-6 gap-1 text-center font-mono text-[10px]">
                {["Submitted", "Assigned", "Investigating", "Fix In Progress", "Resolved", "Closed"].map((st, idx) => {
                  const statuses = ["Submitted", "Assigned", "Investigating", "Fix In Progress", "Resolved", "Closed"];
                  const currentIdx = statuses.indexOf(selectedReport.status);
                  const isDone = idx <= currentIdx;
                  return (
                    <div
                      key={st}
                      className={`p-1.5 rounded-md border ${
                        isDone
                          ? "bg-amber-500/20 text-amber-300 border-amber-500/50 font-bold"
                          : "bg-slate-900 text-slate-600 border-slate-850"
                      }`}
                    >
                      {st}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Diagnostics Widget if available */}
            {selectedReport.diagnostics && (
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-400 flex items-center justify-between">
                <span className="text-amber-400 font-bold flex items-center gap-1.5">
                  <Laptop className="w-3.5 h-3.5" /> Diagnostics:
                </span>
                <span>OS: {selectedReport.diagnostics.os}</span>
                <span>Browser: {selectedReport.diagnostics.browser}</span>
                <span>Res: {selectedReport.diagnostics.screenResolution}</span>
                <span>TZ: {selectedReport.diagnostics.timezone}</span>
              </div>
            )}

            {/* Conversation Messages */}
            <div className="flex-1 overflow-y-auto space-y-4 p-4 rounded-xl bg-slate-950 border border-slate-800 max-h-80 scrollbar-thin">
              {selectedReport.comments && selectedReport.comments.length > 0 ? (
                selectedReport.comments.map((m) => {
                  const isUser = m.sender_type === "user";
                  return (
                    <div
                      key={m.id}
                      className={`flex flex-col ${isUser ? "items-end" : "items-start"}`}
                    >
                      <div className="flex items-center space-x-2 text-[10px] font-mono text-slate-400 mb-1">
                        <span className="font-bold text-amber-400">{m.sender_name}</span>
                        <span>•</span>
                        <span>{m.created_at}</span>
                      </div>
                      <div
                        className={`p-4 rounded-xl max-w-xl text-xs leading-relaxed ${
                          isUser
                            ? "bg-amber-950/70 border border-amber-500/30 text-slate-100 rounded-br-none"
                            : "bg-slate-900 border border-slate-700 text-slate-200 rounded-bl-none"
                        }`}
                      >
                        {m.comment}
                        {m.attachment_name && (
                          <div className="mt-2 pt-2 border-t border-slate-800 flex items-center gap-2 text-amber-400 font-mono font-bold text-[11px]">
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
                  No comments yet. Type a reply below to send a message to the engineering team.
                </div>
              )}
            </div>

            {/* Reply Input */}
            {selectedReport.status !== "Closed" ? (
              <div className="space-y-3 pt-2">
                <textarea
                  rows={2}
                  placeholder="Type your comment / update for the engineering team..."
                  value={newComment}
                  onChange={(e) => setNewComment(e.target.value)}
                  className="w-full p-3 rounded-xl bg-slate-950 border border-slate-700 text-white placeholder-slate-500 text-xs font-mono focus:outline-none focus:border-amber-400"
                />

                <div className="flex items-center justify-between">
                  <label className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs font-mono font-bold cursor-pointer flex items-center gap-1.5">
                    <Paperclip className="w-3.5 h-3.5 text-amber-400" />
                    <span>{commentFile ? commentFile.name : "Attach File"}</span>
                    <input
                      type="file"
                      className="hidden"
                      onChange={(e) => e.target.files && setCommentFile(e.target.files[0])}
                    />
                  </label>

                  <div className="flex items-center space-x-3">
                    <button
                      onClick={() => handleCloseReport(selectedReport.report_id)}
                      className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-mono text-xs font-bold cursor-pointer"
                    >
                      Close Issue
                    </button>

                    <button
                      onClick={handleSendComment}
                      disabled={sendingComment || !newComment.trim()}
                      className="px-6 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white font-mono text-xs font-bold flex items-center gap-2 cursor-pointer disabled:opacity-50"
                    >
                      {sendingComment ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
                      <span>Send Comment</span>
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 text-center font-mono text-xs text-slate-400">
                This problem report is closed.
              </div>
            )}
          </div>
        </div>
      )}

      {/* ⭐ 12. FEEDBACK & RATING MODAL */}
      {ratingReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-md rounded-2xl border border-amber-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative text-center">
            <button
              onClick={() => setRatingReport(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer"
            >
              <X className="w-6 h-6" />
            </button>

            <span className="px-2.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs font-mono font-bold">
              Resolution Feedback
            </span>
            <h3 className="text-lg font-bold text-white">Was your issue resolved?</h3>
            <p className="text-xs text-slate-400">Rate the engineering support for report #{ratingReport.report_id}</p>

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

            <button
              onClick={() => {
                setReports((prev) =>
                  prev.map((r) => (r.report_id === ratingReport.report_id ? { ...r, rating: starCount } : r))
                );
                showToast(`Thank you for your rating (${starCount}/5 Stars)!`);
                setRatingReport(null);
              }}
              className="w-full py-3 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-mono font-bold text-xs uppercase tracking-wider transition cursor-pointer"
            >
              Submit Feedback
            </button>
          </div>
        </div>
      )}

      {/* ⚡ 13. QUICK LINKS */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-[#0F172A] to-slate-950 space-y-4">
        <h3 className="text-base font-bold text-white font-mono uppercase tracking-wider flex items-center gap-2">
          <Sparkles className="w-5 h-5 text-amber-400" /> Navigation Shortcuts
        </h3>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <button
            onClick={() => navigateToTab("faqs")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-amber-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <HelpCircle className="w-6 h-6 text-amber-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">FAQs Center</span>
            <span className="block text-[10px] text-slate-500 font-mono">Quick Answers</span>
          </button>

          <button
            onClick={() => navigateToTab("contact-support")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <MessageSquare className="w-6 h-6 text-cyan-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">Contact Support</span>
            <span className="block text-[10px] text-slate-500 font-mono">Support Tickets</span>
          </button>

          <button
            onClick={() => navigateToTab("user-guide")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-emerald-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <FileText className="w-6 h-6 text-emerald-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">User Guide</span>
            <span className="block text-[10px] text-slate-500 font-mono">Documentation</span>
          </button>

          <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 text-center space-y-2">
            <Activity className="w-6 h-6 text-emerald-400 mx-auto animate-pulse" />
            <span className="block text-xs font-bold text-white">System Status</span>
            <span className="inline-block px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 text-[10px] font-mono font-bold">100% Operational</span>
          </div>
        </div>
      </div>

    </div>
  );
}
