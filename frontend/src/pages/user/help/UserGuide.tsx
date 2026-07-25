import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  BookOpen, Search, Download, Video, ShieldCheck, ShieldAlert, Cpu,
  HelpCircle, ChevronDown, ChevronRight, FileText, CheckCircle2,
  AlertTriangle, Lock, Users, ArrowRight, ExternalLink, Play, X,
  Terminal, Activity, RefreshCw, Sparkles, Layers, Shield, Key,
  Mail, FileSpreadsheet, Bell, UserCheck, Settings, Globe, HardDrive,
  Eye, Check, Clock, Radio, BarChart3, AlertOctagon, HelpCircle as QuestionIcon
} from "lucide-react";

interface GuideArticle {
  id: number;
  title: string;
  slug: string;
  category: string;
  summary: string;
  content: string;
  steps_json?: any;
  read_time: string;
  view_count: number;
}

interface VideoGuide {
  id: number;
  title: string;
  category: string;
  description: string;
  duration: string;
  thumbnail_url: string;
  video_url: string;
}

interface DownloadResource {
  id: number;
  title: string;
  description: string;
  file_type: string;
  file_size: string;
  download_url: string;
  category: string;
  download_count: number;
}

interface CommonIssue {
  id: number;
  title: string;
  category: string;
  problem: string;
  solution: string;
}

const DEFAULT_GUIDES: GuideArticle[] = [
  {
    id: 1,
    title: "Getting Started with Sentinel AI Platform",
    slug: "getting-started-sentinel-ai",
    category: "Getting Started",
    summary: "Comprehensive platform navigation overview, command portal layout, and active telemetry monitoring setup.",
    content: `Welcome to Sentinel AI – the next-generation AI-Powered Cybersecurity Threat Detection & Response Platform.

Key Concepts:
1. Real-time Threat Intelligence: Sentinel AI inspects URLs, emails, and file payloads using trained Scikit-learn Random Forest, XGBoost, and Deep Learning classifiers.
2. Threat Containment: Suspicious assets are quarantined automatically while generating SOC compliance reports.
3. Dynamic RBAC: Permission nodes ensure strict isolation between Super Admin, Admin, and User roles.`,
    steps_json: [
      { title: "Login & Authentication", desc: "Authenticate using your email and password. Enable MFA if prompted." },
      { title: "Explore Dashboard", desc: "Check your My Security Score widget, active threats, and SOC system health." },
      { title: "Execute First Scan", desc: "Open Threat Detection and submit your first URL or File." }
    ],
    read_time: "4 min read",
    view_count: 124
  },
  {
    id: 2,
    title: "Dashboard Navigation & Security Widgets Guide",
    slug: "dashboard-navigation-guide",
    category: "Dashboard",
    summary: "Detailed guide on interpreting Security Health, Threat Heatmap, and SOC Telemetry metrics.",
    content: `The Sentinel AI Dashboard provides a single-pane-of-glass interface into system posture.

Main Widgets:
• My Security Score: Displays overall posture from 0-100 based on clean scans, password age, and MFA status.
• Threat Heatmap: Visual map of geographic IP origin for blocked threats.
• Live Telemetry Stream: Real-time websocket/polling feed showing inbound security events.`,
    steps_json: [
      { title: "Monitor Score", desc: "Keep your Security Score above 85 by resolving pending threat recommendations." },
      { title: "Filter Alerts", desc: "Use the category selector to isolate Critical from Low severity incidents." }
    ],
    read_time: "6 min read",
    view_count: 98
  },
  {
    id: 3,
    title: "URL Threat Scanner Operational Manual",
    slug: "url-threat-scanner-manual",
    category: "Threat Detection",
    summary: "Step-by-step guide to scanning URLs for phishing, malware, and credential theft vectors.",
    content: `The URL Scanner uses multi-engine analysis:
1. Random Forest Machine Learning Model trained on 500,000+ domain features.
2. WHOIS domain age inspection.
3. SSL certificate revocation and redirection chain tracking.

Steps:
Step 1: Open URL Scanner under Threat Detection.
Step 2: Paste the target web address.
Step 3: Click Scan URL.
Step 4: Review AI Confidence and Threat Flags.
Step 5: Download PDF Report.`,
    steps_json: [
      { title: "Input URL", desc: "Paste full HTTP or HTTPS string." },
      { title: "Analyze Results", desc: "Check risk score, IP location, and SSL validation." }
    ],
    read_time: "5 min read",
    view_count: 210
  },
  {
    id: 4,
    title: "Email Threat Scanner & Header Analysis Guide",
    slug: "email-threat-scanner-guide",
    category: "Threat Detection",
    summary: "How to analyze email headers, MIME text, SPF/DKIM authentication, and malicious links.",
    content: `Email phishing remains the #1 vector for initial network intrusion. Sentinel AI scans email headers and bodies to detect domain spoofing, suspicious urgency, and hidden tracking pixels.

Capabilities:
• SPF, DKIM, and DMARC verification.
• Embedded URL extraction & reputation check.
• Attachment macro and executable virus scanning.`,
    steps_json: [
      { title: "Upload Email", desc: "Drop .eml file or paste email header." },
      { title: "Review XAI Breakdown", desc: "Read step-by-step AI explanation of why the email was flagged." }
    ],
    read_time: "7 min read",
    view_count: 165
  },
  {
    id: 5,
    title: "File Sandbox Malware Scanner Instructions",
    slug: "file-sandbox-scanner-instructions",
    category: "Threat Detection",
    summary: "Static binary inspection, SHA-256 hash lookup, and sandbox file quarantine procedures.",
    content: `Upload executables (.exe, .dll, .bin), documents (.docx, .pdf, .xlsm), and scripts (.js, .py, .ps1) for deep malware analysis.

Features:
• Instant SHA-256 and MD5 hash generation.
• Static PE header code inspection.
• Automatic Quarantine for infected payloads.`,
    steps_json: [
      { title: "Drag & Drop", desc: "Select file up to 25MB." },
      { title: "Inspect Hash", desc: "Cross-reference with global threat intelligence databases." }
    ],
    read_time: "8 min read",
    view_count: 189
  },
  {
    id: 6,
    title: "AI Security Engine & Explainable AI (XAI) Guide",
    slug: "ai-engine-explainable-ai-guide",
    category: "Security Center",
    summary: "Learn how SHAP feature attribution and confidence scoring explain threat decisions.",
    content: `Sentinel AI never acts as a black box. Our Explainable AI (XAI) engine exposes exact feature weights (e.g., domain entropy +0.35, missing SSL +0.28) so security analysts understand why a payload was blocked.`,
    steps_json: [
      { title: "Open XAI Engine", desc: "Click Explainable AI under Security Center." },
      { title: "Review Feature Weights", desc: "Examine top contributing indicators." }
    ],
    read_time: "6 min read",
    view_count: 142
  },
  {
    id: 7,
    title: "Generating & Downloading SOC Reports",
    slug: "generating-downloading-soc-reports",
    category: "Reports",
    summary: "Exporting Threat Reports, Audit Logs, and Executive Summaries in PDF, CSV, and Excel.",
    content: `Compliance and incident documentation made simple. Sentinel AI allows instant PDF compilation with custom watermarks, executive summaries, and mitigation playbooks.`,
    steps_json: [
      { title: "Select Date Range", desc: "Choose custom start and end dates." },
      { title: "Export Format", desc: "Click Download PDF or Export CSV." }
    ],
    read_time: "5 min read",
    view_count: 115
  },
  {
    id: 8,
    title: "Notifications & Real-Time Alerts Configuration",
    slug: "notifications-alerts-configuration-guide",
    category: "Notifications",
    summary: "Configure alert thresholds, email notifications, push triggers, and incident severity routing.",
    content: `Sentinel AI provides instant notification feeds across email, SMS, and dashboard banners.

Alert Thresholds:
• Critical Severity: Immediate email & push dispatch.
• High Severity: Aggregated hourly summary.
• System Events: Dashboard notification log.`,
    steps_json: [
      { title: "Open Notifications", desc: "Navigate to Notifications tab from top bar or sidebar." },
      { title: "Configure Delivery", desc: "Toggle Email, Push, or SMS notifications based on risk score." }
    ],
    read_time: "4 min read",
    view_count: 76
  },
  {
    id: 9,
    title: "Profile & MFA Security Management",
    slug: "profile-mfa-security-management",
    category: "Profile",
    summary: "Configuring user credentials, enabling Multi-Factor Authentication, and reviewing sessions.",
    content: `Keep your operator profile secure:
• Enable MFA via Google Authenticator or Email OTP.
• View active login sessions and terminate unknown devices.
• Update contact details and designation.`,
    steps_json: [
      { title: "Go to Profile", desc: "Click Profile from sidebar." },
      { title: "Enable 2FA", desc: "Scan QR code or click Email OTP." }
    ],
    read_time: "4 min read",
    view_count: 87
  },
  {
    id: 10,
    title: "System Preferences & Security Settings Guide",
    slug: "system-preferences-settings-guide",
    category: "Settings",
    summary: "Managing API keys, password policies, SMTP configuration, and WAF rules.",
    content: `Administrative controls for Sentinel AI platform configuration:
• API Keys: Generate scoped REST API tokens.
• Password Policy: Set min length, expiry, and complexity rules.
• WAF Rules: Enable SQL Injection, XSS, and Bot mitigation filters.`,
    steps_json: [
      { title: "Access Settings", desc: "Navigate to Settings menu." },
      { title: "Save Changes", desc: "Click Save Configuration to apply instantly." }
    ],
    read_time: "6 min read",
    view_count: 94
  }
];

export default function UserGuidePage() {
  const { token, user } = useAuth();

  // Component States
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("All");
  const [guides, setGuides] = useState<GuideArticle[]>(DEFAULT_GUIDES);
  const [videoGuides, setVideoGuides] = useState<VideoGuide[]>([]);
  const [downloads, setDownloads] = useState<DownloadResource[]>([]);
  const [commonIssues, setCommonIssues] = useState<CommonIssue[]>([]);
  const [recentlyViewed, setRecentlyViewed] = useState<any[]>([]);

  // Accordion & Modals
  const [expandedGuides, setExpandedGuides] = useState<Record<number, boolean>>({});
  const [activeArticle, setActiveArticle] = useState<GuideArticle | null>(null);
  const [activeVideo, setActiveVideo] = useState<VideoGuide | null>(null);
  const [activeIssue, setActiveIssue] = useState<CommonIssue | null>(null);
  const [downloadingDoc, setDownloadingDoc] = useState<string | null>(null);
  const [activeTabScanner, setActiveTabScanner] = useState<"url" | "email" | "file">("url");

  const categories = [
    "All",
    "Getting Started",
    "Dashboard",
    "Threat Detection",
    "Security Center",
    "Reports",
    "Notifications",
    "Profile",
    "Settings"
  ];

  useEffect(() => {
    fetchDocumentationData(selectedCategory, searchQuery);
  }, [token, selectedCategory]);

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

  const fetchDocumentationData = async (cat = selectedCategory, search = searchQuery) => {
    setLoading(true);
    try {
      let url = `${API_BASE}/api/user-guide/all`;
      const params = new URLSearchParams();
      if (cat && cat !== "All") params.append("category", cat);
      if (search) params.append("search", search);
      if (params.toString()) url += `?${params.toString()}`;

      const response = await fetch(url, {
        headers: {
          Authorization: `Bearer ${token}`
        }
      });
      if (response.ok) {
        const data = await response.json();
        const apiGuides = data.guides && data.guides.length > 0 ? data.guides : DEFAULT_GUIDES;
        setGuides(apiGuides);
        setVideoGuides(data.video_guides || []);
        setDownloads(data.downloads || []);
        setCommonIssues(data.faqs || []);
        setRecentlyViewed(data.recently_viewed || []);
      } else {
        setGuides(DEFAULT_GUIDES);
      }
    } catch (err) {
      console.error("Error loading documentation data:", err);
      setGuides(DEFAULT_GUIDES);
    } finally {
      setLoading(false);
    }
  };

  const handleCategorySelect = (cat: string) => {
    setSelectedCategory(cat);
    
    if (cat !== "All") {
      const matching = guides.filter(g => g.category === cat);
      const newExpanded: Record<number, boolean> = {};
      matching.forEach(m => { newExpanded[m.id] = true; });
      setExpandedGuides(newExpanded);
    } else {
      setExpandedGuides({});
    }

    const el = document.getElementById("feature-guides");
    if (el) {
      el.scrollIntoView({ behavior: "smooth" });
    }
  };

  const handleSearchSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    fetchDocumentationData(selectedCategory, searchQuery);
  };

  const logArticleView = async (article: GuideArticle) => {
    setActiveArticle(article);
    try {
      await fetch(`${API_BASE}/api/user-guide/log-view`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ guide_id: article.id, title: article.title })
      });
      setGuides((prev) =>
        prev.map((g) => (g.id === article.id ? { ...g, view_count: g.view_count + 1 } : g))
      );
    } catch (e) {
      console.error("Failed to log view:", e);
    }
  };

  const handleDownloadPDF = async (docType: string, filename: string) => {
    setDownloadingDoc(docType);
    try {
      const res = await fetch(`${API_BASE}/api/user-guide/pdf/${docType}`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (!res.ok) throw new Error("Failed to generate PDF document");
      const blob = await res.blob();
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${filename}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();

      await fetch(`${API_BASE}/api/user-guide/log-download`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ doc_type: docType, filename })
      });
    } catch (err) {
      alert("Downloading document PDF failed. Please try again.");
    } finally {
      setDownloadingDoc(null);
    }
  };

  const toggleAccordion = (id: number) => {
    setExpandedGuides((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const filteredGuides = guides.filter((guide) => {
    const matchesCat = selectedCategory === "All" || guide.category === selectedCategory;
    const matchesSearch =
      !searchQuery ||
      guide.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      guide.summary.toLowerCase().includes(searchQuery.toLowerCase()) ||
      guide.content.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCat && matchesSearch;
  });

  const getCategoryIcon = (cat: string) => {
    switch (cat) {
      case "Getting Started": return Sparkles;
      case "Dashboard": return Layers;
      case "Threat Detection": return ShieldAlert;
      case "Security Center": return Cpu;
      case "Reports": return FileSpreadsheet;
      case "Notifications": return Bell;
      case "Profile": return Users;
      case "Settings": return Settings;
      default: return BookOpen;
    }
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-10 text-slate-200 select-none">
      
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
                <button onClick={() => navigateToTab("user-guide")} className="hover:underline cursor-pointer">Help & Support</button>
                <span>/</span>
                <span className="text-white font-bold">User Guide</span>
              </div>
              <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
                <BookOpen className="w-8 h-8 text-cyan-400 animate-pulse" />
                Sentinel AI Documentation Center
              </h1>
              <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
                Complete step-by-step master operational manual, AI engine breakdown, threat scanner workflows, security score math, and video training suite.
              </p>
            </div>

            <div className="flex items-center gap-3">
              <button
                onClick={() => handleDownloadPDF("user-manual", "Sentinel_AI_Complete_User_Manual")}
                disabled={downloadingDoc === "user-manual"}
                className="px-4 py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold text-xs transition shadow-lg shadow-cyan-500/20 flex items-center gap-2 cursor-pointer"
              >
                {downloadingDoc === "user-manual" ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <Download className="w-4 h-4" />
                )}
                <span>Download PDF</span>
              </button>

              <button
                onClick={() => {
                  const el = document.getElementById("video-tutorials");
                  if (el) el.scrollIntoView({ behavior: "smooth" });
                }}
                className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold text-xs transition flex items-center gap-2 cursor-pointer"
              >
                <Video className="w-4 h-4 text-cyan-400" />
                <span>Watch Tutorials</span>
              </button>
            </div>
          </div>

          {/* Search Bar */}
          <form onSubmit={handleSearchSubmit} className="flex flex-col sm:flex-row items-center gap-3 pt-2">
            <div className="relative flex-1 w-full">
              <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-400" />
              <input
                type="text"
                placeholder="Search entire documentation (e.g., URL Scanner, MFA, Risk Score, Reports)..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-12 pr-10 py-3.5 rounded-xl bg-slate-900/90 border border-slate-700 text-white placeholder-slate-500 text-sm focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 font-mono transition"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery("");
                    fetchDocumentationData(selectedCategory, "");
                  }}
                  className="absolute right-4 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
            <button
              type="submit"
              className="w-full sm:w-auto px-6 py-3.5 rounded-xl bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-400 font-mono font-bold text-xs uppercase tracking-wider transition cursor-pointer flex items-center justify-center gap-2"
            >
              <Search className="w-4 h-4" />
              <span>Search</span>
            </button>
          </form>

          {/* Categories Filter Tabs */}
          <div className="flex items-center gap-2 overflow-x-auto pt-2 pb-1 scrollbar-thin">
            {categories.map((cat) => {
              const isActive = selectedCategory === cat;
              return (
                <button
                  key={cat}
                  onClick={() => handleCategorySelect(cat)}
                  className={`px-4 py-2 rounded-xl text-xs font-mono whitespace-nowrap cursor-pointer transition duration-150 flex items-center gap-2 ${
                    isActive
                      ? "bg-cyan-500/20 text-cyan-300 border-2 border-cyan-400 font-bold shadow-lg shadow-cyan-500/20"
                      : "bg-slate-900/80 text-slate-400 border border-slate-800 hover:text-white hover:border-slate-600 hover:bg-slate-800"
                  }`}
                >
                  <span className={`w-2 h-2 rounded-full ${isActive ? "bg-cyan-400 animate-pulse" : "bg-slate-600"}`} />
                  <span>{cat}</span>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* 📚 2. QUICK START CARDS */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-amber-400" />
            Quick Start Guides
          </h2>
          <span className="text-xs text-slate-400 font-mono">Essential Onboarding Steps</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            {
              title: "Getting Started",
              step: "Step 01",
              desc: "Overview of platform navigation, command portal, and live telemetry feeds.",
              icon: Sparkles,
              cat: "Getting Started"
            },
            {
              title: "Create Account",
              step: "Step 02",
              desc: "Configure security profile, team assignment, and dynamic authorization tokens.",
              icon: UserCheck,
              cat: "Profile"
            },
            {
              title: "Enable MFA",
              step: "Step 03",
              desc: "Setup Two-Factor Authentication via Google Authenticator or Email OTP keys.",
              icon: Lock,
              cat: "Settings"
            },
            {
              title: "Run First Scan",
              step: "Step 04",
              desc: "Execute URL, Email, or File threat detection using trained AI models.",
              icon: ShieldAlert,
              cat: "Threat Detection"
            }
          ].map((item, idx) => {
            const IconComp = item.icon;
            return (
              <div
                key={idx}
                className="group relative p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-cyan-500/40 transition duration-200 flex flex-col justify-between"
              >
                <div>
                  <div className="flex items-center justify-between mb-3">
                    <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 text-[10px] font-mono text-cyan-400 font-bold uppercase">
                      {item.step}
                    </span>
                    <IconComp className="w-5 h-5 text-slate-400 group-hover:text-cyan-400 transition" />
                  </div>
                  <h3 className="text-sm font-bold text-white group-hover:text-cyan-300 transition">
                    {item.title}
                  </h3>
                  <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                    {item.desc}
                  </p>
                </div>

                <button
                  onClick={() => handleCategorySelect(item.cat)}
                  className="mt-4 pt-3 border-t border-slate-800/80 flex items-center text-xs font-mono text-cyan-400 font-semibold group-hover:translate-x-1 transition cursor-pointer"
                >
                  Read Guide →
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* 🛡️ 3. FEATURE GUIDES (Accordion Layout) */}
      <div id="feature-guides" className="space-y-4 scroll-mt-6">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Layers className="w-5 h-5 text-cyan-400" />
            Complete Feature Guides & Instructions
            {selectedCategory !== "All" && (
              <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-xs font-mono text-cyan-300">
                Category: {selectedCategory}
              </span>
            )}
          </h2>
          <div className="flex items-center space-x-3 text-xs font-mono text-slate-400">
            <span>{filteredGuides.length} Articles</span>
            {selectedCategory !== "All" && (
              <button
                onClick={() => handleCategorySelect("All")}
                className="text-cyan-400 hover:underline cursor-pointer font-bold"
              >
                Clear Filter (Show All)
              </button>
            )}
          </div>
        </div>

        {loading ? (
          <div className="p-12 text-center rounded-xl border border-slate-800 bg-slate-900/40 font-mono">
            <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto mb-3" />
            <p className="text-slate-400 text-xs">Querying MySQL documentation tables...</p>
          </div>
        ) : filteredGuides.length === 0 ? (
          <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/40 font-mono space-y-3">
            <AlertOctagon className="w-8 h-8 text-amber-400 mx-auto" />
            <p className="text-slate-300 font-bold text-sm">No articles match category "{selectedCategory}".</p>
            <button
              onClick={() => handleCategorySelect("All")}
              className="px-4 py-2 rounded-lg bg-cyan-600/20 text-cyan-400 border border-cyan-500/40 text-xs font-mono font-bold cursor-pointer"
            >
              Show All Documentation Articles
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            {filteredGuides.map((guide) => {
              const IconComp = getCategoryIcon(guide.category);
              const isExpanded = !!expandedGuides[guide.id];
              return (
                <div
                  key={guide.id}
                  className={`rounded-xl border transition duration-200 ${
                    isExpanded
                      ? "border-cyan-500/40 bg-slate-900/90 shadow-xl"
                      : "border-slate-800/80 bg-slate-900/40 hover:border-slate-700"
                  }`}
                >
                  <div
                    onClick={() => toggleAccordion(guide.id)}
                    className="p-5 flex items-center justify-between cursor-pointer select-none"
                  >
                    <div className="flex items-center space-x-4">
                      <div className="p-2.5 rounded-lg bg-slate-800 text-cyan-400">
                        <IconComp className="w-5 h-5" />
                      </div>
                      <div>
                        <div className="flex items-center space-x-3">
                          <span className="text-sm font-bold text-white">{guide.title}</span>
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-cyan-400 border border-slate-700">
                            {guide.category}
                          </span>
                        </div>
                        <p className="text-xs text-slate-400 mt-1">{guide.summary}</p>
                      </div>
                    </div>

                    <div className="flex items-center space-x-4 text-xs font-mono text-slate-400">
                      <span className="hidden sm:inline-block">{guide.read_time}</span>
                      <button className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 cursor-pointer">
                        {isExpanded ? <ChevronDown className="w-5 h-5" /> : <ChevronRight className="w-5 h-5" />}
                      </button>
                    </div>
                  </div>

                  {isExpanded && (
                    <div className="px-5 pb-5 pt-2 border-t border-slate-800/80 space-y-4">
                      <div className="prose prose-invert max-w-none text-xs text-slate-300 leading-relaxed font-sans whitespace-pre-line">
                        {guide.content}
                      </div>

                      {guide.steps_json && Array.isArray(guide.steps_json) && (
                        <div className="mt-4 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
                          <div className="text-xs font-bold text-cyan-400 font-mono uppercase tracking-wider">
                            Step-by-Step Instructions
                          </div>
                          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                            {guide.steps_json.map((step: any, sIdx: number) => (
                              <div key={sIdx} className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-xs">
                                <span className="text-cyan-400 font-mono font-bold">Step {sIdx + 1}: </span>
                                <span className="text-slate-200 font-medium">{step.title || step}</span>
                                {step.desc && (
                                  <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{step.desc}</p>
                                )}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      <div className="flex items-center justify-between pt-2 text-[11px] font-mono text-slate-500">
                        <span>Views: {guide.view_count}</span>
                        <button
                          onClick={() => logArticleView(guide)}
                          className="text-cyan-400 hover:underline flex items-center gap-1 font-bold cursor-pointer"
                        >
                          View Full Document Modal <ExternalLink className="w-3 h-3" />
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 🌐 4, 5, 6. INTERACTIVE VISUAL SCANNER GUIDES */}
      <div className="space-y-6">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Terminal className="w-5 h-5 text-emerald-400" />
            Scanner Operational Workflows
          </h2>
          <div className="flex items-center space-x-2 bg-slate-900 p-1 rounded-xl border border-slate-800">
            <button
              onClick={() => setActiveTabScanner("url")}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition cursor-pointer ${
                activeTabScanner === "url" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              URL Scanner
            </button>
            <button
              onClick={() => setActiveTabScanner("email")}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition cursor-pointer ${
                activeTabScanner === "email" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              Email Scanner
            </button>
            <button
              onClick={() => setActiveTabScanner("file")}
              className={`px-3 py-1.5 rounded-lg text-xs font-mono transition cursor-pointer ${
                activeTabScanner === "file" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              File Scanner
            </button>
          </div>
        </div>

        <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/60 space-y-6">
          {activeTabScanner === "url" && (
            <div className="space-y-6">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Globe className="w-5 h-5 text-cyan-400" /> URL Scanner Workflow Guide
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">Detect phishing domains, malicious redirects, and suspicious SSL parameters in real-time.</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
                {[
                  { step: "Step 1", title: "Open URL Scanner", desc: "Navigate to Threat Detection -> URL Scanner from sidebar." },
                  { step: "Step 2", title: "Paste URL Target", desc: "Enter full URL string (e.g. https://domain.com/login)." },
                  { step: "Step 3", title: "Click Scan Now", desc: "Trigger Random Forest AI classifier & WHOIS lookup." },
                  { step: "Step 4", title: "View AI Analysis", desc: "Inspect Risk Score (0-100), AI Confidence, & Flags." },
                  { step: "Step 5", title: "Download PDF", desc: "Export instant Threat Incident Containment PDF Report." }
                ].map((s, i) => (
                  <div key={i} className="relative p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/40 transition">
                    <span className="px-2 py-0.5 rounded bg-cyan-500/20 text-cyan-400 text-[10px] font-mono font-bold">{s.step}</span>
                    <h4 className="text-xs font-bold text-white mt-2">{s.title}</h4>
                    <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{s.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTabScanner === "email" && (
            <div className="space-y-6">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <Mail className="w-5 h-5 text-emerald-400" /> Email Scanner Workflow Guide
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">Analyze email headers, raw MIME text, embedded links, and macro attachments.</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
                {[
                  { step: "Step 1", title: "Upload / Paste", desc: "Upload .eml file or paste email header & body text." },
                  { step: "Step 2", title: "Analyze Header", desc: "System verifies SPF, DKIM, DMARC, & Sender IP." },
                  { step: "Step 3", title: "Link Extraction", desc: "Extracts all embedded URLs & scans for domain spoofing." },
                  { step: "Step 4", title: "Threat Breakdown", desc: "AI calculates Phishing Risk & Credential Theft flags." },
                  { step: "Step 5", title: "AI Explanation", desc: "XAI engine provides step-by-step mitigation advice." }
                ].map((s, i) => (
                  <div key={i} className="relative p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-emerald-500/40 transition">
                    <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 text-[10px] font-mono font-bold">{s.step}</span>
                    <h4 className="text-xs font-bold text-white mt-2">{s.title}</h4>
                    <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{s.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTabScanner === "file" && (
            <div className="space-y-6">
              <div>
                <h3 className="text-base font-bold text-white flex items-center gap-2">
                  <HardDrive className="w-5 h-5 text-violet-400" /> File Sandbox Scanner Guide
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">Static binary inspection, SHA-256 hash lookup, and malware signature heuristic matching.</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-5 gap-3">
                {[
                  { step: "Step 1", title: "Upload File", desc: "Drag & drop executables, docs, archives, or scripts." },
                  { step: "Step 2", title: "Hash Computation", desc: "Calculates SHA-256 & MD5 checksums instantly." },
                  { step: "Step 3", title: "Static Analysis", desc: "Scans PE headers, entropy, & malicious code signatures." },
                  { step: "Step 4", title: "AI Sandbox", desc: "Generates threat severity classification & quarantines." },
                  { step: "Step 5", title: "Audit Log", desc: "Records scan result in central database audit trail." }
                ].map((s, i) => (
                  <div key={i} className="relative p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-violet-500/40 transition">
                    <span className="px-2 py-0.5 rounded bg-violet-500/20 text-violet-400 text-[10px] font-mono font-bold">{s.step}</span>
                    <h4 className="text-xs font-bold text-white mt-2">{s.title}</h4>
                    <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{s.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 🤖 7 & 8. AI GUIDE & SECURITY SCORE GUIDE */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* AI Guide Cards */}
        <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/60 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-white font-mono flex items-center gap-2 uppercase tracking-wider">
              <Cpu className="w-5 h-5 text-cyan-400" /> AI Security Engine Guide
            </h3>
            <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 text-[10px] font-mono font-bold">4 Modules</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {[
              {
                name: "AI Dashboard",
                desc: "Live model accuracy (98.9%), precision, recall, and false positive metrics monitoring.",
                icon: BarChart3
              },
              {
                name: "Explainable AI (XAI)",
                desc: "SHAP feature attribution breakdown explaining why a URL or file was flagged.",
                icon: Sparkles
              },
              {
                name: "Risk Prediction",
                desc: "Predictive AI forecasting upcoming phishing campaigns and ransomware vectors.",
                icon: ShieldAlert
              },
              {
                name: "Security Recommendations",
                desc: "Automated AI patch advice, firewall rules, and password hardening checklists.",
                icon: ShieldCheck
              }
            ].map((m, idx) => {
              const IconComponent = m.icon;
              return (
                <div key={idx} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
                  <div className="flex items-center space-x-2 text-cyan-400 font-bold text-xs">
                    <IconComponent className="w-4 h-4" />
                    <span>{m.name}</span>
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{m.desc}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Security Score Guide */}
        <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/60 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-bold text-white font-mono flex items-center gap-2 uppercase tracking-wider">
              <ShieldCheck className="w-5 h-5 text-emerald-400" /> Security Score Breakdown
            </h3>
            <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-[10px] font-mono font-bold">Health Index</span>
          </div>

          <div className="space-y-3">
            <div className="p-3 rounded-xl bg-slate-950 border border-slate-800 flex items-start space-x-3 text-xs">
              <div className="p-2 rounded bg-emerald-500/20 text-emerald-400 font-bold font-mono">0-100</div>
              <div>
                <span className="font-bold text-white">Security Health Score</span>
                <p className="text-[11px] text-slate-400 mt-0.5">Calculated dynamically based on clean scan ratio, MFA activation, password policy compliance, and pending threat containment.</p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs font-mono">
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-cyan-400 font-bold block">Confidence Index</span>
                <span className="text-[11px] text-slate-400">Model certainty level (e.g. 98% AI Confidence).</span>
              </div>
              <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                <span className="text-amber-400 font-bold block">Threat Severity</span>
                <span className="text-[11px] text-slate-400">Classified as Safe, Low, Medium, High, or Critical.</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 📄 9. VIDEO TUTORIALS */}
      <div id="video-tutorials" className="space-y-4 scroll-mt-6">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Video className="w-5 h-5 text-cyan-400" /> Video Tutorials Suite
          </h2>
          <span className="text-xs font-mono text-slate-400">Interactive Walkthroughs</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {(videoGuides.length > 0 ? videoGuides : [
            { id: 1, title: "URL Scanner Masterclass", category: "Threat Detection", description: "Learn how to detect zero-day phishing websites using Sentinel AI URL scanner.", duration: "4:15", thumbnail_url: "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?w=600&auto=format&fit=crop&q=80", video_url: "https://www.youtube.com/embed/dQw4w9WgXcQ" },
            { id: 2, title: "Email Phishing Analysis Tutorial", category: "Threat Detection", description: "Step-by-step walkthrough analyzing raw email headers and malicious links.", duration: "5:40", thumbnail_url: "https://images.unsplash.com/photo-1563986768609-322da13575f3?w=600&auto=format&fit=crop&q=80", video_url: "https://www.youtube.com/embed/dQw4w9WgXcQ" },
            { id: 3, title: "File Sandbox Malware Inspection", category: "Threat Detection", description: "How to safely scan suspicious PDF, Word macro, and executable files.", duration: "6:10", thumbnail_url: "https://images.unsplash.com/photo-1526374965328-7f61d4dc18c5?w=600&auto=format&fit=crop&q=80", video_url: "https://www.youtube.com/embed/dQw4w9WgXcQ" }
          ]).map((video) => (
            <div
              key={video.id}
              onClick={() => setActiveVideo(video)}
              className="group relative rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden hover:border-cyan-500/40 cursor-pointer transition duration-200"
            >
              <div className="aspect-video bg-slate-950 relative flex items-center justify-center">
                <img
                  src={video.thumbnail_url || "https://images.unsplash.com/photo-1550751827-4bd374c3f58b?w=600&auto=format&fit=crop&q=80"}
                  alt={video.title}
                  className="w-full h-full object-cover opacity-60 group-hover:opacity-80 transition duration-200"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-slate-950 via-transparent to-transparent" />
                <div className="absolute w-12 h-12 rounded-full bg-cyan-500/80 text-slate-950 flex items-center justify-center group-hover:scale-110 transition shadow-lg shadow-cyan-500/40">
                  <Play className="w-6 h-6 fill-current translate-x-0.5" />
                </div>
                <span className="absolute bottom-2 right-2 px-2 py-0.5 rounded bg-slate-900/90 text-[10px] font-mono text-slate-300 font-bold border border-slate-700">
                  {video.duration}
                </span>
              </div>

              <div className="p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono text-cyan-400 uppercase font-bold">{video.category}</span>
                  <span className="text-xs text-slate-400 group-hover:text-cyan-400 font-mono">▶ Watch</span>
                </div>
                <h4 className="text-sm font-bold text-white group-hover:text-cyan-300 transition line-clamp-1">
                  {video.title}
                </h4>
                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {video.description}
                </p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* ❓ 10. COMMON ISSUES & SOLUTIONS */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <HelpCircle className="w-5 h-5 text-amber-400" /> Common Troubleshooting & FAQ
          </h2>
          <span className="text-xs font-mono text-slate-400">Self-Service Resolutions</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {(commonIssues.length > 0 ? commonIssues : [
            { id: 1, title: "Login & Credential Challenge Failed", category: "Authentication", problem: "Users encounter 'Invalid credentials or session expired' error during sign in.", solution: "1. Verify username/email spelling.\n2. Reset your password via Forgot Password link.\n3. Clear browser cookies or try Incognito mode." },
            { id: 2, title: "File Upload Failed or Rejected", category: "Threat Scanner", problem: "File upload fails with 'File type not supported' or 'File size exceeds limit'.", solution: "1. Check file size limit (default 25 MB).\n2. Allowed formats: zip, pdf, png, jpg, exe, docm, xlsm, bin." },
            { id: 3, title: "MFA / 2FA Validation Error", category: "Authentication", problem: "Google Authenticator 6-digit code returns 'Invalid 2FA challenge code'.", solution: "1. Ensure device time sync on your smartphone.\n2. Re-scan the QR code from Profile -> Security.\n3. Use emergency 8-character Backup Codes." }
          ]).map((issue) => (
            <div
              key={issue.id}
              className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-amber-500/40 transition flex flex-col justify-between"
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="px-2 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-[10px] font-mono text-amber-400 font-bold">
                    {issue.category}
                  </span>
                  <AlertTriangle className="w-4 h-4 text-amber-400" />
                </div>
                <h4 className="text-sm font-bold text-white">{issue.title}</h4>
                <p className="text-xs text-slate-400 line-clamp-2 leading-relaxed">
                  {issue.problem}
                </p>
              </div>

              <button
                onClick={() => setActiveIssue(issue)}
                className="mt-4 pt-3 border-t border-slate-800 flex items-center text-xs font-mono text-amber-400 font-semibold hover:underline cursor-pointer"
              >
                Read Solution →
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* 📥 11. DOWNLOADS & RESOURCES CENTER */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Download className="w-5 h-5 text-cyan-400" /> Download Documentation & Manuals
          </h2>
          <span className="text-xs font-mono text-slate-400">Offline Resources</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { docType: "user-manual", title: "User Manual PDF", desc: "Comprehensive 45-page platform operational specification.", size: "3.8 MB" },
            { docType: "quick-start", title: "Quick Start PDF", desc: "10-minute setup checklist for new SOC operators.", size: "1.2 MB" },
            { docType: "security-best-practices", title: "Security Best Practices", desc: "Hardening guidelines and incident response workflow.", size: "2.1 MB" },
            { docType: "release-notes", title: "Release Notes v1.0", desc: "Changelog and updated features list for Sentinel AI.", size: "850 KB" }
          ].map((doc, idx) => (
            <div key={idx} className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <FileText className="w-6 h-6 text-cyan-400" />
                  <span className="text-[10px] font-mono text-slate-400 bg-slate-800 px-2 py-0.5 rounded">{doc.size}</span>
                </div>
                <h4 className="text-sm font-bold text-white">{doc.title}</h4>
                <p className="text-xs text-slate-400">{doc.desc}</p>
              </div>

              <button
                onClick={() => handleDownloadPDF(doc.docType, doc.title.replace(/\s+/g, "_"))}
                disabled={downloadingDoc === doc.docType}
                className="mt-4 w-full py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 text-xs font-mono font-bold transition cursor-pointer flex items-center justify-center gap-2"
              >
                {downloadingDoc === doc.docType ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Download className="w-3.5 h-3.5" />
                )}
                <span>Download PDF</span>
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* ⚡ 12. QUICK LINKS */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-[#0F172A] to-slate-950 space-y-4">
        <h3 className="text-base font-bold text-white font-mono uppercase tracking-wider flex items-center gap-2">
          <ExternalLink className="w-5 h-5 text-cyan-400" /> Quick Navigation & Support
        </h3>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <button
            onClick={() => navigateToTab("contact-support")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <Mail className="w-6 h-6 text-cyan-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">Contact Support</span>
            <span className="block text-[10px] text-slate-500 font-mono">24/7 SOC Helpdesk</span>
          </button>

          <button
            onClick={() => navigateToTab("report-problem")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-amber-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <AlertTriangle className="w-6 h-6 text-amber-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">Report Bug</span>
            <span className="block text-[10px] text-slate-500 font-mono">Submit Vulnerability</span>
          </button>

          <button
            onClick={() => navigateToTab("faqs")}
            className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-emerald-500/40 text-center space-y-2 group transition cursor-pointer"
          >
            <QuestionIcon className="w-6 h-6 text-emerald-400 mx-auto group-hover:scale-110 transition" />
            <span className="block text-xs font-bold text-white">FAQs Center</span>
            <span className="block text-[10px] text-slate-500 font-mono">Frequently Asked</span>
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

      {/* 📹 VIDEO MODAL */}
      {activeVideo && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-3xl rounded-2xl border border-cyan-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setActiveVideo(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer"
            >
              <X className="w-6 h-6" />
            </button>

            <div className="flex items-center space-x-2 text-xs font-mono text-cyan-400">
              <Video className="w-4 h-4" />
              <span>Video Tutorial: {activeVideo.category}</span>
            </div>

            <h3 className="text-lg font-bold text-white">{activeVideo.title}</h3>

            <div className="aspect-video bg-slate-950 rounded-xl overflow-hidden border border-slate-800 relative flex items-center justify-center">
              {activeVideo.video_url.includes("youtube") || activeVideo.video_url.includes("embed") ? (
                <iframe
                  src={activeVideo.video_url}
                  title={activeVideo.title}
                  className="w-full h-full border-0"
                  allowFullScreen
                />
              ) : (
                <div className="text-center space-y-3 p-8 font-mono">
                  <Play className="w-12 h-12 text-cyan-400 mx-auto animate-pulse" />
                  <p className="text-sm font-bold text-white">Interactive Training Player</p>
                  <p className="text-xs text-slate-400 max-w-md mx-auto">
                    Streaming video telemetry from Sentinel AI media server. Duration: {activeVideo.duration}.
                  </p>
                </div>
              )}
            </div>

            <p className="text-xs text-slate-300 leading-relaxed font-sans">{activeVideo.description}</p>
          </div>
        </div>
      )}

      {/* 📖 ARTICLE MODAL */}
      {activeArticle && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-3xl max-h-[85vh] overflow-y-auto rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4 shadow-2xl relative scrollbar-thin">
            <button
              onClick={() => setActiveArticle(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer"
            >
              <X className="w-6 h-6" />
            </button>

            <div className="flex items-center space-x-2 text-xs font-mono text-cyan-400">
              <BookOpen className="w-4 h-4" />
              <span>Category: {activeArticle.category}</span>
            </div>

            <h3 className="text-xl font-extrabold text-white">{activeArticle.title}</h3>

            <div className="prose prose-invert max-w-none text-xs text-slate-300 leading-relaxed whitespace-pre-line border-t border-slate-800 pt-4 font-sans">
              {activeArticle.content}
            </div>

            <div className="pt-4 border-t border-slate-800 flex justify-between items-center text-xs font-mono text-slate-400">
              <span>Read Time: {activeArticle.read_time}</span>
              <button
                onClick={() => setActiveArticle(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-bold cursor-pointer"
              >
                Close Article
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ❓ TROUBLESHOOTING SOLUTION MODAL */}
      {activeIssue && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-md">
          <div className="w-full max-w-2xl rounded-2xl border border-amber-500/30 bg-slate-900 p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setActiveIssue(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 cursor-pointer"
            >
              <X className="w-6 h-6" />
            </button>

            <div className="flex items-center space-x-2 text-xs font-mono text-amber-400">
              <AlertTriangle className="w-4 h-4" />
              <span>Troubleshooting: {activeIssue.category}</span>
            </div>

            <h3 className="text-lg font-bold text-white">{activeIssue.title}</h3>

            <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-2">
              <span className="text-xs font-bold text-amber-400 font-mono">Reported Problem:</span>
              <p className="text-xs text-slate-300">{activeIssue.problem}</p>
            </div>

            <div className="p-4 rounded-xl bg-slate-950 border border-emerald-500/30 space-y-2">
              <span className="text-xs font-bold text-emerald-400 font-mono">Recommended Resolution:</span>
              <p className="text-xs text-slate-200 whitespace-pre-line leading-relaxed font-sans">{activeIssue.solution}</p>
            </div>

            <div className="flex justify-end pt-2">
              <button
                onClick={() => setActiveIssue(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white text-xs font-mono font-bold cursor-pointer"
              >
                Got It, Thanks
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
