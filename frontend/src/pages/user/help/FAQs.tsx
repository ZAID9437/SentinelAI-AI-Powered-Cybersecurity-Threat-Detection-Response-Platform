import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  HelpCircle, Search, ThumbsUp, ThumbsDown, ChevronDown, ChevronRight,
  ShieldCheck, ShieldAlert, Cpu, FileSpreadsheet, Lock, Users, Bell,
  Settings, Mail, AlertTriangle, ExternalLink, RefreshCw, Sparkles,
  TrendingUp, Eye, CheckCircle2, MessageSquare, BookOpen, Video,
  Terminal, Shield, Check, X, ArrowRight, Activity, AlertOctagon
} from "lucide-react";

interface FAQItem {
  id: number;
  question: string;
  answer: string;
  category: string;
  keywords?: string;
  view_count: number;
  helpful_count: number;
  unhelpful_count: number;
  updated_at?: string;
  user_voted?: "helpful" | "unhelpful" | null;
}

const DEFAULT_FAQS: FAQItem[] = [
  {
    id: 1,
    question: "How do I scan a URL?",
    answer: `To scan a URL for phishing, malicious redirects, and SSL vulnerability vectors:
1. Navigate to 'Threat Detection' -> 'URL Scanner' from the left sidebar.
2. Enter the full target website URL (e.g., https://example-security-alert.net/login).
3. Click the 'Scan URL' button to initiate AI analysis.
4. Review the AI Risk Score (0-100), AI Confidence percentage, and WHOIS domain flags.
5. Click 'Download Report' to export an official PDF containments report.`,
    category: "Threat Detection",
    keywords: "url, scan, website, phishing, link, domain",
    view_count: 342,
    helpful_count: 148,
    unhelpful_count: 2,
    updated_at: "2026-07-20"
  },
  {
    id: 2,
    question: "How do I scan an Email?",
    answer: `To analyze suspicious emails for credential spoofing and malicious attachments:
1. Go to 'Threat Detection' -> 'Email Scanner'.
2. Either upload an .eml raw email file OR paste the raw email headers and body text.
3. Click 'Analyze Email'.
4. Sentinel AI verifies SPF, DKIM, and DMARC authentication records, extracts embedded links, and inspects attachment hashes.
5. Examine the XAI (Explainable AI) breakdown for remediation advice.`,
    category: "Threat Detection",
    keywords: "email, eml, phishing, header, dkim, spf, spoofing",
    view_count: 289,
    helpful_count: 112,
    unhelpful_count: 1,
    updated_at: "2026-07-19"
  },
  {
    id: 3,
    question: "How do I upload a File?",
    answer: `To run static binary inspection and malware sandbox checks on a file:
1. Navigate to 'Threat Detection' -> 'File Sandbox Scanner'.
2. Drag & drop your file OR click 'Browse Files' (Supported: .exe, .pdf, .docx, .docm, .zip, .bin up to 25 MB).
3. The platform computes instant SHA-256 and MD5 checksums.
4. If malware or macro threats are detected, the payload is automatically quarantined in the isolated sandbox.`,
    category: "Threat Detection",
    keywords: "file, upload, malware, sandbox, sha256, hash, binary",
    view_count: 310,
    helpful_count: 135,
    unhelpful_count: 3,
    updated_at: "2026-07-18"
  },
  {
    id: 4,
    question: "Why is my Security Score low?",
    answer: `Your Security Score (0-100) reflects overall account and SOC security posture. It decreases if:
• Pending threat incidents have not been resolved or quarantined.
• Multi-Factor Authentication (MFA / 2FA) is disabled.
• Your account password has not been rotated within 90 days.
• Recent threat scans returned high-risk malicious findings.

How to improve your score:
1. Enable MFA under 'Profile' -> 'Security'.
2. Clear pending recommendations in 'Security Center' -> 'Recommendations'.
3. Execute routine clean scans.`,
    category: "Security Center",
    keywords: "security score, health, risk, mfa, low score, posture",
    view_count: 420,
    helpful_count: 195,
    unhelpful_count: 4,
    updated_at: "2026-07-21"
  },
  {
    id: 5,
    question: "How does Explainable AI work?",
    answer: `Sentinel AI uses SHAP (SHapley Additive exPlanations) feature attribution to explain every threat classification decision:
• Instead of a black-box verdict, XAI calculates exact numerical contribution weights for every feature (e.g., Domain Entropy +0.32, Missing SSL +0.25, Suspicious TLD +0.18).
• Analysts can inspect the top risk factors, MITRE ATT&CK mapping, and recommended containment steps directly in the Explainable AI panel.`,
    category: "Security Center",
    keywords: "xai, explainable ai, shap, features, model, decision",
    view_count: 215,
    helpful_count: 98,
    unhelpful_count: 0,
    updated_at: "2026-07-17"
  },
  {
    id: 6,
    question: "How do I enable MFA?",
    answer: `To activate Two-Factor Authentication for enhanced login security:
1. Open 'My Profile' from the navigation menu.
2. Click the 'Security & 2FA' tab.
3. Select 'Enable Google Authenticator' or 'Enable Email OTP'.
4. Scan the QR code using your authenticator app (Google Authenticator, Authy, or Microsoft Authenticator).
5. Enter the 6-digit confirmation code to finalize activation.
6. Save your emergency backup recovery keys in a safe location.`,
    category: "Authentication",
    keywords: "mfa, 2fa, authenticator, otp, 2-factor, authentication",
    view_count: 512,
    helpful_count: 240,
    unhelpful_count: 2,
    updated_at: "2026-07-21"
  },
  {
    id: 7,
    question: "How do I download reports?",
    answer: `You can generate and export custom SOC audit reports in PDF, CSV, or Excel formats:
1. Go to 'Reports' -> 'My Scan Reports' or 'Export Reports'.
2. Select your desired date range and filter by threat type.
3. Click 'Download PDF' for a formatted executive report OR 'Export CSV' for raw telemetry logs.
4. You can also download complete platform manuals from 'User Guide' -> 'Downloads'.`,
    category: "Reports",
    keywords: "reports, pdf, csv, export, download, audit",
    view_count: 198,
    helpful_count: 86,
    unhelpful_count: 1,
    updated_at: "2026-07-16"
  },
  {
    id: 8,
    question: "Why was my login blocked?",
    answer: `Your login challenge may be blocked due to automated WAF security triggers:
• Too many consecutive failed password attempts (Brute Force Protection).
• Login attempt originated from an unauthorized suspicious IP or geo-restricted country.
• Account status set to 'Pending' or 'Blocked' by a Super Admin.

Solution:
Wait 15 minutes for the rate limiter to clear, or contact your administrator to unblock your user account.`,
    category: "Authentication",
    keywords: "login blocked, locked, brute force, waf, ip block",
    view_count: 380,
    helpful_count: 162,
    unhelpful_count: 5,
    updated_at: "2026-07-15"
  },
  {
    id: 9,
    question: "How can I contact support?",
    answer: `You can reach our 24/7 Security Operations Center Helpdesk team:
• Click 'Contact Support' under 'Help & Support' menu.
• Submit a support ticket detailing your issue, error code, and severity level.
• Email direct support: support@sentinel-ai.com
• High priority SOC escalation is available for Critical security breaches.`,
    category: "Troubleshooting",
    keywords: "contact, support, ticket, helpdesk, email, help",
    view_count: 275,
    helpful_count: 128,
    unhelpful_count: 1,
    updated_at: "2026-07-14"
  },
  {
    id: 10,
    question: "How do I report a bug?",
    answer: `Found an issue or potential vulnerability? Help us improve Sentinel AI:
1. Click 'Report a Problem' under 'Help & Support'.
2. Provide a descriptive title, step-by-step reproduction instructions, and system logs.
3. Attach screenshots if applicable.
4. Our SOC engineering team will review and resolve the report within 24 hours.`,
    category: "Troubleshooting",
    keywords: "bug, report, vulnerability, problem, issue, glitch",
    view_count: 230,
    helpful_count: 104,
    unhelpful_count: 2,
    updated_at: "2026-07-12"
  }
];

export default function FAQsPage() {
  const { token, user } = useAuth();

  // Component States
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("All");
  const [faqs, setFaqs] = useState<FAQItem[]>(DEFAULT_FAQS);
  const [expandedFaqs, setExpandedFaqs] = useState<Record<number, boolean>>({});
  const [votedMap, setVotedMap] = useState<Record<number, "helpful" | "unhelpful">>({});
  const [popularTab, setPopularTab] = useState<"viewed" | "helpful" | "recent">("viewed");
  const [feedbackToast, setFeedbackToast] = useState<string | null>(null);

  const categories = [
    { name: "All", icon: Sparkles },
    { name: "Getting Started", icon: Sparkles },
    { name: "Authentication", icon: Lock },
    { name: "Threat Detection", icon: ShieldAlert },
    { name: "Security Center", icon: Cpu },
    { name: "Reports", icon: FileSpreadsheet },
    { name: "Profile", icon: Users },
    { name: "Notifications", icon: Bell },
    { name: "Troubleshooting", icon: AlertTriangle }
  ];

  useEffect(() => {
    fetchFaqsData(selectedCategory, searchQuery);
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

  const fetchFaqsData = async (cat = selectedCategory, search = searchQuery) => {
    setLoading(true);
    try {
      let url = `${API_BASE}/api/faqs/all`;
      const params = new URLSearchParams();
      if (cat && cat !== "All") params.append("category", cat);
      if (search) params.append("search", search);
      if (params.toString()) url += `?${params.toString()}`;

      const res = await fetch(url, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.faqs && data.faqs.length > 0) {
          setFaqs(data.faqs);
        } else {
          setFaqs(DEFAULT_FAQS);
        }
      } else {
        setFaqs(DEFAULT_FAQS);
      }
    } catch (e) {
      console.error("Error fetching FAQs:", e);
      setFaqs(DEFAULT_FAQS);
    } finally {
      setLoading(false);
    }
  };

  const handleSearchSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    fetchFaqsData(selectedCategory, searchQuery);
  };

  const toggleAccordion = async (id: number) => {
    const isOpening = !expandedFaqs[id];
    setExpandedFaqs((prev) => ({ ...prev, [id]: isOpening }));

    if (isOpening) {
      setFaqs((prev) =>
        prev.map((f) => (f.id === id ? { ...f, view_count: f.view_count + 1 } : f))
      );
      try {
        await fetch(`${API_BASE}/api/faqs/${id}/view`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` }
        });
      } catch (e) {
        console.error("Error logging FAQ view:", e);
      }
    }
  };

  const handleVote = async (faqId: number, type: "helpful" | "unhelpful") => {
    if (votedMap[faqId]) return;

    setVotedMap((prev) => ({ ...prev, [faqId]: type }));
    setFaqs((prev) =>
      prev.map((f) => {
        if (f.id === faqId) {
          return {
            ...f,
            helpful_count: type === "helpful" ? f.helpful_count + 1 : f.helpful_count,
            unhelpful_count: type === "unhelpful" ? f.unhelpful_count + 1 : f.unhelpful_count
          };
        }
        return f;
      })
    );

    setFeedbackToast(`Thank you for your feedback! Marked as ${type === "helpful" ? "Helpful 👍" : "Not Helpful 👎"}`);
    setTimeout(() => setFeedbackToast(null), 3000);

    try {
      await fetch(`${API_BASE}/api/faqs/${faqId}/vote`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ vote_type: type })
      });
    } catch (e) {
      console.error("Error logging vote:", e);
    }
  };

  const handleCategorySelect = (catName: string) => {
    setSelectedCategory(catName);
    
    if (catName !== "All") {
      const match = faqs.filter(f => f.category === catName);
      const newExpanded: Record<number, boolean> = {};
      match.forEach(m => { newExpanded[m.id] = true; });
      setExpandedFaqs(newExpanded);
    }

    const el = document.getElementById("faq-accordion-section");
    if (el) el.scrollIntoView({ behavior: "smooth" });
  };

  const filteredFaqs = faqs.filter((faq) => {
    const matchesCat = selectedCategory === "All" || faq.category === selectedCategory;
    const matchesSearch =
      !searchQuery ||
      faq.question.toLowerCase().includes(searchQuery.toLowerCase()) ||
      faq.answer.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (faq.keywords && faq.keywords.toLowerCase().includes(searchQuery.toLowerCase()));
    return matchesCat && matchesSearch;
  });

  const totalFaqs = faqs.length;
  const totalViews = faqs.reduce((acc, f) => acc + f.view_count, 0);
  const totalHelpful = faqs.reduce((acc, f) => acc + f.helpful_count, 0);
  const totalUnhelpful = faqs.reduce((acc, f) => acc + f.unhelpful_count, 0);
  const totalVotes = totalHelpful + totalUnhelpful;
  const resolutionRate = totalVotes > 0 ? Math.round((totalHelpful / totalVotes) * 100) : 98;

  const mostViewed = [...faqs].sort((a, b) => b.view_count - a.view_count).slice(0, 4);
  const mostHelpful = [...faqs].sort((a, b) => b.helpful_count - a.helpful_count).slice(0, 4);
  const recentlyUpdated = [...faqs].sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || "")).slice(0, 4);

  const getPopularList = () => {
    if (popularTab === "helpful") return mostHelpful;
    if (popularTab === "recent") return recentlyUpdated;
    return mostViewed;
  };

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-10 text-slate-200 select-none">
      
      {/* Toast Notification */}
      {feedbackToast && (
        <div className="fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl bg-cyan-950 border border-cyan-500/50 text-cyan-300 text-xs font-mono font-bold shadow-2xl flex items-center gap-2 animate-bounce">
          <CheckCircle2 className="w-5 h-5 text-cyan-400" />
          <span>{feedbackToast}</span>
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
                <button onClick={() => navigateToTab("faqs")} className="hover:underline cursor-pointer">Help & Support</button>
                <span>/</span>
                <span className="text-white font-bold">FAQs</span>
              </div>
              <h1 className="text-3xl font-extrabold text-white tracking-tight flex items-center gap-3">
                <HelpCircle className="w-8 h-8 text-cyan-400 animate-pulse" />
                Frequently Asked Questions
              </h1>
              <p className="text-slate-400 text-xs mt-1 max-w-2xl leading-relaxed">
                Self-Service Help Center. Quick answers to common user questions about scanning, AI analysis, security score, MFA, reports, and troubleshooting.
              </p>
            </div>

            <div className="flex items-center gap-3">
              <button
                onClick={() => navigateToTab("contact-support")}
                className="px-4 py-2.5 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-semibold text-xs transition shadow-lg shadow-cyan-500/20 flex items-center gap-2 cursor-pointer"
              >
                <Mail className="w-4 h-4" />
                <span>Contact Support</span>
              </button>

              <button
                onClick={() => navigateToTab("user-guide")}
                className="px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold text-xs transition flex items-center gap-2 cursor-pointer"
              >
                <BookOpen className="w-4 h-4 text-cyan-400" />
                <span>User Guide</span>
              </button>
            </div>
          </div>

          {/* Search Bar */}
          <form onSubmit={handleSearchSubmit} className="flex flex-col sm:flex-row items-center gap-3 pt-2">
            <div className="relative flex-1 w-full">
              <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-5 h-5 text-slate-400" />
              <input
                type="text"
                placeholder="Search Questions (e.g., How to scan URL, Enable MFA, Security Score, Reports)..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-12 pr-10 py-3.5 rounded-xl bg-slate-900/90 border border-slate-700 text-white placeholder-slate-500 text-sm focus:outline-none focus:border-cyan-500 focus:ring-1 focus:ring-cyan-500 font-mono transition"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => {
                    setSearchQuery("");
                    fetchFaqsData(selectedCategory, "");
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
        </div>
      </div>

      {/* 📊 2. FAQ SUMMARY CARDS */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Total FAQs</span>
            <div className="text-2xl font-extrabold text-white mt-1 font-mono">{totalFaqs}</div>
            <span className="text-[10px] text-cyan-400 font-mono mt-0.5 block">Active Help Database</span>
          </div>
          <div className="p-3 rounded-xl bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
            <HelpCircle className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Most Viewed</span>
            <div className="text-2xl font-extrabold text-white mt-1 font-mono">{totalViews.toLocaleString()}</div>
            <span className="text-[10px] text-emerald-400 font-mono mt-0.5 block">User Views Tracked</span>
          </div>
          <div className="p-3 rounded-xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
            <Eye className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Helpful Resolution</span>
            <div className="text-2xl font-extrabold text-white mt-1 font-mono">{resolutionRate}%</div>
            <span className="text-[10px] text-amber-400 font-mono mt-0.5 block">Positive Feedback Ratio</span>
          </div>
          <div className="p-3 rounded-xl bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <ThumbsUp className="w-6 h-6" />
          </div>
        </div>

        <div className="p-5 rounded-2xl border border-slate-800 bg-slate-900/60 flex items-center justify-between">
          <div>
            <span className="text-[11px] font-mono text-slate-400 uppercase font-semibold">Updated This Month</span>
            <div className="text-2xl font-extrabold text-white mt-1 font-mono">10 New</div>
            <span className="text-[10px] text-violet-400 font-mono mt-0.5 block">Verified Solutions</span>
          </div>
          <div className="p-3 rounded-xl bg-violet-500/10 text-violet-400 border border-violet-500/20">
            <Activity className="w-6 h-6" />
          </div>
        </div>
      </div>

      {/* 📂 3. FAQ CATEGORIES */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <Sparkles className="w-5 h-5 text-cyan-400" />
            Browse FAQ Categories
          </h2>
          <span className="text-xs text-slate-400 font-mono">Filter by Topics</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-9 gap-2">
          {categories.map((cat) => {
            const IconComponent = cat.icon;
            const isActive = selectedCategory === cat.name;
            const count = cat.name === "All" ? faqs.length : faqs.filter(f => f.category === cat.name).length;
            return (
              <button
                key={cat.name}
                onClick={() => handleCategorySelect(cat.name)}
                className={`p-3 rounded-xl border text-left transition duration-150 cursor-pointer flex flex-col justify-between ${
                  isActive
                    ? "bg-cyan-500/20 text-cyan-300 border-2 border-cyan-400 shadow-lg shadow-cyan-500/20"
                    : "bg-slate-900/60 text-slate-400 border-slate-800 hover:bg-slate-800 hover:text-white hover:border-slate-700"
                }`}
              >
                <IconComponent className={`w-4 h-4 mb-2 ${isActive ? "text-cyan-400" : "text-slate-500"}`} />
                <div>
                  <span className="block text-xs font-bold font-mono truncate">{cat.name}</span>
                  <span className="text-[10px] text-slate-500 font-mono">{count} FAQs</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 📋 4. FAQ ACCORDION */}
      <div id="faq-accordion-section" className="space-y-4 scroll-mt-6">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <HelpCircle className="w-5 h-5 text-cyan-400" />
            Frequently Asked Questions
            {selectedCategory !== "All" && (
              <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-xs font-mono text-cyan-300">
                {selectedCategory}
              </span>
            )}
          </h2>
          <div className="flex items-center space-x-3 text-xs font-mono text-slate-400">
            <span>Showing {filteredFaqs.length} Questions</span>
            {selectedCategory !== "All" && (
              <button
                onClick={() => handleCategorySelect("All")}
                className="text-cyan-400 hover:underline cursor-pointer font-bold"
              >
                Show All
              </button>
            )}
          </div>
        </div>

        {loading ? (
          <div className="p-12 text-center rounded-xl border border-slate-800 bg-slate-900/40 font-mono">
            <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto mb-3" />
            <p className="text-slate-400 text-xs">Querying MySQL FAQ knowledgebase...</p>
          </div>
        ) : filteredFaqs.length === 0 ? (
          <div className="p-8 text-center rounded-xl border border-slate-800 bg-slate-900/40 font-mono space-y-3">
            <AlertOctagon className="w-8 h-8 text-amber-400 mx-auto" />
            <p className="text-slate-300 font-bold text-sm">No FAQs found matching your criteria.</p>
            <button
              onClick={() => { setSelectedCategory("All"); setSearchQuery(""); }}
              className="px-4 py-2 rounded-lg bg-cyan-600/20 text-cyan-400 border border-cyan-500/40 text-xs font-mono font-bold cursor-pointer"
            >
              Reset Search & Category
            </button>
          </div>
        ) : (
          <div className="space-y-3">
            {filteredFaqs.map((faq) => {
              const isExpanded = !!expandedFaqs[faq.id];
              const userVote = votedMap[faq.id];
              const questionText = faq.question || (faq as any).title || (faq as any).problem || "Frequently Asked Question";
              const answerText = faq.answer || (faq as any).solution || (faq as any).problem || "Detailed resolution steps and security recommendations.";

              return (
                <div
                  key={faq.id}
                  className={`rounded-xl border transition duration-200 ${
                    isExpanded
                      ? "border-cyan-500/40 bg-slate-900/90 shadow-xl"
                      : "border-slate-800/80 bg-slate-900/40 hover:border-slate-700"
                  }`}
                >
                  <div
                    onClick={() => toggleAccordion(faq.id)}
                    className="p-5 flex items-center justify-between cursor-pointer select-none"
                  >
                    <div className="flex items-center space-x-3 pr-4">
                      <div className="p-2 rounded-lg bg-slate-800 text-cyan-400">
                        <HelpCircle className="w-4 h-4" />
                      </div>
                      <div>
                        <h3 className="text-sm font-bold text-white hover:text-cyan-300 transition">
                          {questionText}
                        </h3>
                        <div className="flex items-center space-x-3 mt-1 text-[11px] font-mono text-slate-400">
                          <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-400 border border-slate-700">
                            {faq.category}
                          </span>
                          <span>Views: {faq.view_count}</span>
                        </div>
                      </div>
                    </div>

                    <button className="p-1.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 cursor-pointer flex-shrink-0">
                      {isExpanded ? <ChevronDown className="w-5 h-5" /> : <ChevronRight className="w-5 h-5" />}
                    </button>
                  </div>

                  {isExpanded && (
                    <div className="px-5 pb-5 pt-2 border-t border-slate-800/80 space-y-4">
                      <div className="prose prose-invert max-w-none text-xs text-slate-300 leading-relaxed font-sans whitespace-pre-line bg-slate-950/60 p-4 rounded-xl border border-slate-800">
                        {answerText}
                      </div>

                      {/* ⭐ 7. RATE THIS ANSWER */}
                      <div className="flex flex-wrap items-center justify-between pt-2 border-t border-slate-800/60 text-xs font-mono">
                        <div className="flex items-center space-x-3">
                          <span className="text-slate-400 font-semibold">Was this answer helpful?</span>
                          
                          <button
                            onClick={() => handleVote(faq.id, "helpful")}
                            disabled={!!userVote}
                            className={`px-3 py-1.5 rounded-lg border font-bold flex items-center gap-1.5 transition cursor-pointer ${
                              userVote === "helpful"
                                ? "bg-emerald-500/20 text-emerald-400 border-emerald-500/50"
                                : "bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700"
                            }`}
                          >
                            <ThumbsUp className="w-3.5 h-3.5 text-emerald-400" />
                            <span>Helpful ({faq.helpful_count})</span>
                          </button>

                          <button
                            onClick={() => handleVote(faq.id, "unhelpful")}
                            disabled={!!userVote}
                            className={`px-3 py-1.5 rounded-lg border font-bold flex items-center gap-1.5 transition cursor-pointer ${
                              userVote === "unhelpful"
                                ? "bg-rose-500/20 text-rose-400 border-rose-500/50"
                                : "bg-slate-800 hover:bg-slate-700 text-slate-200 border-slate-700"
                            }`}
                          >
                            <ThumbsDown className="w-3.5 h-3.5 text-rose-400" />
                            <span>Not Helpful ({faq.unhelpful_count})</span>
                          </button>
                        </div>

                        {userVote && (
                          <span className="text-[11px] text-emerald-400 font-mono font-bold flex items-center gap-1">
                            <Check className="w-3.5 h-3.5" /> Feedback recorded
                          </span>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 🔥 5. POPULAR QUESTIONS */}
      <div className="p-6 rounded-2xl border border-slate-800 bg-slate-900/60 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
            <TrendingUp className="w-5 h-5 text-amber-400" />
            Popular & Trending Questions
          </h2>

          <div className="flex items-center space-x-1 bg-slate-950 p-1 rounded-xl border border-slate-800 text-xs font-mono">
            <button
              onClick={() => setPopularTab("viewed")}
              className={`px-3 py-1 rounded-lg transition cursor-pointer ${
                popularTab === "viewed" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              Most Viewed
            </button>
            <button
              onClick={() => setPopularTab("helpful")}
              className={`px-3 py-1 rounded-lg transition cursor-pointer ${
                popularTab === "helpful" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              Most Helpful
            </button>
            <button
              onClick={() => setPopularTab("recent")}
              className={`px-3 py-1 rounded-lg transition cursor-pointer ${
                popularTab === "recent" ? "bg-cyan-500/20 text-cyan-400 font-bold border border-cyan-500/40" : "text-slate-400 hover:text-white"
              }`}
            >
              Recently Updated
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {getPopularList().map((item) => (
            <div
              key={item.id}
              onClick={() => {
                setExpandedFaqs({ [item.id]: true });
                const el = document.getElementById("faq-accordion-section");
                if (el) el.scrollIntoView({ behavior: "smooth" });
              }}
              className="p-4 rounded-xl bg-slate-950 border border-slate-800 hover:border-cyan-500/40 cursor-pointer transition flex flex-col justify-between space-y-3 group"
            >
              <div className="space-y-1">
                <span className="px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-400 text-[10px] font-mono font-bold">
                  {item.category}
                </span>
                <h4 className="text-xs font-bold text-white group-hover:text-cyan-300 transition line-clamp-2">
                  {item.question || (item as any).title || (item as any).problem || "Security Question"}
                </h4>
              </div>

              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-2 border-t border-slate-900">
                <span className="flex items-center gap-1">
                  <Eye className="w-3 h-3 text-slate-500" /> {item.view_count} views
                </span>
                <span className="flex items-center gap-1 text-emerald-400">
                  <ThumbsUp className="w-3 h-3" /> {item.helpful_count}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 🎥 6. RELATED HELP SHORTCUTS */}
      <div className="space-y-4">
        <h2 className="text-base font-bold text-white uppercase tracking-wider font-mono flex items-center gap-2">
          <BookOpen className="w-5 h-5 text-cyan-400" />
          Related Support Centers
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <button
            onClick={() => navigateToTab("user-guide", "video-tutorials")}
            className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-cyan-500/40 transition group flex flex-col justify-between text-left cursor-pointer"
          >
            <div className="space-y-2">
              <Video className="w-6 h-6 text-cyan-400 group-hover:scale-110 transition" />
              <h3 className="text-sm font-bold text-white">Video Tutorials</h3>
              <p className="text-xs text-slate-400 leading-relaxed">Watch interactive walkthroughs for scanner features and AI dashboard.</p>
            </div>
            <span className="mt-4 pt-3 border-t border-slate-800 flex items-center text-xs font-mono text-cyan-400 font-bold group-hover:translate-x-1 transition">
              Watch Videos →
            </span>
          </button>

          <button
            onClick={() => navigateToTab("user-guide")}
            className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-cyan-500/40 transition group flex flex-col justify-between text-left cursor-pointer"
          >
            <div className="space-y-2">
              <BookOpen className="w-6 h-6 text-emerald-400 group-hover:scale-110 transition" />
              <h3 className="text-sm font-bold text-white">User Guide Center</h3>
              <p className="text-xs text-slate-400 leading-relaxed">Read complete operational manuals and step-by-step scanner guides.</p>
            </div>
            <span className="mt-4 pt-3 border-t border-slate-800 flex items-center text-xs font-mono text-emerald-400 font-bold group-hover:translate-x-1 transition">
              Open Documentation →
            </span>
          </button>

          <button
            onClick={() => navigateToTab("contact-support")}
            className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-cyan-500/40 transition group flex flex-col justify-between text-left cursor-pointer"
          >
            <div className="space-y-2">
              <Mail className="w-6 h-6 text-amber-400 group-hover:scale-110 transition" />
              <h3 className="text-sm font-bold text-white">Contact Support</h3>
              <p className="text-xs text-slate-400 leading-relaxed">Submit support tickets directly to our 24/7 SOC Helpdesk team.</p>
            </div>
            <span className="mt-4 pt-3 border-t border-slate-800 flex items-center text-xs font-mono text-amber-400 font-bold group-hover:translate-x-1 transition">
              Create Ticket →
            </span>
          </button>

          <button
            onClick={() => navigateToTab("report-problem")}
            className="p-5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-900 hover:border-cyan-500/40 transition group flex flex-col justify-between text-left cursor-pointer"
          >
            <div className="space-y-2">
              <AlertTriangle className="w-6 h-6 text-rose-400 group-hover:scale-110 transition" />
              <h3 className="text-sm font-bold text-white">Report Problem</h3>
              <p className="text-xs text-slate-400 leading-relaxed">Report bugs, glitches, or potential security vulnerabilities.</p>
            </div>
            <span className="mt-4 pt-3 border-t border-slate-800 flex items-center text-xs font-mono text-rose-400 font-bold group-hover:translate-x-1 transition">
              Submit Bug →
            </span>
          </button>
        </div>
      </div>

      {/* 💬 8. STILL NEED HELP? */}
      <div className="p-8 rounded-2xl border border-cyan-500/30 bg-gradient-to-r from-slate-950 via-[#0F172A] to-slate-900 shadow-2xl relative overflow-hidden flex flex-col md:flex-row items-center justify-between gap-6">
        <div className="space-y-2 max-w-xl">
          <span className="px-2.5 py-1 rounded-md bg-cyan-500/10 border border-cyan-500/30 text-cyan-400 text-xs font-mono font-bold uppercase">
            Still Need Assistance?
          </span>
          <h3 className="text-2xl font-extrabold text-white">Didn't find your answer in FAQs?</h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            Our Security Operations Center (SOC) engineers are standing by 24/7 to assist with threat containment, integration challenges, and account recovery.
          </p>
        </div>

        <div className="flex items-center gap-3 w-full md:w-auto">
          <button
            onClick={() => navigateToTab("contact-support")}
            className="flex-1 md:flex-none px-6 py-3 rounded-xl bg-gradient-to-r from-cyan-600 to-blue-600 hover:from-cyan-500 hover:to-blue-500 text-white font-bold text-xs transition shadow-lg shadow-cyan-500/20 text-center flex items-center justify-center gap-2 cursor-pointer"
          >
            <Mail className="w-4 h-4" />
            <span>Contact Support</span>
          </button>
          <button
            onClick={() => navigateToTab("report-problem")}
            className="flex-1 md:flex-none px-6 py-3 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-bold text-xs transition text-center flex items-center justify-center gap-2 cursor-pointer"
          >
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <span>Report Problem</span>
          </button>
        </div>
      </div>

    </div>
  );
}
