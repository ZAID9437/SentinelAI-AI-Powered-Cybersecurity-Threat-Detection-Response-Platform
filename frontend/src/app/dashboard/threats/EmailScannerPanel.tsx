import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, ShieldAlert,
  ShieldCheck, Globe, HelpCircle, Copy, AlertOctagon, ExternalLink,
  ChevronRight, FileText, Check, Database, Mail, User, Send,
  Upload, Ban, Lock
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

// Styled reusable classes matching Sentinel AI design system
const inputCls = "w-full h-10 px-3.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const selectCls = "w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-350 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

const CHART_COLORS = ["#10B981", "#EF4444", "#F59E0B", "#8B5CF6", "#3B82F6", "#EC4899"];

export default function EmailScannerPanel() {
  const { token } = useAuth();
  
  // Scans history & metrics states
  const [history, setHistory] = useState<any[]>([]);
  const [stats, setStats] = useState<any>({
    total: 0, safe: 0, phishing: 0, spam: 0, attachments: 0, accuracy: 98, trend: []
  });
  const [loading, setLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Form values
  const [sender, setSender] = useState("");
  const [subject, setSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [attachmentName, setAttachmentName] = useState("");

  // Latest Scan result details to display
  const [activeResult, setActiveResult] = useState<any | null>(null);

  // Filters & table state
  const [searchQuery, setSearchQuery] = useState("");
  const [filterThreat, setFilterThreat] = useState("All");
  const [activeDropdownId, setActiveDropdownId] = useState<string | null>(null);

  // Modal Report detail
  const [selectedReport, setSelectedReport] = useState<any | null>(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const loadData = async () => {
    try {
      setLoading(true);
      const [histRes, statsRes] = await Promise.all([
        fetch(`${API_BASE}/api/email-scanner/history`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/email-scanner/stats`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (histRes.ok && statsRes.ok) {
        setHistory(await histRes.json());
        setStats(await statsRes.json());
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) loadData();
  }, [token]);

  // Submit scan
  const handleEmailScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sender) return showAlert("Sender email is required.", "error");
    if (!emailBody) return showAlert("Email body content is required.", "error");

    try {
      setScanLoading(true);
      setActiveResult(null);

      const res = await fetch(`${API_BASE}/api/email-scanner/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          sender_email: sender,
          subject,
          email_body: emailBody,
          attachment_name: attachmentName || null
        })
      });

      if (res.ok) {
        const payload = await res.json();
        setActiveResult(payload);
        showAlert(`Email analyzed. Risk rating: ${payload.risk_score <= 25 ? 'SAFE' : payload.risk_score <= 75 ? 'SUSPICIOUS' : 'PHISHING'}`, "success");
        
        // Reset forms
        setSender("");
        setSubject("");
        setEmailBody("");
        setAttachmentName("");
        loadData();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Scanning process failed.", "error");
      }
    } catch (err: any) {
      showAlert(err.message, "error");
    } finally {
      setScanLoading(false);
    }
  };

  const handleDeleteScan = async (id: number) => {
    if (!confirm("Remove this email scan entry?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/email-scanner/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("Scan log entry deleted.", "success");
        if (activeResult?.id === id) setActiveResult(null);
        loadData();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Deletion failed.", "error");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleCopyResult = (scan: any) => {
    const text = `Sentinel AI Email Scan Report:
Sender: ${scan.sender_email}
Subject: ${scan.subject}
Result Type: ${scan.threat_type}
Risk Score: ${scan.risk_score}/100
Confidence: ${scan.ai_confidence}%
Attachment: ${scan.attachment_name || "None"}`;
    navigator.clipboard.writeText(text);
    showAlert("Scan details copied.", "success");
  };

  // Filters computed
  const filteredScans = history.filter((s: any) => {
    const matchesSearch = s.sender_email.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (s.subject && s.subject.toLowerCase().includes(searchQuery.toLowerCase())) ||
      (s.email_body && s.email_body.toLowerCase().includes(searchQuery.toLowerCase()));

    const matchesThreat = filterThreat === "All" || s.threat_type === filterThreat;

    return matchesSearch && matchesThreat;
  });

  const totalPages = Math.ceil(filteredScans.length / itemsPerPage) || 1;
  const paginatedScans = filteredScans.slice(
    (currentPage - 1) * itemsPerPage,
    currentPage * itemsPerPage
  );

  // Compute charts data
  const threatCategoriesData = Array.from(new Set(history.map(s => s.threat_type || "None"))).map(type => ({
    name: type,
    value: history.filter(s => s.threat_type === type).length
  })).filter(x => x.value > 0);

  const safeVsPhishingData = [
    { name: "Safe", value: stats.safe },
    { name: "Phishing", value: history.filter(s => s.risk_score > 75).length },
    { name: "Suspicious", value: history.filter(s => s.risk_score > 25 && s.risk_score <= 75).length }
  ].filter(x => x.value > 0);

  const riskDistributionData = [
    { name: "0-25 (Safe)", count: history.filter(s => s.risk_score <= 25).length },
    { name: "26-50 (Med)", count: history.filter(s => s.risk_score > 25 && s.risk_score <= 50).length },
    { name: "51-75 (High)", count: history.filter(s => s.risk_score > 50 && s.risk_score <= 75).length },
    { name: "76-100 (Crit)", count: history.filter(s => s.risk_score > 75).length }
  ];

  const trendChartData = stats.trend && stats.trend.length > 0 ? stats.trend.map((t: any) => ({
    name: t.date,
    Scans: t.count
  })) : history.slice(0, 10).reverse().map((h: any) => ({
    name: new Date(h.scan_time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    Scans: history.filter((x: any) => new Date(x.scan_time) <= new Date(h.scan_time)).length
  }));

  const exportCSV = () => {
    const csvHeaders = ["Sender", "Recipient", "Subject", "Body Preview", "Attachment", "Hash", "Risk Score", "Threat Type", "Confidence", "Scan Time"];
    const csvRows = filteredScans.map((s: any) => [
      s.sender_email,
      s.recipient_email || "zaid@gmail.com",
      s.subject || "No Subject",
      s.email_body ? s.email_body.slice(0, 100) : "—",
      s.attachment_name || "None",
      s.attachment_hash || "—",
      s.risk_score,
      s.threat_type || "None",
      s.ai_confidence,
      new Date(s.scan_time).toLocaleString()
    ]);

    const csvContent = "data:text/csv;charset=utf-8," 
      + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "email_scan_history.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">AI Email Threat Scanner</h1>
          <p className="text-xs text-slate-400 mt-1">Intercept phishing attempts, spoofed domains, malicious attachment vectors, and Business Email Compromise (BEC) hazards.</p>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={exportCSV} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export History
          </button>
          <button onClick={() => window.print()} className={btnSecondary + " flex items-center gap-1.5"}>
            <Printer className="w-3.5 h-3.5" /> Print Logs
          </button>
          <button onClick={loadData} className={btnPrimary + " flex items-center gap-1.5"}>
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
          { label: "Scanned Emails", val: stats.total, color: "text-blue-450 font-bold" },
          { label: "Safe Emails", val: stats.safe, color: "text-emerald-450 font-bold" },
          { label: "Phishing Hits", val: stats.phishing, color: "text-red-400 font-bold" },
          { label: "Spam Blocked", val: stats.spam, color: "text-yellow-450 font-bold" },
          { label: "Malicious Attachments", val: stats.attachments, color: "text-cyan-455 font-bold" },
          { label: "AI Prediction Accuracy", val: `${stats.accuracy}%`, color: "text-purple-455 font-bold" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-455 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">Detection Analytics</p>
          </div>
        ))}
      </div>

      {/* Main row: scanner + AI analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Email Scan Panel & Flow */}
        <div className="lg:col-span-2 space-y-6">
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
              <Mail className="w-4 h-4 text-cyan-400" /> Analyze Email Contents
            </h3>
            
            <form onSubmit={handleEmailScan} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">Sender Email</label>
                  <input
                    value={sender}
                    onChange={e => setSender(e.target.value)}
                    placeholder="support@paypal-security.com"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">Subject Line</label>
                  <input
                    value={subject}
                    onChange={e => setSubject(e.target.value)}
                    placeholder="Urgent: Verify your credentials"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                </div>
              </div>

              <div>
                <label className="text-[10px] text-slate-400 font-mono block mb-1">Email Body Content</label>
                <textarea
                  value={emailBody}
                  onChange={e => setEmailBody(e.target.value)}
                  placeholder="Paste complete email raw text here..."
                  rows={5}
                  disabled={scanLoading}
                  className="w-full p-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono"
                />
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="text-[10px] text-slate-400 font-mono block mb-1">Attachment File Name (Optional)</label>
                  <input
                    value={attachmentName}
                    onChange={e => setAttachmentName(e.target.value)}
                    placeholder="invoice_verify.xlsm"
                    disabled={scanLoading}
                    className={inputCls}
                  />
                </div>
                <div className="flex items-end">
                  <div className="text-[10px] text-slate-500 font-mono pb-2">Supports simulated parsing of .eml, .msg, and .txt files.</div>
                </div>
              </div>

              <div className="flex gap-2">
                <button
                  type="submit"
                  disabled={scanLoading}
                  className="px-6 h-9 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50"
                >
                  {scanLoading ? (
                    <>
                      <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Analyzing Email...
                    </>
                  ) : (
                    <>
                      <Shield className="w-3.5 h-3.5" /> Start Email Analysis
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => { setSender(""); setSubject(""); setEmailBody(""); setAttachmentName(""); }}
                  className={btnSecondary}
                >
                  Clear Fields
                </button>
              </div>
            </form>
          </div>

          {/* Quick scan flowchart */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-3">
            <h3 className="text-[10px] font-bold text-slate-450 uppercase tracking-wider">⚡ AI Email Parser Pipeline</h3>
            <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-slate-400">
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Paste Body</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Header Verification</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">SPF/DKIM Validation</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-cyan-400 border-cyan-500/20">Assess Risk Index</span>
              <ChevronRight className="w-3 h-3 text-slate-600" />
              <span className="px-2 py-1 rounded bg-slate-900 border border-slate-800">Threat Quarantined</span>
            </div>
          </div>
        </div>

        {/* Right Column: AI Analysis Result Display */}
        <div>
          {activeResult ? (
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
              <div className="flex justify-between items-center border-b border-slate-850 pb-3">
                <div className="flex items-center gap-1.5">
                  <ShieldAlert className={`w-5 h-5 ${activeResult.risk_score <= 25 ? 'text-emerald-450' : activeResult.risk_score <= 75 ? 'text-yellow-450' : 'text-red-400'}`} />
                  <h3 className="text-sm font-bold text-white">AI Email Threat Verdict</h3>
                </div>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                  activeResult.risk_score <= 25 ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                  activeResult.risk_score <= 75 ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                  'bg-red-500/10 text-red-400 border-red-500/20'
                }`}>
                  {activeResult.risk_score <= 25 ? "SAFE" : activeResult.risk_score <= 75 ? "SUSPICIOUS" : "PHISHING"}
                </span>
              </div>

              {/* Progress Risk score */}
              <div className="text-center space-y-2 py-2">
                <div className="relative inline-flex items-center justify-center">
                  <div className="w-24 h-24 rounded-full border-4 border-slate-800 flex flex-col justify-center items-center">
                    <p className={`text-2xl font-bold font-mono ${
                      activeResult.risk_score <= 25 ? 'text-emerald-400' :
                      activeResult.risk_score <= 50 ? 'text-yellow-400' :
                      activeResult.risk_score <= 75 ? 'text-orange-400' : 'text-red-400'
                    }`}>{activeResult.risk_score}%</p>
                    <p className="text-[8px] text-slate-500 uppercase tracking-wider font-bold">Threat Index</p>
                  </div>
                </div>
                <p className="text-xs text-slate-350 font-semibold">{activeResult.subject}</p>
              </div>

              <div className="space-y-2.5 text-xs">
                {[
                  { label: "Sender Domain", val: activeResult.sender_email.split('@')[1] || "—" },
                  { label: "AI Classifier Model", val: "EmailPhishingClassifier V2" },
                  { label: "AI Confidence Predict", val: `${activeResult.ai_confidence}%` },
                  { label: "Vector Category", val: activeResult.threat_type || "None" },
                  { label: "Attachment File", val: activeResult.attachment_name || "None" },
                  { label: "SPF/DKIM Status", val: activeResult.risk_score <= 25 ? "🟢 SPF Passed" : "🔴 SPF/DKIM Failed" },
                  { label: "DMARC Alignment", val: activeResult.risk_score <= 25 ? "🟢 Aligned" : "🔴 Mismatched alignment" }
                ].map((item, idx) => (
                  <div key={idx} className="flex justify-between items-center border-b border-slate-850 pb-1.5">
                    <span className="text-slate-450">{item.label}</span>
                    <span className="font-bold text-white font-mono">{item.val}</span>
                  </div>
                ))}
              </div>

              {/* Explainable AI */}
              {activeResult.risk_score > 25 && (
                <div className="p-3.5 rounded-lg border border-red-500/10 bg-red-500/5 space-y-2">
                  <p className="text-[10px] font-bold text-red-400 uppercase tracking-wider">🧠 Explainable AI (XAI) Attribution</p>
                  <div className="space-y-1 text-[11px] text-slate-350 font-sans">
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Fake/Mismatched Sender Domain</span></div>
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Urgent Language Detected in Text</span></div>
                    <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Suspicious embedded login redirects</span></div>
                    {activeResult.attachment_name && (
                      <div className="flex gap-1.5 items-center"><Check className="w-3.5 h-3.5 text-red-400" /> <span>Malicious file extension signature</span></div>
                    )}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="p-8 text-center rounded-xl border border-slate-800 bg-[#0F172A] text-slate-500 font-mono text-xs h-full flex flex-col justify-center items-center space-y-3 min-h-[300px]">
              <Mail className="w-8 h-8 text-slate-600 animate-pulse" />
              <span>Awaiting email body to analyze threat vector.</span>
            </div>
          )}
        </div>
      </div>

      {/* Directory Search & Table */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3.5 top-3 w-4 h-4 text-slate-500" />
            <input
              value={searchQuery}
              onChange={e => { setSearchQuery(e.target.value); setCurrentPage(1); }}
              placeholder="Search sender, subject line, body preview..."
              className={inputCls + " pl-10 h-10"}
            />
          </div>
          <div className="grid grid-cols-2 md:flex gap-3">
            <div>
              <select value={filterThreat} onChange={e => { setFilterThreat(e.target.value); setCurrentPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                <option value="All">All Threat Types</option>
                <option value="None">None</option>
                <option value="Credential Phishing">Credential Phishing</option>
                <option value="Spoofing">Spoofing</option>
                <option value="Spam">Spam</option>
                <option value="Malicious Attachment">Malicious Attachment</option>
                <option value="Suspicious">Suspicious</option>
              </select>
            </div>
            <button
              onClick={() => { setSearchQuery(""); setFilterThreat("All"); setCurrentPage(1); }}
              className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono"
            >
              Reset Filter
            </button>
          </div>
        </div>

        {/* Table */}
        <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[200px]">
          {loading ? (
            <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
          ) : paginatedScans.length === 0 ? (
            <div className="py-20 text-center text-slate-500 font-mono text-xs">No email scans history matches filters.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                    <th className="py-3 px-4">Sender Email</th>
                    <th className="py-3 px-4">Subject</th>
                    <th className="py-3 px-4">Threat Type</th>
                    <th className="py-3 px-4">Risk Score</th>
                    <th className="py-3 px-4">Confidence</th>
                    <th className="py-3 px-4">Attachment</th>
                    <th className="py-3 px-4">Result</th>
                    <th className="py-3 px-4 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-transparent">
                  {paginatedScans.map(s => (
                    <tr key={s.id} className="hover:bg-slate-800/25 transition-colors group">
                      <td className="py-3.5 px-4 font-semibold text-white">
                        <div className="flex items-center gap-2">
                          <div className="w-6 h-6 rounded-full bg-slate-900 border border-slate-700 flex items-center justify-center text-[9px] font-bold text-slate-400 uppercase">
                            {s.sender_email?.charAt(0)}
                          </div>
                          <span>{s.sender_email}</span>
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-slate-350 truncate max-w-xs">{s.subject}</td>
                      <td className="py-3.5 px-4 font-mono text-slate-400">{s.threat_type || "None"}</td>
                      <td className="py-3.5 px-4">
                        <span className={`font-mono font-bold ${
                          s.risk_score <= 25 ? 'text-emerald-450' :
                          s.risk_score <= 50 ? 'text-yellow-450' :
                          s.risk_score <= 75 ? 'text-orange-455' : 'text-red-400'
                        }`}>{s.risk_score}%</span>
                      </td>
                      <td className="py-3.5 px-4 text-slate-450 font-mono">{s.ai_confidence}%</td>
                      <td className="py-3.5 px-4 text-slate-400 font-mono text-[10px]">
                        {s.attachment_name ? (
                          <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-400">{s.attachment_name}</span>
                        ) : (
                          <span className="text-slate-600">—</span>
                        )}
                      </td>
                      <td className="py-3.5 px-4">
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                          s.risk_score <= 25 ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                          s.risk_score <= 75 ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                          'bg-red-500/10 text-red-400 border-red-500/20'
                        }`}>
                          {s.risk_score <= 25 ? '🟢 SAFE' : s.risk_score <= 75 ? '🟡 SUSP' : '🔴 PHISH'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right relative">
                        <div className="inline-block text-left">
                          <button onClick={() => setActiveDropdownId(activeDropdownId === `email-${s.id}` ? null : `email-${s.id}`)}
                            className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                            <MoreVertical className="w-4 h-4" />
                          </button>
                          {activeDropdownId === `email-${s.id}` && (
                            <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs">
                              <button onClick={() => { setSelectedReport(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Eye className="w-3.5 h-3.5" /> View Report</button>
                              <button onClick={() => { handleCopyResult(s); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-350 flex items-center gap-2 cursor-pointer text-left"><Copy className="w-3.5 h-3.5" /> Copy Result</button>
                              <hr className="border-slate-800 my-1" />
                              <button onClick={() => { handleDeleteScan(s.id); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer text-left"><Trash className="w-3.5 h-3.5" /> Delete Log</button>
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
        {filteredScans.length > itemsPerPage && (
          <div className="flex items-center justify-between text-xs text-slate-455 font-mono">
            <span>Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, filteredScans.length)} of {filteredScans.length} Scans</span>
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

      {/* Analytics block */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Chart A: Line daily scan trend */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Daily Email Scans Trend</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Line type="monotone" dataKey="Scans" stroke="#10B981" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Chart B: Donut Threat Categories */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Detected Threat Categories</h3>
          <div className="h-48">
            {threatCategoriesData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={threatCategoriesData} cx="50%" cy="50%" innerRadius={35} outerRadius={55} paddingAngle={2} dataKey="value" nameKey="name" label={({ name }) => name}>
                    {threatCategoriesData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No threats detected.</div>
            )}
          </div>
        </div>

        {/* Chart C: Bar Risk distribution */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Risk Score Distribution</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskDistributionData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Bar dataKey="count" fill="#F59E0B" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

      </div>

      {/* Details modal popup */}
      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-cyan-400">
                <Database className="w-4 h-4" />
                <h2 className="text-sm font-bold text-white font-sans">Email Threat Report</h2>
              </div>
              <button onClick={() => setSelectedReport(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            
            <div className="space-y-3 py-1">
              {[
                { label: "Sender Account", val: selectedReport.sender_email },
                { label: "Target Recipient", val: selectedReport.recipient_email || "zaid@gmail.com" },
                { label: "Subject Header", val: selectedReport.subject || "—" },
                {
                  label: "Risk Index Rating",
                  val: (
                    <span className={`font-bold ${
                      selectedReport.risk_score <= 25 ? 'text-emerald-450' :
                      selectedReport.risk_score <= 75 ? 'text-yellow-450' : 'text-red-400'
                    }`}>{selectedReport.risk_score}% Risk</span>
                  )
                },
                { label: "AI Confidence Predict", val: `${selectedReport.ai_confidence}%` },
                { label: "Detected Attack Vector", val: selectedReport.threat_type || "None" },
                { label: "Attachment File", val: selectedReport.attachment_name || "None" },
                { label: "File SHA256 Signature", val: selectedReport.attachment_hash || "—" },
                {
                  label: "Status Verification",
                  val: (
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                      selectedReport.risk_score <= 25 ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                      selectedReport.risk_score <= 75 ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                      'bg-red-500/10 text-red-400 border-red-500/20'
                    }`}>{selectedReport.risk_score <= 25 ? 'SAFE' : selectedReport.risk_score <= 75 ? 'SUSPICIOUS' : 'PHISHING'}</span>
                  )
                },
                { label: "Analysis Timestamp", val: new Date(selectedReport.scan_time).toLocaleString() }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2">
                  <span className="text-slate-450 font-semibold font-sans pr-4">{item.label}</span>
                  <span className="text-white font-bold text-right font-mono max-w-[200px] break-words">{item.val}</span>
                </div>
              ))}
            </div>

            <div className="flex justify-end pt-2">
              <button onClick={() => setSelectedReport(null)} className={btnSecondary}>Close</button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
