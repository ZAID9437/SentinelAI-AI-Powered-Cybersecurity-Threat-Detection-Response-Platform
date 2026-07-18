import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar
} from "recharts";
import {
  Mail, Server, Shield, Send, RefreshCw, CheckCircle, AlertTriangle, Play, Trash2, X, Plus,
  FileText, History, Info, Sparkles, Activity, ShieldCheck, Download, Edit3, Lock, Eye, EyeOff
} from "lucide-react";

export default function SmtpSettingsPanel() {
  const { token } = useAuth();
  
  // States
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);
  const [showPassword, setShowPassword] = useState(false);

  // Config States
  const [smtpConfig, setSmtpConfig] = useState({
    host: "smtp.gmail.com",
    port: 587,
    encryption: "TLS",
    username: "sentinel.ai.mailer@gmail.com",
    password: "",
    from_name: "Sentinel AI Guard",
    from_email: "sentinel.ai.mailer@gmail.com",
    reply_to: "no-reply@sentinel-ai.com",
    provider: "Gmail",
    dkim_selector: "s1",
    dkim_private_key: "",
    spf_value: "v=spf1 include:_spf.google.com ~all",
    dmarc_value: "v=DMARC1; p=quarantine; pct=100;"
  });

  const [toggles, setToggles] = useState({
    forgot_password_otp: 1,
    email_verification: 1,
    threat_alert: 1,
    security_alert: 1,
    weekly_report: 1,
    monthly_report: 1,
    ai_report: 1,
    incident_report: 1
  });

  const [securityRules, setSecurityRules] = useState({
    enable_tls: true,
    enable_ssl: false,
    require_auth: true,
    verify_certs: false,
    enable_dkim: true,
    enable_spf: true,
    enable_dmarc: true
  });

  // Test Email panel
  const [testEmail, setTestEmail] = useState({
    recipient: "",
    subject: "Sentinel AI Test Communication",
    message: "This is a dynamic SMTP test communication confirming operational mail routing on the Sentinel AI platform."
  });
  const [testResult, setTestResult] = useState<{ status: string; details?: string } | null>(null);

  // Lists
  const [logs, setLogs] = useState<any[]>([]);
  const [queue, setQueue] = useState<any[]>([]);
  const [failed, setFailed] = useState<any[]>([]);
  const [templates, setTemplates] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [analytics, setAnalytics] = useState({
    todayEmails: 0,
    successDeliveries: 0,
    failedDeliveries: 0,
    queuedEmails: 0,
    avgTime: "1.4s",
    health: 95
  });

  // Modal template manager
  const [selectedTemplate, setSelectedTemplate] = useState<any | null>(null);
  const [editingTemplate, setEditingTemplate] = useState<{ subject: string; body: string } | null>(null);

  useEffect(() => {
    if (token) {
      loadSmtpData();
    }
  }, [token]);

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadSmtpData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/smtp-settings`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.smtp_settings) setSmtpConfig(data.smtp_settings);
        if (data.email_logs) setLogs(data.email_logs);
        if (data.email_queue) setQueue(data.email_queue);
        if (data.email_templates) setTemplates(data.email_templates);
        if (data.failed_emails) setFailed(data.failed_emails);
        if (data.notification_settings) {
          setToggles({
            forgot_password_otp: data.notification_settings.forgot_password_otp || 1,
            email_verification: data.notification_settings.email_verification || 1,
            threat_alert: data.notification_settings.threat_alerts || 1,
            security_alert: data.notification_settings.security_alert || 1,
            weekly_report: data.notification_settings.weekly_report || 1,
            monthly_report: data.notification_settings.monthly_report || 1,
            ai_report: data.notification_settings.ai_report || 1,
            incident_report: data.notification_settings.incident_report || 1
          });
        }
        if (data.history) setHistory(data.history);
        if (data.analytics) setAnalytics(data.analytics);
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error connecting to platform SMTP service.", "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSaveConfig = async () => {
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(smtpConfig)
      });
      if (res.ok) {
        triggerToast("SMTP parameters updated and applied.", "success");
        loadSmtpData();
      } else {
        triggerToast("Failed to commit mail configurations.", "error");
      }
    } catch (e) {
      triggerToast("Error saving SMTP settings.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleResetConfig = async () => {
    if (!window.confirm("Restore SMTP parameters back to Gmail relay defaults?")) return;
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/reset`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Mail settings baseline restored.", "success");
        loadSmtpData();
      }
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  const handleSendTestEmail = async () => {
    if (!testEmail.recipient) {
      triggerToast("Please input a recipient email address.", "error");
      return;
    }
    setTestResult({ status: "processing" });
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/test-email`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(testEmail)
      });
      if (res.ok) {
        setTestResult({ status: "success" });
        triggerToast("Test email successfully delivered.", "success");
        loadSmtpData();
      } else {
        const data = await res.json();
        setTestResult({ status: "failed", details: data.detail || "Connection Timeout" });
        triggerToast("Test email delivery failed.", "error");
      }
    } catch (e: any) {
      setTestResult({ status: "failed", details: e.message });
    }
  };

  const handleSaveToggles = async (updatedToggles: any) => {
    setToggles(updatedToggles);
    try {
      await fetch(`${API_BASE}/api/smtp-settings/toggles`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(updatedToggles)
      });
      triggerToast("Email event filters updated.", "success");
    } catch (e) {
      console.error(e);
    }
  };

  const handleRetryQueue = async (id: number) => {
    triggerToast("Retrying queued delivery...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/queue/retry`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ id })
      });
      if (res.ok) {
        triggerToast("Queued item successfully delivered.", "success");
        loadSmtpData();
      } else {
        triggerToast("Delivery attempt failed.", "error");
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleCancelQueue = async (id: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/queue/cancel`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ id })
      });
      if (res.ok) {
        triggerToast("Queue allocation cancelled.", "info");
        loadSmtpData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRetryAllFailed = async () => {
    triggerToast("Bulk retry sequence launched...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/failed/retry-all`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Bulk retries completed.", "success");
        loadSmtpData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleClearFailed = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/failed/clear`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Failed email logs flushed.", "info");
        loadSmtpData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleOpenTemplateEditor = (tpl: any) => {
    setSelectedTemplate(tpl);
    setEditingTemplate({ subject: tpl.subject, body: tpl.body });
  };

  const handleSaveTemplate = async () => {
    if (!selectedTemplate || !editingTemplate) return;
    try {
      const res = await fetch(`${API_BASE}/api/smtp-settings/templates/${selectedTemplate.id}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(editingTemplate)
      });
      if (res.ok) {
        triggerToast("Email template updated successfully.", "success");
        loadSmtpData();
        setSelectedTemplate(null);
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Mock Providers Metadata
  const providers = [
    { name: "Gmail", host: "smtp.gmail.com", port: 587, enc: "TLS", logo: "📧 Gmail" },
    { name: "Outlook", host: "smtp-mail.outlook.com", port: 587, enc: "TLS", logo: "🌊 Outlook" },
    { name: "Microsoft 365", host: "smtp.office365.com", port: 587, enc: "TLS", logo: "💻 Office 365" },
    { name: "SendGrid", host: "smtp.sendgrid.net", port: 587, enc: "TLS", logo: "⚡ SendGrid" },
    { name: "Mailgun", host: "smtp.mailgun.org", port: 587, enc: "TLS", logo: "🔫 Mailgun" },
    { name: "Amazon SES", host: "email-smtp.us-east-1.amazonaws.com", port: 465, enc: "SSL", logo: "☁️ Amazon SES" },
    { name: "Zoho Mail", host: "smtp.zoho.com", port: 465, enc: "SSL", logo: "📦 Zoho" },
    { name: "Custom SMTP", host: "", port: 25, enc: "None", logo: "🛠️ Custom SMTP" }
  ];

  const handleSelectProvider = (provName: string) => {
    const prov = providers.find(p => p.name === provName);
    if (prov) {
      setSmtpConfig({
        ...smtpConfig,
        provider: prov.name,
        host: prov.host,
        port: prov.port,
        encryption: prov.enc
      });
    }
  };

  // Recharts Mock Analytics Data
  const dailyData = [
    { name: "Mon", count: 120 },
    { name: "Tue", count: 180 },
    { name: "Wed", count: 140 },
    { name: "Thu", count: 210 },
    { name: "Fri", count: 160 },
    { name: "Sat", count: 90 },
    { name: "Sun", count: 110 }
  ];

  const successPieData = [
    { name: "Success", value: analytics.successDeliveries || 98 },
    { name: "Failed", value: analytics.failedDeliveries || 2 }
  ];

  const COLORS = ["#10b981", "#ef4444"];

  const weeklyData = [
    { name: "Week 1", count: 850 },
    { name: "Week 2", count: 1100 },
    { name: "Week 3", count: 950 },
    { name: "Week 4", count: 1250 }
  ];

  const failurePieData = [
    { name: "Auth Failed", value: 45 },
    { name: "Timeout", value: 30 },
    { name: "Invalid Address", value: 25 }
  ];
  const FAILURE_COLORS = ["#f59e0b", "#3b82f6", "#ef4444"];

  // AI advisory
  const getAiEmailAdvisory = () => {
    const recs = [];
    if (analytics.health < 80) {
      recs.push({
        title: "Weak Encryption",
        desc: "SMTP traffic is bypassing TLS/SSL layer. Encrypt mail nodes immediately to secure credentials exchange.",
        severity: "CRITICAL"
      });
    }
    if (!smtpConfig.dkim_private_key) {
      recs.push({
        title: "DKIM Selector Missing",
        desc: "Domain Keys Identified Mail signature is not configured. Target mail servers might reject alerts as spam.",
        severity: "HIGH"
      });
    }
    if (analytics.failedDeliveries > 5) {
      recs.push({
        title: "Relay Limitation",
        desc: "Gmail SMTP limits hit hourly. Transition platform notifications to SendGrid or Amazon SES cluster.",
        severity: "HIGH"
      });
    }
    if (recs.length === 0) {
      recs.push({
        title: "Mail Pipeline Healthy",
        desc: "DKIM, SPF, DMARC variables valid. Deliveries success threshold optimal.",
        severity: "SAFE"
      });
    }
    return recs;
  };

  return (
    <div className="space-y-6 select-none font-sans relative">
      {/* Toast Popup */}
      {toast && (
        <div className={`fixed top-4 right-4 z-50 p-4 rounded-xl shadow-2xl border flex items-center gap-3 backdrop-blur-md transition-all duration-300 ${
          toast.type === "success" ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400" :
          toast.type === "error" ? "bg-red-500/15 border-red-500/30 text-red-400" :
          "bg-blue-500/15 border-blue-500/30 text-blue-400"
        }`}>
          {toast.type === "success" && <CheckCircle className="w-5 h-5" />}
          {toast.type === "error" && <AlertTriangle className="w-5 h-5 animate-bounce" />}
          {toast.type === "info" && <Mail className="w-5 h-5" />}
          <span className="text-xs font-semibold">{toast.message}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Mail className="w-6 h-6 text-cyan-400" /> SMTP Settings
          </h1>
          <p className="text-xs text-slate-400">Dashboard / Settings / SMTP</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleSaveConfig}
            disabled={saving}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 disabled:opacity-50 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
          >
            {saving ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle className="w-3.5 h-3.5" />}
            Save Configuration
          </button>
          <button
            onClick={() => document.getElementById("test-panel")?.scrollIntoView({ behavior: "smooth" })}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-cyan-400 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Send className="w-3.5 h-3.5" />
            Test Email
          </button>
          <button
            onClick={loadSmtpData}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-450 transition-colors cursor-pointer"
          >
            Refresh
          </button>
          <button
            onClick={handleResetConfig}
            disabled={saving}
            className="h-9 px-4 rounded-lg border border-red-500/20 bg-red-500/5 hover:bg-red-500/10 text-xs font-semibold text-red-400 transition-colors cursor-pointer"
          >
            Reset
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Column 1 & 2 */}
        <div className="lg:col-span-2 space-y-6">

          {/* 🔷 2) SMTP CONFIGURATION */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
                <Server className="w-4 h-4 text-cyan-400" /> SMTP Configuration
              </h3>
              <div className="text-xs px-2 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-cyan-400 font-bold">
                {smtpConfig.provider}
              </div>
            </div>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">SMTP Host</label>
                <input
                  type="text"
                  value={smtpConfig.host}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, host: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">SMTP Port</label>
                <input
                  type="number"
                  value={smtpConfig.port}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, port: parseInt(e.target.value) || 587 })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Encryption</label>
                <select
                  value={smtpConfig.encryption}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, encryption: e.target.value })}
                  className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-slate-350 outline-none"
                >
                  <option value="TLS">TLS (StartTLS)</option>
                  <option value="SSL">SSL (Secure Socket)</option>
                  <option value="None">None (Unencrypted)</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">SMTP Username</label>
                <input
                  type="text"
                  value={smtpConfig.username}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, username: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1 relative">
                <label className="text-[10px] font-bold text-slate-500 uppercase">SMTP Password</label>
                <input
                  type={showPassword ? "text" : "password"}
                  placeholder={smtpConfig.password ? "••••••••" : ""}
                  value={smtpConfig.password}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, password: e.target.value })}
                  className="w-full h-9 pl-3 pr-10 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-6 text-slate-550 hover:text-slate-300"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">From Name</label>
                <input
                  type="text"
                  value={smtpConfig.from_name}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, from_name: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">From Email</label>
                <input
                  type="email"
                  value={smtpConfig.from_email}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, from_email: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Reply-To Email</label>
                <input
                  type="email"
                  value={smtpConfig.reply_to}
                  onChange={(e) => setSmtpConfig({ ...smtpConfig, reply_to: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
            </div>
          </div>

          {/* 🔷 3) EMAIL SERVICE PROVIDER */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📬 Email Service Provider</h3>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {providers.map(p => (
                <button
                  key={p.name}
                  onClick={() => handleSelectProvider(p.name)}
                  className={`h-11 rounded-lg border text-xs font-semibold transition-all cursor-pointer ${
                    smtpConfig.provider === p.name ? "bg-blue-600/10 border-blue-500 text-blue-400" : "bg-slate-900/50 border-slate-800 hover:bg-slate-850 text-slate-400"
                  }`}
                >
                  {p.logo}
                </button>
              ))}
            </div>
          </div>

          {/* 🔷 4) EMAIL TEST PANEL */}
          <div id="test-panel" className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📨 Send Test Email</h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-3">
                <div className="space-y-1">
                  <label className="text-[10px] font-bold text-slate-500 uppercase">Recipient Email</label>
                  <input
                    type="email"
                    placeholder="analyst@enterprise.com"
                    value={testEmail.recipient}
                    onChange={(e) => setTestEmail({ ...testEmail, recipient: e.target.value })}
                    className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[10px] font-bold text-slate-500 uppercase">Subject</label>
                  <input
                    type="text"
                    value={testEmail.subject}
                    onChange={(e) => setTestEmail({ ...testEmail, subject: e.target.value })}
                    className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                  />
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Message Body</label>
                <textarea
                  rows={3}
                  value={testEmail.message}
                  onChange={(e) => setTestEmail({ ...testEmail, message: e.target.value })}
                  className="w-full p-2.5 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 resize-none font-mono"
                />
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-center justify-between gap-4 pt-2 border-t border-slate-800/60">
              <div className="flex items-center gap-2">
                {testResult?.status === "processing" && (
                  <span className="text-xs text-cyan-400 flex items-center gap-1"><RefreshCw className="w-3.5 h-3.5 animate-spin" /> Authenticating SMTP socket...</span>
                )}
                {testResult?.status === "success" && (
                  <span className="text-xs text-emerald-450 flex items-center gap-1 font-mono font-bold">🟢 Delivery Successful</span>
                )}
                {testResult?.status === "failed" && (
                  <span className="text-xs text-red-400 flex flex-col font-mono" title={testResult.details}>
                    <span>🔴 Delivery Failed: {testResult.details?.substring(0, 45)}...</span>
                  </span>
                )}
              </div>
              <button
                onClick={handleSendTestEmail}
                disabled={testResult?.status === "processing"}
                className="h-8 px-4 rounded bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-bold transition-all cursor-pointer flex items-center gap-1"
              >
                <Send className="w-3.5 h-3.5" /> Transmit Test Email
              </button>
            </div>
          </div>

          {/* 🔷 7) EMAIL QUEUE */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📋 Operational Mail Queue</h3>
            
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">ID</th>
                    <th className="p-3">Recipient</th>
                    <th className="p-3">Subject</th>
                    <th className="p-3">Status</th>
                    <th className="p-3">Created</th>
                    <th className="p-3">Retries</th>
                    <th className="p-3 text-center">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {queue.map(q => (
                    <tr key={q.id} className="hover:bg-slate-800/10">
                      <td className="p-3 font-mono font-bold text-white">Q-{q.id}</td>
                      <td className="p-3 font-mono text-[10px] text-slate-300">{q.recipient}</td>
                      <td className="p-3 truncate max-w-[150px]" title={q.subject}>{q.subject}</td>
                      <td className="p-3 font-mono"><span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-amber-500/10 border border-amber-500/25 text-amber-450">{q.status?.toUpperCase()}</span></td>
                      <td className="p-3 font-mono text-[10px]">{new Date(q.created_at).toLocaleTimeString()}</td>
                      <td className="p-3 text-center font-mono">{q.retry_count}</td>
                      <td className="p-3 flex justify-center gap-1.5">
                        <button
                          onClick={() => handleRetryQueue(q.id)}
                          className="px-1.5 py-0.5 rounded bg-blue-600/10 border border-blue-500/20 text-blue-400 text-[9px] hover:bg-blue-600/20 transition-all font-bold cursor-pointer"
                        >
                          Retry
                        </button>
                        <button
                          onClick={() => handleCancelQueue(q.id)}
                          className="px-1.5 py-0.5 rounded bg-red-600/10 border border-red-500/20 text-red-400 text-[9px] hover:bg-red-600/20 transition-all font-bold cursor-pointer"
                        >
                          Cancel
                        </button>
                      </td>
                    </tr>
                  ))}
                  {queue.length === 0 && (
                    <tr>
                      <td colSpan={7} className="p-4 text-center text-slate-650 font-mono">Mail transmission queue is empty.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 8) EMAIL LOGS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📋 Platform Outgoing Mail Logs</h3>
            
            <div className="overflow-x-auto border border-slate-800 rounded-lg max-h-96">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold sticky top-0">
                  <tr>
                    <th className="p-3">ID</th>
                    <th className="p-3">Recipient</th>
                    <th className="p-3">Module</th>
                    <th className="p-3">Status</th>
                    <th className="p-3">SMTP Response</th>
                    <th className="p-3">Sent At</th>
                    <th className="p-3 text-center">Read/Clicked</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {logs.map(log => (
                    <tr key={log.id} className="hover:bg-slate-850/20">
                      <td className="p-3 font-mono font-bold text-white">#L-{log.id}</td>
                      <td className="p-3 font-mono text-[10px]" title={log.recipient}>{log.recipient}</td>
                      <td className="p-3 font-bold text-slate-350">{log.module}</td>
                      <td className="p-3 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                          log.status === 'sent' ? 'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'
                        }`}>
                          {log.status?.toUpperCase()}
                        </span>
                      </td>
                      <td className="p-3 truncate max-w-sm font-mono text-[10px] text-slate-500" title={log.smtp_response}>{log.smtp_response}</td>
                      <td className="p-3 font-mono text-[10px]">{new Date(log.sent_at).toLocaleString()}</td>
                      <td className="p-3 text-center text-[10px] font-mono">
                        {log.opened ? "👁️ Opened" : "Unread"}{log.clicked ? " / 🔗 Clicked" : ""}
                      </td>
                    </tr>
                  ))}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={7} className="p-4 text-center text-slate-650 font-mono">No mail logs records indexed.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 9) FAILED EMAILS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">🚨 Failed Deliveries</h3>
              <div className="flex gap-2">
                <button
                  onClick={handleRetryAllFailed}
                  className="h-7 px-3 rounded bg-blue-600/10 border border-blue-500/20 hover:bg-blue-600/20 text-xs font-bold text-blue-400 transition-all cursor-pointer"
                >
                  Retry All
                </button>
                <button
                  onClick={handleClearFailed}
                  className="h-7 px-3 rounded border border-slate-800 hover:bg-slate-850 text-xs font-bold text-slate-400 transition-all cursor-pointer"
                >
                  Clear Failed
                </button>
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">Recipient</th>
                    <th className="p-3">Subject</th>
                    <th className="p-3">Reason</th>
                    <th className="p-3">Last Attempt</th>
                    <th className="p-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {failed.map(f => (
                    <tr key={f.id} className="hover:bg-slate-800/10">
                      <td className="p-3 font-mono text-[10px] text-white">{f.recipient}</td>
                      <td className="p-3 truncate max-w-[150px]" title={f.subject}>{f.subject}</td>
                      <td className="p-3 text-red-400 font-mono text-[10px] max-w-sm truncate" title={f.reason}>{f.reason}</td>
                      <td className="p-3 font-mono text-[10px]">{new Date(f.last_attempt).toLocaleString()}</td>
                      <td className="p-3 font-mono"><span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-red-500/10 border border-red-500/25 text-red-400">{f.status?.toUpperCase()}</span></td>
                    </tr>
                  ))}
                  {failed.length === 0 && (
                    <tr>
                      <td colSpan={5} className="p-4 text-center text-slate-650 font-mono">No failed email records logged.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

        </div>

        {/* Column 3 */}
        <div className="space-y-6">

          {/* 🔷 5) EMAIL DELIVERY ANALYTICS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📊 Email Delivery Analytics</h3>
            <div className="grid grid-cols-2 gap-2">
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Today's Emails</span>
                <span className="text-base font-extrabold text-slate-200 font-mono">{analytics.todayEmails}</span>
              </div>
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Success Deliveries</span>
                <span className="text-base font-extrabold text-emerald-450 font-mono">{analytics.successDeliveries}</span>
              </div>
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Failed Deliveries</span>
                <span className="text-base font-extrabold text-red-400 font-mono">{analytics.failedDeliveries}</span>
              </div>
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Queued Emails</span>
                <span className="text-base font-extrabold text-amber-500 font-mono">{analytics.queuedEmails}</span>
              </div>
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Average Delivery Time</span>
                <span className="text-base font-extrabold text-cyan-400 font-mono">{analytics.avgTime}</span>
              </div>
              <div className="p-3 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">SMTP Health</span>
                <span className={`text-base font-extrabold font-mono ${
                  analytics.health >= 80 ? "text-emerald-450" : "text-amber-500"
                }`}>{analytics.health}%</span>
              </div>
            </div>
          </div>

          {/* 🔷 12) AI EMAIL INSIGHTS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-cyan-950/15 border-cyan-500/10 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400 animate-pulse" /> AI Email Insights
            </h3>
            
            <div className="space-y-3">
              <div className="p-3 rounded bg-slate-900/60 border border-slate-850 flex justify-between items-center text-xs">
                <span className="text-slate-400 font-medium">Spam Risk Score</span>
                <span className="font-extrabold font-mono text-emerald-450">LOW (2%)</span>
              </div>
              <div className="p-3 rounded bg-slate-900/60 border border-slate-850 flex justify-between items-center text-xs">
                <span className="text-slate-400 font-medium">Recommended Provider</span>
                <span className="font-extrabold font-mono text-blue-400">Amazon SES</span>
              </div>

              <div className="space-y-2">
                <p className="text-[9px] font-bold text-cyan-550 uppercase">Security Advisory recommendations</p>
                {getAiEmailAdvisory().map((adv, idx) => (
                  <div key={idx} className="p-3 rounded bg-slate-900 border border-slate-850 text-xs space-y-1">
                    <div className="flex justify-between items-center">
                      <span className="font-bold text-slate-200">{adv.title}</span>
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold font-mono bg-red-500/10 text-red-400">{adv.severity}</span>
                    </div>
                    <p className="text-[10px] text-slate-450 font-mono leading-relaxed">{adv.desc}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 🔷 6) EMAIL STATISTICS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-5">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📈 Email Statistics</h3>
            
            <div className="space-y-4">
              {/* Daily emails */}
              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Daily Emails count</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={dailyData}>
                      <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Line type="monotone" dataKey="count" stroke="#06b6d4" strokeWidth={2} dot={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Delivery success pie */}
              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Delivery Success Ratio</p>
                <div className="h-28 flex justify-center">
                  <ResponsiveContainer width="60%" height="100%">
                    <PieChart>
                      <Pie data={successPieData} innerRadius={18} outerRadius={30} dataKey="value">
                        {successPieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                        ))}
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* Failure reasons */}
              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Primary Failures Categories</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={failurePieData} innerRadius={0} outerRadius={26} dataKey="value" label={({name}) => name ? name.substring(0, 6) : ""}>
                        {failurePieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={FAILURE_COLORS[index % FAILURE_COLORS.length]} />
                        ))}
                      </Pie>
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* 🔷 10) EMAIL EVENTS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">🔔 Trigger Email Events</h3>
            
            <div className="space-y-3">
              {[
                { label: "Forgot Password OTP", key: "forgot_password_otp" },
                { label: "Email Verification", key: "email_verification" },
                { label: "Threat Alert", key: "threat_alert" },
                { label: "Security Alert", key: "security_alert" },
                { label: "Weekly Digest Report", key: "weekly_report" },
                { label: "Monthly Analytics Report", key: "monthly_report" },
                { label: "AI Prediction Digest", key: "ai_report" },
                { label: "Incident Mitigation Playbook", key: "incident_report" }
              ].map(item => (
                <div key={item.key} className="flex justify-between items-center p-2 rounded bg-slate-900/40 border border-slate-850">
                  <span className="text-xs font-bold text-slate-350">{item.label}</span>
                  <label className="relative inline-flex items-center cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!(toggles as any)[item.key]}
                      onChange={(e) => handleSaveToggles({ ...toggles, [item.key]: e.target.checked ? 1 : 0 })}
                      className="sr-only peer"
                    />
                    <div className="w-7 h-4 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-slate-400 after:border-slate-300 after:border after:rounded-full after:h-3 after:w-3 after:transition-all peer-checked:bg-blue-600 peer-checked:after:bg-white" />
                  </label>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 11) SMTP SECURITY */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" /> SMTP Security Controls
            </h3>
            
            <div className="space-y-2 text-xs">
              {[
                { label: "Force TLS Connection", key: "enable_tls" },
                { label: "Force SSL Handshake", key: "enable_ssl" },
                { label: "SMTP Authorization Required", key: "require_auth" },
                { label: "Strict Certificates Verification", key: "verify_certs" }
              ].map(item => (
                <label key={item.key} className="flex items-center gap-2 cursor-pointer select-none py-1">
                  <input
                    type="checkbox"
                    checked={(securityRules as any)[item.key]}
                    onChange={(e) => setSecurityRules({ ...securityRules, [item.key]: e.target.checked })}
                    className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                  />
                  <span className="text-slate-300 font-medium">{item.label}</span>
                </label>
              ))}

              <div className="pt-3 border-t border-slate-800/60 space-y-3">
                <div className="space-y-1">
                  <label className="text-[9px] font-bold text-slate-500 uppercase">DKIM Signature Selector</label>
                  <input
                    type="text"
                    value={smtpConfig.dkim_selector}
                    onChange={(e) => setSmtpConfig({ ...smtpConfig, dkim_selector: e.target.value })}
                    className="w-full h-8 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[9px] font-bold text-slate-500 uppercase">SPF Policy value</label>
                  <input
                    type="text"
                    value={smtpConfig.spf_value}
                    onChange={(e) => setSmtpConfig({ ...smtpConfig, spf_value: e.target.value })}
                    className="w-full h-8 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-[9px] font-bold text-slate-500 uppercase">DMARC Policy value</label>
                  <input
                    type="text"
                    value={smtpConfig.dmarc_value}
                    onChange={(e) => setSmtpConfig({ ...smtpConfig, dmarc_value: e.target.value })}
                    className="w-full h-8 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* 🔷 13) EMAIL TEMPLATE STATUS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📂 Email Templates Manager</h3>
            </div>
            
            <div className="space-y-2">
              {templates.map(tpl => (
                <div key={tpl.id} className="flex justify-between items-center p-3 rounded bg-slate-900/60 border border-slate-850 text-xs">
                  <div>
                    <div className="font-bold text-slate-200">{tpl.name}</div>
                    <div className="text-[10px] text-slate-500 truncate max-w-[200px]">{tpl.subject}</div>
                  </div>
                  <button
                    onClick={() => handleOpenTemplateEditor(tpl)}
                    className="h-7 px-3 rounded bg-blue-600/10 border border-blue-500/20 hover:bg-blue-600/20 text-[10px] font-bold text-blue-400 transition-all cursor-pointer flex items-center gap-1"
                  >
                    <Edit3 className="w-3 h-3" /> Edit Template
                  </button>
                </div>
              ))}
            </div>
          </div>

        </div>

      </div>

      {/* 🔷 15) SMTP CONFIGURATION HISTORY */}
      <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
        <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
          <History className="w-4 h-4 text-cyan-400" /> SMTP Configuration changes History
        </h3>

        <div className="overflow-x-auto border border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
              <tr>
                <th className="p-3">Changed By</th>
                <th className="p-3">Previous Value</th>
                <th className="p-3">New Value</th>
                <th className="p-3">Status</th>
                <th className="p-3">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850 bg-slate-950/20">
              {history.map(item => (
                <tr key={item.id} className="hover:bg-slate-850/20">
                  <td className="p-3 font-bold text-slate-250">{item.changed_by}</td>
                  <td className="p-3 font-mono text-[10px] text-slate-500">{item.previous_value}</td>
                  <td className="p-3 font-mono text-[10px] text-slate-250">{item.new_value}</td>
                  <td className="p-3">
                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold font-mono bg-emerald-500/10 text-emerald-450 border border-emerald-500/20">
                      {item.status?.toUpperCase()}
                    </span>
                  </td>
                  <td className="p-3 font-mono text-[10px] text-slate-550">
                    {new Date(item.changed_at).toLocaleString()}
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={5} className="p-4 text-center text-slate-650 font-mono">No configurations changes logged.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* HTML Template Editor Modal */}
      {selectedTemplate && editingTemplate && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fade-in">
          <div className="bg-[#0F172A] border border-slate-800 rounded-2xl max-w-lg w-full p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setSelectedTemplate(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <div className="space-y-1">
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">Modify Template: {selectedTemplate.name}</h4>
              <p className="text-[10px] text-slate-500">Edit raw HTML content structure. Use variables like <code>{"{{name}}"}</code> or <code>{"{{otp}}"}</code>.</p>
            </div>
            
            <div className="space-y-3">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-450 uppercase">Email Subject</label>
                <input
                  type="text"
                  value={editingTemplate.subject}
                  onChange={(e) => setEditingTemplate({ ...editingTemplate, subject: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-450 uppercase">HTML Body Content</label>
                <textarea
                  rows={8}
                  value={editingTemplate.body}
                  onChange={(e) => setEditingTemplate({ ...editingTemplate, body: e.target.value })}
                  className="w-full p-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 resize-none font-mono"
                />
              </div>
            </div>

            <div className="flex gap-2 justify-end">
              <button
                onClick={() => setSelectedTemplate(null)}
                className="h-8 px-4 rounded border border-slate-800 hover:bg-slate-850 text-xs font-semibold text-slate-350 cursor-pointer"
              >
                Close Editor
              </button>
              <button
                onClick={handleSaveTemplate}
                className="h-8 px-5 rounded bg-blue-600 hover:bg-blue-500 text-xs font-bold text-white cursor-pointer"
              >
                Apply Changes
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
