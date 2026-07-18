import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Shield, Lock, Key, Activity, Cpu, Globe, RefreshCw, AlertTriangle, CheckCircle,
  Trash2, Plus, Download, User, Eye, EyeOff, MoreVertical, AlertOctagon, HardDrive,
  Users2, Smartphone, ShieldAlert, Check, X, ShieldCheck, Play, Radio, Calendar, Info
} from "lucide-react";

export default function SecuritySettingsPanel() {
  const { token } = useAuth();
  
  // Loading & Saving States
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Dynamic Settings States
  const [passwordPolicy, setPasswordPolicy] = useState({
    min_length: 8,
    require_uppercase: 1,
    require_lowercase: 1,
    require_numbers: 1,
    require_special: 1,
    expiry_days: 90,
    history_count: 5,
    prevent_reuse: 1,
    strength_meter: 1
  });

  const [mfaSettings, setMfaSettings] = useState({
    enabled: 0,
    require_super_admin: 1,
    require_admin: 0,
    optional_users: 1,
    google_authenticator: 1,
    email_otp: 1,
    backup_codes: 1
  });

  const [loginSecurity, setLoginSecurity] = useState({
    max_failed_attempts: 5,
    lock_duration_sec: 1800,
    session_timeout_sec: 3600,
    auto_logout: 1,
    remember_me_days: 30
  });

  const [apiSecurity, setApiSecurity] = useState({
    jwt_expiration_sec: 86400,
    refresh_token_expiration_sec: 604800,
    rate_limit_per_min: 60,
    request_timeout_ms: 30000,
    allowed_origins: "*",
    api_encryption: 1
  });

  const [encryptionSettings, setEncryptionSettings] = useState({
    algorithm: "AES-256-GCM",
    jwt_secret_status: "active",
    aes_encryption: 1,
    database_encryption: 0,
    ssl_enabled: 1,
    https_only: 1
  });

  const [securitySettings, setSecuritySettings] = useState({
    brute_force: 1,
    sql_injection: 1,
    xss: 1,
    csrf: 1,
    file_upload: 1,
    bot_detection: 1,
    ddos: 1
  });

  const [securityHealth, setSecurityHealth] = useState({
    score: 85,
    password_status: "Secure",
    mfa_adoption: 50,
    blocked_attempts: 1240,
    active_threats: 0,
    protected_accounts: 3
  });

  // Lists Data
  const [ipRestrictions, setIpRestrictions] = useState<any[]>([]);
  const [sessions, setSessions] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);

  // Modals & New Form States
  const [showMfaModal, setShowMfaModal] = useState(false);
  const [mfaData, setMfaData] = useState<{ secret: string; qrUrl: string; codes?: string[] } | null>(null);
  const [newRestriction, setNewRestriction] = useState({
    type: "allowed_ip",
    value: "",
    description: ""
  });

  useEffect(() => {
    if (token) {
      loadSecuritySettings();
    }
  }, [token]);

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadSecuritySettings = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/security-settings`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.password_policy) setPasswordPolicy(data.password_policy);
        if (data.mfa_settings) setMfaSettings(data.mfa_settings);
        if (data.login_security) setLoginSecurity(data.login_security);
        if (data.api_security) setApiSecurity(data.api_security);
        if (data.encryption_settings) setEncryptionSettings(data.encryption_settings);
        if (data.security_settings) setSecuritySettings(data.security_settings);
        if (data.security_health) setSecurityHealth(data.security_health);
        if (data.ip_restrictions) setIpRestrictions(data.ip_restrictions);
        if (data.sessions) setSessions(data.sessions);
        if (data.audit_logs) setAuditLogs(data.audit_logs);
        if (data.history) setHistory(data.history);
      } else {
        triggerToast("Failed to fetch enterprise security postures.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with security backend gateway.", "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSaveChanges = async () => {
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/security-settings`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          password_policy: passwordPolicy,
          mfa_settings: mfaSettings,
          login_security: loginSecurity,
          api_security: apiSecurity,
          encryption_settings: encryptionSettings,
          security_settings: securitySettings
        })
      });

      if (res.ok) {
        triggerToast("Enterprise security settings updated immediately.", "success");
        loadSecuritySettings();
      } else {
        const err = await res.json();
        triggerToast(err.detail || "Failed to submit configurations.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error updating security configurations.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleRestoreDefaults = async () => {
    if (!window.confirm("Are you sure you want to revert all firewall, passwords, and security controls back to factory baseline variables?")) return;
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/restore-defaults`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Platform security controls successfully reset to baseline.", "success");
        loadSecuritySettings();
      } else {
        triggerToast("Failed to restore default parameters.", "error");
      }
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  const handleRunAudit = async () => {
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/run-audit`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        triggerToast(data.message, "success");
        loadSecuritySettings();
      }
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  const handleExportReport = async () => {
    triggerToast("Compiling security audit report PDF...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/export-report`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        window.open(`${API_BASE}${data.file_url}`, "_blank");
        triggerToast("Audit report PDF successfully generated.", "success");
      } else {
        triggerToast("Failed to build report PDF file.", "error");
      }
    } catch (e) {
      triggerToast("Report compilation failed.", "error");
    }
  };

  const handleGenerateMfaCodes = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/mfa/generate-recovery-codes`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setMfaData(prev => prev ? { ...prev, codes: data.codes } : null);
        triggerToast("Rotated fallback backup authentication codes.", "success");
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleResetMfa = async () => {
    if (!window.confirm("Remove user Multi-Factor secret key and disable verification?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/mfa/reset`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Google Authenticator configurations reset.", "success");
        loadSecuritySettings();
        setShowMfaModal(false);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleViewQrCode = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/mfa/qr-code`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setMfaData(data);
        setShowMfaModal(true);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleTerminateSession = async (sessId: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/sessions/terminate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ session_id: sessId })
      });
      if (res.ok) {
        triggerToast("Target operator device logged out.", "success");
        loadSecuritySettings();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleLogoutAllDevices = async () => {
    if (!window.confirm("Force disconnect all other browser active sessions?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/sessions/terminate-all`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("All remote operational nodes terminated.", "success");
        loadSecuritySettings();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleAddRestriction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRestriction.value) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/ip-whitelist`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(newRestriction)
      });
      if (res.ok) {
        triggerToast("Access restriction rule configured.", "success");
        setNewRestriction({ type: "allowed_ip", value: "", description: "" });
        loadSecuritySettings();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteRestriction = async (id: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-settings/ip-whitelist/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Restriction rule deleted.", "info");
        loadSecuritySettings();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Helper to dynamically calculate weak points
  const getAiRecommendations = () => {
    const list = [];
    if (!mfaSettings.enabled) {
      list.push({
        title: "Enforce Multi-Factor Authentication",
        desc: "Super Admin and Admin operational accounts are currently bypassing 2FA. Enabling Google Authenticator or Email OTP reduces credential spoofing hazards by 99%.",
        severity: "CRITICAL"
      });
    }
    if (passwordPolicy.min_length < 10) {
      list.push({
        title: "Weak Password length rule",
        desc: "Standard policy allows 8 characters passwords. Elevate password complexity rule to 10+ characters to secure dictionary brute force vulnerabilities.",
        severity: "HIGH"
      });
    }
    if (!securitySettings.sql_injection || !securitySettings.xss) {
      list.push({
        title: "Bypassed Web Application Firewall (WAF) Filters",
        desc: "XSS or SQL Injection protection toggle switches are turned off. Platform REST API endpoints are exposed to remote command injection inputs.",
        severity: "CRITICAL"
      });
    }
    if (!encryptionSettings.https_only) {
      list.push({
        title: "HTTPS Only mode inactive",
        desc: "API routing lacks HTTPS enforcement. Telemetry packets could be decrypted via middleman packet sniffer networks.",
        severity: "MEDIUM"
      });
    }
    if (list.length === 0) {
      list.push({
        title: "System Posture Optimal",
        desc: "All WAF protections, encryption rules, passwords complexity, and MFA mechanisms are correctly activated. No critical warnings logged.",
        severity: "SAFE"
      });
    }
    return list;
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center py-24">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
      </div>
    );
  }

  return (
    <div className="space-y-6 select-none font-sans relative">
      {/* Toast popup */}
      {toast && (
        <div className={`fixed top-4 right-4 z-50 p-4 rounded-xl shadow-2xl border flex items-center gap-3 backdrop-blur-md transition-all duration-300 ${
          toast.type === "success" ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400" :
          toast.type === "error" ? "bg-red-500/15 border-red-500/30 text-red-400" :
          "bg-blue-500/15 border-blue-500/30 text-blue-400"
        }`}>
          {toast.type === "success" && <CheckCircle className="w-5 h-5" />}
          {toast.type === "error" && <AlertTriangle className="w-5 h-5 animate-bounce" />}
          {toast.type === "info" && <Globe className="w-5 h-5" />}
          <span className="text-xs font-semibold">{toast.message}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Lock className="w-6 h-6 text-cyan-400" /> Security Settings
          </h1>
          <p className="text-xs text-slate-400">Dashboard / Settings / Security</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={handleSaveChanges}
            disabled={saving}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 disabled:opacity-50 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
          >
            {saving ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
            Save Changes
          </button>
          <button
            onClick={handleRestoreDefaults}
            disabled={saving}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-300 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Restore Defaults
          </button>
          <button
            onClick={handleRunAudit}
            disabled={saving}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-cyan-400 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Play className="w-3.5 h-3.5" />
            Security Audit
          </button>
          <button
            onClick={loadSecuritySettings}
            disabled={saving}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-400 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {/* Grid container layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Column 1 & 2: Primary settings forms */}
        <div className="lg:col-span-2 space-y-6">

          {/* 🔷 2) PASSWORD POLICY */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
              <Key className="w-4 h-4 text-cyan-400" /> Password Policy
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Min Password Length</label>
                <input
                  type="number"
                  value={passwordPolicy.min_length}
                  onChange={(e) => setPasswordPolicy({ ...passwordPolicy, min_length: parseInt(e.target.value) || 8 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono animate-none"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Password Expiry (Days)</label>
                <input
                  type="number"
                  value={passwordPolicy.expiry_days}
                  onChange={(e) => setPasswordPolicy({ ...passwordPolicy, expiry_days: parseInt(e.target.value) || 90 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Password History Count</label>
                <input
                  type="number"
                  value={passwordPolicy.history_count}
                  onChange={(e) => setPasswordPolicy({ ...passwordPolicy, history_count: parseInt(e.target.value) || 5 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="flex flex-col justify-center space-y-3 pt-2">
                {[
                  { label: "Require Uppercase Letters", key: "require_uppercase" },
                  { label: "Require Lowercase Letters", key: "require_lowercase" },
                  { label: "Require Numbers", key: "require_numbers" },
                  { label: "Require Special Characters", key: "require_special" },
                  { label: "Prevent Password Reuse", key: "prevent_reuse" },
                  { label: "Display Strength Meter", key: "strength_meter" }
                ].map(item => (
                  <label key={item.key} className="flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!(passwordPolicy as any)[item.key]}
                      onChange={(e) => setPasswordPolicy({ ...passwordPolicy, [item.key]: e.target.checked ? 1 : 0 })}
                      className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                    />
                    <span className="text-xs text-slate-300 font-medium">{item.label}</span>
                  </label>
                ))}
              </div>
            </div>
          </div>

          {/* 🔷 3) MULTI-FACTOR AUTHENTICATION (MFA) */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
                <Smartphone className="w-4 h-4 text-cyan-400" /> Multi-Factor Authentication (MFA)
              </h3>
              <span className={`px-2 py-0.5 rounded text-[9px] font-bold font-mono ${
                mfaSettings.enabled ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/25" : "bg-red-500/10 text-red-400 border border-red-500/25"
              }`}>
                {mfaSettings.enabled ? "ENFORCED" : "INACTIVE"}
              </span>
            </div>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-3">
                {[
                  { label: "Global Enforce MFA Switch", key: "enabled" },
                  { label: "Require MFA for Super Admin", key: "require_super_admin" },
                  { label: "Require MFA for Admin Team", key: "require_admin" },
                  { label: "Optional MFA for Client Users", key: "optional_users" }
                ].map(item => (
                  <label key={item.key} className="flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!(mfaSettings as any)[item.key]}
                      onChange={(e) => setMfaSettings({ ...mfaSettings, [item.key]: e.target.checked ? 1 : 0 })}
                      className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                    />
                    <span className="text-xs text-slate-300 font-medium">{item.label}</span>
                  </label>
                ))}
              </div>
              <div className="p-4 rounded bg-slate-900 border border-slate-850 space-y-3">
                <p className="text-[10px] font-bold text-slate-400 uppercase">MFA Integration Actions</p>
                <div className="flex flex-col gap-2">
                  <button
                    onClick={handleViewQrCode}
                    className="h-8 px-3 rounded bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors cursor-pointer"
                  >
                    Configure Google Authenticator (TOTP)
                  </button>
                  <button
                    onClick={handleResetMfa}
                    className="h-8 px-3 rounded border border-slate-800 hover:bg-slate-850 text-xs font-semibold text-slate-300 transition-colors cursor-pointer"
                  >
                    Reset MFA Parameters
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* 🔷 4) LOGIN SECURITY */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
              <ShieldAlert className="w-4 h-4 text-cyan-400" /> Login Security
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-400 uppercase">Max Failed Login Attempts</label>
                <input
                  type="number"
                  value={loginSecurity.max_failed_attempts}
                  onChange={(e) => setLoginSecurity({ ...loginSecurity, max_failed_attempts: parseInt(e.target.value) || 5 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-400 uppercase">Account Lock Duration (Seconds)</label>
                <input
                  type="number"
                  value={loginSecurity.lock_duration_sec}
                  onChange={(e) => setLoginSecurity({ ...loginSecurity, lock_duration_sec: parseInt(e.target.value) || 1800 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-400 uppercase">Session Timeout (Seconds)</label>
                <input
                  type="number"
                  value={loginSecurity.session_timeout_sec}
                  onChange={(e) => setLoginSecurity({ ...loginSecurity, session_timeout_sec: parseInt(e.target.value) || 3600 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="md:col-span-3 flex flex-wrap gap-4 items-center justify-between pt-2 border-t border-slate-800/60 mt-2">
                <div className="flex gap-4">
                  <label className="flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!loginSecurity.auto_logout}
                      onChange={(e) => setLoginSecurity({ ...loginSecurity, auto_logout: e.target.checked ? 1 : 0 })}
                      className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                    />
                    <span className="text-xs text-slate-300 font-medium">Enforce Auto Logout</span>
                  </label>
                </div>
                <button
                  onClick={handleLogoutAllDevices}
                  className="h-8 px-4 rounded bg-red-600/10 border border-red-500/20 hover:bg-red-600/20 text-xs font-semibold text-red-400 transition-colors cursor-pointer"
                >
                  Force Logout All Devices
                </button>
              </div>
            </div>
          </div>

          {/* 🔷 5) LOGIN RESTRICTIONS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
              <Globe className="w-4 h-4 text-cyan-400" /> Network & Country Restrictions
            </h3>
            
            <form onSubmit={handleAddRestriction} className="grid grid-cols-1 md:grid-cols-4 gap-3 bg-slate-900/50 p-4 rounded-lg border border-slate-850">
              <div className="space-y-1">
                <label className="text-[9px] font-bold text-slate-500 uppercase">Rule Type</label>
                <select
                  value={newRestriction.type}
                  onChange={(e) => setNewRestriction({ ...newRestriction, type: e.target.value })}
                  className="w-full h-8 px-2 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none"
                >
                  <option value="allowed_ip">Allowed IP</option>
                  <option value="blocked_ip">Blocked IP</option>
                  <option value="allowed_country">Allowed Country (ISO)</option>
                  <option value="blocked_country">Blocked Country (ISO)</option>
                  <option value="office_ip">Office IP Whitelist</option>
                </select>
              </div>
              <div className="space-y-1 md:col-span-2">
                <label className="text-[9px] font-bold text-slate-500 uppercase">IP Address / Country code (e.g. 192.168.1.1, RU)</label>
                <input
                  type="text"
                  placeholder="e.g. 185.220.101.4 or RU"
                  value={newRestriction.value}
                  onChange={(e) => setNewRestriction({ ...newRestriction, value: e.target.value })}
                  className="w-full h-8 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                />
              </div>
              <div className="flex items-end">
                <button
                  type="submit"
                  className="w-full h-8 rounded bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white flex items-center justify-center gap-1 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" /> Add Rule
                </button>
              </div>
            </form>

            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">Restriction Rule</th>
                    <th className="p-3">Target Value</th>
                    <th className="p-3">Date Configured</th>
                    <th className="p-3 text-center">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {ipRestrictions.map(rule => (
                    <tr key={rule.id} className="hover:bg-slate-800/10">
                      <td className="p-3 font-semibold text-slate-300">
                        {rule.type === 'allowed_ip' && <span className="text-emerald-400">🟢 Whitelisted IP</span>}
                        {rule.type === 'blocked_ip' && <span className="text-red-400">🔴 Blacklisted IP</span>}
                        {rule.type === 'allowed_country' && <span className="text-emerald-400">🟢 Allowed Country</span>}
                        {rule.type === 'blocked_country' && <span className="text-red-400">🔴 Blocked Country</span>}
                        {rule.type === 'office_ip' && <span className="text-blue-400">🏢 Office IP Gateway</span>}
                      </td>
                      <td className="p-3 font-mono text-white font-bold">{rule.value}</td>
                      <td className="p-3 font-mono text-[10px]">{new Date(rule.created_at || Date.now()).toLocaleDateString()}</td>
                      <td className="p-3 text-center">
                        <button
                          onClick={() => handleDeleteRestriction(rule.id)}
                          className="p-1 rounded hover:bg-red-500/10 text-red-400 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {ipRestrictions.length === 0 && (
                    <tr>
                      <td colSpan={4} className="p-4 text-center text-slate-650 font-mono">No network access controls configured.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 6) ACTIVE SESSION MANAGEMENT */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
                <Users2 className="w-4 h-4 text-cyan-400" /> Active Operating Sessions
              </h3>
              <span className="text-[10px] font-bold text-cyan-400 font-mono px-2 py-0.5 rounded bg-cyan-400/5 border border-cyan-400/25">
                {sessions.length} ACTIVE NODE{sessions.length !== 1 ? 'S' : ''}
              </span>
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">Operator</th>
                    <th className="p-3">Browser / OS</th>
                    <th className="p-3">IP & Location</th>
                    <th className="p-3">Last Active</th>
                    <th className="p-3 text-center">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {sessions.map(sess => (
                    <tr key={sess.id} className="hover:bg-slate-800/10">
                      <td className="p-3">
                        <div className="font-bold text-slate-200">{sess.user_name || "System Admin"}</div>
                        <div className="text-[10px] text-slate-500 font-mono">{sess.user_email}</div>
                      </td>
                      <td className="p-3 text-slate-300">
                        <div>{sess.browser}</div>
                        <div className="text-[10px] text-slate-500">{sess.operating_system}</div>
                      </td>
                      <td className="p-3 text-slate-300">
                        <div className="font-mono">{sess.ip_address}</div>
                        <div className="text-[10px] text-slate-500 flex items-center gap-1">📍 {sess.location || "India"}</div>
                      </td>
                      <td className="p-3 font-mono text-[10px] text-slate-400">
                        {new Date(sess.last_activity || Date.now()).toLocaleTimeString()}
                      </td>
                      <td className="p-3 text-center">
                        <button
                          onClick={() => handleTerminateSession(sess.session_id)}
                          className="px-2 py-1 rounded bg-red-600/15 border border-red-500/20 text-red-400 text-[10px] font-bold hover:bg-red-600/20 transition-all cursor-pointer"
                        >
                          Revoke
                        </button>
                      </td>
                    </tr>
                  ))}
                  {sessions.length === 0 && (
                    <tr>
                      <td colSpan={5} className="p-4 text-center text-slate-650 font-mono">No active operators monitored.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 7) API SECURITY */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
              <Cpu className="w-4 h-4 text-cyan-400" /> API Gateway Security
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">JWT Expiration Timeout (Seconds)</label>
                <input
                  type="number"
                  value={apiSecurity.jwt_expiration_sec}
                  onChange={(e) => setApiSecurity({ ...apiSecurity, jwt_expiration_sec: parseInt(e.target.value) || 86400 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Refresh Token Timeout (Seconds)</label>
                <input
                  type="number"
                  value={apiSecurity.refresh_token_expiration_sec}
                  onChange={(e) => setApiSecurity({ ...apiSecurity, refresh_token_expiration_sec: parseInt(e.target.value) || 604800 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Global Request Rate Limit (Per Min)</label>
                <input
                  type="number"
                  value={apiSecurity.rate_limit_per_min}
                  onChange={(e) => setApiSecurity({ ...apiSecurity, rate_limit_per_min: parseInt(e.target.value) || 60 })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Allowed Origins (CORS)</label>
                <input
                  type="text"
                  value={apiSecurity.allowed_origins}
                  onChange={(e) => setApiSecurity({ ...apiSecurity, allowed_origins: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="md:col-span-2">
                <label className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={!!apiSecurity.api_encryption}
                    onChange={(e) => setApiSecurity({ ...apiSecurity, api_encryption: e.target.checked ? 1 : 0 })}
                    className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                  />
                  <span className="text-xs text-slate-300 font-medium">Require payload encryption sign nodes</span>
                </label>
              </div>
            </div>
          </div>

          {/* 🔷 8) ENCRYPTION SETTINGS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
              <HardDrive className="w-4 h-4 text-cyan-400" /> Encryption & SSL settings
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-550 uppercase">Encryption Algorithm</label>
                <select
                  value={encryptionSettings.algorithm}
                  onChange={(e) => setEncryptionSettings({ ...encryptionSettings, algorithm: e.target.value })}
                  className="w-full h-9 px-2 rounded bg-slate-955 border border-slate-800 text-xs text-white outline-none"
                >
                  <option value="AES-256-GCM">AES-256-GCM (Recommended)</option>
                  <option value="ChaCha20-Poly1305">ChaCha20-Poly1305</option>
                  <option value="AES-128-CBC">AES-128-CBC</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-550 uppercase">JWT Secret Status</label>
                <div className="h-9 px-3 rounded bg-slate-950 border border-slate-800 flex items-center justify-between text-xs text-emerald-400 font-bold font-mono">
                  <span>ACTIVE / SECURE</span>
                  <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                </div>
              </div>
              <div className="md:col-span-2 grid grid-cols-2 gap-3 pt-2">
                {[
                  { label: "Enforce AES DB Storage encryption", key: "aes_encryption" },
                  { label: "Encrypt MySQL Table Columns", key: "database_encryption" },
                  { label: "Require SSL validation nodes", key: "ssl_enabled" },
                  { label: "Enforce HTTPS only redirect", key: "https_only" }
                ].map(item => (
                  <label key={item.key} className="flex items-center gap-2 cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!(encryptionSettings as any)[item.key]}
                      onChange={(e) => setEncryptionSettings({ ...encryptionSettings, [item.key]: e.target.checked ? 1 : 0 })}
                      className="rounded bg-slate-950 border-slate-800 text-blue-500 focus:ring-0 focus:ring-offset-0"
                    />
                    <span className="text-xs text-slate-300 font-medium">{item.label}</span>
                  </label>
                ))}
              </div>
            </div>
          </div>

        </div>

        {/* Column 3: Stats, Audit Logs, History logs */}
        <div className="space-y-6">

          {/* 🔷 11) SECURITY HEALTH OVERVIEW */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">🛡️ Security Posture</h3>
            
            <div className="flex flex-col items-center justify-center py-4 relative">
              <div className="text-4xl font-extrabold text-white font-mono tracking-tighter">
                {securityHealth.score}%
              </div>
              <div className="text-[10px] text-slate-400 uppercase tracking-wider font-bold mt-1">Overall Health Score</div>
              
              {/* Progress bar */}
              <div className="w-full bg-slate-850 h-2 rounded-full overflow-hidden mt-4 relative border border-slate-800">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${
                    securityHealth.score >= 85 ? "bg-emerald-500 shadow-[0_0_10px_#10b981]" :
                    securityHealth.score >= 70 ? "bg-amber-500 shadow-[0_0_10px_#f59e0b]" :
                    "bg-red-500 shadow-[0_0_10px_#ef4444]"
                  }`}
                  style={{ width: `${securityHealth.score}%` }}
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs pt-2 border-t border-slate-800/80">
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">MFA Adoption</span>
                <span className="text-sm font-extrabold text-slate-200 font-mono">{securityHealth.mfa_adoption}%</span>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Blocked Threats</span>
                <span className="text-sm font-extrabold text-red-400 font-mono">{securityHealth.blocked_attempts}</span>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Protected Admins</span>
                <span className="text-sm font-extrabold text-emerald-400 font-mono">{securityHealth.protected_accounts}</span>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <span className="text-[9px] text-slate-500 uppercase block font-bold">Active Threats</span>
                <span className="text-sm font-extrabold text-amber-500 font-mono">{securityHealth.active_threats}</span>
              </div>
            </div>
          </div>

          {/* 🔷 12) AI SECURITY RECOMMENDATIONS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-cyan-950/15 border-cyan-500/10 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400 animate-pulse" /> AI Security Advisory
            </h3>

            <div className="space-y-3 max-h-80 overflow-y-auto scrollbar-thin pr-1">
              {getAiRecommendations().map((rec, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-slate-900/60 border border-slate-850 space-y-1 text-xs">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-slate-200">{rec.title}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${
                      rec.severity === 'CRITICAL' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                      rec.severity === 'HIGH' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' :
                      rec.severity === 'MEDIUM' ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20' :
                      'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20'
                    }`}>
                      {rec.severity}
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-400 leading-relaxed font-mono">{rec.desc}</p>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 9) THREAT PROTECTION STATUS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" /> Threat Mitigation WAF
            </h3>
            
            <div className="space-y-3">
              {[
                { label: "Brute Force Protection", key: "brute_force", desc: "Monitors login rate limits thresholds" },
                { label: "SQL Injection Protection", key: "sql_injection", desc: "Sanitizes URL query parameters" },
                { label: "Cross-Site Scripting (XSS)", key: "xss", desc: "Blocks scripts tag injections" },
                { label: "CSRF Tokens Protection", key: "csrf", desc: "Requires request signatures headers" },
                { label: "File Upload Sandboxing", key: "file_upload", desc: "Evaluates upload size & headers" },
                { label: "Bot Mitigation Detection", key: "bot_detection", desc: "Rejects headless browser curls" },
                { label: "DDoS Mitigation Rate limiting", key: "ddos", desc: "Limits socket connections bursts" }
              ].map(item => (
                <div key={item.key} className="flex justify-between items-center p-2 rounded bg-slate-900/40 border border-slate-850">
                  <div>
                    <div className="text-xs font-bold text-slate-350">{item.label}</div>
                    <div className="text-[9px] text-slate-500 font-mono mt-0.5 leading-none">{item.desc}</div>
                  </div>
                  <label className="relative inline-flex items-center cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={!!(securitySettings as any)[item.key]}
                      onChange={(e) => setSecuritySettings({ ...securitySettings, [item.key]: e.target.checked ? 1 : 0 })}
                      className="sr-only peer"
                    />
                    <div className="w-7 h-4 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-slate-400 after:border-slate-300 after:border after:rounded-full after:h-3 after:w-3 after:transition-all peer-checked:bg-blue-600 peer-checked:after:bg-white" />
                  </label>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 13) QUICK ACTIONS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-3">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">⚡ Quick Operations</h3>
            <div className="grid grid-cols-1 gap-2">
              <button
                onClick={handleSaveChanges}
                className="w-full h-8 rounded bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
              >
                Save Security Settings
              </button>
              <button
                onClick={handleRunAudit}
                className="w-full h-8 rounded border border-slate-800 hover:bg-slate-850 text-xs font-semibold text-slate-300 cursor-pointer"
              >
                Run Security Audit
              </button>
              <button
                onClick={handleExportReport}
                className="w-full h-8 rounded border border-slate-850 hover:bg-slate-850 text-xs font-semibold text-cyan-400 cursor-pointer"
              >
                Generate Security Report
              </button>
              <button
                onClick={handleRestoreDefaults}
                className="w-full h-8 rounded border border-red-500/20 bg-red-500/5 hover:bg-red-500/10 text-xs font-semibold text-red-400 cursor-pointer"
              >
                Reset Security Policies
              </button>
            </div>
          </div>

        </div>

      </div>

      {/* 🔷 10) SECURITY AUDIT LOGS */}
      <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
        <div className="flex justify-between items-center">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
            <Activity className="w-4 h-4 text-cyan-400" /> Security Audit logs Trail
          </h3>
          <button
            onClick={handleExportReport}
            className="h-8 px-3 rounded bg-blue-600/10 border border-blue-500/20 hover:bg-blue-600/20 text-xs font-semibold text-blue-400 transition-colors cursor-pointer flex items-center gap-1"
          >
            <Download className="w-3.5 h-3.5" /> Export Audit
          </button>
        </div>

        <div className="overflow-x-auto border border-slate-800 rounded-lg max-h-96">
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold sticky top-0">
              <tr>
                <th className="p-3">Security Event</th>
                <th className="p-3">Operator</th>
                <th className="p-3">Action Description</th>
                <th className="p-3">Severity</th>
                <th className="p-3">Status</th>
                <th className="p-3 font-mono">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850 bg-slate-950/20">
              {auditLogs.map(log => (
                <tr key={log.id} className="hover:bg-slate-850/20">
                  <td className="p-3 font-semibold text-white truncate max-w-[150px]">{log.event_name}</td>
                  <td className="p-3 font-medium text-slate-350">{log.username}</td>
                  <td className="p-3 text-slate-400 max-w-sm truncate">{log.action}</td>
                  <td className="p-3">
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${
                      log.severity === 'critical' || log.severity === 'high' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                      log.severity === 'medium' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' :
                      'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                    }`}>
                      {log.severity?.toUpperCase()}
                    </span>
                  </td>
                  <td className="p-3">
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${
                      log.status === 'success' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' :
                      'bg-red-500/10 text-red-450 border border-red-500/20'
                    }`}>
                      {log.status?.toUpperCase()}
                    </span>
                  </td>
                  <td className="p-3 font-mono text-[10px] text-slate-500">
                    {new Date(log.event_date || Date.now()).toLocaleString()}
                  </td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={6} className="p-4 text-center text-slate-650 font-mono">No security events logs indexed.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 🔷 14) SECURITY CONFIGURATION HISTORY */}
      <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
        <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
          <Calendar className="w-4 h-4 text-cyan-400" /> Security Configuration changes History
        </h3>

        <div className="overflow-x-auto border border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
              <tr>
                <th className="p-3">Changed By</th>
                <th className="p-3">Module</th>
                <th className="p-3">Previous Value</th>
                <th className="p-3">New Value</th>
                <th className="p-3">Status</th>
                <th className="p-3">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850 bg-slate-950/20">
              {history.map(item => (
                <tr key={item.id} className="hover:bg-slate-850/20">
                  <td className="p-3 font-bold text-slate-200">{item.changed_by}</td>
                  <td className="p-3 text-cyan-400 font-mono text-[11px] font-bold">{item.module}</td>
                  <td className="p-3 font-mono text-[10px] text-slate-500 truncate max-w-[150px]" title={item.previous_value}>{item.previous_value}</td>
                  <td className="p-3 font-mono text-[10px] text-slate-250 truncate max-w-[150px]" title={item.new_value}>{item.new_value}</td>
                  <td className="p-3">
                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold font-mono bg-emerald-500/10 text-emerald-450 border border-emerald-500/20">
                      {item.status?.toUpperCase()}
                    </span>
                  </td>
                  <td className="p-3 font-mono text-[10px] text-slate-500">
                    {new Date(item.changed_at).toLocaleString()}
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={6} className="p-4 text-center text-slate-650 font-mono">No configurations modifications logged.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Google Authenticator (MFA) Setup modal */}
      {showMfaModal && mfaData && (
        <div className="fixed inset-0 bg-slate-955/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fade-in">
          <div className="bg-[#0F172A] border border-slate-800 rounded-2xl max-w-sm w-full p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setShowMfaModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <div className="text-center space-y-2">
              <Shield className="w-12 h-12 text-cyan-400 mx-auto" />
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">Configure TOTP Authentication</h4>
              <p className="text-[11px] text-slate-400">Scan this QR code with Google Authenticator or copy the Secret key manually.</p>
            </div>
            
            <div className="bg-white p-2.5 rounded-lg w-48 h-48 mx-auto flex items-center justify-center border border-slate-800/20">
              <img src={mfaData.qrUrl} alt="TOTP QR Code" className="w-full h-full object-contain" />
            </div>

            <div className="space-y-1">
              <label className="text-[9px] font-bold text-slate-500 uppercase">Secret Key</label>
              <div className="h-9 px-3 rounded bg-slate-950 border border-slate-855 flex items-center justify-between text-xs text-slate-200 font-mono">
                <span>{mfaData.secret}</span>
              </div>
            </div>

            {mfaData.codes && (
              <div className="space-y-2 bg-slate-900/60 p-3 rounded-lg border border-slate-850">
                <p className="text-[9px] font-bold text-slate-455 uppercase text-center">Fallback Recovery Codes</p>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 font-mono text-center text-xs text-white">
                  {mfaData.codes.map((code, index) => (
                    <div key={index} className="bg-slate-950 px-2 py-0.5 rounded border border-slate-800">{code}</div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex gap-2">
              <button
                onClick={handleGenerateMfaCodes}
                className="flex-1 h-8 rounded border border-slate-855 hover:bg-slate-850 text-xs font-semibold text-slate-300 cursor-pointer"
              >
                Generate Backup Codes
              </button>
              <button
                onClick={() => setShowMfaModal(false)}
                className="flex-1 h-8 rounded bg-blue-650 hover:bg-blue-650 text-xs font-semibold text-white cursor-pointer"
              >
                I have configured it
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
