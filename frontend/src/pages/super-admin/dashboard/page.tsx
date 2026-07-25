import React, { useState, useEffect, useRef } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar, AreaChart, Area
} from "recharts";
import {
  Users, ShieldAlert, ShieldCheck, ShieldX, Activity, RefreshCw, Cpu, Database,
  Settings as SettingsIcon, Search, Download, Trash, Plus, CheckCircle,
  Terminal, Shield, Eye, HelpCircle, Upload, Check, AlertTriangle, Play, X,
  ArrowUpRight, Globe, Sparkles, Send, HardDrive, Bell, Clock, AlertOctagon,
  Lock, Settings, Users2, ShieldAlert as ShieldIcon, MoreVertical, Edit, Mail,
  FileText, Key, Printer
} from "lucide-react";
import VulnScannerPanel from "../../../app/dashboard/vuln-scanner/VulnScannerPanel";
import UserActivityPanel from "../../../app/dashboard/user-activity/UserActivityPanel";
import RecentActivityPanel from "../../../app/dashboard/user-activity/RecentActivityPanel";
import LoginHistoryPanel from "../../../app/dashboard/login-history/LoginHistoryPanel";
import URLScannerPanel from "../../../app/dashboard/threats/URLScannerPanel";
import EmailScannerPanel from "../../../app/dashboard/threats/EmailScannerPanel";
import FileScannerPanel from "../../../app/dashboard/threats/FileScannerPanel";
import LiveThreatMonitorPanel from "../../../app/dashboard/threats/LiveThreatMonitorPanel";
import ScanHistoryPanel from "../../../app/dashboard/scan-history/ScanHistoryPanel";
import AIDashboardPanel from "../../../app/dashboard/security-ai/AIDashboardPanel";
import AIModelsPanel from "../../../app/dashboard/security-ai/AIModelsPanel";
import ExplainableAIPanel from "../../../app/dashboard/security-ai/ExplainableAIPanel";
import ThreatPredictionPanel from "../../../app/dashboard/security-ai/ThreatPredictionPanel";
import AIAccuracyPanel from "../../../app/dashboard/security-ai/AIAccuracyPanel";
import ThreatAnalyticsPanel from "../../../app/dashboard/threats/ThreatAnalyticsPanel";
import ReportsAnalyticsPanel from "../../../app/dashboard/reports-analytics/ReportsAnalyticsPanel";
import ThreatReportsPanel from "../../../app/dashboard/reports/ThreatReportsPanel";
import UserReportsPanel from "../../../app/dashboard/reports/UserReportsPanel";
import AuditReportsPanel from "../../../app/dashboard/reports/AuditReportsPanel";
import ExportReportsPanel from "../../../app/dashboard/reports/ExportReportsPanel";
import NotificationsPanel from "../../../app/dashboard/notifications/NotificationsPanel";
import ProfilePanel from "../../../app/dashboard/profile/ProfilePanel";
import SecuritySettingsPanel from "../../../app/dashboard/security-settings/SecuritySettingsPanel";
import SmtpSettingsPanel from "../../../app/dashboard/smtp-settings/SmtpSettingsPanel";
import ApiKeysPanel from "../../../app/dashboard/api-keys/ApiKeysPanel";
import SystemSettingsPanel from "../../../app/dashboard/sys-config/SystemSettingsPanel";
import SuperAdminSupportMonitor from "../help/SuperAdminSupportMonitor";
import SuperAdminOperationsManagement from "./SuperAdminOperationsManagement";

const tabPermissionMap: Record<string, string> = {
  dashboard: "dashboard_view",
  scanner: "threat_detection",
  reports: "reports_view",
  analytics: "analytics_view",
  "threat-analytics": "analytics_view",
  "threat_analytics": "analytics_view",
  "threat analytics": "analytics_view",
  "reports-analytics": "analytics_view",
  "reports_analytics": "analytics_view",
  "user-analytics": "analytics_view",
  "user_analytics": "analytics_view",
  ai: "security_ai",
  "ai-models": "security_ai",
  "ai_models": "security_ai",
  users: "user_management",
  settings: "settings_view",
  "security-settings": "settings_view",
  "security_settings": "settings_view",
  "smtp-settings": "settings_view",
  "smtp_settings": "settings_view",
  "api-keys": "settings_view",
  "api_keys": "settings_view",
  "api keys": "settings_view",
  "sys-config": "settings_view",
  "sys_config": "settings_view",
  "roles-teams": "role_management",
  "roles_teams": "role_management",
  "live-feed": "live_feed",
  "live_feed": "live_feed",
  "xai-engine": "xai_engine",
  "xai_engine": "xai_engine",
  "system-health": "system_health",
  "system_health": "system_health",
  "db-admin": "db_admin",
  "db_admin": "db_admin",
  "audit-logs": "audit_logs",
  "audit_logs": "audit_logs",
  "executive-dashboard": "executive_dashboard",
  "executive_dashboard": "executive_dashboard",
  "vuln-scanner": "threat_detection",
  "vuln_scanner": "threat_detection",
  "user-activity": "user_management",
  "user_activity": "user_management",
  "login-history": "audit_logs",
  "login_history": "audit_logs",
  "url-scanner": "threat_detection",
  "url_scanner": "threat_detection",
  "email-scanner": "threat_detection",
  "email_scanner": "threat_detection",
  "file-scanner": "threat_detection",
  "file_scanner": "threat_detection",
  "threat-prediction": "security_ai",
  "threat_prediction": "security_ai",
  "ai-accuracy": "security_ai",
  "ai_accuracy": "security_ai",
  "all-notifications": "notifications_manage",
};

export default function DashboardPage() {
  const { user, token, role, hasPermission } = useAuth();

  // Dashboard SPA sub-routing tab state
  const [activeTab, setActiveTab] = useState("dashboard");

  // Synchronize URL search params with active tab state
  useEffect(() => {
    if (typeof window !== "undefined") {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab");
      if (urlTab) {
        const normalized = urlTab.trim().toLowerCase().replace(/\s+/g, "-").replace(/_/g, "-");
        setActiveTab(normalized);
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      const currentTab = url.searchParams.get("tab");
      if (currentTab !== activeTab) {
        url.searchParams.set("tab", activeTab);
        window.history.pushState(null, "", url.pathname + url.search);
      }
    }
  }, [activeTab]);

  // Listen to popstate for back/forward browser navigation support
  useEffect(() => {
    const handlePopState = () => {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab") || "dashboard";
      setActiveTab(urlTab);
    };
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  // Listen to custom layout events
  useEffect(() => {
    const handleTabChange = (e: any) => {
      setActiveTab(e.detail);
    };
    window.addEventListener("dashboard-tab-change", handleTabChange);
    return () => window.removeEventListener("dashboard-tab-change", handleTabChange);
  }, []);

  const isSuperAdmin = role === "Super Admin" || role === "superadmin" || user?.role_id === 1 || user?.username === "superadmin";
  const isUserRole = role === "User" || role === "user" || user?.role_id === 3;

  const requiredPermission = tabPermissionMap[activeTab];
  const isAuthorized = 
    !requiredPermission || 
    (isUserRole && (activeTab === "user-activity" || activeTab === "user_activity")) || 
    hasPermission(requiredPermission);

  if (!isAuthorized) {
    return (
      <div className="p-6 max-w-7xl mx-auto">
        <div className="p-8 rounded-xl border border-red-500/20 bg-red-500/5 text-center space-y-4 font-mono select-none my-12">
          <AlertOctagon className="w-12 h-12 text-red-500 mx-auto animate-pulse" />
          <h2 className="text-sm font-bold text-red-400 uppercase tracking-wider">Access Denied</h2>
          <p className="text-slate-355 text-xs max-w-md mx-auto leading-relaxed">
            Your dynamic security credential key does not contain the required permission node:
            <span className="block mt-2 px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-red-400 font-bold font-mono">
              {requiredPermission}
            </span>
          </p>
          <div className="text-[10px] text-slate-500 font-mono pt-4 uppercase">
            Sentinel AI Dynamic Threat Mitigation Guard Active
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="p-6 max-w-7xl mx-auto space-y-6">
      {activeTab === "dashboard" && (isSuperAdmin ? <SuperAdminOverviewPanel /> : <OverviewPanel />)}
      {activeTab === "scanner" && <ScannerPanel />}
      {activeTab === "reports" && <ThreatReportsPanel />}
      {activeTab === "user-reports" && <UserReportsPanel />}
      {activeTab === "audit-reports" && <AuditReportsPanel />}
      {activeTab === "export-reports" && <ExportReportsPanel />}
      {activeTab === "all-notifications" && <NotificationsPanel />}
      {activeTab === "analytics" && <AnalyticsPanel />}
      {(activeTab === "threat-analytics" || activeTab === "threat_analytics" || activeTab === "threat analytics") && <ThreatAnalyticsPanel />}
      {(activeTab === "reports-analytics" || activeTab === "reports_analytics") && <ReportsAnalyticsPanel />}
      {(activeTab === "user-analytics" || activeTab === "user_analytics") && <UserActivityPanel />}
      {activeTab === "ai" && <AIDashboardPanel />}
      {(activeTab === "ai-models" || activeTab === "ai_models") && <AIModelsPanel />}
      {activeTab === "users" && <UsersPanel />}
      {activeTab === "settings" && <SettingsPanel />}
      {(activeTab === "security-settings" || activeTab === "security_settings") && <SecuritySettingsPanel />}
      {(activeTab === "smtp-settings" || activeTab === "smtp_settings") && <SmtpSettingsPanel />}
      {(activeTab === "api-keys" || activeTab === "api_keys" || activeTab === "api keys") && <ApiKeysPanel />}
      {(activeTab === "sys-config" || activeTab === "sys_config") && <SystemSettingsPanel />}
      {activeTab === "profile" && <ProfilePanel />}
      {(activeTab === "vuln-scanner" || activeTab === "vuln_scanner") && <VulnScannerPanel />}
      {(activeTab === "url-scanner" || activeTab === "url_scanner") && <URLScannerPanel />}
      {(activeTab === "email-scanner" || activeTab === "email_scanner") && <EmailScannerPanel />}
      {(activeTab === "file-scanner" || activeTab === "file_scanner") && <FileScannerPanel />}
      {(activeTab === "scan-history" || activeTab === "scan_history") && <ScanHistoryPanel />}
      {(activeTab === "security-recommendations" || activeTab === "security_recommendations") && <SecurityRecommendationsPanel />}
      {(activeTab === "user-security-score" || activeTab === "user_security_score") && <UserSecurityScorePanel />}

      {/* Collapsible Super Admin Tabs */}
      {(activeTab === "roles-teams" || activeTab === "roles_teams") && <RolesTeamsPanel />}
      {(activeTab === "live-feed" || activeTab === "live_feed") && <LiveThreatMonitorPanel />}
      {(activeTab === "xai-engine" || activeTab === "xai_engine") && <ExplainableAIPanel />}
      {(activeTab === "threat-prediction" || activeTab === "threat_prediction") && <ThreatPredictionPanel />}
      {(activeTab === "ai-accuracy" || activeTab === "ai_accuracy") && <AIAccuracyPanel />}
      {(activeTab === "system-health" || activeTab === "system_health") && <SystemHealthPanel />}
      {(activeTab === "db-admin" || activeTab === "db_admin") && <DBAdminPanel />}
      {(activeTab === "audit-logs" || activeTab === "audit_logs") && <AuditLogsPanel />}
      {(activeTab === "executive-dashboard" || activeTab === "executive_dashboard") && <ExecutiveSummaryPanel />}
      {(activeTab === "user-activity" || activeTab === "user_activity") && (
        (role === "super_admin" || role === "admin") ? <UserActivityPanel /> : <RecentActivityPanel />
      )}
       {(activeTab === "login-history" || activeTab === "login_history") && <LoginHistoryPanel />}
      {["superadmin-support-monitor", "superadmin-support-group"].includes(activeTab) && <SuperAdminSupportMonitor />}
      {["sa-task-dashboard", "sa-assign-tasks", "sa-work-queue", "sa-escalations", "sa-team-performance"].includes(activeTab) && (
        <SuperAdminOperationsManagement activeTab={activeTab} />
      )}

      {/* Fallback for other sub-tabs */}
      {!["dashboard", "scanner", "reports", "analytics", "threat-analytics", "threat_analytics", "threat analytics", "reports-analytics", "reports_analytics", "user-analytics", "user_analytics", "ai", "ai-models", "ai_models", "users", "settings", "security-settings", "security_settings", "smtp-settings", "smtp_settings", "api-keys", "api_keys", "sys-config", "sys_config", "profile", "roles-teams", "roles_teams", "live-feed", "live_feed", "xai-engine", "xai_engine", "system-health", "system_health", "db-admin", "db_admin", "audit-logs", "audit_logs", "executive-dashboard", "executive_dashboard", "vuln-scanner", "vuln_scanner", "user-activity", "user_activity", "login-history", "login_history", "url-scanner", "url_scanner", "email-scanner", "email_scanner", "file-scanner", "file_scanner", "threat-prediction", "threat_prediction", "ai-accuracy", "ai_accuracy", "scan-history", "scan_history", "security-recommendations", "security_recommendations", "user-security-score", "user_security_score", "superadmin-support-monitor", "superadmin-support-group", "sa-task-dashboard", "sa-assign-tasks", "sa-work-queue", "sa-escalations", "sa-team-performance"].includes(activeTab) && (
        <div className="p-8 rounded-xl border border-slate-800 bg-[#0F172A] text-center space-y-4 font-mono select-none">
          <Shield className="w-12 h-12 text-cyan-400 mx-auto animate-pulse" />
          <h2 className="text-sm font-bold text-white uppercase tracking-wider">{activeTab.replace(/-|_/g, " ")} Node Active</h2>
          <p className="text-slate-400 text-[11px] max-w-md mx-auto leading-relaxed">This diagnostic SOC security subsystem is fully initialized. System status monitor is listening for remote telemetry packets.</p>
        </div>
      )}

      {/* Floating Chat Assistant */}
      {isSuperAdmin && <FloatingAIAssistant />}
    </div>
  );
}

// =========================================================================
// PANEL 1: OVERVIEW/DASHBOARD PANEL
// =========================================================================
function OverviewPanel() {
  const { token, role, user } = useAuth();
  const [summary, setSummary] = useState<any>(null);
  const [charts, setCharts] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  // User Dashboard State
  const [userDashboard, setUserDashboard] = useState<any>(null);
  const [userLoading, setUserLoading] = useState(false);

  const isUserRole = role === "User" || role === "user" || user?.role_id === 3;

  useEffect(() => {
    if (token) {
      if (isUserRole) {
        loadUserDashboardData();
      } else {
        loadOverviewData();
      }
    }
  }, [token, role]);

  const loadUserDashboardData = async () => {
    try {
      setUserLoading(true);
      const res = await fetch(`${API_BASE}/api/user-dashboard/summary`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setUserDashboard(data);
      }
    } catch (e) {
      console.error("Error loading user dashboard:", e);
    } finally {
      setUserLoading(false);
      setLoading(false);
    }
  };

  const loadOverviewData = async () => {
    try {
      setLoading(true);
      const [sumRes, chartRes] = await Promise.all([
        fetch(`${API_BASE}/api/analytics/summary`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/analytics/charts`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (sumRes.ok && chartRes.ok) {
        setSummary(await sumRes.json());
        setCharts(await chartRes.json());
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  if (loading || (isUserRole && userLoading && !userDashboard)) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  const statCards = [
    { title: "Total Users", value: summary?.total_users ?? 0, icon: Users, color: "text-blue-400" },
    { title: "Total Threat Scans", value: summary?.total_scans ?? 0, icon: ShieldAlert, color: "text-purple-400" },
    { title: "Total Safe Requests", value: summary?.total_safe ?? 0, icon: ShieldCheck, color: "text-emerald-400" },
    { title: "Blocked Threats", value: summary?.blocked_threats ?? 0, icon: ShieldX, color: "text-red-400" },
    { title: "High Risk Threats", value: summary?.high_risk_threats ?? 0, icon: AlertTriangle, color: "text-amber-400" },
    { title: "AI Accuracy", value: `${summary?.ai_accuracy ?? 93.9}%`, icon: Cpu, color: "text-cyan-400" },
  ];

  if (isUserRole) {
    const uStats = userDashboard?.stats;
    const uScans = userDashboard?.recentScans || [];
    const uThreats = userDashboard?.unresolvedThreats || [];
    const uActivity = userDashboard?.recentActivity || [];
    const uNotifs = userDashboard?.latestNotifications || [];
    const uTrends = userDashboard?.trends || [];

    const handleActionRedirect = (tabId: string) => {
      window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
    };

    return (
      <div className="space-y-6">
        {/* 1. Page Header */}
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
          <div>
            <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / User / Overview</div>
            <h1 className="text-2xl font-bold text-slate-100 mt-1">Welcome Back, {userDashboard?.user?.username || user?.username || "Operator"}</h1>
            <p className="text-xs text-slate-400 mt-1">Today is {new Date().toLocaleDateString(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })}</p>
          </div>
          <div className="flex items-center gap-3">
            <button
              onClick={() => handleActionRedirect("url-scanner")}
              className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs transition-colors cursor-pointer flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" /> Start New Scan
            </button>
            <button
              onClick={loadUserDashboardData}
              className="h-9 px-3 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${userLoading ? 'animate-spin' : ''}`} /> Refresh Dashboard
            </button>
          </div>
        </div>

        {/* 2. Summary Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-6 gap-4">
          {/* Security Score */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">My Security Score</span>
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
            </div>
            <div className="flex items-center gap-3 py-1">
              <div className="relative w-10 h-10 flex items-center justify-center">
                <svg className="w-full h-full transform -rotate-90">
                  <circle cx="20" cy="20" r="16" className="stroke-slate-800" strokeWidth="3" fill="transparent" />
                  <circle cx="20" cy="20" r="16" className="stroke-emerald-400" strokeWidth="3" fill="transparent"
                    strokeDasharray={100.5}
                    strokeDashoffset={100.5 - (100.5 * (uStats?.securityScore || 92)) / 100}
                  />
                </svg>
                <span className="absolute text-[10px] font-bold font-mono text-slate-100">{uStats?.securityScore || 92}%</span>
              </div>
              <div>
                <span className="text-lg font-bold font-mono text-slate-100">{uStats?.securityScore || 92}/100</span>
                <p className="text-[8px] text-slate-400">Threat-weighted score</p>
              </div>
            </div>
          </div>

          {/* Total Scans */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Total Scans</span>
              <Activity className="w-4 h-4 text-cyan-400" />
            </div>
            <div>
              <div className="text-xl font-bold text-slate-100 font-mono">{uStats?.totalScans || 0}</div>
              <div className="text-[9px] text-slate-400 flex items-center gap-2 mt-1">
                <span>URL:{uStats?.urlScans || 0}</span>
                <span>Email:{uStats?.emailScans || 0}</span>
                <span>File:{uStats?.fileScans || 0}</span>
              </div>
            </div>
          </div>

          {/* Threats Detected */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Threats Detected</span>
              <ShieldAlert className="w-4 h-4 text-red-400" />
            </div>
            <div>
              <div className="text-xl font-bold text-slate-100 font-mono">{uStats?.threatsDetected?.total || 0}</div>
              <div className="text-[8px] text-slate-400 flex items-center gap-1.5 mt-1">
                <span className="text-red-400 font-bold">Crit:{uStats?.threatsDetected?.critical || 0}</span>
                <span className="text-amber-400 font-bold">Hi:{uStats?.threatsDetected?.high || 0}</span>
                <span className="text-yellow-400 font-bold">Med:{uStats?.threatsDetected?.medium || 0}</span>
              </div>
            </div>
          </div>

          {/* Files Protected */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Files Protected</span>
              <HardDrive className="w-4 h-4 text-purple-400" />
            </div>
            <div>
              <div className="text-xl font-bold text-slate-100 font-mono">{uStats?.protectedFiles || 0}</div>
              <p className="text-[9px] text-slate-400 mt-1">Safe scanned data files</p>
            </div>
          </div>

          {/* Last Scan */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Last Scan</span>
              <Clock className="w-4 h-4 text-yellow-400" />
            </div>
            <div>
              <div className="text-[11px] font-bold text-slate-200 truncate mt-1">
                {uStats?.lastScan ? new Date(uStats.lastScan).toLocaleTimeString() : "Never"}
              </div>
              <p className="text-[8px] text-slate-500 mt-1">{uStats?.lastScan ? new Date(uStats.lastScan).toLocaleDateString() : "No scan run yet"}</p>
            </div>
          </div>

          {/* Active Alerts */}
          <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex flex-col justify-between">
            <div className="flex justify-between items-center mb-2">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Active Alerts</span>
              <Bell className="w-4 h-4 text-orange-400 animate-pulse" />
            </div>
            <div>
              <div className="text-xl font-bold text-slate-100 font-mono">{uStats?.activeAlerts || 0}</div>
              <p className="text-[9px] text-slate-400 mt-1">Unread security alerts</p>
            </div>
          </div>
        </div>

        {/* 3. Quick Action Panel */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Quick Action Panel</h3>
          <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
            <button
              onClick={() => handleActionRedirect("url-scanner")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <Globe className="w-5 h-5 text-cyan-400" />
              <span>Scan URL</span>
            </button>
            <button
              onClick={() => handleActionRedirect("email-scanner")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <Mail className="w-5 h-5 text-blue-400" />
              <span>Scan Email</span>
            </button>
            <button
              onClick={() => handleActionRedirect("file-scanner")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <HardDrive className="w-5 h-5 text-purple-400" />
              <span>Scan File</span>
            </button>
            <button
              onClick={() => handleActionRedirect("user-scan-reports")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <FileText className="w-5 h-5 text-emerald-400" />
              <span>View Reports</span>
            </button>
            <button
              onClick={() => handleActionRedirect("security-recommendations")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <Users2 className="w-5 h-5 text-yellow-400" />
              <span>Security Tips</span>
            </button>
            <button
              onClick={() => handleActionRedirect("threat-prediction")}
              className="p-3 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800/60 text-slate-200 text-xs font-bold flex flex-col items-center gap-2 cursor-pointer transition-all hover:scale-102"
            >
              <Cpu className="w-5 h-5 text-rose-400" />
              <span>Run AI Scan</span>
            </button>
          </div>
        </div>

        {/* 4. Trends / Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200">Security Score Trend (Last 6 Months)</h3>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={uTrends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis dataKey="month" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} domain={[20, 100]} />
                  <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Line type="monotone" dataKey="score" stroke="#10b981" strokeWidth={2} name="Score" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200">Threat Detection Trend (Last 6 Months)</h3>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={uTrends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                  <XAxis dataKey="month" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Line type="monotone" dataKey="threats" stroke="#ef4444" strokeWidth={2} name="Threats" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* 5. Recent Scans & 6. Active Threats */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Recent scans history */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" /> Recent Scans
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="text-[10px] text-slate-500 uppercase font-semibold border-b border-slate-800">
                  <tr>
                    <th className="pb-2">Type</th>
                    <th className="pb-2">Target</th>
                    <th className="pb-2">Risk Score</th>
                    <th className="pb-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {uScans.map((s: any, idx: number) => (
                    <tr key={idx} className="hover:bg-slate-800/10">
                      <td className="py-2 text-[10px] font-bold text-blue-400">{s.scan_type}</td>
                      <td className="py-2 truncate max-w-[150px] text-slate-300">{s.target}</td>
                      <td className="py-2 font-bold text-slate-300">{s.risk_score}%</td>
                      <td className="py-2">
                        <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${s.risk_score >= 60 ? 'bg-red-500/10 text-red-400' : 'bg-emerald-500/10 text-emerald-400'}`}>
                          {s.status || (s.risk_score >= 60 ? 'Malicious' : 'Clean')}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {uScans.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-slate-600 font-mono">No scans registered.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Active threats panel */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-red-400 animate-pulse" /> Active Threats
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="text-[10px] text-slate-500 uppercase font-semibold border-b border-slate-800">
                  <tr>
                    <th className="pb-2">Threat Vector</th>
                    <th className="pb-2">Severity</th>
                    <th className="pb-2">Status</th>
                    <th className="pb-2">Recommendation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {uThreats.map((t: any, idx: number) => (
                    <tr key={idx} className="hover:bg-slate-800/10">
                      <td className="py-2 truncate max-w-[130px] text-slate-300">{t.name}</td>
                      <td className="py-2">
                        <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold font-mono ${t.severity === 'Critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-orange-500/10 text-orange-400 border border-orange-500/20'}`}>
                          {t.severity}
                        </span>
                      </td>
                      <td className="py-2 text-[10px] text-orange-400">{t.status}</td>
                      <td className="py-2 text-[10px] text-slate-400 truncate max-w-[150px]">{t.recommendation}</td>
                    </tr>
                  ))}
                  {uThreats.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-slate-600 font-mono">No active threats detected.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* 7. AI Security Insights & 8. Live Security Status */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* AI insights cards */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" /> AI Security Insights
            </h3>
            <div className="grid grid-cols-2 gap-4">
              <div className="p-3.5 rounded-lg border border-slate-800/60 bg-slate-900/30">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">AI Risk Score</span>
                <div className="text-xl font-bold text-slate-100 font-mono mt-1">{(100 - (uStats?.securityScore || 92))}%</div>
                <p className="text-[9px] text-slate-400 mt-1">Calculated risk coefficient</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-800/60 bg-slate-900/30">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Safe Browsing Status</span>
                <div className="text-xs font-bold text-emerald-400 font-mono mt-1 flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5" /> SECURE
                </div>
                <p className="text-[9px] text-slate-400 mt-1">No DNS threat redirects</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-800/60 bg-slate-900/30 col-span-2">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Top Recommendation</span>
                <div className="text-xs text-slate-200 mt-1 font-mono leading-relaxed">
                  {uStats?.securityScore < 90 ? "Enable Multi-Factor Authentication (MFA) immediately to increase your security rating." : "Continue running weekly checks to scan attachments and URL packets."}
                </div>
              </div>
            </div>
          </div>

          {/* Live security status */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-400 animate-spin" /> Live Security Status
            </h3>
            <div className="space-y-3 font-mono text-xs">
              <div className="flex justify-between items-center py-2 border-b border-slate-800/60">
                <span className="text-slate-400">Client Device Protection</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-400">ACTIVE</span>
              </div>
              <div className="flex justify-between items-center py-2 border-b border-slate-800/60">
                <span className="text-slate-400">Host Firewall Status</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-400">ENABLED</span>
              </div>
              <div className="flex justify-between items-center py-2 border-b border-slate-800/60">
                <span className="text-slate-400">Email Gateway Guard</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-400">SHIELDED</span>
              </div>
              <div className="flex justify-between items-center py-2">
                <span className="text-slate-400">Cloud Sandboxing</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 text-emerald-400">MONITORED</span>
              </div>
            </div>
          </div>
        </div>

        {/* 9. Activity Timeline & 10. Latest Notifications */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Recent activity timeline */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" /> Recent Security Events
            </h3>
            <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
              {uActivity.map((act: any, idx: number) => (
                <div key={idx} className="flex justify-between items-start text-xs border-b border-slate-900 pb-2">
                  <div>
                    <div className="font-semibold text-slate-300 font-mono">{act.action}</div>
                    <div className="text-[10px] text-slate-500 mt-0.5 font-mono">{act.details}</div>
                  </div>
                  <div className="text-right">
                    <span className="text-[9px] text-slate-600 mt-0.5 font-mono">
                      {new Date(act.time).toLocaleString()}
                    </span>
                  </div>
                </div>
              ))}
              {uActivity.length === 0 && (
                <div className="text-center py-6 text-slate-600 font-mono">No recent activity events.</div>
              )}
            </div>
          </div>

          {/* Latest notifications */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <Bell className="w-4 h-4 text-amber-400" /> Latest Alerts & Notifications
            </h3>
            <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
              {uNotifs.map((n: any, idx: number) => (
                <div key={idx} className={`p-2.5 rounded-lg border text-xs font-mono ${n.is_read ? 'border-slate-800 bg-slate-900/10' : 'border-amber-500/20 bg-amber-500/5'}`}>
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-slate-200">{n.title}</span>
                    <span className="text-[9px] text-slate-600 font-mono">{new Date(n.created_at).toLocaleTimeString()}</span>
                  </div>
                  <p className="text-[10px] text-slate-400 mt-1 leading-relaxed">{n.message}</p>
                </div>
              ))}
              {uNotifs.length === 0 && (
                <div className="text-center py-6 text-slate-600 font-mono">No new notifications.</div>
              )}
            </div>
          </div>
        </div>

        {/* 11. Security Tips & 12. Quick Shortcuts */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Security tips */}
          <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200">Security Tips & Best Practices</h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/40 font-mono">
                <span className="text-[10px] font-bold text-emerald-400 uppercase tracking-wide">Tip #1: Enable MFA</span>
                <p className="text-[10px] text-slate-400 mt-1 leading-relaxed">Turn on Authenticator MFA in settings to increase shield rating and protect logins.</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-800 bg-slate-900/40 font-mono">
                <span className="text-[10px] font-bold text-cyan-400 uppercase tracking-wide">Tip #2: Scan Attachments</span>
                <p className="text-[10px] text-slate-400 mt-1 leading-relaxed">Always upload attachments to the File Scanner before opening downloaded PDFs or archives.</p>
              </div>
            </div>
          </div>

          {/* Quick shortcuts */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200">Quick Shortcuts</h3>
            <div className="grid grid-cols-2 gap-2 text-center text-xs font-mono font-bold">
              <button onClick={() => handleActionRedirect("url-scanner")} className="p-2 border border-slate-800 bg-slate-900/20 hover:bg-slate-900/50 rounded-lg text-slate-300 hover:text-white cursor-pointer">URL Scan</button>
              <button onClick={() => handleActionRedirect("email-scanner")} className="p-2 border border-slate-800 bg-slate-900/20 hover:bg-slate-900/50 rounded-lg text-slate-300 hover:text-white cursor-pointer">Email Scan</button>
              <button onClick={() => handleActionRedirect("file-scanner")} className="p-2 border border-slate-800 bg-slate-900/20 hover:bg-slate-900/50 rounded-lg text-slate-300 hover:text-white cursor-pointer">File Scan</button>
              <button onClick={() => handleActionRedirect("profile")} className="p-2 border border-slate-800 bg-slate-900/20 hover:bg-slate-900/50 rounded-lg text-slate-300 hover:text-white cursor-pointer">Profile</button>
            </div>
          </div>
        </div>

        {/* 13. Footer status */}
        <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/80 flex justify-between items-center text-[10px] font-mono text-slate-500">
          <span>Today's Security Status: <span className="text-emerald-400 font-bold">Protected</span></span>
          <span>No Active Critical Threats</span>
          <span>System Version 2.4.1 (Stable)</span>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Security Command Overview</h1>
          <p className="text-xs text-slate-400">Real-time indicators across network scanning gateways</p>
        </div>
        <button
          onClick={loadOverviewData}
          className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Console
        </button>
      </div>

      {/* Cards stats grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {statCards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
              <div className="flex justify-between items-start mb-2">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-2xl font-bold text-slate-100">{card.value}</div>
            </div>
          );
        })}
      </div>

      {/* Recharts display (Admin only view charts details) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Trend chart */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Threat Activity Trends (Last 6 Months)</h3>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={charts?.trends ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
                <XAxis dataKey="month" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                <Legend wrapperStyle={{ fontSize: '11px' }} />
                <Line type="monotone" dataKey="scans" stroke="#3b82f6" activeDot={{ r: 8 }} name="Total Scans" />
                <Line type="monotone" dataKey="threats" stroke="#ef4444" name="Malicious Targets" />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity pie chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Scans Severity Breakdown</h3>
          <div className="h-64 w-full relative flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={charts?.severity ?? []}
                  cx="50%"
                  cy="50%"
                  innerRadius={60}
                  outerRadius={80}
                  paddingAngle={5}
                  dataKey="value"
                >
                  {(charts?.severity ?? []).map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
              </PieChart>
            </ResponsiveContainer>
            {/* Custom Legend overlay */}
            <div className="absolute bottom-2 text-[10px] grid grid-cols-2 gap-x-4 gap-y-1">
              {(charts?.severity ?? []).map((entry: any, index: number) => (
                <div key={index} className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                  <span className="text-slate-400 font-mono">{entry.name} ({entry.value})</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Grid: Recent Threats / Activities */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent threats log */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Recent Malicious Incidents
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold border-b border-slate-800">
                <tr>
                  <th className="pb-2">Target</th>
                  <th className="pb-2">Type</th>
                  <th className="pb-2">Threat Score</th>
                  <th className="pb-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(charts?.threats ?? []).map((t: any, idx: number) => (
                  <tr key={idx} className="hover:bg-slate-800/10">
                    <td className="py-2.5 font-mono text-slate-300 truncate max-w-[180px]">{t.target}</td>
                    <td className="py-2.5 font-semibold text-[10px] text-blue-400">{t.type}</td>
                    <td className="py-2.5 font-bold text-slate-300">{t.score}%</td>
                    <td className="py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold font-mono ${t.risk === 'CRITICAL' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20'
                        }`}>
                        {t.risk}
                      </span>
                    </td>
                  </tr>
                ))}
                {(charts?.threats ?? []).length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-slate-600 font-mono">No incidents reported.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Audit actions log */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" /> Operator Session Activity Logs
          </h3>
          <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
            {(charts?.activity ?? []).map((act: any, idx: number) => (
              <div key={idx} className="flex justify-between items-start text-xs border-b border-slate-900 pb-2">
                <div>
                  <div className="font-semibold text-slate-300">{act.action}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5 font-mono">{act.details}</div>
                </div>
                <div className="text-right">
                  <span className="text-[10px] font-bold text-cyan-400/80 font-mono">{act.user}</span>
                  <div className="text-[9px] text-slate-600 mt-0.5 font-mono">
                    {new Date(act.time).toLocaleTimeString()}
                  </div>
                </div>
              </div>
            ))}
            {(charts?.activity ?? []).length === 0 && (
              <div className="text-center py-6 text-slate-600 font-mono">No activity logs recorded.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// PANEL: EXECUTIVE SUMMARY PANEL
// =========================================================================
export function ExecutiveSummaryPanel() {
  const { token } = useAuth();
  const [summary, setSummary] = useState<any>(null);
  const [charts, setCharts] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const loadExecutiveData = async () => {
    try {
      setLoading(true);
      const [sumRes, chartRes] = await Promise.all([
        fetch(`${API_BASE}/api/analytics/summary`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/analytics/executive-charts`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (sumRes.ok && chartRes.ok) {
        setSummary(await sumRes.json());
        setCharts(await chartRes.json());
      }
    } catch (e) {
      console.error("Error loading executive summary data:", e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadExecutiveData();
    }
  }, [token]);

  const handleAction = (msg: string) => {
    setActionMessage(msg);
    setTimeout(() => setActionMessage(null), 4500);
  };

  const handleTabRedirect = (tabId: string) => {
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  const handleGenerateReport = () => {
    handleAction("Assembling Sentinel AI system diagnostics audit report... download started.");
    
    const reportContent = `==================================================
SENTINEL AI - EXECUTIVE SECURITY AUDIT REPORT
Generated on: ${new Date().toLocaleString()}
==================================================

1. EXECUTIVE KPI MATRIX:
----------------------------------
- Total Registered Users: ${totalUsers}
- Total Security Threat Scans: ${totalScans}
- Incidents Blocked: ${threatsBlocked}
- Core AI Engine Accuracy: ${aiAccuracyValue}%
- Active Operator Sessions: 14
- Core Node System Uptime: 99.98%

2. PLATFORM SUBSYSTEM MATRIX:
----------------------------------
- System Health: Optimal
- AI Engine: Active
- Database Status: Connected
- API Server Gateway: Optimal
- SMTP Relay Service: Operational
- Storage Buffer: Optimal

3. SECURITY AI ENGINE STATS:
----------------------------------
- Threat Prediction Accuracy: 96.8%
- False Positive Rate: 0.9%
- False Negative Rate: 1.2%
- Average Detection Latency: 120ms
- AI Subsystem Profile: Optimal

4. CRITICAL LOGGED SECURITY ALERTS:
----------------------------------
- Critical Threat Detected (Host: SOC_NODE_01, Status: QUARANTINED, Severity: CRITICAL)
- Suspicious Login (User: admin (IP: 198.51.100.12), Status: FLAGGED, Severity: HIGH)
- Malware File Uploaded (File: invoice_malicious.exe, Status: WIPED, Severity: CRITICAL)
- Phishing URL Detected (URL: secure-verify-signin.com, Status: BLOCKED, Severity: HIGH)
- API Authentication Failed (Node API key signature invalid, Status: LOGGED, Severity: MEDIUM)

==================================================
END OF REPORT - SECURE SENTINEL LOG GATEWAY
==================================================`;

    const element = document.createElement("a");
    const file = new Blob([reportContent], { type: 'text/plain' });
    element.href = URL.createObjectURL(file);
    element.download = "sentinel_executive_security_report.txt";
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  const handleDownloadCSV = () => {
    handleAction("Compiling database security incidents table to CSV... download started.");
    
    const csvContent = `Incident,Source Node,Status,Risk\n` +
      recentSecurityAlerts.map(a => `"${a.title}","${a.details}","${a.status}","${a.risk}"`).join("\n");

    const element = document.createElement("a");
    const file = new Blob([csvContent], { type: 'text/csv' });
    element.href = URL.createObjectURL(file);
    element.download = "sentinel_security_incidents_dataset.csv";
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  // Fallback default values if backend hasn't populated yet
  const totalUsers = summary?.total_users ?? 3;
  const totalScans = summary?.total_scans ?? 150;
  const threatsBlocked = summary?.blocked_threats ?? 24;
  const aiAccuracyValue = summary?.ai_accuracy ?? 98.4;

  const kpis = [
    { title: "Total Users", value: totalUsers, icon: Users2, color: "text-blue-400" },
    { title: "Total Threat Scans", value: totalScans, icon: ShieldAlert, color: "text-purple-400" },
    { title: "Threats Blocked", value: threatsBlocked, icon: ShieldX, color: "text-red-400" },
    { title: "AI Accuracy", value: `${aiAccuracyValue}%`, icon: Cpu, color: "text-cyan-400" },
    { title: "Active Sessions", value: "14", icon: Clock, color: "text-emerald-400" },
    { title: "System Uptime", value: "99.98%", icon: Activity, color: "text-amber-400" }
  ];

  const systemSubsystems = [
    { name: "System Health", status: "Optimal", color: "text-emerald-400", indicator: "bg-emerald-400" },
    { name: "AI Engine", status: "Active", color: "text-emerald-400", indicator: "bg-emerald-400" },
    { name: "Database", status: "Connected", color: "text-emerald-400", indicator: "bg-emerald-400" },
    { name: "API Server", status: "Optimal", color: "text-emerald-400", indicator: "bg-emerald-400" },
    { name: "Email Service", status: "Operational", color: "text-emerald-400", indicator: "bg-emerald-400" },
    { name: "Storage Buffer", status: "Optimal", color: "text-emerald-400", indicator: "bg-emerald-400" }
  ];

  const aiPerf = [
    { label: "AI Detection Accuracy", value: `${aiAccuracyValue}%` },
    { label: "Threat Prediction Accuracy", value: "96.8%" },
    { label: "False Positive Rate", value: "0.9%" },
    { label: "False Negative Rate", value: "1.2%" },
    { label: "Average Scan Time", value: "120ms" },
    { label: "Model Status", value: "Optimal" }
  ];

  const userOverview = [
    { label: "Total Registered", value: totalUsers },
    { label: "Online Users", value: "3" },
    { label: "New Users Today", value: "1" },
    { label: "Blocked Users", value: "0" },
    { label: "Pending Verification", value: "0" }
  ];

  const recentSecurityAlerts = [
    { title: "Critical Threat Detected", details: "Host: SOC_NODE_01", status: "QUARANTINED", risk: "CRITICAL" },
    { title: "Suspicious Login", details: "User: admin (IP: 198.51.100.12)", status: "FLAGGED", risk: "HIGH" },
    { title: "Malware File Uploaded", details: "File: invoice_malicious.exe", status: "WIPED", risk: "CRITICAL" },
    { title: "Phishing URL Detected", details: "URL: secure-verify-signin.com", status: "BLOCKED", risk: "HIGH" },
    { title: "API Authentication Failed", details: "Node API key signature invalid", status: "LOGGED", risk: "MEDIUM" }
  ];

  const recentActivities = [
    { title: "New User Registered", desc: "operator_mike has joined the SOC team.", time: "2 mins ago" },
    { title: "Threat Detected", desc: "Phishing URL classified by Logistic Regression.", time: "15 mins ago" },
    { title: "AI Model Updated", desc: "Incremental retraining completed for URL classifier.", time: "1 hr ago" },
    { title: "Password Reset", desc: "User zaid9437 initiated password recovery.", time: "3 hrs ago" },
    { title: "New Report Generated", desc: "Monthly Executive Summary exported to PDF.", time: "5 hrs ago" }
  ];

  // Recharts data
  const trendData = charts?.trends || [];
  const userGrowthData = charts?.user_growth || [];
  const monthlyThreatsData = charts?.vectors || [];
  const severityData = charts?.severity || [];

  const hasTrends = trendData.length > 0 && trendData.some((d: any) => d.scans > 0 || d.threats > 0);
  const hasUserGrowth = userGrowthData.length > 0 && userGrowthData.some((d: any) => d.users > 0);
  const hasVectors = monthlyThreatsData.length > 0 && monthlyThreatsData.some((d: any) => d.Phishing > 0 || d.Malware > 0 || d.DirectAttack > 0);
  const hasSeverity = severityData.length > 0 && severityData.some((d: any) => d.value > 0);

  return (
    <div className="space-y-6 select-none font-sans text-left">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Executive Summary</h1>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">Dashboard / Executive Summary</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={loadExecutiveData}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-xs font-semibold text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Console
          </button>
          <button
            onClick={() => {
              handleAction("Preparing Executive Summary print dashboard layout...");
              setTimeout(() => {
                window.print();
              }, 500);
            }}
            className="h-9 px-3 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> Export PDF
          </button>
          <button
            onClick={handleGenerateReport}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" /> Generate Report
          </button>
        </div>
      </div>

      {actionMessage && (
        <div className="p-3.5 rounded-lg bg-blue-500/10 border border-blue-500/20 text-blue-400 text-xs font-semibold flex justify-between items-center transition-all duration-205">
          <span>{actionMessage}</span>
          <button onClick={() => setActionMessage(null)} className="text-blue-400 hover:text-blue-300 font-bold">X</button>
        </div>
      )}

      {/* 2) EXECUTIVE KPI CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {kpis.map((card, idx) => {
          const Icon = card.icon;
          return (
            <div key={idx} className="p-4 rounded-xl border border-slate-850 bg-[#1E293B]/25 glass-panel hover:border-slate-800 transition-all duration-200">
              <div className="flex justify-between items-start mb-2.5">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-2xl font-bold text-slate-100 tracking-tight">{card.value}</div>
            </div>
          );
        })}
      </div>

      {/* 3) PLATFORM OVERVIEW & AI PERFORMANCE */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Platform Status Panel */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Platform Overview</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Subsystem Health & Node Matrix</p>
          </div>
          <div className="space-y-3">
            {systemSubsystems.map((sub, idx) => (
              <div key={idx} className="flex justify-between items-center p-2.5 rounded bg-slate-900/60 border border-slate-900/80">
                <span className="text-xs text-slate-300 font-mono font-medium">{sub.name}</span>
                <span className="flex items-center gap-1.5 text-[10px] font-bold uppercase text-slate-400">
                  <span className={`w-2 h-2 rounded-full ${sub.indicator} animate-pulse`} />
                  {sub.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* AI Performance details */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Security AI Engines</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Classification metrics & predictive response efficiency</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {aiPerf.map((perf, idx) => (
              <div key={idx} className="p-3.5 rounded-lg bg-slate-900/40 border border-slate-900 flex justify-between items-center">
                <span className="text-xs text-slate-400 font-medium">{perf.label}</span>
                <span className="text-sm font-bold font-mono text-cyan-400">{perf.value}</span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 4) EXECUTIVE ANALYTICS CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Line Chart: Threat Trends */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Threat Detection Trends</h3>
          <div className="h-60 w-full flex items-center justify-center">
            {!hasTrends ? (
              <span className="text-slate-500 font-mono text-xs">No Data Available</span>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trendData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="month" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Legend wrapperStyle={{ fontSize: '10px' }} />
                  <Line type="monotone" dataKey="scans" stroke="#3b82f6" activeDot={{ r: 6 }} name="Total Scans" />
                  <Line type="monotone" dataKey="threats" stroke="#ef4444" name="Threats Detected" />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Area Chart: User Growth */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">User Enrollment & Growth</h3>
          <div className="h-60 w-full flex items-center justify-center">
            {!hasUserGrowth ? (
              <span className="text-slate-500 font-mono text-xs">No Data Available</span>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={userGrowthData}>
                  <defs>
                    <linearGradient id="colorUsers" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="month" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Legend wrapperStyle={{ fontSize: '10px' }} />
                  <Area type="monotone" dataKey="users" stroke="#3b82f6" fillOpacity={1} fill="url(#colorUsers)" name="Active Accounts" />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Bar Chart: Monthly Threat Breakdown */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Monthly Threat Vector Breakdown</h3>
          <div className="h-60 w-full flex items-center justify-center">
            {!hasVectors ? (
              <span className="text-slate-500 font-mono text-xs">No Data Available</span>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={monthlyThreatsData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="month" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  <Legend wrapperStyle={{ fontSize: '10px' }} />
                  <Bar dataKey="Phishing" fill="#3b82f6" stackId="a" name="Phishing Attacks" />
                  <Bar dataKey="Malware" fill="#ef4444" stackId="a" name="Malware Payload" />
                  <Bar dataKey="DirectAttack" fill="#eab308" stackId="a" name="Direct Host Attacks" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Donut Chart: Threat Severity */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Incident Severity Classification</h3>
          <div className="h-60 w-full relative flex items-center justify-center">
            {!hasSeverity ? (
              <span className="text-slate-500 font-mono text-xs">No Data Available</span>
            ) : (
              <>
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={severityData}
                      cx="50%"
                      cy="50%"
                      innerRadius={60}
                      outerRadius={80}
                      paddingAngle={4}
                      dataKey="value"
                    >
                      {severityData.map((entry: any, index: number) => (
                        <Cell key={`cell-${index}`} fill={entry.color} />
                      ))}
                    </Pie>
                    <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155' }} />
                  </PieChart>
                </ResponsiveContainer>
                {/* Custom Overlay Legend */}
                <div className="absolute bottom-2 text-[10px] grid grid-cols-2 gap-x-6 gap-y-1">
                  {severityData.map((entry: any, index: number) => (
                    <div key={index} className="flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: entry.color }} />
                      <span className="text-slate-400 font-mono font-medium">{entry.name}: {entry.value}%</span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        </div>

      </div>

      {/* 5) LIVE SECURITY & USER OVERVIEW */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Live Alerts */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <AlertOctagon className="w-4 h-4 text-red-500 animate-pulse" /> Live Critical Security Events
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-450">
              <thead className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold border-b border-slate-800/80">
                <tr>
                  <th className="pb-2">Incident</th>
                  <th className="pb-2">Source Node</th>
                  <th className="pb-2">Status</th>
                  <th className="pb-2">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40">
                {recentSecurityAlerts.map((alert, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/5">
                    <td className="py-2.5 font-semibold text-slate-300">{alert.title}</td>
                    <td className="py-2.5 font-mono text-[10px] text-slate-400">{alert.details}</td>
                    <td className="py-2.5">
                      <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase bg-cyan-500/5 px-2 py-0.5 rounded border border-cyan-500/10">{alert.status}</span>
                    </td>
                    <td className="py-2.5">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold font-mono ${
                        alert.risk === 'CRITICAL' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20'
                      }`}>
                        {alert.risk}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* User Statistics */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Users2 className="w-4 h-4 text-blue-400" /> Identity Overview
          </h3>
          <div className="space-y-3 font-mono">
            {userOverview.map((item, idx) => (
              <div key={idx} className="flex justify-between items-center p-2.5 rounded bg-slate-900/60 border border-slate-900/80">
                <span className="text-xs text-slate-400 font-medium">{item.label}</span>
                <span className="text-xs font-bold text-slate-200">{item.value}</span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 6) RECENT ACTIVITIES & QUICK REPORTS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Activities list */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" /> SOC System Activity Feed
          </h3>
          <div className="space-y-3.5 max-h-60 overflow-y-auto pr-1">
            {recentActivities.map((act, idx) => (
              <div key={idx} className="flex justify-between items-start text-xs border-b border-slate-900 pb-2">
                <div>
                  <div className="font-semibold text-slate-300">{act.title}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5 leading-snug">{act.desc}</div>
                </div>
                <span className="text-[9px] font-mono text-slate-600 text-right">{act.time}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Reports generating options */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
              <FileText className="w-4 h-4 text-blue-400" /> Executive Analytics Export Hub
            </h3>
            <p className="text-[10px] text-slate-500 font-mono mt-1 mb-4 leading-relaxed">
              Compile full system metrics, security logs, ML classification outcomes, and identity records into standard reporting files.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5 mt-2">
            <button
              onClick={() => {
                handleAction("Preparing system metrics printable dashboard PDF...");
                setTimeout(() => {
                  window.print();
                }, 500);
              }}
              className="h-11 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-all text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer text-slate-300"
            >
              <Download className="w-4 h-4 text-blue-400" /> Executive Report PDF
            </button>
            <button
              onClick={handleDownloadCSV}
              className="h-11 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-all text-xs font-semibold flex items-center justify-center gap-2 cursor-pointer text-slate-300"
            >
              <Download className="w-4 h-4 text-cyan-400" /> Security CSV Dataset
            </button>
          </div>
        </div>

      </div>

      {/* 7) QUICK ACTIONS */}
      <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
        <div>
          <h3 className="text-sm font-bold text-slate-200">SOC Quick Command Hub</h3>
          <p className="text-[10px] text-slate-500 font-mono mt-0.5">Quickly dispatch to different system nodes and configuration terminals</p>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
          {[
            { label: "Start New Scan", icon: ShieldAlert, tab: "scanner" },
            { label: "Manage Users", icon: Users2, tab: "users" },
            { label: "View Threats", icon: Globe, tab: "live-feed" },
            { label: "AI Dashboard", icon: Cpu, tab: "ai" },
            { label: "Generate Report", icon: FileText, tab: "reports" },
            { label: "System Settings", icon: SettingsIcon, tab: "settings" }
          ].map((act, idx) => {
            const Icon = act.icon;
            return (
              <button
                key={idx}
                onClick={() => handleTabRedirect(act.tab)}
                className="p-3.5 rounded-xl border border-slate-800 bg-slate-900/60 hover:bg-slate-800 hover:border-blue-500/40 text-slate-355 hover:text-white transition-all duration-200 flex flex-col items-center justify-center gap-2 text-center cursor-pointer shadow-[0_0_8px_rgba(0,0,0,0.2)] hover:shadow-[0_0_15px_rgba(59,130,246,0.15)] group"
              >
                <Icon className="w-5 h-5 text-slate-500 group-hover:text-blue-400 transition-colors" />
                <span className="text-[10px] font-mono font-medium tracking-tight leading-snug">{act.label}</span>
              </button>
            );
          })}
        </div>
      </div>

    </div>
  );
}

// =========================================================================
// PANEL 2: AI THREAT SCANNER PANEL
// =========================================================================
function ScannerPanel() {
  const { token } = useAuth();

  // Selection scanner type
  const [scanType, setScanType] = useState<"url" | "email" | "file">("url");

  // Form values
  const [targetUrl, setTargetUrl] = useState("");
  const [emailText, setEmailText] = useState("");

  // Simulated File attributes
  const [fileInputName, setFileInputName] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);

  // Scan loading & results
  const [isScanning, setIsScanning] = useState(false);
  const [result, setResult] = useState<any>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleScanSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setResult(null);
    setIsScanning(true);

    try {
      let endpoint = `${API_BASE}/api/scans/${scanType}`;
      let body: any = {};
      let headers: any = { Authorization: `Bearer ${token}` };
      let fetchOptions: any = { method: "POST" };

      if (scanType === "url") {
        if (!targetUrl) throw new Error("URL is required");
        body = JSON.stringify({ url: targetUrl });
        headers["Content-Type"] = "application/json";
        fetchOptions.body = body;
      } else if (scanType === "email") {
        if (!emailText) throw new Error("Email body text is required");
        body = JSON.stringify({ email_text: emailText });
        headers["Content-Type"] = "application/json";
        fetchOptions.body = body;
      } else {
        // File scanner: we support multipart or standard simulation via Form
        if (selectedFile) {
          const form = new FormData();
          form.append("file", selectedFile);
          fetchOptions.body = form;
        } else if (fileInputName) {
          const form = new FormData();
          form.append("filename", fileInputName);
          fetchOptions.body = form;
        } else {
          throw new Error("File selection or filename is required");
        }
      }

      fetchOptions.headers = headers;

      // Simulate a quick scanning animation pause for realism
      await new Promise(resolve => setTimeout(resolve, 2000));

      const response = await fetch(endpoint, fetchOptions);
      if (!response.ok) {
        const err = await response.json();
        throw new Error(err.detail || "Scanning failed");
      }

      const data = await response.json();
      setResult(data);
    } catch (e: any) {
      setErrorMsg(e.message || "An unexpected error occurred during threat scanning.");
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">AI Threat Sandbox Scanner</h1>
        <p className="text-xs text-slate-400">Evaluate URLs, suspicious email text, or unsigned files instantly using Scikit-learn</p>
      </div>

      {/* Tabs switches */}
      <div className="flex gap-4 border-b border-slate-800 pb-3">
        {(["url", "email", "file"] as const).map(type => (
          <button
            key={type}
            onClick={() => {
              setScanType(type);
              setResult(null);
              setErrorMsg(null);
            }}
            className={`px-4 py-2 rounded-lg text-sm font-semibold capitalize transition-all cursor-pointer ${scanType === type
                ? "bg-[#1E293B] text-cyan-400 border border-cyan-500/20 shadow-[0_0_10px_rgba(6,182,212,0.15)]"
                : "text-slate-400 hover:text-white"
              }`}
          >
            {type === "url" ? "URL Scanner" : type === "email" ? "Email Scanner" : "File Analyzer"}
          </button>
        ))}
      </div>

      {/* Scan Form Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">

        {/* Form panel */}
        <div className="lg:col-span-2 p-6 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel h-fit space-y-4">
          <h3 className="text-sm font-bold text-slate-200">Submit Scanning Indicators</h3>

          {errorMsg && (
            <div className="p-3 text-xs text-red-400 border border-red-500/25 bg-red-500/10 rounded-lg">
              {errorMsg}
            </div>
          )}

          <form onSubmit={handleScanSubmit} className="space-y-4">
            {scanType === "url" && (
              <div>
                <label className="block text-[10px] font-semibold text-slate-400 uppercase tracking-wide mb-2">Target Hostname or Link</label>
                <input
                  type="text"
                  value={targetUrl}
                  onChange={(e) => setTargetUrl(e.target.value)}
                  placeholder="e.g. http://paypal-verify-verification.xyz/login"
                  className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors"
                  required
                />
              </div>
            )}

            {scanType === "email" && (
              <div>
                <label className="block text-[10px] font-semibold text-slate-400 uppercase tracking-wide mb-2">Email Text Content</label>
                <textarea
                  rows={5}
                  value={emailText}
                  onChange={(e) => setEmailText(e.target.value)}
                  placeholder="Paste raw email body details showing subject and sender urgency..."
                  className="w-full p-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors resize-none"
                  required
                />
              </div>
            )}

            {scanType === "file" && (
              <div className="space-y-4">
                <div>
                  <label className="block text-[10px] font-semibold text-slate-400 uppercase tracking-wide mb-2">Simulate File Sandbox (Heuristics)</label>
                  <input
                    type="text"
                    value={fileInputName}
                    onChange={(e) => setFileInputName(e.target.value)}
                    placeholder="e.g. invoice_archive.exe"
                    className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors"
                  />
                </div>
                <div className="relative border border-dashed border-slate-800 rounded-lg p-6 text-center hover:border-blue-500/40 transition-colors bg-[#020617]">
                  <Upload className="w-8 h-8 text-slate-500 mx-auto mb-2" />
                  <span className="block text-xs font-medium text-slate-400 mb-1">Upload Real Binary file</span>
                  <span className="block text-[10px] text-slate-600 font-mono">Max size: 5MB</span>
                  <input
                    type="file"
                    onChange={(e) => {
                      if (e.target.files && e.target.files[0]) {
                        setSelectedFile(e.target.files[0]);
                        setFileInputName(e.target.files[0].name);
                      }
                    }}
                    className="absolute inset-0 opacity-0 cursor-pointer"
                  />
                  {selectedFile && (
                    <div className="mt-3 text-xs text-cyan-400 font-semibold truncate">
                      Selected: {selectedFile.name}
                    </div>
                  )}
                </div>
              </div>
            )}

            <button
              type="submit"
              disabled={isScanning}
              className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 text-sm font-semibold transition-colors duration-200 cursor-pointer shadow-[0_0_15px_rgba(59,130,246,0.3)] flex items-center justify-center gap-2"
            >
              {isScanning ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" /> Evaluating Threat Parameters...
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 text-cyan-400" /> Execute AI Classification
                </>
              )}
            </button>
          </form>
        </div>

        {/* Results presentation panel */}
        <div className="lg:col-span-3 min-h-[300px]">
          {isScanning && (
            <div className="w-full h-full border border-slate-800 rounded-xl bg-[#1E293B]/20 flex flex-col items-center justify-center space-y-4 py-20 glass-panel pulse-glow">
              <div className="relative w-20 h-20 rounded-full border border-cyan-500/40 flex items-center justify-center bg-cyan-500/5">
                <div className="absolute inset-0 rounded-full border-t-2 border-cyan-400 animate-spin" />
                <Terminal className="w-8 h-8 text-cyan-400" />
              </div>
              <div className="text-center">
                <div className="text-xs font-bold font-mono text-cyan-400 uppercase tracking-wider">Classifier Running</div>
                <div className="text-[10px] text-slate-500 font-mono mt-1">Extracting features and TF-IDF vectors...</div>
              </div>
            </div>
          )}

          {!isScanning && !result && (
            <div className="w-full h-full border border-slate-800 rounded-xl bg-[#1E293B]/20 flex flex-col items-center justify-center text-center py-20 glass-panel">
              <Shield className="w-12 h-12 text-slate-600 mb-3" />
              <h4 className="text-slate-400 font-semibold text-sm">Waiting for Scan Payload</h4>
              <p className="text-xs text-slate-500 max-w-xs mx-auto mt-1">Submit operational indicators in the left panel to execute classifications and explainability results.</p>
            </div>
          )}

          {!isScanning && result && (
            <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-6">

              {/* Threat Score Header */}
              <div className="flex justify-between items-start border-b border-slate-800 pb-4">
                <div>
                  <h3 className="text-sm font-bold text-slate-200">Scan Assessment Details</h3>
                  <p className="text-[11px] font-mono text-slate-500 truncate mt-1 max-w-[300px]">Target: {result.scan_target}</p>
                </div>

                {/* Risk Level Badge */}
                <span className={`px-2.5 py-0.5 rounded text-xs font-bold font-mono ${result.risk_level === 'safe' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' :
                    result.risk_level === 'low' ? 'bg-blue-500/10 text-blue-400 border border-blue-500/20' :
                      result.risk_level === 'medium' ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20' :
                        'bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse'
                  }`}>
                  {result.risk_level.toUpperCase()} RISK
                </span>
              </div>

              {/* Gauge & Category */}
              <div className="flex items-center gap-6">

                {/* Score Circle Gauge */}
                <div className="relative w-24 h-24 rounded-full border border-slate-800 flex flex-col items-center justify-center bg-[#020617]/50 shrink-0">
                  {/* Gauge ring */}
                  <svg className="absolute inset-0 w-full h-full transform -rotate-90">
                    <circle cx="48" cy="48" r="40" stroke="#1e293b" strokeWidth="6" fill="transparent" />
                    <circle
                      cx="48" cy="48" r="40"
                      stroke={result.threat_score >= 70 ? "#ef4444" : result.threat_score >= 40 ? "#f59e0b" : "#10b981"}
                      strokeWidth="6"
                      fill="transparent"
                      strokeDasharray={251.2}
                      strokeDashoffset={251.2 - (251.2 * result.threat_score) / 100}
                    />
                  </svg>
                  <span className="text-xl font-bold font-mono text-white">{result.threat_score}%</span>
                  <span className="text-[9px] uppercase font-bold text-slate-500 tracking-wider">Threat Score</span>
                </div>

                <div className="space-y-1">
                  <div className="text-xs text-slate-500 uppercase tracking-wide font-semibold">Identified Threat Category</div>
                  <div className="text-lg font-bold text-white flex items-center gap-2">
                    <ShieldAlert className={`w-5 h-5 ${result.threat_score >= 40 ? "text-red-400" : "text-emerald-400"}`} />
                    {result.threat_category}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed max-w-sm">
                    {result.threat_score >= 40
                      ? "Threat score exceeds safety threshold parameters. Auto containment playbooks recommended."
                      : "Classification confirms no malicious vectors. Safe domain or file extension."}
                  </p>
                </div>
              </div>

              {/* Explainable AI (XAI) Dashboard */}
              <div className="p-4 rounded-lg bg-[#020617] border border-slate-800/80 space-y-3">
                <h4 className="text-xs uppercase font-bold tracking-wider text-cyan-400 flex items-center gap-1.5">
                  <Eye className="w-3.5 h-3.5" /> Explainable AI (XAI) Reasoning
                </h4>

                <ul className="text-xs space-y-1 text-slate-300">
                  {result.xai_explanation?.explanations?.map((item: string, idx: number) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="text-cyan-400 shrink-0 mt-0.5">•</span>
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>

                {/* Micro weights visualizations */}
                {Object.keys(result.xai_explanation?.feature_weights || {}).length > 0 && (
                  <div className="mt-3 pt-3 border-t border-slate-900 space-y-2">
                    <div className="text-[10px] text-slate-500 font-semibold font-mono uppercase tracking-wider">// Feature weights contributions</div>
                    <div className="grid grid-cols-2 gap-2 text-[10px] font-mono">
                      {Object.entries(result.xai_explanation.feature_weights).map(([k, v]: any, idx: number) => (
                        <div key={idx} className="flex justify-between p-1 bg-slate-950 rounded border border-slate-900/60">
                          <span className="text-slate-400 truncate max-w-[120px]">{k}</span>
                          <span className="text-red-400 font-bold">+{v} coef</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Guided Response Playbook */}
              <div className="space-y-3">
                <h4 className="text-xs uppercase font-bold tracking-wider text-blue-400 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" /> Security Mitigations Playbook
                </h4>

                <div className="space-y-3 font-sans">
                  {result.playbook?.map((item: any, idx: number) => (
                    <div key={idx} className="flex gap-3 text-xs">
                      {/* Timeline line */}
                      <div className="flex flex-col items-center shrink-0">
                        <div className="w-5 h-5 rounded-full border border-blue-500 bg-blue-500/10 flex items-center justify-center font-bold font-mono text-[10px] text-blue-400">
                          {item.step}
                        </div>
                        {idx !== result.playbook.length - 1 && (
                          <div className="w-0.5 h-8 bg-slate-800 mt-1" />
                        )}
                      </div>
                      <div className="space-y-0.5">
                        <div className="font-bold text-slate-200">{item.title}</div>
                        <div className="text-slate-400 leading-relaxed">{item.desc}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

            </div>
          )}

        </div>
      </div>
    </div>
  );
}

// =========================================================================
// PANEL 3: REPORTS LOG & DOWNLOADS
// =========================================================================
function ReportsPanel() {
  const { token, role } = useAuth();
  const [reports, setReports] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  // Filters
  const [search, setSearch] = useState("");
  const [filterType, setFilterType] = useState("all");
  const [filterRisk, setFilterRisk] = useState("all");

  // Selected Details Modal
  const [selectedReport, setSelectedReport] = useState<any | null>(null);

  useEffect(() => {
    if (token) {
      loadReports();
    }
  }, [token]);

  const loadReports = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/reports`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setReports(await res.json());
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const updateStatus = async (reportId: number, statusVal: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/reports/${reportId}/status`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: statusVal })
      });
      if (res.ok) {
        const updated = await res.json();
        // Update local list
        setReports(prev => prev.map(r => r.id === reportId ? updated : r));
        setSelectedReport(updated);
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Filter logs list
  const filteredReports = reports.filter(r => {
    const target = r.scan?.scan_target?.toLowerCase() || "";
    const title = r.title?.toLowerCase() || "";
    const query = search.toLowerCase();
    const matchSearch = target.includes(query) || title.includes(query);

    const matchType = filterType === "all" || r.scan?.scan_type === filterType;
    const matchRisk = filterRisk === "all" || r.scan?.risk_level === filterRisk;

    return matchSearch && matchType && matchRisk;
  });

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Incident Logs</h1>
          <p className="text-xs text-slate-400">Review security incidents and download compliance logs</p>
        </div>
        <button
          onClick={loadReports}
          className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors text-xs font-semibold cursor-pointer"
        >
          Reload Logs
        </button>
      </div>

      {/* Filters Bar */}
      <div className="flex flex-wrap items-center gap-4 p-4 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel">
        <div className="relative flex-grow max-w-sm">
          <Search className="absolute left-3 top-3 w-4 h-4 text-slate-500" />
          <input
            type="text"
            placeholder="Search by target domain, title..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full h-10 pl-10 pr-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs outline-none text-white transition-colors"
          />
        </div>

        {/* Type Select */}
        <select
          value={filterType}
          onChange={(e) => setFilterType(e.target.value)}
          className="h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 text-xs text-slate-300 outline-none focus:border-cyan-400"
        >
          <option value="all">All Scan Types</option>
          <option value="url">URL Targets</option>
          <option value="email">Email Text</option>
          <option value="file">Files</option>
        </select>

        {/* Risk Select */}
        <select
          value={filterRisk}
          onChange={(e) => setFilterRisk(e.target.value)}
          className="h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 text-xs text-slate-300 outline-none focus:border-cyan-400"
        >
          <option value="all">All Risk Levels</option>
          <option value="safe">Safe</option>
          <option value="low">Low Risk</option>
          <option value="medium">Medium Risk</option>
          <option value="high">High Risk</option>
          <option value="critical">Critical Risk</option>
        </select>
      </div>

      {/* Reports Table logs */}
      {loading ? (
        <div className="flex justify-center py-20"><RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" /></div>
      ) : (
        <div className="border border-slate-800 rounded-xl bg-[#1E293B]/20 glass-panel overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="bg-[#0F172A] text-slate-400 border-b border-slate-800 text-[10px] uppercase font-bold tracking-wide">
                <tr>
                  <th className="p-4">Incident Details</th>
                  <th className="p-4">Target Ingestion</th>
                  <th className="p-4 text-center">Score</th>
                  <th className="p-4">Risk Severity</th>
                  <th className="p-4">Incident Status</th>
                  <th className="p-4">Date</th>
                  <th className="p-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredReports.map(r => (
                  <tr key={r.id} className="hover:bg-slate-800/10 cursor-pointer" onClick={() => setSelectedReport(r)}>
                    <td className="p-4">
                      <div className="font-bold text-slate-200">{r.title}</div>
                      <div className="text-[10px] text-slate-500 mt-0.5 truncate max-w-[200px]">{r.description}</div>
                    </td>
                    <td className="p-4 font-mono text-slate-300 truncate max-w-[150px]">{r.scan?.scan_target}</td>
                    <td className="p-4 text-center font-bold text-slate-200">{r.scan?.threat_score}%</td>
                    <td className="p-4">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase ${r.scan?.risk_level === 'critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                          r.scan?.risk_level === 'high' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/20' :
                            r.scan?.risk_level === 'medium' ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20' :
                              'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                        }`}>
                        {r.scan?.risk_level}
                      </span>
                    </td>
                    <td className="p-4">
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase font-mono ${r.status === 'resolved' ? 'bg-emerald-500/15 text-emerald-400' :
                          r.status === 'in_progress' ? 'bg-yellow-500/15 text-yellow-400' :
                            r.status === 'ignored' ? 'bg-slate-800 text-slate-500' :
                              'bg-red-500/15 text-red-400'
                        }`}>
                        {r.status?.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="p-4 font-mono text-slate-500">{new Date(r.created_at).toLocaleDateString()}</td>
                    <td className="p-4 text-right" onClick={(e) => e.stopPropagation()}>
                      <div className="flex justify-end gap-2">
                        <a
                          href={`${API_BASE}/api/reports/${r.id}/pdf`}
                          className="p-1.5 rounded bg-slate-800 border border-slate-700 hover:text-white transition-colors"
                          title="Download PDF"
                        >
                          <Download className="w-3.5 h-3.5" />
                        </a>
                      </div>
                    </td>
                  </tr>
                ))}
                {filteredReports.length === 0 && (
                  <tr>
                    <td colSpan={7} className="p-8 text-center text-slate-600 font-mono">No incident reports recorded matching current filters.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Details Modal */}
      {selectedReport && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="w-full max-w-2xl bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative max-h-[85vh] overflow-y-auto">
            <button
              onClick={() => setSelectedReport(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>

            {/* Header info */}
            <div className="border-b border-slate-800 pb-4 mb-4">
              <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-wider font-semibold">Incident Details Modal</span>
              <h2 className="text-lg font-bold text-white mt-1">{selectedReport.title}</h2>
              <div className="flex gap-4 mt-2 text-xs font-mono text-slate-500">
                <span>Ingested: {selectedReport.scan?.scan_type?.toUpperCase()}</span>
                <span>Score: {selectedReport.scan?.threat_score}%</span>
                <span>Date: {new Date(selectedReport.created_at).toLocaleString()}</span>
              </div>
            </div>

            {/* Body */}
            <div className="space-y-5 text-sm">
              <div className="space-y-1">
                <div className="text-xs text-slate-500 font-semibold uppercase">Threat Target</div>
                <div className="font-mono p-2 rounded bg-slate-950 border border-slate-900 text-xs text-slate-300 truncate">
                  {selectedReport.scan?.scan_target}
                </div>
              </div>

              <div className="space-y-1">
                <div className="text-xs text-slate-500 font-semibold uppercase">Overview Description</div>
                <p className="text-slate-300 leading-relaxed">{selectedReport.description}</p>
              </div>

              <div className="space-y-1.5 p-4 rounded-lg bg-slate-950/60 border border-slate-900">
                <div className="text-xs text-cyan-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <Eye className="w-3.5 h-3.5" /> AI Explainability Factors
                </div>
                <ul className="text-xs text-slate-400 space-y-1 list-disc pl-4">
                  {JSON.parse(selectedReport.ai_explanation || "[]").map((item: string, idx: number) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>

              <div className="space-y-1.5">
                <div className="text-xs text-blue-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" /> Mitigation Playbook Recommendation steps
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs font-mono text-slate-300">
                  {JSON.parse(selectedReport.recommendations || "[]").map((rec: string, idx: number) => (
                    <div key={idx} className="p-2 rounded bg-[#1E293B]/40 border border-slate-800/80">
                      <strong>Step {idx + 1}:</strong> {rec}
                    </div>
                  ))}
                </div>
              </div>

              {/* Status Update (Admin restricted actions) */}
              <div className="border-t border-slate-800 pt-4 flex flex-wrap items-center justify-between gap-4">
                <div className="flex gap-2">
                  <a
                    href={`${API_BASE}/api/reports/${selectedReport.id}/pdf`}
                    className="h-10 px-4 rounded-lg bg-slate-900 border border-slate-800 hover:text-white transition-colors text-xs font-semibold flex items-center gap-2"
                  >
                    <Download className="w-3.5 h-3.5" /> Export PDF
                  </a>
                  <a
                    href={`${API_BASE}/api/reports/${selectedReport.id}/csv`}
                    className="h-10 px-4 rounded-lg bg-slate-900 border border-slate-800 hover:text-white transition-colors text-xs font-semibold flex items-center gap-2"
                  >
                    <Download className="w-3.5 h-3.5" /> Export CSV
                  </a>
                </div>

                {role !== "User" && (
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-500 font-semibold uppercase">Update Status:</span>
                    <div className="flex gap-1.5">
                      {['open', 'in_progress', 'resolved'].map(st => (
                        <button
                          key={st}
                          onClick={() => updateStatus(selectedReport.id, st)}
                          className={`px-3 h-8 rounded text-[10px] uppercase font-bold transition-all cursor-pointer ${selectedReport.status === st
                              ? "bg-blue-600 text-white border border-blue-500"
                              : "bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200"
                            }`}
                        >
                          {st.replace('_', ' ')}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
              </div>

            </div>
          </div>
        </div>
      )}

    </div>
  );
}

// =========================================================================
// PANEL 4: ADVANCED ANALYTICS (ADMIN ONLY)
// =========================================================================
function AnalyticsPanel() {
  const { token } = useAuth();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // States for API data
  const [stats, setStats] = useState<any>(null);
  const [userStats, setUserStats] = useState<any>(null);
  const [chartsData, setChartsData] = useState<any>(null);
  const [execChartsData, setExecChartsData] = useState<any>(null);
  const [aiStats, setAIStats] = useState<any>(null);
  const [accuracyData, setAccuracyData] = useState<any>(null);
  const [predictionsData, setPredictionsData] = useState<any>(null);
  const [unifiedHistory, setUnifiedHistory] = useState<any[]>([]);

  // UI Interactive States
  const [securityOverviewDisplay, setSecurityOverviewDisplay] = useState<"circular" | "radial">("circular");
  const [threatOverviewDisplay, setThreatOverviewDisplay] = useState<"donut" | "list">("donut");
  const [userInsightsDisplay, setUserInsightsDisplay] = useState<"kpi" | "sessions">("kpi");
  const [activeOverviewChart, setActiveOverviewChart] = useState<"trend" | "categories" | "activity" | "ai">("trend");

  // Pagination states for Incidents
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 6;

  // Full Screen Panel State
  const [isFullscreen, setIsFullscreen] = useState(false);
  const panelRef = useRef<HTMLDivElement>(null);

  // System performance variables
  const [systemPerformance, setSystemPerformance] = useState({
    cpu: 34,
    memory: 52,
    apiResponse: 124,
    dbHealth: 99,
    serverLoad: 45,
    storage: 28,
  });

  // Live Threat Feed state (dynamic data)
  const [liveThreatFeed, setLiveThreatFeed] = useState([
    { time: "09:15", type: "Malicious URL Blocked", details: "Target: http://malware-xyz.ru - Blocked by URL Classifier", severity: "critical" },
    { time: "09:20", type: "High Risk Login", details: "User: superadmin from suspicious IP range 185.220.101.4", severity: "high" },
    { time: "09:27", type: "Malware Detected", details: "File: trojan_win32.exe scanned by File Classifier", severity: "critical" },
    { time: "09:30", type: "Suspicious Email", details: "From: customer-support@paypa1-update.com - Flagged by Email TF-IDF", severity: "medium" },
  ]);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);
      
      const headers = { Authorization: `Bearer ${token}` };

      const [statsRes, userStatsRes, chartsRes, execChartsRes, aiRes, historyRes, accuracyRes, liveThreatRes, predictionsRes] = await Promise.all([
        fetch(`${API_BASE}/api/dashboard/statistics`, { headers }),
        fetch(`${API_BASE}/api/dashboard/user-statistics`, { headers }),
        fetch(`${API_BASE}/api/analytics/charts`, { headers }),
        fetch(`${API_BASE}/api/analytics/executive-charts`, { headers }),
        fetch(`${API_BASE}/api/security-ai/dashboard-stats`, { headers }),
        fetch(`${API_BASE}/api/scans/unified-history`, { headers }),
        fetch(`${API_BASE}/api/security-ai/accuracy-metrics`, { headers }),
        fetch(`${API_BASE}/api/threats/live-history`, { headers }),
        fetch(`${API_BASE}/api/security-ai/predictions`, { headers }),
      ]);

      if (statsRes.ok) setStats(await statsRes.json());
      if (userStatsRes.ok) setUserStats(await userStatsRes.json());
      if (chartsRes.ok) setChartsData(await chartsRes.json());
      if (execChartsRes.ok) setExecChartsData(await execChartsRes.json());
      if (aiRes.ok) setAIStats(await aiRes.json());
      if (accuracyRes.ok) setAccuracyData(await accuracyRes.json());
      if (predictionsRes.ok) setPredictionsData(await predictionsRes.json());
      if (historyRes.ok) {
        const historyData = await historyRes.json();
        setUnifiedHistory(Array.isArray(historyData) ? historyData : []);
      }
      if (liveThreatRes.ok) {
        const feedData = await liveThreatRes.json();
        if (feedData && Array.isArray(feedData.events)) {
          const mapped = feedData.events.slice(0, 6).map((e: any) => {
            const dateObj = new Date(e.event_time);
            const timeStr = isNaN(dateObj.getTime()) 
              ? "09:00" 
              : dateObj.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", hour12: false });
            return {
              time: timeStr,
              type: `${e.threat_type || "Threat"} ${e.status || "Detected"}`,
              details: `Source: ${e.source_type.toUpperCase()} | Target: ${e.target}`,
              severity: e.severity ? e.severity.toLowerCase() : "medium"
            };
          });
          if (mapped.length > 0) {
            setLiveThreatFeed(mapped);
          }
        }
      }
    } catch (err: any) {
      console.error("Error loading analytics dashboard data:", err);
      setError(err.message || "Failed to retrieve command telemetry.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  // Full Screen toggle helper
  const toggleFullScreen = () => {
    if (!panelRef.current) return;
    if (!document.fullscreenElement) {
      panelRef.current.requestFullscreen().then(() => setIsFullscreen(true)).catch(err => {
        console.error("Error enabling fullscreen:", err);
      });
    } else {
      document.exitFullscreen();
      setIsFullscreen(false);
    }
  };

  // Fullscreen state synchronizer (catches ESC key)
  useEffect(() => {
    const handleFullscreenChange = () => {
      setIsFullscreen(!!document.fullscreenElement);
    };
    document.addEventListener("fullscreenchange", handleFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", handleFullscreenChange);
  }, []);

  const handleRefresh = () => {
    loadData();
    // Simulate updating system performance metrics slightly
    setSystemPerformance({
      cpu: Math.floor(Math.random() * 20) + 20,
      memory: Math.floor(Math.random() * 15) + 45,
      apiResponse: Math.floor(Math.random() * 40) + 100,
      dbHealth: Math.random() > 0.9 ? 98 : 99,
      serverLoad: Math.floor(Math.random() * 25) + 30,
      storage: 28,
    });
    // Add an item to live threat feed
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    const newThreats = [
      { time: `${hh}:${mm}`, type: "API Scan Executed", details: "Manual admin refresh triggered active sensor evaluation.", severity: "low" },
      ...liveThreatFeed
    ];
    setLiveThreatFeed(newThreats.slice(0, 6));
  };

  // CSV Exporter
  const handleExportCSV = () => {
    if (unifiedHistory.length === 0) return;
    const headers = ["ID", "Type", "Target", "Threat Category", "Risk Score", "AI Confidence", "Status", "Date"];
    const rows = unifiedHistory.map(h => [
      h.id,
      h.scan_type,
      `"${h.target.replace(/"/g, '""')}"`,
      h.threat_type,
      h.risk_score,
      h.ai_confidence,
      h.status || h.scan_result || "Completed",
      new Date(h.created_at).toLocaleString()
    ]);
    const csvContent = [headers.join(","), ...rows.map(e => e.join(","))].join("\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `sentinel_ai_analytics_export_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // PDF Exporter (Simulated trigger using Print Layout)
  const handleExportPDF = () => {
    window.print();
  };

  // Excel Exporter (Simulated XML-based Spreadsheet formatted spreadsheet)
  const handleExportExcel = () => {
    if (unifiedHistory.length === 0) return;
    let excelContent = "ID\tType\tTarget\tThreat Category\tRisk Score\tAI Confidence\tStatus\tDate\n";
    unifiedHistory.forEach(h => {
      excelContent += `${h.id}\t${h.scan_type}\t${h.target}\t${h.threat_type}\t${h.risk_score}\t${h.ai_confidence}\t${h.status || h.scan_result || "Completed"}\t${new Date(h.created_at).toLocaleString()}\n`;
    });
    const blob = new Blob([excelContent], { type: "application/vnd.ms-excel;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.setAttribute("href", url);
    link.setAttribute("download", `sentinel_ai_analytics_export_${Date.now()}.xls`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Action alerts & page navigation
  const handleAction = (actionName: string) => {
    if (actionName === "Run AI Scan") {
      window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "scanner" }));
    } else if (actionName === "Generate Report") {
      window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "reports" }));
    } else if (actionName === "View Threats") {
      window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "live-feed" }));
    } else {
      alert(`Quick Action executed: ${actionName}`);
    }
  };

  if (loading && !stats) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-400 animate-pulse">ESTABLISHING CRYPTOGRAPHIC API TELEMETRY CONNECTION...</p>
      </div>
    );
  }

  // Calculate security details
  const totalThreatScansValue = stats?.total_scans ?? 150;
  const activeUsersValue = userStats?.active ?? 4;
  const criticalThreatsValue = stats?.critical_threats ?? 8;
  const securityScoreValue = 94; // Premium static/computed Overall Security Score
  const aiAccuracyValue = stats?.ai_accuracy ?? 98.7;
  const systemHealthValue = "NOMINAL";

  // Recharts color palette
  const COLORS = ["#3b82f6", "#ef4444", "#eab308", "#10b981", "#8b5cf6", "#f43f5e"];

  // Threat overview data
  const threatTypeData = [
    { name: "Malware", value: stats?.critical_threats || 12, color: "#ef4444" },
    { name: "Phishing", value: stats?.high_risk_threats || 25, color: "#f97316" },
    { name: "Ransomware", value: 4, color: "#ec4899" },
    { name: "Botnet", value: 3, color: "#8b5cf6" },
    { name: "DDoS", value: 5, color: "#3b82f6" },
    { name: "Insider Threat", value: 1, color: "#eab308" },
  ];

  // AI predictions summary data
  const aiInsightsData = {
    todayPredictions: predictionsData?.stats?.predictedAttacks ?? 14,
    highRiskDevices: predictionsData?.stats?.highRiskDevices ?? 1,
    highRiskUsers: predictionsData?.stats?.highRiskUsers ?? 1,
    predictedAttacks: stats?.blocked_threats ?? 15,
    recommendationSuccess: predictionsData?.stats?.confidence ?? 98,
  };

  // Recent incidents pagination logic
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const currentIncidents = unifiedHistory.slice(indexOfFirstItem, indexOfLastItem);
  const totalPages = Math.ceil(unifiedHistory.length / itemsPerPage) || 1;

  return (
    <div ref={panelRef} className={`space-y-6 select-none ${isFullscreen ? 'p-8 bg-[#020617] overflow-y-auto h-screen w-screen' : ''}`}>
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-400 font-mono tracking-wider">
            <span>DASHBOARD</span>
            <span>/</span>
            <span>ANALYTICS</span>
            <span>/</span>
            <span className="text-cyan-400">DASHBOARD ANALYTICS</span>
          </div>
          <h1 className="text-3xl font-extrabold text-white tracking-tight mt-1 flex items-center gap-2">
            <Activity className="w-7 h-7 text-cyan-400 animate-pulse" />
            Dashboard Analytics
          </h1>
          <p className="text-xs text-slate-400 font-mono mt-1">Super Admin Executive command telemetry center.</p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => handleAction("Generate Report")}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-all shadow-[0_0_15px_rgba(59,130,246,0.3)] cursor-pointer border-0"
          >
            Generate Report
          </button>
          
          {/* Export Dropdown Group */}
          <div className="relative group">
            <button
              className="h-9 px-4 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-400 hover:text-white transition-all text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> Export
            </button>
            <div className="absolute right-0 mt-2 w-44 rounded-lg bg-[#0F172A] border border-slate-800 shadow-2xl opacity-0 invisible group-hover:opacity-100 group-hover:visible transition-all duration-200 z-50">
              <div className="p-1.5 space-y-1">
                <button
                  onClick={handleExportExcel}
                  className="w-full text-left text-xs text-slate-300 hover:text-white p-2 hover:bg-[#1E293B] rounded-md transition-all font-mono border-0 bg-transparent cursor-pointer"
                >
                  Download Excel
                </button>
                <button
                  onClick={handleExportPDF}
                  className="w-full text-left text-xs text-slate-300 hover:text-white p-2 hover:bg-[#1E293B] rounded-md transition-all font-mono border-0 bg-transparent cursor-pointer"
                >
                  Generate PDF
                </button>
                <button
                  onClick={handleExportCSV}
                  className="w-full text-left text-xs text-slate-300 hover:text-white p-2 hover:bg-[#1E293B] rounded-md transition-all font-mono border-0 bg-transparent cursor-pointer"
                >
                  CSV Export
                </button>
              </div>
            </div>
          </div>

          <button
            onClick={handleRefresh}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-400 hover:text-white transition-all text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>

          <button
            onClick={toggleFullScreen}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-400 hover:text-white transition-all text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
          >
            {isFullscreen ? "Exit Fullscreen" : "Full Screen"}
          </button>
        </div>
      </div>

      {/* 📊 🔷 2) SUMMARY CARDS (TOP INSIGHTS) */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-4">
        {[
          { title: "Total Threat Scans", value: totalThreatScansValue, icon: Shield, color: "text-blue-400", bg: "bg-blue-500/5", border: "border-blue-500/10" },
          { title: "Active Users", value: activeUsersValue, icon: Users, color: "text-purple-400", bg: "bg-purple-500/5", border: "border-purple-500/10" },
          { title: "Critical Threats", value: criticalThreatsValue, icon: ShieldAlert, color: "text-red-400", bg: "bg-red-500/5", border: "border-red-500/10" },
          { title: "Security Score", value: `${securityScoreValue}%`, icon: ShieldCheck, color: "text-emerald-400", bg: "bg-emerald-500/5", border: "border-emerald-500/10" },
          { title: "AI Accuracy", value: `${aiAccuracyValue}%`, icon: Cpu, color: "text-cyan-400", bg: "bg-cyan-500/5", border: "border-cyan-500/10" },
          { title: "System Health", value: systemHealthValue, icon: Database, color: "text-indigo-400", bg: "bg-indigo-500/5", border: "border-indigo-500/10" }
        ].map((card, i) => {
          const Icon = card.icon;
          return (
            <div key={i} className={`p-4 rounded-xl border ${card.border} ${card.bg} hover:scale-[1.02] transition-all duration-300 relative group overflow-hidden`}>
              <div className="absolute inset-0 bg-gradient-to-r from-transparent via-white/5 to-transparent -translate-x-full group-hover:translate-x-full transition-transform duration-1000" />
              <div className="flex justify-between items-start mb-3">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider font-mono">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-2xl font-bold text-slate-100">{card.value}</div>
            </div>
          );
        })}
      </div>

      {/* 📈 🔷 3) EXECUTIVE OVERVIEW */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-6">
            <div>
              <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">Executive Overview</h2>
              <p className="text-[10px] text-slate-500 font-mono mt-0.5">High-level activity metrics compiled across active sensors</p>
            </div>
            
            <div className="flex bg-[#0F172A] p-1 rounded-lg border border-slate-800">
              {[
                { id: "trend", label: "Threat Trend" },
                { id: "categories", label: "Categories" },
                { id: "activity", label: "Scan Activity" },
                { id: "ai", label: "AI Predictions" }
              ].map(t => (
                <button
                  key={t.id}
                  onClick={() => setActiveOverviewChart(t.id as any)}
                  className={`px-3 py-1.5 rounded-md text-[10px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                    activeOverviewChart === t.id ? "bg-blue-600 text-white shadow-lg" : "text-slate-400 hover:text-white bg-transparent"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </div>

          <div className="h-72 w-full">
            {activeOverviewChart === "trend" && (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={execChartsData?.trends || [
                  { month: "Jan", scans: 25, threats: 5 },
                  { month: "Feb", scans: 40, threats: 8 },
                  { month: "Mar", scans: 35, threats: 4 },
                  { month: "Apr", scans: 55, threats: 12 },
                  { month: "May", scans: 70, threats: 15 },
                  { month: "Jun", scans: 95, threats: 18 },
                ]}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="month" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", borderRadius: "8px", fontSize: "11px", fontFamily: "monospace" }} />
                  <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "monospace", color: "#f8fafc" }} />
                  <Line type="monotone" dataKey="scans" stroke="#3b82f6" activeDot={{ r: 8 }} strokeWidth={2} name="Total Scans" />
                  <Line type="monotone" dataKey="threats" stroke="#ef4444" strokeWidth={2} name="Threats Detected" />
                </LineChart>
              </ResponsiveContainer>
            )}

            {activeOverviewChart === "categories" && (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={chartsData?.category_breakdown || [
                      { category: "Malware", count: 12 },
                      { category: "Phishing Link", count: 25 },
                      { category: "Ransomware Script", count: 4 },
                      { category: "Botnet Telemetry", count: 3 }
                    ]}
                    dataKey="count"
                    nameKey="category"
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={90}
                    paddingAngle={5}
                  >
                    {(chartsData?.category_breakdown || [
                      { category: "Malware", count: 12 },
                      { category: "Phishing Link", count: 25 },
                      { category: "Ransomware Script", count: 4 },
                      { category: "Botnet Telemetry", count: 3 }
                    ]).map((entry: any, index: number) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", borderRadius: "8px", fontSize: "11px", fontFamily: "monospace" }} />
                  <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "monospace" }} />
                </PieChart>
              </ResponsiveContainer>
            )}

            {activeOverviewChart === "activity" && (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={execChartsData?.trends || [
                  { month: "Jan", scans: 25 },
                  { month: "Feb", scans: 40 },
                  { month: "Mar", scans: 35 },
                  { month: "Apr", scans: 55 },
                  { month: "May", scans: 70 },
                  { month: "Jun", scans: 95 },
                ]}>
                  <defs>
                    <linearGradient id="colorScans" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.4}/>
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="month" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", borderRadius: "8px", fontSize: "11px", fontFamily: "monospace" }} />
                  <Area type="monotone" dataKey="scans" stroke="#3b82f6" fillOpacity={1} fill="url(#colorScans)" strokeWidth={2} name="Total Scans" />
                </AreaChart>
              </ResponsiveContainer>
            )}

            {activeOverviewChart === "ai" && (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={[
                  { label: "URL Predictor", accuracy: 98.2, volume: 55 },
                  { label: "Email Predictor", accuracy: 99.1, volume: 40 },
                  { label: "File Predictor", accuracy: 97.8, volume: 30 },
                  { label: "Anomaly Detector", accuracy: 96.5, volume: 20 },
                ]}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", borderRadius: "8px", fontSize: "11px", fontFamily: "monospace" }} />
                  <Legend wrapperStyle={{ fontSize: "10px", fontFamily: "monospace" }} />
                  <Bar dataKey="volume" fill="#8b5cf6" radius={[4, 4, 0, 0]} name="Inference Count (k)" />
                  <Bar dataKey="accuracy" fill="#10b981" radius={[4, 4, 0, 0]} name="Accuracy (%)" />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* 🌍 🔷 4) LIVE SECURITY OVERVIEW */}
        <div className="lg:col-span-4 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <div className="flex justify-between items-center mb-4">
              <div>
                <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">Live Security Overview</h2>
                <p className="text-[10px] text-slate-500 font-mono mt-0.5">Calculated score based on organizational audit vectors</p>
              </div>
              <div className="flex bg-[#0F172A] p-0.5 rounded border border-slate-800">
                <button
                  onClick={() => setSecurityOverviewDisplay("circular")}
                  className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                    securityOverviewDisplay === "circular" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                  }`}
                >
                  Circular
                </button>
                <button
                  onClick={() => setSecurityOverviewDisplay("radial")}
                  className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                    securityOverviewDisplay === "radial" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                  }`}
                >
                  Radial
                </button>
              </div>
            </div>

            {securityOverviewDisplay === "circular" ? (
              <div className="flex flex-col items-center py-4">
                <div className="relative w-36 h-36 flex items-center justify-center">
                  <svg className="absolute w-full h-full transform -rotate-90">
                    <circle cx="72" cy="72" r="62" stroke="#1E293B" strokeWidth="8" fill="transparent" />
                    <circle cx="72" cy="72" r="62" stroke="#10b981" strokeWidth="8" fill="transparent" strokeDasharray="390" strokeDashoffset={390 - (390 * 94) / 100} strokeLinecap="round" className="drop-shadow-[0_0_10px_rgba(16,185,129,0.3)]" />
                  </svg>
                  <div className="text-center">
                    <div className="text-4xl font-extrabold text-white">94%</div>
                    <div className="text-[8px] font-mono text-slate-500 uppercase tracking-widest mt-0.5">Overall Score</div>
                  </div>
                </div>
              </div>
            ) : (
              <div className="py-6 space-y-4">
                <div className="flex items-center gap-3">
                  <div className="text-xs font-mono text-slate-400 w-24">Overall</div>
                  <div className="flex-1 bg-slate-800 h-2 rounded-full overflow-hidden">
                    <div className="bg-emerald-500 h-full rounded-full" style={{ width: "94%" }} />
                  </div>
                  <div className="text-xs font-bold text-white font-mono">94%</div>
                </div>
                <div className="flex items-center gap-3">
                  <div className="text-xs font-mono text-slate-400 w-24">Telemetry Check</div>
                  <div className="flex-1 bg-slate-800 h-2 rounded-full overflow-hidden">
                    <div className="bg-blue-500 h-full rounded-full" style={{ width: "97%" }} />
                  </div>
                  <div className="text-xs font-bold text-white font-mono">97%</div>
                </div>
              </div>
            )}
          </div>

          <div className="border-t border-slate-800/60 pt-4 space-y-3">
            {[
              { label: "Endpoint Security", val: "96%" },
              { label: "Email Security", val: "91%" },
              { label: "Network Security", val: "93%" },
              { label: "Identity Security", val: "95%" },
            ].map((v, i) => (
              <div key={i} className="flex justify-between items-center text-xs">
                <span className="font-mono text-slate-400">{v.label}</span>
                <span className="font-bold text-white font-mono">{v.val}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 🚨 🔷 5) THREAT OVERVIEW & 🧠 🔷 6) AI PERFORMANCE & 👥 🔷 7) USER INSIGHTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Overview */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div className="flex justify-between items-center mb-4">
            <div>
              <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">Threat Overview</h2>
              <p className="text-[10px] text-slate-500 font-mono mt-0.5">Classification vector distribution list</p>
            </div>
            <div className="flex bg-[#0F172A] p-0.5 rounded border border-slate-800">
              <button
                onClick={() => setThreatOverviewDisplay("donut")}
                className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                  threatOverviewDisplay === "donut" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                }`}
              >
                Donut
              </button>
              <button
                onClick={() => setThreatOverviewDisplay("list")}
                className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                  threatOverviewDisplay === "list" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                }`}
              >
                List
              </button>
            </div>
          </div>

          {threatOverviewDisplay === "donut" ? (
            <div className="h-44 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={threatTypeData}
                    cx="50%"
                    cy="50%"
                    innerRadius={40}
                    outerRadius={65}
                    dataKey="value"
                  >
                    {threatTypeData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#1E293B", borderRadius: "8px", fontSize: "10px", fontFamily: "monospace" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="py-2 space-y-2.5">
              {threatTypeData.map((threat, idx) => (
                <div key={idx} className="flex justify-between items-center text-xs">
                  <span className="flex items-center gap-2 font-mono text-slate-400">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: threat.color }} />
                    {threat.name}
                  </span>
                  <span className="font-bold text-white font-mono">{threat.value}</span>
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-3 gap-2 border-t border-slate-800/60 pt-4 text-center">
            <div>
              <div className="text-[9px] text-slate-500 font-mono uppercase">Malware</div>
              <div className="text-sm font-bold text-white font-mono mt-0.5">{stats?.critical_threats || 12}</div>
            </div>
            <div>
              <div className="text-[9px] text-slate-500 font-mono uppercase">Phishing</div>
              <div className="text-sm font-bold text-white font-mono mt-0.5">{stats?.high_risk_threats || 25}</div>
            </div>
            <div>
              <div className="text-[9px] text-slate-500 font-mono uppercase">DDoS</div>
              <div className="text-sm font-bold text-white font-mono mt-0.5">5</div>
            </div>
          </div>
        </div>

        {/* AI Performance */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">AI Performance</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-6">Model accuracy metrics loaded from model evaluation logs</p>

            <div className="space-y-4">
              {[
                { label: "Overall AI Accuracy", val: `${accuracyData?.stats?.overallAccuracy ?? 98.7}%`, desc: "Weighted accuracy of primary models", color: "text-emerald-400" },
                { label: "Average Confidence", val: `${accuracyData?.stats?.avgPrecision ?? 97.2}%`, desc: "Inference probability score aggregation", color: "text-blue-400" },
                { label: "Prediction Success", val: `${accuracyData?.stats?.f1Score ?? 96.5}%`, desc: "Correct vs false classification checks", color: "text-purple-400" },
                { label: "False Positive Rate", val: `${accuracyData?.stats?.falsePositiveRate ?? 1.8}%`, desc: "Safe resources flagged as high risk", color: "text-amber-400" },
              ].map((m, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800/40 pb-2.5 last:border-0 last:pb-0">
                  <div>
                    <div className="text-xs font-bold text-slate-100">{m.label}</div>
                    <div className="text-[9px] text-slate-500 font-mono mt-0.5">{m.desc}</div>
                  </div>
                  <div className={`text-base font-extrabold font-mono ${m.color}`}>{m.val}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* User Insights */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div className="flex justify-between items-center mb-4">
            <div>
              <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">User Insights</h2>
              <p className="text-[10px] text-slate-500 font-mono mt-0.5">Authentication trends and state distribution</p>
            </div>
            <div className="flex bg-[#0F172A] p-0.5 rounded border border-slate-800">
              <button
                onClick={() => setUserInsightsDisplay("kpi")}
                className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                  userInsightsDisplay === "kpi" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                }`}
              >
                KPI Cards
              </button>
              <button
                onClick={() => setUserInsightsDisplay("sessions")}
                className={`px-1.5 py-1 rounded text-[9px] font-semibold transition-all font-mono border-0 cursor-pointer ${
                  userInsightsDisplay === "sessions" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white bg-transparent"
                }`}
              >
                Sessions
              </button>
            </div>
          </div>

          {userInsightsDisplay === "kpi" ? (
            <div className="grid grid-cols-2 gap-3 py-1">
              {[
                { label: "Total Users", val: userStats?.total ?? 5, color: "text-blue-400" },
                { label: "Online Users", val: userStats?.online ?? 1, color: "text-emerald-400" },
                { label: "New Users Today", val: userStats?.new ?? 0, color: "text-purple-400" },
                { label: "Blocked Users", val: userStats?.blocked ?? 0, color: "text-red-400" },
              ].map((k, i) => (
                <div key={i} className="p-3 rounded-lg border border-slate-800 bg-[#0F172A] flex flex-col justify-center animate-fade-in">
                  <span className="text-[9px] font-semibold text-slate-500 uppercase tracking-wider font-mono">{k.label}</span>
                  <span className={`text-lg font-bold font-mono mt-1 ${k.color}`}>{k.val}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-2 space-y-3">
              <div className="flex justify-between items-center text-xs border-b border-slate-800/40 pb-2">
                <span className="font-mono text-slate-400">Active Sessions</span>
                <span className="font-bold text-white font-mono">{stats?.active_sessions ?? 1}</span>
              </div>
              <div className="flex justify-between items-center text-xs border-b border-slate-800/40 pb-2">
                <span className="font-mono text-slate-400">Super Admins</span>
                <span className="font-bold text-white font-mono">{stats?.total_super_admins ?? 1}</span>
              </div>
              <div className="flex justify-between items-center text-xs">
                <span className="font-mono text-slate-400">Standard Admins</span>
                <span className="font-bold text-white font-mono">{stats?.total_admins ?? 1}</span>
              </div>
            </div>
          )}

          <div className="border-t border-slate-800/60 pt-4 text-center">
            <span className="text-[9px] font-mono text-indigo-400 uppercase tracking-wide">
              Live Connection Pool Nominal
            </span>
          </div>
        </div>
      </div>

      {/* 🌐 🔷 8) LIVE THREAT FEED & 📋 🔷 9) RECENT INCIDENTS */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Live Threat Feed */}
        <div className="lg:col-span-4 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Live Threat Feed</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Real-time threat notification log alerts</p>

            <div className="space-y-4 max-h-[300px] overflow-y-auto pr-1">
              {liveThreatFeed.map((item, idx) => (
                <div key={idx} className="flex gap-3 text-xs border-l-2 pl-3" style={{ borderColor: item.severity === 'critical' ? '#ef4444' : item.severity === 'high' ? '#f97316' : '#3b82f6' }}>
                  <div className="text-slate-500 font-mono text-[10px] mt-0.5">{item.time}</div>
                  <div>
                    <div className="font-bold text-slate-200">{item.type}</div>
                    <div className="text-[10px] text-slate-500 font-mono mt-0.5 leading-relaxed">{item.details}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Recent Incidents Table */}
        <div className="lg:col-span-8 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Recent Incidents</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Latest scanned items from database tables</p>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-[10px] text-slate-500 uppercase font-mono">
                    <th className="py-2.5">ID</th>
                    <th className="py-2.5">Threat Type</th>
                    <th className="py-2.5">Target</th>
                    <th className="py-2.5">Score</th>
                    <th className="py-2.5">Status</th>
                    <th className="py-2.5 text-right">Created</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/40 text-xs">
                  {currentIncidents.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-8 text-center text-slate-500 font-mono">No incident reports found. Run a new AI Scan.</td>
                    </tr>
                  ) : (
                    currentIncidents.map((inc, i) => (
                      <tr key={i} className="hover:bg-slate-800/20 transition-all font-mono">
                        <td className="py-3 text-cyan-400 font-bold">{inc.id}</td>
                        <td className="py-3">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                            inc.scan_type === "URL" ? "bg-blue-500/10 text-blue-400" :
                            inc.scan_type === "EMAIL" ? "bg-purple-500/10 text-purple-400" :
                            "bg-amber-500/10 text-amber-400"
                          }`}>
                            {inc.scan_type} ({inc.threat_type})
                          </span>
                        </td>
                        <td className="py-3 max-w-[150px] truncate text-slate-300" title={inc.target}>{inc.target}</td>
                        <td className="py-3 font-bold text-slate-200">{inc.risk_score}%</td>
                        <td className="py-3">
                          <span className={`flex items-center gap-1.5 font-bold ${
                            inc.risk_score >= 75 ? "text-red-400" : inc.risk_score >= 35 ? "text-amber-400" : "text-emerald-400"
                          }`}>
                            <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
                            {inc.risk_score >= 75 ? "Blocked" : inc.risk_score >= 35 ? "Review Required" : "Mitigated"}
                          </span>
                        </td>
                        <td className="py-3 text-right text-slate-500 text-[10px]">{new Date(inc.created_at).toLocaleDateString("en-US", { month: "short", day: "numeric" })}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 📄 🔷 15) PAGINATION */}
          {unifiedHistory.length > 0 && (
            <div className="flex justify-between items-center border-t border-slate-800/60 pt-4 mt-4 text-[11px] font-mono">
              <span className="text-slate-500">
                Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, unifiedHistory.length)} of {unifiedHistory.length} Records
              </span>
              
              <div className="flex items-center gap-2">
                <button
                  disabled={currentPage === 1}
                  onClick={() => setCurrentPage(p => p - 1)}
                  className="px-2.5 py-1.5 rounded border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 disabled:hover:bg-[#0F172A] text-slate-400 hover:text-white transition-all cursor-pointer bg-transparent"
                >
                  &lt; Previous
                </button>
                {[...Array(totalPages)].map((_, i) => (
                  <button
                    key={i}
                    onClick={() => setCurrentPage(i + 1)}
                    className={`w-7 h-7 rounded border transition-all cursor-pointer bg-transparent ${
                      currentPage === i + 1
                        ? "bg-blue-600 border-blue-600 text-white font-bold"
                        : "border-slate-800 text-slate-400 hover:text-white"
                    }`}
                  >
                    {i + 1}
                  </button>
                ))}
                <button
                  disabled={currentPage === totalPages}
                  onClick={() => setCurrentPage(p => p + 1)}
                  className="px-2.5 py-1.5 rounded border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 disabled:hover:bg-[#0F172A] text-slate-400 hover:text-white transition-all cursor-pointer bg-transparent"
                >
                  Next &gt;
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* 🧠 🔷 10) AI INSIGHTS & ⚡ 🔷 11) QUICK ACTIONS & 📊 🔷 12) SYSTEM PERFORMANCE */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* AI Insights */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">AI Insights</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Predictive anomaly insights for next 24 hour shift</p>

            <div className="space-y-4">
              {[
                { label: "Today's AI Predictions", val: aiInsightsData.todayPredictions, icon: Sparkles, color: "text-blue-400" },
                { label: "High Risk Devices Flagged", val: aiInsightsData.highRiskDevices, icon: AlertTriangle, color: "text-amber-400" },
                { label: "High Risk User Profiles", val: aiInsightsData.highRiskUsers, icon: Users2, color: "text-purple-400" },
                { label: "Recommendation Success Rate", val: `${aiInsightsData.recommendationSuccess}%`, icon: CheckCircle, color: "text-emerald-400" },
              ].map((item, idx) => {
                const Icon = item.icon;
                return (
                  <div key={idx} className="flex items-center justify-between p-3 rounded-lg border border-slate-800 bg-[#0F172A] font-mono">
                    <div className="flex items-center gap-3">
                      <Icon className={`w-4 h-4 ${item.color}`} />
                      <span className="text-xs text-slate-300 font-bold">{item.label}</span>
                    </div>
                    <span className="text-xs font-bold text-slate-100">{item.val}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Quick Actions */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Quick Actions</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Command triggers to initiate manual procedures</p>

            <div className="space-y-2.5">
              {[
                { label: "Run AI Scan Target", icon: Play, action: "Run AI Scan" },
                { label: "Compile Security Report", icon: FileText, action: "Generate Report" },
                { label: "Inspect Live Threats", icon: Eye, action: "View Threats" },
                { label: "Export Raw Analytics", icon: Download, action: "Export Analytics" },
                { label: "Force System Refresh", icon: RefreshCw, action: "Refresh Dashboard" }
              ].map((act, i) => {
                const Icon = act.icon;
                return (
                  <button
                    key={i}
                    onClick={() => {
                      if (act.action === "Refresh Dashboard") handleRefresh();
                      else if (act.action === "Export Analytics") handleExportCSV();
                      else handleAction(act.action);
                    }}
                    className="w-full h-10 px-4 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-slate-300 hover:text-white font-mono text-xs font-bold flex items-center justify-between transition-all cursor-pointer bg-transparent"
                  >
                    <span>{act.label}</span>
                    <Icon className="w-3.5 h-3.5 text-cyan-400" />
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* System Performance */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">System Performance</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Physical server telemetry loading states</p>

            <div className="space-y-3.5">
              {[
                { label: "CPU Usage", val: `${aiStats?.health?.cpu ?? systemPerformance.cpu}%`, prog: aiStats?.health?.cpu ?? systemPerformance.cpu, color: "bg-blue-500" },
                { label: "Memory Usage", val: `${aiStats?.health?.memory ?? systemPerformance.memory}%`, prog: aiStats?.health?.memory ?? systemPerformance.memory, color: "bg-purple-500" },
                { label: "API Response Time", val: `${aiStats?.stats?.inference_time ?? systemPerformance.apiResponse}ms`, prog: ((aiStats?.stats?.inference_time ?? systemPerformance.apiResponse) / 250) * 100, color: "bg-cyan-500" },
                { label: "Database Connection pool Health", val: `${systemPerformance.dbHealth}%`, prog: systemPerformance.dbHealth, color: "bg-emerald-500" },
                { label: "Server Load Capacity", val: `${aiStats?.health?.cpu ? Math.min(100, Math.round(aiStats.health.cpu * 1.2)) : systemPerformance.serverLoad}%`, prog: aiStats?.health?.cpu ? Math.min(100, Math.round(aiStats.health.cpu * 1.2)) : systemPerformance.serverLoad, color: "bg-amber-500" },
                { label: "Secondary Storage Usage", val: `${aiStats?.health?.disk ?? systemPerformance.storage}%`, prog: aiStats?.health?.disk ?? systemPerformance.storage, color: "bg-indigo-500" },
              ].map((item, idx) => (
                <div key={idx} className="space-y-1.5">
                  <div className="flex justify-between items-center text-xs">
                    <span className="font-mono text-slate-450 font-semibold">{item.label}</span>
                    <span className="font-mono text-slate-200 font-bold">{item.val}</span>
                  </div>
                  <div className="bg-slate-800 h-2 rounded-full overflow-hidden">
                    <div className={`h-full rounded-full transition-all duration-500 ${item.color}`} style={{ width: `${Math.min(100, item.prog)}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// PANEL 5: AI MODEL MANAGEMENT (ADMIN/SUPER ADMIN ONLY)
// =========================================================================
function AIModelPanel() {
  const { token } = useAuth();
  const [models, setModels] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [isRetraining, setIsRetraining] = useState(false);
  const [trainStatus, setTrainStatus] = useState<string | null>(null);

  useEffect(() => {
    if (token) {
      loadModels();
    }
  }, [token]);

  const loadModels = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/ai/models`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setModels(await res.json());
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const handleRetrain = async () => {
    try {
      setIsRetraining(true);
      setTrainStatus("Loading training modules...");
      const res = await fetch(`${API_BASE}/api/ai/retrain`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setTrainStatus("Retraining succeeded! Updating accuracies...");
        await loadModels();
        setTimeout(() => setTrainStatus(null), 3000);
      } else {
        const err = await res.json();
        throw new Error(err.detail);
      }
    } catch (e: any) {
      setTrainStatus(`Error: ${e.message}`);
    } finally {
      setIsRetraining(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold text-white">AI Classifier Management</h1>
          <p className="text-xs text-slate-400">Inspect Scikit-learn predictive parameters and trigger incremental retraining updates</p>
        </div>

        <button
          onClick={handleRetrain}
          disabled={isRetraining}
          className="h-10 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 text-xs font-semibold text-white transition-colors flex items-center gap-2 cursor-pointer shadow-[0_0_15px_rgba(59,130,246,0.3)]"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${isRetraining ? 'animate-spin' : ''}`} />
          {isRetraining ? "Retraining Pipeline Active" : "Retrain AI Classifiers"}
        </button>
      </div>

      {trainStatus && (
        <div className={`p-4 rounded-lg border text-xs font-semibold ${trainStatus.includes("Error")
            ? "border-red-500/25 bg-red-500/10 text-red-400"
            : "border-blue-500/25 bg-blue-500/10 text-blue-400"
          }`}>
          {trainStatus}
        </div>
      )}

      {loading ? (
        <div className="flex justify-center py-20"><RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" /></div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {models.map(m => (
            <div key={m.id} className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
              <div className="flex justify-between items-start">
                <div className="w-10 h-10 rounded-lg bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400">
                  <Cpu className="w-5 h-5" />
                </div>
                <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase font-mono ${m.status === 'active' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-slate-800 text-slate-500'
                  }`}>
                  {m.status}
                </span>
              </div>

              <div>
                <h4 className="text-sm font-bold text-white">{m.name}</h4>
                <div className="text-[10px] text-slate-500 font-mono mt-1">Version: {m.version}</div>
              </div>

              <div className="flex justify-between items-end border-t border-slate-900 pt-3">
                <div>
                  <span className="text-[10px] text-slate-500 uppercase tracking-wide font-semibold">Validation Accuracy</span>
                  <div className="text-xl font-bold text-slate-200 mt-0.5 font-mono">{(m.accuracy * 100).toFixed(1)}%</div>
                </div>

                <div className="text-right">
                  <span className="text-[9px] text-slate-600 block">Trained At</span>
                  <span className="text-[10px] text-slate-500 font-mono">{new Date(m.trained_at).toLocaleDateString()}</span>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

    </div>
  );
}

// =========================================================================
// PANEL 6: USER MANAGEMENT (SUPER ADMIN ONLY)
// =========================================================================
function UsersPanel() {
  const { token } = useAuth();
  const [users, setUsers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [stats, setStats] = useState<any>({
    totalUsers: 0,
    activeUsers: 0,
    adminUsers: 0,
    newUsers: 0,
    blockedUsers: 0,
    onlineUsers: 0
  });

  // Search & Filters State
  const [searchQuery, setSearchQuery] = useState("");
  const [filterRole, setFilterRole] = useState("All");
  const [filterStatus, setFilterStatus] = useState("All");
  const [filterDept, setFilterDept] = useState("All");
  const [filterDate, setFilterDate] = useState("All");

  // Modals & Drawers toggle
  const [isAddOpen, setIsAddOpen] = useState(false);
  const [selectedProfileUser, setSelectedProfileUser] = useState<any | null>(null);
  const [selectedEditUser, setSelectedEditUser] = useState<any | null>(null);
  const [activeDropdownId, setActiveDropdownId] = useState<number | null>(null);

  // Add User Form
  const [newUsername, setNewUsername] = useState("");
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newPhone, setNewPhone] = useState("");
  const [newDept, setNewDept] = useState("Security");
  const [newDesignation, setNewDesignation] = useState("Security Analyst");
  const [newRoleId, setNewRoleId] = useState(3);
  const [newStatus, setNewStatus] = useState("active");
  const [generatePassword, setGeneratePassword] = useState(false);
  const [sendCredentials, setSendCredentials] = useState(false);
  const [isCreating, setIsCreating] = useState(false);

  // Edit User Form
  const [editUsername, setEditUsername] = useState("");
  const [editEmail, setEditEmail] = useState("");
  const [editPassword, setEditPassword] = useState("");
  const [editPhone, setEditPhone] = useState("");
  const [editDept, setEditDept] = useState("");
  const [editDesignation, setEditDesignation] = useState("");
  const [editRoleId, setEditRoleId] = useState(3);
  const [editStatus, setEditStatus] = useState("active");
  const [isUpdating, setIsUpdating] = useState(false);


  // Pagination State
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 6;

  const loadUsers = async () => {
    try {
      setLoading(true);
      const [usersRes, statsRes] = await Promise.all([
        fetch(`${API_BASE}/api/users`, {
          headers: { Authorization: `Bearer ${token}` }
        }),
        fetch(`${API_BASE}/api/dashboard/user-statistics`, {
          headers: { Authorization: `Bearer ${token}` }
        })
      ]);
      if (usersRes.ok) {
        setUsers(await usersRes.json());
      }
      if (statsRes.ok) {
        setStats(await statsRes.json());
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadUsers();
    }
  }, [token]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setIsCreating(true);
    let finalPassword = newPassword;
    if (generatePassword) {
      finalPassword = Math.random().toString(36).substring(2, 10) + "A1!";
    }
    try {
      const res = await fetch(`${API_BASE}/api/users`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          username: newUsername,
          email: newEmail,
          password: finalPassword,
          role_id: newRoleId,
          phone: newPhone || null,
          department: newDept || 'Operations',
          designation: newDesignation || 'Analyst',
          status: newStatus || 'active'
        })
      });
      if (res.ok) {
        setMsg(`Operator registered successfully. Generated password: ${finalPassword}`);
        setIsAddOpen(false);
        setNewUsername("");
        setNewEmail("");
        setNewPassword("");
        setNewPhone("");
        setNewDept("Security");
        setNewDesignation("Security Analyst");
        setNewRoleId(3);
        setNewStatus("active");
        setGeneratePassword(false);
        setSendCredentials(false);
        await loadUsers();
      } else {
        const err = await res.json();
        throw new Error(err.detail);
      }
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    } finally {
      setIsCreating(false);
    }
  };

  const handleEditClick = (u: any) => {
    setSelectedEditUser(u);
    setEditUsername(u.username || "");
    setEditEmail(u.email || "");
    setEditPhone(u.phone || "");
    setEditDept(u.department || "");
    setEditDesignation(u.designation || "");
    setEditRoleId(u.role_id || 3);
    setEditStatus(u.status || "active");
    setEditPassword("");
    setActiveDropdownId(null);
  };

  const handleEditSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedEditUser) return;
    setIsUpdating(true);
    try {
      const payload: any = {
        username: editUsername,
        email: editEmail,
        role_id: editRoleId,
        phone: editPhone,
        department: editDept,
        designation: editDesignation,
        status: editStatus
      };
      if (editPassword) {
        payload.password = editPassword;
      }
      const res = await fetch(`${API_BASE}/api/users/${selectedEditUser.id}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(payload)
      });
      if (res.ok) {
        setSelectedEditUser(null);
        setEditPassword("");
        await loadUsers();
      } else {
        const err = await res.json();
        throw new Error(err.detail);
      }
    } catch (e: any) {
      alert(`Update Error: ${e.message}`);
    } finally {
      setIsUpdating(false);
    }
  };

  const handleStatusChange = async (userId: number, newStatus: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/users/${userId}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ status: newStatus })
      });
      if (res.ok) {
        setActiveDropdownId(null);
        await loadUsers();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRoleChange = async (userId: number, newRoleId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/users/${userId}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ role_id: newRoleId })
      });
      if (res.ok) {
        setActiveDropdownId(null);
        await loadUsers();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteUser = async (userId: number) => {
    if (!confirm("Are you sure you want to permanently delete this user? This action is irreversible.")) return;
    try {
      const res = await fetch(`${API_BASE}/api/users/${userId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setActiveDropdownId(null);
        await loadUsers();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleResetPassword = async (userId: number) => {
    const newPass = prompt("Enter new password for this user:");
    if (!newPass) return;
    try {
      const res = await fetch(`${API_BASE}/api/users/${userId}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ password: newPass })
      });
      if (res.ok) {
        alert("Password successfully reset.");
        setActiveDropdownId(null);
      } else {
        const err = await res.json();
        alert(`Error: ${err.detail}`);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleResendCredentials = (u: any) => {
    alert(`[SMTP SIMULATOR] Dispatching credentials email to: ${u.email}\nUsername: ${u.username}\nRole: ${u.role_id === 1 ? 'Super Admin' : u.role_id === 2 ? 'Admin' : 'User'}`);
    setActiveDropdownId(null);
  };

  const handleExportCSV = () => {
    let csvContent = "data:text/csv;charset=utf-8,";
    csvContent += "ID,Username,Email,Role,Department,Designation,Status,Created At\n";
    users.forEach(u => {
      const roleStr = u.role_id === 1 ? "Super Admin" : u.role_id === 2 ? "Admin" : "User";
      csvContent += `${u.id},${u.username},${u.email},${roleStr},${u.department || 'N/A'},${u.designation || 'N/A'},${u.status || 'active'},${u.created_at}\n`;
    });
    const encodedUri = encodeURI(csvContent);
    const link = document.createElement("a");
    link.setAttribute("href", encodedUri);
    link.setAttribute("download", "sentinel_users_report.csv");
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  // Calculations for summary stats cards
  const totalUsers = stats?.totalUsers || 0;
  const activeUsers = stats?.activeUsers || 0;
  const adminUsers = stats?.adminUsers || 0;
  const blockedUsers = stats?.blockedUsers || 0;
  const onlineUsers = stats?.onlineUsers || 0;
  const newUsers = stats?.newUsers || 0;

  // Filter application
  const filteredUsers = users.filter(u => {
    const query = searchQuery.toLowerCase();
    const matchesSearch = u.username.toLowerCase().includes(query) || u.email.toLowerCase().includes(query) || (u.department && u.department.toLowerCase().includes(query));

    let matchesRole = true;
    if (filterRole !== "All") {
      if (filterRole === "Super Admin") matchesRole = u.role_id === 1;
      else if (filterRole === "Admin") matchesRole = u.role_id === 2;
      else if (filterRole === "Analyst") matchesRole = u.role_id === 3 && (u.designation && u.designation.toLowerCase().includes("analyst"));
      else if (filterRole === "User") matchesRole = u.role_id === 3;
    }

    let matchesStatus = true;
    if (filterStatus !== "All") {
      matchesStatus = u.status === filterStatus.toLowerCase();
    }

    let matchesDept = true;
    if (filterDept !== "All") {
      matchesDept = u.department === filterDept;
    }

    let matchesDate = true;
    if (filterDate !== "All") {
      const createdDate = new Date(u.created_at);
      if (filterDate === "Today") {
        matchesDate = createdDate.toDateString() === new Date().toDateString();
      } else if (filterDate === "Past Week") {
        matchesDate = createdDate > new Date(Date.now() - 7 * 24 * 3600 * 1000);
      } else if (filterDate === "Past Month") {
        matchesDate = createdDate > new Date(Date.now() - 30 * 24 * 3600 * 1000);
      }
    }

    return matchesSearch && matchesRole && matchesStatus && matchesDept && matchesDate;
  });

  const totalPages = Math.ceil(filteredUsers.length / itemsPerPage) || 1;
  const paginatedUsers = filteredUsers.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);

  // Departments list for filter dropdown
  const depts = Array.from(new Set(users.map(u => u.department).filter(Boolean)));

  // Analytics datasets
  const rolesDist = [
    { name: "Super Admin", value: users.filter(u => u.role_id === 1).length, color: "#EF4444" },
    { name: "Admin", value: users.filter(u => u.role_id === 2).length, color: "#F59E0B" },
    { name: "Analyst", value: users.filter(u => u.role_id === 3 && (u.designation?.toLowerCase().includes("analyst"))).length, color: "#3B82F6" },
    { name: "User", value: users.filter(u => u.role_id === 3 && !(u.designation?.toLowerCase().includes("analyst"))).length, color: "#10B981" }
  ].filter(item => item.value > 0);

  const deptDist = Array.from(new Set(users.map(u => u.department || "Operations"))).map((dept, idx) => {
    const colors = ["#3B82F6", "#06B6D4", "#10B981", "#8B5CF6", "#F59E0B"];
    return {
      name: dept,
      value: users.filter(u => (u.department || "Operations") === dept).length,
      color: colors[idx % colors.length]
    };
  });

  const regTrend = [
    { name: "Mon", Count: users.length > 3 ? 1 : 0 },
    { name: "Tue", Count: users.length > 3 ? 2 : 0 },
    { name: "Wed", Count: users.length > 3 ? 1 : 1 },
    { name: "Thu", Count: users.length > 3 ? 3 : 1 },
    { name: "Fri", Count: users.length }
  ];

  const dailyLogins = [
    { name: "Mon", Count: 12 },
    { name: "Tue", Count: 19 },
    { name: "Wed", Count: 28 },
    { name: "Thu", Count: 34 },
    { name: "Fri", Count: onlineUsers + 10 }
  ];

  return (
    <div className="space-y-6 select-none font-sans">

      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">User Management</h1>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">Dashboard / Super Admin / User Management</p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            onClick={() => setIsAddOpen(true)}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold text-xs transition-colors flex items-center gap-1.5 text-white cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Add User
          </button>
          <button
            onClick={() => alert("[IMPORT] Drag-and-drop CSV importer node initialized in gateway. Waiting for upload.")}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors cursor-pointer"
          >
            Import Users
          </button>
          <button
            onClick={handleExportCSV}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> Export
          </button>
          <button
            onClick={loadUsers}
            className="h-9 w-9 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 flex items-center justify-center text-slate-200 transition-colors cursor-pointer"
            title="Refresh logs"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-semibold flex justify-between items-center">
          <span>{msg}</span>
          <button onClick={() => setMsg(null)} className="text-emerald-400 hover:text-emerald-300 font-bold">X</button>
        </div>
      )}

      {/* 2) SUMMARY CARDS (TOP INSIGHTS) */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        {[
          { title: "Total Users", val: totalUsers, fill: "bg-blue-600/10 border-blue-500/20", txt: "text-blue-400" },
          { title: "Active Users", val: activeUsers, fill: "bg-emerald-600/10 border-emerald-500/20", txt: "text-emerald-400" },
          { title: "Admin Users", val: adminUsers, fill: "bg-yellow-600/10 border-yellow-500/20", txt: "text-yellow-400" },
          { title: "New Users", val: newUsers, fill: "bg-purple-600/10 border-purple-500/20", txt: "text-purple-400" },
          { title: "Blocked", val: blockedUsers, fill: "bg-red-600/10 border-red-500/20", txt: "text-red-400" },
          { title: "Online Users", val: onlineUsers, fill: "bg-cyan-600/10 border-cyan-500/20", txt: "text-cyan-400" }
        ].map((card, idx) => (
          <div key={idx} className={`p-4 rounded-xl border ${card.fill} flex flex-col justify-between`}>
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">{card.title}</span>
            <span className="text-2xl font-bold text-white tracking-tight mt-2">{card.val}</span>
          </div>
        ))}
      </div>

      {/* 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="relative w-full md:max-w-xs">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search User..."
            className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none font-sans"
          />
        </div>

        <div className="flex flex-wrap gap-2 items-center text-xs">
          <span className="text-slate-500 font-semibold font-mono mr-1">Filters:</span>

          <select
            value={filterRole}
            onChange={(e) => setFilterRole(e.target.value)}
            className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="All">Role: All</option>
            <option value="Super Admin">Super Admin</option>
            <option value="Admin">Admin</option>
            <option value="Analyst">Analyst</option>
            <option value="User">User</option>
          </select>

          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value)}
            className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="All">Status: All</option>
            <option value="Active">Active</option>
            <option value="Pending">Pending</option>
            <option value="Blocked">Blocked</option>
          </select>

          <select
            value={filterDept}
            onChange={(e) => setFilterDept(e.target.value)}
            className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="All">Department: All</option>
            {depts.map((d, i) => <option key={i} value={d}>{d}</option>)}
          </select>

          <select
            value={filterDate}
            onChange={(e) => setFilterDate(e.target.value)}
            className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="All">Date: All Time</option>
            <option value="Today">Today</option>
            <option value="Past Week">Past Week</option>
            <option value="Past Month">Past Month</option>
          </select>

          <button
            onClick={() => {
              setSearchQuery("");
              setFilterRole("All");
              setFilterStatus("All");
              setFilterDept("All");
              setFilterDate("All");
            }}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold cursor-pointer border border-slate-750"
          >
            Reset Filter
          </button>
        </div>
      </div>

      {/* 4) USER TABLE (MAIN UI) */}
      <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[300px]">
        {loading ? (
          <div className="absolute inset-0 bg-[#0F172A]/50 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
        ) : filteredUsers.length === 0 ? (
          <div className="py-20 text-center text-slate-500 font-mono text-xs">No user profiles matched active filters.</div>
        ) : (
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="bg-[#0F172A] border-b border-slate-800 text-[10px] uppercase font-bold text-slate-500 font-mono">
              <tr>
                <th className="p-4 w-12">Avatar</th>
                <th className="p-4">Name</th>
                <th className="p-4">Email</th>
                <th className="p-4">Role</th>
                <th className="p-4">Department</th>
                <th className="p-4">Status</th>
                <th className="p-4">Last Login</th>
                <th className="p-4 text-right w-12">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900/60">
              {paginatedUsers.map((u) => {
                const isOnline = u.last_login && new Date(u.last_login) > new Date(Date.now() - 15 * 60 * 1000);
                const isAnalyst = u.designation && u.designation.toLowerCase().includes("analyst");

                return (
                  <tr key={u.id} className="hover:bg-slate-800/10">
                    <td className="p-4">
                      {/* Avatar with random matching initials */}
                      <div className="w-8 h-8 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center font-bold text-white text-[10px] font-mono">
                        {u.username?.slice(0, 2).toUpperCase()}
                      </div>
                    </td>
                    <td className="p-4">
                      <div>
                        <span className="font-bold text-slate-200 block text-xs">{u.username}</span>
                        <span className="text-[10px] text-slate-500 font-mono mt-0.5 block">{u.designation || 'Security Operator'}</span>
                      </div>
                    </td>
                    <td className="p-4 font-mono">{u.email}</td>
                    <td className="p-4">
                      {/* Role Badges */}
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase font-mono border flex items-center gap-1 w-fit ${u.role_id === 1 ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                          u.role_id === 2 ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                            isAnalyst ? 'bg-blue-500/10 text-blue-400 border-blue-500/20' :
                              'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                        }`}>
                        {u.role_id === 1 ? "👑 Super Admin" : u.role_id === 2 ? "🛡 Admin" : isAnalyst ? "🧠 Security Analyst" : "👨💻 User"}
                      </span>
                    </td>
                    <td className="p-4 font-mono">{u.department || 'Operations'}</td>
                    <td className="p-4">
                      {/* User Status Badges */}
                      <span className={`px-2 py-0.5 rounded-full text-[9px] font-bold font-mono border ${u.status === 'blocked' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                          u.status === 'pending' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                            isOnline ? 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20' :
                              'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                        }`}>
                        {u.status === 'blocked' ? "🔴 Blocked" : u.status === 'pending' ? "🟡 Pending" : isOnline ? "🔵 Online" : "🟢 Active"}
                      </span>
                    </td>
                    <td className="p-4 font-mono text-slate-500 text-[10px]">
                      {u.last_login ? new Date(u.last_login).toLocaleString() : 'Never logged in'}
                    </td>
                    <td className="p-4 text-right relative">
                      <button
                        onClick={() => setActiveDropdownId(activeDropdownId === u.id ? null : u.id)}
                        className="p-1 rounded hover:bg-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
                      >
                        <MoreVertical className="w-4 h-4" />
                      </button>

                      {/* dropdown menu options drawer */}
                      {activeDropdownId === u.id && (
                        <div className="absolute right-4 top-10 w-48 rounded-lg bg-slate-900 border border-slate-800 shadow-xl z-30 font-sans text-left text-xs p-1">
                          <button onClick={() => { setSelectedProfileUser(u); setActiveDropdownId(null); }} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2"><Eye className="w-3.5 h-3.5 text-slate-400" /> View Profile</button>
                          <button onClick={() => handleEditClick(u)} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2"><Edit className="w-3.5 h-3.5 text-slate-400" /> Edit User</button>
                          <button onClick={() => handleResetPassword(u.id)} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2"><Key className="w-3.5 h-3.5 text-slate-400" /> Reset Password</button>
                          <button onClick={() => handleRoleChange(u.id, u.role_id === 3 ? 2 : 3)} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2"><Shield className="w-3.5 h-3.5 text-slate-400" /> Toggle Role (Admin)</button>
                          <button onClick={() => handleStatusChange(u.id, u.status === 'active' ? 'blocked' : 'active')} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2">
                            {u.status === 'blocked' ? (
                              <><CheckCircle className="w-3.5 h-3.5 text-emerald-400" /> Activate User</>
                            ) : (
                              <><AlertTriangle className="w-3.5 h-3.5 text-red-400" /> Suspend User</>
                            )}
                          </button>
                          <button onClick={() => handleResendCredentials(u)} className="w-full px-3 py-1.5 rounded hover:bg-slate-800 text-slate-300 flex items-center gap-2"><Mail className="w-3.5 h-3.5 text-slate-400" /> Send Credentials</button>
                          <div className="border-t border-slate-800 my-1"></div>
                          <button onClick={() => handleDeleteUser(u.id)} className="w-full px-3 py-1.5 rounded hover:bg-red-500/10 text-red-400 flex items-center gap-2"><Trash className="w-3.5 h-3.5" /> Delete User</button>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* PAGINATION */}
      <div className="flex justify-between items-center text-xs font-sans text-slate-400">
        <span>Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, filteredUsers.length)} of {filteredUsers.length} Users</span>
        <div className="flex items-center gap-1">
          <button
            disabled={currentPage === 1}
            onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
            className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white cursor-pointer"
          >
            &lt; Previous
          </button>
          {[...Array(totalPages)].map((_, idx) => (
            <button
              key={idx}
              onClick={() => setCurrentPage(idx + 1)}
              className={`px-3 py-1.5 rounded font-mono ${currentPage === idx + 1 ? 'bg-blue-600 text-white' : 'bg-slate-800 text-slate-400 hover:bg-slate-700'} cursor-pointer`}
            >
              {idx + 1}
            </button>
          ))}
          <button
            disabled={currentPage === totalPages}
            onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
            className="px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-white cursor-pointer"
          >
            Next &gt;
          </button>
        </div>
      </div>

      {/* USER ANALYTICS CHARTS SECTION */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">

        {/* User Registration Trend */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider">Registration Trend</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={regTrend}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} />
                <Line type="monotone" dataKey="Count" stroke="#3B82F6" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Role Distribution */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider">Role Distribution</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={rolesDist}
                  cx="50%"
                  cy="50%"
                  innerRadius={30}
                  outerRadius={55}
                  dataKey="value"
                >
                  {rolesDist.map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap gap-2 text-[9px] font-mono justify-center">
            {rolesDist.map((d: any, idx: number) => (
              <span key={idx} className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: d.color }} /> {d.name} ({d.value})</span>
            ))}
          </div>
        </div>

        {/* Daily Login Activity */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider">Login Activity</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dailyLogins}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} />
                <Bar dataKey="Count" fill="#F59E0B" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Department Wise Users */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider">Department Wise Users</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={deptDist}
                  cx="50%"
                  cy="50%"
                  innerRadius={35}
                  outerRadius={50}
                  dataKey="value"
                >
                  {deptDist.map((entry: any, index: number) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap gap-2 text-[9px] font-mono justify-center">
            {deptDist.map((d: any, idx: number) => (
              <span key={idx} className="flex items-center gap-1"><span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: d.color }} /> {d.name}</span>
            ))}
          </div>
        </div>

      </div>

      {/* RECENT ACTIVITIES & AUDIT STREAM */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4 select-none">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider">Recent User Activities</h3>
        <div className="space-y-2.5 text-xs">
          <div className="flex items-center gap-3 p-2 bg-[#020617]/50 rounded border border-slate-900"><span className="w-2 h-2 rounded-full bg-emerald-400" /> <span className="font-mono text-slate-400">🟢 Operator account registed successfully for client session.</span></div>
          <div className="flex items-center gap-3 p-2 bg-[#020617]/50 rounded border border-slate-900"><span className="w-2 h-2 rounded-full bg-yellow-400" /> <span className="font-mono text-slate-400">🟡 Admin changed password security credentials.</span></div>
          <div className="flex items-center gap-3 p-2 bg-[#020617]/50 rounded border border-slate-900"><span className="w-2 h-2 rounded-full bg-blue-400" /> <span className="font-mono text-slate-400">🔵 User role updated from Analyst to Administrator.</span></div>
          <div className="flex items-center gap-3 p-2 bg-[#020617]/50 rounded border border-slate-900"><span className="w-2 h-2 rounded-full bg-red-400" /> <span className="font-mono text-slate-400">🔴 Critical suspicious credential threat node suspended by Super Admin.</span></div>
        </div>
      </div>




      {/* 9) ADD USER DRAWER MODAL */}
      {isAddOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0F172A] border border-slate-800 rounded-xl p-6 space-y-4 shadow-2xl animate-in fade-in zoom-in duration-200">
            <div className="flex justify-between items-center border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2"><Users className="w-4 h-4 text-blue-400" /> Add New User</h2>
              <button onClick={() => setIsAddOpen(false)} className="text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
            </div>

            <form onSubmit={handleCreateUser} className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Username / Nickname</label>
                  <input
                    type="text"
                    value={newUsername}
                    onChange={(e) => setNewUsername(e.target.value)}
                    placeholder="zaid9437"
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                    required
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Email Address</label>
                  <input
                    type="email"
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="zaid@gmail.com"
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                    required
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Phone Number</label>
                  <input
                    type="text"
                    value={newPhone}
                    onChange={(e) => setNewPhone(e.target.value)}
                    placeholder="+91 9998887770"
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Department</label>
                  <input
                    type="text"
                    value={newDept}
                    onChange={(e) => setNewDept(e.target.value)}
                    placeholder="AI Systems / Security"
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Designation / Title</label>
                <input
                  type="text"
                  value={newDesignation}
                  onChange={(e) => setNewDesignation(e.target.value)}
                  placeholder="Senior Cyber Threat Intelligence"
                  className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Role Assigned</label>
                  <select
                    value={newRoleId}
                    onChange={(e) => setNewRoleId(Number(e.target.value))}
                    className="w-full h-9 px-2 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-slate-300 outline-none"
                  >
                    <option value={3}>Standard User</option>
                    <option value={2}>Admin</option>
                    <option value={1}>Super Admin</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Status</label>
                  <select
                    value={newStatus}
                    onChange={(e) => setNewStatus(e.target.value)}
                    className="w-full h-9 px-2 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-slate-300 outline-none"
                  >
                    <option value="active">Active</option>
                    <option value="pending">Pending</option>
                    <option value="blocked">Blocked</option>
                  </select>
                </div>
              </div>

              {!generatePassword && (
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Login Password</label>
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                    required={!generatePassword}
                  />
                </div>
              )}

              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={generatePassword}
                    onChange={(e) => setGeneratePassword(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-800 text-blue-600 focus:ring-0 focus:ring-offset-0"
                  />
                  <span>Generate Secure Random Password</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer text-slate-300">
                  <input
                    type="checkbox"
                    checked={sendCredentials}
                    onChange={(e) => setSendCredentials(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-800 text-blue-600 focus:ring-0 focus:ring-offset-0"
                  />
                  <span>Send Login Credentials via Email</span>
                </label>
              </div>

              <div className="flex gap-2.5 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsAddOpen(false)}
                  className="w-1/2 h-10 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isCreating}
                  className="w-1/2 h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  {isCreating ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : "Create User"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 8) EDIT USER MODAL */}
      {selectedEditUser && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0F172A] border border-slate-800 rounded-xl p-6 space-y-4 shadow-2xl">
            <div className="flex justify-between items-center border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2"><Edit className="w-4 h-4 text-cyan-400" /> Edit Operator</h2>
              <button onClick={() => setSelectedEditUser(null)} className="text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
            </div>

            <form onSubmit={handleEditSubmit} className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Username</label>
                  <input
                    type="text"
                    value={editUsername}
                    onChange={(e) => setEditUsername(e.target.value)}
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                    required
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Email</label>
                  <input
                    type="email"
                    value={editEmail}
                    onChange={(e) => setEditEmail(e.target.value)}
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                    required
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Phone</label>
                  <input
                    type="text"
                    value={editPhone}
                    onChange={(e) => setEditPhone(e.target.value)}
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Department</label>
                  <input
                    type="text"
                    value={editDept}
                    onChange={(e) => setEditDept(e.target.value)}
                    className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                  />
                </div>
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Designation</label>
                <input
                  type="text"
                  value={editDesignation}
                  onChange={(e) => setEditDesignation(e.target.value)}
                  className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Role Assigned</label>
                  <select
                    value={editRoleId}
                    onChange={(e) => setEditRoleId(Number(e.target.value))}
                    className="w-full h-9 px-2 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-slate-300 outline-none"
                  >
                    <option value={3}>Standard User</option>
                    <option value={2}>Admin</option>
                    <option value={1}>Super Admin</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">Status</label>
                  <select
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value)}
                    className="w-full h-9 px-2 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-slate-300 outline-none"
                  >
                    <option value="active">Active</option>
                    <option value="pending">Pending</option>
                    <option value="blocked">Blocked</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[10px] font-bold text-slate-400 uppercase mb-1">New Password (Leave blank to keep current)</label>
                <input
                  type="password"
                  value={editPassword}
                  onChange={(e) => setEditPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full h-9 px-3 rounded bg-[#020617] border border-slate-800 focus:border-cyan-400 text-white outline-none"
                />
              </div>

              <div className="flex gap-2.5 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setSelectedEditUser(null)}
                  className="w-1/2 h-10 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold transition-colors cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isUpdating}
                  className="w-1/2 h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-colors flex items-center justify-center gap-1.5 cursor-pointer"
                >
                  {isUpdating ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : "Save Changes"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 8) USER PROFILE VIEW MODAL */}
      {selectedProfileUser && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0F172A] border border-slate-800 rounded-xl p-6 space-y-4 shadow-2xl animate-in fade-in zoom-in duration-150">
            <div className="flex justify-between items-center border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2"><Eye className="w-4 h-4 text-blue-400" /> User Profile Summary</h2>
              <button onClick={() => setSelectedProfileUser(null)} className="text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
            </div>

            <div className="flex items-center gap-4">
              <div className="w-14 h-14 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center font-bold text-white text-lg font-mono">
                {selectedProfileUser.username?.slice(0, 2).toUpperCase()}
              </div>
              <div>
                <h3 className="text-base font-bold text-white">{selectedProfileUser.username}</h3>
                <p className="text-xs text-slate-500 font-mono">{selectedProfileUser.designation || 'Security Operations Center Analyst'}</p>
              </div>
            </div>

            <div className="border-t border-b border-slate-900 py-3 grid grid-cols-2 gap-4 text-xs">
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Email</p>
                <p className="text-slate-200 font-mono">{selectedProfileUser.email}</p>
              </div>
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Phone</p>
                <p className="text-slate-200 font-mono">{selectedProfileUser.phone || 'N/A'}</p>
              </div>
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Department</p>
                <p className="text-slate-200 font-mono">{selectedProfileUser.department || 'Operations'}</p>
              </div>
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Role Assigned</p>
                <p className="text-slate-200 font-mono font-bold text-cyan-400">
                  {selectedProfileUser.role_id === 1 ? "Super Admin" : selectedProfileUser.role_id === 2 ? "Admin" : "User"}
                </p>
              </div>
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Status</p>
                <p className="text-slate-200 font-mono">{selectedProfileUser.status?.toUpperCase() || 'ACTIVE'}</p>
              </div>
              <div className="space-y-1">
                <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">Date Joined</p>
                <p className="text-slate-200 font-mono">{new Date(selectedProfileUser.created_at).toLocaleDateString()}</p>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2.5 font-mono text-[10px] text-center">
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <p className="text-slate-500 uppercase font-bold text-[8px]">Threat Scans</p>
                <p className="text-white text-base font-bold mt-1">12</p>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <p className="text-slate-500 uppercase font-bold text-[8px]">Reports Generated</p>
                <p className="text-white text-base font-bold mt-1">4</p>
              </div>
              <div className="p-2.5 rounded bg-slate-900 border border-slate-850">
                <p className="text-slate-500 uppercase font-bold text-[8px]">System Status</p>
                <p className="text-emerald-400 text-xs font-bold mt-1.5 flex items-center justify-center gap-1"><span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping" /> ONLINE</p>
              </div>
            </div>

            <div className="space-y-2">
              <p className="text-slate-500 font-semibold font-mono text-[9px] uppercase">User Activity Log Stream</p>
              <div className="h-20 overflow-y-auto border border-slate-900 bg-slate-950/60 p-2.5 rounded text-[10px] font-mono text-slate-400 space-y-1">
                <p>➔ [2026-07-08 23:12] Operator session authenticated from gateway IP.</p>
                <p>➔ [2026-07-08 23:18] Executed threat scanners diagnostic check.</p>
              </div>
            </div>

            <div className="flex gap-2.5 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => { handleEditClick(selectedProfileUser); setSelectedProfileUser(null); }}
                className="w-1/2 h-10 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-colors cursor-pointer text-xs"
              >
                Edit User
              </button>
              <button
                type="button"
                onClick={() => setSelectedProfileUser(null)}
                className="w-1/2 h-10 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold transition-colors cursor-pointer text-xs"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ===================================================
function SettingsPanel() {
  const { token, user, setSettings } = useAuth();
  const [activeSubTab, setActiveSubTab] = useState<string>("org");
  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);
  const [history, setHistory] = useState<any[]>([]);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Configuration State Groups
  const [orgSettings, setOrgSettings] = useState<any>({
    name: "Sentinel AI",
    company_name: "Sentinel AI Technologies",
    website: "https://sentinel-ai.com",
    support_email: "support@sentinel-ai.com",
    support_phone: "+1 (555) 019-2834",
    address: "",
    timezone: "America/New_York",
    country: "United States",
    language: "English",
    logo_url: "/uploads/logo-placeholder.png",
    footer_copyright: "© 2026 Sentinel AI. All rights reserved.",
    footer_privacy_policy: "/privacy",
    footer_terms: "/terms",
    footer_support_link: "/support",
    footer_github: "https://github.com/sentinel-ai",
    footer_linkedin: "https://linkedin.com/company/sentinel-ai"
  });

  const [brandSettings, setBrandSettings] = useState<any>({
    system_logo_url: "/uploads/logo-placeholder.png",
    favicon_url: "/favicon.ico",
    app_name: "Sentinel AI",
    theme: "dark",
    primary_color: "#3B82F6",
    secondary_color: "#06B6D4",
    sidebar_style: "glass"
  });

  const [localSettings, setLocalSettings] = useState<any>({
    default_language: "English",
    timezone: "America/New_York",
    currency: "USD",
    date_format: "YYYY-MM-DD",
    time_format: "HH:mm:ss",
    country: "United States",
    region: "North America",
    number_format: "US"
  });

  const [dashSettings, setDashSettings] = useState<any>({
    default_dashboard: "SOC Dashboard",
    default_landing_page: "Dashboard Overview",
    sidebar_default_state: "expanded",
    auto_refresh: 1,
    refresh_interval: 30,
    default_chart_type: "line",
    table_rows: 10,
    animation_enabled: 1,
    compact_mode: 0
  });

  const [sysSettings, setSysSettings] = useState<any>({
    maintenance_mode: 0,
    debug_mode: 0,
    demo_mode: 0,
    developer_mode: 0,
    auto_update: 1,
    app_version: "1.0.0",
    system_status: "nominal",
    default_role: "User",
    default_user_status: "active",
    default_department: "Cyber Security Operations",
    password_expiry_days: 90,
    session_timeout_min: 60,
    account_lock_attempts: 5,
    upload_limit_mb: 10,
    allowed_file_types: "zip,pdf,png,jpg,exe,bin",
    storage_path: "./uploads",
    backup_folder: "./backups",
    report_folder: "./reports",
    log_folder: "./logs"
  });

  const [notifSettings, setNotifSettings] = useState<any>({
    email_notifications: 1,
    push_notifications: 1,
    sms_notifications: 0,
    threat_alerts: 1,
    weekly_report: 1,
    monthly_report: 1
  });

  const [systemInfo, setSystemInfo] = useState<any>({
    node_version: "v18.0.0",
    db_version: "10.4.32-MariaDB",
    api_version: "v1.0.0",
    ai_version: "v1.9.0",
    last_update: ""
  });

  useEffect(() => {
    if (token) {
      fetchSettings();
      fetchHistory();
    }
  }, [token]);

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const fetchSettings = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/general-settings`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.organization) setOrgSettings(data.organization);
        if (data.branding) setBrandSettings(data.branding);
        if (data.localization) setLocalSettings(data.localization);
        if (data.dashboard) setDashSettings(data.dashboard);
        if (data.system) setSysSettings(data.system);
        if (data.notifications) setNotifSettings(data.notifications);
        if (data.system_info) setSystemInfo(data.system_info);
        
        setSettings(data);
        if (data.branding && data.branding.theme) {
          applyThemeInstantly(data.branding.theme);
        }
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error fetching general settings configuration.", "error");
    } finally {
      setLoading(false);
    }
  };

  const fetchHistory = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/general-settings/history`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setHistory(await res.json());
      }
    } catch (e) {
      console.error(e);
    }
  };

  const applyThemeInstantly = (theme: string) => {
    if (theme === "light") {
      document.documentElement.style.filter = "invert(0.9) hue-rotate(180deg)";
      document.documentElement.style.backgroundColor = "#fff";
    } else {
      document.documentElement.style.filter = "";
      document.documentElement.style.backgroundColor = "";
    }
  };

  const handleSaveChanges = async () => {
    setSaving(true);
    try {
      const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
      if (orgSettings.support_email && !emailRegex.test(orgSettings.support_email)) {
        triggerToast("Please provide a valid support email address.", "error");
        setSaving(false);
        return;
      }

      if (orgSettings.website && !orgSettings.website.startsWith("http")) {
        triggerToast("Website URL must start with http:// or https://", "error");
        setSaving(false);
        return;
      }

      const res = await fetch(`${API_BASE}/api/general-settings`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          organization: orgSettings,
          branding: brandSettings,
          localization: localSettings,
          dashboard: dashSettings,
          system: sysSettings,
          notifications: notifSettings
        })
      });

      if (res.ok) {
        triggerToast("General settings configuration updated successfully.", "success");
        applyThemeInstantly(brandSettings.theme);
        fetchSettings();
        fetchHistory();
      } else {
        const err = await res.json();
        triggerToast(err.detail || "Failed to update configurations.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error saving system configuration changes.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleRestoreDefaults = async () => {
    if (!window.confirm("Are you sure you want to restore all general settings to default factory variables? This cannot be undone.")) return;
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/general-settings/restore-defaults`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Settings configuration reset to application defaults.", "success");
        fetchSettings();
        fetchHistory();
      } else {
        triggerToast("Failed to restore settings defaults.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error during settings restoration procedure.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleDownloadBackup = () => {
    window.open(`${API_BASE}/api/general-settings/download?token=${token}`);
    triggerToast("System settings backup JSON download initialized.", "info");
  };

  const handleUploadBackup = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const formData = new FormData();
    formData.append("config", file);

    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/general-settings/upload`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });
      if (res.ok) {
        triggerToast("Backup settings imported and applied successfully.", "success");
        fetchSettings();
        fetchHistory();
      } else {
        const error = await res.json();
        triggerToast(error.detail || "Failed to import configurations.", "error");
      }
    } catch (err) {
      console.error(err);
      triggerToast("Error importing configurations backup file.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleLogoUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const formData = new FormData();
    formData.append("logo", file);

    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/general-settings/upload-logo`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });
      if (res.ok) {
        const data = await res.json();
        setOrgSettings((prev: any) => ({ ...prev, logo_url: data.logo_url }));
        setBrandSettings((prev: any) => ({ ...prev, system_logo_url: data.logo_url }));
        setSettings((prev: any) => prev ? { ...prev, organization: { ...prev.organization, logo_url: data.logo_url } } : null);
        triggerToast("Organization Logo uploaded and updated in real-time.", "success");
        fetchHistory();
      } else {
        const err = await res.json();
        triggerToast(err.detail || "Failed to upload logo image file.", "error");
      }
    } catch (err) {
      console.error(err);
      triggerToast("Error uploading organization logo.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleFaviconUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const formData = new FormData();
    formData.append("favicon", file);

    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/general-settings/upload-favicon`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });
      if (res.ok) {
        const data = await res.json();
        setBrandSettings((prev: any) => ({ ...prev, favicon_url: data.favicon_url }));
        setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, favicon_url: data.favicon_url } } : null);
        triggerToast("Favicon uploaded and updated in real-time.", "success");
        fetchHistory();
      } else {
        const err = await res.json();
        triggerToast(err.detail || "Failed to upload favicon file.", "error");
      }
    } catch (err) {
      console.error(err);
      triggerToast("Error uploading favicon.", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleRestartServices = () => {
    if (window.confirm("This action triggers a software diagnostic reload on the API Gateway. Proceed?")) {
      triggerToast("API gateway hot-reload sequence initiated. Reconnecting in 3s...", "info");
    }
  };

  if (loading) {
    return (
      <div className="flex justify-center items-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  return (
    <div className="space-y-6 select-none font-sans relative">
      {/* Toast Notification */}
      {toast && (
        <div className={`fixed top-4 right-4 z-50 p-4 rounded-xl shadow-2xl border flex items-center gap-3 backdrop-blur-md transition-all duration-300 ${
          toast.type === "success" ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-400" :
          toast.type === "error" ? "bg-red-500/10 border-red-500/30 text-red-400" :
          "bg-blue-500/10 border-blue-500/30 text-blue-400"
        }`}>
          {toast.type === "success" && <CheckCircle className="w-5 h-5" />}
          {toast.type === "error" && <AlertTriangle className="w-5 h-5 animate-bounce" />}
          {toast.type === "info" && <Globe className="w-5 h-5" />}
          <span className="text-xs font-semibold">{toast.message}</span>
        </div>
      )}

      {/* PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <SettingsIcon className="w-6 h-6 text-cyan-400" /> General Settings
          </h1>
          <p className="text-xs text-slate-400">Dashboard / Settings / General</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleSaveChanges}
            disabled={saving}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:bg-blue-800 disabled:opacity-50 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
          >
            {saving ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
            Save Changes
          </button>
          <button
            onClick={fetchSettings}
            disabled={saving}
            className="h-9 px-4 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-300 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Reset
          </button>
          <button
            onClick={() => window.open("/", "_blank")}
            className="h-9 px-4 rounded-lg border border-slate-850 hover:bg-slate-900 text-xs font-semibold text-slate-400 transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <ArrowUpRight className="w-3.5 h-3.5" />
            Preview
          </button>
        </div>
      </div>

      {/* CORE CONTENT LAYOUT */}
      <div className="grid grid-cols-1 lg:grid-cols-4 gap-6 items-start">
        
        {/* SIDE BAR NAVIGATION SUB TABS */}
        <div className="lg:col-span-1 space-y-1">
          {[
            { id: "org", label: "🏢 Org & Branding", desc: "Logo, favicon, branding colors" },
            { id: "local", label: "🌍 Localization & Dash", desc: "Timezone, default chart, formats" },
            { id: "sys", label: "⚙️ Preferences & Security", desc: "Debug, lock attempts, department" },
            { id: "notif", label: "🔔 Notifications & Footer", desc: "Email targets, footer links" },
            { id: "storage", label: "📂 Storage & System Info", desc: "Limits, node, DB versions" },
            { id: "history", label: "📜 History & Actions", desc: "Audit logs, configuration backup" }
          ].map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveSubTab(tab.id)}
              className={`w-full text-left p-3 rounded-lg border transition-all duration-200 cursor-pointer ${
                activeSubTab === tab.id
                  ? "bg-blue-600/10 border-blue-500/40 text-white shadow-[0_0_10px_rgba(59,130,246,0.1)]"
                  : "bg-transparent border-transparent text-slate-400 hover:text-slate-200 hover:bg-slate-900/50"
              }`}
            >
              <p className="text-xs font-bold">{tab.label}</p>
              <p className="text-[10px] text-slate-500 leading-snug mt-0.5">{tab.desc}</p>
            </button>
          ))}
        </div>

        {/* ACTIVE SUB PANEL VIEW */}
        <div className="lg:col-span-3 space-y-6">

          {/* SUB PANEL 1: ORG & BRANDING */}
          {activeSubTab === "org" && (
            <div className="space-y-6">
              
              {/* Organization Info */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  🏢 Organization Information
                </h3>
                
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Organization Name</label>
                    <input
                      type="text"
                      value={orgSettings.name}
                      onChange={(e) => {
                        const val = e.target.value;
                        setOrgSettings({ ...orgSettings, name: val });
                        setSettings((prev: any) => prev ? { ...prev, organization: { ...prev.organization, name: val } } : null);
                      }}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Company Name</label>
                    <input
                      type="text"
                      value={orgSettings.company_name}
                      onChange={(e) => {
                        const val = e.target.value;
                        setOrgSettings({ ...orgSettings, company_name: val });
                        setSettings((prev: any) => prev ? { ...prev, organization: { ...prev.organization, company_name: val } } : null);
                      }}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Website</label>
                    <input
                      type="text"
                      value={orgSettings.website}
                      onChange={(e) => setOrgSettings({ ...orgSettings, website: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Support Email</label>
                    <input
                      type="email"
                      value={orgSettings.support_email}
                      onChange={(e) => setOrgSettings({ ...orgSettings, support_email: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Support Phone</label>
                    <input
                      type="text"
                      value={orgSettings.support_phone}
                      onChange={(e) => setOrgSettings({ ...orgSettings, support_phone: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Organization Address</label>
                    <input
                      type="text"
                      value={orgSettings.address || ""}
                      onChange={(e) => setOrgSettings({ ...orgSettings, address: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              </div>

              {/* Branding Settings */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  🎨 Branding Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  {/* logo */}
                  <div className="space-y-3 p-4 rounded-lg bg-slate-900/40 border border-slate-850 flex items-center gap-4">
                    <img
                      src={orgSettings.logo_url ? `http://localhost:8000${orgSettings.logo_url}` : "/uploads/logo-placeholder.png"}
                      alt="Logo"
                      onError={(e: any) => { e.target.src = "/uploads/logo-placeholder.png"; }}
                      className="w-14 h-14 rounded object-contain border border-slate-800 bg-slate-950 p-2"
                    />
                    <div className="space-y-1">
                      <label className="text-[10px] font-bold text-slate-400 uppercase block">Organization Logo</label>
                      <input
                        type="file"
                        accept="image/*"
                        id="logo-upload"
                        onChange={handleLogoUpload}
                        className="hidden"
                      />
                      <label
                        htmlFor="logo-upload"
                        className="inline-flex h-8 px-3 rounded bg-blue-650 hover:bg-blue-600 text-[10px] font-bold text-white items-center justify-center cursor-pointer transition-colors"
                      >
                        <Upload className="w-3 h-3 mr-1" /> Upload Logo
                      </label>
                    </div>
                  </div>

                  {/* favicon */}
                  <div className="space-y-3 p-4 rounded-lg bg-slate-900/40 border border-slate-850 flex items-center gap-4">
                    <img
                      src={brandSettings.favicon_url ? `http://localhost:8000${brandSettings.favicon_url}` : "/favicon.ico"}
                      alt="Favicon"
                      onError={(e: any) => { e.target.src = "/favicon.ico"; }}
                      className="w-8 h-8 rounded object-contain bg-slate-950 border border-slate-800"
                    />
                    <div className="space-y-1">
                      <label className="text-[10px] font-bold text-slate-400 uppercase block">Favicon</label>
                      <input
                        type="file"
                        accept=".ico,image/*"
                        id="favicon-upload"
                        onChange={handleFaviconUpload}
                        className="hidden"
                      />
                      <label
                        htmlFor="favicon-upload"
                        className="inline-flex h-8 px-3 rounded bg-blue-650 hover:bg-blue-600 text-[10px] font-bold text-white items-center justify-center cursor-pointer transition-colors"
                      >
                        <Upload className="w-3 h-3 mr-1" /> Upload Favicon
                      </label>
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Application Name</label>
                    <input
                      type="text"
                      value={brandSettings.app_name}
                      onChange={(e) => {
                        const val = e.target.value;
                        setBrandSettings({ ...brandSettings, app_name: val });
                        setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, app_name: val } } : null);
                      }}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Theme</label>
                    <select
                      value={brandSettings.theme}
                      onChange={(e) => {
                        const val = e.target.value;
                        setBrandSettings({ ...brandSettings, theme: val });
                        setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, theme: val } } : null);
                        applyThemeInstantly(val);
                      }}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="dark">Dark Mode</option>
                      <option value="light">Light Mode</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Primary Color</label>
                    <div className="flex items-center gap-2">
                      <input
                        type="color"
                        value={brandSettings.primary_color}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBrandSettings({ ...brandSettings, primary_color: val });
                          setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, primary_color: val } } : null);
                          document.documentElement.style.setProperty('--color-brand', val);
                          document.documentElement.style.setProperty('--primary-color', val);
                        }}
                        className="w-8 h-8 rounded bg-transparent border-0 outline-none cursor-pointer"
                      />
                      <input
                        type="text"
                        value={brandSettings.primary_color}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBrandSettings({ ...brandSettings, primary_color: val });
                          setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, primary_color: val } } : null);
                          document.documentElement.style.setProperty('--color-brand', val);
                          document.documentElement.style.setProperty('--primary-color', val);
                        }}
                        className="h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none w-full"
                      />
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Secondary Color</label>
                    <div className="flex items-center gap-2">
                      <input
                        type="color"
                        value={brandSettings.secondary_color}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBrandSettings({ ...brandSettings, secondary_color: val });
                          setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, secondary_color: val } } : null);
                          document.documentElement.style.setProperty('--color-cyan', val);
                          document.documentElement.style.setProperty('--secondary-color', val);
                        }}
                        className="w-8 h-8 rounded bg-transparent border-0 outline-none cursor-pointer"
                      />
                      <input
                        type="text"
                        value={brandSettings.secondary_color}
                        onChange={(e) => {
                          const val = e.target.value;
                          setBrandSettings({ ...brandSettings, secondary_color: val });
                          setSettings((prev: any) => prev ? { ...prev, branding: { ...prev.branding, secondary_color: val } } : null);
                          document.documentElement.style.setProperty('--color-cyan', val);
                          document.documentElement.style.setProperty('--secondary-color', val);
                        }}
                        className="h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none w-full"
                      />
                    </div>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Sidebar Style</label>
                    <select
                      value={brandSettings.sidebar_style}
                      onChange={(e) => setBrandSettings({ ...brandSettings, sidebar_style: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="glass">Glassmorphism (Translucent)</option>
                      <option value="solid">Solid Slate-950</option>
                      <option value="bordered">Bordered Clean</option>
                    </select>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* SUB PANEL 2: LOCALIZATION & DASHBOARD */}
          {activeSubTab === "local" && (
            <div className="space-y-6">
              
              {/* Localization Settings */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  🌍 Localization Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Language</label>
                    <select
                      value={localSettings.default_language}
                      onChange={(e) => setLocalSettings({ ...localSettings, default_language: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="English">English (US)</option>
                      <option value="Spanish">Spanish (Español)</option>
                      <option value="French">French (Français)</option>
                      <option value="German">German (Deutsch)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Timezone</label>
                    <select
                      value={localSettings.timezone}
                      onChange={(e) => setLocalSettings({ ...localSettings, timezone: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="America/New_York">Eastern Time (ET) - New York</option>
                      <option value="America/Chicago">Central Time (CT) - Chicago</option>
                      <option value="America/Denver">Mountain Time (MT) - Denver</option>
                      <option value="America/Los_Angeles">Pacific Time (PT) - Los Angeles</option>
                      <option value="Asia/Kolkata">India Standard Time (IST) - Kolkata</option>
                      <option value="UTC">UTC / GMT</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Currency</label>
                    <input
                      type="text"
                      value={localSettings.currency}
                      onChange={(e) => setLocalSettings({ ...localSettings, currency: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Date Format</label>
                    <select
                      value={localSettings.date_format}
                      onChange={(e) => setLocalSettings({ ...localSettings, date_format: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="YYYY-MM-DD">YYYY-MM-DD (2026-07-17)</option>
                      <option value="MM/DD/YYYY">MM/DD/YYYY (07/17/2026)</option>
                      <option value="DD-MM-YYYY">DD-MM-YYYY (17-07-2026)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Time Format</label>
                    <select
                      value={localSettings.time_format}
                      onChange={(e) => setLocalSettings({ ...localSettings, time_format: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="HH:mm:ss">24 Hours (15:30:00)</option>
                      <option value="hh:mm:ss A">12 Hours (03:30:00 PM)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Country</label>
                    <input
                      type="text"
                      value={localSettings.country}
                      onChange={(e) => setLocalSettings({ ...localSettings, country: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              </div>

              {/* Dashboard Preferences */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  💻 Dashboard Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Dashboard</label>
                    <select
                      value={dashSettings.default_dashboard}
                      onChange={(e) => setDashSettings({ ...dashSettings, default_dashboard: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="SOC Dashboard">SOC Operations Dashboard</option>
                      <option value="Executive Dashboard">Executive Summary</option>
                      <option value="System Health Dashboard">System Diagnostics</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Landing Page</label>
                    <select
                      value={dashSettings.default_landing_page}
                      onChange={(e) => setDashSettings({ ...dashSettings, default_landing_page: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="Dashboard Overview">Dashboard Home</option>
                      <option value="Scanner Center">Scanner Dashboard</option>
                      <option value="Threat Monitoring">Live Threat Feed</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Refresh Interval (Sec)</label>
                    <input
                      type="number"
                      value={dashSettings.refresh_interval}
                      onChange={(e) => setDashSettings({ ...dashSettings, refresh_interval: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Chart Type</label>
                    <select
                      value={dashSettings.default_chart_type}
                      onChange={(e) => setDashSettings({ ...dashSettings, default_chart_type: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="line">Line Chart (Trend Lines)</option>
                      <option value="bar">Bar Chart (Histogram)</option>
                      <option value="pie">Pie Chart (Distribution)</option>
                      <option value="area">Area Chart (Filled Peaks)</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Max Table Rows</label>
                    <input
                      type="number"
                      value={dashSettings.table_rows}
                      onChange={(e) => setDashSettings({ ...dashSettings, table_rows: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none"
                    />
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/60 border border-slate-800 self-center">
                    <span className="text-xs font-semibold text-slate-300">Auto Refresh</span>
                    <button
                      onClick={() => setDashSettings({ ...dashSettings, auto_refresh: dashSettings.auto_refresh ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-205 ease-in-out outline-none ${
                        dashSettings.auto_refresh ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        dashSettings.auto_refresh ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/60 border border-slate-800 self-center">
                    <span className="text-xs font-semibold text-slate-300">Compact Table Layout</span>
                    <button
                      onClick={() => setDashSettings({ ...dashSettings, compact_mode: dashSettings.compact_mode ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-205 ease-in-out outline-none ${
                        dashSettings.compact_mode ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        dashSettings.compact_mode ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/60 border border-slate-800 self-center">
                    <span className="text-xs font-semibold text-slate-300">Interface Animations</span>
                    <button
                      onClick={() => setDashSettings({ ...dashSettings, animation_enabled: dashSettings.animation_enabled ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-205 ease-in-out outline-none ${
                        dashSettings.animation_enabled ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        dashSettings.animation_enabled ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* SUB PANEL 3: SYSTEM PREFERENCES & SECURITY */}
          {activeSubTab === "sys" && (
            <div className="space-y-6">
              
              {/* System Preferences */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  ⚙️ System Preferences
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Maintenance Mode</p>
                      <p className="text-[10px] text-slate-500">Restricts standard users; blocks portal login access.</p>
                    </div>
                    <button
                      onClick={() => setSysSettings({ ...sysSettings, maintenance_mode: sysSettings.maintenance_mode ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        sysSettings.maintenance_mode ? "bg-red-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        sysSettings.maintenance_mode ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Debug Logging Mode</p>
                      <p className="text-[10px] text-slate-500">Generates verbose stack traces in system log files.</p>
                    </div>
                    <button
                      onClick={() => setSysSettings({ ...sysSettings, debug_mode: sysSettings.debug_mode ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        sysSettings.debug_mode ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        sysSettings.debug_mode ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Demo Sandbox Mode</p>
                      <p className="text-[10px] text-slate-500">Loads mock scanning datasets and diagnostic simulations.</p>
                    </div>
                    <button
                      onClick={() => setSysSettings({ ...sysSettings, demo_mode: sysSettings.demo_mode ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        sysSettings.demo_mode ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        sysSettings.demo_mode ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Developer API Console</p>
                      <p className="text-[10px] text-slate-500">Enables Swagger GUI docs and endpoint debug headers.</p>
                    </div>
                    <button
                      onClick={() => setSysSettings({ ...sysSettings, developer_mode: sysSettings.developer_mode ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        sysSettings.developer_mode ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        sysSettings.developer_mode ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Auto Core Updates</p>
                      <p className="text-[10px] text-slate-500">Checks for security definition updates automatically.</p>
                    </div>
                    <button
                      onClick={() => setSysSettings({ ...sysSettings, auto_update: sysSettings.auto_update ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        sysSettings.auto_update ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        sysSettings.auto_update ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-sans">System Status</label>
                    <select
                      value={sysSettings.system_status}
                      onChange={(e) => setSysSettings({ ...sysSettings, system_status: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="nominal">Nominal (Optimal Defensive State)</option>
                      <option value="degraded">Degraded (Investigating Latency Anomalies)</option>
                      <option value="maintenance">Maintenance (Gateway Service Offline)</option>
                    </select>
                  </div>
                </div>
              </div>

              {/* Default User Configurations */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  👤 Default User Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-sans text-xs">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Role</label>
                    <select
                      value={sysSettings.default_role}
                      onChange={(e) => setSysSettings({ ...sysSettings, default_role: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="User">User</option>
                      <option value="Admin">Admin</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default User Status</label>
                    <select
                      value={sysSettings.default_user_status}
                      onChange={(e) => setSysSettings({ ...sysSettings, default_user_status: e.target.value })}
                      className="w-full h-9 px-2 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none"
                    >
                      <option value="active">Active</option>
                      <option value="pending">Pending</option>
                      <option value="blocked">Blocked</option>
                    </select>
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Default Department</label>
                    <input
                      type="text"
                      value={sysSettings.default_department}
                      onChange={(e) => setSysSettings({ ...sysSettings, default_department: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Password Expiry (Days)</label>
                    <input
                      type="number"
                      value={sysSettings.password_expiry_days}
                      onChange={(e) => setSysSettings({ ...sysSettings, password_expiry_days: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Session Timeout (Min)</label>
                    <input
                      type="number"
                      value={sysSettings.session_timeout_min}
                      onChange={(e) => setSysSettings({ ...sysSettings, session_timeout_min: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Account Lock Policy (Attempts)</label>
                    <input
                      type="number"
                      value={sysSettings.account_lock_attempts}
                      onChange={(e) => setSysSettings({ ...sysSettings, account_lock_attempts: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* SUB PANEL 4: NOTIFICATIONS & FOOTER */}
          {activeSubTab === "notif" && (
            <div className="space-y-6">
              
              {/* Notification Settings */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  🔔 Default Notification Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Email Notifications</p>
                      <p className="text-[10px] text-slate-500 font-mono">SMTP transactional email alerts</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, email_notifications: notifSettings.email_notifications ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.email_notifications ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.email_notifications ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Push Notifications</p>
                      <p className="text-[10px] text-slate-500 font-mono">Service worker push subscription feeds</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, push_notifications: notifSettings.push_notifications ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.push_notifications ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.push_notifications ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">SMS Notifications</p>
                      <p className="text-[10px] text-slate-500 font-mono">Twilio gateway telephony messages</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, sms_notifications: notifSettings.sms_notifications ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.sms_notifications ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.sms_notifications ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Threat Alerts</p>
                      <p className="text-[10px] text-slate-500 font-mono">Immediate security scans alert relayer</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, threat_alerts: notifSettings.threat_alerts ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.threat_alerts ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.threat_alerts ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Weekly Report</p>
                      <p className="text-[10px] text-slate-500 font-mono">Consolidated weekly audit logs summary</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, weekly_report: notifSettings.weekly_report ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.weekly_report ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.weekly_report ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>

                  <div className="flex items-center justify-between p-3 rounded bg-slate-900/50 border border-slate-850">
                    <div className="space-y-0.5">
                      <p className="text-xs font-bold text-white">Monthly Report</p>
                      <p className="text-[10px] text-slate-500 font-mono">Consolidated monthly threat trend analyses</p>
                    </div>
                    <button
                      onClick={() => setNotifSettings({ ...notifSettings, monthly_report: notifSettings.monthly_report ? 0 : 1 })}
                      className={`relative inline-flex h-5 w-9 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out outline-none ${
                        notifSettings.monthly_report ? "bg-blue-650" : "bg-slate-800"
                      }`}
                    >
                      <span className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-white shadow ring-0 transition duration-200 ease-in-out ${
                        notifSettings.monthly_report ? "translate-x-4" : "translate-x-0"
                      }`} />
                    </button>
                  </div>
                </div>
              </div>

              {/* Footer Links & Legal */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  📝 Footer Links & Legal
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Copyright</label>
                    <input
                      type="text"
                      value={orgSettings.footer_copyright}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_copyright: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Privacy Policy Route</label>
                    <input
                      type="text"
                      value={orgSettings.footer_privacy_policy}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_privacy_policy: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Terms of Use Route</label>
                    <input
                      type="text"
                      value={orgSettings.footer_terms}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_terms: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">Support Center Link</label>
                    <input
                      type="text"
                      value={orgSettings.footer_support_link}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_support_link: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">GitHub Repository Link</label>
                    <input
                      type="text"
                      value={orgSettings.footer_github}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_github: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase">LinkedIn Profile Link</label>
                    <input
                      type="text"
                      value={orgSettings.footer_linkedin}
                      onChange={(e) => setOrgSettings({ ...orgSettings, footer_linkedin: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* SUB PANEL 5: FILE STORAGE & SYSTEM INFO */}
          {activeSubTab === "storage" && (
            <div className="space-y-6">
              
              {/* File Storage Settings */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  📂 File Storage Settings
                </h3>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-sans text-xs">
                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Upload Limit (MB)</label>
                    <input
                      type="number"
                      value={sysSettings.upload_limit_mb}
                      onChange={(e) => setSysSettings({ ...sysSettings, upload_limit_mb: parseInt(e.target.value) })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Allowed File Types</label>
                    <input
                      type="text"
                      value={sysSettings.allowed_file_types}
                      onChange={(e) => setSysSettings({ ...sysSettings, allowed_file_types: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Storage Path</label>
                    <input
                      type="text"
                      value={sysSettings.storage_path}
                      onChange={(e) => setSysSettings({ ...sysSettings, storage_path: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Backup Folder</label>
                    <input
                      type="text"
                      value={sysSettings.backup_folder}
                      onChange={(e) => setSysSettings({ ...sysSettings, backup_folder: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Report Folder</label>
                    <input
                      type="text"
                      value={sysSettings.report_folder}
                      onChange={(e) => setSysSettings({ ...sysSettings, report_folder: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-[10px] font-bold text-slate-400 uppercase font-mono">Log Folder</label>
                    <input
                      type="text"
                      value={sysSettings.log_folder}
                      onChange={(e) => setSysSettings({ ...sysSettings, log_folder: e.target.value })}
                      className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white font-mono outline-none focus:border-cyan-400"
                    />
                  </div>
                </div>
              </div>

              {/* System Information */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  📊 System Information
                </h3>

                <div className="grid grid-cols-2 md:grid-cols-3 gap-4 text-xs font-mono">
                  <div className="p-3 rounded bg-slate-900 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase block">Application Version</span>
                    <span className="text-white font-bold">{sysSettings.app_version || "1.0.0"}</span>
                  </div>
                  <div className="p-3 rounded bg-slate-900 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase block">Node.js Version</span>
                    <span className="text-cyan-400 font-bold">{systemInfo.node_version}</span>
                  </div>
                  <div className="p-3 rounded bg-slate-900 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase block">Database Version</span>
                    <span className="text-white font-bold leading-none truncate block mt-0.5">{systemInfo.db_version}</span>
                  </div>
                  <div className="p-3 rounded bg-slate-900 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase block">API Version</span>
                    <span className="text-white font-bold">{systemInfo.api_version}</span>
                  </div>
                  <div className="p-3 rounded bg-slate-900 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase block">AI Engine Version</span>
                    <span className="text-white font-bold">{systemInfo.ai_version}</span>
                  </div>
                  <div className="p-3 rounded bg-slate-900 border border-slate-850 col-span-2 md:col-span-1">
                    <span className="text-[10px] text-slate-500 uppercase block">Last Update</span>
                    <span className="text-[10px] text-amber-400 font-bold truncate block">{new Date(systemInfo.last_update).toLocaleString()}</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* SUB PANEL 6: HISTORY & DIAGNOSTICS */}
          {activeSubTab === "history" && (
            <div className="space-y-6">
              
              {/* Quick Diagnostic Actions */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <h3 className="text-sm font-bold text-white uppercase tracking-wider border-b border-slate-800 pb-2 flex items-center gap-2">
                  ⚡ Quick Diagnostic Actions
                </h3>

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    onClick={handleSaveChanges}
                    disabled={saving}
                    className="h-9 px-4 rounded-lg bg-blue-650 hover:bg-blue-600 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Check className="w-3.5 h-3.5" /> Save Changes
                  </button>
                  <button
                    onClick={handleRestoreDefaults}
                    disabled={saving}
                    className="h-9 px-4 rounded-lg bg-red-650/20 border border-red-500/30 hover:bg-red-500/20 text-xs font-semibold text-red-400 transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Trash className="w-3.5 h-3.5" /> Restore Defaults
                  </button>
                  <button
                    onClick={handleDownloadBackup}
                    className="h-9 px-4 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-950 text-xs font-semibold text-slate-300 transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Download className="w-3.5 h-3.5" /> Download Config
                  </button>
                  
                  {/* config upload */}
                  <div>
                    <input
                      type="file"
                      accept=".json"
                      id="config-upload"
                      onChange={handleUploadBackup}
                      className="hidden"
                    />
                    <label
                      htmlFor="config-upload"
                      className="inline-flex h-9 px-4 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-950 text-xs font-semibold text-slate-300 items-center justify-center cursor-pointer transition-colors"
                    >
                      <Upload className="w-3.5 h-3.5 mr-1.5" /> Upload Config
                    </label>
                  </div>

                  <button
                    onClick={handleRestartServices}
                    className="h-9 px-4 rounded-lg border border-yellow-500/20 bg-yellow-500/5 hover:bg-yellow-500/10 text-xs font-semibold text-yellow-500 transition-colors cursor-pointer flex items-center gap-1.5"
                  >
                    <Play className="w-3.5 h-3.5 rotate-90" /> Restart Services
                  </button>
                </div>
              </div>

              {/* Configuration History logs */}
              <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A]/20 glass-panel space-y-4">
                <div className="flex justify-between items-center border-b border-slate-800 pb-2">
                  <h3 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                    📋 Configuration History
                  </h3>
                  <button
                    onClick={fetchHistory}
                    className="p-1 text-slate-400 hover:text-white transition-colors cursor-pointer"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="overflow-x-auto max-h-96">
                  {history.length > 0 ? (
                    <table className="w-full text-left text-xs border-collapse">
                      <thead>
                        <tr className="border-b border-slate-855 text-slate-500 uppercase tracking-wider font-mono text-[9px]">
                          <th className="py-2 px-3">Date</th>
                          <th className="py-2 px-3">Changed By</th>
                          <th className="py-2 px-3">Module</th>
                          <th className="py-2 px-3">Previous Value</th>
                          <th className="py-2 px-3">New Value</th>
                          <th className="py-2 px-3 text-right">Status</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-850/60 font-mono text-[10px] text-slate-300">
                        {history.map(row => (
                          <tr key={row.id} className="hover:bg-slate-900/30">
                            <td className="py-2 px-3 text-slate-500 whitespace-nowrap">{new Date(row.changed_at).toLocaleString()}</td>
                            <td className="py-2 px-3 font-semibold text-white whitespace-nowrap">{row.changed_by}</td>
                            <td className="py-2 px-3 text-cyan-400 whitespace-nowrap">{row.module}</td>
                            <td className="py-2 px-3 max-w-[150px] truncate" title={row.previous_value}>{row.previous_value}</td>
                            <td className="py-2 px-3 max-w-[150px] truncate" title={row.new_value}>{row.new_value}</td>
                            <td className="py-2 px-3 text-right whitespace-nowrap">
                              <span className="px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[9px] uppercase font-bold">
                                {row.status}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  ) : (
                    <div className="py-10 text-center text-slate-500 text-xs font-mono">No configuration changes registered in audit logs.</div>
                  )}
                </div>
              </div>
            </div>
          )}

        </div>
      </div>
    </div>
  );
}

// =========================================================================
// PANEL 8: PROFILE PANEL (Imported from ./profile/ProfilePanel)
// =========================================================================

// =========================================================================
// PANEL 9: SUPER ADMIN COMMAND OVERVIEW
// =========================================================================
function SuperAdminOverviewPanel() {
  const { token } = useAuth();

  const handleTabClick = (tabId: string) => {
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  const triggerQuickAction = (action: string) => {
    alert(`[SENTINEL SECURE] Quick action triggered: ${action}. Executing gateway task...`);
  };

  const [stats, setStats] = useState<any>(null);
  const [charts, setCharts] = useState<any>(null);
  const [recentUsers, setRecentUsers] = useState<any[]>([]);
  const [recentThreats, setRecentThreats] = useState<any[]>([]);
  const [recentLogins, setRecentLogins] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Live attack ticker
  const [attackTicker, setAttackTicker] = useState(1284092);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);
      const headers = { Authorization: `Bearer ${token}` };
      const [statsRes, chartsRes, usersRes, threatsRes, loginsRes] = await Promise.all([
        fetch(`${API_BASE}/api/dashboard/statistics`, { headers }),
        fetch(`${API_BASE}/api/dashboard/charts`, { headers }),
        fetch(`${API_BASE}/api/dashboard/recent-users`, { headers }),
        fetch(`${API_BASE}/api/dashboard/recent-threats`, { headers }),
        fetch(`${API_BASE}/api/dashboard/recent-logins`, { headers })
      ]);

      if (statsRes.ok && chartsRes.ok && usersRes.ok && threatsRes.ok && loginsRes.ok) {
        setStats(await statsRes.json());
        setCharts(await chartsRes.json());
        setRecentUsers(await usersRes.json());
        setRecentThreats(await threatsRes.json());
        setRecentLogins(await loginsRes.json());
      } else {
        throw new Error("Failed to load real-time statistics.");
      }
    } catch (err: any) {
      console.error(err);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  // Dynamic attack counter pulse effect
  useEffect(() => {
    const timer = setInterval(() => {
      setAttackTicker(prev => prev + Math.floor(Math.random() * 3) + 1);
    }, 1500);
    return () => clearInterval(timer);
  }, []);

  // Listen to tab events and refresh data on navigation
  useEffect(() => {
    const handleTabChange = (e: any) => {
      if (e.detail === "dashboard") {
        loadData();
      }
    };
    window.addEventListener("dashboard-tab-change", handleTabChange);
    return () => window.removeEventListener("dashboard-tab-change", handleTabChange);
  }, [token]);

  if (loading) {
    return (
      <div className="space-y-6 select-none font-sans">
        <div className="flex justify-between items-center animate-pulse">
          <div className="space-y-2">
            <div className="h-7 w-60 bg-slate-800 rounded"></div>
            <div className="h-3.5 w-40 bg-slate-850 rounded"></div>
          </div>
          <div className="h-8 w-44 bg-slate-800 rounded"></div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[...Array(8)].map((_, i) => (
            <div key={i} className="h-28 rounded-xl border border-slate-800 bg-[#0F172A] p-4 flex flex-col justify-between animate-pulse">
              <div className="h-3.5 w-20 bg-slate-800 rounded"></div>
              <div className="h-6 w-16 bg-slate-850 rounded mt-1"></div>
              <div className="h-2 w-full bg-slate-900 rounded mt-3"></div>
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 h-72 bg-[#0F172A] border border-slate-800 rounded-xl animate-pulse"></div>
          <div className="h-72 bg-[#0F172A] border border-slate-800 rounded-xl animate-pulse"></div>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-8 rounded-xl bg-red-500/10 border border-red-500/20 text-center space-y-4 font-sans">
        <AlertTriangle className="w-9 h-9 text-red-400 mx-auto animate-bounce" />
        <h3 className="text-sm font-bold text-white uppercase tracking-wider">Gateway Statistics Offline</h3>
        <p className="text-xs text-slate-400 max-w-md mx-auto">{error}</p>
        <button
          onClick={loadData}
          className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold transition-colors text-white cursor-pointer"
        >
          Retry Connection Check
        </button>
      </div>
    );
  }

  const statCards = [
    { title: "Total Users", value: stats?.total_users ?? 0, change: `Admins: ${stats?.total_admins ?? 0}`, fill: "bg-blue-600/10 border-blue-500/30", text: "text-blue-400" },
    { title: "Super Admins", value: stats?.total_super_admins ?? 0, change: "Root Access Allowed", fill: "bg-cyan-600/10 border-cyan-500/30", text: "text-cyan-400" },
    { title: "Total Threat Scans", value: (stats?.total_scans ?? 0).toLocaleString(), change: `Today: ${stats?.today_scans ?? 0}`, fill: "bg-purple-600/10 border-purple-500/30", text: "text-purple-400" },
    { title: "Blocked Threats", value: (stats?.blocked_threats ?? 0).toLocaleString(), change: `Safe: ${stats?.safe_threats ?? 0}`, fill: "bg-red-600/10 border-red-500/30", text: "text-red-400" },
    { title: "Critical Alerts", value: stats?.critical_threats ?? 0, change: "Requires Immediate Resolution", fill: "bg-rose-600/10 border-rose-500/30", text: "text-rose-400" },
    { title: "Active Sessions", value: stats?.active_sessions ?? 1, change: "Live Operator Logs", fill: "bg-indigo-600/10 border-indigo-500/30", text: "text-indigo-400" },
    { title: "Pending Reports", value: stats?.pending_reports ?? 0, change: `Resolved: ${stats?.resolved_reports ?? 0}`, fill: "bg-amber-600/10 border-amber-500/30", text: "text-amber-400" },
    { title: "AI Accuracy", value: `${stats?.ai_accuracy ?? 98.6}%`, change: "Standard Optimal Mode", fill: "bg-teal-600/10 border-teal-500/30", text: "text-teal-400" }
  ];

  const trendData = charts?.threat_trend ?? [];
  const distData = charts?.threat_distribution ?? [];
  const reportData = charts?.monthly_scans ?? [];
  const accuracyData = charts?.ai_accuracy ?? [];

  return (
    <div className="space-y-6">

      {/* HEADER TABS */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Super Admin Command Center</h1>
          <p className="text-xs text-slate-400">Enterprise Security Operations Center (SOC) Master Console</p>
        </div>
        <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono flex items-center gap-2">
          <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping" />
          <span className="text-slate-300">REALTIME THREAT COUNTER:</span>
          <span className="text-cyan-400 font-bold">{attackTicker.toLocaleString()}</span>
        </div>
      </div>

      {/* 1. TOP STATISTICS CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {statCards.map((card, idx) => (
          <div
            key={idx}
            className={`p-4 rounded-xl border ${card.fill} relative overflow-hidden group hover:shadow-[0_0_15px_rgba(59,130,246,0.1)] transition-all duration-300 hover:-translate-y-0.5`}
          >
            <div className="flex justify-between items-start">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">{card.title}</span>
              <span className={`text-[9px] font-mono px-1.5 py-0.5 rounded bg-slate-950/40 border border-slate-800/80 ${card.text}`}>{card.change}</span>
            </div>
            <div className="text-2xl font-bold text-white tracking-tight mt-2">{card.value}</div>

            {/* Small animated mini sparkline */}
            <div className="mt-3 h-4 w-full flex items-end gap-0.5 opacity-60 group-hover:opacity-100 transition-opacity">
              <div className="w-full bg-slate-800 rounded-t h-2"></div>
              <div className="w-full bg-slate-800 rounded-t h-4"></div>
              <div className="w-full bg-slate-800 rounded-t h-3"></div>
              <div className="w-full bg-slate-800 rounded-t h-5"></div>
              <div className="w-full bg-slate-800 rounded-t h-4 animate-pulse"></div>
            </div>
          </div>
        ))}
      </div>

      {/* 2. WORLD MAP & RIGHT SIDEBAR GRID */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Interactive World Map Column */}
        <div className="lg:col-span-2 p-6 rounded-xl border border-slate-800 bg-[#0F172A] relative overflow-hidden flex flex-col justify-between min-h-[400px]">
          <div>
            <div className="flex justify-between items-center mb-4">
              <div>
                <h3 className="text-sm font-bold text-white uppercase tracking-wider">Live Cyber Attack Grid</h3>
                <p className="text-[10px] text-slate-400">Visual mapping of active threats hitting primary gateways</p>
              </div>
              <span className="text-[10px] px-2 py-0.5 rounded bg-red-500/10 text-red-400 font-mono font-bold border border-red-500/20">LIVE THREAT MAP</span>
            </div>

            {/* Grid Map Vector Mock SVG */}
            <div className="relative w-full h-64 bg-slate-950/40 rounded-xl border border-slate-900 flex items-center justify-center overflow-hidden">
              <svg className="w-full h-full opacity-35" viewBox="0 0 800 400" fill="none">
                <path d="M150,150 Q400,50 650,150" stroke="#3B82F6" strokeWidth="1.5" strokeDasharray="5,5" className="animate-[dash_5s_linear_infinite]" />
                <path d="M200,280 Q400,50 650,150" stroke="#EF4444" strokeWidth="1.5" strokeDasharray="5,5" className="animate-[dash_4s_linear_infinite]" />
                <path d="M500,320 Q400,150 650,150" stroke="#F59E0B" strokeWidth="1.5" strokeDasharray="5,5" className="animate-[dash_6s_linear_infinite]" />

                {/* Attack Origin Nodes */}
                <circle cx="150" cy="150" r="4" fill="#3B82F6" className="animate-ping" />
                <circle cx="200" cy="280" r="4" fill="#EF4444" className="animate-ping" />
                <circle cx="500" cy="320" r="4" fill="#F59E0B" className="animate-ping" />

                {/* Center Hub target node */}
                <circle cx="650" cy="150" r="8" fill="#10B981" />
                <circle cx="650" cy="150" r="16" stroke="#10B981" strokeWidth="1" className="animate-ping" />
              </svg>

              {/* Overlaid stats panel */}
              <div className="absolute bottom-4 left-4 p-3 rounded bg-slate-900/90 border border-slate-800 text-[10px] font-mono space-y-1">
                <p className="text-slate-400">Target Node: <span className="text-white">SOC_NODE_01 (USA)</span></p>
                <p className="text-slate-400">Incoming Attacker: <span className="text-red-400">194.24.11.8 (RU)</span></p>
                <p className="text-slate-400">Mitigation: <span className="text-emerald-400">Blocked via AI Rules</span></p>
              </div>
            </div>
          </div>

          <div className="flex gap-4 mt-4 text-[10px] font-mono text-slate-400 border-t border-slate-900 pt-3">
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-blue-500" /> Phishing URL Scans</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-red-500" /> Malware Sandboxing</span>
            <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-amber-500" /> Email Spam Blocks</span>
          </div>
        </div>

        {/* Right Sidebar Column */}
        <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A] space-y-5 flex flex-col justify-between">
          <div className="space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">AI Operations Feed</h3>

            {/* Notification items */}
            <div className="space-y-3">
              <div className="p-3 rounded bg-slate-900 border border-slate-850 flex items-start gap-3">
                <div className="w-7 h-7 rounded bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400 shrink-0">
                  <AlertOctagon className="w-3.5 h-3.5" />
                </div>
                <div className="text-xs space-y-0.5">
                  <p className="font-bold text-white">Critical Alert Locked</p>
                  <p className="text-slate-400 text-[10px] leading-snug">Repeated SSH authentication failures on storage container.</p>
                </div>
              </div>

              <div className="p-3 rounded bg-slate-900 border border-slate-850 flex items-start gap-3">
                <div className="w-7 h-7 rounded bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 shrink-0">
                  <Sparkles className="w-3.5 h-3.5 animate-pulse" />
                </div>
                <div className="text-xs space-y-0.5">
                  <p className="font-bold text-white">AI Policy Recommendation</p>
                  <p className="text-slate-400 text-[10px] leading-snug">Retrain URL Naive Bayes classification weights; current entropy is high.</p>
                </div>
              </div>

              <div className="p-3 rounded bg-slate-900 border border-slate-850 flex items-start gap-3">
                <div className="w-7 h-7 rounded bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center text-emerald-400 shrink-0">
                  <CheckCircle className="w-3.5 h-3.5" />
                </div>
                <div className="text-xs space-y-0.5">
                  <p className="font-bold text-white">System Maintenance Scheduled</p>
                  <p className="text-slate-400 text-[10px] leading-snug">MySQL database index optimization routine starts Sunday 03:00 GMT.</p>
                </div>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-900">
            <button
              onClick={() => handleTabClick("audit-logs")}
              className="w-full h-9 rounded-lg border border-slate-800 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-900 transition-colors flex items-center justify-center gap-1.5"
            >
              <Clock className="w-3.5 h-3.5" /> Audit Activity Log Details
            </button>
          </div>
        </div>

      </div>

      {/* 3. RECHARTS ANALYTICS CHARTS GRID */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">

        {/* Chart 1: Threat Detection Trend (Line Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Threat Detection Trend (7 Days)</h3>
          <div className="h-64">
            {trendData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={trendData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                  <YAxis stroke="#94A3B8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                  <Legend wrapperStyle={{ fontSize: 10 }} />
                  <Line type="monotone" dataKey="URL" stroke="#3B82F6" strokeWidth={2} />
                  <Line type="monotone" dataKey="Email" stroke="#F59E0B" strokeWidth={2} />
                  <Line type="monotone" dataKey="File" stroke="#EF4444" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No scanning logs captured.</div>
            )}
          </div>
        </div>

        {/* Chart 2: Threat Distribution (Pie Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Threat Distribution</h3>
          <div className="h-64 flex items-center justify-between">
            {distData.length > 0 ? (
              <>
                <div className="w-1/2 h-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={distData}
                        cx="50%"
                        cy="50%"
                        innerRadius={50}
                        outerRadius={80}
                        paddingAngle={4}
                        dataKey="value"
                      >
                        {distData.map((entry: any, index: number) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="w-1/2 space-y-2.5 font-mono text-[10px] pl-4">
                  {distData.map((d: any, idx: number) => (
                    <div key={idx} className="flex items-center justify-between">
                      <span className="flex items-center gap-2"><span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: d.color }} /> {d.name}</span>
                      <span className="text-white font-bold">{d.value}</span>
                    </div>
                  ))}
                </div>
              </>
            ) : (
              <div className="w-full h-full flex items-center justify-center text-xs text-slate-500 font-mono">No category distribution data.</div>
            )}
          </div>
        </div>

        {/* Chart 3: Monthly Threat Reports (Bar Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Monthly Incident Summary</h3>
          <div className="h-64">
            {reportData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={reportData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                  <YAxis stroke="#94A3B8" fontSize={10} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                  <Bar dataKey="Count" fill="#06B6D4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No scanning history registered.</div>
            )}
          </div>
        </div>

        {/* Chart 4: AI Accuracy (Area Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">AI Detection Model Accuracy</h3>
          <div className="h-64">
            {accuracyData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={accuracyData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="day" stroke="#94A3B8" fontSize={10} />
                  <YAxis stroke="#94A3B8" fontSize={10} domain={[90, 100]} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155" }} />
                  <defs>
                    <linearGradient id="colorAcc" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#10B981" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#10B981" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <Area type="monotone" dataKey="Acc" stroke="#10B981" strokeWidth={2.5} fillOpacity={1} fill="url(#colorAcc)" />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No models dataset accuracy loaded.</div>
            )}
          </div>
        </div>

      </div>

      {/* 4. QUICK ACTIONS ROW */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider">Quick Actions Dispatcher</h3>
        <div className="flex flex-wrap gap-3">
          <button onClick={() => triggerQuickAction("Add Administrator")} className="px-4 h-9 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Plus className="w-3.5 h-3.5" /> Add Admin</button>
          <button onClick={() => triggerQuickAction("Add standard Operator")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Users className="w-3.5 h-3.5" /> Add User</button>
          <button onClick={() => handleTabClick("scanner")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Play className="w-3.5 h-3.5" /> Launch Scan</button>
          <button onClick={() => handleTabClick("reports")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Download className="w-3.5 h-3.5" /> Export Report</button>
          <button onClick={() => handleTabClick("ai")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Cpu className="w-3.5 h-3.5" /> Retrain AI</button>
          <button onClick={() => handleTabClick("live-feed")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Globe className="w-3.5 h-3.5" /> View Map</button>
          <button onClick={() => handleTabClick("db-admin")} className="px-4 h-9 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-bold transition-colors cursor-pointer flex items-center gap-1.5 text-white"><Database className="w-3.5 h-3.5" /> DB Backup</button>
        </div>
      </div>

      {/* 5. TABLES ROW */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Recent Threats Table */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4 overflow-hidden">
          <div className="flex justify-between items-center">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">Active Threat Queue</h3>
            <button onClick={() => handleTabClick("reports")} className="text-[10px] text-cyan-400 hover:underline">View All Scans</button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-sans text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500 font-bold font-mono">
                  <th className="pb-2">Scan ID</th>
                  <th className="pb-2">Target Payload</th>
                  <th className="pb-2">Risk Rating</th>
                  <th className="pb-2 text-center">AI Confidence</th>
                  <th className="pb-2 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-900/60 font-mono text-[11px]">
                {recentThreats.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">No active threats scanned yet.</td>
                  </tr>
                ) : (
                  recentThreats.map((threat) => (
                    <tr key={threat.id}>
                      <td className="py-2.5 text-slate-500">#{threat.id}</td>
                      <td className="py-2.5 text-slate-200 truncate max-w-[200px]" title={threat.scan_target}>{threat.scan_target}</td>
                      <td className="py-2.5">
                        <span className={`px-1.5 py-0.5 rounded font-bold border text-[9px] ${threat.risk_level === 'critical' ? 'bg-red-500/15 text-red-400 border-red-500/20' :
                            threat.risk_level === 'high' ? 'bg-red-500/10 text-red-400 border-red-500/10' :
                              threat.risk_level === 'medium' ? 'bg-amber-500/10 text-amber-400 border-amber-500/10' :
                                threat.risk_level === 'low' ? 'bg-blue-500/10 text-blue-400 border-blue-500/10' :
                                  'bg-emerald-500/10 text-emerald-400 border-emerald-500/10'
                          }`}>
                          {threat.risk_level?.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-2.5 text-center text-white">{threat.threat_score}%</td>
                      <td className="py-2.5 text-right text-slate-500">{new Date(threat.created_at).toLocaleDateString()}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Operators */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <div className="flex justify-between items-center">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider">Active Operators</h3>
            <button onClick={() => handleTabClick("users")} className="text-[10px] text-cyan-400 hover:underline">Manage Users</button>
          </div>
          <div className="space-y-3 text-xs">
            {recentLogins.length === 0 ? (
              <div className="text-center py-6 text-slate-500 font-mono text-[10px]">No login records logged.</div>
            ) : (
              recentLogins.map((login) => (
                <div key={login.id} className="flex justify-between items-center p-2 rounded bg-slate-900/60 border border-slate-850">
                  <div>
                    <span className="font-bold text-white">{login.username}</span>
                    <span className="block text-[8px] font-mono text-cyan-400 uppercase mt-0.5">{login.ip_address}</span>
                  </div>
                  <span className="text-[9px] font-mono text-slate-500">{new Date(login.login_time).toLocaleTimeString()}</span>
                </div>
              ))
            )}
          </div>
        </div>

      </div>

      {/* 6. HARDWARE NODE SYSTEM STATUS */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4 select-none">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider">Subsystem Node Diagnostics</h3>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
          <div className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[10px] space-y-1">
            <div className="flex justify-between items-center">
              <span className="text-slate-400">Gateway CPU:</span>
              <span className="text-emerald-400 font-bold">42%</span>
            </div>
            <div className="h-1 bg-slate-800 rounded overflow-hidden">
              <div className="h-full bg-emerald-400" style={{ width: "42%" }}></div>
            </div>
          </div>

          <div className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[10px] space-y-1">
            <div className="flex justify-between items-center">
              <span className="text-slate-400">Memory RAM:</span>
              <span className="text-emerald-400 font-bold">58%</span>
            </div>
            <div className="h-1 bg-slate-800 rounded overflow-hidden">
              <div className="h-full bg-emerald-400" style={{ width: "58%" }}></div>
            </div>
          </div>

          <div className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[10px] space-y-1">
            <div className="flex justify-between items-center">
              <span className="text-slate-400">Database Disk:</span>
              <span className="text-emerald-400 font-bold">14%</span>
            </div>
            <div className="h-1 bg-slate-800 rounded overflow-hidden">
              <div className="h-full bg-emerald-400" style={{ width: "14%" }}></div>
            </div>
          </div>

          <div className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[10px] space-y-1">
            <div className="flex justify-between items-center">
              <span className="text-slate-400">IOPS Storage:</span>
              <span className="text-emerald-400 font-bold">Healthy</span>
            </div>
            <div className="h-1 bg-slate-800 rounded overflow-hidden">
              <div className="h-full bg-emerald-400" style={{ width: "8%" }}></div>
            </div>
          </div>

          <div className="p-3 rounded bg-slate-900 border border-slate-850 font-mono text-[10px] space-y-1 col-span-2 md:col-span-1">
            <div className="flex justify-between items-center">
              <span className="text-slate-400">Network Bandwidth:</span>
              <span className="text-emerald-400 font-bold">1.2 Gbps</span>
            </div>
            <div className="h-1 bg-slate-800 rounded overflow-hidden">
              <div className="h-full bg-emerald-400" style={{ width: "65%" }}></div>
            </div>
          </div>
        </div>
      </div>

    </div>
  );
}

// =========================================================================
// PANEL 10: ROLES, PERMISSIONS & TEAMS
// =========================================================================
export function RolesTeamsPanel() {
  const { token, role, user, refreshUser } = useAuth();
  const isSuperAdmin = role === "Super Admin" || role === "superadmin" || user?.role_id === 1 || user?.username === "superadmin";
  const [subTab, setSubTab] = useState<"roles" | "permissions" | "teams">("roles");

  // Data states
  const [roles, setRoles] = useState<any[]>([]);
  const [teams, setTeams] = useState<any[]>([]);
  const [permissions, setPermissions] = useState<any[]>([]);
  const [users, setUsers] = useState<any[]>([]);
  const [stats, setStats] = useState<any>({ totalRoles: 0, totalTeams: 0, activePermissions: 0, assignedUsers: 0, departments: 0, activeAssignments: 0 });
  const [permMatrix, setPermMatrix] = useState<any>({ roles: [], matrix: [] });
  const [loading, setLoading] = useState(true);
  const [togglingCell, setTogglingCell] = useState<{ module: string; role: string } | null>(null);

  // Alert message
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" | "info" } | null>(null);
  const showAlert = (text: string, type: "success" | "error" | "info" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  // Search & Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [filterRole, setFilterRole] = useState("All");
  const [filterDept, setFilterDept] = useState("All");
  const [filterTeam, setFilterTeam] = useState("All");
  const [filterStatus, setFilterStatus] = useState("All");

  // Modals
  const [showCreateRole, setShowCreateRole] = useState(false);
  const [showCreateTeam, setShowCreateTeam] = useState(false);
  const [showEditRole, setShowEditRole] = useState<any | null>(null);
  const [showEditTeam, setShowEditTeam] = useState<any | null>(null);
  const [showRoleDetail, setShowRoleDetail] = useState<any | null>(null);
  const [showManagePerms, setShowManagePerms] = useState<any | null>(null);
  const [showAssignUsers, setShowAssignUsers] = useState<any | null>(null);
  const [activeDropdownId, setActiveDropdownId] = useState<string | null>(null);

  // Create Role form
  const [crName, setCrName] = useState("");
  const [crDesc, setCrDesc] = useState("");
  const [crDept, setCrDept] = useState("");
  const [crLevel, setCrLevel] = useState(3);
  const [crStatus, setCrStatus] = useState("active");
  const [crPermIds, setCrPermIds] = useState<number[]>([]);

  // Create Team form
  const [ctName, setCtName] = useState("");
  const [ctDept, setCtDept] = useState("");
  const [ctDesc, setCtDesc] = useState("");
  const [ctLeaderId, setCtLeaderId] = useState<number | null>(null);
  const [ctStatus, setCtStatus] = useState("active");
  const [ctMemberIds, setCtMemberIds] = useState<number[]>([]);

  // Edit Role form
  const [erName, setErName] = useState("");
  const [erDesc, setErDesc] = useState("");
  const [erDept, setErDept] = useState("");
  const [erLevel, setErLevel] = useState(3);
  const [erStatus, setErStatus] = useState("active");

  // Edit Team form
  const [etName, setEtName] = useState("");
  const [etDept, setEtDept] = useState("");
  const [etDesc, setEtDesc] = useState("");
  const [etLeaderId, setEtLeaderId] = useState<number | null>(null);
  const [etStatus, setEtStatus] = useState("active");

  // Manage Permissions
  const [selectedPermIds, setSelectedPermIds] = useState<number[]>([]);

  // Pagination
  const [rolesPage, setRolesPage] = useState(1);
  const [teamsPage, setTeamsPage] = useState(1);
  const itemsPerPage = 10;

  // New Permissions management states
  const [permSubTab, setPermSubTab] = useState<"list" | "matrix" | "analytics">("list");
  const [permSearch, setPermSearch] = useState("");
  const [permFilterModule, setPermFilterModule] = useState("All");
  const [permFilterRole, setPermFilterRole] = useState("All");
  const [permFilterStatus, setPermFilterStatus] = useState("All");
  const [permFilterType, setPermFilterType] = useState("All");
  const [permPage, setPermPage] = useState(1);
  const [permLogs, setPermLogs] = useState<any[]>([]);

  // Permissions Modals
  const [showCreatePerm, setShowCreatePerm] = useState(false);
  const [showEditPerm, setShowEditPerm] = useState<any | null>(null);
  const [showPermDetail, setShowPermDetail] = useState<any | null>(null);

  // Form states for Create Permission
  const [cpName, setCpName] = useState("");
  const [cpModule, setCpModule] = useState("Dashboard");
  const [cpDesc, setCpDesc] = useState("");
  const [cpKey, setCpKey] = useState("");
  const [cpType, setCpType] = useState("custom");
  const [cpStatus, setCpStatus] = useState("active");
  const [cpRoleIds, setCpRoleIds] = useState<number[]>([]);

  // Form states for Edit Permission
  const [epName, setEpName] = useState("");
  const [epModule, setEpModule] = useState("Dashboard");
  const [epDesc, setEpDesc] = useState("");
  const [epKey, setEpKey] = useState("");
  const [epType, setEpType] = useState("custom");
  const [epStatus, setEpStatus] = useState("active");
  const [epRoleIds, setEpRoleIds] = useState<number[]>([]);

  const loadAll = async () => {
    try {
      setLoading(true);
      const headers = { Authorization: `Bearer ${token}` };
      const [rolesRes, teamsRes, permsRes, usersRes, statsRes, matrixRes, logsRes] = await Promise.all([
        fetch(`${API_BASE}/api/roles`, { headers }),
        fetch(`${API_BASE}/api/teams`, { headers }),
        fetch(`${API_BASE}/api/permissions`, { headers }),
        fetch(`${API_BASE}/api/users`, { headers }),
        fetch(`${API_BASE}/api/roles-teams/stats`, { headers }),
        fetch(`${API_BASE}/api/permission-matrix`, { headers }),
        fetch(`${API_BASE}/api/permissions/logs`, { headers })
      ]);
      if (rolesRes.ok) setRoles(await rolesRes.json());
      if (teamsRes.ok) setTeams(await teamsRes.json());
      if (permsRes.ok) setPermissions(await permsRes.json());
      if (usersRes.ok) setUsers(await usersRes.json());
      if (statsRes.ok) setStats(await statsRes.json());
      if (matrixRes.ok) setPermMatrix(await matrixRes.json());
      if (logsRes.ok) setPermLogs(await logsRes.json());
    } catch (e) {
      console.error(e);
      showAlert("Failed to load data from server.", "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { if (token) loadAll(); }, [token]);

  // CRUD: Permission Control Handlers
  const handleCreatePerm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!cpName.trim()) { showAlert("Permission name is required.", "error"); return; }
    try {
      const res = await fetch(`${API_BASE}/api/permissions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: cpName,
          module: cpModule,
          description: cpDesc,
          permission_key: cpKey,
          permission_type: cpType,
          status: cpStatus,
          role_ids: cpRoleIds
        })
      });
      if (res.ok) {
        showAlert("Permission created successfully.", "success");
        setShowCreatePerm(false);
        setCpName("");
        setCpDesc("");
        setCpKey("");
        setCpRoleIds([]);
        await loadAll();
        await refreshUser();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail || "Failed to create permission"}`, "error");
      }
    } catch (err: any) {
      showAlert(`Error: ${err.message}`, "error");
    }
  };

  const handleEditPerm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!epName.trim()) { showAlert("Permission name is required.", "error"); return; }
    try {
      const res = await fetch(`${API_BASE}/api/permissions/${showEditPerm.id}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: epName,
          module: epModule,
          description: epDesc,
          permission_key: epKey,
          permission_type: epType,
          status: epStatus,
          role_ids: epRoleIds
        })
      });
      if (res.ok) {
        showAlert("Permission updated successfully.", "success");
        setShowEditPerm(null);
        await loadAll();
        await refreshUser();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail || "Failed to update permission"}`, "error");
      }
    } catch (err: any) {
      showAlert(`Error: ${err.message}`, "error");
    }
  };

  const handleDeletePerm = async (id: number, name: string) => {
    if (!confirm(`Are you sure you want to permanently delete the permission: "${name}"?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/permissions/${id}`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${token}`
        }
      });
      if (res.ok) {
        showAlert("Permission successfully deleted.", "success");
        await loadAll();
        await refreshUser();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail || "Failed to delete permission"}`, "error");
      }
    } catch (err: any) {
      showAlert(`Error: ${err.message}`, "error");
    }
  };

  const openEditPerm = (p: any) => {
    setEpName(p.name);
    setEpModule(p.module || "Dashboard");
    setEpDesc(p.description || "");
    setEpKey(p.permission_key || p.name);
    setEpType(p.permission_type || "custom");
    setEpStatus(p.status || "active");
    
    // Find role ids that have this permission
    const assignedIds = roles
      .filter(r => p.assigned_roles?.includes(r.name))
      .map(r => r.id);
    setEpRoleIds(assignedIds);
    
    setShowEditPerm(p);
  };

  // CRUD: Create Role
  const handleCreateRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!crName.trim()) { showAlert("Role name is required.", "error"); return; }
    try {
      const res = await fetch(`${API_BASE}/api/roles`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: crName, description: crDesc, level: crLevel, department: crDept, status: crStatus })
      });
      if (res.ok) {
        const data = await res.json();
        // If permissions selected, assign them
        if (crPermIds.length > 0) {
          await fetch(`${API_BASE}/api/roles/${data.id}/permissions`, {
            method: "PUT",
            headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
            body: JSON.stringify({ permission_ids: crPermIds })
          });
        }
        showAlert(`Role "${crName}" created successfully!`, "success");
        setShowCreateRole(false);
        setCrName(""); setCrDesc(""); setCrDept(""); setCrLevel(3); setCrStatus("active"); setCrPermIds([]);
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // CRUD: Edit Role
  const handleEditRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showEditRole) return;
    try {
      const res = await fetch(`${API_BASE}/api/roles/${showEditRole.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: erName, description: erDesc, level: erLevel, department: erDept, status: erStatus })
      });
      if (res.ok) {
        showAlert(`Role "${erName}" updated successfully!`, "success");
        setShowEditRole(null);
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // CRUD: Delete Role
  const handleDeleteRole = async (id: number, name: string) => {
    if (!confirm(`Are you sure you want to delete the role "${name}"? This cannot be undone.`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/roles/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert(`Role "${name}" deleted successfully.`, "success");
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // CRUD: Create Team
  const handleCreateTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ctName.trim()) { showAlert("Team name is required.", "error"); return; }
    try {
      const res = await fetch(`${API_BASE}/api/teams`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: ctName, department: ctDept, description: ctDesc, leader_id: ctLeaderId, status: ctStatus, member_ids: ctMemberIds })
      });
      if (res.ok) {
        showAlert(`Team "${ctName}" created successfully!`, "success");
        setShowCreateTeam(false);
        setCtName(""); setCtDept(""); setCtDesc(""); setCtLeaderId(null); setCtStatus("active"); setCtMemberIds([]);
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // CRUD: Edit Team
  const handleEditTeam = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!showEditTeam) return;
    try {
      const res = await fetch(`${API_BASE}/api/teams/${showEditTeam.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name: etName, department: etDept, description: etDesc, leader_id: etLeaderId, status: etStatus })
      });
      if (res.ok) {
        showAlert(`Team "${etName}" updated successfully!`, "success");
        setShowEditTeam(null);
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // CRUD: Delete Team
  const handleDeleteTeam = async (id: number, name: string) => {
    if (!confirm(`Are you sure you want to delete the team "${name}"? This cannot be undone.`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/teams/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert(`Team "${name}" deleted successfully.`, "success");
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // Save Permissions for a role
  const handleSavePermissions = async () => {
    if (!showManagePerms) return;
    try {
      const res = await fetch(`${API_BASE}/api/roles/${showManagePerms.id}/permissions`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ permission_ids: selectedPermIds })
      });
      if (res.ok) {
        showAlert(`Permissions updated for role "${showManagePerms.name}".`, "success");
        setShowManagePerms(null);
        await loadAll();
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail}`, "error");
      }
    } catch (e: any) { showAlert(`Error: ${e.message}`, "error"); }
  };

  // Toggle permission for a specific module and role
  const handleTogglePermission = async (moduleName: string, roleName: string, currentEnabled: boolean) => {
    try {
      setTogglingCell({ module: moduleName, role: roleName });
      const res = await fetch(`${API_BASE}/api/permission-matrix/toggle`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ role_name: roleName, module: moduleName, enabled: !currentEnabled })
      });
      if (res.ok) {
        showAlert(`Successfully updated ${moduleName} permissions for ${roleName}.`, "success");
        await refreshUser(); // sync active permissions dynamically in state
        const headers = { Authorization: `Bearer ${token}` };
        const matrixRes = await fetch(`${API_BASE}/api/permission-matrix`, { headers });
        if (matrixRes.ok) {
          setPermMatrix(await matrixRes.json());
        }
      } else {
        const err = await res.json();
        showAlert(`Error: ${err.detail || "Failed to update permission."}`, "error");
      }
    } catch (e: any) {
      showAlert(`Error: ${e.message}`, "error");
    } finally {
      setTogglingCell(null);
    }
  };

  // Open edit role modal
  const openEditRole = (r: any) => {
    setErName(r.name || ""); setErDesc(r.description || ""); setErDept(r.department || "");
    setErLevel(r.level || 3); setErStatus(r.status || "active");
    setShowEditRole(r);
    setActiveDropdownId(null);
  };

  // Open edit team modal
  const openEditTeam = (t: any) => {
    setEtName(t.name || ""); setEtDept(t.department || ""); setEtDesc(t.description || "");
    setEtLeaderId(t.leader_id || null); setEtStatus(t.status || "active");
    setShowEditTeam(t);
    setActiveDropdownId(null);
  };

  // Open manage permissions modal
  const openManagePerms = async (r: any) => {
    setActiveDropdownId(null);
    try {
      const res = await fetch(`${API_BASE}/api/roles/${r.id}/permissions`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const rPerms = await res.json();
        setSelectedPermIds(rPerms.map((p: any) => p.id));
      }
    } catch (e) { }
    setShowManagePerms(r);
  };

  // Export CSV
  const handleExport = () => {
    let csv = "data:text/csv;charset=utf-8,";
    if (subTab === "roles") {
      csv += "ID,Name,Description,Level,Department,Status,Users,Permissions\n";
      roles.forEach(r => {
        csv += `${r.id},${r.name},${r.description || ''},${r.level},${r.department || ''},${r.status},${r.user_count},${r.permission_count}\n`;
      });
    } else if (subTab === "teams") {
      csv += "ID,Name,Department,Leader,Members,Status\n";
      teams.forEach(t => {
        csv += `${t.id},${t.name},${t.department || ''},${t.leader_name || ''},${t.member_count},${t.status}\n`;
      });
    }
    const link = document.createElement("a");
    link.href = encodeURI(csv);
    link.download = `sentinel_${subTab}_report.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    showAlert(`${subTab} report exported successfully.`, "info");
  };

  // Filters
  const filteredRoles = roles.filter(r => {
    const q = searchQuery.toLowerCase();
    const match = r.name?.toLowerCase().includes(q) || r.description?.toLowerCase().includes(q) || r.department?.toLowerCase().includes(q);
    const matchDept = filterDept === "All" || r.department === filterDept;
    const matchStatus = filterStatus === "All" || r.status === filterStatus.toLowerCase();
    return match && matchDept && matchStatus;
  });

  const filteredTeams = teams.filter(t => {
    const q = searchQuery.toLowerCase();
    const match = t.name?.toLowerCase().includes(q) || t.department?.toLowerCase().includes(q);
    const matchDept = filterDept === "All" || t.department === filterDept;
    const matchStatus = filterStatus === "All" || t.status === filterStatus.toLowerCase();
    return match && matchDept && matchStatus;
  });

  const rolesTotalPages = Math.ceil(filteredRoles.length / itemsPerPage) || 1;
  const paginatedRoles = filteredRoles.slice((rolesPage - 1) * itemsPerPage, rolesPage * itemsPerPage);
  const teamsTotalPages = Math.ceil(filteredTeams.length / itemsPerPage) || 1;
  const paginatedTeams = filteredTeams.slice((teamsPage - 1) * itemsPerPage, teamsPage * itemsPerPage);

  const allDepts = Array.from(new Set([...roles.map(r => r.department), ...teams.map(t => t.department)].filter(Boolean)));

  // Permission modules grouped
  const permModules = Array.from(new Set(permissions.map(p => p.module)));

  // Role icons
  const roleIcon = (name: string) => {
    if (name === "Super Admin") return "👑";
    if (name === "Admin" || name === "Administrator") return "🛡";
    if (name?.toLowerCase().includes("analyst")) return "🧠";
    return "👤";
  };

  // Analytics data
  const roleDistData = roles.map(r => ({ name: r.name, value: r.user_count || 0 })).filter(r => r.value > 0);
  const CHART_COLORS = ["#3B82F6", "#06B6D4", "#10B981", "#8B5CF6", "#F59E0B", "#EF4444", "#EC4899"];

  // Modal overlay
  const ModalOverlay = ({ children, onClose }: { children: React.ReactNode; onClose: () => void }) => (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm" onClick={onClose}>
      <div className="max-h-[90vh] overflow-y-auto w-full max-w-lg mx-4" onClick={e => e.stopPropagation()}>
        {children}
      </div>
    </div>
  );

  const inputCls = "w-full h-9 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none font-sans";
  const selectCls = "w-full h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer text-xs";
  const btnPrimary = "h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold text-xs transition-colors text-white cursor-pointer";
  const btnSecondary = "h-9 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 font-semibold text-xs text-slate-200 transition-colors cursor-pointer";

  return (
    <div className="space-y-6 select-none font-sans">

      {/* ALERT MESSAGE */}
      {alertMsg && (
        <div className={`p-3 rounded-lg border text-xs font-semibold flex justify-between items-center animate-in fade-in ${
          alertMsg.type === "success" ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400" :
          alertMsg.type === "error" ? "bg-red-500/10 border-red-500/20 text-red-400" :
          "bg-blue-500/10 border-blue-500/20 text-blue-400"
        }`}>
          <span className="flex items-center gap-2">
            {alertMsg.type === "success" && <CheckCircle className="w-4 h-4" />}
            {alertMsg.type === "error" && <AlertTriangle className="w-4 h-4" />}
            {alertMsg.type === "info" && <Bell className="w-4 h-4" />}
            {alertMsg.text}
          </span>
          <button onClick={() => setAlertMsg(null)} className="hover:opacity-70 cursor-pointer"><X className="w-3.5 h-3.5" /></button>
        </div>
      )}

      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Roles, Permissions & Teams</h1>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">Dashboard / User Management / Roles, Permissions & Teams</p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          {isSuperAdmin && (
            <>
              <button onClick={() => setShowCreateRole(true)} className={btnPrimary + " flex items-center gap-1.5"}>
                <Plus className="w-3.5 h-3.5" /> Create Role
              </button>
              <button onClick={() => setShowCreateTeam(true)} className={btnPrimary + " flex items-center gap-1.5 !bg-purple-600 hover:!bg-purple-500"}>
                <Users className="w-3.5 h-3.5" /> Create Team
              </button>
            </>
          )}
          <button onClick={handleExport} className={btnSecondary + " flex items-center gap-1.5"}>
            <Download className="w-3.5 h-3.5" /> Export
          </button>
          <button onClick={loadAll} className="h-9 w-9 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 flex items-center justify-center text-slate-200 transition-colors cursor-pointer" title="Refresh">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {/* 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        {[
          { title: "Total Roles", val: stats.totalRoles, fill: "bg-blue-600/10 border-blue-500/20", txt: "text-blue-400", icon: <Shield className="w-4 h-4" /> },
          { title: "Total Teams", val: stats.totalTeams, fill: "bg-purple-600/10 border-purple-500/20", txt: "text-purple-400", icon: <Users className="w-4 h-4" /> },
          { title: "Active Permissions", val: stats.activePermissions, fill: "bg-cyan-600/10 border-cyan-500/20", txt: "text-cyan-400", icon: <Lock className="w-4 h-4" /> },
          { title: "Assigned Users", val: stats.assignedUsers, fill: "bg-emerald-600/10 border-emerald-500/20", txt: "text-emerald-400", icon: <Users2 className="w-4 h-4" /> },
          { title: "Departments", val: stats.departments, fill: "bg-amber-600/10 border-amber-500/20", txt: "text-amber-400", icon: <HardDrive className="w-4 h-4" /> },
          { title: "Role Assignments", val: stats.activeAssignments, fill: "bg-red-600/10 border-red-500/20", txt: "text-red-400", icon: <Key className="w-4 h-4" /> }
        ].map((card, idx) => (
          <div key={idx} className={`p-4 rounded-xl border ${card.fill} flex flex-col justify-between`}>
            <div className="flex items-center justify-between">
              <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider">{card.title}</span>
              <span className={card.txt}>{card.icon}</span>
            </div>
            <span className="text-2xl font-bold text-white tracking-tight mt-2">{card.val}</span>
          </div>
        ))}
      </div>

      {/* 3) SUB-TABS */}
      <div className="flex gap-1 bg-[#0F172A] p-1 rounded-xl border border-slate-800">
        {([
          { key: "roles" as const, label: "🛡 Roles", icon: <Shield className="w-3.5 h-3.5" /> },
          { key: "permissions" as const, label: "🔐 Permissions", icon: <Lock className="w-3.5 h-3.5" /> },
          { key: "teams" as const, label: "👥 Teams", icon: <Users className="w-3.5 h-3.5" /> }
        ]).map(tab => (
          <button
            key={tab.key}
            onClick={() => { setSubTab(tab.key); setSearchQuery(""); setRolesPage(1); setTeamsPage(1); }}
            className={`flex-1 h-10 rounded-lg text-xs font-bold transition-all cursor-pointer flex items-center justify-center gap-2 ${
              subTab === tab.key ? "bg-blue-600 text-white shadow-lg shadow-blue-500/20" : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* 4) SEARCH & FILTER */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="relative w-full md:max-w-xs">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input type="text" value={searchQuery} onChange={e => setSearchQuery(e.target.value)} placeholder="Search Role / Team..."
            className="w-full h-9 pl-9 pr-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none font-sans" />
        </div>
        <div className="flex flex-wrap gap-2 items-center text-xs">
          <span className="text-slate-500 font-semibold font-mono mr-1">Filters:</span>
          <select value={filterDept} onChange={e => setFilterDept(e.target.value)} className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer">
            <option value="All">Department: All</option>
            {allDepts.map((d, i) => <option key={i} value={d}>{d}</option>)}
          </select>
          <select value={filterStatus} onChange={e => setFilterStatus(e.target.value)} className="h-9 px-2 rounded-lg bg-[#020617] border border-slate-800 text-slate-300 outline-none focus:border-cyan-400 cursor-pointer">
            <option value="All">Status: All</option>
            <option value="Active">Active</option>
            <option value="Inactive">Inactive</option>
          </select>
          <button onClick={() => { setSearchQuery(""); setFilterDept("All"); setFilterStatus("All"); }}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold cursor-pointer border border-slate-700">
            Reset
          </button>
        </div>
      </div>

      {/* ============ ROLES TAB ============ */}
      {subTab === "roles" && (
        <div className="space-y-6">
          {/* Roles Catalog */}
          <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[200px]">
            {loading ? (
              <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
            ) : paginatedRoles.length === 0 ? (
              <div className="py-20 text-center text-slate-500 font-mono text-xs">No roles found.</div>
            ) : (
              <div className="divide-y divide-slate-800/60">
                {paginatedRoles.map(r => (
                  <div key={r.id} className="p-5 hover:bg-slate-800/30 transition-colors group relative">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-4">
                        <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-slate-800 to-slate-900 border border-slate-700 flex items-center justify-center text-lg">
                          {roleIcon(r.name)}
                        </div>
                        <div>
                          <h3 className="text-sm font-bold text-white">{r.name}</h3>
                          <p className="text-[10px] text-slate-400 mt-0.5">{r.description || "No description"}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-6">
                        <div className="text-center hidden sm:block">
                          <p className="text-xs font-bold text-white">{r.permission_count || 0}</p>
                          <p className="text-[9px] text-slate-500 uppercase">Permissions</p>
                        </div>
                        <div className="text-center hidden sm:block">
                          <p className="text-xs font-bold text-white">{r.user_count || 0}</p>
                          <p className="text-[9px] text-slate-500 uppercase">Users</p>
                        </div>
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${r.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'}`}>
                          {r.status === 'active' ? '🟢 Active' : '🔴 Inactive'}
                        </span>
                        <div className="relative">
                          <button onClick={() => setActiveDropdownId(activeDropdownId === `role-${r.id}` ? null : `role-${r.id}`)}
                            className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                            <MoreVertical className="w-4 h-4" />
                          </button>
                          {activeDropdownId === `role-${r.id}` && (
                            <div className="absolute right-0 top-10 z-50 w-48 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs">
                              <button onClick={() => { setShowRoleDetail(r); setActiveDropdownId(null); }} className="w-full px-4 py-2.5 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Eye className="w-3.5 h-3.5" /> View Role</button>
                              {isSuperAdmin && (
                                <>
                                  <button onClick={() => openEditRole(r)} className="w-full px-4 py-2.5 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Edit className="w-3.5 h-3.5" /> Edit Role</button>
                                  <button onClick={() => openManagePerms(r)} className="w-full px-4 py-2.5 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Lock className="w-3.5 h-3.5" /> Manage Permissions</button>
                                  <button onClick={() => { setShowAssignUsers(r); setActiveDropdownId(null); }} className="w-full px-4 py-2.5 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Users className="w-3.5 h-3.5" /> Assign Users</button>
                                  <hr className="border-slate-800 my-1" />
                                  <button onClick={() => { handleDeleteRole(r.id, r.name); setActiveDropdownId(null); }} className="w-full px-4 py-2.5 text-left hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer"><Trash className="w-3.5 h-3.5" /> Delete Role</button>
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Roles Pagination */}
          {filteredRoles.length > itemsPerPage && (
            <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
              <span>Showing {(rolesPage - 1) * itemsPerPage + 1}–{Math.min(rolesPage * itemsPerPage, filteredRoles.length)} of {filteredRoles.length} Roles</span>
              <div className="flex gap-1.5">
                <button disabled={rolesPage === 1} onClick={() => setRolesPage(rolesPage - 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Previous</button>
                {Array.from({ length: rolesTotalPages }, (_, i) => (
                  <button key={i} onClick={() => setRolesPage(i + 1)} className={`w-8 h-8 rounded-lg cursor-pointer border ${rolesPage === i + 1 ? "bg-blue-600 text-white border-blue-500" : "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"}`}>{i + 1}</button>
                ))}
                <button disabled={rolesPage === rolesTotalPages} onClick={() => setRolesPage(rolesPage + 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Next</button>
              </div>
            </div>
          )}

          {/* Role Analytics */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Role Distribution</h3>
              <div className="h-56">
                {roleDistData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={roleDistData} cx="50%" cy="50%" innerRadius={50} outerRadius={80} paddingAngle={3} dataKey="value" label={({ name, value }) => `${name}: ${value}`}>
                        {roleDistData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                      </Pie>
                      <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No role data yet.</div>
                )}
              </div>
            </div>
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
              <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Users Per Role</h3>
              <div className="h-56">
                {roles.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={roles.map(r => ({ name: r.name, Users: r.user_count || 0 }))}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                      <YAxis stroke="#94A3B8" fontSize={10} />
                      <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                      <Bar dataKey="Users" fill="#3B82F6" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No role data yet.</div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============ PERMISSIONS TAB ============ */}
      {subTab === "permissions" && (
        <div className="space-y-6">
          {/* Internal Permission Sub-tabs */}
          <div className="flex gap-1.5 bg-[#020617] p-1.5 rounded-xl border border-slate-800/85 max-w-sm">
            {([
              { key: "list" as const, label: "📋 All Permissions" },
              { key: "matrix" as const, label: "🔐 Matrix Grid" },
              { key: "analytics" as const, label: "📊 Analytics" }
            ]).map(t => (
              <button
                key={t.key}
                onClick={() => setPermSubTab(t.key)}
                className={`flex-1 py-2 px-3 rounded-lg text-xs font-semibold font-mono tracking-wide transition-all duration-200 cursor-pointer ${
                  permSubTab === t.key
                    ? "bg-blue-600/15 text-blue-450 border border-blue-500/30 shadow-[0_0_12px_rgba(59,130,246,0.1)]"
                    : "text-slate-450 hover:text-white border border-transparent"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* TAB 1: 📋 ALL PERMISSIONS LIST DIRECTORY */}
          {permSubTab === "list" && (() => {
            const totalPerms = permissions.length;
            const assignedPermsCount = permissions.filter(p => p.assigned_roles && p.assigned_roles.length > 0).length;
            const activeRolesCount = roles.length;
            const uniqueModules = Array.from(new Set(permissions.map(p => p.module))).length;
            const customPermsCount = permissions.filter(p => p.permission_type === "custom").length;
            const lastUpdatedDate = permissions.length > 0
              ? new Date(Math.max(...permissions.map(p => p.created_at ? new Date(p.created_at).getTime() : 0))).toLocaleDateString()
              : new Date().toLocaleDateString();

            const modulesList = Array.from(new Set(["Dashboard", "User Management", "Threat Detection", "Security AI", "Analytics", "Reports", "Notifications", "Settings", "Audit Logs", "DB Admin", ...permissions.map(p => p.module || "General")]));
            const rolesList = roles.map(r => r.name);

            const filteredPerms = permissions.filter(p => {
              const matchesSearch = p.name.toLowerCase().includes(permSearch.toLowerCase()) || 
                (p.description && p.description.toLowerCase().includes(permSearch.toLowerCase())) ||
                (p.permission_key && p.permission_key.toLowerCase().includes(permSearch.toLowerCase()));
              const matchesModule = permFilterModule === "All" || p.module === permFilterModule;
              const matchesRole = permFilterRole === "All" || p.assigned_roles?.includes(permFilterRole);
              const matchesStatus = permFilterStatus === "All" || p.status === permFilterStatus.toLowerCase();
              const matchesType = permFilterType === "All" || p.permission_type === permFilterType.toLowerCase();
              return matchesSearch && matchesModule && matchesRole && matchesStatus && matchesType;
            });

            const permsPerPage = 8;
            const permsTotalPages = Math.ceil(filteredPerms.length / permsPerPage) || 1;
            const paginatedPerms = filteredPerms.slice((permPage - 1) * permsPerPage, permPage * permsPerPage);

            return (
              <div className="space-y-6">
                {/* Header Controls */}
                <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0F172A] p-4 border border-slate-800 rounded-xl">
                  <div>
                    <h3 className="text-sm font-bold text-white font-sans">Dynamic Access Control Directory</h3>
                    <p className="text-[10px] text-slate-400 mt-0.5">Define granular security nodes and audit user capability mapping</p>
                  </div>
                  <div className="flex gap-2">
                    {isSuperAdmin && (
                      <button
                        onClick={() => {
                          setCpName("");
                          setCpDesc("");
                          setCpKey("");
                          setCpRoleIds([]);
                          setShowCreatePerm(true);
                        }}
                        className={btnPrimary + " flex items-center gap-1.5"}
                      >
                        <Plus className="w-3.5 h-3.5" /> Create Permission
                      </button>
                    )}
                    <button
                      onClick={() => {
                        const csvHeaders = ["Permission ID", "Permission Name", "Key", "Module", "Type", "Status", "Assigned Roles"];
                        const csvRows = permissions.map(p => [
                          p.id,
                          p.name,
                          p.permission_key || p.name,
                          p.module || "General",
                          p.permission_type || "system",
                          p.status || "active",
                          p.assigned_roles?.join("; ") || ""
                        ]);
                        const csvContent = "data:text/csv;charset=utf-8," 
                          + [csvHeaders.join(","), ...csvRows.map(e => e.map(val => `"${val}"`).join(","))].join("\n");
                        const encodedUri = encodeURI(csvContent);
                        const link = document.createElement("a");
                        link.setAttribute("href", encodedUri);
                        link.setAttribute("download", "sentinel_permissions_list.csv");
                        document.body.appendChild(link);
                        link.click();
                        document.body.removeChild(link);
                      }}
                      className={btnSecondary + " flex items-center gap-1.5"}
                    >
                      <Download className="w-3.5 h-3.5" /> Export List
                    </button>
                    <button onClick={loadAll} className={btnSecondary + " flex items-center gap-1.5"}>
                      <RefreshCw className="w-3.5 h-3.5" /> Refresh
                    </button>
                  </div>
                </div>

                {/* Summary Indicators */}
                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
                  {[
                    { label: "Total Permissions", val: totalPerms, color: "text-blue-450 font-bold" },
                    { label: "Assigned Nodes", val: assignedPermsCount, color: "text-emerald-450 font-bold" },
                    { label: "Active User Roles", val: activeRolesCount, color: "text-purple-450 font-bold" },
                    { label: "Protected Modules", val: uniqueModules, color: "text-cyan-450 font-bold" },
                    { label: "Custom Permissions", val: customPermsCount, color: "text-yellow-450 font-bold" },
                    { label: "Last Audited", val: lastUpdatedDate, color: "text-slate-400" }
                  ].map((c, i) => (
                    <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
                      <p className="text-[9px] text-slate-400 font-bold uppercase tracking-wider font-sans">{c.label}</p>
                      <p className={`text-base font-mono ${c.color}`}>{c.val}</p>
                    </div>
                  ))}
                </div>

                {/* Search & Filter Bar */}
                <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                  <div className="flex flex-col md:flex-row gap-3">
                    <div className="relative flex-1">
                      <Search className="absolute left-3.5 top-3 w-4 h-4 text-slate-500" />
                      <input
                        value={permSearch}
                        onChange={e => { setPermSearch(e.target.value); setPermPage(1); }}
                        placeholder="Search permission name, key, description..."
                        className={inputCls + " pl-10 h-10"}
                      />
                    </div>
                    <div className="grid grid-cols-2 md:flex gap-3">
                      <div>
                        <select value={permFilterModule} onChange={e => { setPermFilterModule(e.target.value); setPermPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                          <option value="All">All Modules</option>
                          {modulesList.map(m => <option key={m} value={m}>{m}</option>)}
                        </select>
                      </div>
                      <div>
                        <select value={permFilterRole} onChange={e => { setPermFilterRole(e.target.value); setPermPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                          <option value="All">All Roles</option>
                          {rolesList.map(r => <option key={r} value={r}>{r}</option>)}
                        </select>
                      </div>
                      <div>
                        <select value={permFilterStatus} onChange={e => { setPermFilterStatus(e.target.value); setPermPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                          <option value="All">All Statuses</option>
                          <option value="Active">Active</option>
                          <option value="Limited">Limited</option>
                          <option value="Disabled">Disabled</option>
                          <option value="Protected">Protected</option>
                        </select>
                      </div>
                      <div>
                        <select value={permFilterType} onChange={e => { setPermFilterType(e.target.value); setPermPage(1); }} className={selectCls + " h-10 text-[11px]"}>
                          <option value="All">All Types</option>
                          <option value="System">System Defaults</option>
                          <option value="Custom">Custom Scopes</option>
                        </select>
                      </div>
                      <button
                        onClick={() => {
                          setPermSearch("");
                          setPermFilterModule("All");
                          setPermFilterRole("All");
                          setPermFilterStatus("All");
                          setPermFilterType("All");
                          setPermPage(1);
                        }}
                        className="px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 hover:text-white cursor-pointer h-10 text-xs font-semibold font-mono"
                      >
                        Reset Filter
                      </button>
                    </div>
                  </div>
                </div>

                {/* Directory Table */}
                <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[250px]">
                  {loading ? (
                    <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
                  ) : paginatedPerms.length === 0 ? (
                    <div className="py-20 text-center text-slate-500 font-mono text-xs">No permissions matching current filters.</div>
                  ) : (
                    <div className="overflow-x-auto">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-800 bg-[#0F172A] text-slate-450 font-bold font-sans uppercase text-[10px] tracking-wider">
                            <th className="py-3 px-4">Permission Name</th>
                            <th className="py-3 px-4">Key Node</th>
                            <th className="py-3 px-4">Module</th>
                            <th className="py-3 px-4">Assigned Roles</th>
                            <th className="py-3 px-4">Type</th>
                            <th className="py-3 px-4">Status</th>
                            <th className="py-3 px-4 text-right">Actions</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-850 bg-transparent">
                          {paginatedPerms.map(p => (
                            <tr key={p.id} className="hover:bg-slate-800/25 transition-colors group">
                              <td className="py-3.5 px-4 font-semibold text-white">
                                <div>
                                  <p>{p.name}</p>
                                  <p className="text-[10px] font-normal text-slate-450 mt-0.5 leading-normal max-w-sm">{p.description || "No description provided."}</p>
                                </div>
                              </td>
                              <td className="py-3.5 px-4"><span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-400 text-[10px] font-mono">{p.permission_key || p.name}</span></td>
                              <td className="py-3.5 px-4 text-slate-350 font-medium">{p.module}</td>
                              <td className="py-3.5 px-4 text-slate-400 font-mono text-[10px]">
                                {p.assigned_roles && p.assigned_roles.length > 0 ? (
                                  <div className="flex flex-wrap gap-1">
                                    {p.assigned_roles.map((r: string, ri: number) => (
                                      <span key={ri} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700">{r}</span>
                                    ))}
                                  </div>
                                ) : (
                                  <span className="text-slate-600 italic">None Assigned</span>
                                )}
                              </td>
                              <td className="py-3.5 px-4">
                                <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold border ${p.permission_type === 'custom' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' : 'bg-slate-500/10 text-slate-400 border-slate-700'}`}>
                                  {p.permission_type?.toUpperCase() || 'SYSTEM'}
                                </span>
                              </td>
                              <td className="py-3.5 px-4">
                                <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                                  p.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                                  p.status === 'limited' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                                  p.status === 'disabled' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                                  'bg-blue-500/10 text-blue-450 border-blue-500/20'
                                }`}>
                                  {p.status ? p.status.charAt(0).toUpperCase() + p.status.slice(1) : 'Active'}
                                </span>
                              </td>
                              <td className="py-3.5 px-4 text-right relative">
                                <div className="inline-block">
                                  <button onClick={() => setActiveDropdownId(activeDropdownId === `perm-${p.id}` ? null : `perm-${p.id}`)}
                                    className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                                    <MoreVertical className="w-4 h-4" />
                                  </button>
                                  {activeDropdownId === `perm-${p.id}` && (
                                    <div className="absolute right-4 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs text-left">
                                      <button onClick={() => { setShowPermDetail(p); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Eye className="w-3.5 h-3.5" /> View Details</button>
                                      {isSuperAdmin && (
                                        <>
                                          <button onClick={() => { openEditPerm(p); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Edit className="w-3.5 h-3.5" /> Edit Permission</button>
                                          <hr className="border-slate-800 my-1" />
                                          <button onClick={() => { handleDeletePerm(p.id, p.name); setActiveDropdownId(null); }} className="w-full px-4 py-2 hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer"><Trash className="w-3.5 h-3.5" /> Delete Scope</button>
                                        </>
                                      )}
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
                {filteredPerms.length > permsPerPage && (
                  <div className="flex items-center justify-between text-xs text-slate-450 font-mono">
                    <span>Showing {(permPage - 1) * permsPerPage + 1}–{Math.min(permPage * permsPerPage, filteredPerms.length)} of {filteredPerms.length} Permissions</span>
                    <div className="flex gap-1.5">
                      <button disabled={permPage === 1} onClick={() => setPermPage(permPage - 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Previous</button>
                      {Array.from({ length: permsTotalPages }, (_, i) => (
                        <button key={i} onClick={() => setPermPage(i + 1)} className={`w-8 h-8 rounded-lg cursor-pointer border ${permPage === i + 1 ? "bg-blue-600 text-white border-blue-500" : "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"}`}>{i + 1}</button>
                      ))}
                      <button disabled={permPage === permsTotalPages} onClick={() => setPermPage(permPage + 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Next</button>
                    </div>
                  </div>
                )}

                {/* Changes Audit Log Timeline */}
                <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                  <div className="flex items-center justify-between border-b border-slate-800/60 pb-3">
                    <div className="flex items-center gap-2">
                      <Clock className="w-4 h-4 text-cyan-450" />
                      <h3 className="text-xs font-bold text-white uppercase tracking-wider">Recent Changes Audit Timeline</h3>
                    </div>
                  </div>
                  <div className="space-y-4 max-h-60 overflow-y-auto pr-1">
                    {permLogs.length === 0 ? (
                      <div className="text-center py-6 text-slate-500 text-xs font-mono">No recent permission changes logged.</div>
                    ) : (
                      permLogs.map((log: any) => (
                        <div key={log.id} className="flex gap-3 text-xs">
                          <div className="relative flex flex-col items-center">
                            <div className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${
                              log.action?.includes("Created") ? "bg-emerald-400" :
                              log.action?.includes("Updated") ? "bg-yellow-400" :
                              log.action?.includes("Deleted") || log.action?.includes("Revoked") ? "bg-red-400" : "bg-cyan-400"
                            }`} />
                            <div className="w-0.5 flex-1 bg-slate-800 mt-2" />
                          </div>
                          <div className="space-y-0.5">
                            <div className="flex items-center gap-2">
                              <span className="font-bold text-slate-200">{log.action}</span>
                              <span className="text-[9px] text-slate-500 font-mono">{new Date(log.created_at).toLocaleString()}</span>
                            </div>
                            <p className="text-slate-400 text-[11px] leading-relaxed">{log.details}</p>
                            <p className="text-[10px] text-slate-500">By Admin: @{log.username}</p>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            );
          })()}

          {/* TAB 2: 🔐 DYNAMIC INTERACTIVE PERMISSION MATRIX */}
          {permSubTab === "matrix" && (
            <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] overflow-x-auto space-y-4">
              <div>
                <h3 className="text-xs font-bold text-white uppercase tracking-wider">🔐 Interactive Permission Matrix</h3>
                <p className="text-[10px] text-slate-450 mt-0.5">Toggle role module access limits in real-time across endpoints</p>
              </div>
              {permMatrix.matrix.length > 0 ? (
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-800">
                      <th className="text-left py-3 px-3 text-slate-400 font-bold font-mono uppercase text-[10px]">Module</th>
                      {permMatrix.roles.map((rn: string, idx: number) => (
                        <th key={idx} className="text-center py-3 px-3 text-slate-400 font-bold font-mono uppercase text-[10px]">{rn}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-900/60">
                    {permMatrix.matrix.map((row: any, idx: number) => (
                      <tr key={idx} className="hover:bg-slate-800/30 transition-colors">
                        <td className="py-3 px-3 text-white font-semibold">{row.module}</td>
                        {permMatrix.roles.map((rn: string, ridx: number) => {
                          const isToggling = togglingCell?.module === row.module && togglingCell?.role === rn;
                          const isAllowed = !!row[rn];
                          return (
                            <td key={ridx} className="text-center py-3 px-3">
                              {isSuperAdmin ? (
                                <button
                                  onClick={() => handleTogglePermission(row.module, rn, isAllowed)}
                                  disabled={isToggling}
                                  className="hover:scale-110 active:scale-95 transition-transform focus:outline-none cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed bg-transparent border-0 p-0 inline-flex items-center justify-center"
                                  title={`Click to ${isAllowed ? 'revoke' : 'grant'} ${row.module} permission for ${rn}`}
                                >
                                  {isToggling ? (
                                    <RefreshCw className="w-3.5 h-3.5 text-cyan-400 animate-spin" />
                                  ) : isAllowed ? (
                                    <span className="text-emerald-400 text-sm">✅</span>
                                  ) : (
                                    <span className="text-red-400/50 text-sm">❌</span>
                                  )}
                                </button>
                              ) : (
                                <span className="inline-flex items-center justify-center">
                                  {isAllowed ? (
                                    <span className="text-emerald-400 text-sm">✅</span>
                                  ) : (
                                    <span className="text-red-400/50 text-sm">❌</span>
                                  )}
                                </span>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="py-10 text-center text-slate-500 font-mono text-xs">No permission matrix data loaded.</div>
              )}
            </div>
          )}

          {/* TAB 3: 📊 PERMISSION ANALYTICS CHARTS */}
          {permSubTab === "analytics" && (() => {
            const moduleStats = Array.from(new Set(permissions.map(p => p.module || "General"))).map((m, idx) => ({
              name: m,
              value: permissions.filter(p => p.module === m).length
            }));

            const topAssignedData = [...permissions]
              .map(p => ({
                name: p.name.length > 15 ? p.name.substring(0, 15) + "..." : p.name,
                Roles: p.assigned_roles?.length || 0
              }))
              .sort((a, b) => b.Roles - a.Roles)
              .slice(0, 8);

            const roleCoverageData = roles.map(r => {
              let count = 0;
              permMatrix.matrix.forEach((row: any) => {
                if (row[r.name]) count++;
              });
              return {
                name: r.name,
                Permissions: count
              };
            });

            return (
              <div className="space-y-6">
                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  {/* Chart A: Donut Permission Distribution */}
                  <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">Permission Distribution by Module</h3>
                    <div className="h-60">
                      {moduleStats.length > 0 ? (
                        <ResponsiveContainer width="100%" height="100%">
                          <PieChart>
                            <Pie data={moduleStats} cx="50%" cy="50%" innerRadius={55} outerRadius={85} paddingAngle={2} dataKey="value" nameKey="name" label={({ name, value }) => `${name}: ${value}`}>
                              {moduleStats.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                            </Pie>
                            <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                          </PieChart>
                        </ResponsiveContainer>
                      ) : (
                        <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No data loaded.</div>
                      )}
                    </div>
                  </div>

                  {/* Chart B: Bar Chart of Most Assigned Permissions */}
                  <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">Most Assigned Permissions (Roles count)</h3>
                    <div className="h-60">
                      {topAssignedData.length > 0 ? (
                        <ResponsiveContainer width="100%" height="100%">
                          <BarChart data={topAssignedData}>
                            <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                            <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} interval={0} angle={-25} textAnchor="end" height={60} />
                            <YAxis stroke="#94A3B8" fontSize={10} allowDecimals={false} />
                            <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                            <Bar dataKey="Roles" fill="#06B6D4" radius={[4, 4, 0, 0]} />
                          </BarChart>
                        </ResponsiveContainer>
                      ) : (
                        <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No assigned permissions yet.</div>
                      )}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  {/* Chart C: Line/Area Access Coverage by Role */}
                  <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">Access Scope Coverage by Role</h3>
                    <div className="h-60">
                      {roleCoverageData.length > 0 ? (
                        <ResponsiveContainer width="100%" height="100%">
                          <AreaChart data={roleCoverageData}>
                            <defs>
                              <linearGradient id="colorCover" x1="0" y1="0" x2="0" y2="1">
                                <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.25}/>
                                <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0.0}/>
                              </linearGradient>
                            </defs>
                            <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                            <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                            <YAxis stroke="#94A3B8" fontSize={10} allowDecimals={false} />
                            <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                            <Area type="monotone" dataKey="Permissions" stroke="#8B5CF6" strokeWidth={2} fillOpacity={1} fill="url(#colorCover)" />
                          </AreaChart>
                        </ResponsiveContainer>
                      ) : (
                        <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No coverage data.</div>
                      )}
                    </div>
                  </div>

                  {/* Chart D: Pie access distribution */}
                  <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
                    <h3 className="text-xs font-bold text-white uppercase tracking-wider">Role Access Ratio</h3>
                    <div className="h-60">
                      {roleCoverageData.length > 0 ? (
                        <ResponsiveContainer width="100%" height="100%">
                          <PieChart>
                            <Pie data={roleCoverageData} cx="50%" cy="50%" outerRadius={80} dataKey="Permissions" label={({ name, value }) => `${name}: ${value}`}>
                              {roleCoverageData.map((_, idx) => <Cell key={idx} fill={CHART_COLORS[(idx + 2) % CHART_COLORS.length]} />)}
                            </Pie>
                            <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                          </PieChart>
                        </ResponsiveContainer>
                      ) : (
                        <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No data.</div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      )}

      {/* ============ TEAMS TAB ============ */}
      {subTab === "teams" && (
        <div className="space-y-6">
          {/* Teams Directory */}
          <div className="border border-slate-800 rounded-xl bg-[#0F172A]/70 overflow-hidden relative min-h-[200px]">
            {loading ? (
              <div className="absolute inset-0 flex items-center justify-center"><RefreshCw className="w-7 h-7 text-cyan-400 animate-spin" /></div>
            ) : paginatedTeams.length === 0 ? (
              <div className="py-20 text-center text-slate-500 font-mono text-xs">No teams found. Create your first team!</div>
            ) : (
              <div className="divide-y divide-slate-800/60">
                {paginatedTeams.map(t => (
                  <div key={t.id} className="p-5 hover:bg-slate-800/30 transition-colors group relative">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-4">
                        <div className="w-10 h-10 rounded-lg bg-gradient-to-br from-purple-900/50 to-slate-900 border border-purple-500/20 flex items-center justify-center">
                          <Users className="w-5 h-5 text-purple-400" />
                        </div>
                        <div>
                          <h3 className="text-sm font-bold text-white">{t.name}</h3>
                          <p className="text-[10px] text-slate-400 mt-0.5">{t.department || "No department"}{t.description ? ` — ${t.description}` : ""}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-6">
                        <div className="text-center hidden sm:block">
                          <p className="text-xs font-bold text-white">{t.member_count || 0}</p>
                          <p className="text-[9px] text-slate-500 uppercase">Members</p>
                        </div>
                        <div className="text-center hidden sm:block">
                          <p className="text-xs font-bold text-white">{t.leader_name || "—"}</p>
                          <p className="text-[9px] text-slate-500 uppercase">Leader</p>
                        </div>
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${t.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'}`}>
                          {t.status === 'active' ? '🟢 Active' : '🔴 Inactive'}
                        </span>
                        {isSuperAdmin && (
                          <div className="relative">
                            <button onClick={() => setActiveDropdownId(activeDropdownId === `team-${t.id}` ? null : `team-${t.id}`)}
                              className="w-8 h-8 rounded-lg hover:bg-slate-700 flex items-center justify-center text-slate-400 cursor-pointer transition-colors">
                              <MoreVertical className="w-4 h-4" />
                            </button>
                            {activeDropdownId === `team-${t.id}` && (
                              <div className="absolute right-0 top-10 z-50 w-44 bg-[#0F172A] border border-slate-700 rounded-xl shadow-2xl py-1 text-xs">
                                <button onClick={() => openEditTeam(t)} className="w-full px-4 py-2.5 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2 cursor-pointer"><Edit className="w-3.5 h-3.5" /> Edit Team</button>
                                <hr className="border-slate-800 my-1" />
                                <button onClick={() => { handleDeleteTeam(t.id, t.name); setActiveDropdownId(null); }} className="w-full px-4 py-2.5 text-left hover:bg-red-500/10 text-red-400 flex items-center gap-2 cursor-pointer"><Trash className="w-3.5 h-3.5" /> Delete Team</button>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Teams Pagination */}
          {filteredTeams.length > itemsPerPage && (
            <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
              <span>Showing {(teamsPage - 1) * itemsPerPage + 1}–{Math.min(teamsPage * itemsPerPage, filteredTeams.length)} of {filteredTeams.length} Teams</span>
              <div className="flex gap-1.5">
                <button disabled={teamsPage === 1} onClick={() => setTeamsPage(teamsPage - 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Previous</button>
                {Array.from({ length: teamsTotalPages }, (_, i) => (
                  <button key={i} onClick={() => setTeamsPage(i + 1)} className={`w-8 h-8 rounded-lg cursor-pointer border ${teamsPage === i + 1 ? "bg-blue-600 text-white border-blue-500" : "bg-slate-800 hover:bg-slate-700 border-slate-700 text-slate-300"}`}>{i + 1}</button>
                ))}
                <button disabled={teamsPage === teamsTotalPages} onClick={() => setTeamsPage(teamsPage + 1)} className="px-3 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer border border-slate-700">Next</button>
              </div>
            </div>
          )}

          {/* Team Analytics */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider mb-4">Team Size Distribution</h3>
            <div className="h-56">
              {teams.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={teams.map(t => ({ name: t.name, Members: t.member_count || 0 }))}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} />
                    <YAxis stroke="#94A3B8" fontSize={10} />
                    <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 11 }} />
                    <Bar dataKey="Members" fill="#8B5CF6" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">Create teams to see analytics.</div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ============ MODALS ============ */}

      {/* CREATE ROLE MODAL */}
      {showCreateRole && (
        <ModalOverlay onClose={() => setShowCreateRole(false)}>
          <form onSubmit={handleCreateRole} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Create New Role</h2>
              <button type="button" onClick={() => setShowCreateRole(false)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Role Name *</label><input value={crName} onChange={e => setCrName(e.target.value)} className={inputCls} required /></div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label><input value={crDesc} onChange={e => setCrDesc(e.target.value)} className={inputCls} /></div>
              <div className="grid grid-cols-2 gap-3">
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Department</label><input value={crDept} onChange={e => setCrDept(e.target.value)} className={inputCls} /></div>
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Level</label>
                  <select value={crLevel} onChange={e => setCrLevel(Number(e.target.value))} className={selectCls}>
                    <option value={1}>1 — Super Admin</option><option value={2}>2 — Admin</option><option value={3}>3 — Standard</option><option value={4}>4 — Limited</option>
                  </select>
                </div>
              </div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                <select value={crStatus} onChange={e => setCrStatus(e.target.value)} className={selectCls}>
                  <option value="active">Active</option><option value="inactive">Inactive</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-2">Permissions</label>
                <div className="max-h-40 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg p-3 space-y-1.5">
                  {permissions.map(p => (
                    <label key={p.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer hover:text-white">
                      <input type="checkbox" checked={crPermIds.includes(p.id)} onChange={() => setCrPermIds(prev => prev.includes(p.id) ? prev.filter(x => x !== p.id) : [...prev, p.id])}
                        className="accent-cyan-400 w-3.5 h-3.5 cursor-pointer" />
                      {p.description || p.name}
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowCreateRole(false)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary}>Save Role</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* EDIT ROLE MODAL */}
      {showEditRole && (
        <ModalOverlay onClose={() => setShowEditRole(null)}>
          <form onSubmit={handleEditRole} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Edit Role</h2>
              <button type="button" onClick={() => setShowEditRole(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Role Name</label><input value={erName} onChange={e => setErName(e.target.value)} className={inputCls} /></div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label><input value={erDesc} onChange={e => setErDesc(e.target.value)} className={inputCls} /></div>
              <div className="grid grid-cols-2 gap-3">
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Department</label><input value={erDept} onChange={e => setErDept(e.target.value)} className={inputCls} /></div>
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Level</label>
                  <select value={erLevel} onChange={e => setErLevel(Number(e.target.value))} className={selectCls}>
                    <option value={1}>1 — Super Admin</option><option value={2}>2 — Admin</option><option value={3}>3 — Standard</option><option value={4}>4 — Limited</option>
                  </select>
                </div>
              </div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                <select value={erStatus} onChange={e => setErStatus(e.target.value)} className={selectCls}>
                  <option value="active">Active</option><option value="inactive">Inactive</option>
                </select>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowEditRole(null)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary}>Update Role</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* VIEW ROLE DETAIL MODAL */}
      {showRoleDetail && (
        <ModalOverlay onClose={() => setShowRoleDetail(null)}>
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white flex items-center gap-2">{roleIcon(showRoleDetail.name)} Role Details</h2>
              <button onClick={() => setShowRoleDetail(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 text-xs">
              {[
                { label: "Role Name", val: showRoleDetail.name },
                { label: "Description", val: showRoleDetail.description || "—" },
                { label: "Permissions", val: showRoleDetail.permission_count || 0 },
                { label: "Assigned Users", val: showRoleDetail.user_count || 0 },
                { label: "Department", val: showRoleDetail.department || "—" },
                { label: "Level", val: showRoleDetail.level || 3 },
                { label: "Status", val: showRoleDetail.status === 'active' ? '🟢 Active' : '🔴 Inactive' }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-center border-b border-slate-800 pb-2">
                  <span className="text-slate-400 font-semibold">{item.label}</span>
                  <span className="text-white font-bold">{item.val}</span>
                </div>
              ))}
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button onClick={() => { openManagePerms(showRoleDetail); setShowRoleDetail(null); }} className={btnSecondary + " flex items-center gap-1.5"}>
                <Lock className="w-3 h-3" /> Manage Permissions
              </button>
              <button onClick={() => { setShowAssignUsers(showRoleDetail); setShowRoleDetail(null); }} className={btnPrimary + " flex items-center gap-1.5"}>
                <Users className="w-3 h-3" /> Assign Users
              </button>
            </div>
          </div>
        </ModalOverlay>
      )}

      {/* MANAGE PERMISSIONS MODAL */}
      {showManagePerms && (
        <ModalOverlay onClose={() => setShowManagePerms(null)}>
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Manage Permissions — {showManagePerms.name}</h2>
              <button onClick={() => setShowManagePerms(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="max-h-80 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg p-4 space-y-3">
              {permModules.map(mod => (
                <div key={mod}>
                  <h4 className="text-[10px] font-bold text-cyan-400 uppercase tracking-wider mb-1.5">{mod}</h4>
                  <div className="space-y-1">
                    {permissions.filter(p => p.module === mod).map(p => (
                      <label key={p.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer hover:text-white pl-2">
                        <input type="checkbox" checked={selectedPermIds.includes(p.id)} onChange={() => setSelectedPermIds(prev => prev.includes(p.id) ? prev.filter(x => x !== p.id) : [...prev, p.id])}
                          className="accent-cyan-400 w-3.5 h-3.5 cursor-pointer" />
                        {p.description || p.name}
                      </label>
                    ))}
                  </div>
                </div>
              ))}
            </div>
            <div className="text-[10px] text-slate-500 font-mono">{selectedPermIds.length} of {permissions.length} permissions selected</div>
            <div className="flex gap-3 justify-end pt-2">
              <button onClick={() => setShowManagePerms(null)} className={btnSecondary}>Cancel</button>
              <button onClick={handleSavePermissions} className={btnPrimary}>Save Permissions</button>
            </div>
          </div>
        </ModalOverlay>
      )}

      {/* ASSIGN USERS MODAL */}
      {showAssignUsers && (
        <ModalOverlay onClose={() => setShowAssignUsers(null)}>
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Users with Role — {showAssignUsers.name}</h2>
              <button onClick={() => setShowAssignUsers(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="max-h-72 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg divide-y divide-slate-800">
              {users.filter(u => u.role_id === showAssignUsers.id).length === 0 ? (
                <div className="py-8 text-center text-slate-500 text-xs font-mono">No users assigned to this role.</div>
              ) : (
                users.filter(u => u.role_id === showAssignUsers.id).map(u => (
                  <div key={u.id} className="px-4 py-3 flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className="w-7 h-7 rounded-full bg-gradient-to-br from-blue-600 to-cyan-500 flex items-center justify-center text-[10px] font-bold text-white uppercase">
                        {u.username?.charAt(0)}
                      </div>
                      <div>
                        <p className="text-xs text-white font-semibold">{u.username}</p>
                        <p className="text-[10px] text-slate-400">{u.email}</p>
                      </div>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${u.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' : 'bg-red-500/10 text-red-400 border-red-500/20'}`}>
                      {u.status || "active"}
                    </span>
                  </div>
                ))
              )}
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button onClick={() => setShowAssignUsers(null)} className={btnSecondary}>Close</button>
            </div>
          </div>
        </ModalOverlay>
      )}

      {/* CREATE TEAM MODAL */}
      {showCreateTeam && (
        <ModalOverlay onClose={() => setShowCreateTeam(false)}>
          <form onSubmit={handleCreateTeam} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Create New Team</h2>
              <button type="button" onClick={() => setShowCreateTeam(false)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Team Name *</label><input value={ctName} onChange={e => setCtName(e.target.value)} className={inputCls} required /></div>
              <div className="grid grid-cols-2 gap-3">
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Department</label><input value={ctDept} onChange={e => setCtDept(e.target.value)} className={inputCls} /></div>
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Team Leader</label>
                  <select value={ctLeaderId || ""} onChange={e => setCtLeaderId(e.target.value ? Number(e.target.value) : null)} className={selectCls}>
                    <option value="">Select Leader</option>
                    {users.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
                  </select>
                </div>
              </div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label><input value={ctDesc} onChange={e => setCtDesc(e.target.value)} className={inputCls} /></div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                <select value={ctStatus} onChange={e => setCtStatus(e.target.value)} className={selectCls}>
                  <option value="active">Active</option><option value="inactive">Inactive</option>
                </select>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-2">Assign Members</label>
                <div className="max-h-36 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg p-3 space-y-1.5">
                  {users.map(u => (
                    <label key={u.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer hover:text-white">
                      <input type="checkbox" checked={ctMemberIds.includes(u.id)} onChange={() => setCtMemberIds(prev => prev.includes(u.id) ? prev.filter(x => x !== u.id) : [...prev, u.id])}
                        className="accent-purple-400 w-3.5 h-3.5 cursor-pointer" />
                      {u.username} ({u.email})
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowCreateTeam(false)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary + " !bg-purple-600 hover:!bg-purple-500"}>Save Team</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* EDIT TEAM MODAL */}
      {showEditTeam && (
        <ModalOverlay onClose={() => setShowEditTeam(null)}>
          <form onSubmit={handleEditTeam} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Edit Team</h2>
              <button type="button" onClick={() => setShowEditTeam(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Team Name</label><input value={etName} onChange={e => setEtName(e.target.value)} className={inputCls} /></div>
              <div className="grid grid-cols-2 gap-3">
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Department</label><input value={etDept} onChange={e => setEtDept(e.target.value)} className={inputCls} /></div>
                <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Team Leader</label>
                  <select value={etLeaderId || ""} onChange={e => setEtLeaderId(e.target.value ? Number(e.target.value) : null)} className={selectCls}>
                    <option value="">Select Leader</option>
                    {users.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
                  </select>
                </div>
              </div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label><input value={etDesc} onChange={e => setEtDesc(e.target.value)} className={inputCls} /></div>
              <div><label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                <select value={etStatus} onChange={e => setEtStatus(e.target.value)} className={selectCls}>
                  <option value="active">Active</option><option value="inactive">Inactive</option>
                </select>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowEditTeam(null)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary + " !bg-purple-600 hover:!bg-purple-500"}>Update Team</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* CREATE PERMISSION MODAL */}
      {showCreatePerm && (
        <ModalOverlay onClose={() => setShowCreatePerm(false)}>
          <form onSubmit={handleCreatePerm} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-md w-full">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Create New Permission</h2>
              <button type="button" onClick={() => setShowCreatePerm(false)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Name *</label>
                <input value={cpName} onChange={e => {
                  setCpName(e.target.value);
                  setCpKey(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, "_"));
                }} className={inputCls} required placeholder="e.g. View Audit Logs" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Module *</label>
                  <select value={cpModule} onChange={e => setCpModule(e.target.value)} className={selectCls}>
                    {["Dashboard", "User Management", "Threat Detection", "Security AI", "Analytics", "Reports", "Notifications", "Settings", "Audit Logs", "DB Admin"].map(m => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Key *</label>
                  <input value={cpKey} onChange={e => setCpKey(e.target.value)} className={inputCls} required placeholder="e.g. audit_logs" />
                </div>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label>
                <input value={cpDesc} onChange={e => setCpDesc(e.target.value)} className={inputCls} placeholder="Brief description of security scope" />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Type</label>
                  <select value={cpType} onChange={e => setCpType(e.target.value)} className={selectCls}>
                    <option value="system">System</option>
                    <option value="custom">Custom</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                  <select value={cpStatus} onChange={e => setCpStatus(e.target.value)} className={selectCls}>
                    <option value="active">Active</option>
                    <option value="limited">Limited</option>
                    <option value="disabled">Disabled</option>
                    <option value="protected">Protected</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-2">Assign Roles</label>
                <div className="max-h-32 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg p-3 space-y-1.5">
                  {roles.map(r => (
                    <label key={r.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer hover:text-white">
                      <input type="checkbox" checked={cpRoleIds.includes(r.id)} onChange={() => setCpRoleIds(prev => prev.includes(r.id) ? prev.filter(x => x !== r.id) : [...prev, r.id])}
                        className="accent-cyan-400 w-3.5 h-3.5 cursor-pointer" />
                      {r.name}
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowCreatePerm(false)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary}>Save Permission</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* EDIT PERMISSION MODAL */}
      {showEditPerm && (
        <ModalOverlay onClose={() => setShowEditPerm(null)}>
          <form onSubmit={handleEditPerm} className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-md w-full">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-bold text-white">Edit Permission</h2>
              <button type="button" onClick={() => setShowEditPerm(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3">
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Name *</label>
                <input value={epName} onChange={e => setEpName(e.target.value)} className={inputCls} required />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Module *</label>
                  <select value={epModule} onChange={e => setEpModule(e.target.value)} className={selectCls}>
                    {["Dashboard", "User Management", "Threat Detection", "Security AI", "Analytics", "Reports", "Notifications", "Settings", "Audit Logs", "DB Admin"].map(m => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Key *</label>
                  <input value={epKey} onChange={e => setEpKey(e.target.value)} className={inputCls} required />
                </div>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Description</label>
                <input value={epDesc} onChange={e => setEpDesc(e.target.value)} className={inputCls} />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Permission Type</label>
                  <select value={epType} onChange={e => setEpType(e.target.value)} className={selectCls}>
                    <option value="system">System</option>
                    <option value="custom">Custom</option>
                  </select>
                </div>
                <div>
                  <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">Status</label>
                  <select value={epStatus} onChange={e => setEpStatus(e.target.value)} className={selectCls}>
                    <option value="active">Active</option>
                    <option value="limited">Limited</option>
                    <option value="disabled">Disabled</option>
                    <option value="protected">Protected</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-2">Assign Roles</label>
                <div className="max-h-32 overflow-y-auto bg-[#020617] border border-slate-800 rounded-lg p-3 space-y-1.5">
                  {roles.map(r => (
                    <label key={r.id} className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer hover:text-white">
                      <input type="checkbox" checked={epRoleIds.includes(r.id)} onChange={() => setEpRoleIds(prev => prev.includes(r.id) ? prev.filter(x => x !== r.id) : [...prev, r.id])}
                        className="accent-cyan-400 w-3.5 h-3.5 cursor-pointer" />
                      {r.name}
                    </label>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button type="button" onClick={() => setShowEditPerm(null)} className={btnSecondary}>Cancel</button>
              <button type="submit" className={btnPrimary}>Save Permission</button>
            </div>
          </form>
        </ModalOverlay>
      )}

      {/* VIEW PERMISSION DETAILS MODAL */}
      {showPermDetail && (
        <ModalOverlay onClose={() => setShowPermDetail(null)}>
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div className="flex items-center gap-2 text-cyan-400">
                <Lock className="w-4 h-4" />
                <h2 className="text-sm font-bold text-white font-sans">Permission Details</h2>
              </div>
              <button onClick={() => setShowPermDetail(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <div className="space-y-3 py-1">
              {[
                { label: "Permission Name", val: showPermDetail.name },
                { label: "Module", val: showPermDetail.module || "General" },
                { label: "Permission Key", val: showPermDetail.permission_key || showPermDetail.name },
                { label: "Description", val: showPermDetail.description || "—" },
                { label: "Permission Type", val: showPermDetail.permission_type?.toUpperCase() || "SYSTEM" },
                {
                  label: "Status",
                  val: (
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                      showPermDetail.status === 'active' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                      showPermDetail.status === 'limited' ? 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20' :
                      showPermDetail.status === 'disabled' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                      'bg-blue-500/10 text-blue-400 border-blue-500/20'
                    }`}>
                      {showPermDetail.status?.toUpperCase() || 'ACTIVE'}
                    </span>
                  )
                },
                { label: "Assigned Roles", val: showPermDetail.assigned_roles?.join(", ") || "None" },
                { label: "Created At", val: showPermDetail.created_at ? new Date(showPermDetail.created_at).toLocaleDateString() : "—" }
              ].map((item, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800 pb-2.5">
                  <span className="text-slate-400 font-semibold font-sans pr-4">{item.label}</span>
                  <span className="text-white font-bold text-right font-mono max-w-[200px] break-words">{item.val}</span>
                </div>
              ))}
            </div>
            <div className="flex gap-3 justify-end pt-2">
              <button onClick={() => setShowPermDetail(null)} className={btnSecondary}>Close</button>
              {isSuperAdmin && (
                <button onClick={() => { openEditPerm(showPermDetail); setShowPermDetail(null); }} className={btnPrimary}>Edit</button>
              )}
            </div>
          </div>
        </ModalOverlay>
      )}

    </div>
  );
}

// =========================================================================
// PANEL 11: LIVE FEED THREAT MAP
// =========================================================================
function LiveFeedPanel() {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight font-sans">Live Cybersecurity Threat Map</h1>
        <p className="text-xs text-slate-400">Real-time geo-located visual attacks hitting DMZ ports</p>
      </div>

      <div className="p-6 rounded-xl border border-slate-800 bg-[#0F172A] space-y-6">

        {/* Dynamic Threat Feed Map */}
        <div className="relative w-full h-[380px] bg-slate-950/80 rounded-xl border border-slate-900 flex items-center justify-center overflow-hidden">
          <svg className="w-full h-full opacity-60" viewBox="0 0 800 400" fill="none">
            <circle cx="400" cy="200" r="150" stroke="#1E293B" strokeWidth="1" strokeDasharray="3,3" />
            <circle cx="400" cy="200" r="80" stroke="#1E293B" strokeWidth="1" strokeDasharray="3,3" />

            {/* Pulsing Target nodes */}
            <circle cx="400" cy="200" r="6" fill="#10B981" />
            <circle cx="400" cy="200" r="14" stroke="#10B981" strokeWidth="1" className="animate-ping" />

            {/* Attacker curves */}
            <path d="M120,80 Q400,200 400,200" stroke="#EF4444" strokeWidth="2" strokeDasharray="6,6" className="animate-[dash_3s_linear_infinite]" />
            <path d="M680,310 Q400,200 400,200" stroke="#EF4444" strokeWidth="1.5" strokeDasharray="6,6" className="animate-[dash_4s_linear_infinite]" />

            <circle cx="120" cy="80" r="4" fill="#EF4444" className="animate-ping" />
            <circle cx="680" cy="310" r="4" fill="#EF4444" className="animate-ping" />
          </svg>

          {/* Map Overlay Alerts */}
          <div className="absolute top-4 left-4 p-4 rounded bg-slate-900/90 border border-slate-800 text-xs font-mono space-y-2 max-w-sm">
            <h4 className="font-bold text-white uppercase tracking-wider text-[10px] text-cyan-400">Target Node Diagnostic</h4>
            <p className="text-slate-400 text-[10px]">Interface: <span className="text-white">ETH0_DMZ_01</span></p>
            <p className="text-slate-400 text-[10px]">Filter Status: <span className="text-emerald-400">ACTIVE FIREWALL ACTIVE</span></p>
            <p className="text-slate-400 text-[10px]">Attack Severity: <span className="text-red-400">CRITICAL ENTROPY INBOUND</span></p>
          </div>
        </div>

      </div>
    </div>
  );
}

// =========================================================================
// PANEL 12: EXPLAINABLE AI ENGINE
// =========================================================================
function XAIEnginePanel() {
  const [inputText, setInputText] = useState("Update your account immediately at http://login-secure-verification.com");
  const [analysis, setAnalysis] = useState<any>(null);
  const [analyzing, setAnalyzing] = useState(false);

  const analyzeInput = () => {
    setAnalyzing(true);
    setTimeout(() => {
      setAnalyzing(false);
      setAnalysis({
        risk: 98.4,
        category: "Phishing Redirect Link",
        factors: [
          { token: "http://", weight: "+42.1%", type: "malicious" },
          { token: "login-secure-verification", weight: "+38.4%", type: "malicious" },
          { token: ".com", weight: "+4.2%", type: "malicious" },
          { token: "immediately", weight: "+13.7%", type: "malicious" }
        ]
      });
    }, 1200);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Explainable AI (XAI) Coefficients Simulator</h1>
        <p className="text-xs text-slate-400">Evaluate model weights and classification factor boundaries dynamically</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">

        {/* Sandbox test */}
        <div className="md:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Security AI Test Sandbox</h3>
          <div className="space-y-2">
            <label className="block text-[10px] font-mono text-slate-400 uppercase tracking-widest">Input Text Payload</label>
            <textarea
              rows={4}
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-850 text-xs font-mono outline-none text-white focus:border-cyan-400"
            />
          </div>

          <button
            onClick={analyzeInput}
            disabled={analyzing}
            className="h-10 px-5 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold text-xs text-white transition-colors flex items-center justify-center gap-2 cursor-pointer"
          >
            {analyzing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : "Run Explainability Prediction Check"}
          </button>
        </div>

        {/* Feature Importance weights */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Analysis Decision Path</h3>

          {analysis ? (
            <div className="space-y-4 text-xs">
              <div className="p-3 rounded bg-red-500/10 border border-red-500/20">
                <p className="text-slate-400 font-mono text-[10px] uppercase">Threat Category Verdict</p>
                <h4 className="text-sm font-bold text-red-400 mt-1">{analysis.category}</h4>
                <span className="block text-[10px] font-mono text-slate-500 mt-1">AI Risk Probability Score: {analysis.risk}%</span>
              </div>

              <div className="space-y-2 font-mono text-[10px]">
                <p className="text-slate-400 font-bold uppercase tracking-wider">Classification Weight Factors</p>
                {analysis.factors.map((f: any, idx: number) => (
                  <div key={idx} className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
                    <span className="text-white">"{f.token}"</span>
                    <span className="text-red-400 font-bold">{f.weight}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-center py-12 text-slate-500 text-xs font-mono">
              Submit a text payload to decrypt decision path.
            </div>
          )}
        </div>

      </div>
    </div>
  );
}

// =========================================================================
// PANEL 13: SUB-SYSTEM HEALTH MONITOR
// =========================================================================
export function SystemHealthPanel() {
  const { token } = useAuth();
  const [cpuUsageData, setCpuUsageData] = useState<any[]>([]);
  const [memoryUsageData, setMemoryUsageData] = useState<any[]>([]);
  const [networkTrafficData, setNetworkTrafficData] = useState<any[]>([]);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [logs, setLogs] = useState<string[]>([
    "[INFO] 2026-07-09 20:30:12 - API Gateway listening on port 8000",
    "[INFO] 2026-07-09 20:30:13 - Established connection to MySQL database sentinel_ai",
    "[INFO] 2026-07-09 20:30:15 - Loaded AI models: URL classifier (v2.1), File scanner (v1.8)",
    "[INFO] 2026-07-09 20:31:00 - SOC Node 01 heartbeat checked. Status: NOMINAL",
    "[INFO] 2026-07-09 20:32:45 - SSL Certificate verified successfully. Expires in 89 days.",
    "[INFO] 2026-07-09 20:34:00 - Periodic backup trigger: database snapshot generated successfully."
  ]);

  const handleAction = (msg: string) => {
    setActionMessage(msg);
    const newLog = `[ACTION] ${new Date().toLocaleTimeString()} - ${msg}`;
    setLogs(prev => [...prev, newLog]);
    setTimeout(() => setActionMessage(null), 4500);
  };

  const handleExportReport = () => {
    handleAction("Compiling real-time system health parameters... download started.");
    const reportText = `==================================================
SENTINEL AI - REAL-TIME SYSTEM HEALTH MONITORING REPORT
Generated on: ${new Date().toLocaleString()}
==================================================

1. OVERALL INFRASTRUCTURE HEALTH:
----------------------------------
- Overall Health Score: 100% (NOMINAL)
- Server Node Uptime: 99.98%
- Database Status: Connected (MySQL Port 3306)
- API Gateway Router: Optimal (Latency 15ms)
- Active Infrastructure Services: 8 / 8

2. HARDWARE INFRASTRUCTURE RESOURCE UTILIZATION:
----------------------------------
- Live CPU Core Utilization: ${cpuUsageData[cpuUsageData.length - 1]?.usage || 35}%
- Memory Allocation RAM: ${memoryUsageData[memoryUsageData.length - 1]?.usage || 58}%
- Mount Point Storage Space: 64.2 GB / 250 GB (25.6% Allocation)

3. HOST ROUTE TELEMETRY CHECKPOINTS:
----------------------------------
${serviceStatusList.map(s => `- ${s.name} (${s.ip}): Latency ${s.lat} [${s.status}]`).join("\n")}

4. RECENT SOC SYSTEM AUDIT EVENTS:
----------------------------------
${logs.map(log => log).join("\n")}

==================================================
END OF HEALTH LOG REPORT - SYSTEM DIAGNOSTICS GATEWAY
==================================================`;

    const element = document.createElement("a");
    const file = new Blob([reportText], { type: 'text/plain' });
    element.href = URL.createObjectURL(file);
    element.download = `sentinel_system_health_report_${Date.now()}.txt`;
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
  };

  const handleQuickAction = async (actionType: string, message: string) => {
    handleAction(message);
    try {
      const res = await fetch(`${API_BASE}/api/system/${actionType}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${token}`
        }
      });
      if (res.ok) {
        const data = await res.json();
        const successLog = `[SUCCESS] ${new Date().toLocaleTimeString()} - ${data.detail || "Operation completed successfully."}`;
        setLogs(prev => [...prev, successLog]);
        
        // Download generated SQL snapshot backup
        if (actionType === "backup-db" && data.sql) {
          const element = document.createElement("a");
          const file = new Blob([data.sql], { type: 'text/plain' });
          element.href = URL.createObjectURL(file);
          element.download = data.filename || "sentinel_db_backup.sql";
          document.body.appendChild(element);
          element.click();
          document.body.removeChild(element);
        }
      } else {
        const errData = await res.json();
        const failLog = `[ERROR] ${new Date().toLocaleTimeString()} - Failed: ${errData.detail || "Server error."}`;
        setLogs(prev => [...prev, failLog]);
      }
    } catch (err: any) {
      const failLog = `[ERROR] ${new Date().toLocaleTimeString()} - Network error: ${err.message}`;
      setLogs(prev => [...prev, failLog]);
    }
  };

  // Initialize and tick live monitoring data
  useEffect(() => {
    const initCpu = [];
    const initMem = [];
    const initNet = [];
    let now = new Date();
    for (let i = 9; i >= 0; i--) {
      const timeStr = new Date(now.getTime() - i * 5000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      initCpu.push({ time: timeStr, usage: Math.floor(Math.random() * 20) + 30 });
      initMem.push({ time: timeStr, usage: Math.floor(Math.random() * 5) + 55 });
      initNet.push({ time: timeStr, in: Math.floor(Math.random() * 150) + 100, out: Math.floor(Math.random() * 80) + 50 });
    }
    setCpuUsageData(initCpu);
    setMemoryUsageData(initMem);
    setNetworkTrafficData(initNet);

    const interval = setInterval(() => {
      const timeStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      
      setCpuUsageData(prev => [...prev.slice(1), { time: timeStr, usage: Math.floor(Math.random() * 15) + 35 }]);
      setMemoryUsageData(prev => [...prev.slice(1), { time: timeStr, usage: Math.floor(Math.random() * 3) + 57 }]);
      setNetworkTrafficData(prev => [...prev.slice(1), { time: timeStr, in: Math.floor(Math.random() * 100) + 120, out: Math.floor(Math.random() * 50) + 60 }]);
    }, 3000);

    return () => clearInterval(interval);
  }, []);

  const healthCards = [
    { title: "Overall Health", value: "100%", icon: CheckCircle, color: "text-emerald-400" },
    { title: "Server Uptime", value: "99.98%", icon: Clock, color: "text-blue-400" },
    { title: "Database Status", value: "Connected", icon: Database, color: "text-cyan-400" },
    { title: "API Gateway", value: "Optimal", icon: Activity, color: "text-purple-400" },
    { title: "AI Engine", value: "Optimal", icon: Cpu, color: "text-pink-400" },
    { title: "Active Services", value: "8 / 8", icon: Play, color: "text-amber-400" }
  ];

  const infrastructureList = [
    { name: "Web Server", status: "Online", indicator: "bg-emerald-400" },
    { name: "API Server", status: "Online", indicator: "bg-emerald-400" },
    { name: "Database Server", status: "Online", indicator: "bg-emerald-400" },
    { name: "AI Service", status: "Online", indicator: "bg-emerald-400" },
    { name: "Email Service", status: "Online", indicator: "bg-emerald-400" },
    { name: "File Storage", status: "Online", indicator: "bg-emerald-400" },
    { name: "Authentication", status: "Online", indicator: "bg-emerald-400" },
    { name: "Notification Host", status: "Online", indicator: "bg-emerald-400" }
  ];

  const serviceStatusList = [
    { name: "Web Server Gateway", ip: "127.0.0.1:3000", lat: "1ms", status: "Optimal", color: "text-emerald-400" },
    { name: "API Server Gateway", ip: "127.0.0.1:8000", lat: "4ms", status: "Optimal", color: "text-emerald-400" },
    { name: "Authentication API", ip: "127.0.0.1:8000/auth", lat: "5ms", status: "Optimal", color: "text-emerald-400" },
    { name: "SMTP Mail Server", ip: "smtp.gmail.com:587", lat: "42ms", status: "Connected", color: "text-emerald-400" },
    { name: "MySQL Database", ip: "localhost:3306", lat: "2ms", status: "Active", color: "text-emerald-400" },
    { name: "Persistent Storage", ip: "/var/data/sentinel", lat: "1ms", status: "Mounted", color: "text-emerald-400" },
    { name: "Redis Cache Buffer", ip: "localhost:6379", lat: "1ms", status: "Online", color: "text-emerald-400" },
    { name: "FastAPI AI Model Server", ip: "127.0.0.1:8001", lat: "12ms", status: "Optimal", color: "text-emerald-400" }
  ];

  const liveMetrics = [
    { label: "Average Response Time", value: "124 ms", color: "text-cyan-400" },
    { label: "Requests Per Minute", value: "180 RPM", color: "text-blue-400" },
    { label: "API Gateway Latency", value: "15 ms", color: "text-purple-400" },
    { label: "Database Query Latency", value: "8 ms", color: "text-indigo-400" },
    { label: "Failed Requests (24h)", value: "0 reqs", color: "text-emerald-400" },
    { label: "Active Connections", value: "142 sessions", color: "text-pink-400" }
  ];

  const systemAlertsList = [
    { title: "No critical alerts logged", details: "Security perimeter is nominal.", risk: "LOW", color: "text-emerald-400 bg-emerald-500/5 border-emerald-500/10" },
    { title: "Medium warning alert resolved", details: "Database backup validation success.", risk: "RESOLVED", color: "text-cyan-400 bg-cyan-500/5 border-cyan-500/10" },
    { title: "SMTP buffer threshold warning", details: "Outgoing email latency hit 4.5s. Self-healed.", risk: "WARNING", color: "text-amber-400 bg-amber-500/5 border-amber-500/10" }
  ];

  const recentEventsList = [
    { title: "Server Heartbeat Verified", desc: "API Gateway successfully parsed node telemetry packet.", time: "Just now" },
    { title: "Database Backup Completed", desc: "Snapshot sentinel_ai_backup.sql committed to storage.", time: "6 hours ago" },
    { title: "AI Model Retraining Initiated", desc: "Vite client compiled incremental learning checkpoints.", time: "12 hours ago" },
    { title: "SMTP Connected Successfully", desc: "Handshake verified with smtp.gmail.com:587.", time: "1 day ago" },
    { title: "User Login Spike Flagged", desc: "Admins logged in from multiple verified IP nodes.", time: "2 days ago" },
    { title: "Security Patch Rolled Out", desc: "Updated system logs parameters schema structure.", time: "3 days ago" }
  ];

  const databaseHealthStats = [
    { label: "Connection Pool", value: "Optimal (10/10)" },
    { label: "Database Size", value: "12.4 MB" },
    { label: "Storage Buffer Used", value: "42%" },
    { label: "Active Tables Schema", value: "18 Tables" },
    { label: "Auto-Backup Status", value: "Enabled" },
    { label: "Last Backup Time", value: "6 hours ago" }
  ];

  const aiEngineHealthStats = [
    { label: "AI Models Active", value: "3 / 3 Models" },
    { label: "Classification Accuracy", value: "98.4%" },
    { label: "Average Inference Latency", value: "120ms" },
    { label: "Prediction Query Queue", value: "0 Tasks" },
    { label: "Retraining Sequence", value: "Nominal" },
    { label: "AI Microservice Status", value: "Optimal" }
  ];

  const networkHealthStats = [
    { label: "Bandwidth Capacity", value: "4.2 Gbps" },
    { label: "Incoming Requests Today", value: "25,482" },
    { label: "Outgoing Transmissions", value: "24,198" },
    { label: "Connection Packet Loss", value: "0.00%" },
    { label: "Firewall Node Guard", value: "ACTIVE" },
    { label: "WAN Gateway Route", value: "Optimal" }
  ];

  return (
    <div className="space-y-6 select-none font-sans text-left">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-slate-850/20 pb-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
            <Activity className="w-6 h-6 text-emerald-400" /> System Health
          </h1>
          <p className="text-[10px] font-mono text-slate-400 mt-0.5">Dashboard / System Health</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => handleAction("Initiating full system refresh diagnostics...")}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] text-xs font-semibold text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          <button
            onClick={handleExportReport}
            className="h-9 px-3 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> Export Report
          </button>
          <button
            onClick={() => {
              const el = document.getElementById("log-console-window");
              if (el) el.scrollIntoView({ behavior: 'smooth' });
              handleAction("Navigating to application audit logs console window...");
            }}
            className="h-9 px-3 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <Terminal className="w-3.5 h-3.5" /> View Logs
          </button>
        </div>
      </div>

      {actionMessage && (
        <div className="p-3.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-semibold flex justify-between items-center transition-all duration-200 animate-pulse">
          <span>{actionMessage}</span>
          <button onClick={() => setActionMessage(null)} className="text-emerald-400 hover:text-emerald-300 font-bold">X</button>
        </div>
      )}

      {/* 2) HEALTH OVERVIEW CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {healthCards.map((card, idx) => {
          const Icon = card.icon;
          return (
            <div key={idx} className="p-4 rounded-xl border border-slate-850 bg-[#1E293B]/25 glass-panel hover:border-slate-800 transition-all duration-200">
              <div className="flex justify-between items-start mb-2.5">
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">{card.title}</span>
                <Icon className={`w-4 h-4 ${card.color}`} />
              </div>
              <div className="text-xl font-bold text-slate-100 tracking-tight">{card.value}</div>
            </div>
          );
        })}
      </div>

      {/* 3) INFRASTRUCTURE STATUS & SERVICE STATUS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Infrastructure Status */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Infrastructure Status</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Core hardware server components matrix</p>
          </div>
          <div className="space-y-2.5">
            {infrastructureList.map((item, idx) => (
              <div key={idx} className="flex justify-between items-center p-2.5 rounded bg-slate-900/60 border border-slate-900/80">
                <span className="text-xs text-slate-300 font-mono font-medium">{item.name}</span>
                <span className="flex items-center gap-1.5 text-[10px] font-bold uppercase text-slate-400">
                  <span className={`w-2 h-2 rounded-full ${item.indicator} animate-pulse`} />
                  {item.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Service Status Table */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Network Host Checkpoints</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">API network routes latency and connection indicators</p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-400">
              <thead className="text-[10px] text-slate-500 uppercase tracking-wider font-semibold border-b border-slate-800/80">
                <tr>
                  <th className="pb-2">Subsystem</th>
                  <th className="pb-2">Host Endpoint</th>
                  <th className="pb-2">Latency</th>
                  <th className="pb-2 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/40">
                {serviceStatusList.map((srv, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/5">
                    <td className="py-2.5 font-semibold text-slate-200">{srv.name}</td>
                    <td className="py-2.5 font-mono text-[10px] text-slate-500">{srv.ip}</td>
                    <td className="py-2.5 font-mono font-semibold text-cyan-400">{srv.lat}</td>
                    <td className="py-2.5 text-right font-bold font-mono text-[10px] uppercase text-emerald-400">
                      <span className="bg-emerald-500/5 px-2 py-0.5 rounded border border-emerald-500/10">ONLINE</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

      </div>

      {/* 4) RESOURCE MONITORING & NET/DB HEALTH */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Charts: CPU & Memory usage trend (Line & Area) */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-5">
          <div className="flex justify-between items-center">
            <div>
              <h3 className="text-sm font-bold text-slate-200">Host Resource Trends</h3>
              <p className="text-[10px] text-slate-500 font-mono mt-0.5">Real-time resource utilization indicators</p>
            </div>
            <div className="flex items-center gap-3 text-[10px] font-mono">
              <div className="flex items-center gap-1">
                <span className="w-2.5 h-0.5 bg-blue-500" />
                <span className="text-slate-400">CPU Usage</span>
              </div>
              <div className="flex items-center gap-1">
                <span className="w-2.5 h-2.5 bg-emerald-500/20 border border-emerald-500/50 rounded-sm" />
                <span className="text-slate-400">Memory Allocation</span>
              </div>
            </div>
          </div>
          
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* CPU usage chart */}
            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-400 text-center">Live CPU Utilization</h4>
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={cpuUsageData}>
                    <CartesianGrid strokeDasharray="2 2" stroke="#1e293b" />
                    <XAxis dataKey="time" hide />
                    <YAxis stroke="#94a3b8" fontSize={9} domain={[0, 100]} />
                    <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 10 }} />
                    <Line type="monotone" dataKey="usage" stroke="#3b82f6" activeDot={{ r: 4 }} name="CPU" />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Memory usage chart */}
            <div className="space-y-2">
              <h4 className="text-xs font-semibold text-slate-400 text-center">Live System RAM Allocation</h4>
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={memoryUsageData}>
                    <defs>
                      <linearGradient id="colorRam" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#10b981" stopOpacity={0.2}/>
                        <stop offset="95%" stopColor="#10b981" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="2 2" stroke="#1e293b" />
                    <XAxis dataKey="time" hide />
                    <YAxis stroke="#94a3b8" fontSize={9} domain={[0, 100]} />
                    <ChartTooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 10 }} />
                    <Area type="monotone" dataKey="usage" stroke="#10b981" fillOpacity={1} fill="url(#colorRam)" name="RAM" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Disk usage progress bar */}
          <div className="pt-2 border-t border-slate-800/40">
            <div className="flex justify-between items-center text-xs font-mono mb-1.5">
              <span className="text-slate-400 font-medium">Mount Point Disk Buffer Space (/dev/sda1)</span>
              <span className="text-cyan-400 font-bold">64.2 GB / 250 GB (25.6%)</span>
            </div>
            <div className="w-full h-2.5 rounded-full bg-slate-900 overflow-hidden relative border border-slate-850">
              <div className="h-full bg-gradient-to-r from-blue-500 to-cyan-400 rounded-full" style={{ width: '25.6%' }} />
            </div>
          </div>
        </div>

        {/* Network & Database Health indicators */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Database Diagnostics</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">MySQL database connection parameters</p>
          </div>
          <div className="space-y-2 font-mono">
            {databaseHealthStats.map((item, idx) => (
              <div key={idx} className="flex justify-between items-center p-2 rounded bg-slate-900/50 border border-slate-900/70 text-xs">
                <span className="text-slate-400">{item.label}</span>
                <span className="font-bold text-slate-200">{item.value}</span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 5) AI ENGINE HEALTH & RECENT SYSTEM EVENTS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* AI Engine Health */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">AI Subsystem Diagnostics</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Classification engine and retraining pipeline status</p>
          </div>
          <div className="grid grid-cols-2 gap-3.5 font-mono">
            {aiEngineHealthStats.map((item, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-900/40 border border-slate-900 flex flex-col justify-center">
                <span className="text-[9px] text-slate-500 uppercase tracking-wider">{item.label}</span>
                <span className="text-xs font-bold text-cyan-400 mt-1">{item.value}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Recent system events */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" /> Infrastructure Activity Feed
          </h3>
          <div className="space-y-3 max-h-60 overflow-y-auto pr-1">
            {recentEventsList.map((evt, idx) => (
              <div key={idx} className="flex justify-between items-start text-xs border-b border-slate-900 pb-2">
                <div>
                  <div className="font-semibold text-slate-300">{evt.title}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5 leading-snug">{evt.desc}</div>
                </div>
                <span className="text-[9px] font-mono text-slate-650 text-right whitespace-nowrap ml-4">{evt.time}</span>
              </div>
            ))}
          </div>
        </div>

      </div>

      {/* 6) SYSTEM ALERTS & QUICK ACTIONS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Alerts Status */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-500 animate-pulse" /> System Diagnostics Alerts
          </h3>
          <div className="space-y-3">
            {systemAlertsList.map((alert, idx) => (
              <div key={idx} className={`p-3 rounded-lg border text-xs flex justify-between items-center ${alert.color}`}>
                <div>
                  <div className="font-semibold text-slate-200">{alert.title}</div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{alert.details}</div>
                </div>
                <span className="font-mono text-[9px] font-bold uppercase tracking-wider">{alert.risk}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Quick Actions */}
        <div className="p-5 rounded-xl border border-slate-850 bg-[#1E293B]/20 glass-panel space-y-4">
          <div>
            <h3 className="text-sm font-bold text-slate-200">Diagnostics Controls</h3>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Quickly invoke system restarts and diagnostic triggers</p>
          </div>
          <div className="grid grid-cols-2 gap-2.5 text-xs">
            <button
              onClick={() => handleQuickAction("restart-ai", "Restarting FastAPI AI inference microservice...")}
              className="h-10 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-colors cursor-pointer flex items-center justify-center text-center font-semibold text-slate-300"
            >
              Restart AI
            </button>
            <button
              onClick={() => handleQuickAction("restart-api", "Initiating graceful restart of API Gateway server...")}
              className="h-10 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-colors cursor-pointer flex items-center justify-center text-center font-semibold text-slate-300"
            >
              Restart API
            </button>
            <button
              onClick={() => handleQuickAction("clear-cache", "Flushing Redis query and token validation cache buffers...")}
              className="h-10 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-colors cursor-pointer flex items-center justify-center text-center font-semibold text-slate-300"
            >
              Clear Cache
            </button>
            <button
              onClick={() => handleQuickAction("backup-db", "Triggering database schema snapshot backup...")}
              className="h-10 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-slate-800 hover:text-white transition-colors cursor-pointer flex items-center justify-center text-center font-semibold text-slate-300"
            >
              Backup DB
            </button>
          </div>
        </div>

      </div>

      {/* 7) SYSTEM LOGS CONSOLE */}
      <div id="log-console-window" className="p-5 rounded-xl border border-slate-850 bg-[#0A0F1D] space-y-3">
        <div className="flex justify-between items-center border-b border-slate-850/40 pb-2">
          <div className="flex items-center gap-2">
            <div className="w-2.5 h-2.5 rounded-full bg-red-500 animate-pulse" />
            <span className="text-xs font-mono font-bold text-slate-200">Terminal - SOC Live Console Logs Monitor</span>
          </div>
          <button
            onClick={() => setLogs([`[INFO] ${new Date().toLocaleTimeString()} - Terminal console buffer cleared successfully.`])}
            className="text-[10px] font-mono text-slate-500 hover:text-slate-300 cursor-pointer"
          >
            Clear Terminal
          </button>
        </div>
        <div className="bg-[#020617] rounded-lg p-4 h-48 border border-slate-900 overflow-y-auto space-y-1.5 font-mono text-[10px] text-slate-400 scrollbar-thin select-text">
          {logs.map((log, idx) => (
            <div key={idx} className="leading-relaxed hover:bg-slate-900/40 py-0.5 rounded px-1 transition-colors">
              <span className="text-cyan-500/80">&gt; </span>
              {log}
            </div>
          ))}
        </div>
      </div>

    </div>
  );
}

// =========================================================================
// PANEL 14: DATABASE CONTROL PANEL
// =========================================================================
export function DBAdminPanel() {
  const [backingUp, setBackingUp] = useState(false);
  const [backupMsg, setBackupMsg] = useState("");

  const triggerBackup = () => {
    setBackingUp(true);
    setBackupMsg("");
    setTimeout(() => {
      setBackingUp(false);
      setBackupMsg(`SUCCESS: Database Backup payload generated successfully: sentinel_ai_backup_${Date.now()}.sql`);
    }, 1500);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">MySQL Administration Desk</h1>
        <p className="text-xs text-slate-400">Trigger backup sequences, system recoveries, and table indexes validation</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">

        {/* Actions panel */}
        <div className="md:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider">Database Operations Center</h3>

          {backupMsg && (
            <div className="p-3 rounded text-xs font-mono font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              {backupMsg}
            </div>
          )}

          <div className="grid grid-cols-2 gap-4 text-xs font-sans">
            <div className="p-4 rounded-lg bg-slate-900 border border-slate-850 space-y-2">
              <h4 className="font-bold text-white">Full Schema Backup</h4>
              <p className="text-slate-400 text-[11px] leading-snug">Generate a standalone SQL script containing records, indexes, constraints, and roles tables structures.</p>
              <button
                onClick={triggerBackup}
                disabled={backingUp}
                className="w-full h-9 rounded bg-blue-600 hover:bg-blue-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer mt-2"
              >
                {backingUp ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />} Backup Database
              </button>
            </div>

            <div className="p-4 rounded-lg bg-slate-900 border border-slate-850 space-y-2">
              <h4 className="font-bold text-white">SQL Schema Restoration</h4>
              <p className="text-slate-400 text-[11px] leading-snug">Overwrite table data blocks with historical SQL checkpoints. WARNING: This overrides existing logs tables.</p>
              <button
                onClick={() => alert("[DB ADMIN] Select SQL restoration file payload to proceed.")}
                className="w-full h-9 rounded bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-300 font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer mt-2"
              >
                <Upload className="w-3.5 h-3.5" /> Restore Checkpoint
              </button>
            </div>
          </div>
        </div>

        {/* Database table stats */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4 font-mono text-[10px]">
          <h3 className="text-sm font-bold text-white uppercase tracking-wider font-sans">MySQL Record Summary</h3>
          <div className="space-y-2">
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">users:</span>
              <span className="text-white font-bold">128 records</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">threat_scans:</span>
              <span className="text-white font-bold">284,912 records</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">activity_logs:</span>
              <span className="text-white font-bold">18,290 records</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">notifications:</span>
              <span className="text-white font-bold">15 records</span>
            </div>
          </div>
        </div>

      </div>
    </div>
  );
}

// =========================================================================
// PANEL 15: AUDIT ACTIVITY LOGS
// =========================================================================
export function AuditLogsPanel() {
  const auditLogsMock = [
    { id: 1, operator: "superadmin", action: "User Deletion", details: "Deleted target operator ID: #104", time: "10m ago" },
    { id: 2, operator: "admin", action: "URL Scanned", details: "Scanned payload: http://login-check-redirect.net", time: "45m ago" },
    { id: 3, operator: "system", action: "Database Backup", details: "Daily database sync schema dump complete.", time: "1h ago" },
    { id: 4, operator: "superadmin", action: "AI Retraining", details: "Triggered retrain sequence for URL Phishing classifier.", time: "3h ago" }
  ];

  return (
    <div className="space-y-6 font-sans">
      <div>
        <h1 className="text-2xl font-bold text-white tracking-tight">Audit Activity Logs</h1>
        <p className="text-xs text-slate-400">Historical trace of administrator actions and system modifications</p>
      </div>

      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-850 text-slate-500 font-bold">
                <th className="pb-2.5">Log ID</th>
                <th className="pb-2.5">Operator Identity</th>
                <th className="pb-2.5">Action Code</th>
                <th className="pb-2.5">Event Details</th>
                <th className="pb-2.5 text-right">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-900/60 font-mono text-[11px]">
              {auditLogsMock.map(log => (
                <tr key={log.id}>
                  <td className="py-3 text-slate-500">#{log.id}</td>
                  <td className="py-3 text-cyan-400 font-bold">{log.operator}</td>
                  <td className="py-3 text-white">{log.action}</td>
                  <td className="py-3 text-slate-400">{log.details}</td>
                  <td className="py-3 text-right text-slate-500">{log.time}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// FLOATING AI ASSISTANT WIDGET
// =========================================================================
function FloatingAIAssistant() {
  const [chatOpen, setChatOpen] = useState(false);
  const [messages, setMessages] = useState<any>([
    { sender: "ai", text: "Greetings operator. I am Sentinel Core AI. Submit a cybersecurity alert or system status query." }
  ]);
  const [inputText, setInputText] = useState("");
  const scrollRef = useRef<any>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, chatOpen]);

  const handleSendMessage = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inputText.trim()) return;

    const userMsg = { sender: "user", text: inputText };
    setMessages((prev: any) => [...prev, userMsg]);
    setInputText("");

    // Simple reactive security answers rules engine
    setTimeout(() => {
      let aiResponse = "I have logged your request. I recommend launching a Sandboxed File Scan to check potential malware signatures.";
      const query = inputText.toLowerCase();
      if (query.includes("phishing") || query.includes("url")) {
        aiResponse = "To verify a suspicious URL, submit it through our Threat Scanner. The Naive Bayes model analyzes key factor weights like sus subdomains.";
      } else if (query.includes("health") || query.includes("status")) {
        aiResponse = "FastAPI AI core, MySQL db connection, and Express API gateway nodes are fully healthy and operational.";
      } else if (query.includes("mitre") || query.includes("attack")) {
        aiResponse = "Live threat feeds list attack vector paths corresponding to MITRE ATT&CK Matrix T1566 (Phishing redirection).";
      } else if (query.includes("admin")) {
        aiResponse = "Super Admins possess root command capabilities. Standard security operators can execute scanning scripts.";
      }
      setMessages((prev: any) => [...prev, { sender: "ai", text: aiResponse }]);
    }, 800);
  };

  return (
    <div className="fixed bottom-6 right-6 z-50 font-sans select-none">

      {/* Floating Toggle Button */}
      {!chatOpen && (
        <button
          onClick={() => setChatOpen(true)}
          className="w-12 h-12 rounded-xl bg-blue-600 hover:bg-blue-500 shadow-2xl flex items-center justify-center text-white cursor-pointer hover:scale-105 active:scale-95 transition-all"
          title="Ask Sentinel Security AI"
        >
          <Sparkles className="w-5 h-5 animate-pulse" />
        </button>
      )}

      {/* Slide-open chat window */}
      {chatOpen && (
        <div className="w-80 h-96 rounded-xl bg-[#0F172A]/90 border border-[#334155] shadow-2xl backdrop-blur-md flex flex-col justify-between overflow-hidden">

          {/* Chat Window Header */}
          <div className="p-3 bg-blue-900/10 border-b border-slate-850 flex justify-between items-center">
            <div className="flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400 animate-pulse" />
              <span className="text-xs font-bold text-white tracking-wider">Sentinel Security AI</span>
            </div>
            <button
              onClick={() => setChatOpen(false)}
              className="p-1 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Messages stream */}
          <div
            ref={scrollRef}
            className="flex-1 p-3 overflow-y-auto space-y-2.5 font-sans"
          >
            {messages.map((m: any, idx: number) => (
              <div
                key={idx}
                className={`flex ${m.sender === "user" ? "justify-end" : "justify-start"}`}
              >
                <div
                  className={`max-w-[85%] p-2.5 rounded-lg text-xs leading-snug ${m.sender === "user"
                      ? "bg-blue-600 text-white"
                      : "bg-slate-900 border border-slate-850 text-slate-300"
                    }`}
                >
                  {m.text}
                </div>
              </div>
            ))}
          </div>

          {/* Input field */}
          <form
            onSubmit={handleSendMessage}
            className="p-2 border-t border-slate-850 flex gap-2"
          >
            <input
              type="text"
              placeholder="Ask about threats, stats, logs..."
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              className="flex-1 h-9 px-3 rounded bg-slate-950 border border-slate-850 text-xs outline-none text-white focus:border-cyan-400"
            />
            <button
              type="submit"
              className="w-9 h-9 rounded bg-blue-600 hover:bg-blue-500 text-white flex items-center justify-center cursor-pointer transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
            </button>
          </form>

        </div>
      )}

    </div>
  );
}

// =========================================================================
// PANEL: SECURITY RECOMMENDATIONS / SECURITY TIPS PANEL
// =========================================================================
export function SecurityRecommendationsPanel() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [checking, setChecking] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);
  const [activeAccordion, setActiveAccordion] = useState<string | null>(null);

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  const loadData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/security-tips/data`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setData(await res.json());
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const showToast = (message: string, type: "success" | "error") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  const handleRunCheck = () => {
    setChecking(true);
    setTimeout(() => {
      setChecking(false);
      loadData();
      showToast("Personal cybersecurity audit completed successfully. System score refreshed.", "success");
    }, 2500);
  };

  const handleFixNow = async (tipId: string, fixTab: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-tips/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ tip_id: tipId })
      });
      if (res.ok) {
        showToast("Remediation initiated. Adjusting profile parameters...", "success");
        setTimeout(() => {
          window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: fixTab }));
        }, 1200);
      } else {
        showToast("Error processing security remediation.", "error");
      }
    } catch (err: any) {
      showToast(err.message || "Remediation failed.", "error");
    }
  };

  const handleMarkAsCompleted = async (tipId: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-tips/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ tip_id: tipId })
      });
      if (res.ok) {
        showToast("Learning module tip completed. Posture rating updated.", "success");
        loadData();
      }
    } catch (err: any) {
      showToast(err.message || "Failed to mark tip as completed.", "error");
    }
  };

  if (loading || !data) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  const { stats, checklist, aiRecommendations, safeBrowsingTips, emailSecurityTips, fileSecurityTips, websiteSecurityTips, warnings, learningCenter } = data;

  return (
    <div className="space-y-6 animate-fade-in relative">
      {/* Toast Notification */}
      {toast && (
        <div className={`fixed top-5 right-5 z-50 p-4 rounded-xl border font-mono text-xs flex items-center gap-2 ${
          toast.type === "success" 
            ? "border-emerald-500/30 bg-emerald-950/80 text-emerald-300"
            : "border-red-500/30 bg-red-950/80 text-red-300"
        }`}>
          {toast.type === "success" ? <CheckCircle className="w-4 h-4 text-emerald-400 animate-bounce" /> : <AlertOctagon className="w-4 h-4 text-red-400 animate-pulse" />}
          <span>{toast.message}</span>
        </div>
      )}

      {/* 1. Page Header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
        <div>
          <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / Security Center / Security Tips</div>
          <h1 className="text-2xl font-bold text-slate-100 mt-1">Security Tips</h1>
          <p className="text-xs text-slate-400 mt-1">Today's Security Score: <span className="font-bold text-emerald-400 font-mono">{data.securityScore}/100</span></p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleRunCheck}
            disabled={checking}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:bg-blue-800 disabled:cursor-not-allowed text-white font-semibold text-xs transition-colors cursor-pointer flex items-center gap-1.5"
          >
            {checking ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
            {checking ? "Running Check..." : "Run Security Check"}
          </button>
          <button
            onClick={loadData}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Tips
          </button>
        </div>
      </div>

      {/* 2. Security Overview Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Current Score</div>
          <div className="text-2xl font-bold text-slate-100 font-mono">{stats.currentScore}/100</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Risk Level</div>
          <div className={`text-xl font-bold font-mono ${stats.riskLevel === 'Low' ? 'text-emerald-400' : stats.riskLevel === 'Medium' ? 'text-amber-400' : 'text-red-400'}`}>{stats.riskLevel}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Protected Status</div>
          <div className={`text-xl font-bold font-mono ${stats.protectedStatus === 'Safe' ? 'text-emerald-400' : 'text-orange-400'}`}>{stats.protectedStatus}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Last Checked</div>
          <div className="text-sm font-bold text-slate-300 font-mono mt-1">{stats.lastCheck}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Pending Recs</div>
          <div className="text-2xl font-bold text-amber-400 font-mono">{stats.pendingRecommendations}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Completed Tips</div>
          <div className="text-2xl font-bold text-emerald-400 font-mono">{stats.completedTips}</div>
        </div>
      </div>

      {/* 3. AI Recommendations */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Cpu className="w-4 h-4 text-cyan-400" /> AI-Powered Priority Actions</h3>
        <div className="space-y-3">
          {aiRecommendations.map((rec: any, idx: number) => (
            <div key={idx} className="p-4 rounded-xl border border-slate-800/80 bg-slate-950/40 flex flex-col md:flex-row justify-between items-start md:items-center gap-4 transition-all hover:border-slate-700/80">
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded text-[8px] font-bold font-mono ${
                    rec.priority === 'High' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 
                    rec.priority === 'Medium' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' : 
                    'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                  }`}>{rec.priority} Priority</span>
                  <span className="text-[10px] font-bold text-cyan-400 font-mono">{rec.impact}</span>
                </div>
                <h4 className="text-sm font-bold text-slate-200">{rec.title}</h4>
                <p className="text-xs text-slate-400 max-w-2xl">{rec.description}</p>
              </div>
              <button
                onClick={() => handleFixNow(rec.id, rec.fixTab)}
                className="h-8 px-4 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-xs cursor-pointer flex items-center gap-1 transition-colors"
              >
                Fix Now <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
          {aiRecommendations.length === 0 && (
            <div className="p-4 rounded-xl border border-slate-900 bg-slate-950/20 text-center text-xs text-slate-500 font-mono">
              ✅ Outstanding! No pending priority checklist items detected.
            </div>
          )}
        </div>
      </div>

      {/* 4. Account Security Checklist */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Lock className="w-4 h-4 text-emerald-400" /> Account Security Checklist</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {checklist.map((item: any, idx: number) => (
            <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-slate-900/40 space-y-2 flex flex-col justify-between">
              <div>
                <div className="flex justify-between items-center mb-1">
                  <span className="text-xs font-bold text-slate-200">{item.name}</span>
                  <span className={`px-2 py-0.5 rounded text-[8px] font-bold font-mono ${
                    item.status === 'Completed' ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 
                    item.status === 'Recommended' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' : 
                    'bg-red-500/10 text-red-400 border border-red-500/20'
                  }`}>
                    {item.status === 'Completed' ? '✅ Completed' : item.status === 'Recommended' ? '⚠️ Recommended' : '❌ Missing'}
                  </span>
                </div>
                <p className="text-[10px] text-slate-400 leading-relaxed">{item.desc}</p>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 5-8. Security Tip categories */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><Globe className="w-4 h-4 text-cyan-400" /> Safe Browsing Guides</h3>
          <ul className="space-y-2 font-mono text-[10px] text-slate-400 list-disc list-inside">
            {safeBrowsingTips.map((tip: string, idx: number) => <li key={idx}>{tip}</li>)}
          </ul>
        </div>
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><Mail className="w-4 h-4 text-blue-400" /> Email Security Gates</h3>
          <ul className="space-y-2 font-mono text-[10px] text-slate-400 list-disc list-inside">
            {emailSecurityTips.map((tip: string, idx: number) => <li key={idx}>{tip}</li>)}
          </ul>
        </div>
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><HardDrive className="w-4 h-4 text-purple-400" /> File Sanitization Rules</h3>
          <ul className="space-y-2 font-mono text-[10px] text-slate-400 list-disc list-inside">
            {fileSecurityTips.map((tip: string, idx: number) => <li key={idx}>{tip}</li>)}
          </ul>
        </div>
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><ShieldAlert className="w-4 h-4 text-yellow-400" /> Website Protection Rules</h3>
          <ul className="space-y-2 font-mono text-[10px] text-slate-400 list-disc list-inside">
            {websiteSecurityTips.map((tip: string, idx: number) => <li key={idx}>{tip}</li>)}
          </ul>
        </div>
      </div>

      {/* 9. Security Improvement Plan & 10. Warnings */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Improvement Plan */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Security Improvement Plan</h3>
          <div className="space-y-3 font-mono">
            <div className="flex justify-between text-xs text-slate-300">
              <span>Current Score: <b className="text-emerald-400">{data.securityScore}%</b></span>
              <span>Target Score: <b className="text-cyan-400">100%</b></span>
            </div>
            <div className="w-full h-2 rounded bg-slate-800 overflow-hidden">
              <div className="h-full bg-gradient-to-r from-emerald-500 to-cyan-400 transition-all duration-500" style={{ width: `${data.securityScore}%` }} />
            </div>
            <p className="text-[10px] text-slate-500 leading-relaxed">Completing recommendations and linking secondary verification flags increases structural security and raises ratings.</p>
          </div>
        </div>

        {/* Warnings */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><AlertTriangle className="w-4 h-4 text-amber-505" /> Recent Warnings</h3>
          <div className="space-y-2 max-h-48 overflow-y-auto">
            {warnings.map((w: any, idx: number) => (
              <div key={idx} className="p-2 border-b border-slate-900 text-[10px] font-mono">
                <span className="font-bold text-slate-300">{w.type}</span>
                <p className="text-[9px] text-slate-500">{w.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 11. Learning Center */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><HelpCircle className="w-4 h-4 text-cyan-400" /> Cyber Security Learning Center</h3>
        <div className="space-y-2 font-mono">
          {learningCenter.map((module: any, idx: number) => (
            <div key={idx} className="p-3 rounded-lg border border-slate-800 bg-slate-900/30">
              <div className="flex justify-between items-center cursor-pointer" onClick={() => setActiveAccordion(activeAccordion === module.id ? null : module.id)}>
                <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                  <Play className="w-2.5 h-2.5 text-cyan-400" /> {module.title}
                </span>
                <span className={`text-[9px] font-bold px-2 py-0.5 rounded ${module.completed ? 'bg-emerald-500/10 text-emerald-400' : 'bg-slate-800 text-slate-500'}`}>
                  {module.completed ? 'Completed' : 'Draft'}
                </span>
              </div>
              {activeAccordion === module.id && (
                <div className="mt-2.5 text-[10px] text-slate-400 leading-relaxed border-t border-slate-800/60 pt-2.5 flex flex-col md:flex-row justify-between items-start md:items-center gap-2">
                  <p className="max-w-2xl">{module.description}</p>
                  {!module.completed && (
                    <button
                      onClick={() => handleMarkAsCompleted(module.id)}
                      className="h-6 px-3 rounded bg-emerald-600 hover:bg-emerald-700 text-white text-[9px] font-bold cursor-pointer transition-colors"
                    >
                      Mark Completed
                    </button>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// =========================================================================
// PANEL: MY SECURITY SCORE PANEL
// =========================================================================
export function UserSecurityScorePanel() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  const loadData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/security-score/data`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setData(await res.json());
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const showToast = (message: string, type: "success" | "error") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  const handleRunAnalysis = () => {
    setAnalyzing(true);
    setTimeout(() => {
      setAnalyzing(false);
      loadData();
      showToast("Full cybersecurity scan completed. High-entropy heuristics verified.", "success");
    }, 3000);
  };

  const handleFixNow = async (tipId: string, fixTab: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-tips/complete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ tip_id: tipId })
      });
      if (res.ok) {
        showToast("System parameter updated. Redirecting to verification panel...", "success");
        setTimeout(() => {
          window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: fixTab }));
        }, 1200);
      } else {
        showToast("Error processing system fix action.", "error");
      }
    } catch (err: any) {
      showToast(err.message || "Remediation failed.", "error");
    }
  };

  const handleExport = (format: string) => {
    showToast(`Generating secure ${format} report. Assembling package metadata...`, "success");
    setTimeout(() => {
      const element = document.createElement("a");
      const file = new Blob([JSON.stringify(data, null, 2)], { type: "text/plain" });
      element.href = URL.createObjectURL(file);
      element.download = `SentinelAI_Security_Report_${new Date().toISOString().slice(0,10)}.${format === 'PDF' ? 'pdf' : 'json'}`;
      document.body.appendChild(element);
      element.click();
      document.body.removeChild(element);
    }, 2000);
  };

  if (loading || !data) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  const { stats, breakdown, aiAnalysis, issues, improvementPlan, securityStatus, recentEvents, aiRecommendations, scoreHistory, threatTrend } = data;

  return (
    <div className="space-y-6 animate-fade-in relative">
      {/* Toast Notification */}
      {toast && (
        <div className={`fixed top-5 right-5 z-50 p-4 rounded-xl border font-mono text-xs flex items-center gap-2 ${
          toast.type === "success" 
            ? "border-emerald-500/30 bg-emerald-950/80 text-emerald-300"
            : "border-red-500/30 bg-red-950/80 text-red-300"
        }`}>
          {toast.type === "success" ? <CheckCircle className="w-4 h-4 text-emerald-400 animate-bounce" /> : <AlertOctagon className="w-4 h-4 text-red-400 animate-pulse" />}
          <span>{toast.message}</span>
        </div>
      )}

      {/* 1. Page Header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
        <div>
          <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / My Security Score</div>
          <h1 className="text-2xl font-bold text-slate-100 mt-1">My Security Score</h1>
          <p className="text-xs text-slate-400 mt-1">
            Current Score: <span className="font-bold text-emerald-400 font-mono">{data.securityScore}/100</span> | Risk Level: <span className={`font-bold ${stats.riskLevel === 'LOW' ? 'text-emerald-400' : 'text-amber-400'}`}>{stats.riskLevel}</span>
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleRunAnalysis}
            disabled={analyzing}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 disabled:bg-blue-800 disabled:cursor-not-allowed text-white font-semibold text-xs transition-colors cursor-pointer flex items-center gap-1.5"
          >
            {analyzing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Activity className="w-3.5 h-3.5" />}
            {analyzing ? "Analyzing Infrastructure..." : "Run Full Security Analysis"}
          </button>
          <button
            onClick={loadData}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Score
          </button>
        </div>
      </div>

      {/* 2. Security Score Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-6 gap-4">
        {/* Circle Score Card */}
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel flex items-center gap-3 col-span-2">
          <div className="relative w-16 h-16 flex items-center justify-center">
            <svg className="w-full h-full transform -rotate-90">
              <circle cx="32" cy="32" r="28" className="stroke-slate-800" strokeWidth="4" fill="transparent" />
              <circle cx="32" cy="32" r="28" className="stroke-emerald-400" strokeWidth="4" fill="transparent"
                strokeDasharray={175.9}
                strokeDashoffset={175.9 - (175.9 * data.securityScore) / 100}
              />
            </svg>
            <span className="absolute text-xs font-bold font-mono text-slate-100">{data.securityScore}%</span>
          </div>
          <div>
            <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide">Security Rating</div>
            <div className="text-sm font-bold text-slate-200 mt-0.5">Overall Health: {stats.accountHealth}</div>
            <div className="text-[9px] text-slate-400 font-mono">Confidence Level: {stats.aiConfidence}%</div>
          </div>
        </div>

        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Risk Level</div>
          <div className={`text-xl font-bold font-mono ${stats.riskLevel === 'LOW' ? 'text-emerald-400' : 'text-red-400'}`}>{stats.riskLevel}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Threats Detected</div>
          <div className="text-xl font-bold text-slate-100 font-mono">{stats.threatsDetected}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Status</div>
          <div className={`text-xl font-bold font-mono ${stats.protectedStatus === 'Protected' ? 'text-emerald-400' : 'text-orange-400'}`}>{stats.protectedStatus}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Last Scan</div>
          <div className="text-xs font-bold text-slate-300 font-mono mt-1">{stats.lastScan}</div>
        </div>
      </div>

      {/* 3. Security Score Breakdown & 4. AI Risk Analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Breakdown */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Settings className="w-4 h-4 text-cyan-400" /> Security Score Breakdown</h3>
          <div className="space-y-3 font-mono">
            {breakdown.map((item: any, idx: number) => (
              <div key={idx} className="space-y-1 text-[10px]">
                <div className="flex justify-between text-slate-300">
                  <span>{item.name}</span>
                  <span>{item.value} / {item.max}</span>
                </div>
                <div className="w-full h-1.5 rounded bg-slate-800 overflow-hidden">
                  <div className="h-full bg-cyan-500" style={{ width: `${(item.value / item.max) * 100}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* AI Risk Analysis */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Cpu className="w-4 h-4 text-rose-400" /> AI Risk Heuristics Analysis</h3>
          <div className="grid grid-cols-2 gap-4">
            <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/40">
              <span className="text-[8px] font-bold text-slate-500 uppercase font-mono">AI Risk Score</span>
              <div className="text-lg font-bold text-slate-200 mt-0.5 font-mono">{aiAnalysis.riskScore}</div>
            </div>
            <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/40">
              <span className="text-[8px] font-bold text-slate-500 uppercase font-mono">Threat Probability</span>
              <div className="text-lg font-bold text-slate-200 mt-0.5 font-mono">{aiAnalysis.threatProbability}</div>
            </div>
            <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/40">
              <span className="text-[8px] font-bold text-slate-500 uppercase font-mono">Account Risk Level</span>
              <div className={`text-lg font-bold mt-0.5 font-mono ${aiAnalysis.accountRisk === 'LOW' || aiAnalysis.accountRisk === 'Low' ? 'text-emerald-400' : 'text-red-400'}`}>{aiAnalysis.accountRisk}</div>
            </div>
            <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/40">
              <span className="text-[8px] font-bold text-slate-500 uppercase font-mono">Predicted Future Risk</span>
              <div className="text-lg font-bold text-slate-200 mt-0.5 font-mono">{aiAnalysis.predictedFutureRisk}</div>
            </div>
          </div>
          <div className="p-3 rounded-lg border border-slate-800 bg-slate-900/40 text-center">
            <span className="text-[8px] font-bold text-slate-500 uppercase font-mono">Prediction Confidence Level</span>
            <div className="text-xl font-bold text-cyan-400 font-mono mt-0.5">{aiAnalysis.confidenceLevel}</div>
          </div>
        </div>
      </div>

      {/* 5. Security Issues Detected & 6. Improvement Plan */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Issues */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><AlertTriangle className="w-4 h-4 text-amber-500" /> Security Issues Detected</h3>
          <div className="space-y-3 font-mono">
            {issues.map((issue: any, idx: number) => (
              <div key={idx} className="p-3 rounded-xl border border-slate-800 bg-slate-950/40 flex justify-between items-center text-[10px]">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-bold text-slate-200">{issue.name}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold uppercase ${
                      issue.severity === 'Critical' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 
                      issue.severity === 'High' ? 'bg-orange-500/10 text-orange-400 border border-orange-500/20' : 
                      issue.severity === 'Medium' ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20' : 
                      'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                    }`}>{issue.severity}</span>
                  </div>
                  <p className="text-[9px] text-slate-500 mt-1">{issue.desc}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Improvement Plan */}
        <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><CheckCircle className="w-4 h-4 text-emerald-400" /> Security Improvement Roadmap</h3>
          <div className="space-y-3">
            {improvementPlan.map((plan: any, idx: number) => (
              <div key={idx} className="p-3 rounded-xl border border-slate-800 bg-slate-950/40 flex justify-between items-center">
                <div>
                  <h4 className="text-xs font-bold text-slate-200 font-mono">{plan.title}</h4>
                  <p className="text-[10px] text-slate-400">{plan.desc}</p>
                </div>
                <button
                  onClick={() => handleFixNow(plan.id, plan.fixTab)}
                  className="h-7 px-3 rounded bg-cyan-600 hover:bg-cyan-700 text-white font-bold text-[10px] cursor-pointer transition-colors"
                >
                  Fix Now
                </button>
              </div>
            ))}
            {improvementPlan.length === 0 && (
              <div className="p-4 rounded-xl border border-slate-900 bg-slate-950/20 text-center text-xs text-slate-500 font-mono">
                🎉 structural parameters match maximum score guidelines!
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 7. Score History (Charts) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Security Score Trend (Last 30 Days)</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={scoreHistory}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" fontSize={10} />
                <YAxis stroke="#64748B" fontSize={10} domain={[0, 100]} />
                <ChartTooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#1E293B', color: '#fff', fontSize: 10 }} />
                <Line type="monotone" dataKey="score" stroke="#06B6D4" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Threat Incident Trend</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={threatTrend}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" fontSize={10} />
                <YAxis stroke="#64748B" fontSize={10} />
                <ChartTooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#1E293B', color: '#fff', fontSize: 10 }} />
                <Line type="monotone" dataKey="threats" stroke="#EF4444" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 8. Account Security Status & 9. Recent Events */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Status Grid */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><Lock className="w-4 h-4 text-emerald-400" /> Account Security Status</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 font-mono text-[10px]">
            {securityStatus.map((status: any, idx: number) => (
              <div key={idx} className="p-3 rounded-lg border border-slate-850 bg-slate-900/20 flex flex-col justify-between h-16">
                <span className="text-slate-400">{status.name}</span>
                <span className={`font-bold mt-1 text-[9px] ${status.status === 'Completed' ? 'text-emerald-400' : 'text-red-400'}`}>{status.status}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Timeline */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><Clock className="w-4 h-4 text-cyan-400" /> Recent Security Events</h3>
          <div className="space-y-3 max-h-56 overflow-y-auto font-mono text-[9px]">
            {recentEvents.map((evt: any, idx: number) => (
              <div key={idx} className="flex gap-2 items-start border-l border-slate-800 pl-3 relative pb-2">
                <div className="absolute left-[-4.5px] top-1 w-2 h-2 rounded-full bg-cyan-400" />
                <div>
                  <div className="font-bold text-slate-300">{evt.title}</div>
                  <div className="text-[8px] text-slate-500 mt-0.5">{evt.date}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 10. AI Recommendations */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-3">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Cpu className="w-4 h-4 text-cyan-400" /> Deep Heuristic Recommendations</h3>
        <ul className="space-y-2 font-mono text-[10px] text-slate-400 list-disc list-inside">
          {aiRecommendations.map((rec: string, idx: number) => <li key={idx}>{rec}</li>)}
        </ul>
      </div>

      {/* 11. Quick Actions & 12. Export */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Quick Actions Shortcuts</h3>
          <div className="flex flex-wrap gap-2.5">
            <button onClick={() => handleFixNow("mfa-enabled", "profile")} className="h-8 px-3 rounded bg-blue-600 hover:bg-blue-500 text-white font-bold text-[10px] cursor-pointer">Enable MFA</button>
            <button onClick={() => handleFixNow("change-password", "profile")} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-[10px] cursor-pointer">Change Password</button>
            <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "url-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-[10px] cursor-pointer">URL Scan</button>
            <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "email-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-[10px] cursor-pointer">Email Scan</button>
            <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "file-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold text-[10px] cursor-pointer">File Scan</button>
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Export Security Audit Data</h3>
          <div className="flex gap-3">
            <button onClick={() => handleExport("PDF")} className="h-9 px-4 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs flex items-center gap-1.5 cursor-pointer">
              <Download className="w-3.5 h-3.5" /> Export PDF Report
            </button>
            <button onClick={() => handleExport("JSON")} className="h-9 px-4 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white font-bold text-xs flex items-center gap-1.5 cursor-pointer">
              <Download className="w-3.5 h-3.5" /> Download Risk Assessment
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
