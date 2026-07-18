import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  ShieldAlert, Cpu, Download, CheckCircle, Clock, Lock, Settings, RefreshCw, Activity, Sliders, AlertTriangle
} from "lucide-react";

import VulnScannerPanel from "../../dashboard/vuln-scanner/VulnScannerPanel";
import UserActivityPanel from "../../dashboard/user-activity/UserActivityPanel";
import LoginHistoryPanel from "../../dashboard/login-history/LoginHistoryPanel";
import LiveThreatMonitorPanel from "../../dashboard/threats/LiveThreatMonitorPanel";
import ExplainableAIPanel from "../../dashboard/security-ai/ExplainableAIPanel";
import ThreatPredictionPanel from "../../dashboard/security-ai/ThreatPredictionPanel";
import AIAccuracyPanel from "../../dashboard/security-ai/AIAccuracyPanel";
import ThreatAnalyticsPanel from "../../dashboard/threats/ThreatAnalyticsPanel";
import ReportsAnalyticsPanel from "../../dashboard/reports-analytics/ReportsAnalyticsPanel";
import ThreatReportsPanel from "../../dashboard/reports/ThreatReportsPanel";
import UserReportsPanel from "../../dashboard/reports/UserReportsPanel";
import AuditReportsPanel from "../../dashboard/reports/AuditReportsPanel";
import ExportReportsPanel from "../../dashboard/reports/ExportReportsPanel";
import NotificationsPanel from "../../dashboard/notifications/NotificationsPanel";
import ProfilePanel from "../../dashboard/profile/ProfilePanel";
import SecuritySettingsPanel from "../../dashboard/security-settings/SecuritySettingsPanel";
import SmtpSettingsPanel from "../../dashboard/smtp-settings/SmtpSettingsPanel";
import ApiKeysPanel from "../../dashboard/api-keys/ApiKeysPanel";
import SystemSettingsPanel from "../../dashboard/sys-config/SystemSettingsPanel";

// Inline dynamic panels from the original code
import { RolesTeamsPanel } from "../../dashboard/page";
import { SystemHealthPanel } from "../../dashboard/page";
import { DBAdminPanel } from "../../dashboard/page";
import { AuditLogsPanel } from "../../dashboard/page";
import { ExecutiveSummaryPanel } from "../../dashboard/page";

export default function SuperAdminDashboard() {
  const { token, role } = useAuth();
  const [activeTab, setActiveTab] = useState("dashboard");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab") || "executive-dashboard";
      setActiveTab(urlTab);
    }
  }, []);

  useEffect(() => {
    const handleTabChange = (e: any) => {
      setActiveTab(e.detail);
    };
    window.addEventListener("dashboard-tab-change", handleTabChange);
    return () => window.removeEventListener("dashboard-tab-change", handleTabChange);
  }, []);

  return (
    <div className="space-y-6">
      {/* Dynamic switch rendering */}
      {(activeTab === "dashboard" || activeTab === "executive-dashboard" || activeTab === "executive_dashboard") && <ExecutiveSummaryPanel />}
      {(activeTab === "roles-teams" || activeTab === "roles_teams") && <RolesTeamsPanel />}
      {(activeTab === "live-feed" || activeTab === "live_feed") && <LiveThreatMonitorPanel />}
      {(activeTab === "xai-engine" || activeTab === "xai_engine") && <ExplainableAIPanel />}
      {(activeTab === "threat-prediction" || activeTab === "threat_prediction") && <ThreatPredictionPanel />}
      {(activeTab === "ai-accuracy" || activeTab === "ai_accuracy") && <AIAccuracyPanel />}
      {(activeTab === "system-health" || activeTab === "system_health") && <SystemHealthPanel />}
      {(activeTab === "db-admin" || activeTab === "db_admin") && <DBAdminPanel />}
      {(activeTab === "audit-logs" || activeTab === "audit_logs") && <AuditLogsPanel />}
      {(activeTab === "user-activity" || activeTab === "user_activity") && <UserActivityPanel />}
      {(activeTab === "login-history" || activeTab === "login_history") && <LoginHistoryPanel />}
      {(activeTab === "vuln-scanner" || activeTab === "vuln_scanner") && <VulnScannerPanel />}
      {(activeTab === "smtp-settings" || activeTab === "smtp_settings") && <SmtpSettingsPanel />}
      {(activeTab === "api-keys" || activeTab === "api_keys") && <ApiKeysPanel />}
      {(activeTab === "sys-config" || activeTab === "sys_config") && <SystemSettingsPanel />}
      {(activeTab === "reports" || activeTab === "threat_reports") && <ThreatReportsPanel />}
      {(activeTab === "user-analytics" || activeTab === "user_reports") && <UserReportsPanel />}
      {(activeTab === "threat-analytics" || activeTab === "threat_analytics") && <ThreatAnalyticsPanel />}
      {(activeTab === "reports-analytics" || activeTab === "reports_analytics") && <ReportsAnalyticsPanel />}
      {activeTab === "profile" && <ProfilePanel />}
      {(activeTab === "security-settings" || activeTab === "security_settings") && <SecuritySettingsPanel />}
      {(activeTab === "all-notifications" || activeTab === "all_notifications") && <NotificationsPanel />}
    </div>
  );
}
