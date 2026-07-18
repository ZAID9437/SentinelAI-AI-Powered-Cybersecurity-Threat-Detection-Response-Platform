import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";

import VulnScannerPanel from "../../dashboard/vuln-scanner/VulnScannerPanel";
import UserActivityPanel from "../../dashboard/user-activity/UserActivityPanel";
import LoginHistoryPanel from "../../dashboard/login-history/LoginHistoryPanel";
import LiveThreatMonitorPanel from "../../dashboard/threats/LiveThreatMonitorPanel";
import ExplainableAIPanel from "../../dashboard/security-ai/ExplainableAIPanel";
import ThreatPredictionPanel from "../../dashboard/security-ai/ThreatPredictionPanel";
import AIAccuracyPanel from "../../dashboard/security-ai/AIAccuracyPanel";
import ThreatAnalyticsPanel from "../../dashboard/threats/ThreatAnalyticsPanel";
import ThreatReportsPanel from "../../dashboard/reports/ThreatReportsPanel";
import UserReportsPanel from "../../dashboard/reports/UserReportsPanel";
import AuditReportsPanel from "../../dashboard/reports/AuditReportsPanel";
import NotificationsPanel from "../../dashboard/notifications/NotificationsPanel";
import ProfilePanel from "../../dashboard/profile/ProfilePanel";
import SecuritySettingsPanel from "../../dashboard/security-settings/SecuritySettingsPanel";

// Inline dynamic panels
import { ExecutiveSummaryPanel } from "../../dashboard/page";

export default function AdminDashboard() {
  const { token, role } = useAuth();
  const [activeTab, setActiveTab] = useState("dashboard");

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
      {(activeTab === "dashboard" || activeTab === "executive-dashboard" || activeTab === "executive_dashboard") && <ExecutiveSummaryPanel />}
      {(activeTab === "live-feed" || activeTab === "live_feed") && <LiveThreatMonitorPanel />}
      {(activeTab === "threat-analytics" || activeTab === "threat_analytics") && <ThreatAnalyticsPanel />}
      {activeTab === "ai" && <ExplainableAIPanel />}
      {(activeTab === "xai-engine" || activeTab === "xai_engine") && <ExplainableAIPanel />}
      {(activeTab === "threat-prediction" || activeTab === "threat_prediction") && <ThreatPredictionPanel />}
      {(activeTab === "ai-accuracy" || activeTab === "ai_accuracy") && <AIAccuracyPanel />}
      {(activeTab === "vuln-scanner" || activeTab === "vuln_scanner") && <VulnScannerPanel />}
      {(activeTab === "user-activity" || activeTab === "user_activity") && <UserActivityPanel />}
      {(activeTab === "login-history" || activeTab === "login_history") && <LoginHistoryPanel />}
      {(activeTab === "reports" || activeTab === "threat_reports") && <ThreatReportsPanel />}
      {(activeTab === "user-analytics" || activeTab === "user_reports") && <UserReportsPanel />}
      {(activeTab === "audit-logs" || activeTab === "audit_logs") && <AuditReportsPanel />}
      {(activeTab === "security-settings" || activeTab === "security_settings") && <SecuritySettingsPanel />}
      {activeTab === "profile" && <ProfilePanel />}
      {(activeTab === "all-notifications" || activeTab === "all_notifications") && <NotificationsPanel />}
    </div>
  );
}
