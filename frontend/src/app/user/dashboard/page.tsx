import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, ResponsiveContainer
} from "recharts";
import {
  ShieldAlert, Cpu, Download, CheckCircle, Clock, Lock, Settings, RefreshCw, Activity, Sliders, AlertTriangle
} from "lucide-react";

import URLScannerPanel from "../../dashboard/threats/URLScannerPanel";
import EmailScannerPanel from "../../dashboard/threats/EmailScannerPanel";
import FileScannerPanel from "../../dashboard/threats/FileScannerPanel";
import ScanHistoryPanel from "../../dashboard/scan-history/ScanHistoryPanel";
import ExplainableAIPanel from "../../dashboard/security-ai/ExplainableAIPanel";
import ThreatPredictionPanel from "../../dashboard/security-ai/ThreatPredictionPanel";
import UserReportsPanel from "../../dashboard/reports/UserReportsPanel";
import ThreatReportsPanel from "../../dashboard/reports/ThreatReportsPanel";
import ExportReportsPanel from "../../dashboard/reports/ExportReportsPanel";
import NotificationsPanel from "../../dashboard/notifications/NotificationsPanel";
import ProfilePanel from "../../dashboard/profile/ProfilePanel";
import SecuritySettingsPanel from "../../dashboard/security-settings/SecuritySettingsPanel";

// Import user components we built
import { SecurityRecommendationsPanel } from "../../dashboard/page";
import { UserSecurityScorePanel } from "../../dashboard/page";
import RecentActivityPanel from "../../dashboard/user-activity/RecentActivityPanel";

export default function UserDashboard() {
  const { user, token, role } = useAuth();
  const [activeTab, setActiveTab] = useState("dashboard");
  const [userDashboard, setUserDashboard] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab") || "dashboard";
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

  useEffect(() => {
    if (token) {
      fetchDashboardData();
    }
  }, [token]);

  const fetchDashboardData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/user-dashboard/summary`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setUserDashboard(await res.json());
      }
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  const handleActionRedirect = (tabId: string) => {
    setActiveTab(tabId);
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  if (loading || !userDashboard) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  const uStats = userDashboard.stats;
  const uScans = userDashboard.recentScans || [];
  const uThreats = userDashboard.unresolvedThreats || [];
  const uActivity = userDashboard.recentActivity || [];
  const uNotifs = userDashboard.latestNotifications || [];

  return (
    <div className="space-y-6">
      {activeTab === "dashboard" && (
        <div className="space-y-6 animate-fade-in">
          {/* Header */}
          <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel">
            <div>
              <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / User / Overview</div>
              <h1 className="text-2xl font-bold text-slate-100 mt-1">Welcome Back, {userDashboard?.user?.username || user?.username || "Operator"}</h1>
              <p className="text-xs text-slate-400 mt-1">Today is {new Date().toLocaleDateString(undefined, { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' })}</p>
            </div>
            <div className="flex items-center gap-3">
              <button onClick={() => handleActionRedirect("url-scanner")} className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs transition-colors cursor-pointer">Start New Scan</button>
              <button onClick={fetchDashboardData} className="h-9 px-3 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors"><RefreshCw className="w-3.5 h-3.5" /></button>
            </div>
          </div>

          {/* Quick Stats Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-2xl border border-slate-800 bg-[#1E293B]/30 glass-panel flex justify-between items-center cursor-pointer hover:border-slate-700 transition-colors" onClick={() => handleActionRedirect("user-security-score")}>
              <div>
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Security Score</span>
                <h3 className="text-2xl font-extrabold text-emerald-400 mt-1 font-mono">{userDashboard.securityScore || 92} / 100</h3>
              </div>
              <div className="w-10 h-10 rounded-xl bg-emerald-500/10 flex items-center justify-center text-emerald-400"><CheckCircle className="w-5 h-5" /></div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#1E293B]/30 glass-panel flex justify-between items-center cursor-pointer hover:border-slate-700 transition-colors" onClick={() => handleActionRedirect("scan-history")}>
              <div>
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Total Scans Run</span>
                <h3 className="text-2xl font-extrabold text-slate-100 mt-1 font-mono">{uStats?.total_scans || 0}</h3>
              </div>
              <div className="w-10 h-10 rounded-xl bg-blue-500/10 flex items-center justify-center text-blue-400"><Clock className="w-5 h-5" /></div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#1E293B]/30 glass-panel flex justify-between items-center cursor-pointer hover:border-slate-700 transition-colors" onClick={() => handleActionRedirect("user-threat-reports")}>
              <div>
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">Threats Detected</span>
                <h3 className="text-2xl font-extrabold text-rose-500 mt-1 font-mono">{uStats?.critical_threats + uStats?.high_threats + uStats?.medium_threats || 0}</h3>
              </div>
              <div className="w-10 h-10 rounded-xl bg-rose-500/10 flex items-center justify-center text-rose-400"><AlertTriangle className="w-5 h-5" /></div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#1E293B]/30 glass-panel flex justify-between items-center cursor-pointer hover:border-slate-700 transition-colors" onClick={() => handleActionRedirect("security-recommendations")}>
              <div>
                <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">AI Tips Complete</span>
                <h3 className="text-2xl font-extrabold text-cyan-400 mt-1 font-mono">{userDashboard.completedTipsCount || 0}</h3>
              </div>
              <div className="w-10 h-10 rounded-xl bg-cyan-500/10 flex items-center justify-center text-cyan-400"><Cpu className="w-5 h-5" /></div>
            </div>
          </div>

          {/* Quick Actions Shortcuts */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Launch Diagnostic Scan</h3>
              <div className="grid grid-cols-3 gap-2 text-[10px] font-mono">
                <button onClick={() => handleActionRedirect("url-scanner")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold transition-all text-center cursor-pointer">URL SCAN</button>
                <button onClick={() => handleActionRedirect("email-scanner")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold transition-all text-center cursor-pointer">EMAIL SCAN</button>
                <button onClick={() => handleActionRedirect("file-scanner")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold transition-all text-center cursor-pointer">FILE SCAN</button>
              </div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4 col-span-2">
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Security Quick Actions</h3>
              <div className="flex flex-wrap gap-2 text-[10px] font-mono">
                <button onClick={() => handleActionRedirect("security-settings")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold cursor-pointer">Verify Phone Number</button>
                <button onClick={() => handleActionRedirect("security-settings")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold cursor-pointer">Generate Recovery Codes</button>
                <button onClick={() => handleActionRedirect("security-recommendations")} className="py-2 px-3 border border-slate-800 bg-slate-900/60 hover:bg-slate-900 rounded-lg text-slate-300 font-bold cursor-pointer">View AI Recommendations</button>
              </div>
            </div>
          </div>

          {/* Active Threats & Scans History */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Unresolved Threats</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[10px] font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-500 uppercase">
                      <th className="py-2">Target</th>
                      <th>Risk</th>
                      <th>Detection Engine</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {uThreats.map((t: any, idx: number) => (
                      <tr key={idx} className="border-b border-slate-900 text-slate-300">
                        <td className="py-2 truncate max-w-[120px]">{t.target}</td>
                        <td>
                          <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                            t.risk_score >= 70 ? 'bg-red-500/10 text-red-400' : 'bg-amber-500/10 text-amber-400'
                          }`}>{t.risk_score}%</span>
                        </td>
                        <td>{t.scan_type}</td>
                        <td className="text-rose-400 font-bold">Unresolved</td>
                      </tr>
                    ))}
                    {uThreats.length === 0 && (
                      <tr>
                        <td colSpan={4} className="py-4 text-center text-slate-550">🎉 No active security threats found!</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
              <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider">Recent Scans</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[10px] font-mono">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-500 uppercase">
                      <th className="py-2">Date</th>
                      <th>Type</th>
                      <th>Checked</th>
                      <th>Result</th>
                    </tr>
                  </thead>
                  <tbody>
                    {uScans.map((s: any, idx: number) => (
                      <tr key={idx} className="border-b border-slate-900 text-slate-300">
                        <td className="py-2">{new Date(s.timestamp).toLocaleDateString()}</td>
                        <td>{s.scan_type}</td>
                        <td>{s.target}</td>
                        <td>
                          <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                            s.status === 'Malicious' ? 'bg-red-500/10 text-red-400' : 'bg-emerald-500/10 text-emerald-400'
                          }`}>{s.status}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Switches for specific User routes */}
      {(activeTab === "user-security-score" || activeTab === "user_security_score") && <UserSecurityScorePanel />}
      {(activeTab === "user-activity" || activeTab === "user_activity") && <RecentActivityPanel />}
      {(activeTab === "url-scanner" || activeTab === "url_scanner") && <URLScannerPanel />}
      {(activeTab === "email-scanner" || activeTab === "email_scanner") && <EmailScannerPanel />}
      {(activeTab === "file-scanner" || activeTab === "file_scanner") && <FileScannerPanel />}
      {(activeTab === "scan-history" || activeTab === "scan_history") && <ScanHistoryPanel />}
      {activeTab === "ai" && <ExplainableAIPanel />}
      {(activeTab === "threat-prediction" || activeTab === "threat_prediction") && <ThreatPredictionPanel />}
      {(activeTab === "security-recommendations" || activeTab === "security_recommendations") && <SecurityRecommendationsPanel />}
      {(activeTab === "user-scan-reports" || activeTab === "user_scan_reports") && <UserReportsPanel />}
      {(activeTab === "user-threat-reports" || activeTab === "user_threat_reports") && <ThreatReportsPanel />}
      {(activeTab === "user-download-reports" || activeTab === "user_download_reports") && <ExportReportsPanel />}
      {(activeTab === "all-notifications" || activeTab === "all_notifications") && <NotificationsPanel />}
      {activeTab === "profile" && <ProfilePanel />}
      {(activeTab === "security-settings" || activeTab === "security_settings") && <SecuritySettingsPanel />}
    </div>
  );
}
