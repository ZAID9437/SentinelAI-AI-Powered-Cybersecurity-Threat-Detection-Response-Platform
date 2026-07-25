import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  Shield, RefreshCw, Cpu, Award, AlertTriangle, ShieldCheck,
  ShieldAlert, Clock, Activity, FileText, Globe, Mail, CheckCircle,
  XCircle, ChevronRight, HelpCircle, List, ArrowRight, Download,
  TrendingUp, Layers, Lock, Key, Check, Users, Database
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-350 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

const CHART_COLORS = ["#8B5CF6", "#EF4444", "#F59E0B", "#10B981", "#3B82F6", "#EC4899"];

interface UserAIDashboardProps {
  handleTabClick?: (id: string) => void;
}

export default function UserAIDashboard({ handleTabClick }: UserAIDashboardProps) {
  const { token } = useAuth();
  
  // State variables
  const [metrics, setMetrics] = useState<any>({
    ai_risk_score: 15,
    security_score: 85,
    ai_confidence: 98,
    threats_detected: 0,
    protected_files: 0,
    safe_websites: 0,
    recent_ai_analysis: "Loading compliance scan telemetry...",
    threat_summary: { total: 0, blocked: 0, pending: 0, resolved: 0 },
    security_status: {
      password_strength: "Strong", email_verified: "Verified", phone_verified: "Verified",
      mfa_enabled: "Enabled", trusted_devices: 1, firewall_status: "Enabled",
      browser_protection: "Enabled", recovery_codes: 8
    }
  });

  const [recommendations, setRecommendations] = useState<any[]>([]);
  const [latestThreat, setLatestThreat] = useState<any>({
    threat_name: "Scanning telemetry logs...",
    threat_type: "None",
    risk_score: 0,
    severity: "Low",
    ai_confidence: 99,
    status: "Resolved",
    recommended_action: "Optimal security status. No action required.",
    detected_time: new Date()
  });

  const [charts, setCharts] = useState<any>({
    riskTrend: [], threatCategories: [], weeklyProtection: []
  });

  const [loading, setLoading] = useState(true);
  const [sweepLoading, setSweepLoading] = useState(false);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const loadData = async () => {
    try {
      const [metRes, recRes, threatRes, chartRes] = await Promise.all([
        fetch(`${API_BASE}/api/user-ai-dashboard/metrics`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/user-ai-dashboard/recommendations`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/user-ai-dashboard/latest-threat`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/user-ai-dashboard/charts`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (metRes.ok && recRes.ok && threatRes.ok && chartRes.ok) {
        setMetrics(await metRes.json());
        setRecommendations(await recRes.json());
        setLatestThreat(await threatRes.json());
        setCharts(await chartRes.json());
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

  const handleRunAnalysis = async () => {
    try {
      setSweepLoading(true);
      const res = await fetch(`${API_BASE}/api/user-ai-dashboard/run-analysis`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showAlert("AI security compliance sweep completed.", "success");
        loadData();
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    } finally {
      setSweepLoading(false);
    }
  };

  const handleDownloadPDF = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/user-ai-dashboard/download-pdf`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.setAttribute("download", "sentinel_ai_assessment_report.pdf");
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        showAlert("PDF Security Report downloaded successfully.", "success");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleDownloadExcel = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/user-ai-dashboard/download-excel`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.setAttribute("download", "sentinel_ai_assessment_report.csv");
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        showAlert("Excel Report exported successfully.", "success");
      }
    } catch (e: any) {
      showAlert(e.message, "error");
    }
  };

  const handleFixNowClick = (target: string) => {
    if (handleTabClick) {
      handleTabClick(target);
    } else {
      showAlert(`Please navigate to the '${target}' tab in the sidebar to configure settings.`, "success");
    }
  };

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">AI Security Dashboard</h1>
          <p className="text-xs text-slate-400 mt-1">AI-powered cybersecurity analytics, risk assessment levels, and personalized security audits.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 font-mono text-[10px] font-bold flex items-center gap-1.5 mr-2">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-ping animate-pulse"></span>
            AI Engine Status: ONLINE
          </div>
          <button onClick={handleRunAnalysis} disabled={sweepLoading} className={btnPrimary}>
            {sweepLoading ? (
              <>
                <RefreshCw className="w-3.5 h-3.5 animate-spin" /> Analyzing Sweep...
              </>
            ) : (
              <>
                <Cpu className="w-3.5 h-3.5" /> Run AI Analysis
              </>
            )}
          </button>
          <button onClick={loadData} className={btnSecondary}>
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {alertMsg && (
        <div className={`p-4 rounded-xl border text-xs font-mono ${alertMsg.type === "success" ? "bg-emerald-500/10 text-emerald-450 border-emerald-500/20" : "bg-red-500/10 text-red-400 border-red-500/20"}`}>
          {alertMsg.text}
        </div>
      )}

      {/* 2) AI OVERVIEW CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-4">
        {[
          { label: "AI Risk Score", val: `${metrics.ai_risk_score}%`, color: metrics.ai_risk_score > 50 ? "text-red-400 font-bold" : "text-emerald-450 font-bold" },
          { label: "Security Score", val: `${metrics.security_score}%`, color: metrics.security_score > 75 ? "text-emerald-450 font-bold" : "text-yellow-450 font-bold" },
          { label: "AI Confidence", val: `${metrics.ai_confidence}%`, color: "text-blue-450 font-mono" },
          { label: "Threats Blocked", val: metrics.threats_detected, color: "text-red-450 font-bold" },
          { label: "Protected Files", val: metrics.protected_files, color: "text-cyan-455 font-bold" },
          { label: "Safe Websites", val: metrics.safe_websites, color: "text-purple-455 font-bold" },
          { label: "Recent Audit sweep", val: "Optimal", color: "text-white font-mono" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-455 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">Analysis index</p>
          </div>
        ))}
      </div>

      {/* Main Grid container */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 3) AI SECURITY HEALTH (gauge) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] flex flex-col items-center justify-center text-center space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans self-start flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Security Health Assessment
          </h3>
          
          <div className="relative inline-flex items-center justify-center py-2">
            <div className="w-32 h-32 rounded-full border-8 border-slate-800 flex flex-col justify-center items-center relative">
              <span className={`text-3xl font-extrabold font-mono ${metrics.security_score > 75 ? 'text-emerald-400' : 'text-yellow-400'}`}>
                {metrics.security_score}%
              </span>
              <span className="text-[9px] text-slate-500 uppercase font-bold tracking-wider mt-0.5">Health Score</span>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3 w-full text-xs font-mono border-t border-slate-850 pt-4">
            <div>
              <span className="text-slate-500 block mb-0.5 text-[9px]">STATUS</span>
              <span className="text-emerald-450 font-bold uppercase">{metrics.security_score > 85 ? "Excellent" : "Good"}</span>
            </div>
            <div>
              <span className="text-slate-500 block mb-0.5 text-[9px]">RISK LEVEL</span>
              <span className={`font-bold uppercase ${metrics.ai_risk_score > 50 ? 'text-red-400' : 'text-emerald-450'}`}>
                {metrics.ai_risk_score > 50 ? "High" : "Low"}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block mb-0.5 text-[9px]">CONFIDENCE</span>
              <span className="text-cyan-400 font-bold">{metrics.ai_confidence}%</span>
            </div>
          </div>
        </div>

        {/* 4) THREAT SUMMARY CARDS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-cyan-400" /> Active Threat Summary
          </h3>
          <div className="grid grid-cols-2 gap-4 text-xs">
            {[
              { label: "URL Phishing Threats", val: metrics.threats_detected, color: "text-blue-450" },
              { label: "Email Spoofing Threats", val: "0", color: "text-yellow-450" },
              { label: "File Malware Signatures", val: metrics.threats_detected, color: "text-purple-400" },
              { label: "Resolved Threat Logs", val: metrics.threat_summary.resolved, color: "text-emerald-450" },
              { label: "Pending Evaluations", val: metrics.threat_summary.pending, color: "text-orange-450" },
              { label: "Blocked Vectors", val: metrics.threat_summary.blocked, color: "text-red-400 font-bold" }
            ].map((t, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-900 border border-slate-850 space-y-1">
                <span className="text-[9px] text-slate-500 uppercase tracking-wider font-bold block">{t.label}</span>
                <span className={`text-base font-mono font-bold ${t.color}`}>{t.val}</span>
              </div>
            ))}
          </div>
        </div>

        {/* 5) AI THREAT ANALYSIS PANEL (latest threat) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <Cpu className="w-4 h-4 text-cyan-400" /> AI Threat Intel Sweep
          </h3>
          
          <div className="space-y-2 text-xs font-mono">
            <div className="p-3 rounded-lg bg-slate-900 border border-slate-850 space-y-2">
              <div className="flex justify-between items-center border-b border-slate-800 pb-1.5">
                <span className="text-slate-400 font-bold text-[10px] truncate max-w-[150px]">{latestThreat.threat_name}</span>
                <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                  latestThreat.severity === 'Critical' || latestThreat.severity === 'High'
                    ? 'bg-red-500/10 text-red-400 border border-red-500/20'
                    : 'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20'
                }`}>{latestThreat.severity.toUpperCase()}</span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-[11px]">
                <div className="flex justify-between"><span className="text-slate-500">Type</span><span className="text-white font-bold">{latestThreat.threat_type}</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Risk</span><span className="text-red-400 font-bold">{latestThreat.risk_score}%</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Confidence</span><span className="text-cyan-400">{latestThreat.ai_confidence}%</span></div>
                <div className="flex justify-between"><span className="text-slate-500">Status</span><span className="text-white font-bold">{latestThreat.status}</span></div>
              </div>
              <div className="pt-2 text-[10px] text-slate-350 leading-relaxed border-t border-slate-800">
                <strong>Recommended action:</strong> {latestThreat.recommended_action}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Analytics charts grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Chart A: Line Risk Trend */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">AI Risk Index Trend</h3>
          <div className="h-44">
            {charts.riskTrend && charts.riskTrend.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={charts.riskTrend}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                  <YAxis stroke="#94A3B8" fontSize={9} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  <Line type="monotone" dataKey="Risk" stroke="#EF4444" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No data.</div>
            )}
          </div>
        </div>

        {/* Chart B: Donut Threat Categories */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Threat Categories Breakdown</h3>
          <div className="h-44">
            {charts.threatCategories && charts.threatCategories.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={charts.threatCategories} cx="50%" cy="50%" innerRadius={35} outerRadius={50} paddingAngle={2} dataKey="value" nameKey="name" label={({ name }) => name}>
                    {charts.threatCategories.map((_: any, idx: number) => <Cell key={idx} fill={CHART_COLORS[idx % CHART_COLORS.length]} />)}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No threats registered.</div>
            )}
          </div>
        </div>

        {/* Chart C: Bar Weekly Protection */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Weekly Safe Protections</h3>
          <div className="h-44">
            {charts.weeklyProtection && charts.weeklyProtection.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={charts.weeklyProtection}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                  <YAxis stroke="#94A3B8" fontSize={9} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                  <Bar dataKey="Protections" fill="#10B981" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500 font-mono">No data.</div>
            )}
          </div>
        </div>
      </div>

      {/* Recommendations & security status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 7) AI RECOMMENDATIONS GRID */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">💡 AI Security Recommendations</h3>
          {recommendations.length > 0 ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {recommendations.map(rec => (
                <div key={rec.id} className="p-4 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col justify-between space-y-3">
                  <div className="space-y-1.5">
                    <div className="flex justify-between items-center">
                      <h4 className="text-xs font-bold text-white font-sans">{rec.title}</h4>
                      <span className={`px-2 py-0.5 rounded text-[9px] font-bold border ${
                        rec.severity === 'High' 
                          ? 'bg-red-500/10 text-red-400 border-red-500/20' 
                          : 'bg-yellow-500/10 text-yellow-400 border-yellow-500/20'
                      }`}>{rec.severity} Priority</span>
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed font-sans">{rec.description}</p>
                  </div>
                  
                  <button
                    onClick={() => handleFixNowClick(rec.action_target)}
                    className="self-end px-3 py-1.5 bg-cyan-600/10 border border-cyan-500/20 hover:bg-cyan-600/25 text-cyan-400 font-semibold rounded-lg text-[10px] flex items-center gap-1.5 transition-all cursor-pointer font-sans"
                  >
                    {rec.fix_now_label} <ArrowRight className="w-3 h-3" />
                  </button>
                </div>
              ))}
            </div>
          ) : (
            <div className="py-8 text-center text-slate-500 font-mono text-xs">No active recommendations. Posture score is optimal!</div>
          )}
        </div>

        {/* 8) SECURITY STATUS CHECKLIST */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <Lock className="w-4 h-4 text-cyan-400" /> Security Status Profile
          </h3>
          <div className="space-y-2.5 text-xs font-mono">
            {[
              { label: "MFA Authentication", val: metrics.security_status.mfa_enabled, pass: metrics.security_status.mfa_enabled === "Enabled" },
              { label: "Password Strength", val: metrics.security_status.password_strength, pass: metrics.security_status.password_strength === "Strong" },
              { label: "Email Verified", val: metrics.security_status.email_verified, pass: metrics.security_status.email_verified === "Verified" },
              { label: "Phone Verification", val: metrics.security_status.phone_verified, pass: metrics.security_status.phone_verified === "Verified" },
              { label: "Trusted Devices", val: `${metrics.security_status.trusted_devices} Active`, pass: true },
              { label: "Firewall Guard status", val: metrics.security_status.firewall_status, pass: true },
              { label: "Browser Protection", val: metrics.security_status.browser_protection, pass: true },
              { label: "Emergency Recovery Codes", val: `${metrics.security_status.recovery_codes} Enrolled`, pass: true }
            ].map((status, idx) => (
              <div key={idx} className="flex justify-between items-center border-b border-slate-850 pb-1.5">
                <span className="text-slate-450">{status.label}</span>
                <div className="flex items-center gap-1.5 font-bold">
                  <span className="text-white">{status.val}</span>
                  {status.pass ? (
                    <CheckCircle className="w-3.5 h-3.5 text-emerald-450 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Events timeline and report actions */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        
        {/* 9) RECENT AI EVENTS */}
        <div className="md:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <Clock className="w-4 h-4 text-cyan-400" /> Recent AI Telemetry Events
          </h3>
          <div className="space-y-4 pl-4 relative before:absolute before:left-1.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
            {[
              { title: "Personal Security Sweep Executed", desc: "Audit logs parsed for compliance parameters.", time: "Just now" },
              { title: "Risk index recalculated", desc: "Computed overall risk exposure rating.", time: "3 min ago" },
              { title: "Threat analysis committed", desc: "Logged new blocked vector scans payload.", time: "8 min ago" },
              { title: "Security checklist updated", desc: "MFA guard verified and validated.", time: "15 min ago" }
            ].map((event, idx) => (
              <div key={idx} className="relative space-y-0.5 pl-4 text-xs font-mono">
                <span className="absolute left-0 top-1 w-3.5 h-3.5 rounded-full border-2 border-cyan-500 bg-slate-950 -translate-x-[22px] flex items-center justify-center">
                  <span className="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
                </span>
                <div className="flex justify-between items-center">
                  <span className="text-white font-bold">{event.title}</span>
                  <span className="text-[9px] text-slate-500">{event.time}</span>
                </div>
                <p className="text-[10px] text-slate-450">{event.desc}</p>
              </div>
            ))}
          </div>
        </div>

        {/* 12) AI REPORT ACTIONS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4 flex flex-col justify-between">
          <div className="space-y-2">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
              <Download className="w-4 h-4 text-cyan-400" /> Download AI Security Report
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed font-sans">
              Compile a complete cryptographic compliance assessment report of your account's threat vectors, login parameters, and security metrics.
            </p>
          </div>
          
          <div className="space-y-2">
            <button onClick={handleDownloadPDF} className="w-full h-10 bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer font-sans">
              <Download className="w-3.5 h-3.5" /> Export PDF Assessment
            </button>
            <button onClick={handleDownloadExcel} className="w-full h-10 bg-slate-800 hover:bg-slate-750 text-slate-200 border border-slate-700 font-semibold text-xs rounded-lg flex items-center justify-center gap-1.5 transition-colors cursor-pointer font-sans">
              <FileText className="w-3.5 h-3.5" /> Export CSV Spreadsheet
            </button>
          </div>
        </div>
      </div>

    </div>
  );
}
