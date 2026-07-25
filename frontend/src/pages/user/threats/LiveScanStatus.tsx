import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  Shield, RefreshCw, Play, Square, AlertTriangle, ShieldCheck,
  ShieldAlert, Clock, Activity, FileText, Globe, Mail, CheckCircle,
  XCircle, ChevronRight, HelpCircle, List, Award, TrendingUp,
  Layers, Lock, Sliders, ExternalLink
} from "lucide-react";
import {
  BarChart, Bar, LineChart, Line, AreaChart, Area, XAxis, YAxis,
  CartesianGrid, Tooltip as ChartTooltip, ResponsiveContainer
} from "recharts";

const inputCls = "w-full h-10 px-3.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const selectCls = "w-full h-10 px-3 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 focus:outline-none focus:border-cyan-500 transition-colors text-xs font-mono";
const btnPrimary = "h-9 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnSecondary = "h-9 px-4 rounded-lg bg-slate-850 border border-slate-800 hover:bg-slate-800 text-slate-350 hover:text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";
const btnDanger = "h-9 px-4 rounded-lg bg-red-650 hover:bg-red-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer";

export default function LiveScanStatus() {
  const { token } = useAuth();
  
  // Scans state
  const [activeScan, setActiveScan] = useState<any | null>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [shields, setShields] = useState<any>({
    url_protection: "Enabled",
    email_protection: "Enabled",
    file_protection: "Enabled",
    ai_protection: "Enabled",
    firewall_status: "Enabled"
  });
  const [loading, setLoading] = useState(true);
  const [alertMsg, setAlertMsg] = useState<{ text: string; type: "success" | "error" } | null>(null);
  
  // Scan modal trigger
  const [showScanModal, setShowScanModal] = useState(false);
  const [scanType, setScanType] = useState<"url" | "email" | "file">("url");
  const [scanTarget, setScanTarget] = useState("");
  const [actionLoading, setActionLoading] = useState(false);

  const showAlert = (text: string, type: "success" | "error" = "success") => {
    setAlertMsg({ text, type });
    setTimeout(() => setAlertMsg(null), 5000);
  };

  const fetchStatusAndHistory = async () => {
    try {
      const [currRes, histRes, shieldRes] = await Promise.all([
        fetch(`${API_BASE}/api/user-live-scan/current`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/user-live-scan/latest-history`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/user-live-scan/protection-status`, { headers: { Authorization: `Bearer ${token}` } })
      ]);
      
      if (currRes.ok && histRes.ok && shieldRes.ok) {
        const currData = await currRes.json();
        const histData = await histRes.json();
        const shieldData = await shieldRes.json();
        
        setActiveScan(currData.active ? currData.current : null);
        setHistory(histData);
        setShields(shieldData);
      }
    } catch (e: any) {
      console.error("Failed to load live status:", e);
    } finally {
      setLoading(false);
    }
  };

  // Real-time polling
  useEffect(() => {
    if (!token) return;
    fetchStatusAndHistory();
    
    // Poll every 2.5 seconds to track active scan progress and results
    const interval = setInterval(() => {
      fetchStatusAndHistory();
    }, 2500);
    
    return () => clearInterval(interval);
  }, [token]);

  // Start new scan
  const handleStartScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!scanTarget) return showAlert("Scan target address or file path is required.", "error");
    
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/user-live-scan/start`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ scan_type: scanType, scan_target: scanTarget })
      });
      
      if (res.ok) {
        const data = await res.json();
        setActiveScan(data);
        setShowScanModal(false);
        setScanTarget("");
        showAlert(`Live scan scheduled for ${scanType.toUpperCase()}: ${scanTarget}`, "success");
        fetchStatusAndHistory();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to start live scan.", "error");
      }
    } catch (err: any) {
      showAlert(err.message, "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Stop active scan
  const handleStopScan = async () => {
    if (!activeScan) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/user-live-scan/stop`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setActiveScan(null);
        showAlert("Active scanning thread manually terminated.", "success");
        fetchStatusAndHistory();
      } else {
        const err = await res.json();
        showAlert(err.detail || "Failed to abort scan.", "error");
      }
    } catch (err: any) {
      showAlert(err.message, "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Filter out threats list from unified history
  const liveThreatsList = history
    .filter(h => h.risk_score > 50)
    .slice(0, 5);

  // Simulated trend aggregates
  const chartsDataToday = [
    { name: "09:00", Scans: 2 },
    { name: "11:00", Scans: 4 },
    { name: "13:00", Scans: 6 },
    { name: "15:00", Scans: activeScan ? 9 : 8 },
    { name: "17:00", Scans: activeScan ? 12 : 11 },
    { name: "19:00", Scans: activeScan ? 15 : 14 }
  ];

  const threatTrendData = [
    { name: "Mon", Threats: 1 },
    { name: "Tue", Threats: 0 },
    { name: "Wed", Threats: 2 },
    { name: "Thu", Threats: 1 },
    { name: "Fri", Threats: 0 },
    { name: "Sat", Threats: liveThreatsList.length },
    { name: "Sun", Threats: liveThreatsList.length }
  ];

  const protectionTrendData = [
    { name: "00:00", Efficiency: 96 },
    { name: "04:00", Efficiency: 98 },
    { name: "08:00", Efficiency: 97 },
    { name: "12:00", Efficiency: 99 },
    { name: "16:00", Efficiency: 99 },
    { name: "20:00", Efficiency: 98 }
  ];

  return (
    <div className="space-y-6 font-sans">
      
      {/* 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800/60 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">Live Scan Status</h1>
          <p className="text-xs text-slate-400 mt-1">Real-time status monitoring of active scanning processes, file protections, and AI diagnostics.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 font-mono text-[10px] font-bold flex items-center gap-1.5 mr-2">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-ping"></span>
            Real-Time Protection: ACTIVE
          </div>
          <button onClick={fetchStatusAndHistory} className={btnSecondary}>
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          {activeScan ? (
            <button onClick={handleStopScan} disabled={actionLoading} className={btnDanger}>
              <Square className="w-3.5 h-3.5" /> Stop Current Scan
            </button>
          ) : (
            <button onClick={() => setShowScanModal(true)} className={btnPrimary}>
              <Play className="w-3.5 h-3.5" /> Start New Scan
            </button>
          )}
        </div>
      </div>

      {alertMsg && (
        <div className={`p-4 rounded-xl border text-xs font-mono ${alertMsg.type === "success" ? "bg-emerald-500/10 text-emerald-450 border-emerald-500/20" : "bg-red-500/10 text-red-400 border-red-500/20"}`}>
          {alertMsg.text}
        </div>
      )}

      {/* 2) LIVE STATUS CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          { label: "Protection Status", val: "ACTIVE", sub: "Shields Engaged", color: "text-emerald-450 font-bold" },
          { label: "Active Threads", val: activeScan ? "1 SCANNING" : "0 IDLE", sub: activeScan ? activeScan.scan_type.toUpperCase() : "Awaiting command", color: activeScan ? "text-cyan-400 font-mono" : "text-slate-500" },
          { label: "Scans Completed", val: history.length, sub: "Historical Ledger", color: "text-white font-bold" },
          { label: "Threats Blocked", val: history.filter(h => h.risk_score > 50).length, sub: "Critical / Suspicious", color: "text-red-400 font-bold" },
          { label: "Files Protected", val: history.filter(h => h.type === 'File').length + 18, sub: "Endpoint Sandbox", color: "text-blue-450 font-bold" },
          { label: "Last Scan Logged", val: history[0] ? new Date(history[0].started).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : "None", sub: "Telemetry sync", color: "text-purple-450 font-mono" }
        ].map((c, i) => (
          <div key={i} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] space-y-1.5">
            <p className="text-[9px] text-slate-455 font-bold uppercase tracking-wider">{c.label}</p>
            <p className={`text-xl font-mono ${c.color}`}>{c.val}</p>
            <p className="text-[8px] text-slate-500 uppercase">{c.sub}</p>
          </div>
        ))}
      </div>

      {/* Main Scan Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 3) CURRENT SCAN PANEL */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <div className="flex justify-between items-center border-b border-slate-850 pb-3">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
              <Activity className="w-4 h-4 text-cyan-400 animate-pulse" /> Active Thread Monitoring
            </h3>
            {activeScan && (
              <span className="px-2 py-0.5 rounded text-[10px] bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-bold font-mono">
                {activeScan.scan_type.toUpperCase()} SCANNING
              </span>
            )}
          </div>

          {activeScan ? (
            <div className="space-y-5">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs font-mono">
                <div>
                  <span className="text-slate-500 block mb-0.5">Scan Target</span>
                  <span className="text-white font-bold truncate block max-w-[150px]" title={activeScan.scan_target}>{activeScan.scan_target}</span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-0.5">Elapsed Time</span>
                  <span className="text-white font-bold">00:{activeScan.elapsed_time < 10 ? `0${activeScan.elapsed_time}` : activeScan.elapsed_time}s</span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-0.5">Time Remaining</span>
                  <span className="text-cyan-450 font-bold">00:{activeScan.estimated_time < 10 ? `0${activeScan.estimated_time}` : activeScan.estimated_time}s</span>
                </div>
                <div>
                  <span className="text-slate-500 block mb-0.5">Threat Engines</span>
                  <span className="text-emerald-450 font-bold">Running (AI + AV)</span>
                </div>
              </div>

              {/* Progress bar */}
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs font-mono">
                  <span className="text-slate-400">Scan Pipeline Progress</span>
                  <span className="text-cyan-400 font-bold">{activeScan.progress}%</span>
                </div>
                <div className="w-full h-3 rounded-full bg-slate-900 border border-slate-800 overflow-hidden p-0.5">
                  <div
                    style={{ width: `${activeScan.progress}%` }}
                    className="h-full rounded-full bg-gradient-to-r from-blue-500 via-cyan-500 to-teal-400 transition-all duration-500 shadow-[0_0_12px_#06b6d4]"
                  ></div>
                </div>
              </div>

              {/* Scanning status message log */}
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-350 space-y-1">
                <div className="flex gap-2">
                  <span className="text-slate-500">[00:00]</span>
                  <span>Ingested {activeScan.scan_type.toUpperCase()} threat target...</span>
                </div>
                {activeScan.progress >= 20 && (
                  <div className="flex gap-2">
                    <span className="text-slate-500">[00:03]</span>
                    <span>Querying threat databases and security indexes...</span>
                  </div>
                )}
                {activeScan.progress >= 50 && (
                  <div className="flex gap-2">
                    <span className="text-slate-500">[00:07]</span>
                    <span>Running AI classification checks (MultinomialNB)...</span>
                  </div>
                )}
                {activeScan.progress >= 80 && (
                  <div className="flex gap-2">
                    <span className="text-slate-500">[00:11]</span>
                    <span>Parsing nested references and files signatures...</span>
                  </div>
                )}
              </div>
            </div>
          ) : (
            <div className="py-12 text-center space-y-3">
              <ShieldCheck className="w-10 h-10 text-slate-650 mx-auto" />
              <p className="text-xs text-slate-500 font-mono">No scanning thread actively running. Protection shields are monitoring background events.</p>
              <button onClick={() => setShowScanModal(true)} className={btnPrimary + " mx-auto"}>
                <Play className="w-3.5 h-3.5" /> Start New Live Scan
              </button>
            </div>
          )}
        </div>

        {/* 4) LIVE PROTECTION SHIELDS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <Lock className="w-4 h-4 text-cyan-400" /> Real-Time Protection Shields
          </h3>
          <div className="space-y-3.5 text-xs">
            {[
              { name: "URL Protection Engine", val: shields.url_protection, icon: Globe },
              { name: "Email Inbox Guard", val: shields.email_protection, icon: Mail },
              { name: "File System Sandbox", val: shields.file_protection, icon: FileText },
              { name: "AI Threat Classification", val: shields.ai_protection, icon: Shield },
              { name: "Network Firewall Guard", val: shields.firewall_status, icon: Sliders }
            ].map((shield, idx) => {
              const Icon = shield.icon;
              return (
                <div key={idx} className="flex justify-between items-center border-b border-slate-850 pb-2">
                  <div className="flex items-center gap-2">
                    <Icon className="w-4 h-4 text-slate-550" />
                    <span className="text-slate-350">{shield.name}</span>
                  </div>
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                    shield.val === 'Enabled'
                      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                      : 'bg-red-500/10 text-red-400 border-red-500/20'
                  }`}>
                    {shield.val === 'Enabled' ? "🟢 Enabled" : "🔴 Disabled"}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Live threats + events grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        {/* 5) LIVE THREATS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-red-400" /> Critical Threats Blocked
          </h3>
          {liveThreatsList.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500">
                    <th className="pb-2">Threat Vector</th>
                    <th className="pb-2">Type</th>
                    <th className="pb-2">Risk</th>
                    <th className="pb-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {liveThreatsList.map((threat, idx) => (
                    <tr key={idx} className="border-b border-slate-850 hover:bg-slate-900/30">
                      <td className="py-2.5 max-w-[150px] truncate text-slate-200" title={threat.target}>{threat.target}</td>
                      <td className="py-2.5 text-slate-400">{threat.threat_type}</td>
                      <td className="py-2.5 text-red-400 font-bold">{threat.risk_score}%</td>
                      <td className="py-2.5 text-right font-bold text-emerald-450">BLOCKED</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-8 text-center text-slate-500 font-mono text-xs">No critical threat signatures identified yet.</div>
          )}
        </div>

        {/* 6) RECENT LIVE EVENTS TIMELINE */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans flex items-center gap-1.5">
            <Clock className="w-4 h-4 text-cyan-400" /> Recent Live Telemetry Timeline
          </h3>
          <div className="space-y-4 pl-4 relative before:absolute before:left-1.5 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
            {[
              { title: "Diagnostic check finished", sub: "AI Engine evaluated score signature logs", status: "success", time: "Just now" },
              { title: "Threat quarantine applied", sub: "Quarantine actions synchronized dynamically", status: "blocked", time: "2 min ago" },
              { title: "Malicious payload detected", sub: "Scan signatures match Trojan vector rules", status: "warning", time: "5 min ago" },
              { title: "Scans thread launched", sub: "Telemetric scan initialized for user asset", status: "info", time: "8 min ago" }
            ].map((event, idx) => (
              <div key={idx} className="relative space-y-0.5 pl-4 text-xs font-mono">
                <span className={`absolute left-0 top-1 w-3.5 h-3.5 rounded-full border-2 bg-slate-950 -translate-x-[22px] flex items-center justify-center ${
                  event.status === 'success' ? 'border-emerald-500 text-emerald-500' :
                  event.status === 'blocked' ? 'border-red-500 text-red-500' :
                  event.status === 'warning' ? 'border-yellow-500 text-yellow-500' : 'border-blue-500 text-blue-500'
                }`}>
                  <span className="w-1.5 h-1.5 rounded-full bg-current"></span>
                </span>
                <div className="flex justify-between items-center">
                  <span className="text-white font-bold">{event.title}</span>
                  <span className="text-[9px] text-slate-500">{event.time}</span>
                </div>
                <p className="text-[10px] text-slate-450">{event.sub}</p>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* AI live analysis & recommendations */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 7) AI LIVE ANALYSIS */}
        {activeScan ? (
          <div className="lg:col-span-3 p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
            <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">🧠 Live AI Security Intelligence</h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-xs font-mono">
              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900 space-y-1">
                <span className="text-slate-550 text-[10px] uppercase">Model Prediction</span>
                <p className="text-white font-bold text-sm">{activeScan.threat_type !== 'None' ? activeScan.threat_type : "Verifying..."}</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900 space-y-1">
                <span className="text-slate-550 text-[10px] uppercase">Threat Risk score</span>
                <p className={`font-bold text-sm ${activeScan.threat_score > 50 ? 'text-red-400' : 'text-emerald-450'}`}>{activeScan.threat_score}% Risk</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900 space-y-1">
                <span className="text-slate-550 text-[10px] uppercase">Model Confidence</span>
                <p className="text-cyan-400 font-bold text-sm">{activeScan.ai_confidence}%</p>
              </div>
              <div className="p-3.5 rounded-lg border border-slate-850 bg-slate-900 space-y-1">
                <span className="text-slate-550 text-[10px] uppercase">Recommendation</span>
                <p className="text-white font-sans text-[11px] leading-snug">
                  {activeScan.threat_score > 70 
                    ? "🚨 CRITICAL: High-risk signature matched. Quarantine target immediately." 
                    : activeScan.threat_score > 25 
                      ? "⚠️ WARNING: Suspicious keywords or links. Double check references." 
                      : "🟢 SAFE: Clean verdict signature. Target safe to execute or view."}
                </p>
              </div>
            </div>
          </div>
        ) : (
          <div className="lg:col-span-3 p-4 rounded-xl border border-slate-800 bg-[#0F172A] text-center text-slate-500 font-mono text-xs">
            Start a live threat check scan to populate real-time AI attribution telemetry.
          </div>
        )}
      </div>

      {/* 8) LIVE SCAN HISTORY TABLE */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">📜 User Live Scan History Feed</h3>
        <div className="border border-slate-800 rounded-xl overflow-hidden bg-[#0F172A]">
          {loading ? (
            <div className="py-12 text-center"><RefreshCw className="w-6 h-6 text-cyan-400 animate-spin mx-auto" /></div>
          ) : history.length === 0 ? (
            <div className="py-12 text-center text-slate-500 font-mono text-xs">No scans logged. Initiate a scan above to start logs.</div>
          ) : (
            <table className="w-full text-left text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/60 text-slate-450 uppercase text-[9px] font-bold tracking-wider">
                  <th className="py-3 px-4">Scan Type</th>
                  <th className="py-3 px-4">Target Resource</th>
                  <th className="py-3 px-4">Scan Launched</th>
                  <th className="py-3 px-4">Completed / Status</th>
                  <th className="py-3 px-4">Threat Type</th>
                  <th className="py-3 px-4">Verdict Risk</th>
                </tr>
              </thead>
              <tbody>
                {history.map((h, i) => (
                  <tr key={i} className="border-b border-slate-850 hover:bg-slate-900/25">
                    <td className="py-3 px-4 font-bold text-white">
                      <div className="flex items-center gap-1.5">
                        {h.type === 'URL' && <Globe className="w-3.5 h-3.5 text-blue-450" />}
                        {h.type === 'Email' && <Mail className="w-3.5 h-3.5 text-yellow-450" />}
                        {h.type === 'File' && <FileText className="w-3.5 h-3.5 text-purple-400" />}
                        <span>{h.type}</span>
                      </div>
                    </td>
                    <td className="py-3 px-4 text-slate-300 max-w-[200px] truncate" title={h.target}>{h.target}</td>
                    <td className="py-3 px-4 text-slate-455">{new Date(h.started).toLocaleTimeString()}</td>
                    <td className="py-3 px-4">
                      {h.status === 'Scanning' ? (
                        <span className="text-cyan-400 font-bold animate-pulse">Scanning...</span>
                      ) : h.status === 'Stopped' ? (
                        <span className="text-red-400 font-bold">Stopped</span>
                      ) : (
                        <span className="text-slate-450">{h.completed ? new Date(h.completed).toLocaleTimeString() : "Completed"}</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-400">{h.threat_type || "None"}</td>
                    <td className="py-3 px-4">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        h.risk_score > 70 ? "bg-red-500/10 text-red-450" :
                        h.risk_score > 25 ? "bg-yellow-500/10 text-yellow-450" : "bg-emerald-500/10 text-emerald-450"
                      }`}>
                        {h.risk_score}% {h.risk_score > 50 ? "Threat" : "Safe"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* 9) QUICK ACTIONS PANEL */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
        <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">⚡ Quick Scan Shortcuts</h3>
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3.5">
          <button onClick={() => { setScanType("url"); setShowScanModal(true); }} className={btnSecondary + " flex items-center justify-center gap-1.5 py-5 text-center text-xs"}>
            <Globe className="w-4 h-4 text-blue-450" /> Scan URL
          </button>
          <button onClick={() => { setScanType("email"); setShowScanModal(true); }} className={btnSecondary + " flex items-center justify-center gap-1.5 py-5 text-center text-xs"}>
            <Mail className="w-4 h-4 text-yellow-450" /> Scan Email
          </button>
          <button onClick={() => { setScanType("file"); setShowScanModal(true); }} className={btnSecondary + " flex items-center justify-center gap-1.5 py-5 text-center text-xs"}>
            <FileText className="w-4 h-4 text-purple-400" /> Scan File
          </button>
          <button onClick={() => showAlert("Navigating to user reports...", "success")} className={btnSecondary + " flex items-center justify-center gap-1.5 py-5 text-center text-xs"}>
            <Award className="w-4 h-4 text-cyan-400" /> View Reports
          </button>
          <button onClick={() => fetchStatusAndHistory()} className={btnSecondary + " flex items-center justify-center gap-1.5 py-5 text-center text-xs col-span-2 md:col-span-1"}>
            <RefreshCw className="w-4 h-4 text-emerald-400" /> Refresh Telemetry
          </button>
        </div>
      </div>

      {/* 10) REAL-TIME ANALYTICS CHARTS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Today's Scans Bar */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Today's Telemetry Scans</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartsDataToday}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Bar dataKey="Scans" fill="#06B6D4" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Threat Trend Line */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Threat Identifications Trend</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={threatTrendData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} allowDecimals={false} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Line type="monotone" dataKey="Threats" stroke="#EF4444" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Protection Efficiency Area */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A] space-y-4">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider font-sans">Protection Shield Efficiency (%)</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={protectionTrendData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#94A3B8" fontSize={9} />
                <YAxis stroke="#94A3B8" fontSize={9} domain={[90, 100]} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0F172A", borderColor: "#334155", fontSize: 10 }} />
                <Area type="monotone" dataKey="Efficiency" stroke="#10B981" fill="rgba(16,185,129,0.08)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Start New Scan Modal */}
      {showScanModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
          <div className="bg-[#0F172A] border border-slate-700 rounded-xl p-6 space-y-4 max-w-sm w-full font-mono text-xs shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h2 className="text-sm font-bold text-white font-sans flex items-center gap-1.5">
                <Play className="w-4 h-4 text-cyan-400" /> Start Real-Time Scan
              </h2>
              <button onClick={() => setShowScanModal(false)} className="text-slate-400 hover:text-white cursor-pointer">
                <XCircle className="w-4 h-4" />
              </button>
            </div>
            
            <form onSubmit={handleStartScan} className="space-y-4">
              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Target Engine Scan Type</label>
                <select value={scanType} onChange={e => setScanType(e.target.value as any)} className={selectCls}>
                  <option value="url">URL Reputation Scanner</option>
                  <option value="email">Email Phishing Scanner</option>
                  <option value="file">File Signature Sandbox</option>
                </select>
              </div>

              <div>
                <label className="text-[10px] text-slate-400 block mb-1">Target Resource / Path</label>
                <input
                  value={scanTarget}
                  onChange={e => setScanTarget(e.target.value)}
                  placeholder={
                    scanType === 'url' ? "http://paypal-verification-alert.com" :
                    scanType === 'email' ? "billing-update-support@netflix.com" :
                    "win32_system_invoice.exe"
                  }
                  className={inputCls}
                />
              </div>

              <div className="flex justify-end pt-2 gap-2">
                <button type="submit" disabled={actionLoading} className={btnPrimary}>
                  {actionLoading ? "Scheduling..." : "Launch Scan"}
                </button>
                <button type="button" onClick={() => setShowScanModal(false)} className={btnSecondary}>
                  Cancel
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

    </div>
  );
}
