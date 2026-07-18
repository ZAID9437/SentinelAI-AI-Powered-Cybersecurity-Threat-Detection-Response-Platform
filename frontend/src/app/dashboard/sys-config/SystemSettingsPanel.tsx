import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  BarChart, Bar
} from "recharts";
import {
  Settings, Server, Database, RefreshCw, Cpu, Activity, LogIn, HardDrive, Play, Trash2, Shield, Info,
  AlertTriangle, CheckCircle, Terminal, Download, Sparkles, Sliders, Globe, ShieldAlert, Zap, Layers, X
} from "lucide-react";

export default function SystemSettingsPanel() {
  const { token } = useAuth();
  
  // States
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Config params
  const [sysConfig, setSysConfig] = useState({
    maintenance_mode: 0,
    debug_mode: 0,
    server_port: 8000,
    auto_restart: 1,
    app_version: "1.0.0",
    system_status: "nominal"
  });

  // Telemetry lists
  const [logs, setLogs] = useState<any[]>([]);
  const [backups, setBackups] = useState<any[]>([]);
  const [storage, setStorage] = useState<any[]>([]);
  const [services, setServices] = useState<any[]>([]);
  const [metrics, setMetrics] = useState({
    cpu_usage: 12,
    ram_usage: 48,
    disk_usage: 62,
    network_in_mb: 4,
    network_out_mb: 2,
    api_response_ms: 145,
    db_perf_score: 98
  });

  const [env, setEnv] = useState({
    nodeVersion: "",
    platform: "",
    uptime: "0h 0m",
    memoryUsed: "0 MB"
  });

  const [diagnosticReport, setDiagnosticReport] = useState<string | null>(null);

  useEffect(() => {
    if (token) {
      loadSystemData();
    }
  }, [token]);

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadSystemData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/system-config`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.system_settings) setSysConfig(data.system_settings);
        if (data.system_logs) setLogs(data.system_logs);
        if (data.backup_history) setBackups(data.backup_history);
        if (data.storage_usage) setStorage(data.storage_usage);
        if (data.service_status) setServices(data.service_status);
        if (data.metrics) setMetrics(data.metrics);
        if (data.environment) setEnv(data.environment);
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error accessing platform server core metrics.", "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSaveConfig = async () => {
    setSaving(true);
    try {
      const res = await fetch(`${API_BASE}/api/system-config`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(sysConfig)
      });
      if (res.ok) {
        triggerToast("Server settings variables committed.", "success");
        loadSystemData();
      } else {
        triggerToast("Failed to write server variables.", "error");
      }
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  const handleRestartService = async (serviceName: string) => {
    triggerToast(`Initiating reboot check on ${serviceName}...`, "info");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/restart-services`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ service_name: serviceName })
      });
      if (res.ok) {
        triggerToast(`Reboot signal acknowledged by ${serviceName}.`, "success");
        setTimeout(loadSystemData, 2500);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleCreateBackup = async () => {
    triggerToast("Compiling database tables data files...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/backup`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Backup JSON file stored successfully.", "success");
        loadSystemData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleOptimizeDb = async () => {
    triggerToast("Analyzing table indexes fragmentation...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/optimize`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Database tables indexes optimized.", "success");
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRepairDb = async () => {
    triggerToast("Checking structural integrity...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/repair`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Structural integrity check completed.", "success");
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleClearCache = async () => {
    triggerToast("Purging server application cache...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/clear-cache`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Server caches successfully flushed.", "success");
        loadSystemData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleFlushLogs = async (logType: string) => {
    if (!window.confirm(`Flush all ${logType} log streams permanently?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/system-config/delete-logs`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ type: logType })
      });
      if (res.ok) {
        triggerToast("System telemetry logs cleared.", "info");
        loadSystemData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRunDiagnostics = async () => {
    setDiagnosticReport("Executing diagnostic routines...");
    try {
      const res = await fetch(`${API_BASE}/api/system-config/diagnostics`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setDiagnosticReport(data.report);
        triggerToast("Hardware diagnostic evaluation completed.", "success");
        loadSystemData();
      }
    } catch (e: any) {
      setDiagnosticReport(`Diagnostic failed: ${e.message}`);
    }
  };

  // Recharts telemetry mock trends
  const perfTrendData = [
    { time: "09:00", cpu: 12, ram: 45, disk: 62 },
    { time: "10:00", cpu: 18, ram: 46, disk: 62 },
    { time: "11:00", cpu: 14, ram: 48, disk: 62 },
    { time: "12:00", cpu: 22, ram: 47, disk: 62 },
    { time: "13:00", cpu: 15, ram: 48, disk: 62 },
    { time: "14:00", cpu: 12, ram: 48, disk: 62 }
  ];

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
  };

  return (
    <div className="space-y-6 select-none font-sans relative">
      {/* Toast Notification */}
      {toast && (
        <div className={`fixed top-4 right-4 z-50 p-4 rounded-xl shadow-2xl border flex items-center gap-3 backdrop-blur-md transition-all duration-300 ${
          toast.type === "success" ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400" :
          toast.type === "error" ? "bg-red-500/15 border-red-500/30 text-red-400" :
          "bg-blue-500/15 border-blue-500/30 text-blue-400"
        }`}>
          {toast.type === "success" && <CheckCircle className="w-5 h-5" />}
          {toast.type === "error" && <AlertTriangle className="w-5 h-5 animate-bounce" />}
          {toast.type === "info" && <Zap className="w-5 h-5" />}
          <span className="text-xs font-semibold">{toast.message}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Settings className="w-6 h-6 text-cyan-400 animate-spin-slow" /> System Config
          </h1>
          <p className="text-xs text-slate-400">Dashboard / Settings / System</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={handleSaveConfig}
            disabled={saving}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <CheckCircle className="w-3.5 h-3.5" />
            Save Changes
          </button>
          <button
            onClick={handleCreateBackup}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-cyan-400 transition-colors cursor-pointer"
          >
            Backup Database
          </button>
          <button
            onClick={handleRunDiagnostics}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-350 transition-colors cursor-pointer"
          >
            Diagnostics
          </button>
          <button
            onClick={loadSystemData}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-355 transition-colors cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Column 1 & 2 */}
        <div className="lg:col-span-2 space-y-6">

          {/* 🔷 2) SYSTEM HEALTH STATUS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-450 animate-pulse" /> Core Infrastructure Health
            </h3>
            
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {[
                { label: "CPU Usage Load", val: `${metrics.cpu_usage}%`, sub: "6 cores active", status: metrics.cpu_usage < 80 ? "Nominal" : "High" },
                { label: "Memory Allocated", val: `${metrics.ram_usage}%`, sub: env.memoryUsed, status: metrics.ram_usage < 85 ? "Stable" : "Swapping" },
                { label: "Storage Capacity", val: `${metrics.disk_usage}%`, sub: "Nominal volume", status: metrics.disk_usage < 90 ? "Healthy" : "Low Space" },
                { label: "API Latency Score", val: `${metrics.api_response_ms}ms`, sub: "TLS response rate", status: "Optimal" }
              ].map((h, i) => (
                <div key={i} className="p-3.5 rounded-lg bg-slate-900/60 border border-slate-850 text-xs space-y-1">
                  <span className="text-[9px] text-slate-500 font-bold uppercase">{h.label}</span>
                  <div className="text-base font-extrabold text-white font-mono">{h.val}</div>
                  <div className="flex justify-between items-center text-[9px] text-slate-450 mt-1.5 font-mono">
                    <span>{h.sub}</span>
                    <span className="text-emerald-450 font-bold">{h.status}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 3) GENERAL SYSTEM CONFIGURATION */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">⚙️ General Core Parameters</h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Server Port</label>
                <input
                  type="number"
                  value={sysConfig.server_port}
                  onChange={(e) => setSysConfig({ ...sysConfig, server_port: parseInt(e.target.value) || 8000 })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">App Version Build</label>
                <input
                  type="text"
                  value={sysConfig.app_version}
                  disabled
                  className="w-full h-9 px-3 rounded bg-slate-950/50 border border-slate-850 text-xs text-slate-500 outline-none font-mono"
                />
              </div>
              
              <div className="grid grid-cols-3 gap-3 md:col-span-2 pt-3">
                {[
                  { label: "Maintenance Mode", key: "maintenance_mode" },
                  { label: "Developer debug logs", key: "debug_mode" },
                  { label: "Daemon auto restart", key: "auto_restart" }
                ].map(sw => (
                  <div key={sw.key} className="p-3 rounded bg-slate-950 border border-slate-850 flex justify-between items-center text-xs">
                    <span className="font-bold text-slate-350">{sw.label}</span>
                    <label className="relative inline-flex items-center cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={!!(sysConfig as any)[sw.key]}
                        onChange={(e) => setSysConfig({ ...sysConfig, [sw.key]: e.target.checked ? 1 : 0 })}
                        className="sr-only peer"
                      />
                      <div className="w-7 h-4 bg-slate-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-slate-400 after:border-slate-300 after:border after:rounded-full after:h-3 after:w-3 after:transition-all peer-checked:bg-blue-600 peer-checked:after:bg-white" />
                    </label>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 🔷 4) CACHE MANAGEMENT */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" /> RAM Caching Control Center
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
              {[
                { title: "Application endpoint cache", desc: "Flushes compiled React template nodes and components bundle maps." },
                { title: "WAF blocklist buffer cache", desc: "Clears hot memory records of flagged attacker IP ranges." },
                { title: "Active Admin Login Sessions", desc: "Flushes Redis sessions. Requires admin nodes to re-authenticate." },
                { title: "Model Inference Weights cache", desc: "Clears weights allocations memory buffers of the threat AI engine." }
              ].map((c, i) => (
                <div key={i} className="p-3.5 rounded bg-slate-900 border border-slate-850 flex justify-between items-center">
                  <div>
                    <div className="font-bold text-slate-200">{c.title}</div>
                    <p className="text-[10px] text-slate-500 font-mono mt-0.5 leading-snug">{c.desc}</p>
                  </div>
                  <button
                    onClick={handleClearCache}
                    className="h-7 px-3.5 rounded border border-slate-800 hover:bg-slate-850 font-bold text-[10px] text-slate-300 cursor-pointer transition-all"
                  >
                    Purge
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 5) DATABASE MAINTENANCE */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Database className="w-4 h-4 text-cyan-400" /> MySQL Database Administrator Controls
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <button
                onClick={handleOptimizeDb}
                className="p-4 rounded-lg bg-slate-900 border border-slate-850 text-center hover:bg-slate-850/50 cursor-pointer transition-all space-y-1.5"
              >
                <Database className="w-5 h-5 text-cyan-400 mx-auto" />
                <div className="text-xs font-bold text-slate-200">Optimize Indexes</div>
                <p className="text-[9px] text-slate-500 font-mono">Reclaims free blocks and rebuilds tables indexes.</p>
              </button>
              <button
                onClick={handleRepairDb}
                className="p-4 rounded-lg bg-slate-900 border border-slate-850 text-center hover:bg-slate-850/50 cursor-pointer transition-all space-y-1.5"
              >
                <Shield className="w-5 h-5 text-emerald-450 mx-auto" />
                <div className="text-xs font-bold text-slate-200">Table Repairs</div>
                <p className="text-[9px] text-slate-500 font-mono">Resolves write collisions blockages and recovers tables.</p>
              </button>
              <button
                onClick={handleCreateBackup}
                className="p-4 rounded-lg bg-slate-900 border border-slate-850 text-center hover:bg-slate-850/50 cursor-pointer transition-all space-y-1.5"
              >
                <Download className="w-5 h-5 text-blue-400 mx-auto" />
                <div className="text-xs font-bold text-slate-200">Backup DB JSON</div>
                <p className="text-[9px] text-slate-500 font-mono">Dumps configurations schema rows to static archives.</p>
              </button>
            </div>
          </div>

          {/* 🔷 6) SYSTEM LOGS STREAM VIEWER */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" /> Platform Telemetry logs
              </h3>
              <div className="flex gap-2">
                <button
                  onClick={() => handleFlushLogs("all")}
                  className="h-7 px-3 rounded border border-slate-800 hover:bg-slate-850 text-xs font-bold text-slate-400 cursor-pointer"
                >
                  Flush Streams
                </button>
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-800 rounded-lg max-h-96">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">Type</th>
                    <th className="p-3">Message Log Detail</th>
                    <th className="p-3 font-mono">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {logs.map(log => (
                    <tr key={log.id} className="hover:bg-slate-850/10">
                      <td className="p-3">
                        <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${
                          log.log_type === 'Error' ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-slate-800 text-slate-300'
                        }`}>
                          {log.log_type?.toUpperCase()}
                        </span>
                      </td>
                      <td className="p-3 font-mono text-[10px] text-white leading-relaxed">{log.message}</td>
                      <td className="p-3 font-mono text-[10px] text-slate-500">{new Date(log.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={3} className="p-4 text-center text-slate-650 font-mono">No system transaction logs indexed.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

        </div>

        {/* Column 3 */}
        <div className="space-y-6">

          {/* 🔷 8) SERVICE STATUS DASHBOARD */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">🟢 Service Daemon Monitors</h3>
            
            <div className="space-y-3">
              {services.map(srv => (
                <div key={srv.id} className="p-3.5 rounded bg-slate-900 border border-slate-850 text-xs space-y-2">
                  <div className="flex justify-between items-center">
                    <span className="font-bold text-slate-200">{srv.service_name}</span>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold font-mono ${
                      srv.status === 'running' ? 'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20 animate-pulse' : 'bg-red-500/10 text-red-400 border border-red-500/20'
                    }`}>{srv.status?.toUpperCase()}</span>
                  </div>
                  <div className="flex justify-between items-center text-[10px] text-slate-500">
                    <span>Uptime: Nominal</span>
                    <button
                      onClick={() => handleRestartService(srv.service_name)}
                      className="px-2 py-0.5 rounded bg-slate-850 hover:bg-slate-800 text-[9px] font-bold text-slate-350 cursor-pointer"
                    >
                      Reboot
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 9) HARDWARE & SYSTEM PERFORMANCE METRICS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-5">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📈 Performance Telemetry Logs</h3>
            
            <div className="space-y-4">
              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Core cpu load trend (%)</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={perfTrendData}>
                      <CartesianGrid stroke="#1e293b" />
                      <XAxis dataKey="time" stroke="#64748b" fontSize={9} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Area type="monotone" dataKey="cpu" stroke="#3b82f6" fill="rgba(59, 130, 246, 0.1)" dot={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Memory consumption trend (%)</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={perfTrendData}>
                      <CartesianGrid stroke="#1e293b" />
                      <XAxis dataKey="time" stroke="#64748b" fontSize={9} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Area type="monotone" dataKey="ram" stroke="#06b6d4" fill="rgba(6, 182, 212, 0.1)" dot={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* 🔷 7) BACKUP HISTORY */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📋 Archive JSON Dumps</h3>
            
            <div className="space-y-2.5">
              {backups.map(bk => (
                <div key={bk.id} className="p-3 rounded bg-slate-900 border border-slate-850 text-xs space-y-1.5">
                  <div className="font-mono text-white text-[10px] font-bold truncate" title={bk.filename}>{bk.filename}</div>
                  <div className="flex justify-between items-center text-[10px] text-slate-550 font-mono">
                    <span>{bk.filesize}</span>
                    <span className="text-emerald-450 font-bold">COMPLETED</span>
                  </div>
                </div>
              ))}
              {backups.length === 0 && (
                <p className="text-[10px] text-slate-600 text-center font-mono py-2">No backups created.</p>
              )}
            </div>
          </div>

        </div>

      </div>

      {/* Diagnostics Panel Modal */}
      {diagnosticReport && (
        <div className="fixed inset-0 bg-slate-955/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fade-in">
          <div className="bg-[#0F172A] border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl relative">
            <button
              onClick={() => setDiagnosticReport(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <div className="space-y-1">
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">System Hardware Diagnostics Report</h4>
              <p className="text-[10px] text-slate-500">Live hardware diagnostics output stream compiled from node platform check checks.</p>
            </div>
            
            <pre className="bg-slate-950 p-4 rounded-xl border border-slate-850 font-mono text-[10px] text-cyan-400 leading-relaxed overflow-x-auto select-text whitespace-pre-wrap">
              {diagnosticReport}
            </pre>

            <button
              onClick={() => setDiagnosticReport(null)}
              className="w-full h-8 rounded bg-blue-650 hover:bg-blue-600 text-xs font-bold text-white cursor-pointer"
            >
              Close Diagnostic Panel
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
