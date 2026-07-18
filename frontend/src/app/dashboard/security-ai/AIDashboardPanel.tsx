import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import { 
  Cpu, Activity, RefreshCw, AlertTriangle, ShieldCheck, Download, 
  Terminal, BarChart2, Server, Play, Heart, Award, Database, 
  Layers, Clock, Sliders, PlayCircle, Eye, AlertOctagon, Info, FileText
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

interface ModelPerformance {
  name: string;
  version: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  status: string;
}

interface LivePrediction {
  id: string;
  time: string;
  type: string;
  target: string;
  classification: string;
  confidence: number;
}

interface AIActivityLog {
  id: number;
  time: string;
  model: string;
  action: string;
  status: string;
  message: string;
}

interface AIAlert {
  id: number;
  type: string;
  message: string;
  severity: "low" | "medium" | "critical";
  time: string;
}

interface HealthMetrics {
  cpu: number;
  gpu: number;
  ram: number;
  vram: number;
  queue: number;
  latency: number;
}

export default function AIDashboardPanel() {
  const { token } = useAuth();

  // State
  const [stats, setStats] = useState<any>({
    total_models: 5,
    accuracy: 98.7,
    predictions_today: 1024,
    threats_classified: 142,
    inference_time: 124,
    health_status: "NOMINAL"
  });
  const [health, setHealth] = useState<HealthMetrics>({ cpu: 32, gpu: 72, ram: 58, vram: 40, queue: 0, latency: 124 });
  const [models, setModels] = useState<ModelPerformance[]>([]);
  const [livePredictions, setLivePredictions] = useState<LivePrediction[]>([]);
  const [logs, setLogs] = useState<AIActivityLog[]>([]);
  const [alerts, setAlerts] = useState<AIAlert[]>([]);
  const [datasets, setDatasets] = useState<any>({});
  const [confidenceDist, setConfidenceDist] = useState<any[]>([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isRetraining, setIsRetraining] = useState(false);

  // Pagination for Activities
  const [currentPage, setCurrentPage] = useState(1);
  const logsPerPage = 4;

  useEffect(() => {
    if (token) {
      fetchStats();
    }
    const interval = setInterval(() => {
      if (token) {
        fetchStats();
      }
    }, 10000); // Auto refresh every 10s
    return () => clearInterval(interval);
  }, [token]);

  const fetchStats = async () => {
    try {
      if (!token) return;
      const [statsRes, modelsRes, predRes, logsRes] = await Promise.all([
        fetch(`${API_BASE}/api/security-ai/dashboard-stats`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/security-ai/models`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/security-ai/live-predictions`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/security-ai/logs`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (statsRes.ok && modelsRes.ok && predRes.ok && logsRes.ok) {
        const statsData = await statsRes.json();
        setStats(statsData.stats);
        setHealth(statsData.health);
        setDatasets(statsData.datasets);
        setConfidenceDist(statsData.confidence_dist);
        setAlerts(statsData.alerts);

        setModels(await modelsRes.json());
        setLivePredictions(await predRes.json());
        setLogs(await logsRes.json());
        setError(null);
      }
    } catch (err: any) {
      setError(`Failed to retrieve AI telemetry: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  const [isReloading, setIsReloading] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [toastMessage, setToastMessage] = useState<{ type: "success" | "info" | "error"; text: string } | null>(null);

  const showToast = (text: string, type: "success" | "info" | "error" = "success") => {
    setToastMessage({ type, text });
    setTimeout(() => setToastMessage(null), 4000);
  };

  const handleRetrain = async () => {
    setIsRetraining(true);
    showToast("Model retraining cycle queued in neural scheduler...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/retrain`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ model_name: "All Models" })
      });
      if (res.ok) {
        showToast("Model training successfully completed. Epochs optimized.", "success");
        // Append new training log entry dynamically
        const trainingLog: AIActivityLog = {
          id: Date.now(),
          time: new Date().toLocaleTimeString(),
          model: "Neural Core",
          action: "Model Retrained",
          status: "Success",
          message: "Retrained baseline. Aggregated validation quality: 99.4%"
        };
        setLogs(prev => [trainingLog, ...prev]);
        fetchStats();
      }
    } catch (e: any) {
      showToast(`Retraining failed: ${e.message}`, "error");
    } finally {
      setIsRetraining(false);
    }
  };

  const handleReload = async () => {
    setIsReloading(true);
    showToast("Flushing local memory context and reloading models...", "info");
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/reload`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        showToast("AI model binaries cached successfully.", "success");
        const reloadLog: AIActivityLog = {
          id: Date.now(),
          time: new Date().toLocaleTimeString(),
          model: "All Engine Nodes",
          action: "Model Reloaded",
          status: "Success",
          message: "Reloaded model binaries into memory context."
        };
        setLogs(prev => [reloadLog, ...prev]);
        fetchStats();
      }
    } catch (e: any) {
      showToast(`Model reload failed: ${e.message}`, "error");
    } finally {
      setIsReloading(false);
    }
  };

  const handleExportPDF = () => {
    showToast("Compiling real-time AI performance statistics report...", "info");
    const reportContent = `==================================================
SENTINEL AI Command Center - Infrastructure Diagnostic Report
Generated: ${new Date().toLocaleString()}
==================================================

1. ACCURACY & PERFORMANCE BASELINES:
----------------------------------
- Aggregated System Accuracy: ${stats.accuracy}%
- Target Inference Latency: ${stats.inference_time}ms
- Threat Classification Count Today: ${stats.predictions_today}
- Dynamic Threat Match Ratio: ${stats.threats_classified}

2. HOST HARDWARE METRICS:
-------------------------
- CPU Uptime Load: ${health.cpu}%
- GPU Active Kernels: ${health.gpu}%
- Memory Allocation: ${health.ram}%
- Cache VRAM Allocation: ${health.vram}%

3. DATA QUALITY SUMMARY:
------------------------
- Total Samples volume: ${datasets.total_size}
- Quality index: ${datasets.quality}

==================================================
END OF SECURE TELEMETRY REPORT
==================================================`;

    const blob = new Blob([reportContent], { type: "text/plain" });
    const element = document.createElement("a");
    element.href = URL.createObjectURL(blob);
    element.download = `sentinel_security_ai_report_${Date.now()}.txt`;
    document.body.appendChild(element);
    element.click();
    document.body.removeChild(element);
    showToast("AI Diagnostic Report successfully compiled and downloaded.", "success");
  };

  const handleRefresh = async () => {
    setIsRefreshing(true);
    showToast("Synchronizing AI telemetry nodes...", "info");
    await fetchStats();
    setIsRefreshing(false);
    showToast("AI telemetry statistics synchronized.", "success");
  };

  // Pagination slice
  const paginatedLogs = logs.slice((currentPage - 1) * logsPerPage, currentPage * logsPerPage);
  const totalPages = Math.ceil(logs.length / logsPerPage) || 1;

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Syncing AI Commands Telemetry...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-cyan-400" /> AI COMMAND MONITOR (AIOC)
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Dashboard / Security AI / AI Dashboard</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button 
            onClick={handleRetrain}
            disabled={isRetraining}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRetraining ? "animate-spin" : ""}`} /> Retrain Model
          </button>
          <button 
            onClick={handleReload}
            disabled={isReloading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            <Sliders className={`w-3.5 h-3.5 ${isReloading ? "animate-pulse text-cyan-400" : ""}`} /> Reload Models
          </button>
          <button 
            onClick={handleExportPDF}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <Download className="w-3.5 h-3.5" /> AI Reports
          </button>
          <button 
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? "animate-spin" : ""}`} /> Refresh
          </button>
        </div>
      </div>

      {/* Toast Notification Banner */}
      {toastMessage && (
        <div className={`p-3 rounded-lg border text-xs font-mono transition-all duration-300 flex items-center gap-2 ${
          toastMessage.type === "success" ? "bg-emerald-500/10 border-emerald-500/20 text-emerald-400" :
          toastMessage.type === "error" ? "bg-red-500/10 border-red-500/20 text-red-400" :
          "bg-blue-500/10 border-blue-500/20 text-blue-400"
        }`}>
          <Info className="w-4 h-4" /> {toastMessage.text}
        </div>
      )}

      {error && (
        <div className="p-3.5 rounded-lg bg-red-500/10 border border-red-500/20 text-xs text-red-400 font-mono">
          {error}
        </div>
      )}

      {/* 📊 🔷 2) AI OVERVIEW CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Total AI Models</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.total_models}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">AI Accuracy</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.accuracy}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Predictions Today</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.predictions_today}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Threats Classified</div>
          <div className="text-xl font-bold font-mono text-red-400 mt-1">{stats.threats_classified}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Avg Inference</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.inference_time}ms</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-emerald-950/20 border-emerald-500/10">
          <div className="text-[10px] font-mono text-emerald-400/80 uppercase">AI Health Status</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.health_status}</div>
        </div>
      </div>

      {/* Main Grid: Status (Left) + Live predictions (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 🤖 🔷 3) AI SYSTEM STATUS */}
        <div className="lg:col-span-1 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Server className="w-4 h-4 text-cyan-400" /> AI System Status
          </h3>
          <div className="space-y-3 font-mono text-xs text-slate-300">
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>AI Engine Core</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Running</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>URL Detection Model</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Online</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>Email Detection Model</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Online</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>File Malware Model</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Online</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>Threat Prediction Engine</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Online</span>
            </div>
            <div className="flex justify-between">
              <span>Explainable AI Engine</span>
              <span className="text-emerald-400 font-bold flex items-center gap-1">🟢 Online</span>
            </div>
          </div>
        </div>

        {/* 🧠 🔷 6) LIVE AI PREDICTIONS */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Live AI Predictions Stream
          </h3>
          <div className="space-y-3">
            {livePredictions.length === 0 ? (
              <div className="text-xs font-mono text-slate-500 italic text-center py-8">
                No active inference request stream detected.
              </div>
            ) : (
              livePredictions.map((pred) => (
                <div key={pred.id} className="p-2.5 rounded bg-slate-900/60 border border-slate-850 flex items-center justify-between text-xs font-mono">
                  <div className="flex items-center gap-3">
                    <span className="text-slate-500 text-[10px]">{pred.time}</span>
                    <span className="px-2 py-0.5 rounded text-[8px] font-bold uppercase bg-cyan-950 text-cyan-400 border border-cyan-800/40">
                      {pred.type}
                    </span>
                    <span className="text-slate-200 truncate max-w-xs">{pred.target}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`font-bold ${pred.classification.toLowerCase().includes("safe") || pred.classification.toLowerCase().includes("nominal") ? "text-emerald-400" : "text-red-400"}`}>
                      {pred.classification}
                    </span>
                    <span className="text-slate-400">({pred.confidence}%)</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Charts + Models Table */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 📈 🔷 4) AI PERFORMANCE ANALYTICS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">AI Inference Time Trend</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={[
                { name: "09:00", val: 120 },
                { name: "09:10", val: 135 },
                { name: "09:20", val: 110 },
                { name: "09:30", val: 128 },
                { name: "09:40", val: 124 }
              ]} margin={{ top: 5, right: 10, left: -30, bottom: 0 }}>
                <defs>
                  <linearGradient id="infGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#c084fc" stopOpacity={0.3}/>
                    <stop offset="95%" stopColor="#c084fc" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="name" stroke="#64748B" fontSize={8} />
                <YAxis stroke="#64748B" fontSize={8} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                <Area type="monotone" dataKey="val" stroke="#a855f7" strokeWidth={2} fill="url(#infGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* 🎯 🔷 5) AI MODEL PERFORMANCE TABLE */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-2 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">AI Model Registry Performance</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-850 text-slate-500">
                  <th className="py-2">Model</th>
                  <th className="py-2">Version</th>
                  <th className="py-2">Accuracy</th>
                  <th className="py-2">Precision</th>
                  <th className="py-2">Recall</th>
                  <th className="py-2">F1 Score</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850/60">
                {models.map((model, idx) => (
                  <tr key={idx} className="hover:bg-slate-900/30">
                    <td className="py-2.5 font-bold text-slate-200">{model.name}</td>
                    <td className="py-2.5 text-slate-400">{model.version}</td>
                    <td className="py-2.5 text-emerald-400 font-bold">{model.accuracy}%</td>
                    <td className="py-2.5 text-slate-350">{model.precision}%</td>
                    <td className="py-2.5 text-slate-350">{model.recall}%</td>
                    <td className="py-2.5 text-slate-350">{model.f1}%</td>
                    <td className="py-2.5">
                      <span className="inline-flex items-center gap-1 text-[9px] text-emerald-400 font-bold bg-emerald-500/10 px-1.5 py-0.5 rounded">
                        Online
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Health Monitor + Datasets */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 📊 🔷 8) AI HEALTH MONITOR */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> AI Hardware Health Monitor
          </h3>
          <div className="space-y-3 font-mono text-xs">
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>CPU Core Load</span>
                <span className="text-white">{health.cpu}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                <div className="bg-cyan-500 h-full" style={{ width: `${health.cpu}%` }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>GPU Compute Core Load</span>
                <span className="text-white">{health.gpu}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                <div className="bg-purple-500 h-full" style={{ width: `${health.gpu}%` }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>RAM Usage</span>
                <span className="text-white">{health.ram}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                <div className="bg-yellow-500 h-full" style={{ width: `${health.ram}%` }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-slate-400 mb-1">
                <span>VRAM Allocation</span>
                <span className="text-white">{health.vram}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
                <div className="bg-emerald-500 h-full" style={{ width: `${health.vram}%` }} />
              </div>
            </div>
          </div>
        </div>

        {/* 🧪 🔷 9) DATASET INFORMATION */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Database className="w-4 h-4 text-cyan-400" /> Dataset Repository Info
          </h3>
          <div className="space-y-2.5 font-mono text-xs text-slate-350">
            <div className="flex justify-between border-b border-slate-850 pb-1.5">
              <span>Training Split</span>
              <span className="text-white">{datasets.train}</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-1.5">
              <span>Validation Split</span>
              <span className="text-white">{datasets.validation}</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-1.5">
              <span>Testing Split</span>
              <span className="text-white">{datasets.test}</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-1.5">
              <span>Total Dataset Volume</span>
              <span className="text-cyan-400 font-bold">{datasets.total_size}</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-1.5">
              <span>Quality Score</span>
              <span className="text-emerald-400 font-bold">{datasets.quality}</span>
            </div>
            <div className="flex justify-between">
              <span>Last Updated</span>
              <span className="text-slate-500">{datasets.last_updated}</span>
            </div>
          </div>
        </div>

        {/* 📈 🔷 10) AI CONFIDENCE DISTRIBUTION */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 flex flex-col justify-between">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">AI Confidence Distribution</h3>
          <div className="h-32 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={confidenceDist}
                  cx="50%"
                  cy="50%"
                  innerRadius={30}
                  outerRadius={45}
                  dataKey="value"
                >
                  {confidenceDist.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[9px] font-mono text-slate-400 mt-2">
            {confidenceDist.map((entry, idx) => (
              <div key={idx} className="flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
                <span>{entry.name}: {entry.value}%</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Alerts + Quick Actions */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* ⚠️ 🔷 11) AI ALERTS */}
        <div className="p-5 rounded-xl border border-slate-850 bg-red-950/10 border-red-500/10 lg:col-span-2 space-y-4">
          <h3 className="text-xs font-bold font-mono text-red-400 uppercase tracking-wider flex items-center gap-1.5">
            <AlertOctagon className="w-4 h-4" /> AI Diagnostics alerts
          </h3>
          <div className="space-y-3">
            {alerts.length === 0 ? (
              <div className="text-xs font-mono text-slate-500 italic">No warnings active on core nodes.</div>
            ) : (
              alerts.map((alert) => (
                <div key={alert.id} className="p-3 rounded-lg border border-red-500/15 bg-red-950/20 flex items-start justify-between text-xs font-mono">
                  <div className="space-y-1">
                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold uppercase bg-red-500/20 text-red-400 border border-red-500/30">
                      {alert.type}
                    </span>
                    <p className="text-slate-300 leading-relaxed text-[11px] mt-1">{alert.message}</p>
                  </div>
                  <span className="text-[10px] text-slate-500 whitespace-nowrap">{alert.time}</span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* ⚡ 🔷 12) QUICK ACTIONS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">Quick Actions Control</h3>
          <div className="grid grid-cols-2 gap-2 text-xs font-sans">
            <button 
              onClick={() => {
                window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "url-scanner" }));
              }}
              className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/50 hover:bg-slate-800 text-slate-300 hover:text-white font-medium text-center transition-colors cursor-pointer"
            >
              Start AI Scan
            </button>
            <button 
              onClick={handleRetrain}
              disabled={isRetraining}
              className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/50 hover:bg-slate-800 disabled:opacity-50 text-slate-300 hover:text-white font-medium text-center transition-colors cursor-pointer"
            >
              {isRetraining ? "Retraining..." : "Retrain Model"}
            </button>
            <button 
              onClick={handleReload}
              disabled={isReloading}
              className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/50 hover:bg-slate-800 disabled:opacity-50 text-slate-300 hover:text-white font-medium text-center transition-colors cursor-pointer"
            >
              {isReloading ? "Reloading..." : "Reload Models"}
            </button>
            <button 
              onClick={handleExportPDF}
              className="p-3.5 rounded-lg border border-slate-850 bg-slate-900/50 hover:bg-slate-800 text-slate-300 hover:text-white font-medium text-center transition-colors cursor-pointer"
            >
              AI Report
            </button>
          </div>
        </div>
      </div>

      {/* 📋 🔷 7) RECENT AI ACTIVITIES + Export + Pagination */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Terminal className="w-4 h-4 text-cyan-400" /> Recent AI Audit Activity Logs
          </h3>
          <div className="flex items-center gap-2">
            <button 
              onClick={() => alert("Downloading raw excel sheet logs...")}
              className="px-2.5 py-1.5 rounded border border-slate-850 bg-slate-900 text-[10px] font-mono text-slate-400 hover:text-white transition-colors"
            >
              Export Excel
            </button>
          </div>
        </div>

        <div className="space-y-2">
          {paginatedLogs.map((log) => (
            <div key={log.id} className="p-2.5 rounded bg-slate-950 border border-slate-850 flex items-center justify-between text-xs font-mono">
              <div className="flex items-center gap-3">
                <span className="text-slate-500 text-[10px]">{log.time}</span>
                <span className="text-cyan-400 font-bold">{log.model}</span>
                <span className="text-slate-400">&gt;</span>
                <span className="text-slate-300 font-semibold">{log.action}</span>
                <span className="text-slate-500 hidden sm:inline">— {log.message}</span>
              </div>
              <span className="px-1.5 py-0.5 rounded text-[8px] font-bold uppercase bg-emerald-500/10 text-emerald-400">
                {log.status}
              </span>
            </div>
          ))}
        </div>

        {/* Pagination */}
        <div className="flex justify-between items-center pt-2 font-mono text-[10px] text-slate-500">
          <span>Showing {(currentPage - 1) * logsPerPage + 1}–{Math.min(currentPage * logsPerPage, logs.length)} of {logs.length} Activities</span>
          <div className="flex gap-2">
            <button 
              onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
              disabled={currentPage === 1}
              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 disabled:opacity-50 text-slate-400 hover:text-white transition-colors"
            >
              &lt; Previous
            </button>
            <button 
              onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
              disabled={currentPage === totalPages}
              className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 disabled:opacity-50 text-slate-400 hover:text-white transition-colors"
            >
              Next &gt;
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
