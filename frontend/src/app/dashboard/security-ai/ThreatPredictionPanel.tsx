import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Cpu, Activity, RefreshCw, AlertTriangle, ShieldCheck, Download,
  Terminal, BarChart2, Server, Play, Heart, Award, Database,
  Layers, Clock, Sliders, PlayCircle, Eye, AlertOctagon, Info, FileText,
  Search, Shield, CheckCircle, Trash2, ArrowUpRight, Check, X, FileSpreadsheet
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, LineChart, Line, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

interface ThreatPrediction {
  id: string;
  prediction_id: string;
  predicted_threat: string;
  risk_score: number;
  prediction_probability: number;
  confidence_score: number;
  severity: string;
  predicted_time: string;
  status: string;
  created_at: string;
  factors: { name: string; value: number }[];
  recommendations: string[];
  targets: {
    users: string[];
    devices: string[];
    ips: string[];
    domains: string[];
    countries: string[];
    departments: string[];
  };
}

export default function ThreatPredictionPanel() {
  const { token } = useAuth();

  // State
  const [predictions, setPredictions] = useState<ThreatPrediction[]>([]);
  const [selectedPrediction, setSelectedPrediction] = useState<ThreatPrediction | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeDropdown, setActiveDropdown] = useState<string | null>(null);

  // Search & Filters
  const [searchQuery, setSearchQuery] = useState("");
  const [threatFilter, setThreatFilter] = useState("all");
  const [riskFilter, setRiskFilter] = useState("all");

  const [stats, setStats] = useState({
    futureThreatProbability: 94,
    highRiskUsers: 4,
    highRiskDevices: 8,
    predictedAttacks: 3,
    accuracy: 96.8,
    confidence: 98
  });

  const [isRefreshing, setIsRefreshing] = useState(false);
  const [isRunningSweep, setIsRunningSweep] = useState(false);

  useEffect(() => {
    if (token) {
      fetchPredictions();
    }
  }, [token]);

  const fetchPredictions = async (forceSelectId?: string) => {
    try {
      if (!token) return;
      const res = await fetch(`${API_BASE}/api/security-ai/predictions`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        const predList = data.predictions || [];
        setPredictions(predList);
        if (data.stats) {
          setStats(data.stats);
        }
        if (predList.length > 0) {
          if (forceSelectId) {
            const found = predList.find((p: any) => p.id === forceSelectId);
            setSelectedPrediction(found || predList[0]);
          } else {
            const matching = selectedPrediction
              ? predList.find((p: any) => p.id === selectedPrediction.id)
              : null;
            setSelectedPrediction(matching || predList[0]);
          }
        }
        setError(null);
      }
    } catch (e: any) {
      setError(`Failed to retrieve predictive telemetry: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleRunSweep = async () => {
    setIsRunningSweep(true);
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/predictions/run`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const result = await res.json();
        alert("Neuro-forecasting sweep completed. Threat timeline matrix re-compiled.");
        await fetchPredictions(result.prediction_id);
      }
    } catch (err: any) {
      alert(`Forecast sweep failed: ${err.message}`);
    } finally {
      setIsRunningSweep(false);
    }
  };

  const handleExecuteAction = async (predId: string, actionType: string, targetVal: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/predictions/action`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ prediction_id: predId, action_type: actionType, target: targetVal })
      });
      if (res.ok) {
        alert(`Successfully enforced preventive action: ${actionType} on target: ${targetVal}`);
        await fetchPredictions();
      }
    } catch (e: any) {
      alert(`Action failed: ${e.message}`);
    } finally {
      setActiveDropdown(null);
    }
  };

  const handleRefresh = async () => {
    setIsRefreshing(true);
    await fetchPredictions();
    setIsRefreshing(false);
  };

  const handleDownloadPDF = (pred: ThreatPrediction) => {
    const reportText = `SENTINEL AI - PREDICTIVE INCIDENT FORECAST REPORT\nPrediction ID: ${pred.prediction_id}\nTarget Threat: ${pred.predicted_threat}\nRisk Score: ${pred.risk_score}/100\nProbability: ${pred.prediction_probability}% (${pred.severity} Severity)\nExpected Time Window: ${pred.predicted_time}\n\nHigh Risk Targets:\nUsers: ${pred.targets.users.join(", ")}\nDevices: ${pred.targets.devices.join(", ")}\nIPs: ${pred.targets.ips.join(", ")}\nDomains: ${pred.targets.domains.join(", ")}\nDepartments: ${pred.targets.departments.join(", ")}\n\nPreventive Recommendations:\n${pred.recommendations.map((r, i) => `${i + 1}. ${r}`).join("\n")}`;

    const blob = new Blob([reportText], { type: "text/plain" });
    const element = document.createElement("a");
    element.href = URL.createObjectURL(blob);
    element.download = `predictive_forecast_${pred.prediction_id}.txt`;
    element.click();
  };

  // Filtered predictions
  const filteredPredictions = predictions.filter(p => {
    const matchesSearch =
      p.prediction_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      p.predicted_threat.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesThreat = threatFilter === "all" || p.predicted_threat.toLowerCase().includes(threatFilter.toLowerCase());
    const matchesRisk = riskFilter === "all" || p.severity.toLowerCase() === riskFilter.toLowerCase();

    return matchesSearch && matchesThreat && matchesRisk;
  });

  // Recharts mockup datasets
  const accuracyTrendData = [
    { name: "Jul 05", value: 95.8 },
    { name: "Jul 06", value: 96.1 },
    { name: "Jul 07", value: 96.2 },
    { name: "Jul 08", value: 96.5 },
    { name: "Jul 09", value: 96.7 },
    { name: "Jul 10", value: 96.8 }
  ];

  const riskTrendData = [
    { name: "Mon", risk: 65 },
    { name: "Tue", risk: 72 },
    { name: "Wed", risk: 60 },
    { name: "Thu", risk: 85 },
    { name: "Fri", risk: 92 },
    { name: "Sat", risk: 78 }
  ];

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Syncing threat forecasting registers...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-cyan-400" /> AI PREDICTIVE THREAT INTELLIGENCE CENTER
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Dashboard / Security AI / Threat Prediction</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={handleRunSweep}
            disabled={isRunningSweep}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
          >
            <Play className={`w-3.5 h-3.5 ${isRunningSweep ? "animate-pulse text-slate-950" : ""}`} />
            {isRunningSweep ? "Running Prediction..." : "Run Prediction"}
          </button>
          <button
            onClick={handleRefresh}
            disabled={isRefreshing}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? "animate-spin" : ""}`} /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-500/10 border border-red-500/20 text-xs text-red-400 font-mono">
          {error}
        </div>
      )}

      {/* 📊 🔷 2) AI PREDICTION SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Threat Probability</div>
          <div className="text-xl font-bold font-mono text-red-450 mt-1">{stats.futureThreatProbability}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">High Risk Users</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.highRiskUsers}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">High Risk Devices</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.highRiskDevices}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Predicted Attacks</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.predictedAttacks}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">AI Prediction Accuracy</div>
          <div className="text-xl font-bold font-mono text-emerald-450 mt-1">{stats.accuracy}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Prediction Confidence</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.confidence}%</div>
        </div>
      </div>

      {/* 🔍 🔷 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-3">
        <div className="flex gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search predictions by ID or attack type vector..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-9 pl-9 pr-4 rounded-lg bg-slate-900 border border-slate-850 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <button
            onClick={() => {
              setSearchQuery("");
              setThreatFilter("all");
              setRiskFilter("all");
            }}
            className="h-9 px-4 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            Reset Filters
          </button>
        </div>

        <div className="flex gap-4 pt-1.5 border-t border-slate-850/60 text-xs font-mono text-slate-400">
          <div className="flex items-center gap-2">
            <span>Threat Category:</span>
            <select
              value={threatFilter}
              onChange={(e) => setThreatFilter(e.target.value)}
              className="h-7 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 outline-none"
            >
              <option value="all">All Threats</option>
              <option value="phishing">Phishing</option>
              <option value="ransomware">Ransomware</option>
              <option value="botnet">Botnet</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span>Severity Level:</span>
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="h-7 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 outline-none"
            >
              <option value="all">All Severity</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
          </div>
        </div>
      </div>

      {/* Prediction Details Row */}
      {selectedPrediction && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

          {/* 🤖 🔷 4) AI PREDICTION CENTER */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
            <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">AI Prediction: {selectedPrediction.prediction_id}</h3>
            <div className="space-y-2.5 font-mono text-xs text-slate-350">
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Predicted Threat</span>
                <span className="text-red-400 font-bold">{selectedPrediction.predicted_threat}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Probability</span>
                <span className="text-white font-bold">{selectedPrediction.prediction_probability}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Confidence Score</span>
                <span className="text-cyan-400 font-bold">{selectedPrediction.confidence_score}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Risk Level Verdict</span>
                <span className="text-red-500 font-bold">{selectedPrediction.severity}</span>
              </div>
              <div className="flex justify-between">
                <span>Expected Time</span>
                <span className="text-slate-300">{selectedPrediction.predicted_time}</span>
              </div>
            </div>
          </div>

          {/* 🌍 🔷 5) HIGH RISK TARGETS */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-3">
            <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
              <AlertTriangle className="w-4 h-4 text-red-400 animate-pulse" /> High Risk Targets
            </h3>
            <div className="space-y-2 font-mono text-xs text-slate-350">
              <div className="flex justify-between border-b border-slate-850 pb-1.5">
                <span className="text-slate-500 font-bold">Risk Users</span>
                <span className="text-slate-300">{selectedPrediction.targets.users.join(", ")}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-1.5">
                <span className="text-slate-500 font-bold">Risk Devices</span>
                <span className="text-slate-300">{selectedPrediction.targets.devices.join(", ")}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-1.5">
                <span className="text-slate-500 font-bold">Risk IP Address</span>
                <span className="text-slate-300">{selectedPrediction.targets.ips.join(", ")}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-1.5">
                <span className="text-slate-500 font-bold">Risk Domain</span>
                <span className="text-slate-300">{selectedPrediction.targets.domains.join(", ")}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-500 font-bold">Risk Departments</span>
                <span className="text-yellow-400 font-bold">{selectedPrediction.targets.departments.join(", ")}</span>
              </div>
            </div>
          </div>

          {/* 📊 🔷 8) RISK ANALYSIS */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
            <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">Business Impact Analytics</h3>
            <div className="space-y-2.5 font-mono text-xs text-slate-350">
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Overall Risk Score</span>
                <span className="text-red-400 font-bold">{selectedPrediction.risk_score} / 100</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Likelihood</span>
                <span className="text-white font-bold">Very High</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span>Business Impact</span>
                <span className="text-red-400 font-bold">Critical Impact</span>
              </div>
              <div className="flex justify-between">
                <span>Mitigation Priority</span>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-500/10 text-red-450 border border-red-500/20">
                  IMMEDIATE ACTION
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Decision Factors + Timeline */}
      {selectedPrediction && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

          {/* 🧠 🔷 12) AI DECISION FACTORS */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
            <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">AI Decision Weights</h3>
            <div className="space-y-3 font-mono text-xs">
              {selectedPrediction.factors.map((f, idx) => (
                <div key={idx}>
                  <div className="flex justify-between text-[10px] text-slate-400 mb-1">
                    <span>{f.name}</span>
                    <span className="text-white font-bold">{f.value}%</span>
                  </div>
                  <div className="w-full bg-slate-850 h-1.5 rounded-full overflow-hidden">
                    <div className="bg-cyan-500 h-full" style={{ width: `${f.value}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* 🛡️ 🔷 9) AI RECOMMENDATIONS */}
          <div className="p-5 rounded-xl border border-slate-850 bg-red-950/10 border-red-500/10 space-y-4">
            <h3 className="text-xs font-bold font-mono text-red-450 uppercase tracking-wider flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4" /> Preventive Action Recommendations
            </h3>
            <div className="space-y-3 font-mono text-xs text-slate-300">
              {selectedPrediction.recommendations.map((rec, idx) => (
                <div key={idx} className="flex items-center gap-2">
                  <input type="checkbox" defaultChecked className="rounded border-slate-800 text-cyan-500 focus:ring-cyan-500" />
                  <span>{rec}</span>
                </div>
              ))}
            </div>
          </div>

          {/* 🌐 🔷 10) ATTACK TIMELINE */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-3">
            <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
              <Clock className="w-4 h-4 text-cyan-400" /> Preventive Action Timeline
            </h3>
            <div className="relative pl-6 space-y-3 text-[10px] font-mono text-slate-450 border-l border-slate-850 ml-2">
              <div className="relative">
                <span className="absolute -left-[30px] top-0 w-2.5 h-2.5 rounded-full bg-cyan-500 border border-slate-900" />
                <span className="text-white">1. Current Behavioral anomaly logged.</span>
              </div>
              <div className="relative">
                <span className="absolute -left-[30px] top-0 w-2.5 h-2.5 rounded-full bg-cyan-500 border border-slate-900" />
                <span className="text-white">2. AI Forecasting Sweep completed.</span>
              </div>
              <div className="relative">
                <span className="absolute -left-[30px] top-0 w-2.5 h-2.5 rounded-full bg-yellow-505 border border-slate-900" />
                <span className="text-yellow-450 font-bold">3. Incident Response playbooks loaded.</span>
              </div>
              <div className="relative">
                <span className="absolute -left-[30px] top-0 w-2.5 h-2.5 rounded-full bg-slate-700 border border-slate-900" />
                <span className="text-slate-500">4. Continuous audit node listening.</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 📊 🔷 11) PREDICTION ANALYTICS */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
          <h4 className="text-xs font-bold font-mono text-white uppercase tracking-wider mb-4">Historical Prediction Accuracy Trend</h4>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={accuracyTrendData}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                <YAxis domain={[94, 98]} stroke="#64748b" fontSize={9} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                <Area type="monotone" dataKey="value" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.1} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
          <h4 className="text-xs font-bold font-mono text-white uppercase tracking-wider mb-4">Behavioral Risk Trend Forecast</h4>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={riskTrendData}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                <YAxis domain={[50, 100]} stroke="#64748b" fontSize={9} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                <Line type="monotone" dataKey="risk" stroke="#c084fc" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 📋 🔷 14) PREDICTION HISTORY */}
      <div className="border border-slate-850 rounded-xl bg-[#0F172A]/10 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs">
            <thead>
              <tr className="border-b border-slate-850 bg-slate-900/30 text-slate-500">
                <th className="p-3">Prediction ID</th>
                <th className="p-3">Predicted Attack Vector</th>
                <th className="p-3">Risk Score</th>
                <th className="p-3">AI Confidence</th>
                <th className="p-3">Expected Time Window</th>
                <th className="p-3">Mitigation State</th>
                <th className="p-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850/60">
              {filteredPredictions.map((pred) => (
                <tr
                  key={pred.id}
                  onClick={() => setSelectedPrediction(pred)}
                  className={`hover:bg-slate-900/40 cursor-pointer transition-colors ${selectedPrediction?.id === pred.id ? "bg-slate-900/60" : ""}`}
                >
                  <td className="p-3 font-semibold text-slate-350">{pred.prediction_id}</td>
                  <td className="p-3 text-slate-200">{pred.predicted_threat}</td>
                  <td className="p-3 text-red-400 font-bold">{pred.risk_score}/100</td>
                  <td className="p-3 text-cyan-400">{pred.confidence_score}%</td>
                  <td className="p-3 text-slate-450">{pred.predicted_time}</td>
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${pred.status === "Active" ? "bg-yellow-500/10 text-yellow-400" : "bg-emerald-500/10 text-emerald-400"
                      }`}>
                      {pred.status}
                    </span>
                  </td>
                  <td className="p-3 text-right relative" onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => setActiveDropdown(activeDropdown === pred.id ? null : pred.id)}
                      className="p-1 rounded hover:bg-slate-850 text-slate-400 hover:text-white"
                    >
                      ⋮
                    </button>

                    {/* Actions dropdown */}
                    {activeDropdown === pred.id && (
                      <div className="absolute right-3 top-10 z-20 w-48 bg-slate-900 border border-slate-800 rounded-lg shadow-xl p-1.5 text-left text-slate-350 font-sans">
                        <button
                          onClick={() => handleDownloadPDF(pred)}
                          className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                        >
                          <Download className="w-3.5 h-3.5 text-cyan-400" /> Export Forecast
                        </button>
                        <button
                          onClick={() => handleExecuteAction(pred.prediction_id, "PREVENT_BLOCK_IP", "185.220.101.45")}
                          className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                        >
                          <Check className="w-3.5 h-3.5 text-emerald-400" /> Block IP Target
                        </button>
                        <button
                          onClick={() => handleExecuteAction(pred.prediction_id, "PREVENT_BLOCK_DOMAIN", "phishing-secure-verify.com")}
                          className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                        >
                          <Check className="w-3.5 h-3.5 text-emerald-400" /> Block Domain Target
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
