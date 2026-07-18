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
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, RadarChart, PolarGrid,
  PolarAngleAxis, PolarRadiusAxis, Radar
} from "recharts";

interface ModelMetric {
  id: number;
  name: string;
  version: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  roc_auc: number;
  response_time: number;
  false_positives: number;
  false_negatives: number;
  true_positives: number;
  true_negatives: number;
  status: string;
  evaluation_date: string;
}

interface EvaluationLog {
  id: number;
  model_name: string;
  evaluation_type: string;
  dataset_version: string;
  status: string;
  remarks: string;
  evaluated_by: string;
  created_at: string;
}

interface DriftLog {
  id: number;
  model_name: string;
  drift_score: number;
  status: string;
  recommended_action: string;
  created_at: string;
}

export default function AIAccuracyPanel() {
  const { token } = useAuth();

  // State
  const [models, setModels] = useState<ModelMetric[]>([]);
  const [evaluations, setEvaluations] = useState<EvaluationLog[]>([]);
  const [driftLogs, setDriftLogs] = useState<DriftLog[]>([]);
  const [selectedModel, setSelectedModel] = useState<ModelMetric | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeDropdown, setActiveDropdown] = useState<number | null>(null);
  const [showCompare, setShowCompare] = useState(false);

  // Search & Filter
  const [searchQuery, setSearchQuery] = useState("");
  const [modelFilter, setModelFilter] = useState("all");

  const [stats, setStats] = useState({
    overallAccuracy: 98.4,
    avgPrecision: 98.1,
    avgRecall: 97.8,
    f1Score: 97.9,
    activeModels: 3,
    avgResponseTime: 46
  });

  const [isEvaluating, setIsEvaluating] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  useEffect(() => {
    if (token) {
      fetchAccuracyData();
    }
  }, [token]);

  const fetchAccuracyData = async () => {
    try {
      if (!token) return;
      const res = await fetch(`${API_BASE}/api/security-ai/accuracy-metrics`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setModels(data.models || []);
        setEvaluations(data.evaluations || []);
        setDriftLogs(data.drift || []);
        if (data.stats) {
          setStats(data.stats);
        }
        if (data.models && data.models.length > 0 && !selectedModel) {
          setSelectedModel(data.models[0]);
        }
        setError(null);
      }
    } catch (e: any) {
      setError(`Failed to retrieve accuracy statistics: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleEvaluate = async (modelId: number) => {
    setIsEvaluating(true);
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/accuracy/evaluate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ model_id: modelId })
      });
      if (res.ok) {
        const result = await res.json();
        alert(`Evaluation suite completed. Model test accuracy verified at: ${result.score}%`);
        await fetchAccuracyData();
      }
    } catch (err: any) {
      alert(`Model evaluation run failed: ${err.message}`);
    } finally {
      setIsEvaluating(false);
      setActiveDropdown(null);
    }
  };

  const handleRefresh = async () => {
    setIsRefreshing(true);
    await fetchAccuracyData();
    setIsRefreshing(false);
  };

  const handleDownloadPDF = (model: ModelMetric) => {
    const reportText = `SENTINEL AI - MODEL EVALUATION CERTIFICATE\nModel: ${model.name} (${model.version})\nEvaluation Date: ${new Date(model.evaluation_date).toLocaleDateString()}\n\nAccuracy parameters:\nAccuracy: ${model.accuracy}%\nPrecision: ${model.precision}%\nRecall: ${model.recall}%\nF1 Score: ${model.f1}%\nROC-AUC: ${model.roc_auc}%\nPrediction Latency: ${model.response_time}ms\n\nConfusion Matrix Error splits:\nFalse Positives: ${model.false_positives}\nFalse Negatives: ${model.false_negatives}`;
    
    const blob = new Blob([reportText], { type: "text/plain" });
    const element = document.createElement("a");
    element.href = URL.createObjectURL(blob);
    element.download = `model_evaluation_report_${model.name.replace(" ", "_")}.txt`;
    element.click();
  };

  // Filtered models
  const filteredModels = models.filter(m => {
    const matchesSearch = m.name.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesFilter = modelFilter === "all" || m.name.toLowerCase().includes(modelFilter.toLowerCase());
    return matchesSearch && matchesFilter;
  });

  // Recharts Chart dataset mapping
  const accuracyHistoryData = [
    { name: "05 Jul", accuracy: 98.1 },
    { name: "06 Jul", accuracy: 98.3 },
    { name: "07 Jul", accuracy: 98.2 },
    { name: "08 Jul", accuracy: 98.5 },
    { name: "09 Jul", accuracy: 98.4 },
    { name: "10 Jul", accuracy: stats.overallAccuracy }
  ];

  const getRadarData = () => {
    return models.map(m => ({
      subject: m.name.replace(" Detector", "").replace(" AI", ""),
      A: m.accuracy,
      B: m.precision,
      fullMark: 100
    }));
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Syncing AI model metrics...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-cyan-400" /> AI ACCURACY & PERFORMANCE EVALUATION CENTER
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Dashboard / Security AI / AI Accuracy</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button 
            onClick={() => handleEvaluate(selectedModel ? selectedModel.id : 1)}
            disabled={isEvaluating}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" /> Evaluate Models
          </button>
          <button 
            onClick={() => setShowCompare(!showCompare)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <Sliders className="w-3.5 h-3.5" /> {showCompare ? "Hide Radar" : "Compare Models"}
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

      {error && (
        <div className="p-3.5 rounded-lg bg-red-500/10 border border-red-500/20 text-xs text-red-400 font-mono">
          {error}
        </div>
      )}

      {/* 📊 🔷 2) AI PERFORMANCE SUMMARY */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Overall Accuracy</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.overallAccuracy}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Average Precision</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.avgPrecision}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Average Recall</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.avgRecall}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">F1 Score Average</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.f1Score}%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Active AI Models</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.activeModels}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Inference Time</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.avgResponseTime}ms</div>
        </div>
      </div>

      {/* 🔍 🔷 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/30 flex gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
          <input 
            type="text" 
            placeholder="Search model metrics..." 
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full h-9 pl-9 pr-4 rounded-lg bg-slate-900 border border-slate-850 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
          />
        </div>
        <select 
          value={modelFilter}
          onChange={(e) => setModelFilter(e.target.value)}
          className="h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300 outline-none"
        >
          <option value="all">All Models</option>
          <option value="url">URL Detector</option>
          <option value="email">Email Detector</option>
          <option value="malware">Malware Detector</option>
        </select>
      </div>

      {/* Grid: Model Performance Table */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 🤖 🔷 4) MODEL PERFORMANCE TABLE */}
        <div className="lg:col-span-2 space-y-4">
          <div className="border border-slate-850 rounded-xl bg-[#0F172A]/10 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-slate-850 bg-slate-900/30 text-slate-500">
                    <th className="p-3">Model</th>
                    <th className="p-3">Accuracy</th>
                    <th className="p-3">Precision</th>
                    <th className="p-3">Recall</th>
                    <th className="p-3">F1 Score</th>
                    <th className="p-3">Response Time</th>
                    <th className="p-3">Status</th>
                    <th className="p-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850/60">
                  {filteredModels.map((model) => (
                    <tr 
                      key={model.id}
                      onClick={() => setSelectedModel(model)}
                      className={`hover:bg-slate-900/40 cursor-pointer transition-colors ${selectedModel?.id === model.id ? "bg-slate-900/60" : ""}`}
                    >
                      <td className="p-3 font-semibold text-slate-200">{model.name} ({model.version})</td>
                      <td className="p-3 text-emerald-400 font-bold">{model.accuracy}%</td>
                      <td className="p-3 text-slate-350">{model.precision}%</td>
                      <td className="p-3 text-slate-350">{model.recall}%</td>
                      <td className="p-3 text-slate-350">{model.f1}%</td>
                      <td className="p-3 text-cyan-400 font-bold">{model.response_time}ms</td>
                      <td className="p-3">
                        <span className="inline-flex items-center gap-1 text-[9px] font-bold text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded border border-emerald-500/20">
                          🟢 Active
                        </span>
                      </td>
                      <td className="p-3 text-right relative" onClick={(e) => e.stopPropagation()}>
                        <button 
                          onClick={() => setActiveDropdown(activeDropdown === model.id ? null : model.id)}
                          className="p-1 rounded hover:bg-slate-850 text-slate-400 hover:text-white"
                        >
                          ⋮
                        </button>

                        {/* Action menu */}
                        {activeDropdown === model.id && (
                          <div className="absolute right-3 top-10 z-20 w-48 bg-slate-900 border border-slate-800 rounded-lg shadow-xl p-1.5 text-left text-slate-350 font-sans">
                            <button 
                              onClick={() => { setSelectedModel(model); setActiveDropdown(null); }}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Eye className="w-3.5 h-3.5 text-cyan-400" /> View Metrics
                            </button>
                            <button 
                              onClick={() => handleEvaluate(model.id)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Play className="w-3.5 h-3.5 text-emerald-400" /> Evaluate Model
                            </button>
                            <button 
                              onClick={() => handleDownloadPDF(model)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Download className="w-3.5 h-3.5 text-blue-400" /> Download Evaluation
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

        {/* 📊 🔷 6) AI METRICS DRAW */}
        <div className="lg:col-span-1 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4 font-mono text-xs">
          <h3 className="text-xs font-bold text-white uppercase tracking-wider flex items-center gap-1.5">
            <Info className="w-4 h-4 text-cyan-400" /> Model Performance Splits
          </h3>

          {selectedModel ? (
            <div className="space-y-3 text-slate-350">
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Model Node</span>
                <span className="text-white font-bold">{selectedModel.name}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Accuracy</span>
                <span className="text-emerald-450 font-bold">{selectedModel.accuracy}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Precision / Recall</span>
                <span className="text-white">{selectedModel.precision}% / {selectedModel.recall}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">F1 Score Matrix</span>
                <span className="text-white">{selectedModel.f1}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">ROC-AUC score</span>
                <span className="text-cyan-450 font-bold">{selectedModel.roc_auc}%</span>
              </div>
              <div className="flex justify-between pb-2">
                <span className="text-slate-500">Inference Response</span>
                <span className="text-white">{selectedModel.response_time}ms</span>
              </div>
              <div className="grid grid-cols-2 gap-2 pt-4">
                <button 
                  onClick={() => handleEvaluate(selectedModel.id)}
                  className="py-2 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-center text-slate-300 font-bold transition-colors"
                >
                  Run Evaluation
                </button>
                <button 
                  onClick={() => handleDownloadPDF(selectedModel)}
                  className="py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-center transition-colors"
                >
                  Download PDF
                </button>
              </div>
            </div>
          ) : (
            <div className="text-center py-6 text-slate-500 italic">
              Select a model from the performance table to view.
            </div>
          )}
        </div>
      </div>

      {/* Line Chart & Radar Comparisons */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 📈 🔷 5) ACCURACY ANALYTICS */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">Overall Model Accuracy History</h3>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={accuracyHistoryData}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                <YAxis domain={[97.0, 99.5]} stroke="#64748b" fontSize={9} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                <Area type="monotone" dataKey="accuracy" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.1} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* 🎯 🔷 7) CONFUSION MATRIX */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider">Confusion Matrix (Safe vs Threat)</h3>
          {selectedModel ? (
            <div className="grid grid-cols-2 gap-2 text-center text-xs font-mono pt-2">
              <div className="p-3.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <div className="text-[10px] text-slate-500 uppercase">True Negatives</div>
                <div className="text-base font-bold mt-1">{selectedModel.true_negatives}%</div>
              </div>
              <div className="p-3.5 rounded bg-red-500/10 border border-red-500/20 text-red-400">
                <div className="text-[10px] text-slate-500 uppercase">False Positives</div>
                <div className="text-base font-bold mt-1">{selectedModel.false_positives} cases</div>
              </div>
              <div className="p-3.5 rounded bg-red-500/10 border border-red-500/20 text-red-400">
                <div className="text-[10px] text-slate-500 uppercase">False Negatives</div>
                <div className="text-base font-bold mt-1">{selectedModel.false_negatives} cases</div>
              </div>
              <div className="p-3.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                <div className="text-[10px] text-slate-500 uppercase">True Positives</div>
                <div className="text-base font-bold mt-1">{selectedModel.true_positives}%</div>
              </div>
            </div>
          ) : (
            <div className="text-center py-10 text-slate-500 italic text-xs font-mono">
              Select model to view matrices.
            </div>
          )}
        </div>
      </div>

      {/* Comparisons Radar */}
      {showCompare && (
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-cyan-400" /> Multi-Model Boundary Comparison
          </h3>
          <div className="h-64 flex justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart cx="50%" cy="50%" outerRadius="80%" data={getRadarData()}>
                <PolarGrid stroke="#1e293b" />
                <PolarAngleAxis dataKey="subject" stroke="#64748b" fontSize={9} />
                <PolarRadiusAxis angle={30} domain={[90, 100]} stroke="#64748b" fontSize={8} />
                <Radar name="Accuracy" dataKey="A" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.2} />
                <Radar name="Precision" dataKey="B" stroke="#c084fc" fill="#c084fc" fillOpacity={0.1} />
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* Model Drift Logs & Recent Evaluations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* 👥 🔷 9) MODEL DRIFT DETECTION */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-yellow-500" /> Model Performance Drift Warnings
          </h3>
          <div className="space-y-3 font-mono text-xs">
            {driftLogs.map((drift) => (
              <div key={drift.id} className="p-3 rounded-lg border border-slate-850 bg-slate-900/60 flex items-center justify-between">
                <div>
                  <div className="text-slate-200 font-bold">{drift.model_name}</div>
                  <div className="text-[10px] text-slate-500 mt-1">{drift.recommended_action}</div>
                </div>
                <div className="text-right">
                  <div className="text-red-400 font-bold">{drift.drift_score} drift</div>
                  <span className={`text-[9px] font-bold uppercase ${drift.status === 'Stable' ? 'text-emerald-400' : 'text-yellow-400'}`}>
                    {drift.status}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* 📋 🔷 12) RECENT MODEL EVALUATIONS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Terminal className="w-4 h-4 text-cyan-400" /> Recent Model Evaluations Log
          </h3>
          <div className="space-y-2.5 font-mono text-xs text-slate-300">
            {evaluations.map((ev) => (
              <div key={ev.id} className="flex items-start justify-between p-2.5 rounded bg-slate-950 border border-slate-850">
                <div>
                  <span className="text-slate-400 font-semibold">{ev.model_name}</span>
                  <span className="text-slate-500 mx-1.5">&gt;</span>
                  <span className="text-slate-300">{ev.evaluation_type} on {ev.dataset_version}</span>
                  <p className="text-[10px] text-slate-500 mt-1">{ev.remarks}</p>
                </div>
                <span className="text-[9px] text-slate-500 whitespace-nowrap">
                  {new Date(ev.created_at).toLocaleDateString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
