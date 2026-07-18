import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import { 
  Cpu, Activity, RefreshCw, AlertTriangle, ShieldCheck, Download, 
  Terminal, BarChart2, Server, Play, Heart, Award, Database, 
  Layers, Clock, Sliders, PlayCircle, Eye, AlertOctagon, Info, FileText,
  Plus, Search, ArrowRight, ArrowLeft, ArrowUpRight, Check, X, RotateCcw
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, RadarChart, PolarGrid,
  PolarAngleAxis, PolarRadiusAxis, Radar
} from "recharts";

interface AIModelExtended {
  id: number;
  name: string;
  type: string;
  version: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  status: string;
  deployment: string;
  framework: string;
  algorithm: string;
  dataset_name: string;
  created_by: string;
  last_trained: string;
}

interface VersionRecord {
  id: number;
  model_id: number;
  version: string;
  deployment_type: string;
  release_notes: string;
  status: string;
  created_at: string;
}

interface TrainingRun {
  id: string;
  model_id: number;
  dataset: string;
  epochs: number;
  training_time: string;
  accuracy: string;
  status: string;
}

export default function AIModelsPanel() {
  const { token } = useAuth();

  // State
  const [models, setModels] = useState<AIModelExtended[]>([]);
  const [versions, setVersions] = useState<VersionRecord[]>([]);
  const [trainingHistory, setTrainingHistory] = useState<TrainingRun[]>([]);
  
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // UI state variables
  const [searchQuery, setSearchQuery] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  
  const [selectedModel, setSelectedModel] = useState<AIModelExtended | null>(null);
  const [activeDropdown, setActiveDropdown] = useState<number | null>(null);
  const [showAddModal, setShowAddModal] = useState(false);
  const [showCompareView, setShowCompareView] = useState(false);

  // Add Model Form State
  const [newModelName, setNewModelName] = useState("");
  const [newModelType, setNewModelType] = useState("Classification");
  const [newModelVersion, setNewModelVersion] = useState("v1.0");
  const [newModelAccuracy, setNewModelAccuracy] = useState("95.0");
  const [newModelFramework, setNewModelFramework] = useState("Scikit-Learn");
  const [newModelAlgorithm, setNewModelAlgorithm] = useState("Random Forest");

  // Telemetry Health
  const [health, setHealth] = useState({
    cpu: 28,
    gpu: 65,
    ram: 54,
    queue: 0,
    speed: 1540,
    latency: 120
  });

  useEffect(() => {
    fetchExtendedData();
    const timer = setInterval(() => {
      // Simulate live health fluctuation
      setHealth(prev => ({
        ...prev,
        cpu: Math.min(100, Math.max(10, prev.cpu + Math.floor(Math.random() * 9) - 4)),
        gpu: Math.min(100, Math.max(20, prev.gpu + Math.floor(Math.random() * 11) - 5)),
        ram: Math.min(100, Math.max(30, prev.ram + Math.floor(Math.random() * 5) - 2)),
        speed: prev.speed + Math.floor(Math.random() * 41) - 20,
        latency: Math.max(50, prev.latency + Math.floor(Math.random() * 7) - 3)
      }));
    }, 4000);
    return () => clearInterval(timer);
  }, []);

  const fetchExtendedData = async () => {
    try {
      if (!token) return;
      const res = await fetch(`${API_BASE}/api/security-ai/models-extended`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        setModels(data.models);
        setVersions(data.versions);
        setTrainingHistory(data.trainingHistory);
        
        // Select first model by default if not set
        if (data.models.length > 0 && !selectedModel) {
          setSelectedModel(data.models[0]);
        }
        setError(null);
      }
    } catch (e: any) {
      setError(`Failed to retrieve model registry: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  const handleRetrain = async (modelName: string) => {
    setActiveDropdown(null);
    alert(`Initiating neuro-training cycle for model: ${modelName}. Compiling dataset records...`);
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/retrain`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ model_name: modelName })
      });
      if (res.ok) {
        alert("Training run initiated. Telemetry metrics updating in training history.");
        fetchExtendedData();
      }
    } catch (err: any) {
      alert(`Retraining trigger failed: ${err.message}`);
    }
  };

  const handleDeployVersion = async (modelId: number, versionStr: string) => {
    setActiveDropdown(null);
    if (!window.confirm(`Deploy version ${versionStr} of model ID ${modelId} directly to Production stack?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/models/deploy`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ model_id: modelId, version: versionStr, target: "Production" })
      });
      if (res.ok) {
        alert(`Model version ${versionStr} promoted to production node context.`);
        fetchExtendedData();
      }
    } catch (e: any) {
      alert(`Deployment failed: ${e.message}`);
    }
  };

  const handleRollback = async (modelId: number, targetVersion: string) => {
    setActiveDropdown(null);
    if (!window.confirm(`Rollback model ID ${modelId} configuration to previous version ${targetVersion}?`)) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/models/rollback`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ model_id: modelId, target_version: targetVersion })
      });
      if (res.ok) {
        alert(`Model configuration successfully rolled back to version ${targetVersion}.`);
        fetchExtendedData();
      }
    } catch (e: any) {
      alert(`Rollback sequence failed: ${e.message}`);
    }
  };

  const handleAddNewModel = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newModelName || !newModelVersion) return;
    try {
      const res = await fetch(`${API_BASE}/api/security-ai/models/add`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          name: newModelName,
          version: newModelVersion,
          accuracy: newModelAccuracy,
          framework: newModelFramework,
          algorithm: newModelAlgorithm
        })
      });
      if (res.ok) {
        alert("New AI Model registry context integrated successfully.");
        setShowAddModal(false);
        setNewModelName("");
        setNewModelVersion("v1.0");
        fetchExtendedData();
      }
    } catch (err: any) {
      alert(`Failed to add model: ${err.message}`);
    }
  };

  // Filter models
  const filteredModels = models.filter(m => {
    const matchesSearch = 
      m.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      m.algorithm.toLowerCase().includes(searchQuery.toLowerCase()) ||
      m.framework.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesType = typeFilter === "all" || m.type.toLowerCase() === typeFilter.toLowerCase();
    const matchesStatus = statusFilter === "all" || m.status.toLowerCase() === statusFilter.toLowerCase();

    return matchesSearch && matchesType && matchesStatus;
  });

  // Comparison Radar dataset
  const getRadarData = () => {
    return models.map(m => ({
      subject: m.name.replace(" Classifier", "").replace(" Detector", ""),
      A: m.accuracy,
      B: m.precision,
      fullMark: 100
    }));
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Syncing AI models registry...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Cpu className="w-5 h-5 text-cyan-400" /> AI MODEL MANAGEMENT CENTER
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Dashboard / Security AI / AI Models</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button 
            onClick={() => setShowAddModal(true)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" /> Add Model
          </button>
          <button 
            onClick={() => setShowCompareView(!showCompareView)}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <Sliders className="w-3.5 h-3.5" /> {showCompareView ? "Hide Comparisons" : "Compare Models"}
          </button>
          <button 
            onClick={() => handleRetrain(selectedModel ? selectedModel.name : "All Models")}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retrain
          </button>
          <button 
            onClick={fetchExtendedData}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-red-500/10 border border-red-500/20 text-xs text-red-400 font-mono">
          {error}
        </div>
      )}

      {/* 📊 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Total AI Models</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{models.length}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Active Models</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">
            {models.filter(m => m.status === "active").length}
          </div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Model Accuracy</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">98.4%</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Training Jobs</div>
          <div className="text-xl font-bold font-mono text-yellow-400 mt-1">0</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Failed Models</div>
          <div className="text-xl font-bold font-mono text-red-400 mt-1">0</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-emerald-950/20 border-emerald-500/10">
          <div className="text-[10px] font-mono text-emerald-400/80 uppercase">Last Deployment</div>
          <div className="text-[11px] font-bold font-mono text-emerald-400 mt-2">v3.0 Production</div>
        </div>
      </div>

      {/* 🔍 🔷 3) SEARCH & FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-3">
        <div className="flex gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search AI models by name, algorithm, framework..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-9 pl-9 pr-4 rounded-lg bg-slate-900 border border-slate-850 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <button 
            onClick={() => {
              setSearchQuery("");
              setTypeFilter("all");
              setStatusFilter("all");
            }}
            className="h-9 px-4 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            Reset Filters
          </button>
        </div>

        <div className="flex gap-4 pt-1.5 border-t border-slate-850/60 text-xs font-mono text-slate-400">
          <div className="flex items-center gap-2">
            <span>Model Type:</span>
            <select 
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="h-7 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 outline-none"
            >
              <option value="all">All Types</option>
              <option value="classification">Classification</option>
              <option value="signature scan">Signature Scan</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <span>Status:</span>
            <select 
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="h-7 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 outline-none"
            >
              <option value="all">All Status</option>
              <option value="active">Active</option>
              <option value="inactive">Inactive</option>
            </select>
          </div>
        </div>
      </div>

      {/* Grid: Models Table + Details Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 🤖 🔷 4) AI MODELS TABLE */}
        <div className="lg:col-span-2 space-y-4">
          <div className="border border-slate-850 rounded-xl bg-[#0F172A]/10 overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-slate-850 bg-slate-900/30 text-slate-500">
                    <th className="p-3">Model Name</th>
                    <th className="p-3">Type</th>
                    <th className="p-3">Version</th>
                    <th className="p-3">Accuracy</th>
                    <th className="p-3">Status</th>
                    <th className="p-3">Last Trained</th>
                    <th className="p-3">Deployment</th>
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
                      <td className="p-3 font-semibold text-slate-200">{model.name}</td>
                      <td className="p-3 text-slate-400">{model.type}</td>
                      <td className="p-3 text-slate-300">{model.version}</td>
                      <td className="p-3 text-emerald-400 font-bold">{model.accuracy}%</td>
                      <td className="p-3">
                        <span className="inline-flex items-center gap-1 text-[9px] font-bold text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded border border-emerald-500/20">
                          🟢 Active
                        </span>
                      </td>
                      <td className="p-3 text-slate-500 text-[10px]">
                        {new Date(model.last_trained).toLocaleDateString()}
                      </td>
                      <td className="p-3 text-slate-400">{model.deployment}</td>
                      <td className="p-3 text-right relative" onClick={(e) => e.stopPropagation()}>
                        <button 
                          onClick={() => setActiveDropdown(activeDropdown === model.id ? null : model.id)}
                          className="p-1 rounded hover:bg-slate-850 text-slate-400 hover:text-white"
                        >
                          ⋮
                        </button>

                        {/* Action menu dropdown */}
                        {activeDropdown === model.id && (
                          <div className="absolute right-3 top-10 z-20 w-48 bg-slate-900 border border-slate-800 rounded-lg shadow-xl p-1.5 text-left text-slate-350 font-sans">
                            <button 
                              onClick={() => { setSelectedModel(model); setActiveDropdown(null); }}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Eye className="w-3.5 h-3.5 text-cyan-400" /> View Model Details
                            </button>
                            <button 
                              onClick={() => handleRetrain(model.name)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <RefreshCw className="w-3.5 h-3.5 text-emerald-400" /> Retrain Model
                            </button>
                            <button 
                              onClick={() => handleDeployVersion(model.id, model.version)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Play className="w-3.5 h-3.5 text-blue-400" /> Deploy Model Target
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

        {/* 👁 🔷 7) MODEL DETAILS PANEL */}
        <div className="lg:col-span-1 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Info className="w-4 h-4 text-cyan-400" /> Model Configuration Parameters
          </h3>

          {selectedModel ? (
            <div className="space-y-3 font-mono text-xs text-slate-350">
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Model Name</span>
                <span className="text-white font-bold">{selectedModel.name}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Version</span>
                <span className="text-white">{selectedModel.version}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Framework</span>
                <span className="text-white">{selectedModel.framework}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Algorithm</span>
                <span className="text-slate-200">{selectedModel.algorithm}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Accuracy Score</span>
                <span className="text-emerald-400 font-bold">{selectedModel.accuracy}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Precision / Recall</span>
                <span className="text-white">{selectedModel.precision}% / {selectedModel.recall}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Dataset Name</span>
                <span className="text-slate-400">{selectedModel.dataset_name}</span>
              </div>
              <div className="flex justify-between pb-2">
                <span className="text-slate-500">Deployment Status</span>
                <span className="text-emerald-400 font-bold">{selectedModel.deployment}</span>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-4">
                <button 
                  onClick={() => handleRetrain(selectedModel.name)}
                  className="py-2 rounded bg-slate-900 border border-slate-800 hover:bg-slate-800 text-center text-slate-300 font-bold font-mono transition-colors"
                >
                  Retrain Model
                </button>
                <button 
                  onClick={() => handleDeployVersion(selectedModel.id, selectedModel.version)}
                  className="py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold font-mono text-center transition-colors"
                >
                  Deploy Stack
                </button>
              </div>
            </div>
          ) : (
            <div className="text-xs font-mono text-slate-500 italic py-6 text-center">
              Select a model from the registry table to view details.
            </div>
          )}
        </div>
      </div>

      {/* Comparisons View & Versions */}
      {showCompareView && (
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Sliders className="w-4 h-4 text-cyan-400" /> 📈 🔷 12) MODEL COMPARISON DASHBOARD
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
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
            
            <div className="overflow-x-auto text-xs font-mono">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500">
                    <th className="py-2">Model</th>
                    <th className="py-2">Accuracy</th>
                    <th className="py-2">Precision</th>
                    <th className="py-2">Recall</th>
                    <th className="py-2">F1 Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850">
                  {models.map((m, idx) => (
                    <tr key={idx}>
                      <td className="py-2.5 text-slate-200 font-semibold">{m.name}</td>
                      <td className="py-2.5 text-emerald-400 font-bold">{m.accuracy}%</td>
                      <td className="py-2.5 text-slate-350">{m.precision}%</td>
                      <td className="py-2.5 text-slate-350">{m.recall}%</td>
                      <td className="py-2.5 text-slate-350">{m.f1}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Training History & Versions */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* 🧪 🔷 9) TRAINING HISTORY */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Clock className="w-4 h-4 text-cyan-400" /> Training History logs
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-850 text-slate-500">
                  <th className="py-2">Run ID</th>
                  <th className="py-2">Dataset Name</th>
                  <th className="py-2">Epochs</th>
                  <th className="py-2">Training Duration</th>
                  <th className="py-2">Accuracy achieved</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850/60 text-slate-300">
                {trainingHistory.map((run, idx) => (
                  <tr key={idx} className="hover:bg-slate-900/20">
                    <td className="py-2.5 font-bold text-slate-200">{run.id}</td>
                    <td className="py-2.5 text-slate-400">{run.dataset}</td>
                    <td className="py-2.5">{run.epochs}</td>
                    <td className="py-2.5 text-slate-400">{run.training_time}</td>
                    <td className="py-2.5 text-emerald-400 font-bold">{run.accuracy}</td>
                    <td className="py-2.5">
                      <span className="px-1.5 py-0.5 rounded text-[8px] font-bold bg-emerald-500/10 text-emerald-400">
                        {run.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* 📦 🔷 10) MODEL VERSIONS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Layers className="w-4 h-4 text-cyan-400" /> 📦 🔷 10) MODEL VERSIONS CONTROL
          </h3>
          <div className="space-y-3 font-mono text-xs">
            {versions.map((ver, idx) => (
              <div key={idx} className="p-3 rounded-lg border border-slate-850 bg-slate-900/60 flex items-center justify-between">
                <div>
                  <div className="text-slate-200 font-bold flex items-center gap-2">
                    {ver.version} 
                    {ver.status === "active" && (
                      <span className="px-1.5 py-0.2 rounded text-[7px] bg-emerald-500/10 text-emerald-400">active</span>
                    )}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-1">{ver.release_notes}</div>
                </div>
                <div className="flex gap-2">
                  {ver.status === "inactive" && (
                    <button 
                      onClick={() => handleRollback(ver.model_id, ver.version)}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-350 hover:text-white border border-slate-700 text-[9px] transition-colors"
                    >
                      Rollback
                    </button>
                  )}
                  {ver.status === "inactive" && (
                    <button 
                      onClick={() => handleDeployVersion(ver.model_id, ver.version)}
                      className="px-2 py-0.5 rounded bg-cyan-600 hover:bg-cyan-500 text-slate-950 font-bold text-[9px] transition-colors"
                    >
                      Deploy
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Live Health & Recent Activity */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* ⚡ 🔷 11) LIVE MODEL HEALTH */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Activity className="w-4 h-4 text-cyan-400" /> Live Model Inference Health
          </h3>
          <div className="space-y-3 font-mono text-xs text-slate-350">
            <div>
              <div className="flex justify-between mb-1">
                <span>CPU Core Load</span>
                <span>{health.cpu}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1 rounded-full overflow-hidden">
                <div className="bg-cyan-400 h-full" style={{ width: `${health.cpu}%` }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between mb-1">
                <span>GPU Active Kernels</span>
                <span>{health.gpu}%</span>
              </div>
              <div className="w-full bg-slate-800 h-1 rounded-full overflow-hidden">
                <div className="bg-purple-400 h-full" style={{ width: `${health.gpu}%` }} />
              </div>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2 pt-1">
              <span>RAM Allocation</span>
              <span className="text-white font-bold">{health.ram}%</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>Inference Queue</span>
              <span className="text-yellow-400 font-bold">{health.queue} queries</span>
            </div>
            <div className="flex justify-between border-b border-slate-850 pb-2">
              <span>Prediction Speed</span>
              <span className="text-cyan-400 font-bold">{health.speed} inf/sec</span>
            </div>
            <div className="flex justify-between">
              <span>Average response</span>
              <span className="text-white font-bold">{health.latency}ms</span>
            </div>
          </div>
        </div>

        {/* 📋 🔷 13) RECENT MODEL ACTIVITIES */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Terminal className="w-4 h-4 text-cyan-400" /> Recent Model Audit Actions
          </h3>
          <div className="space-y-2.5 font-mono text-xs text-slate-300">
            <div className="flex items-center gap-3 p-2 rounded bg-slate-950 border border-slate-850">
              <span className="text-slate-500">10:42 AM</span>
              <span className="text-emerald-400 font-bold">Model Deployed</span>
              <span className="text-slate-400">&gt;</span>
              <span className="text-slate-300">Promoted URL Classifier v2.3 to Production context.</span>
            </div>
            <div className="flex items-center gap-3 p-2 rounded bg-slate-950 border border-slate-850">
              <span className="text-slate-500">10:35 AM</span>
              <span className="text-cyan-400 font-bold">Model Retrained</span>
              <span className="text-slate-400">&gt;</span>
              <span className="text-slate-300">Finished neural training run #101 on dataset V4.</span>
            </div>
            <div className="flex items-center gap-3 p-2 rounded bg-slate-950 border border-slate-850">
              <span className="text-slate-500">09:50 AM</span>
              <span className="text-purple-400 font-bold">New Version Uploaded</span>
              <span className="text-slate-400">&gt;</span>
              <span className="text-slate-300">Super Admin registered version v3.0 of Malware Detector.</span>
            </div>
          </div>
        </div>
      </div>

      {/* Model Add Modal Overlay */}
      {showAddModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form onSubmit={handleAddNewModel} className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl space-y-4">
            <div className="flex justify-between items-center border-b border-slate-800 pb-2">
              <h3 className="text-sm font-bold font-mono text-white flex items-center gap-2">
                <Plus className="w-4 h-4 text-cyan-400" /> Register New AI Model
              </h3>
              <button 
                type="button"
                onClick={() => setShowAddModal(false)}
                className="text-slate-400 hover:text-white"
              >
                ✕
              </button>
            </div>

            <div className="space-y-3 font-mono text-xs">
              <div>
                <label className="block text-[10px] text-slate-500 uppercase mb-1">Model Name</label>
                <input 
                  type="text" 
                  value={newModelName} 
                  onChange={(e) => setNewModelName(e.target.value)} 
                  required
                  placeholder="e.g. Advanced Phishing NLP"
                  className="w-full h-9 px-3 rounded bg-slate-900 border border-slate-850 text-white outline-none focus:border-cyan-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] text-slate-500 uppercase mb-1">Type</label>
                  <select 
                    value={newModelType} 
                    onChange={(e) => setNewModelType(e.target.value)}
                    className="w-full h-9 px-2 rounded bg-slate-900 border border-slate-850 text-white outline-none"
                  >
                    <option value="Classification">Classification</option>
                    <option value="Signature Scan">Signature Scan</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 uppercase mb-1">Version</label>
                  <input 
                    type="text" 
                    value={newModelVersion} 
                    onChange={(e) => setNewModelVersion(e.target.value)} 
                    required
                    className="w-full h-9 px-3 rounded bg-slate-900 border border-slate-850 text-white outline-none"
                  />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[10px] text-slate-500 uppercase mb-1">Accuracy (%)</label>
                  <input 
                    type="text" 
                    value={newModelAccuracy} 
                    onChange={(e) => setNewModelAccuracy(e.target.value)} 
                    className="w-full h-9 px-3 rounded bg-slate-900 border border-slate-850 text-white outline-none"
                  />
                </div>
                <div>
                  <label className="block text-[10px] text-slate-500 uppercase mb-1">Framework</label>
                  <input 
                    type="text" 
                    value={newModelFramework} 
                    onChange={(e) => setNewModelFramework(e.target.value)} 
                    className="w-full h-9 px-3 rounded bg-slate-900 border border-slate-850 text-white outline-none"
                  />
                </div>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 font-mono text-xs">
              <button 
                type="button" 
                onClick={() => setShowAddModal(false)}
                className="px-4 py-2 rounded bg-slate-800 text-slate-400 hover:text-white"
              >
                Cancel
              </button>
              <button 
                type="submit" 
                className="px-4 py-2 rounded bg-cyan-600 text-slate-950 font-bold hover:bg-cyan-500 transition-colors"
              >
                Register Model
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
