import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../../app/context/AuthContext";
import {
  Cpu, Activity, RefreshCw, AlertTriangle, ShieldCheck, Download,
  Terminal, BarChart2, Server, Play, Heart, Award, Database,
  Layers, Clock, Sliders, PlayCircle, Eye, AlertOctagon, Info, FileText,
  Search, Shield, CheckCircle, Trash2, ArrowUpRight, Check, X, FileSpreadsheet,
  Globe, Send, Lock, ArrowRight, Sparkles, Filter, ShieldAlert, GitCompare,
  FileCode, CheckSquare, AlertCircle, ExternalLink, Zap
} from "lucide-react";
import {
  AreaChart, Area, LineChart, Line, BarChart, Bar, PieChart, Pie, Cell,
  ResponsiveContainer, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend
} from "recharts";

interface FactorContribution {
  name: string;
  value: number;
  color?: string;
}

interface DetailedCheckItem {
  check: string;
  status: string;
  isPass: boolean;
}

interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  description: string;
}

interface RecommendationItem {
  action: string;
  description: string;
  button: string;
}

interface AuditTimelineStep {
  step: string;
  timestamp: string;
  status: string;
}

interface EnterpriseXAIResult {
  id: string;
  scan_id: string;
  target: string;
  scan_type: "URL" | "Email" | "File";
  result: string;
  verdict: string;
  confidence_score: number;
  risk_score: number;
  severity: "Critical" | "High" | "Medium" | "Low" | "Safe";
  rating?: string;
  status: string;
  start_time: string;
  completed_time: string;
  duration_ms: string;
  created_at: string;
  model_name: string;
  isThreat: boolean;
  factors: FactorContribution[];
  detailed_checks: DetailedCheckItem[];
  attack_simulation: {
    possible_attack: string;
    data_theft_risk: string;
    fake_login_page: string;
    cookie_theft: string;
    impact_level: string;
  };
  mitre_mapping: MitreTechnique[];
  threat_intel: {
    virustotal: string;
    openphish: string;
    abuseipdb: string;
  };
  reasons: string[];
  recommendations: RecommendationItem[];
  related_threats: string[];
  confidence_timeline: { step: string; confidence: number }[];
  timeline: AuditTimelineStep[];
}

interface AIOverview {
  totalAnalyses: number;
  safePredictions: number;
  threatPredictions: number;
  aiConfidence: number;
  avgAccuracy: number;
  lastAnalysis: string;
}

const CATEGORY_COLORS = ["#10B981", "#EF4444", "#8B5CF6", "#F59E0B", "#3B82F6", "#EC4899"];

export default function ExplainableAI({ handleTabClick }: { handleTabClick?: (tab: string) => void }) {
  const { token } = useAuth();

  // Core Data States
  const [overview, setOverview] = useState<AIOverview>({
    totalAnalyses: 0, safePredictions: 0, threatPredictions: 0, aiConfidence: 96.5, avgAccuracy: 97.4, lastAnalysis: "Just Now"
  });
  const [explanations, setExplanations] = useState<any[]>([]);
  const [selectedExplanation, setSelectedExplanation] = useState<any | null>(null);
  const [performanceData, setPerformanceData] = useState<any>({
    accuracyTrend: [], predictionDistribution: [], threatCategories: []
  });

  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [toastMessage, setToastMessage] = useState<{ text: string; type: "success" | "error" } | null>(null);

  // Analyze Modal & Output Screen State
  const [showAnalysisModal, setShowAnalysisModal] = useState<boolean>(false);
  const [analysisInput, setAnalysisInput] = useState<string>("http://paypal-security-update.test-phishing.com");
  const [analysisType, setAnalysisType] = useState<"URL" | "Email" | "File">("URL");
  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [analysisProgress, setAnalysisProgress] = useState<number>(0);

  // Dedicated Enterprise Output Result Screen / Drawer View State
  const [activeOutputResult, setActiveOutputResult] = useState<EnterpriseXAIResult | null>(null);
  const [showOutputScreen, setShowOutputScreen] = useState<boolean>(false);

  // Comparison Modal State
  const [showCompareModal, setShowCompareModal] = useState<boolean>(false);
  const [compareItem1, setCompareItem1] = useState<any | null>(null);
  const [compareItem2, setCompareItem2] = useState<any | null>(null);

  useEffect(() => {
    fetchXAIData();
    const interval = setInterval(() => {
      fetchXAIData(true);
    }, 15000);
    return () => clearInterval(interval);
  }, [token]);

  const showToast = (text: string, type: "success" | "error" = "success") => {
    setToastMessage({ text, type });
    setTimeout(() => setToastMessage(null), 4000);
  };

  const fetchXAIData = async (isBackground = false) => {
    if (!token) return;
    if (!isBackground) setLoading(true);
    setRefreshing(true);

    try {
      const res = await fetch(`${API_BASE}/api/user-xai/explanations`, {
        headers: { Authorization: `Bearer ${token}` }
      });

      if (res.ok) {
        const data = await res.json();
        setOverview(data.overview || overview);
        const list = data.explanations || [];
        setExplanations(list);
        if (list.length > 0 && !selectedExplanation) {
          setSelectedExplanation(list[0]);
        }
        if (data.performance) setPerformanceData(data.performance);
      } else {
        showToast("Failed to fetch XAI telemetry data.", "error");
      }
    } catch (err: any) {
      showToast(`Network error: ${err.message}`, "error");
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  // Enterprise Real-Time "Analyze Now" Execution with Progress Bar
  const handleRunAnalysis = async () => {
    if (!analysisInput.trim()) {
      showToast("Please enter a target URL, email content, or file name to analyze.", "error");
      return;
    }

    setAnalyzing(true);
    setAnalysisProgress(15);

    const timer = setInterval(() => {
      setAnalysisProgress(prev => (prev >= 90 ? 90 : prev + 25));
    }, 120);

    try {
      const res = await fetch(`${API_BASE}/api/user-xai/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ target: analysisInput, scan_type: analysisType })
      });

      clearInterval(timer);
      setAnalysisProgress(100);

      if (res.ok) {
        const data = await res.json();
        showToast("Enterprise Real-Time XAI Analysis completed & saved to database!");
        setShowAnalysisModal(false);
        setAnalyzing(false);

        if (data.result) {
          setActiveOutputResult(data.result);
          setShowOutputScreen(true);
          setExplanations(prev => [data.result, ...prev]);
        }
      } else {
        showToast("Failed to run XAI analysis.", "error");
        setAnalyzing(false);
      }
    } catch (err: any) {
      clearInterval(timer);
      showToast(`Analysis error: ${err.message}`, "error");
      setAnalyzing(false);
    }
  };

  const handleExecuteAction = async (actionType: string, target: string, id: string) => {
    try {
      const res = await fetch(`${API_BASE}/api/user-xai/action`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ action_type: actionType, target, id })
      });

      if (res.ok) {
        showToast(`Enforcement policy '${actionType}' successfully applied to ${target}.`);
        fetchXAIData(true);
      } else {
        showToast("Failed to execute action.", "error");
      }
    } catch (err: any) {
      showToast(`Error: ${err.message}`, "error");
    }
  };

  const handleDownloadReportPDF = () => {
    window.open(`${API_BASE}/api/user-threat-reports?token=${token}`, "_blank");
    showToast("Downloading Enterprise XAI Decision Explanation PDF Report...");
  };

  const handleDownloadReportJSON = () => {
    const jsonStr = JSON.stringify(activeOutputResult || selectedExplanation, null, 2);
    const blob = new Blob([jsonStr], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel_xai_report_${Date.now()}.json`;
    a.click();
    showToast("Downloaded Enterprise XAI Decision Report JSON.");
  };

  const handleDownloadReportCSV = () => {
    window.open(`${API_BASE}/api/user-threat-history/export/csv?token=${token}`, "_blank");
    showToast("Downloading Enterprise XAI Decision Report CSV.");
  };

  const getThreatBadge = (level: string) => {
    switch (level) {
      case "Critical":
        return "bg-red-500/15 text-red-400 border-red-500/30";
      case "High":
        return "bg-orange-500/15 text-orange-400 border-orange-500/30";
      case "Medium":
        return "bg-amber-500/15 text-amber-400 border-amber-500/30";
      default:
        return "bg-emerald-500/15 text-emerald-400 border-emerald-500/30";
    }
  };

  const currentItem = selectedExplanation || (explanations.length > 0 ? explanations[0] : null);

  return (
    <div className="space-y-6 font-sans text-slate-100 select-none pb-12">

      {/* TOAST NOTIFICATION */}
      {toastMessage && (
        <div className={`fixed bottom-6 right-6 z-50 px-4 py-3 rounded-xl border shadow-2xl flex items-center gap-3 backdrop-blur-md animate-in fade-in slide-in-from-bottom-5 font-mono text-xs ${
          toastMessage.type === "error" ? "bg-red-950/90 border-red-500/50 text-red-200" : "bg-emerald-950/90 border-emerald-500/50 text-emerald-200"
        }`}>
          {toastMessage.type === "error" ? <AlertOctagon className="w-4 h-4 text-red-400 shrink-0" /> : <CheckCircle className="w-4 h-4 text-emerald-400 shrink-0" />}
          <span>{toastMessage.text}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-[#0F172A] p-6 rounded-2xl border border-[#334155]/60 shadow-xl relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-600/5 rounded-full blur-3xl pointer-events-none" />

        <div>
          <div className="text-xs font-mono text-slate-400 flex items-center gap-2">
            <span>Dashboard</span>
            <span className="text-slate-600">/</span>
            <span>Security Center</span>
            <span className="text-slate-600">/</span>
            <span className="text-cyan-400 font-semibold">Explainable AI</span>
          </div>

          <div className="flex items-center gap-4 mt-1.5">
            <h1 className="text-2xl font-black text-white tracking-wide flex items-center gap-3 font-mono">
              <Cpu className="w-7 h-7 text-cyan-400 animate-pulse" />
              EXPLAINABLE AI (XAI)
            </h1>

            <div className="flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono text-emerald-400 font-bold">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
              <span>AI TRANSPARENCY STATUS: ACTIVE</span>
            </div>
          </div>

          <p className="text-xs text-slate-400 mt-1 max-w-xl">
            AI Decision Explanation Center — transparently dissect predictive factors, feature weights, and risk classifications for all URL, Email, and File scans.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          <button
            onClick={() => setShowAnalysisModal(true)}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-mono font-bold shadow-[0_0_15px_rgba(6,182,212,0.3)] transition-all cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>Run New Analysis</span>
          </button>

          <button
            onClick={() => fetchXAIData()}
            disabled={refreshing}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-800/80 hover:bg-slate-800 border border-slate-700 text-slate-300 hover:text-white text-xs font-mono font-semibold transition-all cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin text-cyan-400" : ""}`} />
            <span>{refreshing ? "Updating..." : "Refresh"}</span>
          </button>
        </div>
      </div>

      {/* 📊 2) AI OVERVIEW CARDS */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        
        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-slate-700 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Total AI Analyses</span>
            <div className="p-2 rounded-lg bg-blue-500/10 text-blue-400 border border-blue-500/20">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-white font-mono mt-2">{overview.totalAnalyses}</div>
          <span className="text-[10px] text-slate-500 font-mono">Total XAI explainers generated</span>
        </div>

        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-emerald-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Safe Predictions</span>
            <div className="p-2 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-emerald-400 font-mono mt-2">{overview.safePredictions}</div>
          <span className="text-[10px] text-emerald-400/70 font-mono">Clean scan verified</span>
        </div>

        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-red-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Threat Predictions</span>
            <div className="p-2 rounded-lg bg-red-500/10 text-red-400 border border-red-500/20">
              <AlertTriangle className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-red-400 font-mono mt-2">{overview.threatPredictions}</div>
          <span className="text-[10px] text-red-400/70 font-mono">Flagged threat indicators</span>
        </div>

        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-cyan-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">AI Confidence</span>
            <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
              <Sparkles className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-cyan-400 font-mono mt-2">{overview.aiConfidence}%</div>
          <span className="text-[10px] text-cyan-400/70 font-mono">Mean model certainty</span>
        </div>

        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-purple-500/30 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Avg Accuracy</span>
            <div className="p-2 rounded-lg bg-purple-500/10 text-purple-400 border border-purple-500/20">
              <Award className="w-4 h-4" />
            </div>
          </div>
          <div className="text-2xl font-black text-purple-400 font-mono mt-2">{overview.avgAccuracy}%</div>
          <span className="text-[10px] text-purple-400/70 font-mono">Model test benchmark</span>
        </div>

        <div className="bg-[#0F172A] p-4 rounded-xl border border-slate-800 hover:border-slate-700 transition-all">
          <div className="flex justify-between items-start">
            <span className="text-[11px] font-mono text-slate-400 font-bold uppercase">Last Analysis</span>
            <div className="p-2 rounded-lg bg-slate-800 text-slate-400 border border-slate-700">
              <Clock className="w-4 h-4" />
            </div>
          </div>
          <div className="text-xs font-bold text-slate-200 font-mono mt-3 truncate">
            {overview.lastAnalysis ? new Date(overview.lastAnalysis).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'Just Now'}
          </div>
          <span className="text-[10px] text-slate-500 font-mono">Real-time inference</span>
        </div>

      </div>

      {/* 🤖 3) AI DECISION SUMMARY BANNER */}
      {currentItem && (
        <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 shadow-xl space-y-4 relative overflow-hidden">
          <div className="flex items-center justify-between border-b border-slate-850 pb-3">
            <div className="flex items-center gap-2">
              <Terminal className="w-5 h-5 text-cyan-400" />
              <h2 className="text-sm font-bold text-white font-mono uppercase tracking-wider">Active Decision Under Explanation: <span className="text-cyan-400">{currentItem.target}</span></h2>
            </div>
            <div className="flex items-center gap-2 font-mono text-xs">
              <span className="text-slate-400">Model:</span>
              <span className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-cyan-300 font-bold">{currentItem.model_name || 'Scikit-learn XAI Engine'}</span>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-3 font-mono text-xs">
            
            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">Scan Type</span>
              <div className="text-white font-bold text-sm mt-1 flex items-center gap-2">
                {currentItem.scan_type === "URL" ? <Globe className="w-4 h-4 text-cyan-400" /> : currentItem.scan_type === "Email" ? <Send className="w-4 h-4 text-blue-400" /> : <FileSpreadsheet className="w-4 h-4 text-purple-400" />}
                {currentItem.scan_type}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">Result Classification</span>
              <div className="text-red-400 font-bold text-sm mt-1 truncate" title={currentItem.result}>
                {currentItem.result}
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">AI Confidence</span>
              <div className="text-cyan-400 font-bold text-sm mt-1">{currentItem.confidence_score}%</div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">Risk Score</span>
              <div className="text-orange-400 font-bold text-sm mt-1">{currentItem.risk_score} / 100</div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">Threat Level</span>
              <div className="mt-1">
                <span className={`px-2.5 py-1 rounded text-[11px] font-bold border ${getThreatBadge(currentItem.threat_level || 'High')}`}>
                  {currentItem.threat_level || 'High'}
                </span>
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-900 border border-slate-850">
              <span className="text-[10px] text-slate-500 uppercase">Status</span>
              <div className="text-slate-200 font-bold text-xs mt-1 truncate">{currentItem.status || 'Completed'}</div>
            </div>

          </div>
        </div>
      )}

      {/* 🧠 4) WHY DID AI MAKE THIS DECISION? & FEATURE IMPORTANCE */}
      {currentItem && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          
          <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 shadow-xl space-y-4">
            <div className="flex justify-between items-center border-b border-slate-850 pb-3">
              <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
                <Sliders className="w-4 h-4 text-cyan-400" /> WHY DID AI MAKE THIS DECISION?
              </span>
              <span className="text-[10px] font-mono text-slate-500">Weight (%)</span>
            </div>

            <div className="space-y-4">
              {(currentItem.factors || []).map((factor: any, idx: number) => (
                <div key={idx} className="space-y-1.5 font-mono text-xs">
                  <div className="flex justify-between items-center text-slate-300">
                    <span className="font-semibold">{factor.name}</span>
                    <span className="font-bold text-white">{factor.value}% Contribution</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-slate-900 overflow-hidden relative border border-slate-800">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{
                        width: `${factor.value}%`,
                        backgroundColor: factor.color || (idx === 0 ? "#EF4444" : idx === 1 ? "#F97316" : idx === 2 ? "#F59E0B" : "#3B82F6")
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 shadow-xl space-y-4">
            <div className="flex justify-between items-center border-b border-slate-850 pb-3">
              <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
                <BarChart2 className="w-4 h-4 text-cyan-400" /> FEATURE IMPORTANCE & WEIGHTS
              </span>
              <span className="text-[10px] font-mono text-slate-500">Horizontal Bar Chart</span>
            </div>

            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart layout="vertical" data={currentItem.factors || []}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" stroke="#64748B" tick={{ fontSize: 10 }} />
                  <YAxis type="category" dataKey="name" stroke="#64748B" tick={{ fontSize: 10 }} width={140} />
                  <ChartTooltip contentStyle={{ backgroundColor: "#020617", borderColor: "#334155", borderRadius: 8, fontSize: 11 }} />
                  <Bar dataKey="value" radius={[0, 4, 4, 0]}>
                    {(currentItem.factors || []).map((entry: any, index: number) => (
                      <Cell key={`cell-f-${index}`} fill={entry.color || CATEGORY_COLORS[index % CATEGORY_COLORS.length]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

        </div>
      )}

      {/* 💡 AI EXPLANATION & CHECKLIST */}
      {currentItem && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          
          <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 shadow-xl space-y-4">
            <div className="flex items-center gap-2 border-b border-slate-850 pb-3">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-mono font-bold text-slate-200 uppercase tracking-wider">AI Natural Language Explanation</h3>
            </div>

            <div className="p-4 rounded-xl bg-slate-900 border border-slate-850 space-y-3 font-sans text-xs">
              <p className="text-slate-200 font-semibold leading-relaxed">
                The AI model classified this scan target (<span className="text-cyan-400 font-mono">{currentItem.target}</span>) as{" "}
                <span className="text-red-400 font-bold uppercase font-mono">{currentItem.result}</span> because:
              </p>

              <ul className="space-y-2 text-slate-300 font-mono text-xs pl-2">
                {(currentItem.reasons || []).map((reason: string, idx: number) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="text-cyan-400 font-bold">•</span>
                    <span>{reason}</span>
                  </li>
                ))}
              </ul>

              <div className="pt-2 border-t border-slate-800 flex justify-between items-center text-slate-400 font-mono text-[11px]">
                <span>Overall Prediction Confidence:</span>
                <span className="text-cyan-400 font-bold">{currentItem.confidence_score}%</span>
              </div>
            </div>
          </div>

          <div className="bg-[#0F172A] p-6 rounded-2xl border border-slate-800 shadow-xl space-y-4">
            <div className="flex justify-between items-center border-b border-slate-850 pb-3">
              <span className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" /> DETAILED AI INDICATOR CHECKLIST
              </span>
              <span className="text-[10px] font-mono text-slate-500">Security Telemetry</span>
            </div>

            <div className="max-h-64 overflow-y-auto space-y-2 pr-1 scrollbar-thin">
              {(currentItem.detailed_checks || []).map((check: any, idx: number) => (
                <div key={idx} className="p-2.5 rounded-xl bg-slate-900 border border-slate-850 flex items-center justify-between font-mono text-xs">
                  <div>
                    <div className="font-bold text-white flex items-center gap-2">
                      <span>{check.category || check.check}</span>
                      <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold ${
                        check.isPass || check.status === "Pass" || check.status?.includes("Valid") || check.status?.includes("Clean") ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/20" : "bg-red-500/15 text-red-400 border border-red-500/20"
                      }`}>
                        {check.status}
                      </span>
                    </div>
                    <p className="text-[10px] text-slate-400 font-sans mt-0.5">{check.reason || 'Verified check parameter'}</p>
                  </div>
                  <span className="text-[10px] text-cyan-400 font-bold">{check.confidence || 98}% Confidence</span>
                </div>
              ))}
            </div>
          </div>

        </div>
      )}

      {/* 📜 HISTORICAL EXPLANATIONS TABLE */}
      <div className="bg-[#0F172A] rounded-2xl border border-slate-800 shadow-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-850 flex justify-between items-center">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-white font-mono uppercase tracking-wider">Historical AI Decision Explanations</h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">{explanations.length} Scans Explained</span>
        </div>

        {loading ? (
          <div className="py-16 text-center font-mono text-slate-400 text-xs">Loading XAI decision logs...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-slate-900/80 text-slate-400 font-mono text-[10px] uppercase tracking-wider border-b border-slate-800">
                <tr>
                  <th className="px-6 py-3.5">Scan Target</th>
                  <th className="px-4 py-3.5">Type</th>
                  <th className="px-4 py-3.5">Classification Result</th>
                  <th className="px-4 py-3.5">Confidence</th>
                  <th className="px-4 py-3.5">Risk Score</th>
                  <th className="px-4 py-3.5">Date</th>
                  <th className="px-6 py-3.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-850 font-sans">
                {explanations.map(exp => (
                  <tr key={exp.id} className={`hover:bg-slate-900/50 transition-colors ${selectedExplanation?.id === exp.id ? "bg-cyan-950/20" : ""}`}>
                    
                    <td className="px-6 py-4 font-bold text-white font-mono text-xs max-w-xs truncate" title={exp.target}>
                      {exp.target}
                    </td>

                    <td className="px-4 py-4 font-mono">
                      <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] text-cyan-300">
                        {exp.scan_type}
                      </span>
                    </td>

                    <td className="px-4 py-4 font-mono font-bold text-red-400">
                      {exp.result}
                    </td>

                    <td className="px-4 py-4 font-mono font-bold text-cyan-400">
                      {exp.confidence_score}%
                    </td>

                    <td className="px-4 py-4 font-mono font-bold text-white">
                      {exp.risk_score} / 100
                    </td>

                    <td className="px-4 py-4 font-mono text-[11px] text-slate-400">
                      {new Date(exp.created_at).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}
                    </td>

                    <td className="px-6 py-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <button
                          onClick={() => setSelectedExplanation(exp)}
                          className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-400 font-mono text-[10px] font-bold transition-colors cursor-pointer"
                        >
                          View Details
                        </button>

                        <button
                          onClick={() => {
                            if (!compareItem1) {
                              setCompareItem1(exp);
                            } else {
                              setCompareItem2(exp);
                              setShowCompareModal(true);
                            }
                          }}
                          className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-purple-400 font-mono text-[10px] font-bold transition-colors cursor-pointer flex items-center gap-1"
                        >
                          <GitCompare className="w-3 h-3" />
                          <span>Compare</span>
                        </button>
                      </div>
                    </td>

                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 🚀 REAL-TIME ANALYSIS MODAL WITH LOADING PROGRESS BAR */}
      {showAnalysisModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0F172A] border border-[#334155] rounded-2xl p-6 shadow-2xl space-y-4 font-sans relative">
            <div className="flex justify-between items-center border-b border-slate-850 pb-3">
              <h3 className="text-sm font-bold text-white font-mono flex items-center gap-2">
                <Play className="w-4 h-4 text-cyan-400 fill-current" /> Run Real-Time XAI Analysis
              </h3>
              <button onClick={() => setShowAnalysisModal(false)} className="p-1 rounded text-slate-400 hover:text-white">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3 font-mono text-xs">
              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">SELECT SCAN TYPE</label>
                <div className="grid grid-cols-3 gap-2">
                  {(["URL", "Email", "File"] as const).map(type => (
                    <button
                      key={type}
                      type="button"
                      onClick={() => {
                        setAnalysisType(type);
                        if (type === "Email") {
                          setAnalysisInput("Urgent: Security Alert - Verify Your PayPal Account Immediately");
                        } else if (type === "File") {
                          setAnalysisInput("invoice_payment_verify_2026.pdf.exe");
                        } else {
                          setAnalysisInput("http://paypal-security-update.test-phishing.com");
                        }
                      }}
                      className={`py-2 rounded-lg border text-xs font-bold transition-all cursor-pointer flex items-center justify-center gap-1.5 ${
                        analysisType === type ? "bg-cyan-600 border-cyan-500 text-white shadow-md" : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                      }`}
                    >
                      {type === "URL" ? <Globe className="w-3.5 h-3.5" /> : type === "Email" ? <Send className="w-3.5 h-3.5" /> : <FileSpreadsheet className="w-3.5 h-3.5" />}
                      <span>{type}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="text-[10px] text-slate-400 font-bold uppercase block mb-1">
                  {analysisType === "URL" ? "TARGET PAYLOAD / URL" : analysisType === "Email" ? "EMAIL SUBJECT / SENDER / HEADER" : "FILE NAME / BINARY ATTACHMENT"}
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={analysisInput}
                    onChange={(e) => setAnalysisInput(e.target.value)}
                    placeholder={
                      analysisType === "URL"
                        ? "Enter target URL (e.g. http://paypal-security-update.test)..."
                        : analysisType === "Email"
                        ? "Enter Email subject or sender (e.g. Urgent: Account Action Required)..."
                        : "Enter File name (e.g. invoice_verify.pdf.exe)..."
                    }
                    className="w-full h-10 px-3 rounded-xl bg-slate-900 border border-slate-800 text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-500 font-mono"
                  />
                  {analysisType === "File" && (
                    <label className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono font-bold cursor-pointer shrink-0 border border-slate-700 flex items-center gap-1">
                      <Download className="w-3.5 h-3.5 rotate-180" />
                      <span>Browse</span>
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) => {
                          if (e.target.files?.[0]) {
                            setAnalysisInput(e.target.files[0].name);
                          }
                        }}
                      />
                    </label>
                  )}
                </div>
              </div>

              {/* Sample Quick Selectors */}
              <div className="space-y-1">
                <span className="text-[10px] text-slate-500 block">Preset Test Targets:</span>
                <div className="flex flex-wrap gap-1.5">
                  {analysisType === "URL" ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("http://paypal-security-update.test-phishing.com")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-red-400 font-mono"
                      >
                        🔴 Phishing Test URL
                      </button>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("google.com")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-emerald-400 font-mono"
                      >
                        🟢 Clean Target (google.com)
                      </button>
                    </>
                  ) : analysisType === "Email" ? (
                    <>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("Urgent: Security Alert - Verify Your PayPal Account Immediately")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-red-400 font-mono"
                      >
                        🔴 Phishing Email Subject
                      </button>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("Monthly Sentinel AI Security Digest & Analytics")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-emerald-400 font-mono"
                      >
                        🟢 Legitimate Email Subject
                      </button>
                    </>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("invoice_payment_verify_2026.pdf.exe")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-red-400 font-mono"
                      >
                        🔴 Malicious Executable (.pdf.exe)
                      </button>
                      <button
                        type="button"
                        onClick={() => setAnalysisInput("quarterly_security_report.pdf")}
                        className="px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10px] text-emerald-400 font-mono"
                      >
                        🟢 Clean PDF Document
                      </button>
                    </>
                  )}
                </div>
              </div>

              {/* Progress bar when analyzing */}
              {analyzing && (
                <div className="space-y-1.5 pt-2">
                  <div className="flex justify-between items-center text-[10px] text-cyan-400 font-mono">
                    <span className="flex items-center gap-1.5">
                      <RefreshCw className="w-3 h-3 animate-spin" /> Extracting XAI features & executing model inference...
                    </span>
                    <span>{analysisProgress}%</span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-slate-900 overflow-hidden relative border border-slate-800">
                    <div className="h-full bg-cyan-400 rounded-full transition-all duration-200" style={{ width: `${analysisProgress}%` }} />
                  </div>
                </div>
              )}
            </div>

            <div className="pt-3 border-t border-slate-850 flex items-center justify-end gap-2 font-mono text-xs">
              <button
                onClick={() => setShowAnalysisModal(false)}
                className="px-4 py-2 rounded-xl bg-slate-800 text-slate-300 hover:text-white cursor-pointer"
              >
                Cancel
              </button>
              <button
                onClick={handleRunAnalysis}
                disabled={analyzing}
                className="px-5 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer transition-all flex items-center gap-2 shadow-md disabled:opacity-50"
              >
                {analyzing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
                <span>{analyzing ? "Analyzing Factors..." : "Analyze Now"}</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 📊 ENTERPRISE FULLSCREEN OUTPUT RESULT SCREEN DRAWER / MODAL */}
      {showOutputScreen && activeOutputResult && (
        <div className="fixed inset-0 z-50 bg-slate-950/90 backdrop-blur-md flex justify-end animate-in fade-in duration-200 font-sans">
          <div className="w-full max-w-4xl bg-[#0F172A] border-l border-[#334155] h-full flex flex-col justify-between overflow-y-auto shadow-2xl p-6 select-none space-y-6">
            
            {/* Header */}
            <div className="flex justify-between items-start border-b border-slate-850 pb-4">
              <div>
                <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 uppercase tracking-widest font-bold">
                  <Cpu className="w-4 h-4 animate-pulse" /> Enterprise XAI Analysis Output Screen
                </div>
                <h2 className="text-xl font-black text-white font-mono mt-1 flex items-center gap-3">
                  <span>{activeOutputResult.target}</span>
                  <span className="px-2.5 py-0.5 rounded text-xs font-bold bg-slate-900 border border-slate-800 text-slate-300">
                    {activeOutputResult.scan_type}
                  </span>
                </h2>
              </div>

              <button
                onClick={() => setShowOutputScreen(false)}
                className="p-2 rounded-xl bg-slate-800 text-slate-400 hover:text-white hover:bg-slate-700 transition-colors cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* 1️⃣ SCAN SUMMARY */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3 font-mono text-xs">
              <span className="text-[10px] text-cyan-400 font-bold uppercase tracking-wider block border-b border-slate-800 pb-2">1️⃣ Scan Summary</span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                <div>
                  <span className="text-slate-500 text-[10px]">Scan ID:</span>
                  <div className="text-white font-bold">{activeOutputResult.scan_id}</div>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px]">Scan Type:</span>
                  <div className="text-cyan-400 font-bold">{activeOutputResult.scan_type}</div>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px]">Duration:</span>
                  <div className="text-emerald-400 font-bold">{activeOutputResult.duration_ms}</div>
                </div>
                <div>
                  <span className="text-slate-500 text-[10px]">Status:</span>
                  <div className="text-emerald-400 font-bold flex items-center gap-1">
                    <CheckCircle className="w-3.5 h-3.5" /> Completed
                  </div>
                </div>
              </div>
            </div>

            {/* 2️⃣ AI VERDICT (TOP CARD) */}
            <div className={`p-6 rounded-2xl border shadow-2xl relative overflow-hidden ${
              activeOutputResult.isThreat ? "bg-red-950/20 border-red-500/40" : "bg-emerald-950/20 border-emerald-500/40"
            }`}>
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div>
                  <span className="text-[10px] font-mono text-slate-400 font-bold uppercase tracking-wider">2️⃣ AI Verdict</span>
                  <h3 className={`text-2xl font-black font-mono mt-1 flex items-center gap-2 ${
                    activeOutputResult.isThreat ? "text-red-400" : "text-emerald-400"
                  }`}>
                    {activeOutputResult.isThreat ? "🚨 PHISHING WEBSITE / THREAT" : "🟢 VERIFIED SAFE TARGET"}
                  </h3>
                  <p className="text-xs text-slate-300 font-sans mt-1">
                    {activeOutputResult.isThreat ? "High risk threat indicators matched. Immediate containment recommended." : "Scan target passed all XAI security indicators."}
                  </p>
                </div>

                <div className="flex items-center gap-4 font-mono text-xs shrink-0">
                  <div className="text-center p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <span className="text-[10px] text-slate-500 uppercase block">Risk Score</span>
                    <span className="text-xl font-black text-red-400">{activeOutputResult.risk_score} / 100</span>
                  </div>

                  <div className="text-center p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <span className="text-[10px] text-slate-500 uppercase block">Confidence</span>
                    <span className="text-xl font-black text-cyan-400">{activeOutputResult.confidence_score}%</span>
                  </div>

                  <div className="text-center p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <span className="text-[10px] text-slate-500 uppercase block">Severity</span>
                    <span className={`text-xs font-bold px-2.5 py-1 rounded mt-1 inline-block border ${getThreatBadge(activeOutputResult.severity)}`}>
                      {activeOutputResult.severity}
                    </span>
                  </div>
                </div>
              </div>

              {/* Color Severity Legend Bar */}
              <div className="mt-4 pt-4 border-t border-slate-800 flex items-center justify-between font-mono text-[10px]">
                <span className="text-slate-400">Severity Spectrum Rating:</span>
                <div className="flex items-center gap-2 font-bold">
                  <span className={`px-2 py-0.5 rounded ${activeOutputResult.severity === 'Safe' ? 'bg-emerald-500 text-white' : 'text-slate-500'}`}>🟢 Safe</span>
                  <span className={`px-2 py-0.5 rounded ${activeOutputResult.severity === 'Medium' ? 'bg-amber-500 text-white' : 'text-slate-500'}`}>🟡 Medium</span>
                  <span className={`px-2 py-0.5 rounded ${activeOutputResult.severity === 'High' ? 'bg-orange-500 text-white' : 'text-slate-500'}`}>🟠 High</span>
                  <span className={`px-2 py-0.5 rounded ${activeOutputResult.severity === 'Critical' ? 'bg-red-500 text-white' : 'text-slate-500'}`}>🔴 Critical</span>
                </div>
              </div>
            </div>

            {/* 3️⃣ WHY AI MADE THIS DECISION (XAI FACTORS) */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-4">
              <div className="flex justify-between items-center border-b border-slate-800 pb-2">
                <span className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
                  <Sliders className="w-4 h-4" /> 3️⃣ Why AI Made This Decision (XAI Factors)
                </span>
                <span className="text-[10px] font-mono text-slate-500">Progress Bar Contribution</span>
              </div>

              <div className="space-y-3">
                {(activeOutputResult.factors || []).map((factor, idx) => (
                  <div key={idx} className="space-y-1 font-mono text-xs">
                    <div className="flex justify-between items-center text-slate-300">
                      <span className="font-semibold">{factor.name}</span>
                      <span className="font-bold text-white">{factor.value}% Contribution</span>
                    </div>
                    <div className="w-full h-2.5 rounded-full bg-slate-950 overflow-hidden border border-slate-800">
                      <div className="h-full rounded-full transition-all duration-500" style={{ width: `${factor.value}%`, backgroundColor: factor.color || '#EF4444' }} />
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* 4️⃣ DETAILED SECURITY CHECKS TABLE */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3 font-mono text-xs">
              <span className="text-xs text-cyan-400 font-bold uppercase tracking-wider block border-b border-slate-800 pb-2">4️⃣ Detailed Security Checks</span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                {(activeOutputResult.detailed_checks || []).map((item, idx) => (
                  <div key={idx} className="p-3 rounded-xl bg-slate-950 border border-slate-850">
                    <span className="text-[10px] text-slate-500 uppercase">{item.check}</span>
                    <div className={`font-bold mt-1 text-xs ${item.isPass ? 'text-emerald-400' : 'text-red-400'}`}>
                      {item.status}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* 5️⃣ AI EXPLANATION SUMMARY */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3 font-sans text-xs">
              <span className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-2">5️⃣ AI Explanation Summary</span>
              <p className="text-slate-200 font-semibold leading-relaxed">
                The AI classified this target as <span className="text-red-400 font-mono font-bold">{activeOutputResult.verdict}</span> because:
              </p>
              <ul className="space-y-1.5 text-slate-300 font-mono text-xs pl-2">
                {(activeOutputResult.reasons || []).map((reason, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="text-cyan-400 font-bold">•</span>
                    <span>{reason}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* 6️⃣ ATTACK SIMULATION & 7️⃣ MITRE ATT&CK MAPPING */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              
              {/* 6️⃣ Attack Simulation */}
              <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3 font-mono text-xs">
                <span className="text-xs font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-2">6️⃣ Attack Simulation</span>
                <div className="space-y-2">
                  <div className="flex justify-between border-b border-slate-850 pb-1.5">
                    <span className="text-slate-400">Possible Attack:</span>
                    <span className="text-white font-bold">{activeOutputResult.attack_simulation?.possible_attack}</span>
                  </div>
                  <div className="flex justify-between border-b border-slate-850 pb-1.5">
                    <span className="text-slate-400">Data Theft Risk:</span>
                    <span className="text-red-400 font-bold">{activeOutputResult.attack_simulation?.data_theft_risk}</span>
                  </div>
                  <div className="flex justify-between border-b border-slate-850 pb-1.5">
                    <span className="text-slate-400">Fake Login Form:</span>
                    <span className="text-orange-400 font-bold">{activeOutputResult.attack_simulation?.fake_login_page}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Cookie Theft:</span>
                    <span className="text-amber-400 font-bold">{activeOutputResult.attack_simulation?.cookie_theft}</span>
                  </div>
                </div>
              </div>

              {/* 7️⃣ MITRE ATT&CK Mapping */}
              <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3 font-mono text-xs">
                <span className="text-xs font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-2">7️⃣ MITRE ATT&CK Mapping</span>
                <div className="space-y-2 max-h-36 overflow-y-auto pr-1 scrollbar-thin">
                  {(activeOutputResult.mitre_mapping || []).map((m, idx) => (
                    <div key={idx} className="p-2 rounded bg-slate-950 border border-slate-850">
                      <div className="flex justify-between text-cyan-300 font-bold text-[11px]">
                        <span>{m.technique_id} - {m.name}</span>
                        <span className="text-slate-500">{m.tactic}</span>
                      </div>
                      <p className="text-[10px] text-slate-400 font-sans mt-0.5">{m.description}</p>
                    </div>
                  ))}
                </div>
              </div>

            </div>

            {/* 8️⃣ RECOMMENDED ACTIONS */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-3">
              <span className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-2">8️⃣ Recommended Actions</span>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs">
                <button
                  onClick={() => handleExecuteAction("Block Target", activeOutputResult.target, activeOutputResult.id)}
                  className="p-3 rounded-xl bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-400 font-bold text-left transition-colors cursor-pointer"
                >
                  Block Target
                </button>
                <button
                  onClick={() => handleExecuteAction("Report Threat", activeOutputResult.target, activeOutputResult.id)}
                  className="p-3 rounded-xl bg-orange-600/20 hover:bg-orange-600/30 border border-orange-500/40 text-orange-400 font-bold text-left transition-colors cursor-pointer"
                >
                  Report Threat
                </button>
                <button
                  onClick={() => handleExecuteAction("Add to Blacklist", activeOutputResult.target, activeOutputResult.id)}
                  className="p-3 rounded-xl bg-purple-600/20 hover:bg-purple-600/30 border border-purple-500/40 text-purple-400 font-bold text-left transition-colors cursor-pointer"
                >
                  Add Blacklist
                </button>
                <button
                  onClick={() => handleExecuteAction("Run Full System Scan", activeOutputResult.target, activeOutputResult.id)}
                  className="p-3 rounded-xl bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-blue-400 font-bold text-left transition-colors cursor-pointer"
                >
                  Run Full Scan
                </button>
              </div>
            </div>

            {/* 9️⃣ RELATED THREATS & 🔟 THREAT INTEL */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
              
              {/* Related Threats */}
              <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-2">
                <span className="text-xs font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-2">9️⃣ Related Threats</span>
                <div className="space-y-1.5">
                  {(activeOutputResult.related_threats || []).map((t, idx) => (
                    <div key={idx} className="p-2 rounded bg-slate-950 text-slate-300 truncate">
                      • {t}
                    </div>
                  ))}
                </div>
              </div>

              {/* Threat Intel Lookup */}
              <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-2">
                <span className="text-xs font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-850 pb-2">🌍 Threat Intel Lookup</span>
                <div className="space-y-2 text-[11px]">
                  <div className="flex justify-between">
                    <span className="text-slate-400">VirusTotal:</span>
                    <span className="font-bold">{activeOutputResult.threat_intel?.virustotal}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">OpenPhish:</span>
                    <span className="font-bold">{activeOutputResult.threat_intel?.openphish}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">AbuseIPDB:</span>
                    <span className="font-bold">{activeOutputResult.threat_intel?.abuseipdb}</span>
                  </div>
                </div>
              </div>

            </div>

            {/* 1️⃣1️⃣ EXPORT & 1️⃣2️⃣ AUDIT TIMELINE */}
            <div className="bg-slate-900/90 p-5 rounded-2xl border border-slate-800 space-y-4">
              <div className="flex justify-between items-center border-b border-slate-800 pb-3">
                <span className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center gap-2">
                  <Download className="w-4 h-4" /> 1️⃣1️⃣ Export Reports & Audit Timeline
                </span>
                <div className="flex items-center gap-2">
                  <button onClick={handleDownloadReportPDF} className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-mono text-xs font-bold cursor-pointer">
                    PDF
                  </button>
                  <button onClick={handleDownloadReportJSON} className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-mono text-xs font-bold cursor-pointer">
                    JSON
                  </button>
                  <button onClick={handleDownloadReportCSV} className="px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-mono text-xs font-bold cursor-pointer">
                    CSV
                  </button>
                </div>
              </div>

              {/* Step Audit Timeline */}
              <div className="pl-4 border-l-2 border-cyan-500/40 space-y-3 font-mono text-xs">
                {(activeOutputResult.timeline || []).map((t, idx) => (
                  <div key={idx} className="relative pl-3">
                    <span className="absolute -left-[21px] top-1 w-2 h-2 rounded-full bg-cyan-400 ring-4 ring-slate-900" />
                    <div className="flex justify-between text-slate-200 font-bold">
                      <span>{t.step}</span>
                      <span className="text-[10px] text-emerald-400">{t.status}</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

          </div>
        </div>
      )}

    </div>
  );
}
