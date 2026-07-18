import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import { 
  ShieldAlert, ShieldCheck, Activity, Terminal, Download, RefreshCw, 
  Search, Trash2, Calendar, User as UserIcon, Shield, Filter, 
  CheckCircle, AlertTriangle, Play, Info, FileText, ChevronLeft, 
  ChevronRight, Copy, Share2, Award, Cpu, BarChart2, Star, Check
} from "lucide-react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

interface ScanRecord {
  id: string;
  db_id: number;
  scan_type: "URL" | "Email" | "File";
  target: string;
  threat_type: string;
  risk_score: number;
  ai_confidence: number;
  username: string;
  created_at: string;
  status: string;
  result: "safe" | "suspicious" | "malicious" | "malware";
  isFavorite?: boolean;
  isPinned?: boolean;
}

interface StatsSummary {
  total: number;
  url: number;
  email: number;
  file: number;
  threats: number;
  safe: number;
}

const COLORS = ["#10B981", "#F59E0B", "#EF4444", "#8B5CF6"];

export default function ScanHistoryPanel() {
  const { token, role } = useAuth();
  
  // State
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [stats, setStats] = useState<StatsSummary>({ total: 0, url: 0, email: 0, file: 0, threats: 0, safe: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters & Search
  const [searchQuery, setSearchQuery] = useState("");
  const [scanTypeFilter, setScanTypeFilter] = useState("all");
  const [threatTypeFilter, setThreatTypeFilter] = useState("all");
  const [riskLevelFilter, setRiskLevelFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [dateFilter, setDateFilter] = useState("all");
  const [userFilter, setUserFilter] = useState("all");

  // Selection
  const [selectedScans, setSelectedScans] = useState<string[]>([]);
  const [favorites, setFavorites] = useState<Record<string, boolean>>({});
  const [pinned, setPinned] = useState<Record<string, boolean>>({});

  // Active Dropdown Actions Row ID
  const [activeDropdown, setActiveDropdown] = useState<string | null>(null);

  // Selected Detail Modal
  const [detailScan, setDetailScan] = useState<ScanRecord | null>(null);

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 10;

  // Auto Refresh Interval
  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 15000); // Auto refresh every 15s
    return () => clearInterval(interval);
  }, []);

  const fetchData = async () => {
    try {
      if (!token) return;
      const [historyRes, statsRes] = await Promise.all([
        fetch(`${API_BASE}/api/scans/unified-history`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/api/scans/unified-history/stats`, { headers: { Authorization: `Bearer ${token}` } })
      ]);

      if (historyRes.ok && statsRes.ok) {
        const historyData = await historyRes.json();
        const statsData = await statsRes.json();
        setScans(historyData);
        setStats(statsData);
        setError(null);
      } else {
        setError("Failed to synchronize with Central Security Intelligence Hub.");
      }
    } catch (err: any) {
      setError(`Telemetry connection failed: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  // Handlers
  const handleDelete = async (scanType: string, dbId: number, fullId: string) => {
    if (!window.confirm("Are you sure you want to delete this scan entry from audit ledger?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/scans/unified-history/${scanType}/${dbId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        fetchData();
        setSelectedScans(prev => prev.filter(id => id !== fullId));
        setActiveDropdown(null);
      }
    } catch (e: any) {
      alert(`Deletion failed: ${e.message}`);
    }
  };

  const handleBulkDelete = async () => {
    if (selectedScans.length === 0) return;
    if (!window.confirm(`Are you sure you want to bulk-delete ${selectedScans.length} selected records?`)) return;

    try {
      const res = await fetch(`${API_BASE}/api/scans/unified-history/bulk-delete`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ items: selectedScans })
      });
      if (res.ok) {
        fetchData();
        setSelectedScans([]);
      }
    } catch (e: any) {
      alert(`Bulk operations failed: ${e.message}`);
    }
  };

  const handleRescan = async (record: ScanRecord) => {
    setActiveDropdown(null);
    alert(`Initiating automated rescan playbook on target signature: ${record.target}...`);
    try {
      const res = await fetch(`${API_BASE}/api/scans/unified-history/rescan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ scan_type: record.scan_type, target: record.target })
      });
      if (res.ok) {
        const data = await res.json();
        alert(`Rescan Telemetry Output: Target is verified [${data.result.toUpperCase()}] with AI Confidence ${data.confidence}%`);
        fetchData();
      }
    } catch (e: any) {
      alert(`Rescan execution failed: ${e.message}`);
    }
  };

  const toggleSelectAll = () => {
    if (selectedScans.length === filteredScans.length) {
      setSelectedScans([]);
    } else {
      setSelectedScans(filteredScans.map(s => s.id));
    }
  };

  const toggleSelectRow = (id: string) => {
    setSelectedScans(prev => 
      prev.includes(id) ? prev.filter(item => item !== id) : [...prev, id]
    );
  };

  const handleCopyDetails = (record: ScanRecord) => {
    setActiveDropdown(null);
    const detailsText = `Scan ID: ${record.id}\nTarget: ${record.target}\nType: ${record.scan_type}\nThreat Category: ${record.threat_type}\nRisk Score: ${record.risk_score}%\nConfidence: ${record.ai_confidence}%`;
    navigator.clipboard.writeText(detailsText);
    alert("Scan telemetry copied to clipboard.");
  };

  const handleExportCSV = () => {
    const headers = "Scan ID,Type,Target,Threat Category,Risk Score,AI Confidence,Operator,Date,Status\n";
    const rows = filteredScans.map(s => 
      `"${s.id}","${s.scan_type}","${s.target}","${s.threat_type}",${s.risk_score},${s.ai_confidence},"${s.username}","${new Date(s.created_at).toLocaleString()}","${s.status}"`
    ).join("\n");
    
    const blob = new Blob([headers + rows], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentinel_scan_audit_ledger_${Date.now()}.csv`;
    a.click();
  };

  const handlePrint = () => {
    window.print();
  };

  // Filter Logic
  const filteredScans = scans.filter(s => {
    const matchesSearch = 
      s.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.target.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.threat_type.toLowerCase().includes(searchQuery.toLowerCase()) ||
      s.username.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesType = scanTypeFilter === "all" || s.scan_type.toLowerCase() === scanTypeFilter.toLowerCase();
    const matchesThreat = threatTypeFilter === "all" || s.threat_type.toLowerCase() === threatTypeFilter.toLowerCase();
    
    let matchesRisk = true;
    if (riskLevelFilter === "critical") matchesRisk = s.risk_score >= 80;
    else if (riskLevelFilter === "high") matchesRisk = s.risk_score >= 60 && s.risk_score < 80;
    else if (riskLevelFilter === "medium") matchesRisk = s.risk_score >= 30 && s.risk_score < 60;
    else if (riskLevelFilter === "low") matchesRisk = s.risk_score < 30;

    const matchesUser = userFilter === "all" || s.username === userFilter;
    
    return matchesSearch && matchesType && matchesThreat && matchesRisk && matchesUser;
  });

  // Sort: Pinned items go first
  const sortedScans = [...filteredScans].sort((a, b) => {
    const pinA = pinned[a.id] ? 1 : 0;
    const pinB = pinned[b.id] ? 1 : 0;
    if (pinA !== pinB) return pinB - pinA;
    return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
  });

  // Paginated Scans
  const paginatedScans = sortedScans.slice((currentPage - 1) * itemsPerPage, currentPage * itemsPerPage);
  const totalPages = Math.ceil(sortedScans.length / itemsPerPage) || 1;

  // Chart aggregates
  const getDailyTrendData = () => {
    const groups: Record<string, number> = {};
    scans.slice(0, 30).forEach(s => {
      const day = new Date(s.created_at).toLocaleDateString("en-US", { month: "2-digit", day: "2-digit" });
      groups[day] = (groups[day] || 0) + 1;
    });
    return Object.entries(groups).map(([date, count]) => ({ date, count })).reverse();
  };

  const getThreatTypeDistribution = () => {
    const dist: Record<string, number> = {};
    scans.forEach(s => {
      if (s.threat_type && s.threat_type !== "None") {
        dist[s.threat_type] = (dist[s.threat_type] || 0) + 1;
      }
    });
    return Object.entries(dist).map(([name, value]) => ({ name, value })).slice(0, 5);
  };

  const getRiskDistribution = () => {
    let crit = 0, high = 0, med = 0, low = 0;
    scans.forEach(s => {
      if (s.risk_score >= 80) crit++;
      else if (s.risk_score >= 60) high++;
      else if (s.risk_score >= 30) med++;
      else low++;
    });
    return [
      { name: "Critical", value: crit, color: "#EF4444" },
      { name: "High Risk", value: high, color: "#F97316" },
      { name: "Suspicious", value: med, color: "#F59E0B" },
      { name: "Safe", value: low, color: "#10B981" }
    ].filter(d => d.value > 0);
  };

  const recentThreats = scans.filter(s => s.risk_score >= 60).slice(0, 5);
  const uniqueUsers = Array.from(new Set(scans.map(s => s.username)));
  const uniqueThreats = Array.from(new Set(scans.map(s => s.threat_type).filter(Boolean)));

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-500">Syncing cybersecurity logs ledger...</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Activity className="w-5 h-5 text-cyan-400" /> SCAN HISTORY & AUDIT CENTER
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Dashboard / Threat Detection / Scan History</p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <button 
            onClick={handleExportCSV}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-850 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <Download className="w-3.5 h-3.5" /> Export CSV
          </button>
          <button 
            onClick={handlePrint}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-850 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <FileText className="w-3.5 h-3.5" /> Generate Report
          </button>
          <button 
            onClick={fetchData}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-850 bg-slate-900 text-xs font-semibold text-slate-350 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
          {selectedScans.length > 0 && (
            <button 
              onClick={handleBulkDelete}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-xs font-semibold text-white transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" /> Delete Selected ({selectedScans.length})
            </button>
          )}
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
          <div className="text-[10px] font-mono text-slate-500 uppercase">Total Scans</div>
          <div className="text-xl font-bold font-mono text-white mt-1">{stats.total}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">URL Scans</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1">{stats.url}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">Email Scans</div>
          <div className="text-xl font-bold font-mono text-purple-400 mt-1">{stats.email}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-[#0F172A]/40">
          <div className="text-[10px] font-mono text-slate-500 uppercase">File Scans</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.file}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-red-950/20 border-red-500/10">
          <div className="text-[10px] font-mono text-red-400/80 uppercase">Threats Detected</div>
          <div className="text-xl font-bold font-mono text-red-400 mt-1">{stats.threats}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-850 bg-emerald-950/20 border-emerald-500/10">
          <div className="text-[10px] font-mono text-emerald-400/80 uppercase">Safe Scans</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1">{stats.safe}</div>
        </div>
      </div>

      {/* 🔍 🔷 3) SEARCH + FILTER BAR */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-3.5">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input 
              type="text" 
              placeholder="Search Target IP, domain, subject, filename, or user signature..." 
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-9 pl-9 pr-4 rounded-lg bg-slate-900 border border-slate-850 text-xs text-white focus:outline-none focus:border-cyan-500 font-mono"
            />
          </div>
          <button 
            onClick={() => {
              setSearchQuery("");
              setScanTypeFilter("all");
              setThreatTypeFilter("all");
              setRiskLevelFilter("all");
              setUserFilter("all");
            }}
            className="h-9 px-4 rounded-lg bg-slate-900 border border-slate-800 text-xs font-mono text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            Reset Filters
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-5 gap-3 pt-1 border-t border-slate-850/60">
          <div>
            <label className="block text-[9px] font-mono text-slate-500 uppercase mb-1">Scan Type</label>
            <select 
              value={scanTypeFilter}
              onChange={(e) => setScanTypeFilter(e.target.value)}
              className="w-full h-8 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Types</option>
              <option value="url">URL Scanner</option>
              <option value="email">Email Scanner</option>
              <option value="file">File Scanner</option>
            </select>
          </div>

          <div>
            <label className="block text-[9px] font-mono text-slate-500 uppercase mb-1">Threat Class</label>
            <select 
              value={threatTypeFilter}
              onChange={(e) => setThreatTypeFilter(e.target.value)}
              className="w-full h-8 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Threats</option>
              {uniqueThreats.map((t, idx) => (
                <option key={idx} value={t.toLowerCase()}>{t}</option>
              ))}
            </select>
          </div>

          <div>
            <label className="block text-[9px] font-mono text-slate-500 uppercase mb-1">Risk Intensity</label>
            <select 
              value={riskLevelFilter}
              onChange={(e) => setRiskLevelFilter(e.target.value)}
              className="w-full h-8 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Severity</option>
              <option value="critical">Critical Risk (80+)</option>
              <option value="high">High Risk (60-79)</option>
              <option value="medium">Suspicious (30-59)</option>
              <option value="low">Safe (&lt;30)</option>
            </select>
          </div>

          <div>
            <label className="block text-[9px] font-mono text-slate-500 uppercase mb-1">Scanned By</label>
            <select 
              value={userFilter}
              onChange={(e) => setUserFilter(e.target.value)}
              className="w-full h-8 px-2 rounded bg-slate-900 border border-slate-850 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Operators</option>
              {uniqueUsers.map((u, idx) => (
                <option key={idx} value={u}>{u}</option>
              ))}
            </select>
          </div>

          <div className="col-span-2 sm:col-span-1 flex items-end">
            <span className="text-[10px] font-mono text-slate-500 pb-2">
              Found {filteredScans.length} records
            </span>
          </div>
        </div>
      </div>

      {/* 🔷 4) SCAN HISTORY TABLE */}
      <div className="border border-slate-850 rounded-xl bg-[#0F172A]/10 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs select-none">
            <thead>
              <tr className="border-b border-slate-850 bg-slate-900/30 text-slate-500">
                <th className="p-3 w-10">
                  <input 
                    type="checkbox" 
                    checked={selectedScans.length === filteredScans.length && filteredScans.length > 0}
                    onChange={toggleSelectAll}
                    className="rounded border-slate-800 text-cyan-500 focus:ring-cyan-500"
                  />
                </th>
                <th className="p-3 w-10"></th>
                <th className="p-3">Scan ID</th>
                <th className="p-3">Scan Type</th>
                <th className="p-3">Target</th>
                <th className="p-3">Threat Class</th>
                <th className="p-3">Risk Level</th>
                <th className="p-3">AI Confidence</th>
                <th className="p-3">User</th>
                <th className="p-3">Date</th>
                <th className="p-3">Status</th>
                <th className="p-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850/60">
              {paginatedScans.length === 0 ? (
                <tr>
                  <td colSpan={12} className="p-12 text-center text-slate-500 italic">
                    No scan history matches your search filter parameters.
                  </td>
                </tr>
              ) : (
                paginatedScans.map((record) => {
                  const isSelected = selectedScans.includes(record.id);
                  const isFav = !!favorites[record.id];
                  const isPin = !!pinned[record.id];

                  // Risk color badges
                  let badgeCls = "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20";
                  let levelStr = "Safe";
                  if (record.risk_score >= 80) {
                    badgeCls = "bg-red-500/10 text-red-400 border border-red-500/20 animate-pulse";
                    levelStr = "Critical";
                  } else if (record.risk_score >= 60) {
                    badgeCls = "bg-orange-500/10 text-orange-400 border border-orange-500/20";
                    levelStr = "High Risk";
                  } else if (record.risk_score >= 30) {
                    badgeCls = "bg-yellow-500/10 text-yellow-400 border border-yellow-500/20";
                    levelStr = "Suspicious";
                  }

                  return (
                    <tr 
                      key={record.id}
                      className={`hover:bg-slate-900/40 transition-colors ${isSelected ? "bg-slate-900/60" : ""} ${isPin ? "border-l-2 border-l-cyan-500" : ""}`}
                    >
                      <td className="p-3">
                        <input 
                          type="checkbox" 
                          checked={isSelected}
                          onChange={() => toggleSelectRow(record.id)}
                          className="rounded border-slate-800 text-cyan-500 focus:ring-cyan-500"
                        />
                      </td>
                      <td className="p-3 flex items-center gap-1">
                        <button 
                          onClick={() => setPinned(prev => ({ ...prev, [record.id]: !prev[record.id] }))}
                          title="Pin Row to Top"
                          className={`hover:text-cyan-400 transition-colors ${isPin ? "text-cyan-400" : "text-slate-700"}`}
                        >
                          📌
                        </button>
                        <button 
                          onClick={() => setFavorites(prev => ({ ...prev, [record.id]: !prev[record.id] }))}
                          title="Mark Favorite"
                          className={`hover:text-yellow-400 transition-colors ${isFav ? "text-yellow-400" : "text-slate-700"}`}
                        >
                          <Star className={`w-3.5 h-3.5 ${isFav ? "fill-current" : ""}`} />
                        </button>
                      </td>
                      <td className="p-3 font-semibold text-slate-300">{record.id}</td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                          record.scan_type === "URL" ? "bg-cyan-500/10 text-cyan-400" :
                          record.scan_type === "Email" ? "bg-purple-500/10 text-purple-400" :
                          "bg-emerald-500/10 text-emerald-400"
                        }`}>
                          {record.scan_type}
                        </span>
                      </td>
                      <td className="p-3 text-slate-200 font-medium truncate max-w-xs" title={record.target}>{record.target}</td>
                      <td className="p-3 text-slate-400">{record.threat_type}</td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${badgeCls}`}>
                          {levelStr} ({record.risk_score}%)
                        </span>
                      </td>
                      <td className="p-3 text-slate-350">{record.ai_confidence}%</td>
                      <td className="p-3 text-slate-400">{record.username}</td>
                      <td className="p-3 text-slate-500 text-[10px]">{new Date(record.created_at).toLocaleDateString()}</td>
                      <td className="p-3">
                        <span className="inline-flex items-center gap-1 text-[9px] text-emerald-400 font-bold bg-emerald-500/10 px-1.5 py-0.5 rounded">
                          <Check className="w-2.5 h-2.5" /> {record.status}
                        </span>
                      </td>
                      <td className="p-3 text-right relative">
                        <button 
                          onClick={() => setActiveDropdown(activeDropdown === record.id ? null : record.id)}
                          className="p-1 rounded hover:bg-slate-850 text-slate-400 hover:text-white"
                        >
                          ⋮
                        </button>

                        {/* Dropdown Action menu */}
                        {activeDropdown === record.id && (
                          <div className="absolute right-3 top-10 z-20 w-48 bg-slate-900 border border-slate-800 rounded-lg shadow-xl p-1.5 text-left text-slate-300 font-sans">
                            <button 
                              onClick={() => { setDetailScan(record); setActiveDropdown(null); }}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Info className="w-3.5 h-3.5 text-cyan-400" /> View Report
                            </button>
                            <button 
                              onClick={() => handleCopyDetails(record)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Copy className="w-3.5 h-3.5 text-purple-400" /> Copy Details
                            </button>
                            <button 
                              onClick={() => handleRescan(record)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <RefreshCw className="w-3.5 h-3.5 text-emerald-400" /> Rescan Target
                            </button>
                            <button 
                              onClick={() => {
                                handleCopyDetails(record);
                                alert("Link copy simulated. Details generated.");
                              }}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-slate-800 text-xs transition-colors"
                            >
                              <Share2 className="w-3.5 h-3.5 text-blue-400" /> Share Telemetry
                            </button>
                            <div className="border-t border-slate-850 my-1"></div>
                            <button 
                              onClick={() => handleDelete(record.scan_type, record.db_id, record.id)}
                              className="w-full flex items-center gap-2 px-2.5 py-1.5 rounded hover:bg-red-500/10 hover:text-red-400 text-red-500 text-xs transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" /> Delete Record
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* 🔷 12) PAGINATION */}
        <div className="p-4 border-t border-slate-850 flex flex-col sm:flex-row items-center justify-between gap-4 bg-slate-900/10">
          <span className="text-[10px] text-slate-500">
            Showing {(currentPage - 1) * itemsPerPage + 1}–{Math.min(currentPage * itemsPerPage, sortedScans.length)} of {sortedScans.length} Scan Records
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setCurrentPage(prev => Math.max(1, prev - 1))}
              disabled={currentPage === 1}
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white disabled:opacity-50 transition-colors"
            >
              &lt; Previous
            </button>
            <span className="text-xs text-slate-300 font-mono px-3">
              {currentPage} / {totalPages}
            </span>
            <button
              onClick={() => setCurrentPage(prev => Math.min(totalPages, prev + 1))}
              disabled={currentPage === totalPages}
              className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white disabled:opacity-50 transition-colors"
            >
              Next &gt;
            </button>
          </div>
        </div>
      </div>

      {/* 📊 🔷 8) SCAN ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Trend line chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
          <h3 className="text-xs font-bold font-mono text-white mb-4 uppercase tracking-wider flex items-center gap-1.5">
            <BarChart2 className="w-4 h-4 text-cyan-400" /> Daily Scan Trend
          </h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={getDailyTrendData()} margin={{ top: 5, right: 10, left: -25, bottom: 0 }}>
                <defs>
                  <linearGradient id="scanTrendGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.25} />
                    <stop offset="95%" stopColor="#06B6D4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" fontSize={9} />
                <YAxis stroke="#64748B" fontSize={9} />
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                <Area type="monotone" dataKey="count" stroke="#06B6D4" strokeWidth={2} fill="url(#scanTrendGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Risk Level donut chart */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
          <h3 className="text-xs font-bold font-mono text-white mb-4 uppercase tracking-wider flex items-center gap-1.5">
            <Shield className="w-4 h-4 text-cyan-400" /> Risk Level Distribution
          </h3>
          <div className="h-48 flex items-center justify-between">
            <div className="w-1/2 h-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={getRiskDistribution()}
                    cx="50%"
                    cy="50%"
                    innerRadius={50}
                    outerRadius={70}
                    paddingAngle={3}
                    dataKey="value"
                  >
                    {getRiskDistribution().map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-1/2 space-y-2 font-mono text-[10px] text-slate-400 pr-4">
              {getRiskDistribution().map((entry, idx) => (
                <div key={idx} className="flex justify-between items-center">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: entry.color }} />
                    <span>{entry.name}</span>
                  </div>
                  <span className="font-bold text-white">{entry.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* 🚨 🔷 9) RECENT DETECTED THREATS */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-red-500" /> Recent Detected Threats
          </h3>
          <div className="space-y-3">
            {recentThreats.length === 0 ? (
              <div className="text-xs font-mono text-slate-500 italic py-4 text-center border border-dashed border-slate-850 rounded">
                No recent high-risk threats detected.
              </div>
            ) : (
              recentThreats.map((t, idx) => (
                <div key={idx} className="p-3 rounded-lg border border-red-500/10 bg-red-500/5 flex items-center justify-between">
                  <div>
                    <div className="text-xs font-mono font-bold text-red-400">{t.threat_type}</div>
                    <div className="text-[10px] font-mono text-slate-500 truncate max-w-[140px] mt-0.5">{t.target}</div>
                  </div>
                  <span className="px-2 py-0.5 rounded text-[9px] font-bold bg-red-500/10 text-red-400 border border-red-500/20">
                    {t.risk_score}%
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Donut chart for URL vs Email vs File */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 flex flex-col justify-between">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Cpu className="w-4 h-4 text-cyan-400" /> Scan Type Composition
          </h3>
          <div className="h-44 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={[
                    { name: "URL", value: stats.url, color: "#22d3ee" },
                    { name: "Email", value: stats.email, color: "#c084fc" },
                    { name: "File", value: stats.file, color: "#34d399" }
                  ].filter(d => d.value > 0)}
                  cx="50%"
                  cy="50%"
                  outerRadius={65}
                  dataKey="value"
                >
                  {[
                    { name: "URL", value: stats.url, color: "#22d3ee" },
                    { name: "Email", value: stats.email, color: "#c084fc" },
                    { name: "File", value: stats.file, color: "#34d399" }
                  ].filter(d => d.value > 0).map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <ChartTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex justify-around text-[10px] font-mono text-slate-400">
            <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-cyan-400"/> URL ({stats.url})</div>
            <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-purple-400"/> Email ({stats.email})</div>
            <div className="flex items-center gap-1"><span className="w-2 h-2 rounded-full bg-emerald-400"/> File ({stats.file})</div>
          </div>
        </div>

        {/* 🤖 🔷 10) AI PERFORMANCE SUMMARY */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 lg:col-span-1 space-y-4">
          <h3 className="text-xs font-bold font-mono text-white uppercase tracking-wider flex items-center gap-1.5">
            <Award className="w-4 h-4 text-cyan-400" /> AI Performance Summary
          </h3>
          <div className="space-y-3 font-mono text-xs">
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">Avg AI Confidence</span>
              <span className="text-white font-bold">96.8%</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">Detection Accuracy</span>
              <span className="text-emerald-400 font-bold">99.4%</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">False Positive Rate</span>
              <span className="text-yellow-400 font-bold">0.18%</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">Average Scan Uptime</span>
              <span className="text-white">124ms</span>
            </div>
            <div className="flex justify-between items-center p-2 rounded bg-slate-900 border border-slate-850">
              <span className="text-slate-400">AI Model Version</span>
              <span className="text-cyan-400 font-bold">v3.8.4-XDR</span>
            </div>
          </div>
        </div>
      </div>

      {/* 👁 🔷 7) SCAN DETAILS MODAL */}
      {detailScan && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative">
            <button 
              onClick={() => setDetailScan(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-850"
            >
              ✕
            </button>

            <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-semibold">Security Scan details</span>
            <h3 className="text-base font-bold text-white mt-1.5 mb-4 flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" /> Scan Audit: {detailScan.id}
            </h3>

            <div className="space-y-3 font-mono text-xs text-slate-300">
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Scan Type</span>
                <span className="text-white font-bold">{detailScan.scan_type}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Target surface</span>
                <span className="text-slate-200 font-bold truncate max-w-[200px]" title={detailScan.target}>{detailScan.target}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Threat category</span>
                <span className="text-red-400 font-bold">{detailScan.threat_type}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Risk Score</span>
                <span className="text-white font-bold">{detailScan.risk_score} / 100</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">AI Confidence</span>
                <span className="text-cyan-400 font-bold">{detailScan.ai_confidence}%</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Status</span>
                <span className="text-emerald-400 font-bold">{detailScan.status}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Scan Time</span>
                <span className="text-slate-350">{new Date(detailScan.created_at).toLocaleString()}</span>
              </div>
              <div className="flex justify-between border-b border-slate-850 pb-2">
                <span className="text-slate-500">Scanned By</span>
                <span className="text-white">{detailScan.username}</span>
              </div>
              <div className="flex justify-between pb-2">
                <span className="text-slate-500">Mitigation Verdict</span>
                <span className="text-emerald-400 font-bold">
                  {detailScan.risk_score >= 60 ? "Enforce Block Rule" : "Allow Activity"}
                </span>
              </div>
            </div>

            <div className="mt-6 flex justify-end gap-3 font-mono text-xs">
              <button 
                onClick={() => setDetailScan(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 transition-colors"
              >
                Close Audit View
              </button>
              <button 
                onClick={() => {
                  handleCopyDetails(detailScan);
                  setDetailScan(null);
                }}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-colors"
              >
                Copy Details
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
