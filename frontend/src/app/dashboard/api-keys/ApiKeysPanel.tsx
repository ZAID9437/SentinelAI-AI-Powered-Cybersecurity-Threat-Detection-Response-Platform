import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, ResponsiveContainer,
  PieChart, Pie, Cell, BarChart, Bar
} from "recharts";
import {
  Key, Shield, Plus, RefreshCw, Copy, Trash2, Eye, EyeOff, X, Check,
  AlertOctagon, Info, FileText, CheckCircle, Search, Filter, ShieldAlert,
  ArrowUpRight, Clock, Globe, Calendar, Terminal
} from "lucide-react";

export default function ApiKeysPanel() {
  const { token } = useAuth();
  
  // Loading & Saving States
  const [loading, setLoading] = useState(true);
  const [processing, setProcessing] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Modal forms
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [showSecretModal, setShowSecretModal] = useState(false);
  const [generatedSecret, setGeneratedSecret] = useState<string | null>(null);

  // Dynamic Key state
  const [newKey, setNewKey] = useState({
    name: "",
    expiration: "",
    allowed_ip: "",
    rate_limit: 60,
    jwt_required: false,
    https_only: true,
    origin_restriction: "",
    permissions: {
      read: true,
      write: false,
      update: false,
      delete: false,
      admin: false,
      ai_engine: true,
      reports: true,
      threat_detection: true
    }
  });

  // Query stats
  const [keys, setKeys] = useState<any[]>([]);
  const [logs, setLogs] = useState<any[]>([]);
  const [usage, setUsage] = useState<any[]>([]);
  const [history, setHistory] = useState<any[]>([]);
  const [summary, setSummary] = useState({
    total: 0,
    active: 0,
    expired: 0,
    revoked: 0,
    requestsToday: 0,
    failedRequests: 0
  });

  // Selected key detail panel
  const [selectedKey, setSelectedKey] = useState<any | null>(null);

  // Search & Filters
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  useEffect(() => {
    if (token) {
      loadApiKeyData();
    }
  }, [token]);

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const loadApiKeyData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/api-keys`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const data = await res.json();
        if (data.api_keys) setKeys(data.api_keys);
        if (data.api_logs) setLogs(data.api_logs);
        if (data.api_usage) setUsage(data.api_usage);
        if (data.history) setHistory(data.history);
        if (data.summary) setSummary(data.summary);
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with credentials gateway.", "error");
    } finally {
      setLoading(false);
    }
  };

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKey.name) return;
    setProcessing(true);
    try {
      const res = await fetch(`${API_BASE}/api/api-keys`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify(newKey)
      });
      if (res.ok) {
        const data = await res.json();
        setGeneratedSecret(data.raw_key);
        setShowGenerateModal(false);
        setShowSecretModal(true);
        triggerToast("Access token generated successfully.", "success");
        loadApiKeyData();
        // Reset form
        setNewKey({
          name: "",
          expiration: "",
          allowed_ip: "",
          rate_limit: 60,
          jwt_required: false,
          https_only: true,
          origin_restriction: "",
          permissions: {
            read: true,
            write: false,
            update: false,
            delete: false,
            admin: false,
            ai_engine: true,
            reports: true,
            threat_detection: true
          }
        });
      } else {
        triggerToast("Failed to generate token.", "error");
      }
    } catch (e) {
      console.error(e);
    } finally {
      setProcessing(false);
    }
  };

  const handleRotateKey = async (id: number) => {
    if (!window.confirm("Are you sure you want to rotate this token credentials? Existing code nodes utilizing this secret will break immediately.")) return;
    setProcessing(true);
    try {
      const res = await fetch(`${API_BASE}/api/api-keys/rotate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ id })
      });
      if (res.ok) {
        const data = await res.json();
        setGeneratedSecret(data.raw_key);
        setShowSecretModal(true);
        triggerToast("Token signature rotated.", "success");
        loadApiKeyData();
      }
    } catch (e) {
      console.error(e);
    } finally {
      setProcessing(false);
    }
  };

  const handleToggleStatus = async (id: number, currentStatus: string) => {
    const nextStatus = currentStatus === "active" ? "disabled" : "active";
    try {
      const res = await fetch(`${API_BASE}/api/api-keys/toggle-status`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ id, status: nextStatus })
      });
      if (res.ok) {
        triggerToast(`Token status updated to ${nextStatus}.`, "success");
        loadApiKeyData();
        if (selectedKey && selectedKey.id === id) {
          setSelectedKey({ ...selectedKey, status: nextStatus });
        }
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleDeleteKey = async (id: number) => {
    if (!window.confirm("Delete this access key permanently?")) return;
    try {
      const res = await fetch(`${API_BASE}/api/api-keys/${id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("API Key removed.", "info");
        setSelectedKey(null);
        loadApiKeyData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleRevokeExpired = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/api-keys/revoke-expired`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Expired credentials keys revoked.", "success");
        loadApiKeyData();
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleCopySecret = (secret: string) => {
    navigator.clipboard.writeText(secret);
    triggerToast("Secret token copied to clipboard.", "success");
  };

  // Recharts Charts Mock Data
  const dailyRequestsData = [
    { name: "00:00", requests: 120 },
    { name: "04:00", requests: 90 },
    { name: "08:00", requests: 450 },
    { name: "12:00", requests: 620 },
    { name: "16:00", requests: 580 },
    { name: "20:00", requests: 280 }
  ];

  const successPieData = [
    { name: "Success Rate", value: 98.3 },
    { name: "Failed Rate", value: 1.7 }
  ];
  const COLORS = ["#06b6d4", "#ef4444"];

  const topEndpointsData = [
    { name: "/api/threats/scan", count: 840 },
    { name: "/api/analytics/alerts", count: 320 },
    { name: "/api/auth/verify", count: 180 },
    { name: "/api/users/profile", count: 80 }
  ];

  const responseTimeData = [
    { name: "Mon", ms: 142 },
    { name: "Tue", ms: 135 },
    { name: "Wed", ms: 155 },
    { name: "Thu", ms: 140 },
    { name: "Fri", ms: 148 },
    { name: "Sat", ms: 120 },
    { name: "Sun", ms: 125 }
  ];

  const filteredKeys = keys.filter(k => {
    const matchesSearch = (k.name || '').toLowerCase().includes(searchTerm.toLowerCase());
    const matchesStatus = statusFilter === "all" ? true : k.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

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
          {toast.type === "error" && <ShieldAlert className="w-5 h-5" />}
          {toast.type === "info" && <Key className="w-5 h-5" />}
          <span className="text-xs font-semibold">{toast.message}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            <Key className="w-6 h-6 text-cyan-400" /> API Keys Management
          </h1>
          <p className="text-xs text-slate-400">Dashboard / Settings / API Keys</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowGenerateModal(true)}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors cursor-pointer flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            Generate API Key
          </button>
          <button
            onClick={loadApiKeyData}
            className="h-9 px-4 rounded-lg border border-slate-850 bg-[#0F172A] hover:bg-slate-900 text-xs font-semibold text-slate-350 transition-colors cursor-pointer"
          >
            Refresh
          </button>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        {[
          { label: "Total API Keys", val: summary.total, color: "text-slate-300" },
          { label: "Active Keys", val: summary.active, color: "text-emerald-400" },
          { label: "Expired Keys", val: summary.expired, color: "text-amber-500" },
          { label: "Revoked Keys", val: summary.revoked, color: "text-red-400" },
          { label: "API Requests Today", val: summary.requestsToday, color: "text-cyan-400" },
          { label: "Failed Requests", val: summary.failedRequests, color: "text-red-400 animate-pulse" }
        ].map((card, idx) => (
          <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-slate-900/50">
            <span className="text-[9px] text-slate-500 uppercase block font-bold leading-tight">{card.label}</span>
            <span className={`text-lg font-black font-mono mt-1 block ${card.color}`}>{card.val}</span>
          </div>
        ))}
      </div>

      {/* 🔷 3) SEARCH + FILTER */}
      <div className="flex flex-col md:flex-row items-center gap-3 p-4 rounded-xl border border-slate-850 bg-slate-900/30">
        <div className="relative flex-1 w-full">
          <Search className="absolute left-3 top-3 w-4 h-4 text-slate-500" />
          <input
            type="text"
            placeholder="Search API Key descriptor name..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full h-10 pl-9 pr-4 rounded-lg bg-slate-950 border border-slate-850 text-xs text-white outline-none focus:border-cyan-400"
          />
        </div>
        <div className="flex items-center gap-2 w-full md:w-auto">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-10 px-3 rounded-lg bg-slate-950 border border-slate-850 text-xs text-slate-350 outline-none w-full md:w-36"
          >
            <option value="all">All Statuses</option>
            <option value="active">Active</option>
            <option value="disabled">Disabled</option>
            <option value="expired">Expired</option>
          </select>
          <button
            onClick={() => { setSearchTerm(""); setStatusFilter("all"); }}
            className="h-10 px-4 rounded-lg border border-slate-800 hover:bg-slate-850 text-xs text-slate-400"
          >
            Reset
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Column 1 & 2 */}
        <div className="lg:col-span-2 space-y-6">

          {/* 🔷 4) API KEYS TABLE */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📋 Monitored Credentials Access Nodes</h3>
            
            <div className="overflow-x-auto border border-slate-800 rounded-lg">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
                  <tr>
                    <th className="p-3">Key Descriptor</th>
                    <th className="p-3">API Token Secret</th>
                    <th className="p-3">Scopes</th>
                    <th className="p-3 font-mono">Expiration</th>
                    <th className="p-3">Status</th>
                    <th className="p-3 text-center">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-955/40">
                  {filteredKeys.map(k => (
                    <tr key={k.id} className="hover:bg-slate-850/10 cursor-pointer" onClick={() => setSelectedKey(k)}>
                      <td className="p-3">
                        <div className="font-bold text-slate-250">{k.name}</div>
                        <div className="text-[9px] text-slate-500 font-mono">by {k.created_by}</div>
                      </td>
                      <td className="p-3 font-mono text-cyan-400 font-semibold">{k.api_key}</td>
                      <td className="p-3 font-mono text-[9px] max-w-[120px] truncate">
                        READ, WRITE, SCAN
                      </td>
                      <td className="p-3 font-mono text-[10px]">
                        {k.expiration ? new Date(k.expiration).toLocaleDateString() : "Never"}
                      </td>
                      <td className="p-3 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                          k.status === 'active' ? 'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20' : 'bg-red-500/10 text-red-400 border border-red-500/20'
                        }`}>
                          {k.status?.toUpperCase()}
                        </span>
                      </td>
                      <td className="p-3 text-center flex justify-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                        <button
                          onClick={() => handleRotateKey(k.id)}
                          className="px-1.5 py-0.5 rounded bg-blue-600/10 border border-blue-500/20 text-blue-400 text-[9px] hover:bg-blue-600/20 transition-all font-bold cursor-pointer"
                        >
                          Rotate
                        </button>
                        <button
                          onClick={() => handleToggleStatus(k.id, k.status)}
                          className="px-1.5 py-0.5 rounded bg-slate-800 border border-slate-750 text-slate-300 text-[9px] hover:bg-slate-750 transition-all font-bold cursor-pointer"
                        >
                          {k.status === 'active' ? "Disable" : "Enable"}
                        </button>
                        <button
                          onClick={() => handleDeleteKey(k.id)}
                          className="p-1 rounded text-red-400 hover:bg-red-500/10 transition-all"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                  {filteredKeys.length === 0 && (
                    <tr>
                      <td colSpan={6} className="p-4 text-center text-slate-650 font-mono">No API keys match criteria.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 8) SECURITY LIMITS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" /> Gateway Access Limits Configuration
            </h3>
            
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">IP Whitelisting Range (CIDR format)</label>
                <input
                  type="text"
                  placeholder="e.g. 192.168.1.0/24"
                  value={newKey.allowed_ip}
                  onChange={(e) => setNewKey({ ...newKey, allowed_ip: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Requests rate limit (per minute)</label>
                <input
                  type="number"
                  value={newKey.rate_limit}
                  onChange={(e) => setNewKey({ ...newKey, rate_limit: parseInt(e.target.value) || 60 })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-500 uppercase">Allowed API Origin headers</label>
                <input
                  type="text"
                  placeholder="e.g. console.sentinelai.org"
                  value={newKey.origin_restriction}
                  onChange={(e) => setNewKey({ ...newKey, origin_restriction: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400 font-mono"
                />
              </div>
              <div className="flex flex-col justify-center space-y-2.5 pt-3">
                <label className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={newKey.jwt_required}
                    onChange={(e) => setNewKey({ ...newKey, jwt_required: e.target.checked })}
                    className="rounded bg-slate-950 border-slate-800 text-blue-500 h-4 w-4"
                  />
                  <span className="text-xs text-slate-300 font-medium">Require validation checks</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={newKey.https_only}
                    onChange={(e) => setNewKey({ ...newKey, https_only: e.target.checked })}
                    className="rounded bg-slate-950 border-slate-800 text-blue-500 h-4 w-4"
                  />
                  <span className="text-xs text-slate-300 font-medium">Enforce strict HTTPS only routing</span>
                </label>
              </div>
            </div>
          </div>

          {/* 🔷 9) API ACTIVITY LOGS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" /> Gateway Request Activity Logs
            </h3>
            
            <div className="overflow-x-auto border border-slate-800 rounded-lg max-h-96">
              <table className="w-full text-left text-xs text-slate-400">
                <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold sticky top-0">
                  <tr>
                    <th className="p-3">API</th>
                    <th className="p-3">Endpoint / Method</th>
                    <th className="p-3">Client IP</th>
                    <th className="p-3">Time</th>
                    <th className="p-3">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 bg-slate-950/20">
                  {logs.map(log => (
                    <tr key={log.id} className="hover:bg-slate-850/20">
                      <td className="p-3 font-bold text-slate-350">#ID-{log.api_key_id || 'Global'}</td>
                      <td className="p-3">
                        <div className="font-mono text-white text-[11px] font-bold">{log.endpoint}</div>
                        <div className="text-[9px] text-cyan-400 font-mono font-bold mt-0.5">{log.method}</div>
                      </td>
                      <td className="p-3 font-mono text-[10px] text-slate-300">{log.client_ip}</td>
                      <td className="p-3 font-mono text-[10px] text-slate-500">{new Date(log.created_at).toLocaleTimeString()}</td>
                      <td className="p-3 font-mono">
                        <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                          log.response_code >= 400 ? 'bg-red-500/10 text-red-400 border border-red-500/20' : 'bg-emerald-500/10 text-emerald-450 border border-emerald-500/20'
                        }`}>
                          {log.response_code} {log.status?.toUpperCase()}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {logs.length === 0 && (
                    <tr>
                      <td colSpan={5} className="p-4 text-center text-slate-650 font-mono">No API gateway transactions logged.</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

        </div>

        {/* Column 3 */}
        <div className="space-y-6">

          {/* 🔷 5) KEY DETAILS PANEL */}
          {selectedKey ? (
            <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4 animate-fade-in relative">
              <button
                onClick={() => setSelectedKey(null)}
                className="absolute top-4 right-4 text-slate-500 hover:text-slate-200"
              >
                <X className="w-4 h-4" />
              </button>
              <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider">🔑 Key Parameters Node Details</h3>
              
              <div className="space-y-3.5 text-xs">
                <div className="p-3 rounded bg-slate-900 border border-slate-850 space-y-1">
                  <span className="text-[9px] text-slate-500 uppercase block font-bold">Descriptor Name</span>
                  <span className="text-white font-bold">{selectedKey.name}</span>
                </div>
                <div className="p-3 rounded bg-slate-900 border border-slate-850 space-y-1">
                  <span className="text-[9px] text-slate-500 uppercase block font-bold">Encrypted Token Secret</span>
                  <span className="text-cyan-400 font-mono font-bold">{selectedKey.api_key}</span>
                </div>
                <div className="p-3 rounded bg-slate-900 border border-slate-850 space-y-1">
                  <span className="text-[9px] text-slate-500 uppercase block font-bold">Allowed IP (CIDR Range)</span>
                  <span className="text-white font-mono">{selectedKey.allowed_ip || "0.0.0.0 (Global)"}</span>
                </div>
                <div className="p-3 rounded bg-slate-900 border border-slate-850 space-y-1">
                  <span className="text-[9px] text-slate-500 uppercase block font-bold">Rate Limits Threshold</span>
                  <span className="text-white font-mono">{selectedKey.rate_limit} req/min</span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-[10px]">
                  <div className="p-2.5 rounded bg-slate-900/60 border border-slate-850">
                    <span className="text-slate-500 block">HTTPS Only</span>
                    <span className="font-extrabold text-emerald-450">{selectedKey.https_only ? "ENABLED" : "DISABLED"}</span>
                  </div>
                  <div className="p-2.5 rounded bg-slate-900/60 border border-slate-850">
                    <span className="text-slate-500 block">JWT Required</span>
                    <span className="font-extrabold text-emerald-450">{selectedKey.jwt_required ? "ENABLED" : "DISABLED"}</span>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/10 border-dashed text-center py-10 text-slate-550 font-mono text-xs">
              <Key className="w-8 h-8 mx-auto text-slate-650 mb-3 animate-pulse" />
              Click any API key in the table to display access parameters details.
            </div>
          )}

          {/* 🔷 7) API KEY USAGE ANALYTICS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">📊 Usage & Performance</h3>
            
            <div className="space-y-4">
              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Daily Requests volume</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={dailyRequestsData}>
                      <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Line type="monotone" dataKey="requests" stroke="#3b82f6" strokeWidth={2} dot={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Top API Endpoints Calls</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={topEndpointsData}>
                      <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={7} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Bar dataKey="count" fill="#06b6d4" radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-[9px] font-bold text-slate-500 uppercase text-center">Average Latency Response Time (ms)</p>
                <div className="h-28">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={responseTimeData}>
                      <CartesianGrid stroke="#1e293b" />
                      <XAxis dataKey="name" stroke="#64748b" fontSize={9} />
                      <YAxis stroke="#64748b" fontSize={9} />
                      <Line type="monotone" dataKey="ms" stroke="#10b981" strokeWidth={1.5} dot={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          </div>

          {/* 🔷 10) QUICK ACTIONS */}
          <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-3">
            <h3 className="text-sm font-bold text-slate-200 uppercase tracking-wider">⚡ Operations</h3>
            <div className="grid grid-cols-1 gap-2">
              <button
                onClick={() => setShowGenerateModal(true)}
                className="w-full h-8 rounded bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white cursor-pointer"
              >
                Generate API Key Node
              </button>
              <button
                onClick={handleRevokeExpired}
                className="w-full h-8 rounded border border-slate-850 hover:bg-slate-850 text-xs font-semibold text-red-400 cursor-pointer"
              >
                Revoke Expired Keys
              </button>
            </div>
          </div>

        </div>

      </div>

      {/* 🔷 11) CONFIGURATION HISTORY */}
      <div className="p-6 rounded-xl border border-slate-800 bg-[#1E293B]/20 glass-panel space-y-4">
        <h3 className="text-sm font-bold text-slate-200 flex items-center gap-2 uppercase tracking-wider">
          <Clock className="w-4 h-4 text-cyan-400" /> Access Credentials Modifications History
        </h3>

        <div className="overflow-x-auto border border-slate-800 rounded-lg">
          <table className="w-full text-left text-xs text-slate-400">
            <thead className="bg-slate-900 text-[10px] text-slate-500 uppercase font-semibold">
              <tr>
                <th className="p-3">Changed By</th>
                <th className="p-3">Action Description</th>
                <th className="p-3">New Parameter Value</th>
                <th className="p-3">Status</th>
                <th className="p-3">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850 bg-slate-950/20">
              {history.map(item => (
                <tr key={item.id} className="hover:bg-slate-850/20">
                  <td className="p-3 font-bold text-slate-250">{item.changed_by}</td>
                  <td className="p-3 text-slate-400 font-mono text-[10px]">{item.previous_value}</td>
                  <td className="p-3 font-mono text-[10px] text-slate-250">{item.new_value}</td>
                  <td className="p-3">
                    <span className="px-1.5 py-0.5 rounded text-[8px] font-bold font-mono bg-emerald-500/10 text-emerald-450 border border-emerald-500/20">
                      {item.status?.toUpperCase()}
                    </span>
                  </td>
                  <td className="p-3 font-mono text-[10px] text-slate-550">
                    {new Date(item.changed_at).toLocaleString()}
                  </td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr>
                  <td colSpan={5} className="p-4 text-center text-slate-650 font-mono">No credentials changes logged.</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Generate API Key Modal */}
      {showGenerateModal && (
        <div className="fixed inset-0 bg-slate-955/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fade-in">
          <form onSubmit={handleCreateKey} className="bg-[#0F172A] border border-slate-800 rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl relative">
            <button
              type="button"
              onClick={() => setShowGenerateModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <div className="space-y-1">
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">Generate API Access token</h4>
              <p className="text-[10px] text-slate-500">Configure key descriptor rules and permission scopes.</p>
            </div>
            
            <div className="space-y-3.5">
              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-450 uppercase">Key Name / Descriptor</label>
                <input
                  type="text"
                  placeholder="e.g. Scrapers Service Node"
                  value={newKey.name}
                  onChange={(e) => setNewKey({ ...newKey, name: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-white outline-none focus:border-cyan-400"
                  required
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-bold text-slate-455 uppercase">Expiration Limit Date</label>
                <input
                  type="date"
                  value={newKey.expiration}
                  onChange={(e) => setNewKey({ ...newKey, expiration: e.target.value })}
                  className="w-full h-9 px-3 rounded bg-slate-950 border border-slate-800 text-xs text-slate-350 outline-none"
                />
              </div>

              {/* 🔷 6) API PERMISSIONS matrix */}
              <div className="space-y-2 bg-slate-900/60 p-3 rounded-lg border border-slate-850">
                <p className="text-[9px] font-bold text-slate-450 uppercase block border-b border-slate-800 pb-1.5 mb-1.5">Permission Scopes Checklist</p>
                <div className="grid grid-cols-2 gap-x-4 gap-y-2">
                  {Object.keys(newKey.permissions).map(permission => (
                    <label key={permission} className="flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={(newKey.permissions as any)[permission]}
                        onChange={(e) => setNewKey({
                          ...newKey,
                          permissions: {
                            ...newKey.permissions,
                            [permission]: e.target.checked
                          }
                        })}
                        className="rounded bg-slate-950 border-slate-800 text-blue-500 h-3.5 w-3.5"
                      />
                      <span className="text-[10px] text-slate-300 font-bold uppercase font-mono">{permission.replace("_", " ")}</span>
                    </label>
                  ))}
                </div>
              </div>
            </div>

            <div className="flex gap-2 justify-end">
              <button
                type="button"
                onClick={() => setShowGenerateModal(false)}
                className="h-8 px-4 rounded border border-slate-800 hover:bg-slate-850 text-xs font-semibold text-slate-350 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={processing}
                className="h-8 px-5 rounded bg-blue-650 hover:bg-blue-650 text-xs font-bold text-white cursor-pointer"
              >
                {processing ? <RefreshCw className="w-3 animate-spin" /> : "Deploy Token"}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Secret Display Modal (Visible ONCE) */}
      {showSecretModal && generatedSecret && (
        <div className="fixed inset-0 bg-slate-955/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fade-in">
          <div className="bg-[#0F172A] border border-slate-800 rounded-2xl max-w-sm w-full p-6 space-y-4 shadow-2xl relative text-center">
            <AlertOctagon className="w-12 h-12 text-amber-500 mx-auto animate-bounce" />
            <div className="space-y-1">
              <h4 className="text-sm font-bold text-white uppercase tracking-wider">Secret API Key Generated</h4>
              <p className="text-[11px] text-red-400">WARNING: Copy this token immediately. For security purposes, you will not be able to retrieve it again once this modal closes.</p>
            </div>
            
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-850 flex items-center justify-between font-mono text-xs text-cyan-400 select-all font-semibold">
              <span className="break-all text-left pr-2">{generatedSecret}</span>
              <button
                onClick={() => handleCopySecret(generatedSecret)}
                className="p-1 rounded hover:bg-slate-900 text-slate-400 hover:text-white"
                title="Copy Secret"
              >
                <Copy className="w-4 h-4" />
              </button>
            </div>

            <button
              onClick={() => { setShowSecretModal(false); setGeneratedSecret(null); }}
              className="w-full h-9 rounded bg-blue-650 hover:bg-blue-650 text-xs font-bold text-white cursor-pointer"
            >
              I have saved the Secret key
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
