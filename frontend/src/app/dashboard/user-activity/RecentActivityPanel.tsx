import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, FileText, Printer, Clock, Eye, AlertTriangle, 
  Shield, CheckCircle, X, LogIn, Database, AlertOctagon, Info, ArrowUpRight,
  Globe, Mail, HardDrive, Bell, Cpu, Settings
} from "lucide-react";
import {
  LineChart, Line, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip
} from "recharts";

const CHART_COLORS = ["#06B6D4", "#3B82F6", "#8B5CF6", "#10B981"];

export default function RecentActivityPanel() {
  const { token } = useAuth();
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" } | null>(null);

  // Search & Filter State
  const [searchQuery, setSearchQuery] = useState("");
  const [filterType, setFilterType] = useState("All");
  const [filterSeverity, setFilterSeverity] = useState("All");
  const [filterDate, setFilterDate] = useState("All");
  const [filterStatus, setFilterStatus] = useState("All");

  // Selection Detail Modal
  const [selectedActivity, setSelectedActivity] = useState<any | null>(null);

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  const loadData = async () => {
    try {
      setLoading(true);
      const res = await fetch(`${API_BASE}/api/dashboard/activity`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        setData(await res.json());
      }
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  const showToast = (message: string, type: "success" | "error") => {
    setToast({ message, type });
    setTimeout(() => setToast(null), 3500);
  };

  const handleResetFilters = () => {
    setSearchQuery("");
    setFilterType("All");
    setFilterSeverity("All");
    setFilterDate("All");
    setFilterStatus("All");
    showToast("Filters reset successfully.", "success");
  };

  const handleExport = (format: string) => {
    showToast(`Assembling activity records. Exporting as ${format}...`, "success");
    setTimeout(() => {
      const element = document.createElement("a");
      const file = new Blob([JSON.stringify(data?.activities || [], null, 2)], { type: "text/plain" });
      element.href = URL.createObjectURL(file);
      element.download = `RecentActivity_Logs_${new Date().toISOString().slice(0, 10)}.${format.toLowerCase()}`;
      document.body.appendChild(element);
      element.click();
      document.body.removeChild(element);
    }, 1500);
  };

  if (loading || !data) {
    return (
      <div className="flex items-center justify-center py-20">
        <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
      </div>
    );
  }

  const { stats, activities, securityEvents, loginHistory, aiEvents, analytics } = data;

  // Filter Logic
  const filteredActivities = activities.filter((act: any) => {
    const matchesSearch = 
      act.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      act.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
      act.module.toLowerCase().includes(searchQuery.toLowerCase());

    const matchesType = filterType === "All" || act.module === filterType;
    const matchesSeverity = filterSeverity === "All" || act.severity === filterSeverity;
    const matchesStatus = filterStatus === "All" || act.status === filterStatus;

    let matchesDate = true;
    if (filterDate !== "All") {
      const actDate = new Date(act.timestamp);
      const today = new Date();
      today.setHours(0,0,0,0);
      if (filterDate === "Today") {
        matchesDate = actDate >= today;
      } else if (filterDate === "Yesterday") {
        const yesterday = new Date(today);
        yesterday.setDate(yesterday.getDate() - 1);
        matchesDate = actDate >= yesterday && actDate < today;
      }
    }

    return matchesSearch && matchesType && matchesSeverity && matchesStatus && matchesDate;
  });

  return (
    <div className="space-y-6 animate-fade-in relative">
      {/* Toast alert */}
      {toast && (
        <div className={`fixed top-5 right-5 z-50 p-4 rounded-xl border font-mono text-xs flex items-center gap-2 ${
          toast.type === "success" 
            ? "border-emerald-500/30 bg-emerald-950/80 text-emerald-300"
            : "border-red-500/30 bg-red-950/80 text-red-300"
        }`}>
          <CheckCircle className="w-4 h-4 text-emerald-400" />
          <span>{toast.message}</span>
        </div>
      )}

      {/* 1. Page Header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 bg-[#0F172A]/80 border border-slate-800 p-6 rounded-2xl glass-panel font-mono text-xs">
        <div>
          <div className="text-[10px] uppercase font-mono text-cyan-500 tracking-wider">Dashboard / Recent Activity</div>
          <h1 className="text-2xl font-bold text-slate-100 mt-1 font-sans">Recent Activity</h1>
          <p className="text-xs text-slate-400 mt-1">Personal security action logs and behavior analysis history.</p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={loadData}
            className="h-9 px-4 rounded-lg bg-blue-600 hover:bg-blue-700 text-white font-semibold text-xs transition-colors flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Logs
          </button>
          <button
            onClick={() => handleExport("CSV")}
            className="h-9 px-3 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] text-slate-400 hover:text-white transition-colors flex items-center gap-2 text-xs font-semibold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> Export Activity
          </button>
        </div>
      </div>

      {/* 2. Summary Cards Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Total Activities</div>
          <div className="text-2xl font-bold text-slate-100 font-mono">{stats.totalActivities}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Today's Events</div>
          <div className="text-2xl font-bold text-cyan-400 font-mono">{stats.todayActivities}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Security Events</div>
          <div className="text-2xl font-bold text-purple-400 font-mono">{stats.securityEvents}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Threat Events</div>
          <div className="text-2xl font-bold text-red-400 font-mono">{stats.threatEvents}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Login Events</div>
          <div className="text-2xl font-bold text-yellow-400 font-mono">{stats.loginEvents}</div>
        </div>
        <div className="p-4 rounded-xl border border-slate-800 bg-[#1E293B]/40 glass-panel">
          <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wide mb-1">Resolved Events</div>
          <div className="text-2xl font-bold text-emerald-400 font-mono">{stats.resolvedEvents}</div>
        </div>
      </div>

      {/* 3. Search & Filter Panel */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-grow">
            <Search className="absolute left-3 top-3.5 w-4 h-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search by activity description, threat details or module..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-11 pl-10 pr-4 rounded-lg bg-slate-900 border border-slate-800 text-slate-100 placeholder-slate-500 text-xs focus:outline-none focus:border-cyan-500 transition-colors"
            />
          </div>
          <button
            onClick={handleResetFilters}
            className="h-11 px-4 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white text-xs font-semibold font-mono transition-colors cursor-pointer"
          >
            Reset Filters
          </button>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[10px] font-mono">
          <div>
            <label className="block text-slate-500 mb-1.5">Activity Type</label>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="w-full h-9 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 focus:outline-none focus:border-cyan-500 px-2"
            >
              <option value="All">All Modules</option>
              <option value="Scanner">Scanners</option>
              <option value="Identity">Identity</option>
              <option value="AI-Engine">AI Engine</option>
              <option value="System">System Management</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-500 mb-1.5">Severity</label>
            <select
              value={filterSeverity}
              onChange={(e) => setFilterSeverity(e.target.value)}
              className="w-full h-9 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 focus:outline-none focus:border-cyan-500 px-2"
            >
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-500 mb-1.5">Date Range</label>
            <select
              value={filterDate}
              onChange={(e) => setFilterDate(e.target.value)}
              className="w-full h-9 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 focus:outline-none focus:border-cyan-500 px-2"
            >
              <option value="All">All Time</option>
              <option value="Today">Today</option>
              <option value="Yesterday">Yesterday</option>
            </select>
          </div>

          <div>
            <label className="block text-slate-500 mb-1.5">Status</label>
            <select
              value={filterStatus}
              onChange={(e) => setFilterStatus(e.target.value)}
              className="w-full h-9 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 focus:outline-none focus:border-cyan-500 px-2"
            >
              <option value="All">All Statuses</option>
              <option value="Success">Success</option>
              <option value="Completed">Completed</option>
              <option value="Blocked">Blocked</option>
              <option value="Updated">Updated</option>
              <option value="Alert">Alert</option>
            </select>
          </div>
        </div>
      </div>

      {/* 4. Activity Timeline */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Timeline scrollbox */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Clock className="w-4 h-4 text-cyan-400" /> Activity Action Timeline</h3>
          <div className="space-y-4 max-h-[600px] overflow-y-auto pr-2">
            {filteredActivities.map((act: any, idx: number) => (
              <div
                key={idx}
                onClick={() => setSelectedActivity(act)}
                className="flex items-start gap-4 p-3 rounded-lg border border-slate-905 hover:border-slate-800 bg-slate-950/20 cursor-pointer transition-all hover:bg-slate-950/50"
              >
                <div className="flex flex-col items-center mt-1">
                  <div className={`w-3 h-3 rounded-full ${
                    act.severity === 'Critical' ? 'bg-red-500' :
                    act.severity === 'High' ? 'bg-orange-500' :
                    act.severity === 'Medium' ? 'bg-yellow-500' : 'bg-cyan-500'
                  }`} />
                  <div className="w-0.5 h-10 bg-slate-800" />
                </div>
                <div className="flex-grow space-y-1">
                  <div className="flex justify-between items-center text-[10px] font-mono">
                    <span className="text-slate-400">{new Date(act.timestamp).toLocaleTimeString()}</span>
                    <span className={`px-2 py-0.5 rounded text-[8px] font-bold ${
                      act.status === 'Blocked' ? 'bg-red-500/10 text-red-400' : 
                      act.status === 'Alert' ? 'bg-orange-500/10 text-orange-400' :
                      'bg-emerald-500/10 text-emerald-400'
                    }`}>{act.status}</span>
                  </div>
                  <h4 className="text-xs font-bold text-slate-200">{act.name}</h4>
                  <p className="text-[10px] text-slate-500 truncate max-w-xl">{act.description}</p>
                </div>
              </div>
            ))}
            {filteredActivities.length === 0 && (
              <div className="py-20 text-center text-xs text-slate-500 font-mono">
                No activity logs match the selected filter query criteria.
              </div>
            )}
          </div>
        </div>

        {/* 5. Security Checklist Events */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><Shield className="w-4 h-4 text-emerald-400" /> Personal Security checklist</h3>
          <div className="space-y-3 font-mono text-[10px]">
            {securityEvents.slice(0, 6).map((evt: any, idx: number) => (
              <div key={idx} className="p-3 rounded-lg border border-slate-850 bg-slate-900/20 space-y-1.5">
                <div className="flex justify-between items-center">
                  <span className="font-bold text-slate-200">{evt.name}</span>
                  <span className="text-[9px] text-slate-500">{evt.status}</span>
                </div>
                <p className="text-[9px] text-slate-400 leading-relaxed">{evt.description}</p>
              </div>
            ))}
            {securityEvents.length === 0 && (
              <div className="text-center text-xs text-slate-600 py-6">
                No security incident files recorded.
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 6. Login History Table */}
      <div className="p-5 rounded-2xl border border-slate-800 bg-[#0F172A]/40 glass-panel space-y-4">
        <h3 className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-1.5"><LogIn className="w-4 h-4 text-yellow-400" /> Authentication Access History</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-[10px] font-mono">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase text-[9px]">
                <th className="py-2.5">Login Time</th>
                <th>Browser</th>
                <th>OS</th>
                <th>IP Address</th>
                <th>Location</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {loginHistory.map((login: any, idx: number) => (
                <tr key={idx} className="border-b border-slate-900 text-slate-300">
                  <td className="py-2.5 font-bold">{new Date(login.login_time).toLocaleString()}</td>
                  <td>{login.browser || "Chrome"}</td>
                  <td>{login.operating_system || "Windows 11"}</td>
                  <td>{login.ip_address}</td>
                  <td>{login.city || "Ahmedabad"}, {login.country || "India"}</td>
                  <td>
                    <span className={`px-1.5 py-0.5 rounded text-[8px] font-bold ${
                      login.status === 'success' ? 'bg-emerald-500/10 text-emerald-400' : 'bg-red-500/10 text-red-400'
                    }`}>{login.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 7. AI Events Checklist & 8. Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* AI Recommendations */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-1.5"><Cpu className="w-4 h-4 text-rose-400" /> AI Events Telemetry</h3>
          <div className="space-y-3 font-mono text-[9px] max-h-60 overflow-y-auto">
            {aiEvents.map((evt: any, idx: number) => (
              <div key={idx} className="p-2 border-b border-slate-900 space-y-1">
                <div className="font-bold text-slate-300">{evt.name}</div>
                <p className="text-slate-500 text-[8px]">{evt.description}</p>
              </div>
            ))}
            {aiEvents.length === 0 && (
              <div className="text-center text-slate-600 py-10">
                No active neural recommendations generated yet.
              </div>
            )}
          </div>
        </div>

        {/* Charts */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-4">
          <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Telemetry Trend (Last 7 Days)</h3>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={analytics.dailyTrend}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="date" stroke="#64748B" fontSize={10} />
                <YAxis stroke="#64748B" fontSize={10} />
                <ChartTooltip contentStyle={{ backgroundColor: '#0F172A', borderColor: '#1E293B', color: '#fff', fontSize: 10 }} />
                <Line type="monotone" dataKey="activities" stroke="#06B6D4" strokeWidth={2} activeDot={{ r: 6 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* 9. Activity Detail Modal */}
      {selectedActivity && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 font-mono text-xs select-none">
          <div className="w-full max-w-lg rounded-2xl border border-slate-800 bg-[#0F172A] p-6 space-y-4 relative shadow-2xl">
            <button
              onClick={() => setSelectedActivity(null)}
              className="absolute top-4 right-4 text-slate-500 hover:text-white cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-cyan-400 uppercase text-[9px]">
              <Info className="w-4 h-4" /> Activity Details
            </div>
            <h3 className="text-sm font-bold text-slate-100 border-b border-slate-850 pb-2.5">{selectedActivity.name}</h3>
            
            <div className="grid grid-cols-2 gap-4 text-[10px] leading-relaxed">
              <div>
                <span className="text-slate-500 uppercase block">Activity ID</span>
                <span className="text-slate-300">ACT-{selectedActivity.id}</span>
              </div>
              <div>
                <span className="text-slate-500 uppercase block">Module Node</span>
                <span className="text-slate-300">{selectedActivity.module}</span>
              </div>
              <div>
                <span className="text-slate-500 uppercase block">Severity Rating</span>
                <span className={`font-bold ${
                  selectedActivity.severity === 'Critical' ? 'text-red-400' : 'text-slate-350'
                }`}>{selectedActivity.severity}</span>
              </div>
              <div>
                <span className="text-slate-500 uppercase block">Status Flag</span>
                <span className="text-slate-300">{selectedActivity.status}</span>
              </div>
              <div className="col-span-2">
                <span className="text-slate-500 uppercase block">Timestamp</span>
                <span className="text-slate-300">{new Date(selectedActivity.timestamp).toLocaleString()}</span>
              </div>
              <div className="col-span-2">
                <span className="text-slate-500 uppercase block">Description Details</span>
                <span className="text-slate-400 block p-2.5 rounded bg-slate-950 border border-slate-900">{selectedActivity.description}</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* 11. Quick Actions */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/30 glass-panel space-y-3">
        <h3 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Quick Actions Shortcuts</h3>
        <div className="flex flex-wrap gap-2.5 text-[10px] font-mono">
          <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "url-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer">URL Scanner</button>
          <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "email-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer">Email Scanner</button>
          <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "file-scanner" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer">File Scanner</button>
          <button onClick={() => window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "user-scan-reports" }))} className="h-8 px-3 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer">My Reports</button>
        </div>
      </div>
    </div>
  );
}
