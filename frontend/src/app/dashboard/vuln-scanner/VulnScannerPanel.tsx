import React, { useState, useEffect, useRef } from "react";
import { 
  ShieldAlert, ShieldCheck, Activity, Terminal, Play, Check, X,
  AlertTriangle, RefreshCw, Download, Server, Cpu, Clock, Key,
  Lock, Eye, HelpCircle, AlertOctagon, HeartPulse, ShieldX
} from "lucide-react";
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from "recharts";

interface Vulnerability {
  id: string;
  name: string;
  severity: "Critical" | "High" | "Medium" | "Low";
  target: string;
  cve: string;
  description: string;
  status: "active" | "mitigating" | "patched";
}

const mockChartData = [
  { date: "07/03", count: 8 },
  { date: "07/04", count: 12 },
  { date: "07/05", count: 6 },
  { date: "07/06", count: 14 },
  { date: "07/07", count: 9 },
  { date: "07/08", count: 5 },
  { date: "07/09", count: 3 }
];

export default function VulnScannerPanel() {
  const [target, setTarget] = useState("192.168.1.42");
  const [scanType, setScanType] = useState("quick");
  const [isScanning, setIsScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [logs, setLogs] = useState<string[]>([]);
  const [hasScanned, setHasScanned] = useState(false);
  const [healthScore, setHealthScore] = useState(74);
  const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
  const [selectedVuln, setSelectedVuln] = useState<Vulnerability | null>(null);

  const consoleEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (consoleEndRef.current) {
      consoleEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs]);

  const simulatedLogMessages = [
    "[INFO] Initializing Sentinel Vulnerability Scanner core...",
    "[INFO] Verifying local agent credentials on target NODE_01...",
    "[INFO] Target IP resolved to 192.168.1.42 (Internal Core Network)...",
    "[PORT] Beginning TCP/UDP port sweep on top 1000 standard services...",
    "[PORT] Port 22 (SSH) -> OPEN (Banner: OpenSSH 8.2p1)",
    "[PORT] Port 80 (HTTP) -> OPEN (Banner: nginx 1.18.0)",
    "[PORT] Port 443 (HTTPS) -> OPEN (TLS v1.2 Enabled)",
    "[PORT] Port 3306 (MySQL) -> OPEN (Banner: MySQL 8.0.25)",
    "[AUDIT] Inspecting version signatures against live CVE directories...",
    "[WARN] OpenSSH version 8.2p1 matches known remote exploit vector.",
    "[CRIT] Detected vulnerability: CVE-2023-38408 in OpenSSH Agent Forwarding.",
    "[AUDIT] Testing SSL/TLS configuration parameters...",
    "[WARN] Found weak TLS ciphers enabled (Sweet32 vulnerability surface).",
    "[AUDIT] Inspecting exposed database listener rules...",
    "[CRIT] Exposed database port 3306 listening globally with default login banner.",
    "[INFO] Analysis completed. Compiling final diagnostic report..."
  ];

  const handleStartScan = () => {
    setIsScanning(true);
    setProgress(0);
    setLogs([]);
    setHasScanned(false);
    setSelectedVuln(null);

    // Initial logs
    setLogs([`[START] Launching security audit on target: ${target}`]);

    let currentLogIndex = 0;
    const logInterval = setInterval(() => {
      if (currentLogIndex < simulatedLogMessages.length) {
        setLogs(prev => [...prev, simulatedLogMessages[currentLogIndex]]);
        currentLogIndex++;
        setProgress(Math.min(95, Math.round((currentLogIndex / simulatedLogMessages.length) * 100)));
      } else {
        clearInterval(logInterval);
        setProgress(100);
        setIsScanning(false);
        setHasScanned(true);
        setHealthScore(62); // Degrade health score due to newly discovered active vulns
        setVulnerabilities([
          {
            id: "vuln-01",
            name: "SSH Agent Remote Code Execution",
            severity: "Critical",
            target: "SSH (Port 22)",
            cve: "CVE-2023-38408",
            description: "A vulnerability in OpenSSH agent forwarding allows a remote attacker to execute arbitrary code via forwarded SSH sockets.",
            status: "active"
          },
          {
            id: "vuln-02",
            name: "Exposed Database Server Port",
            severity: "High",
            target: "MySQL (Port 3306)",
            cve: "CVE-2024-1925",
            description: "Database listener port is configured to listen globally, making it vulnerable to dictionary attacks and unauthorized query executions.",
            status: "active"
          },
          {
            id: "vuln-03",
            name: "Weak TLS Cipher Suites Enabled",
            severity: "Medium",
            target: "HTTPS (Port 443)",
            cve: "CVE-2016-2183",
            description: "The Sweet32 cipher suite vulnerability allows attackers to decrypt cookie tokens from SSL/TLS sessions under specific environments.",
            status: "active"
          }
        ]);
      }
    }, 450);
  };

  const handleMitigate = (vulnId: string) => {
    setVulnerabilities(prev => 
      prev.map(v => v.id === vulnId ? { ...v, status: "mitigating" } : v)
    );

    setTimeout(() => {
      setVulnerabilities(prev => 
        prev.map(v => v.id === vulnId ? { ...v, status: "patched" } : v)
      );

      // Increase health score on patch
      setHealthScore(prev => {
        const matchingVuln = vulnerabilities.find(v => v.id === vulnId);
        let boost = 10;
        if (matchingVuln?.severity === "Critical") boost = 15;
        if (matchingVuln?.severity === "High") boost = 12;
        return Math.min(100, prev + boost);
      });
    }, 2000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-bold font-mono tracking-tight text-white flex items-center gap-2.5">
            <Activity className="w-5 h-5 text-cyan-400" /> VULNERABILITY MONITOR
          </h1>
          <p className="text-xs font-mono text-slate-500 mt-1">Audit network ports, check system components against CVE feeds, and patch vulnerabilities.</p>
        </div>
        <div className="flex items-center gap-3">
          <button 
            onClick={() => alert("Downloading raw JSON audit report...")}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-800 bg-slate-900 text-xs font-semibold text-slate-300 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <Download className="w-3.5 h-3.5" /> Export Report
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl border border-slate-800/80 bg-[#0F172A]/40 relative overflow-hidden">
          <div className="flex justify-between items-center mb-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase">Node Health Index</span>
            <HeartPulse className={`w-4 h-4 ${healthScore > 80 ? "text-emerald-400" : healthScore > 70 ? "text-yellow-400" : "text-red-400"}`} />
          </div>
          <div className="text-2xl font-mono font-bold text-white">{healthScore}%</div>
          <div className="w-full bg-slate-850 h-1.5 rounded-full overflow-hidden mt-3">
            <div 
              className={`h-full transition-all duration-500 ${healthScore > 80 ? "bg-emerald-500" : healthScore > 70 ? "bg-yellow-500" : "bg-red-500"}`}
              style={{ width: `${healthScore}%` }}
            />
          </div>
        </div>

        <div className="p-4 rounded-xl border border-slate-800/80 bg-[#0F172A]/40">
          <div className="flex justify-between items-center mb-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase">Active Scanned Ports</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-white">1,024</div>
          <p className="text-[9px] font-mono text-slate-500 mt-2">Checking internal interface nodes</p>
        </div>

        <div className="p-4 rounded-xl border border-slate-800/80 bg-[#0F172A]/40">
          <div className="flex justify-between items-center mb-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase">Active Threats</span>
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-white">
            {vulnerabilities.filter(v => v.status === "active").length}
          </div>
          <p className="text-[9px] font-mono text-red-500/80 mt-2">Requires administrator mitigation</p>
        </div>

        <div className="p-4 rounded-xl border border-slate-800/80 bg-[#0F172A]/40">
          <div className="flex justify-between items-center mb-1">
            <span className="text-[10px] font-mono text-slate-500 uppercase">Mitigated Threats</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-mono font-bold text-white">
            {vulnerabilities.filter(v => v.status === "patched").length}
          </div>
          <p className="text-[9px] font-mono text-emerald-400 mt-2">Patches successfully deployed</p>
        </div>
      </div>

      {/* Main Content Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        {/* Left Column: Scanner config and Logs */}
        <div className="lg:col-span-1 space-y-6">
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30 space-y-4">
            <h3 className="text-sm font-bold font-mono text-white flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" /> SCAN CONFIGURATION
            </h3>

            <div className="space-y-3">
              <div>
                <label className="block text-[10px] font-mono text-slate-400 uppercase mb-1.5">Target IP / Hostname</label>
                <input 
                  type="text" 
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  disabled={isScanning}
                  className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white focus:border-cyan-500 focus:outline-none transition-colors"
                />
              </div>

              <div>
                <label className="block text-[10px] font-mono text-slate-400 uppercase mb-1.5">Scan Intensity Profile</label>
                <select 
                  value={scanType}
                  onChange={(e) => setScanType(e.target.value)}
                  disabled={isScanning}
                  className="w-full h-9 px-3 rounded-lg bg-slate-900 border border-slate-800 text-xs text-white focus:border-cyan-500 focus:outline-none transition-colors"
                >
                  <option value="quick">Quick Port Scan (Top 100)</option>
                  <option value="deep">Full Port Audit (Top 1000)</option>
                  <option value="compliance">Security & Compliance Profile</option>
                </select>
              </div>

              <button 
                onClick={handleStartScan}
                disabled={isScanning || !target}
                className="w-full h-10 mt-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs transition-colors flex items-center justify-center gap-1.5 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                {isScanning ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" /> SCANNING ({progress}%)
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 fill-current" /> RUN AUDIT SCAN
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Terminal Console */}
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/90 relative">
            <div className="flex justify-between items-center border-b border-slate-850 pb-2 mb-3">
              <span className="text-[10px] font-mono text-cyan-400 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5" /> SENTINEL_LOG_STREAM
              </span>
              <span className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" />
            </div>

            <div className="h-56 overflow-y-auto font-mono text-[10px] leading-relaxed text-slate-300 space-y-2 select-text scrollbar-thin">
              {logs.length === 0 ? (
                <div className="text-slate-600 italic">Console idle. Awaiting scanner initialization command...</div>
              ) : (
                logs.map((log, index) => {
                  let colorClass = "text-slate-400";
                  if (log.includes("[CRIT]")) colorClass = "text-red-400 font-bold";
                  else if (log.includes("[WARN]")) colorClass = "text-yellow-400";
                  else if (log.includes("[PORT]")) colorClass = "text-cyan-400";
                  else if (log.includes("[START]")) colorClass = "text-white font-bold";
                  return (
                    <div key={index} className={colorClass}>{log}</div>
                  );
                })
              )}
              <div ref={consoleEndRef} />
            </div>
          </div>
        </div>

        {/* Right Column: Threats and charts */}
        <div className="lg:col-span-2 space-y-6">
          {/* Chart Panel */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
            <h3 className="text-sm font-bold font-mono text-white mb-4 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" /> HISTORICAL VULNERABILITY TRENDS
            </h3>
            <div className="h-44">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={mockChartData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="vulnGradient" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.2}/>
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#64748b" fontSize={10} tickLine={false} />
                  <YAxis stroke="#64748b" fontSize={10} tickLine={false} />
                  <Tooltip 
                    contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155" }}
                    labelStyle={{ color: "#94a3b8", fontFamily: "monospace", fontSize: "10px" }}
                    itemStyle={{ color: "#ef4444", fontFamily: "monospace", fontSize: "10px" }}
                  />
                  <Area type="monotone" dataKey="count" stroke="#ef4444" strokeWidth={2} fillOpacity={1} fill="url(#vulnGradient)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Results Board */}
          <div className="p-5 rounded-xl border border-slate-800 bg-[#0F172A]/30">
            <h3 className="text-sm font-bold font-mono text-white mb-4 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-cyan-400" /> ACTIVE DISCOVERED VULNERABILITIES
            </h3>

            {!hasScanned && vulnerabilities.length === 0 ? (
              <div className="p-8 text-center rounded-lg border border-dashed border-slate-850 bg-slate-900/10">
                <ShieldCheck className="w-8 h-8 text-slate-600 mx-auto mb-2" />
                <p className="text-xs font-mono text-slate-500">No active scan report loaded.</p>
                <p className="text-[10px] font-mono text-slate-600 mt-1">Configure parameters and hit Run Audit Scan to audit safety status.</p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-500">
                      <th className="py-2.5">Vulnerability Details</th>
                      <th className="py-2.5">Severity</th>
                      <th className="py-2.5">Service Target</th>
                      <th className="py-2.5 text-right">Operational Mitigation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-850/60">
                    {vulnerabilities.map((vuln) => (
                      <tr 
                        key={vuln.id} 
                        className={`hover:bg-slate-900/30 cursor-pointer ${selectedVuln?.id === vuln.id ? "bg-slate-900/40" : ""}`}
                        onClick={() => setSelectedVuln(vuln)}
                      >
                        <td className="py-3 pr-2">
                          <div className="font-bold text-slate-200">{vuln.name}</div>
                          <div className="text-[10px] text-slate-500 mt-0.5">{vuln.cve}</div>
                        </td>
                        <td className="py-3">
                          <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase ${
                            vuln.severity === "Critical" ? "bg-red-500/10 text-red-400 border border-red-500/20" :
                            vuln.severity === "High" ? "bg-orange-500/10 text-orange-400 border border-orange-500/20" :
                            "bg-yellow-500/10 text-yellow-400 border border-yellow-500/20"
                          }`}>
                            {vuln.severity}
                          </span>
                        </td>
                        <td className="py-3 text-slate-400">{vuln.target}</td>
                        <td className="py-3 text-right" onClick={(e) => e.stopPropagation()}>
                          {vuln.status === "patched" ? (
                            <span className="inline-flex items-center gap-1 text-[10px] text-emerald-400 font-bold bg-emerald-500/10 px-2 py-0.5 rounded border border-emerald-500/20">
                              <Check className="w-3 h-3" /> MITIGATED
                            </span>
                          ) : vuln.status === "mitigating" ? (
                            <button disabled className="px-2.5 py-1 rounded bg-slate-800 text-[10px] text-slate-400 font-bold border border-slate-700 flex items-center gap-1.5 ml-auto">
                              <RefreshCw className="w-3 h-3 animate-spin text-cyan-400" /> PATCHING
                            </button>
                          ) : (
                            <button 
                              onClick={() => handleMitigate(vuln.id)}
                              className="px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-[10px] text-white font-bold transition-colors cursor-pointer ml-auto flex items-center gap-1"
                            >
                              <Key className="w-3 h-3" /> MITIGATE
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>

      </div>

      {/* Detail Modal Overlay */}
      {selectedVuln && (
        <div className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative">
            <button 
              onClick={() => setSelectedVuln(null)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-850"
            >
              <X className="w-4 h-4" />
            </button>

            <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-semibold">Vulnerability Signature Details</span>
            <h3 className="text-base font-bold text-white mt-1.5 mb-4 flex items-center gap-2">
              <AlertTriangle className={`w-4 h-4 ${
                selectedVuln.severity === "Critical" ? "text-red-400" :
                selectedVuln.severity === "High" ? "text-orange-400" : "text-yellow-400"
              }`} />
              {selectedVuln.name}
            </h3>

            <div className="space-y-4 font-mono text-xs text-slate-300">
              <div className="grid grid-cols-2 gap-4 bg-slate-900/60 p-3 rounded-lg border border-slate-850">
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase">CVE Registry ID</span>
                  <span className="text-slate-200 font-bold">{selectedVuln.cve}</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[9px] uppercase">Risk Level</span>
                  <span className={`font-bold ${
                    selectedVuln.severity === "Critical" ? "text-red-400" :
                    selectedVuln.severity === "High" ? "text-orange-400" : "text-yellow-400"
                  }`}>{selectedVuln.severity} Severity</span>
                </div>
              </div>

              <div>
                <span className="text-slate-500 block text-[9px] uppercase mb-1">Target Surface</span>
                <span className="text-slate-200 block bg-slate-900/30 p-2.5 rounded border border-slate-850">{selectedVuln.target}</span>
              </div>

              <div>
                <span className="text-slate-500 block text-[9px] uppercase mb-1">Vulnerability Description</span>
                <p className="text-slate-400 leading-relaxed text-[11px] bg-slate-900/30 p-2.5 rounded border border-slate-850">{selectedVuln.description}</p>
              </div>

              <div>
                <span className="text-slate-500 block text-[9px] uppercase mb-1">Actionable Remediation Strategy</span>
                <div className="bg-emerald-950/20 border border-emerald-500/20 p-3 rounded-lg text-emerald-400 text-[11px] leading-relaxed flex items-start gap-2">
                  <Lock className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    <span className="font-bold text-white block mb-0.5">Automated Patching Available</span>
                    Select the Mitigate option in the control board. Sentinel AI will execute an SSH upgrade block and update database rule sets dynamically.
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-6 flex justify-end gap-3 font-mono text-xs">
              <button 
                onClick={() => setSelectedVuln(null)}
                className="px-4 py-2 rounded-lg bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 transition-colors"
              >
                Close Drawer
              </button>
              {selectedVuln.status === "active" && (
                <button 
                  onClick={() => { handleMitigate(selectedVuln.id); setSelectedVuln(null); }}
                  className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white font-bold transition-colors"
                >
                  Apply Remediation Patch
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
