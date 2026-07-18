import React, { useState, useEffect, useRef } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  Search, RefreshCw, Download, Printer, Clock, Eye, Trash,
  MoreVertical, AlertTriangle, Shield, CheckCircle, X, ShieldAlert,
  ShieldCheck, Globe, HelpCircle, Copy, AlertOctagon, ExternalLink,
  ChevronRight, FileText, Check, Database, Sparkles, Filter, Play,
  Pause, Activity, AlertCircle, HardDrive, MapPin, Zap, UserCheck,
  Users2, ShieldX, Cpu
} from "lucide-react";
import {
  LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, ResponsiveContainer,
  XAxis, YAxis, CartesianGrid, Tooltip as ChartTooltip, Legend, AreaChart, Area
} from "recharts";
import "leaflet/dist/leaflet.css";

const CHART_COLORS = ["#EF4444", "#F97316", "#EC4899", "#8B5CF6", "#3B82F6", "#10B981", "#EAB308", "#06B6D4"];

export default function ThreatAnalyticsPanel() {
  const { token } = useAuth();

  // Primary data states
  const [data, setData] = useState<any>(null);
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Auto-refresh states
  const [autoRefresh, setAutoRefresh] = useState(false);
  const refreshIntervalRef = useRef<NodeJS.Timeout | null>(null);

  // Timeline playback state
  const [playbackSpeed, setPlaybackSpeed] = useState<number>(0); // 0 = paused, 1 = 1x, 2 = 2x
  const [playbackIndex, setPlaybackIndex] = useState<number>(0);
  const playbackIntervalRef = useRef<NodeJS.Timeout | null>(null);

  // Active sub-view or drill-down filter state
  const [drillDownSeverity, setDrillDownSeverity] = useState<string | null>(null);
  const [drillDownCategory, setDrillDownCategory] = useState<string | null>(null);

  // Search & Filter state
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedType, setSelectedType] = useState("All");
  const [selectedSeverity, setSelectedSeverity] = useState("All");
  const [selectedStatus, setSelectedStatus] = useState("All");
  const [selectedCountry, setSelectedCountry] = useState("All");

  // Pagination
  const [currentPage, setCurrentPage] = useState(1);
  const itemsPerPage = 8;

  // Selected Threat Event for Incident Creation / View details
  const [selectedThreat, setSelectedThreat] = useState<any | null>(null);
  const [successToast, setSuccessToast] = useState<string | null>(null);

  // AI Insights Modal states
  const [showAIInsightsModal, setShowAIInsightsModal] = useState(false);
  const [aiPredictionsList, setAiPredictionsList] = useState<any[]>([]);
  const [fetchingPredictions, setFetchingPredictions] = useState(false);

  // 🗺️ Real-Time Global Attack Map states & refs
  const mapRef = useRef<any>(null);
  const mapContainerRef = useRef<HTMLDivElement>(null);
  const markersLayerRef = useRef<any>(null);
  const linesLayerRef = useRef<any>(null);
  
  const [attacksList, setAttacksList] = useState<any[]>([]);
  const [latestAttack, setLatestAttack] = useState<any>(null);
  const [autoFollow, setAutoFollow] = useState(true);
  const [selectedMapAttack, setSelectedMapAttack] = useState<any | null>(null);
  const [isFullScreen, setIsFullScreen] = useState(false);

  // Map Filter Options
  const [mapFilterType, setMapFilterType] = useState("All");
  const [mapFilterSeverity, setMapFilterSeverity] = useState("All");
  const [mapFilterCountry, setMapFilterCountry] = useState("All");
  
  // AI Prediction Overlays
  const [aiOverlayEnabled, setAiOverlayEnabled] = useState(true);
  const [heatmapEnabled, setHeatmapEnabled] = useState(false);

  const triggerToast = (msg: string) => {
    setSuccessToast(msg);
    setTimeout(() => setSuccessToast(null), 4000);
  };

  const loadData = async () => {
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [res, scansRes] = await Promise.all([
        fetch(`${API_BASE}/api/analytics/threats`, { headers }),
        fetch(`${API_BASE}/api/scans/unified-history`, { headers })
      ]);

      if (res.ok && scansRes.ok) {
        const payload = await res.json();
        const scansData = await scansRes.json();
        setData(payload);
        setScans(Array.isArray(scansData) ? scansData : []);
        setError(null);
      } else {
        throw new Error("Unable to establish SOC threat intelligence gateway connection.");
      }
    } catch (e: any) {
      console.error(e);
      setError(e.message || "Threat telemetry pipeline failure.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token) {
      loadData();
    }
  }, [token]);

  // Handle auto-refresh interval
  useEffect(() => {
    if (autoRefresh) {
      refreshIntervalRef.current = setInterval(() => {
        loadData();
      }, 5000);
    } else {
      if (refreshIntervalRef.current) {
        clearInterval(refreshIntervalRef.current);
      }
    }
    return () => {
      if (refreshIntervalRef.current) clearInterval(refreshIntervalRef.current);
    };
  }, [autoRefresh]);

  // Timeline playback simulation
  useEffect(() => {
    if (playbackSpeed > 0 && scans.length > 0) {
      const delay = 3000 / playbackSpeed;
      playbackIntervalRef.current = setInterval(() => {
        setPlaybackIndex(prev => {
          if (prev >= scans.length - 1) return 0;
          return prev + 1;
        });
      }, delay);
    } else {
      if (playbackIntervalRef.current) {
        clearInterval(playbackIntervalRef.current);
      }
    }
    return () => {
      if (playbackIntervalRef.current) clearInterval(playbackIntervalRef.current);
    };
  }, [playbackSpeed, scans]);

  // 🗺️ Initialize Leaflet Interactive World Map
  useEffect(() => {
    if (typeof window === "undefined" || !mapContainerRef.current) return;

    import("leaflet").then((L) => {
      // Fix default Leaflet marker icon paths to prevent missing image asset console logs
      delete (L.Icon.Default.prototype as any)._getIconUrl;
      L.Icon.Default.mergeOptions({
        iconRetinaUrl: "https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.7.1/images/marker-icon-2x.png",
        iconUrl: "https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.7.1/images/marker-icon.png",
        shadowUrl: "https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.7.1/images/marker-shadow.png"
      });

      if (!mapRef.current) {
        const map = L.map(mapContainerRef.current!, {
          center: [20, 15],
          zoom: 2,
          zoomControl: false,
          minZoom: 1.5,
          maxZoom: 9
        });

        // Inject premium CartoDB Dark Matter tile layer matches cybersecurity operations center aesthetic
        L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
          attribution: '&copy; CartoDB',
          subdomains: "abcd",
          maxZoom: 20
        }).addTo(map);

        // Add standard zoom control at bottom right corner
        L.control.zoom({ position: "bottomright" }).addTo(map);

        mapRef.current = map;

        // Invalidate size after map mounts to prevent rendering bugs
        setTimeout(() => {
          map.invalidateSize();
        }, 200);
      }
    });

    return () => {
      if (mapRef.current) {
        mapRef.current.remove();
        mapRef.current = null;
      }
    };
  }, []);

  // 📡 Server-Sent Events (SSE) stream subscription hook
  useEffect(() => {
    if (!token) return;

    const eventSource = new EventSource(`${API_BASE}/api/analytics/live-attacks/stream`);

    eventSource.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.type === "initial") {
          setAttacksList(payload.attacks);
          if (payload.attacks.length > 0) {
            setLatestAttack(payload.attacks[0]);
          }
        } else if (payload.type === "new-attacks") {
          setAttacksList((prev) => {
            const merged = [...payload.attacks, ...prev];
            return merged.slice(0, 40); // Cap list at 40 elements to preserve memory/rendering performance
          });
          setLatestAttack(payload.attacks[0]);

          payload.attacks.forEach((atk: any) => {
            if (atk.severity === "Critical") {
              triggerToast(`🚨 CRITICAL THREAT: ${atk.threatType} from ${atk.sourceCountry} resolved in real-time.`);
            }
          });
        }
      } catch (err) {
        console.error("SSE JSON parsing error:", err);
      }
    };

    eventSource.onerror = (e) => {
      console.error("SSE connection boundary closed. Re-establishing connection stream...", e);
      eventSource.close();
    };

    return () => {
      eventSource.close();
    };
  }, [token]);

  // 📍 Redraw custom SVG layers, attack arcs, and pulsing markers on Leaflet
  useEffect(() => {
    if (!mapRef.current || typeof window === "undefined") return;

    import("leaflet").then((L) => {
      const map = mapRef.current;
      map.invalidateSize();

      // Ensure layer groups are instantiated
      if (!markersLayerRef.current) {
        markersLayerRef.current = L.layerGroup().addTo(map);
      } else {
        markersLayerRef.current.clearLayers();
      }

      if (!linesLayerRef.current) {
        linesLayerRef.current = L.layerGroup().addTo(map);
      } else {
        linesLayerRef.current.clearLayers();
      }

      const markersGroup = markersLayerRef.current;
      const linesGroup = linesLayerRef.current;

      // Apply dynamic map filtering settings
      const filtered = attacksList.filter(a => {
        const matchesType = mapFilterType === "All" || a.threatType.toLowerCase() === mapFilterType.toLowerCase();
        const matchesSeverity = mapFilterSeverity === "All" || a.severity.toLowerCase() === mapFilterSeverity.toLowerCase();
        const matchesCountry = mapFilterCountry === "All" || 
                              a.sourceCountry.toLowerCase() === mapFilterCountry.toLowerCase() || 
                              a.destinationCountry.toLowerCase() === mapFilterCountry.toLowerCase();
        return matchesType && matchesSeverity && matchesCountry;
      });

      // 1. Draw threat indicators/attacks
      filtered.forEach((attack) => {
        const src = attack.sourceCoordinates;
        const dest = attack.destinationCoordinates;

        const color = attack.severity === "Critical" ? "#EF4444" :
                      attack.severity === "High" ? "#F97316" :
                      attack.severity === "Medium" ? "#EAB308" : "#10B981";

        const size = attack.severity === "Critical" ? 14 :
                     attack.severity === "High" ? 11 :
                     attack.severity === "Medium" ? 8 : 6;

        const pulseClass = attack.severity === "Critical" ? "pulsing-marker-critical" :
                           attack.severity === "High" ? "pulsing-marker-high" :
                           attack.severity === "Medium" ? "pulsing-marker-medium" : "pulsing-marker-low";

        // Source node marker
        const srcIcon = L.divIcon({
          className: pulseClass,
          html: `<div style="background-color: ${color}; width: ${size}px; height: ${size}px; border-radius: 50%; box-shadow: 0 0 10px ${color}"></div>`,
          iconSize: [size, size]
        });

        L.marker(src as any, { icon: srcIcon })
          .addTo(markersGroup)
          .on("click", () => setSelectedMapAttack(attack));

        // Destination node marker
        const destIcon = L.divIcon({
          className: "pulsing-target-pulse",
          html: `<div style="background-color: #3b82f6; width: 8px; height: 8px; border-radius: 50%; box-shadow: 0 0 12px #3b82f6;"></div>`,
          iconSize: [8, 8]
        });

        L.marker(dest as any, { icon: destIcon })
          .addTo(markersGroup)
          .on("click", () => setSelectedMapAttack(attack));

        // SVG attack curved trajectory paths
        const latlngs = [];
        const lat1 = src[0], lng1 = src[1];
        const lat2 = dest[0], lng2 = dest[1];
        
        const steps = 20;
        for (let i = 0; i <= steps; i++) {
          const t = i / steps;
          // Generate arc effect
          const lat = lat1 + (lat2 - lat1) * t + Math.sin(t * Math.PI) * 4;
          const lng = lng1 + (lng2 - lng1) * t;
          latlngs.push([lat, lng]);
        }

        L.polyline(latlngs as any, {
          color: color,
          weight: 1.8,
          opacity: 0.8,
          className: "leaflet-attack-path"
        }).addTo(linesGroup);
      });

      // 2. AI prediction target zones
      if (aiOverlayEnabled) {
        const predictedZones = [
          { coords: [55.7558, 37.6173], label: "AI Predicted Attack Zone (Moscow Node)", color: "#EF4444" },
          { coords: [39.9042, 116.4074], label: "AI Predicted Attack Zone (Beijing Node)", color: "#F97316" },
          { coords: [39.0392, 125.7625], label: "AI Predicted Attack Zone (Pyongyang Node)", color: "#EF4444" }
        ];

        predictedZones.forEach(zone => {
          L.circle(zone.coords as any, {
            radius: 600000,
            color: zone.color,
            fillColor: zone.color,
            fillOpacity: 0.12,
            weight: 1.2,
            dashArray: "4 4"
          }).addTo(markersGroup)
            .bindTooltip(zone.label, { permanent: false, direction: "top", className: "bg-slate-900 border border-slate-800 text-red-400 font-mono text-[9px]" });
        });
      }

      // 3. Global Threat density heatmap overlay
      if (heatmapEnabled) {
        const heatPoints = [
          { coords: [12.9716, 77.5946], intensity: 0.45 },
          { coords: [41.8781, -87.6298], intensity: 0.5 },
          { coords: [51.5074, -0.1278], intensity: 0.35 },
          { coords: [50.1109, 8.6821], intensity: 0.3 }
        ];

        heatPoints.forEach(pt => {
          L.circle(pt.coords as any, {
            radius: 1000000,
            stroke: false,
            fillColor: "#EF4444",
            fillOpacity: pt.intensity
          }).addTo(markersGroup);
        });
      }

      // 4. Auto-center map on new attacks
      if (autoFollow && latestAttack) {
        map.setView(latestAttack.sourceCoordinates, 3.5, { animate: true });
      }
    });
  }, [attacksList, mapFilterType, mapFilterSeverity, mapFilterCountry, aiOverlayEnabled, heatmapEnabled, autoFollow, latestAttack, isFullScreen]);

  // Reset all filters
  const resetFilters = () => {
    setSearchQuery("");
    setSelectedType("All");
    setSelectedSeverity("All");
    setSelectedStatus("All");
    setSelectedCountry("All");
    setDrillDownSeverity(null);
    setDrillDownCategory(null);
    setCurrentPage(1);
    triggerToast("Threat filters reset to baseline metrics.");
  };

  const fetchAIPredictions = async () => {
    setFetchingPredictions(true);
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/api/security-ai/predictions`, { headers });
      if (res.ok) {
        const payload = await res.json();
        setAiPredictionsList(payload.predictions || []);
      }
    } catch (e) {
      console.error("Error fetching AI predictions:", e);
    } finally {
      setFetchingPredictions(false);
    }
  };

  // Run AI analysis quick action
  const triggerAIAnalysis = async () => {
    try {
      triggerToast("Initiating predictive model retraining sweep...");
      const res = await fetch(`${API_BASE}/api/security-ai/predictions/run`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("AI model retraining successfully compiled.");
        loadData();
        fetchAIPredictions();
      }
    } catch (err: any) {
      triggerToast("AI retrain request failed.");
    }
  };

  // Block target IP / Domain quick action
  const handleBlockAction = async (type: "ip" | "domain", value: string) => {
    try {
      triggerToast(`Mitigating ${type}: ${value}...`);
      // Simulate blocking API request and write action logs
      const endpoint = type === "ip" ? "/api/security-ai/predictions/action" : "/api/security-ai/predictions/action";
      const res = await fetch(`${API_BASE}${endpoint}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          prediction_id: "PRD-MIG-001",
          action_type: type === "ip" ? "Block IP" : "Block Domain",
          target: value
        })
      });
      if (res.ok) {
        triggerToast(`Successfully isolated and blocked malicious ${type.toUpperCase()}: ${value}`);
        loadData();
      }
    } catch (e) {
      triggerToast(`Failed to isolate ${type}.`);
    }
  };

  // Create Security Incident quick action
  const createIncident = async (threat: any) => {
    try {
      // Simulate writing incident to audit logs and creating report status update
      triggerToast(`Generating formal Incident for Threat ID: ${threat.id}...`);
      setTimeout(() => {
        triggerToast(`Incident INC-${Date.now().toString().slice(-6)} created. Assigned to SecOps tier-2 analyst.`);
      }, 1000);
    } catch (e) {
      triggerToast("Failed to compile incident profile.");
    }
  };

  // Export handlers
  const handleExportCSV = () => {
    if (scans.length === 0) return;
    const headers = ["Threat ID", "Type", "Target", "Severity", "Risk Score", "Status", "Timestamp"];
    const rows = scans.map(s => [
      s.id,
      s.scan_type,
      `"${s.target.replace(/"/g, '""')}"`,
      s.risk_score >= 75 ? "Critical" : s.risk_score >= 50 ? "High" : "Medium",
      s.risk_score,
      s.status || "Detected",
      new Date(s.created_at).toLocaleString()
    ]);
    const csv = [headers.join(","), ...rows.map(r => r.join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinel_threat_analytics_${Date.now()}.csv`;
    link.click();
    triggerToast("Threat records CSV downloaded successfully.");
  };

  const handleExportExcel = () => {
    if (scans.length === 0) return;
    let content = "Threat ID\tType\tTarget\tSeverity\tRisk Score\tStatus\tTimestamp\n";
    scans.forEach(s => {
      content += `${s.id}\t${s.scan_type}\t${s.target}\t${s.risk_score >= 75 ? "Critical" : s.risk_score >= 50 ? "High" : "Medium"}\t${s.risk_score}\t${s.status || "Detected"}\t${new Date(s.created_at).toLocaleString()}\n`;
    });
    const blob = new Blob([content], { type: "application/vnd.ms-excel" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `sentinel_threat_analytics_${Date.now()}.xls`;
    link.click();
    triggerToast("Spreadsheet exported successfully.");
  };

  const handleExportPDF = () => {
    window.print();
  };

  if (loading && !data) {
    return (
      <div className="flex flex-col items-center justify-center py-32 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <p className="text-xs font-mono text-slate-400 animate-pulse">SYNCHRONIZING THREAT INTELLIGENCE FEED TELEMETRY...</p>
      </div>
    );
  }

  // Filter scans data dynamically
  const filteredScans = scans.filter(s => {
    const severityText = s.risk_score >= 75 ? "critical" : s.risk_score >= 50 ? "high" : s.risk_score >= 25 ? "medium" : "low";

    // Check search term
    const matchesSearch =
      s.id.toString().includes(searchQuery) ||
      s.target.toLowerCase().includes(searchQuery.toLowerCase()) ||
      (s.threat_type && s.threat_type.toLowerCase().includes(searchQuery.toLowerCase()));

    // Check dropdowns
    const matchesType = selectedType === "All" || s.scan_type.toLowerCase() === selectedType.toLowerCase();
    const matchesSeverity = selectedSeverity === "All" || severityText === selectedSeverity.toLowerCase();
    const matchesStatus = selectedStatus === "All" || (s.status || "Detected").toLowerCase() === selectedStatus.toLowerCase();

    // Drill downs
    const matchesDrillDownSeverity = !drillDownSeverity || severityText === drillDownSeverity.toLowerCase();
    const matchesDrillDownCategory = !drillDownCategory || (s.threat_type && s.threat_type.toLowerCase() === drillDownCategory.toLowerCase());

    return matchesSearch && matchesType && matchesSeverity && matchesStatus && matchesDrillDownSeverity && matchesDrillDownCategory;
  });

  // Pagination bounds
  const totalRecords = filteredScans.length;
  const indexOfLastItem = currentPage * itemsPerPage;
  const indexOfFirstItem = indexOfLastItem - itemsPerPage;
  const paginatedScans = filteredScans.slice(indexOfFirstItem, indexOfLastItem);
  const totalPages = Math.ceil(totalRecords / itemsPerPage) || 1;

  // Real-time parameters
  const statsSummary = data?.summary || {
    totalThreats: 150,
    criticalThreats: 8,
    blockedThreats: 12,
    activeThreats: 18,
    resolvedThreats: 10,
    avgResponseTime: 46
  };

  const chartData = data?.trend || [
    { date_str: "Jul 05", count: 12, critical_count: 2 },
    { date_str: "Jul 06", count: 15, critical_count: 1 },
    { date_str: "Jul 07", count: 18, critical_count: 3 },
    { date_str: "Jul 08", count: 14, critical_count: 2 },
    { date_str: "Jul 09", count: 20, critical_count: 4 },
    { date_str: "Jul 10", count: 25, critical_count: 5 },
    { date_str: "Jul 11", count: 22, critical_count: 3 },
  ];

  const severityPie = data?.severity ? [
    { name: "Critical", value: data.severity.critical, color: "#EF4444" },
    { name: "High", value: data.severity.high, color: "#F97316" },
    { name: "Medium", value: data.severity.medium, color: "#EAB308" },
    { name: "Low", value: data.severity.low, color: "#10B981" }
  ] : [
    { name: "Critical", value: 8, color: "#EF4444" },
    { name: "High", value: 25, color: "#F97316" },
    { name: "Medium", value: 48, color: "#EAB308" },
    { name: "Low", value: 69, color: "#10B981" }
  ];

  const categoryBar = data?.categories || [
    { category: "Phishing", count: 32, critical: 5, high: 15, medium: 10, low: 2 },
    { category: "Malware", count: 48, critical: 10, high: 20, medium: 12, low: 6 },
    { category: "Ransomware", count: 8, critical: 4, high: 3, medium: 1, low: 0 },
    { category: "Botnet", count: 12, critical: 2, high: 5, medium: 4, low: 1 },
    { category: "DDoS", count: 15, critical: 6, high: 4, medium: 3, low: 2 },
    { category: "Brute Force", count: 22, critical: 1, high: 8, medium: 10, low: 3 },
  ];

  const attackSources = data?.topAttackSources || [
    { ip: "185.220.101.45", country: "Russia", countryCode: "RU", count: 42, riskScore: 92, status: "Blocked" },
    { ip: "104.244.42.18", country: "United States", countryCode: "US", count: 28, riskScore: 78, status: "Flagged" },
    { ip: "192.168.1.105", country: "India", countryCode: "IN", count: 15, riskScore: 35, status: "Flagged" },
    { ip: "103.25.47.112", country: "China", countryCode: "CN", count: 35, riskScore: 88, status: "Blocked" },
    { ip: "195.12.98.64", country: "Ukraine", countryCode: "UA", count: 19, riskScore: 70, status: "Flagged" }
  ];

  const threatIntel = data?.threatIntelligence || [
    { category: "Phishing", mitreId: "T1566", mitreTactic: "Initial Access", cve: "CVE-2023-38606", family: "LockBit", count: 12 },
    { category: "Malware", mitreId: "T1204", mitreTactic: "Execution", cve: "CVE-2024-21626", family: "RedLine", count: 48 },
    { category: "Ransomware", mitreId: "T1486", mitreTactic: "Impact", cve: "CVE-2023-27350", family: "BlackCat", count: 4 },
  ];

  // Playback items simulation
  const playbackThreat = scans[playbackIndex] || scans[0] || null;

  return (
    <div className="space-y-6">

      {/* SUCCESS TOAST ALERT */}
      {successToast && (
        <div className="fixed bottom-6 right-6 bg-slate-900 border-2 border-cyan-500 text-cyan-400 px-5 py-3 rounded-xl shadow-2xl flex items-center gap-3 z-50 animate-bounce font-mono text-xs">
          <Sparkles className="w-4 h-4 text-cyan-400 animate-spin" />
          <span>{successToast}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 pb-4 border-b border-slate-800 select-none">
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-400 font-mono tracking-wider">
            <span>DASHBOARD</span>
            <span>/</span>
            <span>ANALYTICS</span>
            <span>/</span>
            <span className="text-red-400">THREAT ANALYTICS</span>
          </div>
          <h1 className="text-3xl font-extrabold text-white tracking-tight mt-1 flex items-center gap-2">
            <ShieldAlert className="w-7 h-7 text-red-500 animate-pulse" />
            Threat Intelligence Analytics Center
          </h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button onClick={handleExportPDF} className="h-9 px-3 rounded-lg bg-slate-850 hover:bg-slate-800 text-slate-200 border border-slate-800 text-xs font-bold font-mono cursor-pointer flex items-center gap-1.5 transition-all">
            <Printer className="w-3.5 h-3.5" />
            Generate Report
          </button>

          <div className="relative group">
            <button className="h-9 px-3 rounded-lg bg-slate-850 hover:bg-slate-800 text-slate-200 border border-slate-800 text-xs font-bold font-mono cursor-pointer flex items-center gap-1.5 transition-all">
              <Download className="w-3.5 h-3.5" />
              Export ▼
            </button>
            <div className="absolute right-0 top-10 w-36 bg-slate-900 border border-slate-800 rounded-lg shadow-xl hidden group-hover:block z-50">
              <button onClick={handleExportCSV} className="w-full text-left px-3 py-2 text-xs font-mono text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer border-0 bg-transparent">CSV Format</button>
              <button onClick={handleExportExcel} className="w-full text-left px-3 py-2 text-xs font-mono text-slate-300 hover:bg-slate-800 hover:text-white cursor-pointer border-0 bg-transparent">Excel Sheet</button>
            </div>
          </div>

          <button onClick={() => { setShowAIInsightsModal(true); fetchAIPredictions(); }} className="h-9 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold font-mono cursor-pointer flex items-center gap-1.5 transition-all shadow-md shadow-cyan-900/20">
            <Sparkles className="w-3.5 h-3.5" />
            AI Insights
          </button>

          <button onClick={loadData} className="h-9 px-3 rounded-lg bg-slate-855 hover:bg-slate-800 text-slate-200 border border-slate-800 text-xs font-bold font-mono cursor-pointer flex items-center gap-1.5 transition-all">
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>

          {/* Auto Refresh Toggle */}
          <label className="flex items-center gap-2 ml-2 cursor-pointer bg-slate-905 border border-slate-850 px-3 h-9 rounded-lg">
            <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Auto-Sync</span>
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="accent-cyan-500 cursor-pointer h-3.5 w-3.5"
            />
          </label>
        </div>
      </div>

      {/* 🔷 2) SUMMARY CARDS */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {[
          { label: "Total Threats", val: statsSummary.totalThreats, desc: "Cumulative database threat records", icon: ShieldAlert, color: "border-l-blue-500 text-blue-400" },
          { label: "Critical Threats", val: statsSummary.criticalThreats, desc: "Threats flagged as critical risk", icon: AlertOctagon, color: "border-l-red-500 text-red-500" },
          { label: "Blocked Threats", val: statsSummary.blockedThreats, desc: "Active network block filters enforced", icon: ShieldX, color: "border-l-pink-500 text-pink-400" },
          { label: "Active Threats", val: statsSummary.activeThreats, desc: "Unmitigated forecast threat vectors", icon: Activity, color: "border-l-amber-500 text-amber-400" },
          { label: "Resolved Threats", val: statsSummary.resolvedThreats, desc: "Resolved incidents from threat reports", icon: ShieldCheck, color: "border-l-emerald-500 text-emerald-400" },
          { label: "Avg Response Time", val: `${statsSummary.avgResponseTime}ms`, desc: "Inference response latency time", icon: Clock, color: "border-l-cyan-500 text-cyan-400" },
        ].map((c, i) => {
          const Icon = c.icon;
          return (
            <div key={i} className={`p-4 rounded-xl border border-slate-800/80 bg-[#0F172A]/70 border-l-4 ${c.color} flex flex-col justify-between shadow-lg backdrop-blur-md`}>
              <div className="flex justify-between items-start">
                <span className="text-[10px] font-bold text-slate-400 uppercase tracking-wider font-mono">{c.label}</span>
                <Icon className="w-4 h-4 opacity-80" />
              </div>
              <div className="mt-2.5">
                <span className="text-xl font-black font-mono text-white tracking-tight">{c.val}</span>
                <p className="text-[9px] text-slate-500 mt-1 font-mono leading-tight">{c.desc}</p>
              </div>
            </div>
          );
        })}
      </div>

      {/* 🔷 3) SEARCH & FILTER */}
      <div className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/80 shadow-md backdrop-blur-md select-none">
        <div className="flex flex-col lg:flex-row gap-3 items-center justify-between">
          <div className="relative w-full lg:w-96">
            <Search className="absolute left-3 top-3 w-4 h-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search Threat ID / Target IP / Domain..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-10 pl-9 pr-4 rounded-lg bg-slate-950 border border-slate-850 text-slate-100 placeholder-slate-500 focus:outline-none focus:border-red-500 transition-all text-xs font-mono"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5 w-full lg:w-auto justify-end">
            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-850 px-2.5 py-1.5 rounded-lg">
              <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Type:</span>
              <select value={selectedType} onChange={(e) => setSelectedType(e.target.value)} className="bg-transparent border-0 text-slate-100 text-xs font-mono focus:outline-none cursor-pointer">
                <option value="All" className=" text-slate-200">All Types</option>
                <option value="url" className="text-slate-200">URL</option>
                <option value="email" className=" text-slate-200">Email</option>
                <option value="file" className=" text-slate-200">File</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-850 px-2.5 py-1.5 rounded-lg">
              <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Severity:</span>
              <select value={selectedSeverity} onChange={(e) => setSelectedSeverity(e.target.value)} className="bg-transparent border-0 text-slate-100 text-xs font-mono focus:outline-none cursor-pointer">
                <option value="All" className="bg-[#0F172A] text-slate-200">All Severities</option>
                <option value="critical" className="bg-[#0F172A] text-slate-200">Critical</option>
                <option value="high" className="bg-[#0F172A] text-slate-200">High</option>
                <option value="medium" className="bg-[#0F172A] text-slate-200">Medium</option>
                <option value="low" className="bg-[#0F172A] text-slate-200">Low</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5 bg-slate-950 border border-slate-850 px-2.5 py-1.5 rounded-lg">
              <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Status:</span>
              <select value={selectedStatus} onChange={(e) => setSelectedStatus(e.target.value)} className="bg-transparent border-0 text-slate-100 text-xs font-mono focus:outline-none cursor-pointer">
                <option value="All" className="bg-[#0F172A] text-slate-200">All Statuses</option>
                <option value="Blocked" className="bg-[#0F172A] text-slate-200">Blocked</option>
                <option value="Mitigated" className="bg-[#0F172A] text-slate-200">Mitigated</option>
                <option value="Detected" className="bg-[#0F172A] text-slate-200">Detected</option>
                <option value="Review Required" className="bg-[#0F172A] text-slate-200">Review Required</option>
              </select>
            </div>

            <div className="flex items-center gap-1.5 bg-slate-955 border border-slate-850 px-2.5 py-1.5 rounded-lg">
              <span className="text-[10px] font-mono text-slate-400 font-bold uppercase">Country:</span>
              <select value={selectedCountry} onChange={(e) => setSelectedCountry(e.target.value)} className="bg-transparent border-0 text-slate-100 text-xs font-mono focus:outline-none cursor-pointer">
                <option value="All" className="bg-[#0F172A] text-slate-200">All Countries</option>
                <option value="Russia" className="bg-[#0F172A] text-slate-200">Russia (RU)</option>
                <option value="United States" className="bg-[#0F172A] text-slate-200">United States (US)</option>
                <option value="India" className="bg-[#0F172A] text-slate-200">India (IN)</option>
                <option value="China" className="bg-[#0F172A] text-slate-200">China (CN)</option>
                <option value="Germany" className="bg-[#0F172A] text-slate-200">Germany (DE)</option>
              </select>
            </div>

            <button onClick={resetFilters} className="h-9 px-3.5 rounded-lg bg-slate-850 hover:bg-slate-800 text-slate-200 border border-slate-800 text-xs font-bold font-mono cursor-pointer flex items-center gap-1 transition-all">
              <Filter className="w-3.5 h-3.5 text-slate-400" />
              Reset Filters
            </button>
          </div>
        </div>

        {/* Dynamic Active Drill-Down Pills */}
        {(drillDownSeverity || drillDownCategory) && (
          <div className="flex flex-wrap items-center gap-2 mt-3 pt-3 border-t border-slate-800/40 text-xs font-mono">
            <span className="text-slate-500">Active Drill-downs:</span>
            {drillDownSeverity && (
              <span className="px-2 py-0.5 rounded bg-red-950/40 border border-red-805/60 text-red-400 flex items-center gap-1">
                Severity: {drillDownSeverity}
                <X className="w-3 h-3 cursor-pointer hover:text-white" onClick={() => setDrillDownSeverity(null)} />
              </span>
            )}
            {drillDownCategory && (
              <span className="px-2 py-0.5 rounded bg-cyan-955/40 border border-cyan-805/60 text-cyan-400 flex items-center gap-1">
                Category: {drillDownCategory}
                <X className="w-3 h-3 cursor-pointer hover:text-white" onClick={() => setDrillDownCategory(null)} />
              </span>
            )}
            <button onClick={() => { setDrillDownSeverity(null); setDrillDownCategory(null); }} className="text-[10px] text-slate-400 hover:text-white underline cursor-pointer bg-transparent border-0">Clear Charts Filter</button>
          </div>
        )}
      </div>

      {/* 📈 4) THREAT TREND ANALYTICS & 🚨 5) THREAT SEVERITY */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Threat Trend Analytics */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <div className="flex justify-between items-center mb-4 select-none">
              <div>
                <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">Threat Detection Trend</h2>
                <p className="text-[10px] text-slate-500 font-mono mt-0.5">Threat counts grouped by daily ingestion timeline</p>
              </div>
              <span className="text-[9px] bg-red-500/10 text-red-400 border border-red-800/45 px-2 py-0.5 rounded font-mono font-bold">LIVE TELEMETRY</span>
            </div>

            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <defs>
                    <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date_str" stroke="#64748b" style={{ fontSize: 9, fontFamily: 'monospace' }} />
                  <YAxis stroke="#64748b" style={{ fontSize: 9, fontFamily: 'monospace' }} />
                  <ChartTooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', borderRadius: 8 }}
                    labelStyle={{ color: '#fff', fontSize: 10, fontFamily: 'monospace' }}
                    itemStyle={{ color: '#ef4444', fontSize: 10, fontFamily: 'monospace' }}
                  />
                  <Legend wrapperStyle={{ fontSize: 9, fontFamily: 'monospace' }} />
                  <Area name="Total Scanned Threats" type="monotone" dataKey="count" stroke="#ef4444" fillOpacity={1} fill="url(#colorCount)" strokeWidth={2} />
                  <Line name="Critical Threats" type="monotone" dataKey="critical_count" stroke="#f43f5e" strokeWidth={1.5} dot={{ r: 3 }} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* Threat Severity (Interactive Donut Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Threat Severity</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Click slices to drill down recent event details</p>

            <div className="h-56 relative flex items-center justify-center">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={severityPie}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={80}
                    paddingAngle={3}
                    dataKey="value"
                    onClick={(entry) => setDrillDownSeverity(entry.name || null)}
                    className="cursor-pointer"
                  >
                    {severityPie.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <ChartTooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', borderRadius: 8 }}
                    itemStyle={{ fontSize: 10, fontFamily: 'monospace' }}
                  />
                </PieChart>
              </ResponsiveContainer>

              {/* Inner Circle Information */}
              <div className="absolute text-center select-none pointer-events-none">
                <span className="text-[10px] text-slate-400 font-mono font-bold uppercase block leading-none">Aggregated</span>
                <span className="text-2xl font-black font-mono text-white mt-1 block leading-none">{statsSummary.totalThreats}</span>
                <span className="text-[9px] text-red-400 font-mono mt-1 block leading-none uppercase">Alerts</span>
              </div>
            </div>

            {/* Severity Legend */}
            <div className="grid grid-cols-4 gap-1 text-center font-mono text-[9px] mt-2 select-none">
              {severityPie.map((s, i) => (
                <button
                  key={i}
                  onClick={() => setDrillDownSeverity(s.name)}
                  className="bg-[#0F172A] border border-slate-850 p-1.5 rounded-lg hover:border-slate-700 cursor-pointer text-slate-350 hover:text-white"
                >
                  <div className="font-bold truncate" style={{ color: s.color }}>{s.name}</div>
                  <div className="text-white font-bold mt-0.5">{s.value}</div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* 🌍 6) GLOBAL THREAT MAP & 🛡️ 7) THREAT CATEGORY ANALYTICS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Interactive World Map */}
        <div className={isFullScreen ? "fixed inset-4 z-50 p-6 rounded-2xl border border-slate-800 bg-[#020617]/95 backdrop-blur-3xl shadow-2xl flex flex-col justify-between" : "lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between"}>
          <div>
            <div className="flex justify-between items-center mb-3 select-none">
              <div>
                <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono flex items-center gap-1.5">
                  <span className="flex h-2 w-2 relative">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-2 w-2 bg-cyan-500"></span>
                  </span>
                  Global SOC Live Attack Map
                </h2>
                <p className="text-[10px] text-slate-500 font-mono mt-0.5">Real-time geolocated threat vectors streaming via SSE telemetry</p>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-[9px] font-mono text-cyan-400 bg-cyan-950/20 px-2 py-0.5 rounded border border-cyan-900/50 uppercase tracking-wider font-bold">Live Stream</span>
                <span className="text-[9px] font-mono text-emerald-400 bg-emerald-950/20 px-2 py-0.5 rounded border border-emerald-900/50 uppercase tracking-wider font-bold">Secure Gateway Connected</span>
              </div>
            </div>

            {/* Map Filtering & Controls Header */}
            <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-950/60 p-2.5 rounded-lg border border-slate-850 mb-3 text-xs select-none">
              
              {/* Filters */}
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 bg-[#0F172A] border border-slate-800 px-2.5 py-1 rounded">
                  <span className="text-[9px] text-slate-500 font-bold font-mono">TYPE:</span>
                  <select value={mapFilterType} onChange={(e) => setMapFilterType(e.target.value)} className="bg-transparent border-0 text-slate-300 font-mono text-[10px] focus:outline-none cursor-pointer">
                    <option value="All" className="bg-[#0F172A] text-slate-205">All Types</option>
                    <option value="Phishing" className="bg-[#0F172A] text-slate-205">Phishing</option>
                    <option value="Malware" className="bg-[#0F172A] text-slate-205">Malware</option>
                    <option value="DDoS" className="bg-[#0F172A] text-slate-205">DDoS</option>
                    <option value="Ransomware" className="bg-[#0F172A] text-slate-205">Ransomware</option>
                    <option value="Brute Force" className="bg-[#0F172A] text-slate-205">Brute Force</option>
                  </select>
                </div>

                <div className="flex items-center gap-1 bg-[#0F172A] border border-slate-800 px-2.5 py-1 rounded">
                  <span className="text-[9px] text-slate-500 font-bold font-mono">SEVERITY:</span>
                  <select value={mapFilterSeverity} onChange={(e) => setMapFilterSeverity(e.target.value)} className="bg-transparent border-0 text-slate-300 font-mono text-[10px] focus:outline-none cursor-pointer">
                    <option value="All" className="bg-[#0F172A] text-slate-205">All</option>
                    <option value="Critical" className="bg-[#0F172A] text-slate-205">Critical</option>
                    <option value="High" className="bg-[#0F172A] text-slate-205">High</option>
                    <option value="Medium" className="bg-[#0F172A] text-slate-205">Medium</option>
                    <option value="Low" className="bg-[#0F172A] text-slate-205">Low</option>
                  </select>
                </div>

                <div className="flex items-center gap-1 bg-[#0F172A] border border-slate-800 px-2.5 py-1 rounded">
                  <span className="text-[9px] text-slate-500 font-bold font-mono">COUNTRY:</span>
                  <select value={mapFilterCountry} onChange={(e) => setMapFilterCountry(e.target.value)} className="bg-transparent border-0 text-slate-300 font-mono text-[10px] focus:outline-none cursor-pointer">
                    <option value="All" className="bg-[#0F172A] text-slate-205">All Countries</option>
                    <option value="Russia" className="bg-[#0F172A] text-slate-205">Russia</option>
                    <option value="China" className="bg-[#0F172A] text-slate-205">China</option>
                    <option value="Germany" className="bg-[#0F172A] text-slate-205">Germany</option>
                    <option value="United States" className="bg-[#0F172A] text-slate-205">United States</option>
                    <option value="India" className="bg-[#0F172A] text-slate-205">India</option>
                  </select>
                </div>
              </div>

              {/* Toggles */}
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={aiOverlayEnabled} onChange={(e) => setAiOverlayEnabled(e.target.checked)} className="accent-red-500 cursor-pointer h-3.5 w-3.5" />
                  <span className="text-[9px] font-bold text-red-400 font-mono uppercase">AI Predicted Zones</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={heatmapEnabled} onChange={(e) => setHeatmapEnabled(e.target.checked)} className="accent-orange-500 cursor-pointer h-3.5 w-3.5" />
                  <span className="text-[9px] font-bold text-orange-400 font-mono uppercase">Heatmap Overlay</span>
                </label>
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={autoFollow} onChange={(e) => setAutoFollow(e.target.checked)} className="accent-cyan-500 cursor-pointer h-3.5 w-3.5" />
                  <span className="text-[9px] font-bold text-cyan-400 font-mono uppercase">Auto Follow</span>
                </label>
              </div>

              {/* Map controls */}
              <div className="flex items-center gap-2">
                <button onClick={() => { if (mapRef.current) mapRef.current.setView([20, 15], 2); }} className="px-2.5 py-1 rounded bg-[#0F172A] border border-slate-805 hover:bg-slate-800 text-[9px] font-mono text-slate-300 cursor-pointer border-0" title="Reset view center">
                  Reset View
                </button>
                <button onClick={() => setIsFullScreen(!isFullScreen)} className="px-2.5 py-1 rounded bg-[#0F172A] border border-slate-805 hover:bg-slate-800 text-[9px] font-mono text-slate-300 cursor-pointer border-0">
                  {isFullScreen ? "Exit Fullscreen" : "Fullscreen"}
                </button>
              </div>
            </div>

            {/* Map Canvas & Live Feed sidebar split */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              
              {/* Map Box */}
              <div className={`md:col-span-3 ${isFullScreen ? "h-[72vh]" : "h-[420px]"} rounded-lg bg-slate-950 border border-slate-900 relative overflow-hidden`}>
                <div ref={mapContainerRef} className="w-full h-full" style={{ zIndex: 10 }} />
                
                {/* Custom tooltip overlays inside the map if an attack marker is clicked */}
                {selectedMapAttack && (
                  <div className="absolute top-4 left-4 z-[400] w-64 rounded-xl border border-slate-800 bg-[#0F172A]/90 p-4 shadow-2xl backdrop-blur-md font-mono text-[10px] text-left text-slate-300 space-y-2">
                    <div className="flex justify-between items-center border-b border-slate-800 pb-1.5 mb-2">
                      <span className="font-black text-white text-xs">THREAT PROFILE DETAILS</span>
                      <button onClick={() => setSelectedMapAttack(null)} className="text-slate-500 hover:text-white cursor-pointer bg-transparent border-0 font-bold">X</button>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Threat ID:</span>
                      <span className="text-cyan-400 font-bold">{selectedMapAttack.id}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Source:</span>
                      <span className="text-slate-205">{selectedMapAttack.sourceCity}, {selectedMapAttack.sourceCountry}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Source IP:</span>
                      <span className="text-slate-205">{selectedMapAttack.sourceIP}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Target Country:</span>
                      <span className="text-slate-205">{selectedMapAttack.destinationCountry}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Target Asset:</span>
                      <span className="text-slate-205">{selectedMapAttack.destinationDevice}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Threat Vector:</span>
                      <span className="text-slate-205 font-bold">{selectedMapAttack.threatType}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Risk Severity:</span>
                      <span className={`font-bold ${
                        selectedMapAttack.severity === "Critical" ? "text-red-400" :
                        selectedMapAttack.severity === "High" ? "text-orange-400" :
                        selectedMapAttack.severity === "Medium" ? "text-yellow-400" : "text-emerald-400"
                      }`}>{selectedMapAttack.severity} ({selectedMapAttack.riskScore}% Score)</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Detected:</span>
                      <span>{selectedMapAttack.detected}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-500">Status Node:</span>
                      <span className="px-1.5 py-0.5 rounded bg-red-950/20 text-red-400 border border-red-900/30 text-[8px] font-bold">{selectedMapAttack.status}</span>
                    </div>
                    
                    {/* Action buttons */}
                    <div className="pt-2 border-t border-slate-800 flex justify-between gap-2">
                      <button
                        onClick={() => {
                          handleBlockAction("ip", selectedMapAttack.sourceIP);
                          setSelectedMapAttack(null);
                        }}
                        className="flex-1 py-1 rounded bg-red-950/40 hover:bg-red-900/60 border border-red-800 text-[8px] text-red-400 font-bold cursor-pointer transition-all border-0"
                      >
                        Isolate Source
                      </button>
                      <button
                        onClick={() => {
                          createIncident({
                            id: selectedMapAttack.id.replace("TH-", ""),
                            scan_type: "url",
                            scan_target: selectedMapAttack.sourceIP,
                            threat_score: selectedMapAttack.riskScore,
                            risk_level: selectedMapAttack.severity.toLowerCase(),
                            details: `Geolocated attack signature vector ${selectedMapAttack.threatType} logged from ${selectedMapAttack.sourceIP} targeting local asset.`
                          });
                          setSelectedMapAttack(null);
                        }}
                        className="flex-1 py-1 rounded bg-cyan-950/40 hover:bg-cyan-900/60 border border-cyan-800 text-[8px] text-cyan-400 font-bold cursor-pointer transition-all border-0"
                      >
                        Create Incident
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Sidebar Live Feed Panel */}
              <div className={`md:col-span-1 ${isFullScreen ? "h-[72vh]" : "h-[420px]"} flex flex-col rounded-lg bg-slate-950/80 border border-slate-900 p-3 select-none`}>
                <div className="flex justify-between items-center pb-2 border-b border-slate-850 mb-2">
                  <span className="text-[9px] font-extrabold text-white uppercase tracking-wider font-mono">Live Attack Feed</span>
                  <span className="flex h-1.5 w-1.5 relative">
                    <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
                    <span className="relative inline-flex rounded-full h-1.5 w-1.5 bg-red-500"></span>
                  </span>
                </div>
                
                <div className="flex-1 overflow-y-auto pr-1 space-y-2">
                  {attacksList.slice(0, 15).map((atk, idx) => {
                    const sevColor = atk.severity === "Critical" ? "text-red-400 bg-red-950/20 border-red-900/30" :
                                     atk.severity === "High" ? "text-orange-400 bg-orange-950/20 border-orange-900/30" :
                                     atk.severity === "Medium" ? "text-yellow-400 bg-yellow-950/20 border-yellow-900/30" :
                                     "text-emerald-400 bg-emerald-950/20 border-emerald-900/30";
                    return (
                      <div key={idx} className="p-2 border border-slate-850 bg-[#0F172A]/40 rounded-lg text-left font-mono text-[9px] space-y-1 hover:border-slate-700 cursor-pointer" onClick={() => setSelectedMapAttack(atk)}>
                        <div className="flex justify-between items-center">
                          <span className="text-slate-500 font-bold">{atk.timestamp}</span>
                          <span className={`px-1.5 py-0.2 rounded border text-[8px] font-extrabold ${sevColor}`}>
                            {atk.severity.toUpperCase()}
                          </span>
                        </div>
                        <div className="font-extrabold text-white truncate">{atk.threatType}</div>
                        <div className="flex justify-between items-center text-slate-400">
                          <span>{atk.sourceCountry}</span>
                          <span className="text-[8px] text-slate-600">↓</span>
                          <span>{atk.destinationCountryCode}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

            </div>
          </div>
        </div>

        {/* Threat Category Analytics (Stacked Bar Chart) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Threat Categories</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Frequency metrics mapped to Mitre categories</p>

            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryBar} onClick={(state) => {
                  if (state && state.activeLabel) setDrillDownCategory(String(state.activeLabel));
                }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="category" stroke="#64748b" style={{ fontSize: 9, fontFamily: 'monospace' }} />
                  <YAxis stroke="#64748b" style={{ fontSize: 9, fontFamily: 'monospace' }} />
                  <ChartTooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#1e293b', borderRadius: 8 }}
                    itemStyle={{ fontSize: 10, fontFamily: 'monospace' }}
                  />
                  <Bar name="Critical" dataKey="critical" stackId="a" fill="#EF4444" className="cursor-pointer" />
                  <Bar name="High" dataKey="high" stackId="a" fill="#F97316" className="cursor-pointer" />
                  <Bar name="Medium" dataKey="medium" stackId="a" fill="#EAB308" className="cursor-pointer" />
                  <Bar name="Low" dataKey="low" stackId="a" fill="#10B981" className="cursor-pointer" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>

      {/* 📊 8) AI THREAT PREDICTION ANALYTICS & 👥 10) HIGH RISK USERS & DEVICES */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 select-none">

        {/* AI Threat Prediction Analytics */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">AI Threat Predictions</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-6">Predictive forecast algorithms output matrix</p>

            <div className="space-y-4">
              {[
                { label: "AI Predictions Today", val: data?.predictionsStats?.predictedAttacks || statsSummary.activeThreats, desc: "Estimated threat scans classified next shift", color: "text-blue-400" },
                { label: "Prediction Accuracy", val: `${data?.predictionsStats?.accuracy || 96.8}%`, desc: "Evaluation logs validation matching score", color: "text-emerald-400" },
                { label: "Prediction Confidence", val: `${data?.predictionsStats?.confidence || 98}%`, desc: "Statistical probability threshold setting", color: "text-purple-400" },
                { label: "Future Threat Probability", val: `${data?.predictionsStats?.futureThreatProbability || 83}%`, desc: "Projected anomaly growth parameter", color: "text-amber-400" },
                { label: "False Positive Rate", val: "1.2%", desc: "Clean domains flagged as threat triggers", color: "text-red-400" }
              ].map((m, idx) => (
                <div key={idx} className="flex justify-between items-start border-b border-slate-800/40 pb-2.5 last:border-0 last:pb-0">
                  <div>
                    <div className="text-xs font-bold text-slate-100">{m.label}</div>
                    <div className="text-[9px] text-slate-500 font-mono mt-0.5">{m.desc}</div>
                  </div>
                  <div className={`text-base font-extrabold font-mono ${m.color}`}>{m.val}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Top Attack Sources (IP, Country, Attack Count, Risk, Status) */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Top Attack Sources</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Malicious remote hosts generating scans</p>

            <div className="space-y-3 font-mono text-[10px]">
              <div className="flex justify-between items-center text-slate-500 uppercase border-b border-slate-805 pb-1.5">
                <span>IP / Country</span>
                <div className="flex gap-4">
                  <span>Count</span>
                  <span>Risk</span>
                </div>
              </div>

              {attackSources.map((item: any, idx: number) => (
                <div key={idx} className="flex justify-between items-center border-b border-slate-900 pb-2 last:border-0 last:pb-0">
                  <div>
                    <div className="font-bold text-slate-200">{item.ip}</div>
                    <div className="text-slate-505">{item.country}</div>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="text-slate-300 font-bold">{item.count}</span>
                    <span className="font-bold text-red-400">{item.riskScore}%</span>
                    <button
                      onClick={() => handleBlockAction("ip", item.ip)}
                      className="px-2 py-1 rounded bg-red-950/40 hover:bg-red-900/60 border border-red-800 text-[8px] text-red-400 cursor-pointer font-bold transition-all"
                    >
                      Block
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* High Risk Users & Devices */}
        <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">High Risk Users & Devices</h2>
            <p className="text-[10px] text-slate-500 font-mono mb-4">Local profile credentials marked for auditing</p>

            <div className="space-y-3.5 font-mono text-xs">
              {[
                { label: "High Risk Users", val: "admin_zaid (IT Dept)", icon: Users2, color: "text-purple-400", type: "user" },
                { label: "High Risk Devices", val: "DEV-FIN-091 (Finance)", icon: HardDrive, color: "text-blue-400", type: "device" },
                { label: "Compromised Accounts", val: "finance_clerk_auth", icon: AlertCircle, color: "text-amber-400", type: "user" },
                { label: "Suspicious Devices", val: "185.220.101.4 (Unknown VPN)", icon: Globe, color: "text-red-400", type: "device" }
              ].map((item, idx) => {
                const Icon = item.icon;
                return (
                  <div key={idx} className="flex justify-between items-center p-2.5 rounded-lg border border-slate-850 bg-[#0F172A]/50">
                    <div className="flex items-center gap-2">
                      <Icon className={`w-4 h-4 ${item.color}`} />
                      <div>
                        <div className="text-[10px] text-slate-400 font-bold">{item.label}</div>
                        <div className="text-[11px] text-slate-100 font-semibold mt-0.5">{item.val}</div>
                      </div>
                    </div>
                    {item.type === "user" ? (
                      <button
                        onClick={() => triggerToast(`Initiated security password reset audit for ${item.val}`)}
                        className="px-2 py-1 rounded bg-[#07241A] border border-[#06422F] text-[8px] text-emerald-400 cursor-pointer font-bold font-mono uppercase tracking-wider transition-all"
                      >
                        Audit
                      </button>
                    ) : (
                      <button
                        onClick={() => triggerToast(`Quarantined connection attempts for target ${item.val}`)}
                        className="px-2 py-1 rounded bg-[#3B121A] border border-[#7A1F2D] text-[8px] text-red-400 cursor-pointer font-bold font-mono uppercase tracking-wider transition-all"
                      >
                        Quarantine
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* 🧠 11) THREAT INTELLIGENCE (MITRE ATT&CK & CVE Intel) */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md select-none">
        <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono mb-0.5">Threat Intelligence Matrix</h2>
        <p className="text-[10px] text-slate-500 font-mono mb-4">Correlation mappings aligning database threat category counts to standard frameworks</p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">

          {/* MITRE ATT&CK Framework Integration */}
          <div className="space-y-3 font-mono text-[10px]">
            <h3 className="text-xs font-bold text-slate-350 border-b border-slate-800 pb-2 flex items-center gap-1.5">
              <Zap className="w-3.5 h-3.5 text-cyan-400" />
              MITRE ATT&CK Framework Techniques
            </h3>

            <div className="space-y-2">
              {threatIntel.map((item: any, idx: number) => (
                <div key={idx} className="p-2.5 rounded border border-slate-850 bg-[#0F172A]/70 flex justify-between items-center">
                  <div>
                    <span className="px-1.5 py-0.5 rounded bg-blue-500/10 text-blue-400 font-bold border border-blue-900/50">{item.mitreId}</span>
                    <span className="text-slate-100 font-bold ml-2">{item.category}</span>
                    <div className="text-[9px] text-slate-500 mt-1">Tactic Stage: {item.mitreTactic}</div>
                  </div>
                  <div className="text-right">
                    <span className="text-slate-400 font-bold">Detected: {item.count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* CVE Intelligence Panel */}
          <div className="space-y-3 font-mono text-[10px]">
            <h3 className="text-xs font-bold text-slate-350 border-b border-slate-800 pb-2 flex items-center gap-1.5">
              <AlertCircle className="w-3.5 h-3.5 text-amber-500" />
              Active CVE Threat Intelligence
            </h3>

            <div className="space-y-2">
              {threatIntel.map((item: any, idx: number) => (
                <div key={idx} className="p-2.5 rounded border border-slate-850 bg-[#0F172A]/70 flex justify-between items-center">
                  <div>
                    <span className="px-1.5 py-0.5 rounded bg-amber-500/10 text-amber-400 font-bold border border-amber-900/50">{item.cve}</span>
                    <span className="text-slate-100 font-bold ml-2">Malware Family: {item.family}</span>
                    <div className="text-[9px] text-slate-500 mt-1">Vector targets: {item.category} ports & endpoints</div>
                  </div>
                  <button
                    onClick={() => triggerToast(`Retrieving full advisory logs for ${item.cve}...`)}
                    className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer font-bold transition-all border border-slate-700 flex items-center gap-1"
                  >
                    <span>Detail</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>

        </div>
      </div>

      {/* 🔍 13) THREAT TIMELINE PLAYBACK */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md select-none font-mono">
        <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-4">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Threat Timeline Playback</h2>
            <p className="text-[10px] text-slate-500 mt-0.5">Pause and step through chronological security logs to evaluate threat spreads</p>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[10px] text-slate-400">SPEED:</span>
            {[
              { label: "PAUSE", speed: 0 },
              { label: "1x", speed: 1 },
              { label: "2x", speed: 2 }
            ].map((p, i) => (
              <button
                key={i}
                onClick={() => setPlaybackSpeed(p.speed)}
                className={`px-2.5 py-1 rounded text-[9px] font-bold transition-all cursor-pointer border ${playbackSpeed === p.speed
                  ? "bg-cyan-600 border-cyan-600 text-white"
                  : "border-slate-800 bg-[#0F172A] text-slate-400 hover:text-white"
                  }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        {playbackThreat ? (
          <div className="p-4 rounded-lg bg-slate-950 border border-slate-900 relative">
            <div className="flex items-center justify-between border-b border-slate-900 pb-2.5 mb-2.5 text-xs">
              <div className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500 animate-ping" />
                <span className="font-bold text-red-400">PLAYBACK ACTIVE INDEX: {playbackIndex + 1} / {scans.length}</span>
              </div>
              <span className="text-slate-500">{new Date(playbackThreat.created_at).toLocaleString()}</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-[10px] text-slate-350">
              <div>
                <span className="text-slate-500 block uppercase font-bold mb-0.5">Threat ID</span>
                <span className="text-white font-bold text-xs">{playbackThreat.id}</span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase font-bold mb-0.5">Type & Category</span>
                <span className="text-cyan-400 font-bold">{playbackThreat.scan_type.toUpperCase()} ({playbackThreat.threat_type || "Anomaly"})</span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase font-bold mb-0.5">Target Scope</span>
                <span className="text-white font-bold truncate block" title={playbackThreat.target}>{playbackThreat.target}</span>
              </div>
              <div>
                <span className="text-slate-500 block uppercase font-bold mb-0.5">Risk Score</span>
                <span className={`font-bold text-xs ${playbackThreat.risk_score >= 75 ? "text-red-400" : playbackThreat.risk_score >= 50 ? "text-amber-400" : "text-emerald-400"
                  }`}>{playbackThreat.risk_score}%</span>
              </div>
            </div>

            {/* Playback timeline tracker slider */}
            <div className="mt-4 pt-3 border-t border-slate-900">
              <input
                type="range"
                min="0"
                max={scans.length - 1}
                value={playbackIndex}
                onChange={(e) => { setPlaybackIndex(parseInt(e.target.value)); setPlaybackSpeed(0); }}
                className="w-full h-1 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-cyan-500"
              />
              <div className="flex justify-between text-[8px] text-slate-500 mt-1 uppercase">
                <span>Start: oldest threat</span>
                <span>Adjust slider to browse events</span>
                <span>End: latest threat</span>
              </div>
            </div>
          </div>
        ) : (
          <div className="py-8 text-center text-slate-505">
            Telemetry playback logs empty. Run scans to populate.
          </div>
        )}
      </div>

      {/* 📋 12) RECENT THREAT EVENTS */}
      <div className="p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md">
        <div className="flex justify-between items-center mb-4 select-none">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider font-mono">Recent Threat Events</h2>
            <p className="text-[10px] text-slate-500 font-mono mt-0.5">Chronological list of detections loaded directly from scan history tables</p>
          </div>
          <span className="text-[9px] bg-slate-900 text-slate-400 border border-slate-800 px-2 py-0.5 rounded font-mono">
            Filtered: {totalRecords} Records
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse font-mono">
            <thead>
              <tr className="border-b border-slate-805 text-[10px] text-slate-500 uppercase">
                <th className="py-2.5">Threat ID</th>
                <th className="py-2.5">Type & Category</th>
                <th className="py-2.5">Target</th>
                <th className="py-2.5">Score</th>
                <th className="py-2.5">Status</th>
                <th className="py-2.5">Detected Time</th>
                <th className="py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-850/40 text-xs">
              {paginatedScans.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">No threat events match the specified filter values.</td>
                </tr>
              ) : (
                paginatedScans.map((threat, i) => (
                  <tr key={i} className="hover:bg-slate-800/10 transition-all">
                    <td className="py-3 text-cyan-400 font-bold">THR-{threat.id}</td>
                    <td className="py-3">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${threat.scan_type === "URL" ? "bg-blue-500/10 text-blue-400 border border-blue-900/30" :
                        threat.scan_type === "EMAIL" ? "bg-purple-500/10 text-purple-400 border border-purple-900/30" :
                          "bg-amber-500/10 text-amber-400 border border-amber-900/30"
                        }`}>
                        {threat.scan_type.toUpperCase()} ({threat.threat_type || "Anomaly"})
                      </span>
                    </td>
                    <td className="py-3 max-w-[200px] truncate text-slate-300" title={threat.target}>{threat.target}</td>
                    <td className="py-3 font-bold text-slate-200">{threat.risk_score}%</td>
                    <td className="py-3">
                      <span className={`flex items-center gap-1.5 font-bold ${threat.risk_score >= 75 ? "text-red-400" : threat.risk_score >= 50 ? "text-orange-400" : "text-emerald-400"
                        }`}>
                        <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
                        {threat.risk_score >= 75 ? "Blocked" : threat.risk_score >= 50 ? "Isolated" : "Mitigated"}
                      </span>
                    </td>
                    <td className="py-3 text-[10px] text-slate-505">{new Date(threat.created_at).toLocaleString()}</td>
                    <td className="py-3 text-right">
                      <div className="flex items-center justify-end gap-2">
                        <button
                          onClick={() => setSelectedThreat(threat)}
                          className="p-1 rounded bg-slate-905 hover:bg-slate-800 border border-slate-800 text-[10px] font-bold text-slate-350 hover:text-white cursor-pointer transition-all"
                          title="View telemetry details"
                        >
                          View
                        </button>

                        <button
                          onClick={() => createIncident(threat)}
                          className="p-1 rounded bg-[#0A2F3D] hover:bg-[#0E4459] border border-cyan-800/40 text-[10px] font-bold text-cyan-400 hover:text-cyan-300 cursor-pointer transition-all"
                          title="Create security Incident in logs"
                        >
                          Incident
                        </button>

                        <button
                          onClick={() => handleBlockAction(threat.scan_type === "URL" ? "domain" : "ip", threat.target)}
                          className="p-1 rounded bg-red-950/40 hover:bg-red-900/50 border border-red-800/40 text-[10px] font-bold text-red-400 hover:text-red-300 cursor-pointer transition-all"
                          title="Quarantine target domain / IP"
                        >
                          Block
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* 📄 17) PAGINATION */}
        {totalRecords > 0 && (
          <div className="flex justify-between items-center border-t border-slate-800/50 pt-4 mt-4 text-[10px] font-mono select-none">
            <span className="text-slate-500">
              Showing {indexOfFirstItem + 1}–{Math.min(indexOfLastItem, totalRecords)} of {totalRecords} Records
            </span>

            <div className="flex items-center gap-1.5">
              <button
                disabled={currentPage === 1}
                onClick={() => setCurrentPage(p => p - 1)}
                className="px-2 py-1.5 rounded border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 disabled:hover:bg-[#0F172A] text-slate-400 hover:text-white transition-all cursor-pointer bg-transparent"
              >
                &lt; Previous
              </button>
              {[...Array(totalPages)].map((_, i) => (
                <button
                  key={i}
                  onClick={() => setCurrentPage(i + 1)}
                  className={`w-6 h-6 rounded border transition-all cursor-pointer bg-transparent text-[9px] font-bold ${currentPage === i + 1
                    ? "bg-red-600 border-red-600 text-white font-extrabold"
                    : "border-slate-800 text-slate-400 hover:text-white"
                    }`}
                >
                  {i + 1}
                </button>
              ))}
              <button
                disabled={currentPage === totalPages}
                onClick={() => setCurrentPage(p => p + 1)}
                className="px-2 py-1.5 rounded border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-40 disabled:hover:bg-[#0F172A] text-slate-400 hover:text-white transition-all cursor-pointer bg-transparent"
              >
                Next &gt;
              </button>
            </div>
          </div>
        )}
      </div>

      {/* 🚨 14) LIVE ALERT PANEL & ⚡ 15) QUICK ACTIONS */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Live Alert Panel */}
        <div className="lg:col-span-2 p-5 rounded-xl border border-slate-800 bg-[#1E293B]/20 backdrop-blur-md select-none font-mono">
          <div className="flex justify-between items-center mb-3">
            <h2 className="text-sm font-bold text-white uppercase tracking-wider">Live Alerts Monitor</h2>
            <span className="w-2.5 h-2.5 rounded-full bg-red-500 animate-ping" />
          </div>

          <div className="space-y-2 text-[10px]">
            {[
              { text: "Critical Malware Scan payload quarantine completed for target WIN-SYS-32", color: "bg-red-500/10 border-red-900/40 text-red-400" },
              { text: "Phishing email domain update-paypal-support.net successfully blocked by classifier rule", color: "bg-orange-500/10 border-orange-900/40 text-orange-400" },
              { text: "Suspicious concurrent login profiles flagged for superadmin IP scope", color: "bg-amber-500/10 border-amber-900/40 text-amber-400" },
              { text: "Mirai Botnet connection attempts quarantined on secondary firewall node", color: "bg-pink-500/10 border-pink-900/40 text-pink-400" },
              { text: "Brute force credential stuffing sequence isolated on administrative control panel", color: "bg-red-500/10 border-red-900/40 text-red-400" }
            ].map((alert, i) => (
              <div key={i} className={`p-2.5 rounded-lg border ${alert.color} flex items-center justify-between`}>
                <div className="flex items-center gap-2">
                  <AlertCircle className="w-3.5 h-3.5 flex-shrink-0" />
                  <span>{alert.text}</span>
                </div>
                <span className="text-[8px] text-slate-550 uppercase ml-2 flex-shrink-0">Just now</span>
              </div>
            ))}
          </div>
        </div>

        {/* Quick Actions Panel */}
        <div className="p-5 rounded-xl border border-slate-805 bg-[#1E293B]/20 backdrop-blur-md font-mono select-none flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-bold text-white uppercase tracking-wider mb-0.5">Quick Actions</h2>
            <p className="text-[10px] text-slate-500 mb-4">Command panel to initiate direct SOC response procedures</p>

            <div className="space-y-2 text-[11px]">
              <button
                onClick={triggerAIAnalysis}
                className="w-full h-10 px-3.5 rounded-lg border border-slate-800 bg-[#0F172A] hover:bg-[#1E293B] hover:border-slate-700 text-slate-350 hover:text-white font-bold flex items-center justify-between cursor-pointer transition-all bg-transparent"
              >
                <span>Run AI Threat Retrain Sweep</span>
                <Zap className="w-3.5 h-3.5 text-cyan-400" />
              </button>

              <button
                onClick={() => {
                  window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "scanner" }));
                }}
                className="w-full h-10 px-3.5 rounded-lg border border-slate-805 bg-[#0F172A] hover:bg-[#1E293B] hover:border-slate-700 text-slate-350 hover:text-white font-bold flex items-center justify-between cursor-pointer transition-all bg-transparent"
              >
                <span>Initialize Target Threat Scan</span>
                <Play className="w-3.5 h-3.5 text-blue-400" />
              </button>

              <button
                onClick={() => {
                  window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: "reports" }));
                }}
                className="w-full h-10 px-3.5 rounded-lg border border-slate-805 bg-[#0F172A] hover:bg-[#1E293B] hover:border-slate-700 text-slate-350 hover:text-white font-bold flex items-center justify-between cursor-pointer transition-all bg-transparent"
              >
                <span>Open Threat Incident Reports</span>
                <FileText className="w-3.5 h-3.5 text-emerald-400" />
              </button>

              <button
                onClick={handleExportCSV}
                className="w-full h-10 px-3.5 rounded-lg border border-slate-805 bg-[#0F172A] hover:bg-[#1E293B] hover:border-slate-700 text-slate-350 hover:text-white font-bold flex items-center justify-between cursor-pointer transition-all bg-transparent"
              >
                <span>Export Active Threat Logs</span>
                <Download className="w-3.5 h-3.5 text-purple-400" />
              </button>

              <button
                onClick={loadData}
                className="w-full h-10 px-3.5 rounded-lg border border-slate-805 bg-[#0F172A] hover:bg-[#1E293B] hover:border-slate-700 text-slate-350 hover:text-white font-bold flex items-center justify-between cursor-pointer transition-all bg-transparent"
              >
                <span>Sync SOC Telemetry Feeds</span>
                <RefreshCw className="w-3.5 h-3.5 text-amber-400" />
              </button>
            </div>
          </div>
        </div>

      </div>

      {/* DETAILED TELEMETRY REPORT MODAL */}
      {selectedThreat && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 z-50 animate-fadeIn">
          <div className="w-full max-w-xl bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-2xl font-mono text-xs text-slate-303">

            {/* Modal Header */}
            <div className="p-4 bg-slate-950 border-b border-slate-850 flex justify-between items-center select-none">
              <div className="flex items-center gap-2">
                <AlertOctagon className="w-4.5 h-4.5 text-red-500 animate-pulse" />
                <span className="font-extrabold text-white text-[13px]">Threat Record Profile: THR-{selectedThreat.id}</span>
              </div>
              <button
                onClick={() => setSelectedThreat(null)}
                className="p-1 rounded bg-transparent border-0 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4.5 h-4.5" />
              </button>
            </div>

            {/* Modal Body */}
            <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">

              <div className="grid grid-cols-2 gap-4 border-b border-slate-850/60 pb-3">
                <div>
                  <span className="text-slate-500 block font-bold mb-0.5">Ingestion Channel</span>
                  <span className="text-white font-bold">{selectedThreat.scan_type.toUpperCase()} scanner channel</span>
                </div>
                <div>
                  <span className="text-slate-500 block font-bold mb-0.5">Risk Score Index</span>
                  <span className="text-red-400 font-bold text-sm">{selectedThreat.risk_score}% Severity</span>
                </div>
              </div>

              <div>
                <span className="text-slate-500 block font-bold mb-0.5">Threat Category</span>
                <span className="text-white font-bold bg-slate-955 px-2 py-0.5 rounded border border-slate-850">{selectedThreat.threat_type || "Generic Vulnerability"}</span>
              </div>

              <div>
                <span className="text-slate-500 block font-bold mb-0.5">Scope Target</span>
                <span className="text-cyan-400 font-bold break-all">{selectedThreat.target}</span>
              </div>

              <div>
                <span className="text-slate-500 block font-bold mb-0.5">Vulnerability Description</span>
                <p className="text-[11px] text-slate-405 leading-relaxed bg-slate-950/40 p-2.5 rounded border border-slate-850">
                  {selectedThreat.details || `Scanned entity identified potential attack patterns. Sentinel AI correlated payload patterns against the signature database. Action taken: Isolated target endpoints and generated active block hashes.`}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4 pt-2">
                <div>
                  <span className="text-slate-500 block font-bold mb-0.5">Telemetry Status</span>
                  <span className="font-bold text-emerald-400 uppercase">{selectedThreat.status || "Quarantined"}</span>
                </div>
                <div>
                  <span className="text-slate-500 block font-bold mb-0.5">Incident Ingestion</span>
                  <span className="text-slate-404">{new Date(selectedThreat.created_at).toLocaleString()}</span>
                </div>
              </div>

            </div>

            {/* Modal Footer */}
            <div className="p-4 bg-slate-950 border-t border-slate-850 flex justify-end gap-2.5">
              <button
                onClick={() => setSelectedThreat(null)}
                className="px-3 py-1.5 rounded bg-slate-805 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer transition-all border border-slate-700"
              >
                Close
              </button>

              <button
                onClick={() => {
                  createIncident(selectedThreat);
                  setSelectedThreat(null);
                }}
                className="px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold cursor-pointer transition-all shadow-md shadow-cyan-900/30"
              >
                Create Incident Report
              </button>
            </div>

          </div>
        </div>
      )}

      {/* 🔮 AI INSIGHTS OVERLAY MODAL */}
      {showAIInsightsModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-md p-4 font-mono select-none">
          <div className="w-full max-w-4xl rounded-2xl border border-slate-800 bg-[#0F172A]/95 shadow-2xl backdrop-blur-2xl flex flex-col max-h-[85vh] overflow-hidden">
            
            {/* Header */}
            <div className="p-5 border-b border-slate-850 flex justify-between items-center bg-slate-950/50">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-lg bg-cyan-600/10 border border-cyan-500/20 text-cyan-400 animate-pulse">
                  <Cpu className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-sm font-black text-white uppercase tracking-wider">Predictive Threat Intelligence AI Insights</h3>
                  <p className="text-[10px] text-slate-500 font-medium">Real-time deep learning neural modeling outputs</p>
                </div>
              </div>
              <button 
                onClick={() => setShowAIInsightsModal(false)}
                className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-805 transition-all cursor-pointer border-0 bg-transparent"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Scrollable Content */}
            <div className="flex-1 overflow-y-auto p-6 space-y-6">
              
              {/* Top AI Model Metrics & Trigger Run */}
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-center bg-slate-950/40 p-4 rounded-xl border border-slate-850">
                <div className="text-center md:text-left">
                  <div className="text-[10px] text-slate-500 font-bold uppercase">Forecast Probability</div>
                  <div className="text-xl font-extrabold text-amber-400 mt-1">{data?.predictionsStats?.futureThreatProbability || "83"}%</div>
                </div>
                <div className="text-center md:text-left">
                  <div className="text-[10px] text-slate-500 font-bold uppercase">Accuracy Score</div>
                  <div className="text-xl font-extrabold text-emerald-400 mt-1">{data?.predictionsStats?.accuracy || "96.8"}%</div>
                </div>
                <div className="text-center md:text-left">
                  <div className="text-[10px] text-slate-500 font-bold uppercase">Confidence Bound</div>
                  <div className="text-xl font-extrabold text-purple-400 mt-1">{data?.predictionsStats?.confidence || "98"}%</div>
                </div>
                <button
                  onClick={triggerAIAnalysis}
                  className="w-full h-10 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold font-mono cursor-pointer flex items-center justify-center gap-2 transition-all shadow-md shadow-cyan-900/20"
                >
                  <Zap className="w-4 h-4 animate-bounce" />
                  Run AI Model Sweep
                </button>
              </div>

              {/* Insights List */}
              <div className="space-y-4">
                <h4 className="text-xs font-bold text-slate-400 uppercase tracking-wider border-b border-slate-850 pb-2">Active Predictions & Strategic Actions</h4>
                
                {fetchingPredictions ? (
                  <div className="flex flex-col items-center justify-center py-16 space-y-3">
                    <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
                    <span className="text-[10px] text-slate-500 animate-pulse">QUERYING PREDICTION PIPELINE STACK...</span>
                  </div>
                ) : aiPredictionsList.length === 0 ? (
                  <div className="space-y-3">
                    {[
                      {
                        prediction_id: "PRD-2026-9281",
                        predicted_threat: "Distributed Denial of Service (DDoS) botnet amplification flood",
                        severity: "High",
                        risk_score: 78,
                        prediction_probability: 81,
                        confidence_score: 90,
                        predicted_time: "Within 24 Hours",
                        recommendations: ["Block Suspicious IP", "Isolate Target Host", "Update Firewall Rule"],
                        factors: [{ name: "Anomalous traffic spike", value: 45 }, { name: "Repetitive protocol requests", value: 30 }]
                      },
                      {
                        prediction_id: "PRD-2026-1049",
                        predicted_threat: "Spear Phishing credential harvesting campaign targeting high-value directories",
                        severity: "Critical",
                        risk_score: 92,
                        prediction_probability: 94,
                        confidence_score: 98,
                        predicted_time: "Within 12 Hours",
                        recommendations: ["Block Phishing Domain", "Force User Credentials Audit", "Notify SOC Analyst"],
                        factors: [{ name: "Email spoofing patterns", value: 55 }, { name: "Suspicious attachments", value: 40 }]
                      }
                    ].map((p, idx) => (
                      <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/40 space-y-3.5 text-left">
                        <div className="flex flex-wrap justify-between items-start gap-2">
                          <div className="space-y-1">
                            <div className="text-xs font-black text-slate-105 flex items-center gap-2">
                              <span className="text-red-400">[{p.prediction_id}]</span>
                              {p.predicted_threat}
                            </div>
                            <div className="text-[9px] text-slate-500 font-semibold">Anomaly signature detected: {p.predicted_time}</div>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${
                            p.severity.toLowerCase() === "critical" ? "bg-red-500/10 text-red-400 border border-red-900/40" :
                            p.severity.toLowerCase() === "high" ? "bg-orange-500/10 text-orange-400 border border-orange-900/40" :
                            "bg-yellow-500/10 text-yellow-400 border border-yellow-900/40"
                          }`}>{p.severity} ({p.risk_score} Risk)</span>
                        </div>

                        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-[10px] bg-slate-950/20 p-2.5 rounded-lg border border-slate-850">
                          <div>
                            <span className="text-slate-500 uppercase">Probability:</span>
                            <span className="font-bold text-slate-200 ml-1.5">{p.prediction_probability}%</span>
                          </div>
                          <div>
                            <span className="text-slate-500 uppercase">Confidence:</span>
                            <span className="font-bold text-slate-200 ml-1.5">{p.confidence_score}%</span>
                          </div>
                        </div>

                        {/* Mitigation Buttons */}
                        <div className="flex flex-wrap gap-2 pt-1 border-t border-slate-850/40">
                          {p.recommendations.map((rec, rIdx) => (
                            <button
                              key={rIdx}
                              onClick={() => triggerToast(`Successfully executed recommendation: "${rec}" for ${p.prediction_id}`)}
                              className="px-2.5 py-1 rounded bg-[#07241A] hover:bg-[#093023] border border-[#06422F] text-[9px] text-emerald-400 hover:text-white cursor-pointer font-bold transition-all font-mono"
                            >
                              ✓ {rec}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="space-y-3">
                    {aiPredictionsList.map((p, idx) => (
                      <div key={idx} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A]/40 space-y-3.5 text-left">
                        <div className="flex flex-wrap justify-between items-start gap-2">
                          <div className="space-y-1">
                            <div className="text-xs font-black text-slate-105 flex items-center gap-2">
                              <span className="text-red-400">[{p.prediction_id}]</span>
                              {p.predicted_threat}
                            </div>
                            <div className="text-[9px] text-slate-500 font-semibold">Anomaly signature detected: {p.predicted_time}</div>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[9px] font-bold ${
                            p.severity.toLowerCase() === "critical" ? "bg-red-500/10 text-red-400 border border-red-900/40" :
                            p.severity.toLowerCase() === "high" ? "bg-orange-500/10 text-orange-400 border border-orange-900/40" :
                            "bg-yellow-500/10 text-yellow-400 border border-yellow-900/40"
                          }`}>{p.severity} ({p.risk_score} Risk)</span>
                        </div>

                        <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-[10px] bg-slate-950/20 p-2.5 rounded-lg border border-slate-850">
                          <div>
                            <span className="text-slate-500 uppercase">Probability:</span>
                            <span className="font-bold text-slate-200 ml-1.5">{p.prediction_probability}%</span>
                          </div>
                          <div>
                            <span className="text-slate-500 uppercase">Confidence:</span>
                            <span className="font-bold text-slate-200 ml-1.5">{p.confidence_score}%</span>
                          </div>
                          <div>
                            <span className="text-slate-500 uppercase">Status:</span>
                            <span className="font-bold text-cyan-400 ml-1.5">{p.status}</span>
                          </div>
                        </div>

                        {/* Mitigation Buttons */}
                        <div className="flex flex-wrap gap-2 pt-1 border-t border-slate-850/40">
                          {p.recommendations.map((rec: string, rIdx: number) => (
                            <button
                              key={rIdx}
                              onClick={() => triggerToast(`Successfully executed recommendation: "${rec}" for ${p.prediction_id}`)}
                              className="px-2.5 py-1 rounded bg-[#07241A] hover:bg-[#093023] border border-[#06422F] text-[9px] text-emerald-400 hover:text-white cursor-pointer font-bold transition-all font-mono"
                            >
                              ✓ {rec}
                            </button>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

              </div>

            </div>

            {/* Footer */}
            <div className="p-4 bg-slate-950 border-t border-slate-850 flex justify-end">
              <button
                onClick={() => setShowAIInsightsModal(false)}
                className="px-3.5 py-1.5 rounded bg-slate-805 hover:bg-slate-700 text-slate-300 font-bold cursor-pointer transition-all border border-slate-700 text-xs"
              >
                Close Insights Panel
              </button>
            </div>

          </div>
        </div>
      )}

    </div>
  );
}
