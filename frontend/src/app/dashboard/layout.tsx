import React, { useState, useEffect } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useAuth, API_BASE } from "../context/AuthContext";
import Logo from "@/components/Logo";
import {
  LayoutDashboard, ShieldAlert, FileSpreadsheet, BarChart3,
  Cpu, Users, Bell, LogOut, Settings as SettingsIcon, User as UserIcon,
  Menu, X, Radio, Terminal, AlertTriangle, ShieldCheck, Check,
  ChevronDown, ChevronRight, ChevronLeft, Search, Shield, HelpCircle, Globe,
  Moon, Sun, MessageSquare, Database, Activity, Lock, Users2
} from "lucide-react";

interface NotificationAlert {
  id: number;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, token, role, loading, logout, hasPermission, settings } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const pathname = location.pathname;

  // Navigation & Drawer states
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState("dashboard");

  // Navigation & Drawer states
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [activeDropdown, setActiveDropdown] = useState<string | null>(null);

  // Top Bar Dropdowns & Modals States
  const [showProfileMenu, setShowProfileMenu] = useState(false);
  const [showNotifMenu, setShowNotifMenu] = useState(false);
  const [showMessagesMenu, setShowMessagesMenu] = useState(false);
  const [showHelpModal, setShowHelpModal] = useState(false);
  const [showHealthPanel, setShowHealthPanel] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [lang, setLang] = useState("EN");
  const [themeMode, setThemeMode] = useState<"dark" | "light">("dark");

  useEffect(() => {
    if (themeMode === "light") {
      document.documentElement.style.filter = "invert(0.9) hue-rotate(180deg)";
      document.documentElement.style.backgroundColor = "#fff";
    } else {
      document.documentElement.style.filter = "";
      document.documentElement.style.backgroundColor = "";
    }
  }, [themeMode]);

  // Synchronize theme with dynamic settings theme
  useEffect(() => {
    if (settings?.branding?.theme) {
      setThemeMode(settings.branding.theme);
    }
  }, [settings]);

  const fullAppName = settings?.branding?.app_name || settings?.organization?.name || "Sentinel AI";
  const nameParts = fullAppName.split(" ");
  const appNameFirst = nameParts.slice(0, -1).join(" ") || nameParts[0];
  const appNameRest = nameParts.length > 1 ? nameParts[nameParts.length - 1] : "";

  // Notification States
  const [notifications, setNotifications] = useState<NotificationAlert[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);

  // Authenticated route safety checks
  useEffect(() => {
    if (!loading && !token) {
      navigate("/login");
    }
  }, [loading, token, navigate]);

  // Load notifications alert logs
  useEffect(() => {
    if (token) {
      fetchNotifications();
      const interval = setInterval(fetchNotifications, 20000);
      return () => clearInterval(interval);
    }
  }, [token]);

  // Listen to tab changes dispatched from pages
  useEffect(() => {
    const handleTabChange = (e: any) => {
      setActiveTab(e.detail);
    };
    window.addEventListener("dashboard-tab-change", handleTabChange);
    return () => window.removeEventListener("dashboard-tab-change", handleTabChange);
  }, []);

  // Synchronize URL search params with active tab state on layout mount
  useEffect(() => {
    if (typeof window !== "undefined") {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab");
      if (urlTab) {
        const normalized = urlTab.trim().toLowerCase().replace(/\s+/g, "-").replace(/_/g, "-");
        setActiveTab(normalized);
      }
    }
  }, []);

  const isSuperAdmin = role === "Super Admin" || role === "superadmin" || user?.role_id === 1 || user?.username === "superadmin";

  // Redirect regular Users manually attempting to access Admin-only tabs
  useEffect(() => {
    if (!loading && token) {
      const isUserRole = role === "User" || role === "user" || user?.role_id === 3;
      if (isUserRole) {
        const restrictedTabs = [
          "users", "roles-teams", "roles_teams", "smtp-settings", "smtp_settings", 
          "api-keys", "api_keys", "sys-config", "sys_config", "system-health", 
          "system_health", "db-admin", "db_admin", "audit-logs", "audit_logs", 
          "executive-dashboard", "executive_dashboard", "analytics", "user-analytics", 
          "user_analytics", "reports-analytics", "reports_analytics", "executive-dashboard",
          "audit-reports", "export-reports", "user-reports", "live-feed", "live_feed"
        ];
        
        if (restrictedTabs.includes(activeTab)) {
          alert("Access Denied: You do not have permissions to access this administrative module.");
          setActiveTab("dashboard");
          navigate("/dashboard?tab=dashboard");
        }
      }
    }
  }, [activeTab, role, user, loading, token, navigate]);

  // Menu structure configuration with dynamic permissions based on RBAC role
  const menuStructure = (role === "User" || role === "user" || user?.role_id === 3)
    ? [
        {
          label: "Dashboard",
          id: "dashboard-group",
          icon: LayoutDashboard,
          dropdown: [
            { label: "Dashboard Overview", id: "dashboard" },
            { label: "My Security Score", id: "user-security-score" },
            { label: "Recent Activity", id: "user-activity" }
          ]
        },
        {
          label: "Threat Detection",
          id: "threats-group",
          icon: ShieldAlert,
          dropdown: [
            { label: "URL Scanner", id: "url-scanner" },
            { label: "Email Scanner", id: "email-scanner" },
            { label: "File Scanner", id: "file-scanner" },
            { label: "Scan History", id: "scan-history" },
            { label: "Live Scan Status", id: "live-scan-status" }
          ]
        },
        {
          label: "Security Center",
          id: "ai-group",
          icon: Cpu,
          dropdown: [
            { label: "AI Security Dashboard", id: "ai" },
            { label: "Threat History", id: "threat-history" },
            { label: "Security Recommendations", id: "security-recommendations" },
            { label: "Explainable AI (XAI)", id: "xai-engine" },
            { label: "AI Risk Prediction", id: "threat-prediction" }
          ]
        },
        {
          label: "Reports",
          id: "reports-group",
          icon: FileSpreadsheet,
          dropdown: [
            { label: "My Scan Reports", id: "user-scan-reports" },
            { label: "My Threat Reports", id: "user-threat-reports" },
            { label: "Download Reports", id: "user-download-reports" }
          ]
        },
        {
          label: "Notifications",
          id: "all-notifications",
          icon: Bell
        },
        {
          label: "My Profile",
          id: "profile",
          icon: UserIcon
        },
        {
          label: "Help & Support",
          id: "help-group",
          icon: HelpCircle,
          dropdown: [
            { label: "User Guide", id: "user-guide" },
            { label: "FAQs", id: "faqs" },
            { label: "Contact Support", id: "contact-support" },
            { label: "Report a Problem", id: "report-problem" }
          ]
        }
      ]
    : [
        {
          label: "Dashboard",
          id: "dashboard-group",
          icon: LayoutDashboard,
          dropdown: [
            { label: "Dashboard Overview", id: "dashboard", permission: "dashboard_view" },
            { label: "Executive Summary", id: "executive-dashboard", permission: "executive_dashboard" },
            { label: "System Health", id: "system-health", permission: "system_health" }
          ]
        },
        {
          label: "User Management",
          id: "users-group",
          icon: Users,
          dropdown: [
            { label: "All Users", id: "users", permission: "user_management" },
            { label: "Roles & Teams", id: "roles-teams", permission: "role_management" },
            { label: "User Activity", id: "user-activity", permission: "user_management" },
            { label: "Login History", id: "login-history", permission: "audit_logs" }
          ]
        },
        {
          label: "Threat Detection",
          id: "threats-group",
          icon: ShieldAlert,
          dropdown: [
            { label: "URL Scanner", id: "url-scanner", permission: "threat_detection" },
            { label: "Email Scanner", id: "email-scanner", permission: "threat_detection" },
            { label: "File Scanner", id: "file-scanner", permission: "threat_detection" },
            { label: "Live Threat Monitor", id: "live-feed", permission: "live_feed" },
            { label: "Vulnerability Scanner", id: "vuln-scanner", permission: "threat_detection" },
            { label: "Scan History", id: "scan-history", permission: "threat_detection" }
          ]
        },
        {
          label: "Security AI",
          id: "ai-group",
          icon: Cpu,
          dropdown: [
            { label: "AI Dashboard", id: "ai", permission: "security_ai" },
            { label: "AI Models", id: "ai-models", permission: "security_ai" },
            { label: "Explainable AI (XAI)", id: "xai-engine", permission: "xai_engine" },
            { label: "Threat Prediction", id: "threat-prediction", permission: "security_ai" },
            { label: "AI Accuracy", id: "ai-accuracy", permission: "security_ai" }
          ]
        },
        {
          label: "Analytics",
          id: "analytics-group",
          icon: BarChart3,
          dropdown: [
            { label: "Dashboard Analytics", id: "analytics", permission: "analytics_view" },
            { label: "Threat Analytics", id: "threat-analytics", permission: "analytics_view" },
            { label: "User Analytics", id: "user-analytics", permission: "analytics_view" },
            { label: "Reports Analytics", id: "reports-analytics", permission: "analytics_view" }
          ]
        },
        {
          label: "Reports",
          id: "reports-group",
          icon: FileSpreadsheet,
          dropdown: [
            { label: "Threat Reports", id: "reports", permission: "reports_view" },
            { label: "User Reports", id: "user-reports", permission: "reports_view" },
            { label: "Audit Reports", id: "audit-reports", permission: "reports_view" },
            { label: "Export Reports", id: "export-reports", permission: "reports_view" }
          ]
        },
        {
          label: "Notifications",
          id: "all-notifications",
          icon: Bell,
          permission: "notifications_manage"
        },
        {
          label: "Settings",
          id: "settings-group",
          icon: SettingsIcon,
          dropdown: [
            { label: "General", id: "settings", permission: "settings_view" },
            { label: "Security", id: "security-settings", permission: "settings_view" },
            { label: "SMTP", id: "smtp-settings", permission: "settings_view" },
            { label: "API Keys", id: "api-keys", permission: "settings_view" },
            { label: "System Settings", id: "sys-config", permission: "settings_view" }
          ]
        },
        {
          label: "My Profile",
          id: "profile",
          icon: UserIcon
        }
      ];

  // Helper to determine dynamic module/tab access
  const hasAccess = (item: any): boolean => {
    // If it's a dropdown group, show it if at least one sub-item is permitted
    if (item.dropdown) {
      return item.dropdown.some((sub: any) => {
        if (!sub.permission) return true;
        return hasPermission(sub.permission);
      });
    }
    // If it's a single item with direct permission requirement
    if (item.permission) {
      return hasPermission(item.permission);
    }
    return true; // allowed by default (e.g., Profile)
  };

  // Sync expanded dropdown with active tab on load/change
  useEffect(() => {
    const activeGroup = menuStructure.find(
      item => item.dropdown && item.dropdown.some(sub => sub.id === activeTab)
    );
    if (activeGroup) {
      setActiveDropdown(activeGroup.id);
    }
  }, [activeTab]);

  const fetchNotifications = async () => {
    if (!token) return;
    try {
      const response = await fetch(`${API_BASE}/api/notifications`, {
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });
      if (response.ok) {
        const data = await response.json();
        setNotifications(data);
        setUnreadCount(data.filter((n: NotificationAlert) => !n.is_read).length);
      }
    } catch (e) {
      console.error("Error retrieving alerts notifications:", e);
    }
  };

  const markAsRead = async (notifId: number) => {
    if (!token) return;
    try {
      const response = await fetch(`${API_BASE}/api/notifications/${notifId}/read`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });
      if (response.ok) {
        setNotifications(prev => prev.map(n => n.id === notifId ? { ...n, is_read: true } : n));
        setUnreadCount(prev => Math.max(0, prev - 1));
      }
    } catch (e) {
      console.error(e);
    }
  };

  const handleTabClick = (tabId: string) => {
    setActiveTab(tabId);
    window.dispatchEvent(new CustomEvent("dashboard-tab-change", { detail: tabId }));
  };

  // Mock messages for dropdown
  const mockMessages = [
    { sender: "SOC Node 01", text: "Port scan activity flagged on DMZ firewall.", time: "10m ago" },
    { sender: "Syslog Agent", text: "Database cluster synchronization success.", time: "45m ago" },
    { sender: "Kernel Security", text: "Root certificate validation sequence updated.", time: "2h ago" }
  ];

  if (loading || !token) {
    return (
      <div className="min-h-screen bg-[#020617] flex flex-col items-center justify-center space-y-4">
        <Logo size="lg" showText={false} />
        <div className="w-16 h-1 bg-[#1E293B] rounded-full overflow-hidden relative">
          <div className="absolute inset-y-0 left-0 w-8 bg-blue-500 rounded-full animate-[pulseGlow_1.5s_infinite_linear]"
            style={{ animationName: 'loadingSlide', animationDuration: '1.5s', animationIterationCount: 'infinite' }} />
        </div>
        <p className="text-xs font-mono text-slate-500">Decrypting user profile tokens...</p>
        <style>{`
          @keyframes loadingSlide {
            0% { left: -50%; width: 30%; }
            50% { width: 50%; }
            100% { left: 110%; width: 30%; }
          }
        `}</style>
      </div>
    );
  }

  // Standard user navigation options
  const standardMenuItems = [
    { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
    { id: "scanner", label: "Threat Scanner", icon: ShieldAlert },
    { id: "reports", label: "Threat Reports", icon: FileSpreadsheet },
    { id: "analytics", label: "Threat Analytics", icon: BarChart3 },
    { id: "ai", label: "Security AI Models", icon: Cpu },
    { id: "settings", label: "Settings", icon: SettingsIcon },
    { id: "profile", label: "Profile", icon: UserIcon },
  ];



  return (
    <div className="min-h-screen bg-[#020617] flex flex-col font-sans text-slate-100 overflow-hidden relative">

      {/* Top Navbar Header */}
      <header className="h-16 bg-[#0F172A] border-b border-[#334155]/60 flex items-center justify-between px-6 z-40 backdrop-blur-md relative select-none">

        {/* Left Side: Brand Logo */}
        <div className="flex items-center gap-6">
          <button
            onClick={() => setMobileMenuOpen(true)}
            className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-white border border-slate-800"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="flex items-center gap-3">
            <Logo size="sm" showText={false} />
            <div className="hidden md:block">
              <span className="font-black text-sm uppercase tracking-widest text-white">
                {appNameFirst} {appNameRest && <span className="text-cyan-400">{appNameRest}</span>}
              </span>
              <div className="text-[9px] font-mono text-slate-500 font-bold uppercase leading-none">Security Node Center</div>
            </div>
          </div>
          <span className="text-slate-700 hidden lg:inline">/</span>
          <div className="text-xs font-mono text-slate-400 hidden lg:flex items-center gap-1.5 bg-slate-900 px-2.5 py-1 rounded border border-slate-850">
            <Radio className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
            <span>SOC_NODE_01 &gt; <span className="text-white font-semibold uppercase">{activeTab}</span></span>
          </div>
        </div>

        {/* Center: Global Search Bar */}
        <div className="flex-1 max-w-md mx-6 hidden md:block">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 w-4 h-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search threat logs, admins, configurations..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full h-9 pl-9 pr-4 rounded-lg bg-[#020617] border border-slate-800 text-xs text-white placeholder-slate-500 focus:border-cyan-400 outline-none transition-colors"
            />
          </div>
        </div>

        {/* Right Side: Navbar Actions */}
        <div className="flex items-center gap-3">

          {/* Node Status widget */}
          <div
            onClick={() => setShowHealthPanel(!showHealthPanel)}
            className="hidden lg:flex items-center gap-2 px-3 py-1.5 rounded-lg border border-emerald-500/20 bg-emerald-500/5 text-xs text-emerald-400 font-bold cursor-pointer hover:bg-emerald-500/10 transition-colors"
          >
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="font-mono text-[10px]">HEALTH: OPTIMAL</span>
          </div>

          {/* Theme Mode Toggle (Visual UI check) */}
          <button
            onClick={() => setThemeMode(prev => prev === "dark" ? "light" : "dark")}
            className="p-2 rounded-lg bg-[#1E293B] border border-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors"
            title="Toggle Theme Mode"
          >
            {themeMode === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          {/* Language Selector */}
          <button
            onClick={() => {
              const nextLang = lang === "EN" ? "ES" : "EN";
              setLang(nextLang);
              alert(nextLang === "ES" ? "Sistema cambiado a Español (ES). Telemetría de seguridad re-inicializada." : "System language toggled to English (EN). Security telemetry re-initialized.");
            }}
            className="w-8 h-8 rounded-lg bg-[#1E293B] border border-slate-800 text-[10px] font-mono font-bold text-slate-400 hover:text-white cursor-pointer transition-colors"
            title="Change Language"
          >
            {lang}
          </button>

          {/* Help Center Icon */}
          <button
            onClick={() => setShowHelpModal(true)}
            className="p-2 rounded-lg bg-[#1E293B] border border-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors"
            title="Help Desk & Documentation"
          >
            <HelpCircle className="w-4 h-4" />
          </button>

          {/* Messages */}
          <div className="relative">
            <button
              onClick={() => { setShowMessagesMenu(!showMessagesMenu); setShowNotifMenu(false); setShowProfileMenu(false); }}
              className="p-2 rounded-lg bg-[#1E293B] border border-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors relative"
              title="System Feeds"
            >
              <MessageSquare className="w-4 h-4" />
              <span className="absolute top-1 right-1 w-1.5 h-1.5 rounded-full bg-cyan-400" />
            </button>
            {showMessagesMenu && (
              <div className="absolute right-0 mt-3 w-80 rounded-xl bg-[#0F172A] border border-[#334155] shadow-2xl p-4 z-50 text-left font-sans">
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 pb-2 border-b border-slate-850 mb-3">Live Log Feed</h4>
                <div className="space-y-3.5">
                  {mockMessages.map((m, idx) => (
                    <div key={idx} className="text-xs space-y-1">
                      <div className="flex justify-between items-center text-[10px] font-bold text-cyan-400">
                        <span>{m.sender}</span>
                        <span className="text-slate-500 font-normal">{m.time}</span>
                      </div>
                      <p className="text-slate-300 font-mono text-[11px] leading-snug">{m.text}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Notifications Bell */}
          <div className="relative">
            <button
              onClick={() => { setShowNotifMenu(!showNotifMenu); setShowMessagesMenu(false); setShowProfileMenu(false); }}
              className="p-2 rounded-lg bg-[#1E293B] border border-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors relative"
              title="Incident Notifications Alerts"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute top-1 right-1 w-2 h-2 rounded-full bg-red-500 animate-ping" />
              )}
            </button>
            {showNotifMenu && (
              <div className="absolute right-0 mt-3 w-80 rounded-xl bg-[#0F172A] border border-[#334155] shadow-2xl p-4 z-50 text-left font-sans">
                <div className="flex justify-between items-center pb-2 border-b border-slate-850 mb-3">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200">Incident Alerts</h4>
                  {unreadCount > 0 && (
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-red-500/10 text-red-400 font-mono font-bold border border-red-500/25">
                      {unreadCount} UNREAD
                    </span>
                  )}
                </div>
                <div className="max-h-60 overflow-y-auto space-y-2">
                  {notifications.length === 0 ? (
                    <div className="text-center py-6 text-slate-500 text-xs font-mono">No incident alerts logged.</div>
                  ) : (
                    notifications.map(notif => (
                      <div
                        key={notif.id}
                        onClick={() => markAsRead(notif.id)}
                        className={`p-3 rounded-lg border text-left cursor-pointer transition-colors ${notif.is_read
                            ? "bg-slate-900/40 border-slate-850 hover:bg-slate-900"
                            : "bg-blue-600/10 border-blue-500/30 hover:bg-blue-600/15"
                          }`}
                      >
                        <span className="text-xs font-bold text-slate-200 flex items-center gap-1.5 mb-1">
                          {!notif.is_read && <span className="w-1.5 h-1.5 rounded-full bg-red-500" />}
                          {notif.title}
                        </span>
                        <p className="text-[11px] text-slate-400 leading-relaxed mb-1.5">{notif.message}</p>
                        <span className="text-[9px] text-slate-600 font-mono">
                          {new Date(notif.created_at).toLocaleString()}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>

          {/* User Profile Avatar dropdown */}
          <div className="relative">
            <button
              onClick={() => { setShowProfileMenu(!showProfileMenu); setShowNotifMenu(false); setShowMessagesMenu(false); }}
              className="flex items-center gap-2 pl-2 pr-1 py-1 rounded-lg hover:bg-slate-800 transition-colors cursor-pointer select-none"
            >
              <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-blue-400 font-bold text-xs uppercase shadow-[0_0_10px_rgba(59,130,246,0.15)]">
                {user?.username?.substring(0, 2) || "OP"}
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            </button>
            {showProfileMenu && (
              <div className="absolute right-0 mt-3 w-52 rounded-xl bg-[#0F172A] border border-[#334155] shadow-2xl p-2 z-50 text-left font-sans text-xs">
                <div className="p-3 border-b border-slate-850 mb-1">
                  <div className="font-bold text-white truncate">{user?.username}</div>
                  <div className="text-[10px] text-cyan-400 font-mono mt-0.5">{role}</div>
                </div>
                <button onClick={() => { handleTabClick("profile"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">My Profile</button>
                <button onClick={() => { handleTabClick("settings"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">Account Settings</button>
                <button onClick={() => { handleTabClick("profile"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">Security Credentials</button>
                <button onClick={() => { handleTabClick("audit-logs"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">Activity Logs</button>
                <div className="border-t border-slate-850 my-1"></div>
                <button onClick={() => { logout(); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-red-400 hover:bg-red-500/10 rounded-lg cursor-pointer transition-colors">Sign Out</button>
              </div>
            )}
          </div>

        </div>

      </header>

      {/* Main Body Layout */}
      <div className="flex flex-1 overflow-hidden">

        {/* LEFT SIDEBAR: Collapsible categories for Super Admin, flat for other roles */}
        <aside className={`hidden lg:flex flex-col ${isCollapsed ? "w-20" : "w-64"} bg-[#0F172A] border-r border-[#334155]/60 flex-shrink-0 select-none transition-all duration-300 ease-in-out font-mono relative`}>

          {/* Custom sidebar branding header */}
          {isCollapsed ? (
            <div className="py-5 select-none bg-[#0F172A] flex flex-col items-center justify-center border-b border-[#334155]/20">
              <button
                onClick={() => setIsCollapsed(false)}
                className="text-white text-lg font-bold hover:scale-110 transition-transform cursor-pointer"
                title="Expand Sidebar"
              >
                🛡️
              </button>
            </div>
          ) : (
            <div className="px-5 py-4 select-none bg-[#0F172A] flex items-center justify-between border-b border-[#334155]/20">
              <div>
                <div className="text-white font-bold text-sm tracking-wider flex items-center gap-1.5 font-mono">
                  <span>🛡️</span> {fullAppName.toUpperCase()}
                </div>
                <div className="text-[9px] text-slate-500 font-mono font-semibold uppercase mt-0.5 ml-5">Security Node Center</div>
              </div>
              <button
                onClick={() => setIsCollapsed(true)}
                className="p-1 rounded bg-[#1E293B] border border-slate-800 text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
                title="Collapse Sidebar"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          <div className="flex-1 py-4 overflow-y-auto space-y-1.5 px-3 scrollbar-thin">
            {menuStructure.map(item => {
              if (!hasAccess(item)) return null;

              const Icon = item.icon;
              const isGroup = !!item.dropdown;
              const hasActiveSub = isGroup && item.dropdown.some(sub => activeTab === sub.id);
              const isExpanded = activeDropdown === item.id;
              const isActiveSingle = !isGroup && activeTab === item.id;

              const handleItemClick = () => {
                if (isCollapsed) {
                  setIsCollapsed(false);
                  if (isGroup) {
                    setActiveDropdown(item.id);
                  } else {
                    handleTabClick(item.id);
                  }
                  return;
                }

                if (isGroup) {
                  setActiveDropdown(isExpanded ? null : item.id);
                } else {
                  handleTabClick(item.id);
                }
              };

              return (
                <div key={item.id} className="space-y-1">
                  <button
                    onClick={handleItemClick}
                    className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 cursor-pointer group relative ${isActiveSingle || hasActiveSub
                        ? "bg-blue-600/10 text-white border-l-2 border-blue-500 shadow-[0_0_15px_rgba(59,130,246,0.15)] font-semibold"
                        : "text-slate-400 hover:text-white hover:bg-slate-850/40"
                      }`}
                    title={isCollapsed ? item.label : undefined}
                  >
                    <div className="flex items-center gap-3">
                      <Icon className={`w-4 h-4 shrink-0 transition-colors ${isActiveSingle || hasActiveSub ? "text-blue-400" : "text-slate-500 group-hover:text-white"
                        }`} />
                      {!isCollapsed && <span className="font-mono tracking-wide">{item.label}</span>}
                    </div>

                    {isGroup && !isCollapsed && (
                      isExpanded
                        ? <ChevronDown className="w-3.5 h-3.5 text-slate-500 group-hover:text-white" />
                        : <ChevronRight className="w-3.5 h-3.5 text-slate-500 group-hover:text-white" />
                    )}

                    {isCollapsed && (
                      <div className="absolute left-16 bg-[#0F172A] border border-[#334155] text-white text-[10px] px-2.5 py-1 rounded shadow-2xl opacity-0 pointer-events-none group-hover:opacity-100 transition-opacity duration-150 whitespace-nowrap z-50">
                        {item.label}
                      </div>
                    )}
                  </button>

                  {isGroup && isExpanded && !isCollapsed && (
                    <div className="pl-3 mt-1 space-y-1 border-l border-slate-800/60 ml-5">
                      {item.dropdown.map(sub => {
                        if (sub.permission && !hasPermission(sub.permission)) return null;
                        const isSubActive = activeTab === sub.id;

                        return (
                          <button
                            key={sub.id}
                            onClick={() => handleTabClick(sub.id)}
                            className={`w-full text-left py-1.5 pl-3 pr-2 flex items-center transition-colors cursor-pointer rounded-lg text-xs font-medium ${isSubActive
                                ? "text-blue-400 font-semibold bg-blue-600/5 shadow-[inset_0_0_8px_rgba(59,130,246,0.05)]"
                                : "text-slate-400 hover:text-white hover:bg-slate-800/20"
                              }`}
                          >
                            <span className={`mr-2 font-mono ${isSubActive ? "text-blue-500" : "text-slate-700"}`}>•</span>
                            <span className="font-mono">{sub.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {/* Sidebar Footer Signout */}
          {isCollapsed ? (
            <div className="p-4 border-t border-[#334155]/60 bg-[#0A0F1D] flex flex-col items-center gap-4">
              <button
                onClick={() => setIsCollapsed(false)}
                className="p-2 rounded-lg bg-[#1E293B] border border-slate-850 text-slate-400 hover:text-white transition-colors"
                title="Expand Sidebar"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
              <button
                onClick={logout}
                className="p-2 rounded-lg text-red-400 hover:text-red-300 hover:bg-red-500/10 transition-colors"
                title="Sign Out Securely"
              >
                <LogOut className="w-4 h-4 shrink-0" />
              </button>
            </div>
          ) : (
            <div className="p-4 border-t border-[#334155]/60 bg-[#0A0F1D]">
              <button
                onClick={logout}
                className="w-full flex items-center gap-3 px-4 h-11 rounded-lg text-xs font-semibold text-red-400 hover:text-red-300 hover:bg-red-500/10 transition-all cursor-pointer"
              >
                <LogOut className="w-4 h-4 shrink-0" />
                Sign Out Securely
              </button>
            </div>
          )}
        </aside>

        {/* Mobile menu overlay */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden bg-slate-950/80 backdrop-blur-sm">
            <div className="w-64 bg-[#0F172A] p-6 flex flex-col h-full border-r border-[#334155] font-sans">
              <div className="flex justify-between items-center pb-6 border-b border-slate-800 mb-6">
                <Logo />
                <button onClick={() => setMobileMenuOpen(false)} className="p-1 rounded-lg text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
              </div>
              <nav className="flex-1 space-y-2 overflow-y-auto pr-1">
                {menuStructure.map(item => {
                  if (!hasAccess(item)) return null;

                  const Icon = item.icon;
                  const isGroup = !!item.dropdown;
                  const hasActiveSub = isGroup && item.dropdown.some(sub => activeTab === sub.id);
                  const isExpanded = activeDropdown === item.id;
                  const isActiveSingle = !isGroup && activeTab === item.id;

                  const handleItemClick = () => {
                    if (isGroup) {
                      setActiveDropdown(isExpanded ? null : item.id);
                    } else {
                      handleTabClick(item.id);
                      setMobileMenuOpen(false);
                    }
                  };

                  return (
                    <div key={item.id} className="space-y-1">
                      <button
                        onClick={handleItemClick}
                        className={`w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all duration-200 cursor-pointer ${isActiveSingle || hasActiveSub
                            ? "bg-blue-600/10 text-white border-l-2 border-blue-500 shadow-[0_0_15px_rgba(59,130,246,0.15)] font-semibold"
                            : "text-slate-400 hover:text-white hover:bg-slate-800/40"
                          }`}
                      >
                        <div className="flex items-center gap-3">
                          <Icon className={`w-4 h-4 shrink-0 transition-colors ${isActiveSingle || hasActiveSub ? "text-blue-400" : "text-slate-500"
                            }`} />
                          <span className="font-mono tracking-wide">{item.label}</span>
                        </div>
                        {isGroup && (
                          isExpanded
                            ? <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                            : <ChevronRight className="w-3.5 h-3.5 text-slate-500" />
                        )}
                      </button>

                      {isGroup && isExpanded && (
                        <div className="pl-3 mt-1 space-y-1 border-l border-slate-800/60 ml-5">
                          {item.dropdown.map(sub => {
                            if (sub.permission && !hasPermission(sub.permission)) return null;
                            const isSubActive = activeTab === sub.id;

                            return (
                              <button
                                key={sub.id}
                                onClick={() => {
                                  handleTabClick(sub.id);
                                  setMobileMenuOpen(false);
                                }}
                                className={`w-full text-left py-1.5 pl-3 pr-2 flex items-center transition-colors cursor-pointer rounded-lg text-xs font-medium ${isSubActive
                                    ? "text-blue-400 font-semibold bg-blue-600/5 shadow-[inset_0_0_8px_rgba(59,130,246,0.05)]"
                                    : "text-slate-400 hover:text-white hover:bg-slate-800/20"
                                  }`}
                              >
                                <span className={`mr-2 font-mono ${isSubActive ? "text-blue-500" : "text-slate-700"}`}>•</span>
                                <span className="font-mono">{sub.label}</span>
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  );
                })}
              </nav>
              <button
                onClick={logout}
                className="w-full flex items-center gap-3 px-4 h-11 rounded-lg text-sm font-semibold text-red-400 hover:bg-red-500/10 transition-colors mt-auto border-t border-slate-800 pt-4"
              >
                <LogOut className="w-4 h-4" /> Sign Out
              </button>
            </div>
          </div>
        )}

        {/* Content Container Area */}
        <div className="flex-1 flex flex-col overflow-hidden relative bg-[#020617]">

          {/* Main Dashboard Screen Viewport */}
          <main className="flex-1 overflow-y-auto">
            {children}
          </main>

        </div>

      </div>

      {/* MODAL 1: SYSTEM HEALTH OVERLAY DRAWER */}
      {showHealthPanel && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-end p-4 backdrop-blur-sm select-none">
          <div className="w-full max-w-md bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative h-[90vh] flex flex-col justify-between">
            <button
              onClick={() => setShowHealthPanel(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <div>
              <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-semibold">Diagnostic Subsystems</span>
              <h3 className="text-lg font-bold text-white mt-1 mb-6 flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-400 animate-pulse" /> SOC Health & Diagnostics
              </h3>

              <div className="space-y-4">
                <div className="flex justify-between items-center p-3 rounded bg-slate-900 border border-slate-850">
                  <span className="text-xs text-slate-300 font-mono">FastAPI Prediction Core</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-[10px] font-mono font-bold text-emerald-400 border border-emerald-500/20">ONLINE</span>
                </div>
                <div className="flex justify-between items-center p-3 rounded bg-slate-900 border border-slate-850">
                  <span className="text-xs text-slate-300 font-mono">MySQL Database Server</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-[10px] font-mono font-bold text-emerald-400 border border-emerald-500/20">CONNECTED</span>
                </div>
                <div className="flex justify-between items-center p-3 rounded bg-slate-900 border border-slate-850">
                  <span className="text-xs text-slate-300 font-mono">Express.js API Gateway</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-[10px] font-mono font-bold text-emerald-400 border border-emerald-500/20">OPTIMAL</span>
                </div>
                <div className="flex justify-between items-center p-3 rounded bg-slate-900 border border-slate-850">
                  <span className="text-xs text-slate-300 font-mono">Nodemailer SMTP Service</span>
                  <span className="px-2 py-0.5 rounded bg-yellow-500/15 text-[10px] font-mono font-bold text-yellow-400 border border-yellow-500/20">SIMULATED</span>
                </div>
                <div className="flex justify-between items-center p-3 rounded bg-slate-900 border border-slate-850">
                  <span className="text-xs text-slate-300 font-mono">Memory Storage Buffer</span>
                  <span className="px-2 py-0.5 rounded bg-emerald-500/15 text-[10px] font-mono font-bold text-emerald-400 border border-emerald-500/20">9.3% UTILIZED</span>
                </div>
              </div>
            </div>

            <div className="text-center font-mono text-[9px] text-slate-500">
              Sentinel Node Gateway SOC_NODE_01 v1.0.4 build release.
            </div>
          </div>
        </div>
      )}

      {/* MODAL 2: HELP & DOCUMENTATION CENTER */}
      {showHelpModal && (
        <div className="fixed inset-0 bg-slate-950/70 z-50 flex items-center justify-center p-4 backdrop-blur-sm select-none">
          <div className="w-full max-w-lg bg-[#0F172A] border border-[#334155] rounded-xl p-6 shadow-2xl relative">
            <button
              onClick={() => setShowHelpModal(false)}
              className="absolute top-4 right-4 text-slate-400 hover:text-white p-1 rounded-lg hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
            <span className="text-[10px] font-mono text-cyan-400 uppercase tracking-widest font-semibold">Help & Documentation</span>
            <h3 className="text-lg font-bold text-white mt-1 mb-4 flex items-center gap-2">
              <HelpCircle className="w-4 h-4 text-cyan-400" /> Sentinel AI Operator Desk
            </h3>

            <div className="space-y-4 text-xs text-slate-300 leading-relaxed max-h-80 overflow-y-auto pr-2">
              <div className="space-y-1">
                <h4 className="font-bold text-white">How do Scanners operate?</h4>
                <p className="text-slate-400">Users submit URL, Email, or File payloads. The Express gateway proxies requests to the Python FastAPI microservice, where Scikit-learn Logistic Regression and Naive Bayes classifiers assign security risk values.</p>
              </div>
              <div className="space-y-1">
                <h4 className="font-bold text-white">What does Explainable AI provide?</h4>
                <p className="text-slate-400">Instead of silent blocks, Sentinel AI uses model weights and coefficients to explain exactly which characteristics (e.g. sus subdomains, IP hostnames) contributed to the malicious flag.</p>
              </div>
              <div className="space-y-1">
                <h4 className="font-bold text-white">How to manage organizational users?</h4>
                <p className="text-slate-400">Super Admins can access the User Management panel to insert new security operator records, define permission scopes, and audit login history metrics.</p>
              </div>
            </div>

            <button
              onClick={() => setShowHelpModal(false)}
              className="mt-6 w-full h-10 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold text-xs text-white transition-colors cursor-pointer"
            >
              Dismiss operator desk
            </button>
          </div>
        </div>
      )}

    </div>
  );
}
