import React, { useState, useEffect } from "react";
import { useNavigate, useLocation } from "react-router-dom";
import { useAuth, API_BASE } from "../../app/context/AuthContext";
import Logo from "../Logo";
import {
  Menu, X, Search, Bell, Moon, Sun, MessageSquare, Database, Activity, Lock, Users2, HelpCircle,
  ChevronDown, ChevronRight, ChevronLeft, Shield, AlertTriangle, ShieldCheck, Check, LogOut, User as UserIcon
} from "lucide-react";
import SuperAdminSidebar, { superAdminMenuStructure } from "../sidebar/SuperAdminSidebar";

interface NotificationAlert {
  id: number;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export default function SuperAdminLayout({ children }: { children: React.ReactNode }) {
  const { user, token, role, loading, logout, hasPermission, settings } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState("dashboard");
  const [isCollapsed, setIsCollapsed] = useState(false);
  const [activeDropdown, setActiveDropdown] = useState<string | null>(null);

  const [showProfileMenu, setShowProfileMenu] = useState(false);
  const [showNotifMenu, setShowNotifMenu] = useState(false);
  const [showMessagesMenu, setShowMessagesMenu] = useState(false);
  const [showHelpModal, setShowHelpModal] = useState(false);
  const [showHealthPanel, setShowHealthPanel] = useState(false);
  const [themeMode, setThemeMode] = useState("dark");

  const [notifications, setNotifications] = useState<NotificationAlert[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const searchParams = new URLSearchParams(window.location.search);
      const urlTab = searchParams.get("tab") || "dashboard";
      setActiveTab(urlTab);
    }
  }, [location.search]);

  useEffect(() => {
    if (token) {
      fetchNotifications();
    }
  }, [token]);

  const fetchNotifications = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/notifications`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const list = await res.json();
        setNotifications(list);
        setUnreadCount(list.filter((n: any) => !n.is_read).length);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const markAsRead = async (notifId: number) => {
    try {
      const res = await fetch(`${API_BASE}/api/notifications/${notifId}/read`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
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

  const handleItemClick = (itemId: string) => {
    handleTabClick(itemId);
  };

  if (loading || !token) {
    return (
      <div className="min-h-screen bg-[#020617] flex flex-col items-center justify-center space-y-4">
        <Logo size="lg" showText={false} />
        <p className="text-xs font-mono text-slate-500">Decrypting user profile tokens...</p>
      </div>
    );
  }

  const fullAppName = settings?.site_title || "Sentinel AI";

  return (
    <div className="min-h-screen bg-[#020617] flex flex-col font-sans text-slate-100 overflow-hidden relative">
      {/* Top Navbar Header */}
      <header className="h-16 bg-[#0F172A] border-b border-[#334155]/60 flex items-center justify-between px-6 z-40 backdrop-blur-md relative select-none">
        <div className="flex items-center gap-6">
          <button
            onClick={() => setMobileMenuOpen(true)}
            className="lg:hidden p-1 rounded-lg text-slate-400 hover:text-white"
          >
            <Menu className="w-5.5 h-5.5" />
          </button>
          <div className="hidden lg:flex items-center gap-2.5">
            <Logo size="sm" showText={false} />
            <span className="font-semibold text-sm text-slate-200">{fullAppName} &gt; <span className="text-white uppercase font-mono text-xs">{activeTab}</span></span>
          </div>
        </div>

        {/* Right Nav Options */}
        <div className="flex items-center gap-4">
          <button onClick={() => setShowHealthPanel(!showHealthPanel)} className="p-2 text-slate-400 hover:text-white rounded-lg transition-colors cursor-pointer relative">
            <Activity className="w-4 h-4" />
          </button>
          <button onClick={() => setThemeMode(prev => prev === "dark" ? "light" : "dark")} className="p-2 text-slate-400 hover:text-white rounded-lg transition-colors cursor-pointer">
            {themeMode === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
          <button onClick={() => setShowHelpModal(true)} className="p-2 text-slate-400 hover:text-white rounded-lg transition-colors cursor-pointer">
            <HelpCircle className="w-4 h-4" />
          </button>

          {/* Profile Dropdown */}
          <div className="relative">
            <button onClick={() => setShowProfileMenu(!showProfileMenu)} className="flex items-center gap-2 h-9 px-2.5 rounded-lg border border-slate-800 bg-[#1E293B]/40 hover:bg-[#1E293B] transition-colors cursor-pointer">
              <div className="w-5.5 h-5.5 rounded bg-blue-500/10 border border-blue-500/20 text-blue-400 flex items-center justify-center font-bold text-xs uppercase font-mono">{user?.username ? user.username.charAt(0) : "U"}</div>
              <span className="text-xs font-semibold text-slate-350">{user?.username || "Account"}</span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
            </button>
            {showProfileMenu && (
              <div className="absolute right-0 mt-2 w-48 rounded-xl border border-slate-800 bg-[#0F172A] p-1.5 shadow-2xl z-50 text-xs font-mono">
                <button onClick={() => { handleTabClick("profile"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">My Profile</button>
                <button onClick={() => { handleTabClick("security-settings"); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer transition-colors">Account Settings</button>
                <button onClick={() => { logout(); setShowProfileMenu(false); }} className="w-full text-left px-3 py-2 text-red-400 hover:bg-red-500/10 rounded-lg cursor-pointer transition-colors">Sign Out</button>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Main Body Layout */}
      <div className="flex flex-1 overflow-hidden">
        <SuperAdminSidebar
          isCollapsed={isCollapsed}
          setIsCollapsed={setIsCollapsed}
          activeTab={activeTab}
          handleTabClick={handleTabClick}
          activeDropdown={activeDropdown}
          setActiveDropdown={setActiveDropdown}
          logout={logout}
          hasPermission={hasPermission}
        />

        {/* Dynamic Telemetry Panel View */}
        <main className="flex-1 overflow-y-auto bg-[#020617] p-6 relative">
          <div className="max-w-7xl mx-auto space-y-6">
            {children}
          </div>
        </main>
      </div>

      {/* Mobile Drawer menu */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden bg-black/60 backdrop-blur-sm">
          <div className="w-64 bg-[#0F172A] border-r border-[#334155]/60 flex flex-col p-4">
            <div className="flex justify-between items-center pb-4 border-b border-[#334155]/20">
              <span className="text-white font-bold text-sm">🛡️ SENTINEL AI</span>
              <button onClick={() => setMobileMenuOpen(false)} className="p-1 text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
            </div>
            <div className="flex-grow py-4 overflow-y-auto space-y-2">
              {superAdminMenuStructure.map(item => (
                <div key={item.id}>
                  <button onClick={() => handleItemClick(item.id)} className="w-full text-left py-2 px-3 text-slate-300 hover:text-white text-xs">{item.label}</button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
