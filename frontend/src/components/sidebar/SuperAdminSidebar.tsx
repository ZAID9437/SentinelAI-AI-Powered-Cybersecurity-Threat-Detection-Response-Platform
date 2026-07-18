import React from "react";
import { 
  LayoutDashboard, ShieldAlert, Cpu, FileSpreadsheet, Bell, Settings as SettingsIcon, 
  Users2, User as UserIcon, LogOut, ChevronLeft, ChevronRight, ChevronDown 
} from "lucide-react";

export const superAdminMenuStructure = [
  {
    label: "Dashboard",
    id: "dashboard-group",
    icon: LayoutDashboard,
    dropdown: [
      { label: "Executive Dashboard", id: "executive-dashboard" },
      { label: "Live Feed", id: "live-feed" },
      { label: "Threat Analytics", id: "threat-analytics" },
      { label: "System Health", id: "system-health" }
    ]
  },
  {
    label: "Security AI",
    id: "ai-group",
    icon: Cpu,
    dropdown: [
      { label: "AI Security Dashboard", id: "ai" },
      { label: "AI Models", id: "ai-models" },
      { label: "Explainable AI (XAI)", id: "xai-engine" },
      { label: "Threat Prediction", id: "threat-prediction" },
      { label: "AI Accuracy", id: "ai-accuracy" }
    ]
  },
  {
    label: "Threat Detection",
    id: "threats-group",
    icon: ShieldAlert,
    dropdown: [
      { label: "Vulnerability Scanner", id: "vuln-scanner" },
      { label: "User Activity Logs", id: "user-activity" },
      { label: "Login History", id: "login-history" }
    ]
  },
  {
    label: "Reports",
    id: "reports-group",
    icon: FileSpreadsheet,
    dropdown: [
      { label: "Threat Reports", id: "reports" },
      { label: "User Reports", id: "user-analytics" },
      { label: "Audit Reports", id: "audit-logs" },
      { label: "Export Reports", id: "scanner" }
    ]
  },
  {
    label: "Notifications",
    id: "all-notifications",
    icon: Bell
  },
  {
    label: "Settings",
    id: "settings-group",
    icon: SettingsIcon,
    dropdown: [
      { label: "Security Credentials", id: "security-settings" },
      { label: "SMTP Settings", id: "smtp-settings" },
      { label: "API Keys Management", id: "api-keys" },
      { label: "System Configuration", id: "sys-config" },
      { label: "DB Admin Panel", id: "db-admin" },
      { label: "Audit Trail Logs", id: "audit-logs" }
    ]
  },
  {
    label: "Organization",
    id: "roles-teams",
    icon: Users2
  },
  {
    label: "My Profile",
    id: "profile",
    icon: UserIcon
  }
];

interface SidebarProps {
  isCollapsed: boolean;
  setIsCollapsed: (val: boolean) => void;
  activeTab: string;
  handleTabClick: (id: string) => void;
  activeDropdown: string | null;
  setActiveDropdown: (id: string | null) => void;
  logout: () => void;
  hasPermission: (perm: string) => boolean;
}

export default function SuperAdminSidebar({
  isCollapsed,
  setIsCollapsed,
  activeTab,
  handleTabClick,
  activeDropdown,
  setActiveDropdown,
  logout,
  hasPermission
}: SidebarProps) {
  return (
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
              <span>🛡️</span> SENTINEL AI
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
        {superAdminMenuStructure.map(item => {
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
  );
}
