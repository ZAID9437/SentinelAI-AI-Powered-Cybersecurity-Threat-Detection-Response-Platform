import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../../context/AuthContext";
import {
  User, Shield, Lock, Laptop, Key, Bell, Sliders, Activity, Cpu, FileText, Download,
  Trash2, RefreshCw, Upload, Eye, EyeOff, Plus, Trash, Check, CheckCircle2,
  AlertTriangle, Copy, Settings, Calendar, Globe, Database, ArrowUpRight,
  Info, ShieldCheck, Mail, ShieldAlert, Wifi, Smartphone, CheckSquare, X, Play
} from "lucide-react";

export default function ProfilePanel() {
  const { token, user, updateProfile } = useAuth();

  // Telemetry state
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: "success" | "error" | "info" } | null>(null);

  // Profile Edit modal inputs
  const [showEditModal, setShowEditModal] = useState(false);
  const [fullname, setFullname] = useState("Zaid Mansuri");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("+91 98765 43210");
  const [dept, setDept] = useState("SOC Threat Intelligence Operations");
  const [username, setUsername] = useState("");
  const [organization, setOrganization] = useState("Sentinel AI Technologies");

  // Password reset modal states
  const [showPasswordModal, setShowPasswordModal] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  // API Key creation
  const [showApiKeyModal, setShowApiKeyModal] = useState(false);
  const [newKeyName, setNewKeyName] = useState("");

  // 2FA modal
  const [show2faModal, setShow2faModal] = useState(false);
  const [backupCodes, setBackupCodes] = useState<string[]>([]);

  // Toggles for active tabs / views
  const [notificationSettings, setNotificationSettings] = useState<any>({});
  const [personalPreferences, setPersonalPreferences] = useState<any>({});

  useEffect(() => {
    if (token) {
      loadTelemetryData();
    }
  }, [token]);

  const loadTelemetryData = async () => {
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const res = await fetch(`${API_BASE}/api/profile/telemetry`, { headers });
      if (res.ok) {
        const payload = await res.json();
        setData(payload);
        setEmail(payload.profile.email);
        setFullname(payload.profile.fullname);
        setPhone(payload.profile.phone);
        setDept(payload.profile.department);
        setUsername(payload.profile.username);
        setOrganization(payload.profile.organization);
        setNotificationSettings(payload.notificationPreferences);
        setPersonalPreferences(payload.preferences);
      } else {
        triggerToast("Failed to retrieve profile data feed.", "error");
      }
    } catch (e) {
      console.error(e);
      triggerToast("Error communicating with authentication server.", "error");
    } finally {
      setLoading(false);
    }
  };

  const triggerToast = (msg: string, type: "success" | "error" | "info" = "success") => {
    setToast({ message: msg, type });
    setTimeout(() => setToast(null), 4000);
  };

  const fileInputRef = React.useRef<HTMLInputElement>(null);

  // Action: Save profile details
  const handleUpdateProfileDetails = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/users/profile`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({
          fullname,
          username,
          phone,
          department: dept,
          organization
        })
      });
      if (res.ok) {
        triggerToast("Profile details updated successfully.", "success");
        setShowEditModal(false);
        loadTelemetryData();
      } else {
        triggerToast("Failed to update profile settings.", "error");
      }
    } catch (err) {
      triggerToast("Error updating profile settings.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Upload Profile Photo
  const handleUploadPhoto = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    if (file.size > 5 * 1024 * 1024) {
      triggerToast("Image file size must be smaller than 5MB.", "error");
      return;
    }

    const formData = new FormData();
    formData.append("avatar", file);

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/upload-photo`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`
        },
        body: formData
      });
      if (res.ok) {
        triggerToast("Profile photo updated successfully.", "success");
        loadTelemetryData();
      } else {
        const error = await res.json();
        triggerToast(error.detail || "Failed to upload image.", "error");
      }
    } catch (err) {
      triggerToast("Error uploading profile photo.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Remove Profile Photo
  const handleRemovePhoto = async () => {
    if (!window.confirm("Permanently remove your profile photo and restore default avatar?")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/upload-photo`, {
        method: "DELETE",
        headers: {
          Authorization: `Bearer ${token}`
        }
      });
      if (res.ok) {
        triggerToast("Profile photo removed successfully.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to remove profile photo.", "error");
      }
    } catch (err) {
      triggerToast("Error removing profile photo.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Change Password
  const handleChangePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmPassword) {
      triggerToast("New passwords do not match.", "error");
      return;
    }

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/change-password`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ currentPassword, newPassword })
      });
      if (res.ok) {
        triggerToast("Security credentials rotated successfully.", "success");
        setShowPasswordModal(false);
        setNewPassword("");
        setConfirmPassword("");
        setCurrentPassword("");
        loadTelemetryData();
      } else {
        const error = await res.json();
        triggerToast(error.detail || "Failed to rotate credentials.", "error");
      }
    } catch (err) {
      triggerToast("Error updating credential key.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Generate API Key
  const handleGenerateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/api-keys/generate`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ keyName: newKeyName })
      });

      if (res.ok) {
        const result = await res.json();
        triggerToast(`API key "${newKeyName}" generated successfully.`, "success");
        window.alert(`Copy your new API Key. It will NOT be shown again:\n\n${result.key}`);
        setShowApiKeyModal(false);
        setNewKeyName("");
        loadTelemetryData();
      } else {
        triggerToast("Failed to generate API Key.", "error");
      }
    } catch (err) {
      triggerToast("Error generating access credential.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Revoke API Key
  const handleRevokeApiKey = async (keyId: number) => {
    if (!window.confirm("Permanently wipe this API access credential? Inbound API endpoints using it will fail.")) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/api-keys/${keyId}/revoke`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("API key successfully revoked.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to revoke API key.", "error");
      }
    } catch (err) {
      triggerToast("Error revoking access key.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Revoke device session
  const handleRevokeDevice = async (deviceId: number) => {
    if (!window.confirm("Force logout and invalidate session on this trusted device?")) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/devices/${deviceId}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Device session terminated.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to terminate device session.", "error");
      }
    } catch (err) {
      triggerToast("Error invalidating device token.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Generate backup codes & Toggle 2FA
  const handleEnable2FA = async () => {
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/mfa/enable`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const result = await res.json();
        setBackupCodes(result.codes);
        setShow2faModal(true);
        window.alert(`Google Authenticator secret: ${result.secret}\n\nScan QR Code or enter secret in Google Authenticator app.`);
        loadTelemetryData();
      } else {
        triggerToast("Failed to configure 2FA.", "error");
      }
    } catch (err) {
      triggerToast("Error configuring 2-Factor Authentication.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const handleDisable2FA = async () => {
    if (!window.confirm("Permanently deactivate 2-Factor Authentication? Account security will be reduced.")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/mfa/disable`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("2FA has been successfully deactivated.", "info");
        loadTelemetryData();
      } else {
        triggerToast("Failed to disable 2FA.", "error");
      }
    } catch (err) {
      triggerToast("Error deactivating 2-Factor Authentication.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const handleSendEmailVerification = async () => {
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/email/verify-send`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("Verification link sent. Click link to confirm.", "success");
        const confirmRes = await fetch(`${API_BASE}/api/profile/email/verify-confirm`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` }
        });
        if (confirmRes.ok) {
          triggerToast("Email address verified successfully!", "success");
          loadTelemetryData();
        }
      } else {
        triggerToast("Failed to send verification email.", "error");
      }
    } catch (err) {
      triggerToast("Error sending verification email.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const handleSendPhoneVerification = async () => {
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/phone/verify-send`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const payload = await res.json();
        const code = window.prompt(`${payload.message}\n\nEnter the 6-digit OTP code to verify phone number:`);
        if (code) {
          const confirmRes = await fetch(`${API_BASE}/api/profile/phone/verify-confirm`, {
            method: "POST",
            headers: { Authorization: `Bearer ${token}` }
          });
          if (confirmRes.ok) {
            triggerToast("Phone number verified successfully!", "success");
            loadTelemetryData();
          } else {
            triggerToast("Invalid OTP code.", "error");
          }
        }
      } else {
        triggerToast("Failed to dispatch phone OTP.", "error");
      }
    } catch (err) {
      triggerToast("Error sending phone OTP.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const handleRevokeAllSessions = async () => {
    if (!window.confirm("Force logout all remote administrative active session nodes globally?")) return;
    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/sessions/revoke-all`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        triggerToast("All remote sessions successfully terminated.", "success");
        loadTelemetryData();
      } else {
        triggerToast("Failed to revoke remote sessions.", "error");
      }
    } catch (err) {
      triggerToast("Error terminating remote sessions.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  const handleDeleteAccount = async () => {
    const password = window.prompt("WARNING: Deleting this Super Admin account will disable platform access. Enter your password to authorize deletion:");
    if (!password) return;

    try {
      setActionLoading(true);
      const res = await fetch(`${API_BASE}/api/profile/delete-account`, {
        method: "DELETE",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ password })
      });
      if (res.ok) {
        triggerToast("Account soft deleted successfully.", "success");
        setTimeout(() => {
          window.location.href = "/";
        }, 1000);
      } else {
        const error = await res.json();
        triggerToast(error.detail || "Authentication check failed.", "error");
      }
    } catch (err) {
      triggerToast("Error deleting operator account.", "error");
    } finally {
      setActionLoading(false);
    }
  };

  // Action: Toggle preference settings
  const handleTogglePref = async (prefKey: string) => {
    const nextVal = !notificationSettings[prefKey];
    setNotificationSettings((prev: any) => ({ ...prev, [prefKey]: nextVal }));
    try {
      await fetch(`${API_BASE}/api/users/profile`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ [prefKey]: nextVal })
      });
      triggerToast("Notification configuration updated.", "success");
    } catch (err) {
      console.error(err);
    }
  };

  const handlePreferencesChange = async (key: string, val: string) => {
    setPersonalPreferences((prev: any) => ({ ...prev, [key]: val }));
    try {
      const res = await fetch(`${API_BASE}/api/users/profile`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`
        },
        body: JSON.stringify({ [key]: val })
      });
      if (res.ok) {
        triggerToast(`Preference "${key}" updated successfully.`, "success");
        loadTelemetryData();
      }
    } catch (err) {
      console.error(err);
    }
  };

  const handleExportProfile = async (format: string) => {
    triggerToast(`Compiling account parameters. Packing details to ${format}...`, "info");
    try {
      const type = format.toUpperCase() === "ZIP" ? "pdf" : format.toLowerCase();
      const res = await fetch(`${API_BASE}/api/profile/export/${type}`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `sentinel_profile_${data?.profile?.username || "operator"}.${type}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
        triggerToast(`Account profile data exported successfully as ${format}.`, "success");
      } else {
        triggerToast("Failed to compile profile export file.", "error");
      }
    } catch (err) {
      console.error(err);
      triggerToast("Error exporting profile data.", "error");
    }
  };

  // 1. Sync visual theme class modifiers to HTML document element in real-time
  useEffect(() => {
    if (typeof document !== "undefined") {
      const root = document.documentElement;
      root.classList.remove("theme-light", "theme-glass");
      if (personalPreferences.theme === "Light Mode Theme") {
        root.classList.add("theme-light");
      } else if (personalPreferences.theme === "Glassmorphic Mode") {
        root.classList.add("theme-glass");
      }
    }
  }, [personalPreferences.theme]);

  // 2. Sync auto-refresh polling intervals based on feed refresh preferences
  useEffect(() => {
    const val = personalPreferences.auto_refresh;
    if (!val || val === "Disable Auto Refresh") return;
    let ms = 30000;
    if (val === "1 Minute") ms = 60000;
    if (val === "5 Minutes") ms = 300000;

    const timer = setInterval(() => {
      loadTelemetryData();
    }, ms);
    return () => clearInterval(timer);
  }, [personalPreferences.auto_refresh]);

  // 3. Dynamic date formatter reflecting selected date layout pattern
  const formatDateByPreference = (dateStr: any) => {
    if (!dateStr) return "";
    const d = new Date(dateStr);
    if (isNaN(d.getTime())) return dateStr;
    const fmt = personalPreferences.date_format || "DD-MM-YYYY";
    const dd = String(d.getDate()).padStart(2, '0');
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const yyyy = d.getFullYear();
    if (fmt === "YYYY-MM-DD") return `${yyyy}-${mm}-${dd}`;
    if (fmt === "MM/DD/YYYY") return `${mm}/${dd}/${yyyy}`;
    return `${dd}-${mm}-${yyyy}`;
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center py-40 space-y-4">
        <RefreshCw className="w-10 h-10 text-cyan-400 animate-spin" />
        <div className="text-slate-400 text-xs font-mono tracking-widest uppercase animate-pulse">
          Loading Security Identity Center...
        </div>
      </div>
    );
  }

  const profile = data?.profile || {};
  const summary = data?.summary || {};
  const security = data?.securitySettings || {};
  const devices = data?.devices || [];
  const logins = data?.logins || [];
  const apiKeys = data?.apiKeys || [];
  const activities = data?.activities || [];
  const insights = data?.aiInsights || {};

  return (
    <div className="space-y-6">

      {/* Toast alert popup */}
      {toast && (
        <div className={`fixed bottom-6 right-6 z-55 flex items-center space-x-3 px-4 py-3 rounded-lg border shadow-lg font-mono text-xs animate-bounce
          ${toast.type === "success" ? "bg-emerald-950/90 border-emerald-500/30 text-emerald-400" :
            toast.type === "error" ? "bg-red-950/90 border-red-500/30 text-red-400" :
              "bg-blue-950/90 border-blue-500/30 text-blue-400"}`}
        >
          <CheckCircle2 className="w-4 h-4" />
          <span>{toast.message}</span>
        </div>
      )}

      {/* 🔷 1) PAGE HEADER */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between border-b border-slate-800/80 pb-5 space-y-4 md:space-y-0">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2.5">
            <User className="w-7 h-7 text-cyan-400" /> Account Settings
          </h1>
          <p className="text-slate-400 text-xs mt-1 font-mono">
            Dashboard / Account / My Profile
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          <button
            onClick={() => setShowEditModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
          >
            Edit Profile
          </button>

          <button
            onClick={() => setShowPasswordModal(true)}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-white transition-all cursor-pointer"
          >
            Change Password
          </button>

          <button
            onClick={() => handleExportProfile("PDF")}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            Download Profile
          </button>

          <button
            onClick={loadTelemetryData}
            className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 transition-all cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" /> Refresh
          </button>
        </div>
      </div>

      {/* Profile Container Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">

        {/* Left Column: Profile Card & AI insights */}
        <div className="space-y-6 lg:col-span-1">

          {/* 🔷 2) PROFILE OVERVIEW CARD */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-5 backdrop-blur-md space-y-5 font-mono text-xs relative overflow-hidden">
            {/* Live Indicator Status */}
            <div className="absolute top-4 right-4 flex items-center space-x-1.5">
              <span className="w-2.5 h-2.5 bg-emerald-500 rounded-full animate-ping" />
              <span className="text-emerald-400 font-bold uppercase text-[9px] tracking-wider">Online Status</span>
            </div>

            <div className="flex flex-col items-center text-center space-y-3 pb-4 border-b border-slate-850">
              <div className="relative group select-none">
                <input
                  type="file"
                  ref={fileInputRef}
                  className="hidden"
                  accept=".jpg,.jpeg,.png,.webp"
                  onChange={handleUploadPhoto}
                />
                {profile.avatar_url ? (
                  <img
                    src={profile.avatar_url}
                    alt="Profile"
                    className="w-20 h-20 rounded-full border border-cyan-500 object-cover cursor-pointer"
                    onClick={() => fileInputRef.current?.click()}
                  />
                ) : (
                  <div
                    onClick={() => fileInputRef.current?.click()}
                    className="w-20 h-20 rounded-full border border-cyan-500 bg-slate-900 flex items-center justify-center text-cyan-400 text-xl font-bold uppercase cursor-pointer"
                  >
                    {profile.username?.substring(0, 2) || "SA"}
                  </div>
                )}
                <div 
                  onClick={() => fileInputRef.current?.click()}
                  className="absolute inset-0 rounded-full bg-black/60 opacity-0 group-hover:opacity-100 flex items-center justify-center transition-opacity cursor-pointer"
                >
                  <Upload className="w-4 h-4 text-white" />
                </div>
              </div>
              <div>
                <h3 className="text-white font-bold text-sm">{fullname}</h3>
                <span className="text-[10px] text-cyan-400 uppercase font-bold">{profile.role}</span>
              </div>
            </div>

            <div className="space-y-2.5 pt-1">
              <div className="flex justify-between"><span className="text-slate-500">Username:</span><span className="text-slate-200">{profile.username}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Email:</span><span className="text-slate-200">{profile.email}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Phone:</span><span className="text-slate-200">{phone}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Department:</span><span className="text-slate-200 text-right truncate max-w-[150px]" title={profile.department}>{dept}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Employee ID:</span><span className="text-slate-200 font-bold">{profile.employee_id}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Organization:</span><span className="text-slate-200">{profile.organization}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Status:</span><span className="text-emerald-400 font-bold">{profile.status}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Joined Date:</span><span className="text-slate-200">{formatDateByPreference(profile.joined)}</span></div>
              <div className="flex justify-between"><span className="text-slate-500">Last Login:</span><span className="text-slate-200 text-right truncate max-w-[150px]" title={profile.last_login}>{profile.last_login}</span></div>
            </div>

            <div className="pt-2 border-t border-slate-850 flex gap-2">
              <button
                onClick={() => fileInputRef.current?.click()}
                className="flex-1 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 text-center transition-colors cursor-pointer"
              >
                Upload Photo
              </button>
              <button
                onClick={handleRemovePhoto}
                className="py-2 px-3 rounded bg-slate-900 border border-slate-800 hover:border-red-500/25 text-rose-500 transition-colors cursor-pointer"
              >
                Remove
              </button>
            </div>
          </div>

          {/* 🤖 11) AI PROFILE SECURITY ADVISOR */}
          <div className="p-5 rounded-xl border border-indigo-500/20 bg-gradient-to-br from-indigo-950/20 via-slate-950/60 to-indigo-950/20 backdrop-blur-md space-y-4 font-mono text-xs relative overflow-hidden">
            <div className="absolute -right-12 -bottom-12 w-24 h-24 rounded-full bg-indigo-500/10 blur-xl" />

            <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
              <Cpu className="w-4.5 h-4.5 text-indigo-400" /> AI Security Advisor
            </h3>

            <div className="grid grid-cols-2 gap-3 text-center">
              <div className="p-3.5 rounded bg-slate-900/40 border border-slate-850">
                <div className="text-[9px] text-slate-400 uppercase">Advisor Score</div>
                <div className="text-xl font-bold text-indigo-400 mt-1">{insights.securityScore}/100</div>
              </div>
              <div className="p-3.5 rounded bg-slate-900/40 border border-slate-850">
                <div className="text-[9px] text-slate-400 uppercase">Account Health</div>
                <div className="text-xl font-bold text-emerald-400 mt-1">{insights.accountHealth}</div>
              </div>
            </div>

            <div className="space-y-3 pt-2">
              <span className="text-[10px] text-slate-400 uppercase font-bold tracking-wider">AI Security Audits & Suggestions:</span>
              <ul className="space-y-2">
                {insights.recs?.map((rec: string, i: number) => (
                  <li key={i} className="flex gap-2 text-[10.5px] leading-relaxed text-slate-355">
                    <Info className="w-3.5 h-3.5 text-indigo-400 shrink-0 mt-0.5" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

        </div>

        {/* Right Column: Account settings panels */}
        <div className="space-y-6 lg:col-span-2">

          {/* 🔷 3) ACCOUNT SUMMARY CARDS */}
          <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
            {[
              { label: "Trusted Devices", value: summary.trustedDevices, icon: Laptop, color: "text-cyan-400", bg: "bg-cyan-500/5 border-cyan-500/10" },
              { label: "Active Sessions", value: summary.activeSessions, icon: Wifi, color: "text-blue-400", bg: "bg-blue-500/5 border-blue-500/10" },
              { label: "API Keys", value: summary.apiKeysCount, icon: Key, color: "text-indigo-400", bg: "bg-indigo-500/5 border-indigo-500/10" },
              { label: "Scans Performed", value: summary.scansPerformed, icon: Activity, color: "text-amber-400", bg: "bg-amber-500/5 border-amber-500/10" },
              { label: "Reports Generated", value: summary.reportsGenerated, icon: FileText, color: "text-emerald-400", bg: "bg-emerald-500/5 border-emerald-500/10" },
              { label: "Recent Alerts", value: summary.notificationsCount, icon: Bell, color: "text-rose-455", bg: "bg-rose-500/5 border-rose-500/10" }
            ].map((s, idx) => {
              const Icon = s.icon;
              return (
                <div key={idx} className={`p-4 rounded-xl border ${s.bg} backdrop-blur-md flex flex-col justify-between hover:scale-[1.02] transition-transform`}>
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] text-slate-400 font-mono uppercase tracking-wider">{s.label}</span>
                    <Icon className={`w-4 h-4 ${s.color}`} />
                  </div>
                  <div className="text-xl font-bold text-white mt-3 font-mono">
                    {s.value ?? 0}
                  </div>
                </div>
              );
            })}
          </div>

          {/* 🔷 4) ACCOUNT SECURITY */}
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4 font-mono text-xs">
            <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
              <Lock className="w-4.5 h-4.5 text-cyan-400" /> Account Security Configuration
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pb-4 border-b border-slate-850">
              <div className="space-y-3">
                <div className="flex justify-between border-b border-slate-900 pb-1.5">
                  <span className="text-slate-500">MFA Status:</span>
                  {security.mfaEnabled ? (
                    <span className="text-emerald-400 font-bold flex items-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5" /> Authenticator Enabled
                    </span>
                  ) : (
                    <span className="text-amber-500 font-bold flex items-center gap-1">
                      <ShieldAlert className="w-3.5 h-3.5" /> Disabled
                    </span>
                  )}
                </div>
                <div className="flex justify-between border-b border-slate-900 pb-1.5"><span className="text-slate-500">Password Status:</span><span className="text-slate-355">{security.passwordStatus}</span></div>
                <div className="flex justify-between border-b border-slate-900 pb-1.5"><span className="text-slate-500">Recovery Address:</span><span className="text-slate-355">{security.recoveryEmail}</span></div>
              </div>
              <div className="space-y-3">
                <div className="flex justify-between border-b border-slate-900 pb-1.5">
                  <span className="text-slate-500">Email Verification:</span>
                  {security.emailVerified ? (
                    <span className="text-emerald-400 font-bold uppercase text-[10px]">Verified</span>
                  ) : (
                    <button
                      onClick={handleSendEmailVerification}
                      className="text-cyan-400 hover:underline font-bold uppercase text-[10px] bg-transparent border-0 cursor-pointer"
                    >
                      Verify Email
                    </button>
                  )}
                </div>
                <div className="flex justify-between border-b border-slate-900 pb-1.5">
                  <span className="text-slate-500">Phone Verification:</span>
                  {security.phoneVerified ? (
                    <span className="text-emerald-400 font-bold uppercase text-[10px]">Verified</span>
                  ) : (
                    <button
                      onClick={handleSendPhoneVerification}
                      className="text-cyan-400 hover:underline font-bold uppercase text-[10px] bg-transparent border-0 cursor-pointer"
                    >
                      Verify Phone
                    </button>
                  )}
                </div>
                <div className="flex justify-between border-b border-slate-900 pb-1.5"><span className="text-slate-500">Backup Codes:</span><span className="text-slate-355">{security.backupCodesStatus}</span></div>
              </div>
            </div>

            <div className="flex flex-wrap gap-2 pt-1 select-none">
              {security.mfaEnabled ? (
                <button
                  onClick={handleDisable2FA}
                  className="px-3.5 py-2 rounded bg-red-950/40 border border-red-500/20 hover:bg-red-950/60 text-red-400 font-bold transition-all shadow-lg cursor-pointer"
                >
                  Deactivate Authenticator
                </button>
              ) : (
                <button
                  onClick={handleEnable2FA}
                  className="px-3.5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
                >
                  Configure Authenticator App
                </button>
              )}
              <button
                onClick={() => setShowPasswordModal(true)}
                className="px-3.5 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 font-bold transition-all cursor-pointer"
              >
                Change Security Key
              </button>
              <button
                onClick={handleEnable2FA}
                className="px-3.5 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-355 font-bold transition-all cursor-pointer"
              >
                Generate Backup Codes
              </button>
            </div>
          </div>

          {/* 🔷 5) LOGIN DEVICES */}
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4 font-mono text-xs">
            <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
              <Laptop className="w-4.5 h-4.5 text-cyan-400" /> Authorized Hardware Devices & Sessions
            </h3>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-900/40 border-b border-slate-800 text-slate-400 select-none">
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Device OS</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Browser</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">IP Address</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Location</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Last Active</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 text-slate-355">
                  {devices.map((dev: any, i: number) => (
                    <tr key={i} className="hover:bg-slate-900/20">
                      <td className="p-3 font-bold text-slate-200">{dev.device_name}</td>
                      <td className="p-3 text-slate-400">{dev.browser}</td>
                      <td className="p-3">{dev.ip_address}</td>
                      <td className="p-3">{dev.location}</td>
                      <td className="p-3">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border uppercase
                          ${dev.status === 'Current' ? 'bg-cyan-500/10 border-cyan-500/20 text-cyan-400' : 'bg-slate-850 border-slate-800 text-slate-400'}`}>
                          {dev.last_active}
                        </span>
                      </td>
                      <td className="p-3 text-right">
                        {dev.status !== "Current" ? (
                          <button
                            onClick={() => handleRevokeDevice(dev.id)}
                            className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-rose-500/30 text-rose-500 transition-colors cursor-pointer"
                            title="Wipe Session"
                          >
                            Remove Device
                          </button>
                        ) : (
                          <span className="text-[10px] text-slate-500 font-bold select-none">Active</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 7) API KEYS & ACCESS TOKENS */}
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4 font-mono text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Key className="w-4.5 h-4.5 text-indigo-400" /> Personal API Access Tokens
              </h3>
              <button
                onClick={() => setShowApiKeyModal(true)}
                className="flex items-center gap-1 px-3 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-bold transition-all cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" /> Generate API Key
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="bg-slate-900/40 border-b border-slate-800 text-slate-400 select-none">
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Key Label</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Token Signature</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Permissions</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider">Created</th>
                    <th className="p-3 uppercase text-[10px] font-bold tracking-wider text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850 text-slate-355">
                  {apiKeys.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="p-6 text-center text-slate-500">
                        No active API access tokens found.
                      </td>
                    </tr>
                  ) : (
                    apiKeys.map((key: any, i: number) => (
                      <tr key={i} className="hover:bg-slate-900/20">
                        <td className="p-3 font-bold text-slate-200">{key.key_name}</td>
                        <td className="p-3 text-slate-400 font-mono">`sn_live_***{key.api_key?.slice(-4)}`</td>
                        <td className="p-3">
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 uppercase text-[9px] border border-slate-700">
                            {key.permissions}
                          </span>
                        </td>
                        <td className="p-3 text-slate-500">{new Date(key.created_at).toLocaleDateString()}</td>
                        <td className="p-3 text-right">
                          <button
                            onClick={() => handleRevokeApiKey(key.id)}
                            className="px-2 py-1 rounded bg-slate-900 border border-slate-800 hover:border-red-500/30 text-rose-500 transition-colors cursor-pointer"
                            title="Revoke access"
                          >
                            Revoke Key
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* 🔷 8 & 9) PREFERENCES & ALERTS SETTINGS */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono text-xs">
            {/* Alerts Switches */}
            <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Bell className="w-4.5 h-4.5 text-cyan-400" /> Alert Preferences
              </h3>

              <div className="space-y-3.5 select-none">
                {[
                  { key: "emailAlerts", label: "Email Alerts / Dispatches", desc: "Receive real-time security events to email" },
                  { key: "smsAlerts", label: "SMS Alerts Automation", desc: "Deliver notifications to verified phone" },
                  { key: "pushNotifications", label: "Browser Push Alerts", desc: "Render desktop alerts without reload" },
                  { key: "aiNotifications", label: "AI Predictions", desc: "Analyse and report predictive models anomalies" },
                  { key: "threatAlerts", label: "Threat Detection Warning", desc: "Enable immediate triggers on critical vectors" },
                  { key: "weeklyReports", label: "Weekly Security Digests", desc: "Weekly compilation of scan telemetry archives" }
                ].map((pref, i) => (
                  <div key={i} className="flex items-center justify-between">
                    <div>
                      <div className="text-slate-200 font-bold">{pref.label}</div>
                      <div className="text-[10px] text-slate-500 mt-0.5">{pref.desc}</div>
                    </div>
                    <button
                      onClick={() => handleTogglePref(pref.key)}
                      className={`w-10 h-5.5 rounded-full p-0.5 transition-colors cursor-pointer flex items-center
                        ${notificationSettings[pref.key] ? 'bg-cyan-600 justify-end' : 'bg-slate-800 justify-start'}`}
                    >
                      <span className="w-4 h-4 rounded-full bg-white shadow" />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            {/* Personal Customizations */}
            <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Sliders className="w-4.5 h-4.5 text-indigo-400" /> Environment Settings
              </h3>

              <div className="space-y-4">
                {[
                  { key: "theme", label: "Interface Style", options: ["Dark System Theme", "Light Mode Theme", "Glassmorphic Mode"] },
                  { key: "language", label: "System Language", options: ["English (US)", "Gujarati (ગુજરાતી)", "Hindi (हिन्दी)", "Spanish (Español)"] },
                  { key: "timezone", label: "Display Timezone", options: ["Asia/Kolkata (IST)", "UTC / Zulu Zone", "America/New_York (EST)"] },
                  { key: "date_format", label: "Date Presentation Format", options: ["DD-MM-YYYY", "YYYY-MM-DD", "MM/DD/YYYY"] },
                  { key: "layout", label: "Dashboard Structure Layout", options: ["Compact Dashboard Grid", "Wide Threat Feed", "Executive Summary Block"] },
                  { key: "auto_refresh", label: "Feed Refresh Threshold", options: ["30 Seconds", "1 Minute", "5 Minutes", "Disable Auto Refresh"] }
                ].map((pref, i) => (
                  <div key={i} className="space-y-1">
                    <label className="text-slate-400 uppercase text-[9px] tracking-wider block font-bold">{pref.label}</label>
                    <select
                      value={personalPreferences[pref.key] || pref.options[0]}
                      onChange={(e) => handlePreferencesChange(pref.key, e.target.value)}
                      className="w-full px-3 py-2 rounded bg-slate-900 border border-slate-800 text-white focus:outline-none focus:border-indigo-500/50 cursor-pointer"
                    >
                      {pref.options.map((opt, o) => (
                        <option key={o} value={opt}>{opt}</option>
                      ))}
                    </select>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* 🔷 6 & 10) LOGIN HISTORY & ACTIVITY LEDGER */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 font-mono text-xs">
            {/* Logins Timeline */}
            <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Globe className="w-4.5 h-4.5 text-cyan-400" /> Past Authentication History
              </h3>

              <div className="space-y-3 max-h-64 overflow-y-auto pr-1">
                {logins.map((lg: any, i: number) => (
                  <div key={i} className="flex justify-between items-start p-2.5 rounded bg-slate-900/40 border border-slate-850">
                    <div className="space-y-1">
                      <div className="text-slate-200 font-bold flex items-center gap-1.5">
                        <span>{lg.location}</span>
                        <span className="text-[9px] text-slate-500">({lg.ip_address})</span>
                      </div>
                      <p className="text-[10px] text-slate-400">{lg.browser} on {lg.os}</p>
                    </div>
                    <div className="text-right space-y-1.5">
                      <div className="text-[10px] text-slate-500">{lg.date} {lg.time}</div>
                      <span className="px-1.5 py-0.2 rounded bg-emerald-500/10 text-emerald-400 text-[9px] font-bold uppercase border border-emerald-500/25">SUCCESS</span>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Account Logs */}
            <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Activity className="w-4.5 h-4.5 text-indigo-400" /> Account Audit Activity Trail
              </h3>

              <div className="space-y-3.5 max-h-64 overflow-y-auto pr-1">
                {activities.length === 0 ? (
                  <div className="text-slate-500 text-center py-8">No recent activities logs.</div>
                ) : (
                  activities.map((act: any, i: number) => (
                    <div key={i} className="flex gap-2.5 text-[11px] leading-relaxed text-slate-355">
                      <CheckCircle2 className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
                      <div>
                        <strong>{act.action}:</strong> <span className="text-slate-400">{act.details}</span>
                        <div className="text-[9px] text-slate-500 mt-0.5">{new Date(act.timestamp).toLocaleString()}</div>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* 🔷 12) PROFILE DOCUMENTS & EXPORTS */}
          <div className="p-5 rounded-xl border border-slate-800 bg-slate-950/60 backdrop-blur-md space-y-4 font-mono text-xs">
            <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
              <FileText className="w-4.5 h-4.5 text-indigo-400" /> Profile Reports & Verification Certificates
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {[
                { name: "SuperAdmin Security Verification Certificate", format: "PDF Sign Seal Pass" },
                { name: "Full Account Settings & Parameters Backup JSON", format: "JSON Data Model" },
                { name: "Comprehensive Access Activity Audit Ledger", format: "CSV Audit Record" }
              ].map((doc, i) => (
                <div key={i} className="p-3.5 rounded-lg bg-slate-900/40 border border-slate-850 flex items-center justify-between">
                  <div className="space-y-1">
                    <div className="font-bold text-white">{doc.name}</div>
                    <div className="text-[10px] text-slate-500">{doc.format}</div>
                  </div>
                  <button
                    onClick={() => handleExportProfile(doc.format.split(' ')[0])}
                    className="p-2 rounded bg-slate-900 border border-slate-800 text-cyan-400 hover:text-white transition-colors cursor-pointer"
                  >
                    <Download className="w-4 h-4" />
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* 🔷 13) QUICK MITIGATION ACTIONS */}
          <div className="p-5 rounded-xl border border-slate-800/80 bg-red-950/5 backdrop-blur-md space-y-4 font-mono text-xs">
            <h3 className="text-sm font-bold text-red-400 flex items-center gap-1.5">
              <ShieldAlert className="w-4.5 h-4.5 text-red-500" /> Administrative Threat Actions
            </h3>

            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => setShowEditModal(true)}
                className="px-3.5 py-2.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-750 text-slate-200 font-bold transition-all cursor-pointer"
              >
                Modify profile Details
              </button>
              <button
                onClick={() => setShowPasswordModal(true)}
                className="px-3.5 py-2.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-750 text-slate-200 font-bold transition-all cursor-pointer"
              >
                Rotate Keys
              </button>
              <button
                onClick={security.mfaEnabled ? handleDisable2FA : handleEnable2FA}
                className="px-3.5 py-2.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-750 text-slate-200 font-bold transition-all cursor-pointer"
              >
                {security.mfaEnabled ? "Disable MFA/2FA" : "Sync MFA Authenticator"}
              </button>
              <button
                onClick={handleRevokeAllSessions}
                className="px-3.5 py-2.5 rounded bg-slate-900 border border-slate-800 hover:border-rose-500/20 text-rose-500 font-bold transition-all cursor-pointer"
              >
                Logout All Sessions
              </button>
              <button
                onClick={() => handleExportProfile("ZIP")}
                className="px-3.5 py-2.5 rounded bg-slate-900 border border-slate-800 hover:border-slate-750 text-slate-200 font-bold transition-all cursor-pointer"
              >
                Export Settings ZIP
              </button>
              <button
                onClick={handleDeleteAccount}
                className="px-3.5 py-2.5 rounded bg-rose-600 hover:bg-rose-500 text-white font-bold transition-all cursor-pointer"
              >
                Delete Account
              </button>
            </div>
          </div>

        </div>

      </div>

      {/* EDIT PROFILE MODAL */}
      {showEditModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleUpdateProfileDetails}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <User className="w-4 h-4 text-cyan-400" /> Edit Contact Parameters
              </h3>
              <button
                type="button"
                onClick={() => setShowEditModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="text-slate-500 uppercase block mb-1">Full Name</label>
                <input
                  type="text"
                  value={fullname}
                  onChange={(e) => setFullname(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 uppercase block mb-1">Username</label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 uppercase block mb-1">Target Contact Email</label>
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 uppercase block mb-1">Phone Number</label>
                <input
                  type="text"
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 uppercase block mb-1">Department</label>
                <input
                  type="text"
                  value={dept}
                  onChange={(e) => setDept(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 uppercase block mb-1">Organization</label>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowEditModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Commit Changes
              </button>
            </div>
          </form>
        </div>
      )}

      {/* CHANGE PASSWORD MODAL */}
      {showPasswordModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleChangePasswordSubmit}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Lock className="w-4 h-4 text-cyan-400" /> Rotate Security Key
              </h3>
              <button
                type="button"
                onClick={() => setShowPasswordModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="text-slate-500 block mb-1">Current Password</label>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 block mb-1">New Password</label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>

              <div>
                <label className="text-slate-500 block mb-1">Confirm New Password</label>
                <input
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                  required
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowPasswordModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Rotate Key
              </button>
            </div>
          </form>
        </div>
      )}

      {/* GENERATE API KEY MODAL */}
      {showApiKeyModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleGenerateApiKey}
            className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <Key className="w-4 h-4 text-indigo-400" /> Generate Access API Key
              </h3>
              <button
                type="button"
                onClick={() => setShowApiKeyModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-2">
              <label className="text-slate-500 block mb-1">Key Description Label</label>
              <input
                type="text"
                placeholder="e.g. Jenkins build scanner, SIEM dashboard..."
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                className="w-full h-10 px-3 rounded-lg border border-slate-850 bg-slate-900 text-white focus:outline-none"
                required
              />
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowApiKeyModal(false)}
                className="px-4 py-2 rounded bg-slate-900 border border-slate-800 hover:border-slate-700 text-slate-400 font-bold transition-all cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionLoading}
                className="px-4 py-2 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-bold transition-all shadow-lg cursor-pointer"
              >
                Generate Token
              </button>
            </div>
          </form>
        </div>
      )}

      {/* 2FA RECOVERY CODES MODAL */}
      {show2faModal && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#0B0F19] border border-slate-800 rounded-xl p-5 space-y-4 font-mono text-xs text-slate-355 shadow-2xl animate-[scaleIn_0.15s_ease-out]">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-white flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-400" /> Backup Recovery Codes
              </h3>
              <button
                onClick={() => setShow2faModal(false)}
                className="p-1 rounded bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            <p className="text-slate-400 leading-relaxed text-[11px] font-normal">
              Copy and store these backup recovery codes in a secure location. They allow access to your administrator account if you lose your MFA device. Each code can be used exactly once:
            </p>

            <div className="grid grid-cols-2 gap-2 bg-slate-900/40 p-3 rounded-lg border border-slate-850 font-bold text-center text-slate-200">
              {backupCodes.map((c, i) => (
                <div key={i} className="py-1 tracking-widest">{c}</div>
              ))}
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-800">
              <button
                onClick={() => setShow2faModal(false)}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold transition-all cursor-pointer"
              >
                Codes Copied Successfully
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
}
