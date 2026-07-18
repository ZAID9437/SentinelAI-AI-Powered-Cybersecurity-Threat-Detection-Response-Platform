import React, { useState, useEffect } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useAuth, API_BASE } from "../context/AuthContext";
import Logo from "@/components/Logo";
import {
  ShieldAlert, Mail, Lock, User as UserIcon, Phone, CheckCircle2,
  ArrowLeft, RefreshCw, Key, ShieldCheck, Check, Sparkles, Terminal,
  Activity, Eye, EyeOff, Cpu, Database, Server, Radio, Shield, HelpCircle
} from "lucide-react";

type AuthMode = "splash" | "login" | "register" | "forgot" | "otp" | "reset" | "verify-email" | "success";
type UserRoleType = "super_admin" | "admin" | "user";

export default function AuthPage() {
  const { login, register, token } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  // Dynamic UI mode state
  const [mode, setMode] = useState<AuthMode>("splash");

  // Input fields state
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [username, setUsername] = useState("");

  // Registration specific states
  const [fullName, setFullName] = useState("");
  const [phoneNumber, setPhoneNumber] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [acceptTerms, setAcceptTerms] = useState(false);

  // Role selector state
  const [selectedRole, setSelectedRole] = useState<UserRoleType>("super_admin");
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);

  // OTP & Reset States
  const [otpCode, setOtpCode] = useState("");
  const [generatedOtp, setGeneratedOtp] = useState("");
  const [otpTimer, setOtpTimer] = useState(60);
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [otpPurpose, setOtpPurpose] = useState<"forgot" | "login_totp" | "login_email">("forgot");
  const [mfaUsername, setMfaUsername] = useState("");

  // UI States
  const [authError, setAuthError] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Auto-fill credentials based on selected role card
  useEffect(() => {
    if (mode === "login") {
      if (selectedRole === "super_admin") {
        setUsername("superadmin");
        setPassword("SuperAdmin@123");
      } else if (selectedRole === "admin") {
        setUsername("admin");
        setPassword("Admin@123");
      } else {
        setUsername("user");
        setPassword("User@123");
      }
    }
  }, [selectedRole, mode]);

  // Read URL query params on load
  useEffect(() => {
    const urlToken = searchParams.get("token");
    const urlRole = searchParams.get("role");
    const urlUsername = searchParams.get("username");
    
    if (urlToken && urlRole && urlUsername) {
      localStorage.setItem("sentinel_token", urlToken);
      localStorage.setItem("sentinel_role", urlRole);
      localStorage.setItem("sentinel_username", urlUsername);
      document.cookie = `sentinel_token=${urlToken}; path=/; max-age=86400; SameSite=Lax`;
      document.cookie = `sentinel_role=${urlRole}; path=/; max-age=86400; SameSite=Lax`;
      document.cookie = `sentinel_username=${urlUsername}; path=/; max-age=86400; SameSite=Lax`;
      
      window.location.href = "/dashboard";
      return;
    }

    const tab = searchParams.get("tab");
    if (tab === "register") {
      setMode("register");
    } else if (tab === "verify") {
      setMode("verify-email");
    } else {
      // Run splash screen loading animation first
      const timer = setTimeout(() => {
        if (token) {
          navigate("/dashboard");
        } else {
          setMode("login");
        }
      }, 2000);
      return () => clearTimeout(timer);
    }
  }, [token, searchParams, navigate]);

  // OTP countdown timer
  useEffect(() => {
    if (mode === "otp" && otpTimer > 0) {
      const interval = setInterval(() => setOtpTimer(prev => prev - 1), 1000);
      return () => clearInterval(interval);
    }
  }, [mode, otpTimer]);

  const handleLoginSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setIsSubmitting(true);
    try {
      const result = await login(username, password);
      if (result === true) {
        setMode("success");
        setTimeout(() => {
          navigate("/dashboard");
        }, 1500);
      } else if (result && result.mfa_required) {
        setMfaUsername(result.username);
        if (result.mfa_type === "totp") {
          setOtpPurpose("login_totp");
          setOtpTimer(60);
          setMode("otp");
        } else if (result.mfa_type === "email_otp") {
          setOtpPurpose("login_email");
          setEmail(result.email || "");
          setOtpTimer(300);
          if (result.simulatedOtp) {
            setGeneratedOtp(result.simulatedOtp);
          } else {
            setGeneratedOtp("");
          }
          setMode("otp");
        }
      }
    } catch (err: any) {
      setAuthError(err.message || "Authentication failed. Make sure your local MySQL backend is running.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRegisterSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (password !== confirmPassword) {
      setAuthError("Passwords do not match.");
      return;
    }
    if (!acceptTerms) {
      setAuthError("You must accept the terms of service.");
      return;
    }
    setIsSubmitting(true);
    try {
      const success = await register(username, email, password);
      if (success) {
        setMode("success");
        setTimeout(() => {
          navigate("/dashboard");
        }, 1500);
      }
    } catch (err: any) {
      setAuthError(err.message || "Registration failed. Username or email may already be in use.");
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleForgotSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email) return;
    setIsSubmitting(true);
    setAuthError(null);
    try {
      const response = await fetch(`${API_BASE}/api/auth/forgot-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email })
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Failed to process recovery request.");
      }
      if (data.simulatedOtp) {
        setGeneratedOtp(data.simulatedOtp);
      } else {
        setGeneratedOtp("");
      }
      setOtpTimer(60);
      setMode("otp");
    } catch (err: any) {
      setAuthError(err.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleOtpVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!otpCode) {
      setAuthError("Please enter the OTP code.");
      return;
    }
    setIsSubmitting(true);
    setAuthError(null);
    try {
      if (otpPurpose === "login_totp") {
        const response = await fetch(`${API_BASE}/api/auth/mfa/verify-totp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: mfaUsername || username, token: otpCode })
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.detail || "Invalid TOTP authenticator token or backup code.");
        }
        localStorage.setItem("sentinel_token", data.access_token);
        localStorage.setItem("sentinel_role", data.role);
        localStorage.setItem("sentinel_username", data.username);
        document.cookie = `sentinel_token=${data.access_token}; path=/; max-age=86400; SameSite=Lax`;
        document.cookie = `sentinel_role=${data.role}; path=/; max-age=86400; SameSite=Lax`;
        document.cookie = `sentinel_username=${data.username}; path=/; max-age=86400; SameSite=Lax`;

        setMode("success");
        setTimeout(() => {
          window.location.href = "/dashboard";
        }, 1500);
      } else if (otpPurpose === "login_email") {
        const response = await fetch(`${API_BASE}/api/auth/mfa/verify-email-otp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: mfaUsername || username, token: otpCode })
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.detail || "Invalid Email verification code.");
        }
        localStorage.setItem("sentinel_token", data.access_token);
        localStorage.setItem("sentinel_role", data.role);
        localStorage.setItem("sentinel_username", data.username);
        document.cookie = `sentinel_token=${data.access_token}; path=/; max-age=86400; SameSite=Lax`;
        document.cookie = `sentinel_role=${data.role}; path=/; max-age=86400; SameSite=Lax`;
        document.cookie = `sentinel_username=${data.username}; path=/; max-age=86400; SameSite=Lax`;

        setMode("success");
        setTimeout(() => {
          window.location.href = "/dashboard";
        }, 1500);
      } else {
        const response = await fetch(`${API_BASE}/api/auth/verify-otp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email, otp: otpCode })
        });
        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.detail || "Invalid or expired OTP token.");
        }
        setMode("reset");
      }
    } catch (err: any) {
      setAuthError(err.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newPassword !== confirmNewPassword) {
      setAuthError("Passwords do not match.");
      return;
    }
    setIsSubmitting(true);
    setAuthError(null);
    try {
      const response = await fetch(`${API_BASE}/api/auth/reset-password`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, otp: otpCode, password: newPassword })
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail || "Password reset failed.");
      }
      setMode("success");
      setTimeout(() => {
        setMode("login");
      }, 2000);
    } catch (err: any) {
      setAuthError(err.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen w-full flex bg-[#020617] text-slate-100 overflow-hidden font-sans relative">

      {/* LEFT COLUMN: AUTH FORMS & ROLE SELECT PANEL */}
      <div className="w-full lg:w-[48%] flex flex-col justify-between px-6 sm:px-12 lg:px-14 py-8 relative z-10 bg-[#020617] border-r border-[#334155]/20">

        {/* Splash Radar Screen */}
        {mode === "splash" && (
          <div className="my-auto text-center space-y-6 py-12">
            <Logo size="lg" showText={false} className="justify-center" />
            <div className="relative mx-auto w-24 h-24 rounded-full border border-cyan-500/30 flex items-center justify-center pulse-glow bg-cyan-500/5">
              <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin" />
            </div>
            <div className="space-y-2">
              <h2 className="text-xl font-bold tracking-wider uppercase text-slate-100">Initializing Sentinel Security</h2>
              <p className="text-xs font-mono text-cyan-400/80">Establishing secure sandbox tunnels... [OK]</p>
            </div>
          </div>
        )}

        {/* Success Screen Card */}
        {mode === "success" && (
          <div className="my-auto p-8 rounded-2xl border border-emerald-500/30 bg-emerald-500/5 text-center space-y-6 py-12 shadow-[0_0_30px_rgba(16,185,129,0.05)]">
            <div className="w-16 h-16 mx-auto rounded-full bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shadow-[0_0_15px_rgba(16,189,129,0.2)]">
              <Check className="w-8 h-8" />
            </div>
            <div className="space-y-2">
              <h2 className="text-xl font-bold text-white">Authorization Successful</h2>
              <p className="text-sm text-slate-400">Loading secure environment interface...</p>
            </div>
          </div>
        )}

        {/* Dynamic Forms Card */}
        {mode !== "splash" && mode !== "success" && (
          <div className="flex-1 flex flex-col justify-center max-w-md w-full mx-auto space-y-5">

            {/* Header info */}
            <div className="space-y-3">
              <div className="flex items-center gap-2.5">
                <Logo size="sm" showText={false} />
                <div className="flex flex-col">
                  <span className="font-sans font-black tracking-wider text-slate-100 text-base leading-none">
                    SENTINEL<span className="text-cyan-400 glow-text-cyan">AI</span>
                  </span>
                  <span className="text-[9px] font-mono text-slate-500 tracking-wide uppercase mt-0.5">AI-Powered Cybersecurity Platform</span>
                </div>
              </div>

              <div>
                {mode === "login" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">Access Security Hub</h1>
                    <p className="text-xs text-slate-400 mt-1">Sign in with credentials to manage security operations</p>
                  </>
                )}
                {mode === "register" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">Create Security Profile</h1>
                    <p className="text-xs text-slate-400 mt-1">Register to inspect logs and verify domains</p>
                  </>
                )}
                {mode === "forgot" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">Forgot Password</h1>
                    <p className="text-xs text-slate-400 mt-1">Request a one-time OTP recovery code</p>
                  </>
                )}
                {mode === "otp" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">OTP Verification</h1>
                    <p className="text-xs text-slate-400 mt-1">Verification token sent to your email inbox</p>
                  </>
                )}
                {mode === "reset" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">Reset Secure Password</h1>
                    <p className="text-xs text-slate-400 mt-1">Define a strong new credential signature</p>
                  </>
                )}
                {mode === "verify-email" && (
                  <>
                    <h1 className="text-2xl font-bold text-white tracking-tight">Validate Email Inbox</h1>
                    <p className="text-xs text-slate-400 mt-1">Confirming mailbox SMTP access routes</p>
                  </>
                )}
              </div>
            </div>

            {/* Error Alert Display */}
            {authError && (
              <div className="p-3 rounded-lg border border-red-500/20 bg-red-500/5 text-red-400 text-xs font-semibold flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{authError}</span>
              </div>
            )}

            {/* LOGIN FORM */}
            {mode === "login" && (
              <form onSubmit={handleLoginSubmit} className="space-y-3.5">
                <div className="space-y-1">
                  <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">Username</label>
                  <div className="relative">
                    <UserIcon className="absolute left-3.5 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type="text"
                      placeholder="Enter your username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      disabled={isSubmitting}
                      className="w-full h-11 pl-10 pr-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs outline-none text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                      required
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <div className="flex justify-between items-center">
                    <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">Password</label>
                    <button
                      type="button"
                      onClick={() => setMode("forgot")}
                      disabled={isSubmitting}
                      className="text-[10px] font-semibold text-cyan-400 hover:text-cyan-300 transition-colors disabled:opacity-50"
                    >
                      Forgot Password?
                    </button>
                  </div>
                  <div className="relative">
                    <Lock className="absolute left-3.5 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type={showPassword ? "text" : "password"}
                      placeholder="Enter your password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      disabled={isSubmitting}
                      className="w-full h-11 pl-10 pr-10 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs outline-none text-white transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword(!showPassword)}
                      disabled={isSubmitting}
                      className="absolute right-3.5 top-3.5 text-slate-500 hover:text-slate-300 disabled:opacity-50"
                    >
                      {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">Role</label>
                  <select
                    value={selectedRole}
                    onChange={(e) => setSelectedRole(e.target.value as UserRoleType)}
                    disabled={isSubmitting}
                    className="w-full h-11 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-slate-300 outline-none disabled:opacity-50"
                  >
                    <option value="super_admin">Super Admin</option>
                    <option value="admin">Admin</option>
                    <option value="user">User</option>
                  </select>
                </div>

                <div className="flex items-center justify-between py-1">
                  <label className="flex items-center gap-2 text-xs text-slate-400 select-none cursor-pointer">
                    <input
                      type="checkbox"
                      checked={rememberMe}
                      onChange={(e) => setRememberMe(e.target.checked)}
                      className="rounded border-slate-800 bg-[#020617] text-blue-500 focus:ring-0 focus:ring-offset-0 h-4 w-4"
                      required
                    />
                    Remember Me
                  </label>
                  <button
                    type="button"
                    onClick={() => setMode("verify-email")}
                    className="text-xs text-slate-500 hover:text-cyan-400 transition-colors"
                  >
                    Email Verification?
                  </button>
                </div>

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full h-11 rounded-lg bg-gradient-to-r from-blue-600 to-cyan-500 hover:from-blue-500 hover:to-cyan-400 text-white font-semibold transition-all duration-200 cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.25)] flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {isSubmitting ? (
                    <>
                      <RefreshCw className="w-4 h-4 text-cyan-200 animate-spin shrink-0" />
                      Authenticating Node...
                    </>
                  ) : (
                    <>
                      <Lock className="w-4 h-4 text-cyan-200 shrink-0" />
                      Sign In Securely
                    </>
                  )}
                </button>

                <div className="relative flex py-1 items-center">
                  <div className="flex-grow border-t border-slate-800/80"></div>
                  <span className="flex-shrink mx-4 text-slate-600 text-[10px] font-mono">OR</span>
                  <div className="flex-grow border-t border-slate-800/80"></div>
                </div>

                {/* Google Sign In */}
                <button
                  type="button"
                  onClick={() => window.location.href = `${API_BASE}/api/auth/google`}
                  className="w-full h-11 rounded-lg border border-slate-800 bg-[#020617] hover:bg-[#1E293B]/40 text-slate-300 text-xs font-semibold transition-all flex items-center justify-center gap-2 cursor-pointer"
                >
                  <svg className="w-4 h-4 shrink-0" viewBox="0 0 24 24">
                    <path fill="#EA4335" d="M12 5.04c1.62 0 3.08.56 4.22 1.65l3.15-3.15C17.45 1.77 14.94 1 12 1 7.37 1 3.42 3.73 1.58 7.7l3.8 2.94C6.27 7.02 8.91 5.04 12 5.04z" />
                    <path fill="#4285F4" d="M23.45 12.3c0-.82-.07-1.6-.2-2.3H12v4.4h6.43c-.28 1.44-1.1 2.66-2.33 3.48l3.6 2.8c2.1-1.94 3.75-4.8 3.75-8.38z" />
                    <path fill="#FBBC05" d="M5.38 10.64a7.17 7.17 0 0 1 0-2.88L1.58 4.82a11.96 11.96 0 0 0 0 8.76l3.8-2.94z" />
                    <path fill="#34A853" d="M12 23c3.24 0 5.97-1.08 7.96-2.92l-3.6-2.8c-1.1.74-2.5 1.18-4.36 1.18-3.09 0-5.73-1.98-6.66-4.6l-3.8 2.94C3.42 20.27 7.37 23 12 23z" />
                  </svg>
                  Continue with Google
                </button>

                <div className="text-center text-xs text-slate-500 pt-2">
                  New Operator?{" "}
                  <button
                    type="button"
                    onClick={() => setMode("register")}
                    className="text-cyan-400 font-semibold hover:underline"
                  >
                    Create Account
                  </button>
                </div>
              </form>
            )}

            {/* REGISTER FORM */}
            {mode === "register" && (
              <form onSubmit={handleRegisterSubmit} className="space-y-3.5">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Full Name</label>
                    <input
                      type="text"
                      placeholder="Johan Die"
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      className="w-full h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Username</label>
                    <input
                      type="text"
                      placeholder="johan_die"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                      required
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Email Address</label>
                  <div className="relative">
                    <Mail className="absolute left-3 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type="email"
                      placeholder="operator@company.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full h-10 pl-10 pr-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                      required
                    />
                  </div>
                </div>

                <div className="space-y-1">
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Phone Number</label>
                  <div className="relative">
                    <Phone className="absolute left-3 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type="tel"
                      placeholder="+1 (555) 019-2834"
                      value={phoneNumber}
                      onChange={(e) => setPhoneNumber(e.target.value)}
                      className="w-full h-10 pl-10 pr-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                    />
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1">
                    <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Password</label>
                    <input
                      type="password"
                      placeholder="••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-wider">Confirm Password</label>
                    <input
                      type="password"
                      placeholder="••••••••"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      className="w-full h-10 px-3 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-xs text-white outline-none"
                      required
                    />
                  </div>
                </div>

                <label className="flex items-start gap-2.5 text-[10px] text-slate-400 select-none cursor-pointer py-1">
                  <input
                    type="checkbox"
                    checked={acceptTerms}
                    onChange={(e) => setAcceptTerms(e.target.checked)}
                    className="rounded border-slate-800 bg-[#020617] text-blue-500 focus:ring-0 focus:ring-offset-0 h-4 w-4 mt-0.5"
                    required
                  />
                  <span>
                    I accept all platform terms of service and security compliance rules.
                  </span>
                </label>

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer flex items-center justify-center gap-2 text-xs"
                >
                  {isSubmitting ? <RefreshCw className="w-4 h-4 animate-spin text-white" /> : "Deploy Security Profile"}
                </button>

                <div className="text-center text-xs text-slate-400 mt-4 pt-2 border-t border-slate-800/40">
                  Already registered?{" "}
                  <button
                    type="button"
                    onClick={() => setMode("login")}
                    className="text-cyan-400 font-semibold hover:underline"
                  >
                    Sign In
                  </button>
                </div>
              </form>
            )}

            {/* FORGOT PASSWORD FORM */}
            {mode === "forgot" && (
              <form onSubmit={handleForgotSubmit} className="space-y-4">
                <p className="text-xs text-slate-400 leading-relaxed">
                  Ingest your registered email address. If the database maps your records, we will transmit a one-time OTP recovery code.
                </p>
                <div className="space-y-1.5">
                  <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">Registered Email</label>
                  <div className="relative">
                    <Mail className="absolute left-3.5 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type="email"
                      placeholder="operator@company.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full h-11 pl-10 pr-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-sm outline-none text-white transition-colors"
                      required
                    />
                  </div>
                </div>

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer flex items-center justify-center gap-2 text-xs"
                >
                  {isSubmitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Transmit Recovery OTP"}
                </button>

                <button
                  type="button"
                  onClick={() => setMode("login")}
                  className="w-full h-11 rounded-lg border border-slate-800 bg-[#020617] text-slate-400 hover:text-white transition-colors flex items-center justify-center gap-2 text-xs cursor-pointer"
                >
                  <ArrowLeft className="w-4 h-4" /> Return to Sign In
                </button>
              </form>
            )}

            {/* OTP VERIFICATION FORM */}
            {mode === "otp" && (
              <form onSubmit={handleOtpVerify} className="space-y-4">
                <p className="text-xs text-slate-400 leading-relaxed text-center">
                  We have dispatched a simulated 6-digit OTP code to: <br />
                  <strong className="text-cyan-400 font-semibold">{email || "your-email@host.com"}</strong>
                </p>
                {generatedOtp && (
                  <div className="p-3 bg-cyan-950/20 border border-cyan-500/20 rounded-lg text-center space-y-1">
                    <div className="text-[10px] uppercase font-mono text-cyan-500/80 tracking-wider">Simulated SMTP Payload Outbox:</div>
                    <div className="text-sm font-mono font-black text-cyan-400">OTP Security Token: {generatedOtp}</div>
                  </div>
                )}
                <div className="space-y-1.5">
                  <label className="block text-[10px] font-bold text-slate-400 mb-1.5 uppercase tracking-wide">6-Digit OTP Token</label>
                  <div className="relative">
                    <Key className="absolute left-3.5 top-3.5 w-4 h-4 text-slate-500" />
                    <input
                      type="text"
                      maxLength={6}
                      placeholder="000000"
                      value={otpCode}
                      onChange={(e) => setOtpCode(e.target.value)}
                      className="w-full h-11 pl-10 pr-4 text-center tracking-[12px] font-black font-mono rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-base outline-none text-white transition-colors"
                      required
                    />
                  </div>
                </div>

                <div className="text-center text-xs text-slate-500 font-mono">
                  OTP Expires in: <span className="text-yellow-500 font-semibold">{otpTimer}s</span>
                </div>

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer flex items-center justify-center gap-2 text-xs"
                >
                  {isSubmitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Verify Token"}
                </button>

                <div className="flex gap-4">
                  <button
                    type="button"
                    onClick={() => setOtpTimer(60)}
                    disabled={otpTimer > 0}
                    className="w-1/2 h-11 rounded-lg border border-slate-800 text-xs font-semibold text-slate-400 hover:text-white disabled:opacity-40 transition-colors cursor-pointer"
                  >
                    Resend Code
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode("login")}
                    className="w-1/2 h-11 rounded-lg border border-slate-800 text-xs font-semibold text-slate-400 hover:text-white transition-colors cursor-pointer"
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}

            {/* RESET PASSWORD FORM */}
            {mode === "reset" && (
              <form onSubmit={handleResetPassword} className="space-y-4">
                <p className="text-xs text-slate-400 leading-relaxed text-center">
                  OTP verified successfully. Please define your new secure operational password below.
                </p>
                <div className="space-y-1">
                  <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">New Password</label>
                  <input
                    type="password"
                    placeholder="••••••••"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-sm outline-none text-white transition-colors"
                    required
                  />
                </div>
                <div className="space-y-1">
                  <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-wider">Confirm Password</label>
                  <input
                    type="password"
                    placeholder="••••••••"
                    value={confirmNewPassword}
                    onChange={(e) => setConfirmNewPassword(e.target.value)}
                    className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 text-sm outline-none text-white transition-colors"
                    required
                  />
                </div>

                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer flex items-center justify-center gap-2 text-xs"
                >
                  {isSubmitting ? <RefreshCw className="w-4 h-4 animate-spin" /> : "Commit Reset Credentials"}
                </button>
              </form>
            )}

            {/* EMAIL VERIFICATION SIMULATOR */}
            {mode === "verify-email" && (
              <div className="space-y-5 text-center">
                <p className="text-xs text-slate-400 leading-relaxed">
                  Executing standard SMTP connection checks and mailbox verification steps.
                </p>
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-900 font-mono text-[10px] text-left text-slate-400 space-y-1.5">
                  <p className="text-blue-400">&gt; resolving email validation tokens...</p>
                  <p className="text-slate-500">// Checking credentials database mappings...</p>
                  <p className="text-emerald-400">SUCCESS: SMTP handshake valid. Secure channel verified.</p>
                </div>

                <button
                  onClick={() => setMode("login")}
                  className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer flex items-center justify-center gap-2 text-xs"
                >
                  Proceed to Portal Login
                </button>
              </div>
            )}

          </div>
        )}

        {/* BOTTOM PANEL: SELECT YOUR ROLE */}
        {mode === "login" && (
          <div className="pt-4 border-t border-slate-900 space-y-3">
            <h4 className="text-[10px] font-bold text-slate-400 uppercase tracking-widest text-center">Select Your Role</h4>

            <div className="grid grid-cols-3 gap-2.5">
              {/* Card 1: Super Admin */}
              <div
                onClick={() => setSelectedRole("super_admin")}
                className={`p-3 rounded-lg border cursor-pointer transition-all duration-200 text-left ${selectedRole === "super_admin"
                    ? "bg-[#1E293B] border-blue-500 shadow-[0_0_10px_rgba(59,130,246,0.15)]"
                    : "bg-slate-950/40 border-slate-900 hover:border-slate-800"
                  }`}
              >
                <div className="flex items-center gap-2">
                  <div className={`w-7 h-7 rounded flex items-center justify-center ${selectedRole === "super_admin" ? "bg-blue-600/20 text-blue-400" : "bg-slate-900 text-slate-500"}`}>
                    <Shield className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <div className="text-[10px] font-bold text-white">Super Admin</div>
                    <div className="text-[8px] text-slate-500 leading-none mt-0.5">Full system control</div>
                  </div>
                </div>
              </div>

              {/* Card 2: Admin */}
              <div
                onClick={() => setSelectedRole("admin")}
                className={`p-3 rounded-lg border cursor-pointer transition-all duration-200 text-left ${selectedRole === "admin"
                    ? "bg-[#1E293B] border-cyan-500 shadow-[0_0_10px_rgba(6,182,212,0.15)]"
                    : "bg-slate-950/40 border-slate-900 hover:border-slate-800"
                  }`}
              >
                <div className="flex items-center gap-2">
                  <div className={`w-7 h-7 rounded flex items-center justify-center ${selectedRole === "admin" ? "bg-cyan-600/20 text-cyan-400" : "bg-slate-900 text-slate-500"}`}>
                    <Cpu className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <div className="text-[10px] font-bold text-white">Admin</div>
                    <div className="text-[8px] text-slate-500 leading-none mt-0.5">Manage threats</div>
                  </div>
                </div>
              </div>

              {/* Card 3: User */}
              <div
                onClick={() => setSelectedRole("user")}
                className={`p-3 rounded-lg border cursor-pointer transition-all duration-200 text-left ${selectedRole === "user"
                    ? "bg-[#1E293B] border-purple-500 shadow-[0_0_10px_rgba(168,85,247,0.15)]"
                    : "bg-slate-950/40 border-slate-900 hover:border-slate-800"
                  }`}
              >
                <div className="flex items-center gap-2">
                  <div className={`w-7 h-7 rounded flex items-center justify-center ${selectedRole === "user" ? "bg-purple-600/20 text-purple-400" : "bg-slate-900 text-slate-500"}`}>
                    <UserIcon className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <div className="text-[10px] font-bold text-white">User</div>
                    <div className="text-[8px] text-slate-500 leading-none mt-0.5">Run scans</div>
                  </div>
                </div>
              </div>

            </div>
          </div>
        )}

        {/* Secure connection indicator */}
        <div className="flex items-center gap-2 text-slate-500 mt-2">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
          <span className="text-[9px] font-mono tracking-wider uppercase">Secure Connection</span>
        </div>

      </div>

      {/* RIGHT COLUMN: PREMIUM ANIMATED CYBERSECURITY SHIELD */}
      <div className="hidden lg:flex lg:w-[52%] bg-[#020617] relative flex-col justify-between p-12 border-l border-[#334155]/20 overflow-hidden">

        {/* Glowing Circuit Radar Grid Backdrop */}
        <div className="absolute inset-0 cyber-grid opacity-30" />
        <div className="absolute top-[20%] right-[10%] w-[450px] h-[450px] rounded-full bg-blue-600/5 blur-[120px] pointer-events-none" />
        <div className="absolute bottom-[25%] left-[20%] w-[350px] h-[350px] rounded-full bg-cyan-600/5 blur-[100px] pointer-events-none" />

        {/* Top bar info */}
        <div className="relative z-10 flex justify-between items-center">
          <div className="flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-emerald-500" />
            <span className="text-[9px] font-mono tracking-wider text-slate-400 uppercase">Operational Node: SOC_NODE_01</span>
          </div>
          <span className="text-[9px] font-mono text-slate-500">Decryption Matrix V2.1.0</span>
        </div>

        {/* Middle illustration: Cyber Shield radar pedestal */}
        <div className="relative z-10 my-auto flex flex-col items-center justify-center space-y-6">
          <div className="relative w-80 h-80 rounded-full flex items-center justify-center">

            {/* Spinning Radar Scanning Sweep */}
            <div className="absolute inset-0 rounded-full border border-cyan-500/10 bg-gradient-to-tr from-cyan-500/5 to-transparent animate-spin"
              style={{ animationDuration: '7s' }} />

            {/* Inner rings layout */}
            <div className="w-64 h-64 rounded-full border border-dashed border-slate-800/60 flex items-center justify-center" />
            <div className="absolute w-44 h-44 rounded-full border border-blue-500/5 flex items-center justify-center" />

            {/* Glowing neon pedestal ring */}
            <div className="absolute bottom-6 w-32 h-6 rounded-full bg-cyan-500/5 border border-cyan-500/30 transform rotate-x-60 filter blur-[1px] animate-pulse" />

            {/* High-fidelity Shield SVG */}
            <div className="absolute w-36 h-36 flex items-center justify-center text-cyan-400 filter drop-shadow-[0_0_15px_rgba(6,182,212,0.5)]">
              <svg viewBox="0 0 100 100" className="w-full h-full">
                {/* Shield path */}
                <path
                  d="M50 88 C80 72, 85 45, 85 30 L85 18 L50 6 L15 18 L15 30 C15 45, 20 72, 50 88 Z"
                  fill="none"
                  stroke="#06B6D4"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                {/* Inner border */}
                <path
                  d="M50 82 C74 68, 78 45, 78 32 L78 22 L50 12 L22 22 L22 32 C22 45, 26 68, 50 82 Z"
                  fill="none"
                  stroke="#3b82f6"
                  strokeWidth="1"
                  strokeDasharray="4 2"
                />
                {/* Circuits */}
                <path d="M50 25 L50 35 M28 35 L38 45 M72 35 L62 45 M35 65 L50 55 L65 65" stroke="#06B6D4" strokeWidth="1" />
                {/* Center Keyhole Core */}
                <circle cx="50" cy="45" r="7" fill="none" stroke="#06B6D4" strokeWidth="2.5" />
                <path d="M47 50 L53 50 L55 60 L45 60 Z" fill="#06B6D4" />
              </svg>
            </div>

            {/* Floating badges around the shield */}
            <div className="absolute top-16 right-10 flex items-center gap-1.5 px-2 py-0.5 rounded border border-red-500/30 bg-red-500/10 backdrop-blur-sm shadow-[0_0_10px_rgba(239,68,68,0.1)]">
              <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
              <span className="text-[9px] font-mono font-bold text-red-400">DNS SPOOF</span>
            </div>

            <div className="absolute bottom-20 left-8 flex items-center gap-1.5 px-2 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 backdrop-blur-sm shadow-[0_0_10px_rgba(16,185,129,0.1)]">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
              <span className="text-[9px] font-mono font-bold text-emerald-400">CORE SAFE</span>
            </div>

            <div className="absolute top-28 left-6 flex items-center gap-1.5 px-2 py-0.5 rounded border border-blue-500/30 bg-blue-500/10 backdrop-blur-sm shadow-[0_0_10px_rgba(59,130,246,0.1)]">
              <span className="w-1.5 h-1.5 rounded-full bg-blue-500" />
              <span className="text-[9px] font-mono font-bold text-blue-400">SMTP ACC</span>
            </div>
          </div>

          <div className="text-center space-y-1.5 max-w-sm">
            <h3 className="text-base font-bold text-white tracking-wide">Explainable AI Cybersecurity Shield</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Detect URL anomalies, isolate phishing headers, and configure playbooks inside a unified dashboard.
            </p>
          </div>
        </div>

        {/* Bottom Panel Console Logs */}
        <div className="relative z-10 p-5 rounded-xl border border-slate-800/80 bg-slate-950/70 font-mono text-[10px] text-slate-400 space-y-2 max-w-xl">
          <div className="flex items-center justify-between border-b border-slate-900 pb-2 mb-2">
            <div className="flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" />
              <span className="font-bold text-slate-300">_&gt; Sentinel Event Auditor</span>
            </div>
            <span className="text-emerald-500 font-bold">MATRICES: ON</span>
          </div>
          <div className="space-y-1">
            <p className="text-slate-500">// Scanning external network sockets...</p>
            <p className="text-cyan-400">&gt; Loaded ML Model: URLPhishingClassifier v1.0.0 [OK]</p>
            <p className="text-cyan-400">&gt; Loaded ML Model: EmailUrgencyClassifier v1.0.0 [OK]</p>
            <p className="text-red-400 font-bold">ALERT: High threat probability mapped on category data packet.</p>
          </div>
        </div>

      </div>

    </div>
  );
}
