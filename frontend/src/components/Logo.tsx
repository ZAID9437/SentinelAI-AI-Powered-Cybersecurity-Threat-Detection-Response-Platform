import React, { useState, useEffect } from "react";
import { useAuth, API_BASE } from "../app/context/AuthContext";

interface LogoProps {
  className?: string;
  size?: "sm" | "md" | "lg";
  showText?: boolean;
}

export const Logo: React.FC<LogoProps> = ({ className = "", size = "md", showText = true }) => {
  const sizeClasses = {
    sm: "w-8 h-8 text-sm",
    md: "w-10 h-10 text-lg",
    lg: "w-16 h-16 text-2xl"
  };

  const currentSize = sizeClasses[size];
  const [imageFailed, setImageFailed] = useState(false);

  // Try to read settings from AuthContext
  let auth: any = null;
  try {
    auth = useAuth();
  } catch (e) {
    // ignore if context is not yet loaded
  }

  const settings = auth?.settings;
  const logoUrl = settings?.organization?.logo_url;
  const appName = settings?.branding?.app_name || settings?.organization?.name || "Sentinel AI";
  
  useEffect(() => {
    setImageFailed(false);
  }, [logoUrl]);

  // Format the name nicely so that the last word is cyan, just like "SENTINEL AI"
  const nameParts = appName.split(" ");
  const firstPart = nameParts.slice(0, -1).join(" ") || nameParts[0];
  const lastPart = nameParts.length > 1 ? nameParts[nameParts.length - 1] : "";

  const apiBaseUrl = API_BASE || "http://localhost:8000";
  const fullLogoUrl = logoUrl ? (logoUrl.startsWith("http") ? logoUrl : `${apiBaseUrl}${logoUrl}`) : "";

  return (
    <div className={`flex items-center gap-3 ${className}`}>
      <div className={`relative flex items-center justify-center`}>
        {/* Glow Background */}
        <div className="absolute inset-0 rounded-xl bg-blue-500/20 blur-md" />
        
        {/* Render uploaded image logo or custom default SVG */}
        {logoUrl && !imageFailed ? (
          <img
            src={fullLogoUrl}
            alt="Logo"
            className={`${size === "lg" ? "w-16 h-16" : size === "sm" ? "w-8 h-8" : "w-10 h-10"} object-contain rounded-xl relative z-10 bg-slate-950/40 p-1.5 border border-slate-800`}
            onError={() => setImageFailed(true)}
          />
        ) : (
          /* SVG Icon: Chip + Shield + Circuit Design */
          <svg
            xmlns="http://www.w3.org/2000/svg"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            className={`${size === "lg" ? "w-16 h-16" : size === "sm" ? "w-8 h-8" : "w-10 h-10"} text-cyan-400 drop-shadow-[0_0_8px_rgba(6,182,212,0.6)]`}
          >
            {/* Outer Shield Outline */}
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            
            {/* Inner Chip Core Box */}
            <rect x="9" y="9" width="6" height="6" rx="1" fill="#0f172a" stroke="#3b82f6" />
            
            {/* Circuit connection paths */}
            <path d="M12 5V9M12 15V19M5 12H9M15 12H19" stroke="#06b6d4" strokeWidth="1.5" />
            
            {/* Small contact pins */}
            <circle cx="12" cy="5" r="0.75" fill="#3b82f6" />
            <circle cx="12" cy="19" r="0.75" fill="#3b82f6" />
            <circle cx="5" cy="12" r="0.75" fill="#3b82f6" />
            <circle cx="19" cy="12" r="0.75" fill="#3b82f6" />
            
            {/* Core dot representing active processing */}
            <circle cx="12" cy="12" r="1.5" fill="#10b981" />
          </svg>
        )}
      </div>
      
      {showText && (
        <span
          className={`font-sans font-black tracking-wider text-slate-100 uppercase ${
            size === "lg" ? "text-3xl" : size === "sm" ? "text-lg" : "text-xl"
          }`}
        >
          {firstPart}
          {lastPart && <span className="text-cyan-400 glow-text-cyan"> {lastPart}</span>}
        </span>
      )}
    </div>
  );
};
export default Logo;
