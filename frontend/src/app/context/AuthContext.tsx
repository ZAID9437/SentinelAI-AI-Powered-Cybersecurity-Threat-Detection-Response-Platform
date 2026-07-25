import React, { createContext, useContext, useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import Cookies from "js-cookie";

// Define backend API endpoint base URL checking environment first
export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

interface UserProfile {
  id: number;
  username: string;
  email: string;
  role_id: number;
  role?: {
    id: number;
    name: string;
    description?: string;
  };
  permissions?: string[];
  admin_profile?: {
    department: string;
  };
  created_at: string;
}

interface AuthContextType {
  user: UserProfile | null;
  token: string | null;
  role: string | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<boolean>;
  register: (username: string, email: string, password: string) => Promise<boolean>;
  logout: () => void;
  updateProfile: (email?: string, password?: string, fullname?: string, phone?: string, department?: string) => Promise<boolean>;
  refreshUser: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
  settings: any | null;
  setSettings: React.Dispatch<React.SetStateAction<any | null>>;
  refreshSettings: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

/**
 * Robust fetch utility supporting timeout and retry mechanisms for transient network issues.
 */
const fetchWithTimeoutAndRetry = async (
  url: string,
  options: RequestInit,
  timeoutMs = 10000,
  retries = 2,
  delayMs = 1500
): Promise<Response> => {
  let lastError: any = null;

  // Always send credentials so the browser includes the HttpOnly session cookie
  const optionsWithCredentials: RequestInit = { ...options, credentials: "include" };

  for (let attempt = 0; attempt <= retries; attempt++) {
    const controller = new AbortController();
    const id = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(url, {
        ...optionsWithCredentials,
        signal: controller.signal,
      });
      clearTimeout(id);
      return response;
    } catch (error: any) {
      clearTimeout(id);
      lastError = error;

      const isAbort = error.name === "AbortError";
      const isNetworkError =
        error instanceof TypeError || 
        error.message?.includes("Failed to fetch") || 
        error.message?.includes("network") ||
        error.message?.includes("fetch");

      if (isAbort) {
        throw new Error("Request timed out: The security authentication node did not respond in time.");
      }

      if (attempt < retries && isNetworkError) {
        console.warn(`Connection failed. Retrying authentication attempt ${attempt + 1}/${retries}...`);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        continue;
      }
      break;
    }
  }

  if (lastError instanceof TypeError) {
    throw new Error(
      "Network connection refused: Unable to connect to Sentinel AI Security Gateway. " +
      "Please make sure the backend FastAPI application is running and accessible."
    );
  }
  throw lastError || new Error("Failed to communicate with the authentication server.");
};

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [settings, setSettings] = useState<any | null>(null);
  const navigate = useNavigate();

  const applyThemeInstantly = (theme: string) => {
    if (theme === "light") {
      document.documentElement.style.filter = "invert(0.9) hue-rotate(180deg)";
      document.documentElement.style.backgroundColor = "#fff";
    } else {
      document.documentElement.style.filter = "";
      document.documentElement.style.backgroundColor = "";
    }
  };

  const applyColorsInstantly = (primary: string, secondary: string) => {
    if (primary) {
      document.documentElement.style.setProperty('--color-brand', primary);
      document.documentElement.style.setProperty('--primary-color', primary);
    }
    if (secondary) {
      document.documentElement.style.setProperty('--color-cyan', secondary);
      document.documentElement.style.setProperty('--secondary-color', secondary);
    }
  };

  const refreshSettings = async () => {
    try {
      const savedToken = token || Cookies.get("sentinel_token") || localStorage.getItem("sentinel_token");
      if (!savedToken) return;
      const response = await fetch(`${API_BASE}/api/general-settings`, {
        headers: {
          Authorization: `Bearer ${savedToken}`,
        },
      });
      if (response.ok) {
        const data = await response.json();
        setSettings(data);
        if (data.branding) {
          applyThemeInstantly(data.branding.theme);
          applyColorsInstantly(data.branding.primary_color, data.branding.secondary_color);
        }
      }
    } catch (error) {
      console.error("Error fetching general settings:", error);
    }
  };

  useEffect(() => {
    // Check cookies first, then fall back to localStorage for token on mount
    const savedToken = Cookies.get("sentinel_token") || localStorage.getItem("sentinel_token");
    const savedRole  = Cookies.get("sentinel_role")  || localStorage.getItem("sentinel_role");
    
    if (savedToken) {
      setToken(savedToken);
      setRole(savedRole ?? null);
      fetchUserProfile(savedToken);
      refreshSettings();
    } else {
      setLoading(false);
    }
  }, [token]);

  // Real-time SSE Listener Hook
  useEffect(() => {
    if (!token) return;

    const eventSource = new EventSource(`${API_BASE}/api/realtime/stream?token=${encodeURIComponent(token)}`);

    eventSource.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        console.log("Realtime event received:", payload);
        
        // Dispatch custom global events to trigger instant UI updates without manual reload
        window.dispatchEvent(new CustomEvent("realtime-event", { detail: payload }));
        
        if (payload.type === "new-notification") {
          window.dispatchEvent(new CustomEvent("new-notification-alert", { detail: payload.data }));
          // Also dispatch event to reload notification logs
          window.dispatchEvent(new CustomEvent("notification-refresh"));
        } else if (payload.type === "task-created" || payload.type === "task-updated") {
          window.dispatchEvent(new CustomEvent("task-refresh"));
        } else if (payload.type === "incident-created" || payload.type === "incident-updated") {
          window.dispatchEvent(new CustomEvent("incident-refresh"));
        } else if (payload.type === "ticket-created" || payload.type === "ticket-updated") {
          window.dispatchEvent(new CustomEvent("ticket-refresh"));
        }
      } catch (err) {
        console.error("Error parsing realtime SSE payload:", err);
      }
    };

    eventSource.onerror = (err) => {
      console.warn("SSE connection interrupted. Reconnecting...", err);
    };

    return () => {
      eventSource.close();
    };
  }, [token]);

  const fetchUserProfile = async (authToken: string) => {
    try {
      const response = await fetchWithTimeoutAndRetry(`${API_BASE}/api/auth/me`, {
        headers: {
          Authorization: `Bearer ${authToken}`,
        },
      });

      if (response.ok) {
        const data = await response.json();
        setUser(data);
        const roleName = data.role?.name || "User";
        setRole(roleName);
        localStorage.setItem("sentinel_role", roleName);
        localStorage.setItem("sentinel_username", data.username);
      } else {
        clearSession();
      }
    } catch (error) {
      console.error("Error fetching user session:", error);
    } finally {
      setLoading(false);
    }
  };

  const clearSession = () => {
    setUser(null);
    setToken(null);
    setRole(null);
    setSettings(null);
    // Reset layout branding styles back to factory default
    document.documentElement.style.filter = "";
    document.documentElement.style.backgroundColor = "";
    document.documentElement.style.removeProperty('--color-brand');
    document.documentElement.style.removeProperty('--color-cyan');
    document.documentElement.style.removeProperty('--primary-color');
    document.documentElement.style.removeProperty('--secondary-color');
    // Clear localStorage
    localStorage.removeItem("sentinel_token");
    localStorage.removeItem("sentinel_role");
    localStorage.removeItem("sentinel_username");
    // Clear cookies
    Cookies.remove("sentinel_token", { path: "/" });
    Cookies.remove("sentinel_role",  { path: "/" });
    Cookies.remove("sentinel_username", { path: "/" });
  };

  const login = async (username: string, password: string): Promise<any> => {
    try {
      const formData = new URLSearchParams();
      formData.append("username", username);
      formData.append("password", password);

      const response = await fetchWithTimeoutAndRetry(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: formData,
      });

      if (response.status === 401) {
        throw new Error("Access Denied: Invalid security signature (username or password incorrect).");
      }
      if (response.status === 403) {
        try {
          const errData = await response.json();
          throw new Error(errData.detail || "Access Denied: Account lacks authorization permissions.");
        } catch {
          throw new Error("Access Denied: Account lacks authorization permissions.");
        }
      }
      if (response.status >= 500) {
        throw new Error(`Security Server Error (${response.status}): The database or credential subsystem is offline.`);
      }

      if (!response.ok) {
        try {
          const errData = await response.json();
          throw new Error(errData.detail || "Authentication failed.");
        } catch {
          throw new Error(`Authentication connection failed with status code ${response.status}`);
        }
      }

      const data = await response.json();

      if (data.mfa_required) {
        return data;
      }

      const accessToken = data.access_token;
      const userRole = data.role;

      setToken(accessToken);
      setRole(userRole);
      // Persist in localStorage (existing logic)
      localStorage.setItem("sentinel_token", accessToken);
      localStorage.setItem("sentinel_role", userRole);
      localStorage.setItem("sentinel_username", data.username);
      // Persist in cookies (new session layer – 1 day, same as JWT expiry)
      Cookies.set("sentinel_token",   accessToken,  { expires: 1, sameSite: "Lax", path: "/" });
      Cookies.set("sentinel_role",    userRole,      { expires: 1, sameSite: "Lax", path: "/" });
      Cookies.set("sentinel_username", data.username, { expires: 1, sameSite: "Lax", path: "/" });

      await fetchUserProfile(accessToken);
      return true;
    } catch (error: any) {
      console.error("Login failed:", error);
      throw error;
    }
  };

  const autoLoginSuperAdmin = async () => {
    try {
      setLoading(true);
      await login("superadmin", "SuperAdmin@123");
      navigate("/dashboard");
    } catch (err) {
      console.error("Auto-login failed:", err);
      setLoading(false);
    }
  };

  const register = async (username: string, email: string, password: string): Promise<boolean> => {
    try {
      const response = await fetchWithTimeoutAndRetry(`${API_BASE}/api/auth/register`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username, email, password }),
      });

      if (response.status >= 500) {
        throw new Error(`Database Error (${response.status}): Unable to commit new operator record.`);
      }

      if (!response.ok) {
        try {
          const errData = await response.json();
          throw new Error(errData.detail || "Registration failed");
        } catch {
          throw new Error(`Registration failed with status code ${response.status}`);
        }
      }

      return await login(username, password);
    } catch (error: any) {
      console.error("Registration failed:", error);
      throw error;
    }
  };

  const logout = async () => {
    try {
      if (token) {
        await fetchWithTimeoutAndRetry(`${API_BASE}/api/auth/logout`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        });
      }
    } catch (error) {
      console.error("Backend logout failed:", error);
    } finally {
      clearSession();
      navigate("/");
    }
  };

  const updateProfile = async (email?: string, password?: string, fullname?: string, phone?: string, department?: string): Promise<boolean> => {
    if (!token) return false;
    try {
      const body: any = {};
      if (email) body.email = email;
      if (password) body.password = password;
      if (fullname !== undefined) body.fullname = fullname;
      if (phone !== undefined) body.phone = phone;
      if (department !== undefined) body.department = department;

      const response = await fetchWithTimeoutAndRetry(`${API_BASE}/api/users/profile`, {
        method: "PATCH",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify(body),
      });

      if (!response.ok) {
        try {
          const errData = await response.json();
          throw new Error(errData.detail || "Failed to update profile");
        } catch {
          throw new Error(`Profile update failed with status code ${response.status}`);
        }
      }

      const data = await response.json();
      setUser(data);
      return true;
    } catch (error: any) {
      console.error("Profile update failed:", error);
      throw error;
    }
  };

  const refreshUser = async () => {
    if (token) {
      await fetchUserProfile(token);
    }
  };

  const hasPermission = (perm: string): boolean => {
    if (!user) return false;
    if (user.username === "superadmin" || user.role?.name === "Super Admin") return true;
    return user.permissions?.includes(perm) || false;
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        role,
        loading,
        login,
        register,
        logout,
        updateProfile,
        refreshUser,
        hasPermission,
        settings,
        setSettings,
        refreshSettings,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
};
