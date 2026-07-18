import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { AuthProvider, useAuth } from "./app/context/AuthContext";
import LandingPage from "./app/page";
import AuthPage from "./app/login/page";

// Import role-based dashboard layouts
import SuperAdminLayout from "./pages/super-admin/dashboard/layout";
import AdminLayout from "./pages/admin/dashboard/layout";
import UserLayout from "./pages/user/dashboard/layout";

// Import role-based dashboard pages
import SuperAdminDashboard from "./pages/super-admin/dashboard/page";
import AdminDashboard from "./pages/admin/dashboard/page";
import UserDashboard from "./pages/user/dashboard/page";

function DashboardDispatcher() {
  const { role, user, token, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-[#020617] flex items-center justify-center">
        <div className="text-xs font-mono text-slate-500">Decrypting user profile tokens...</div>
      </div>
    );
  }
  if (!token) {
    return <Navigate to="/login" replace />;
  }

  const isSuper = role === "Super Admin" || role === "superadmin" || user?.role_id === 1 || user?.username === "superadmin";
  const isAdmin = role === "Admin" || role === "admin" || user?.role_id === 2;

  if (isSuper) {
    return <Navigate to="/super-admin/dashboard" replace />;
  } else if (isAdmin) {
    return <Navigate to="/admin/dashboard" replace />;
  } else {
    return <Navigate to="/user/dashboard" replace />;
  }
}

export default function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<AuthPage />} />
          <Route path="/dashboard" element={<DashboardDispatcher />} />
          <Route path="/super-admin/dashboard" element={<SuperAdminLayout><SuperAdminDashboard /></SuperAdminLayout>} />
          <Route path="/admin/dashboard" element={<AdminLayout><AdminDashboard /></AdminLayout>} />
          <Route path="/user/dashboard" element={<UserLayout><UserDashboard /></UserLayout>} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
