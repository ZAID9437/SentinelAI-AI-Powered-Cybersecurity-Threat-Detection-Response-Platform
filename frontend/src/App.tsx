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
import AdminOperationsDashboard from "./pages/admin/dashboard/AdminOperationsDashboard";
import AdminTodaysSummary from "./pages/admin/dashboard/AdminTodaysSummary";
import UserDashboard from "./pages/user/dashboard/page";
import UserGuidePage from "./pages/user/help/UserGuide";
import FAQsPage from "./pages/user/help/FAQs";
import ContactSupportPage from "./pages/user/help/ContactSupport";
import ReportProblemPage from "./pages/user/help/ReportProblem";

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
          <Route path="/admin/operations-dashboard" element={<AdminLayout><AdminOperationsDashboard /></AdminLayout>} />
          <Route path="/admin/todays-summary" element={<AdminLayout><AdminTodaysSummary /></AdminLayout>} />
          <Route path="/user/dashboard" element={<UserLayout><UserDashboard /></UserLayout>} />
          <Route path="/user-guide" element={<UserLayout><UserGuidePage /></UserLayout>} />
          <Route path="/user/user-guide" element={<UserLayout><UserGuidePage /></UserLayout>} />
          <Route path="/faqs" element={<UserLayout><FAQsPage /></UserLayout>} />
          <Route path="/user/faqs" element={<UserLayout><FAQsPage /></UserLayout>} />
          <Route path="/contact-support" element={<UserLayout><ContactSupportPage /></UserLayout>} />
          <Route path="/user/contact-support" element={<UserLayout><ContactSupportPage /></UserLayout>} />
          <Route path="/report-problem" element={<UserLayout><ReportProblemPage /></UserLayout>} />
          <Route path="/user/report-problem" element={<UserLayout><ReportProblemPage /></UserLayout>} />
        </Routes>
      </AuthProvider>
    </BrowserRouter>
  );
}
