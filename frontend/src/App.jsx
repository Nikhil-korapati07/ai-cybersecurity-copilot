import { useEffect, useState } from "react";
import { Routes, Route, Navigate, useNavigate } from "react-router-dom";
import "./index.css";
import "./App.css";
import AuthCard from "./components/AuthCard.jsx";
import AppShell from "./components/AppShell.jsx";
import ProtectedRoute from "./components/ProtectedRoute.jsx";
import { useAuth } from "./context/AuthContext.jsx";
import { AnalysisProvider } from "./context/AnalysisContext.jsx";
import DashboardPage from "./pages/DashboardPage.jsx";
import URLAnalysisPage from "./pages/URLAnalysisPage.jsx";
import BehaviorPage from "./pages/BehaviorPage.jsx";
import BreachPage from "./pages/BreachPage.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import CopilotPage from "./pages/CopilotPage.jsx";

function AuthForm({ mode, onSuccess }) {
  const { token, ready } = useAuth();
  if (!ready) return null;
  if (token) return <Navigate to="/dashboard" replace />;
  return (
    <div className="auth-page">
      <AuthCard key={mode} mode={mode} onSuccess={onSuccess} />
    </div>
  );
}

function ProtectedAppShell({ backendStatus, onLogout, children }) {
  return (
    <ProtectedRoute>
      <AppShell backendStatus={backendStatus} onLogout={onLogout}>
        {children}
      </AppShell>
    </ProtectedRoute>
  );
}

function AppRoutes({ backendStatus, onLogout, onAuthSuccess }) {
  const { token } = useAuth();

  return (
    <Routes>
      <Route path="/login" element={<AuthForm mode="login" onSuccess={onAuthSuccess} />} />
      <Route path="/register" element={<AuthForm mode="register" onSuccess={onAuthSuccess} />} />
      <Route path="/" element={<Navigate to={token ? "/dashboard" : "/register"} replace />} />
      <Route path="/dashboard" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><DashboardPage /></ProtectedAppShell>} />
      <Route path="/analyze" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><URLAnalysisPage /></ProtectedAppShell>} />
      <Route path="/behavior" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><BehaviorPage /></ProtectedAppShell>} />
      <Route path="/breach" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><BreachPage /></ProtectedAppShell>} />
      <Route path="/history" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><HistoryPage /></ProtectedAppShell>} />
      <Route path="/copilot" element={<ProtectedAppShell backendStatus={backendStatus} onLogout={onLogout}><CopilotPage /></ProtectedAppShell>} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

export default function App() {
  const navigate = useNavigate();
  const { login, register, logout } = useAuth();
  const [backendStatus, setBackendStatus] = useState("Checking...");

  useEffect(() => {
    const API_BASE = (
      import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
    ).replace(/\/$/, "");
    fetch(API_BASE + "/health")
      .then((response) => (response.ok ? response.json() : Promise.reject()))
      .then((data) => setBackendStatus(data.status))
      .catch(() => setBackendStatus("unavailable"));
  }, []);

  const handleAuthSuccess = async (email, password, fullName, isRegister) => {
    if (isRegister) {
      await register(email, password, fullName);
      navigate("/login", { replace: true });
    } else {
      await login(email, password);
      navigate("/dashboard", { replace: true });
    }
  };

  const handleLogout = () => {
    logout();
    navigate("/login", { replace: true });
  };

  return (
    <AnalysisProvider>
      <AppRoutes backendStatus={backendStatus} onLogout={handleLogout} onAuthSuccess={handleAuthSuccess} />
    </AnalysisProvider>
  );
}
