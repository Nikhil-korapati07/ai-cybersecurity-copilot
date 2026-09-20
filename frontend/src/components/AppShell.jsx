import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext.jsx";

const NAV_ITEMS = [
  { to: "/dashboard", icon: "🛡️", label: "Overview" },
  { to: "/analyze", icon: "🔎", label: "URL Analysis" },
  { to: "/breach", icon: "🔐", label: "Data Breach" },
  { to: "/behavior", icon: "🧠", label: "Behavior Analysis" },
  { to: "/history", icon: "📜", label: "History" },
];

export default function AppShell({ backendStatus }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const handleLogout = () => {
    logout();
    navigate("/login", { replace: true });
  };

  const isOnline = backendStatus === "healthy";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon">🛡️</div>
          <div>
            <h1>AI Cybersecurity Copilot</h1>
            <p>Real-Time Threat Detection</p>
          </div>
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                "nav-item" + (isActive ? " active" : "")
              }
            >
              <span className="nav-icon">{item.icon}</span>
              <span>{item.label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="user-info">
            <span className="user-email">{user?.email || "Signed in"}</span>
          </div>
          <button className="logout-button" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </aside>

      <div className="shell-main">
        <header className="shell-topbar">
          <div className="system-status">
            <span className={"status-dot " + (isOnline ? "online" : "")}>●</span>
            {isOnline ? "System Online" : "System Offline"}
          </div>
        </header>
        <main className="shell-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
