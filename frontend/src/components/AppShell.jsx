import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useState } from "react";
import { useAuth } from "../context/AuthContext.jsx";

const NAV_ITEMS = [
  { to: "/dashboard", icon: "🛡️", label: "Overview" },
  { to: "/analyze", icon: "🔍", label: "URL Analysis" },
  { to: "/behavior", icon: "🧠", label: "Behavioral Analysis" },
  { to: "/breach", icon: "🔐", label: "Breach Intelligence" },
  { to: "/history", icon: "📜", label: "Security History" },
  { to: "/copilot", icon: "🤖", label: "AI Security Copilot" },
];

export default function AppShell({ backendStatus, onLogout, children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);

  const handleLogout = () => {
    logout();
    navigate("/login", { replace: true });
  };

  const isOnline = backendStatus === "healthy";
  const pageTitle = {
    "/dashboard": "Overview",
    "/analyze": "URL Analysis",
    "/behavior": "Behavioral Analysis",
    "/breach": "Breach Intelligence",
    "/history": "Security History",
    "/copilot": "AI Security Copilot",
  }[location.pathname] || "Overview";

  return (
    <div className={`app-shell${menuOpen ? " navigation-open" : ""}`}>
      <button className="sidebar-backdrop" aria-label="Close navigation" onClick={() => setMenuOpen(false)} />
      <aside className="sidebar" id="cyco-sidebar">
        <div className="sidebar-brand">
          <div className="brand-icon" aria-hidden="true">C</div>
          <div>
            <h1>CYCO</h1>
            <p>SECURITY PLATFORM</p>
          </div>
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/dashboard"}
              onClick={() => setMenuOpen(false)}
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
            <span className="user-avatar" aria-hidden="true">{user?.email?.[0]?.toUpperCase() || "U"}</span>
            <span className="user-email">{user?.email || "Signed in"}</span>
          </div>
          <button className="sidebar-logout" onClick={onLogout || handleLogout} aria-label="Log out">
            <span aria-hidden="true">⤯</span> Sign out
          </button>
        </div>
      </aside>

      <div className="shell-main">
        <header className="shell-topbar">
          <button
            className="mobile-menu-button"
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={menuOpen}
            aria-controls="cyco-sidebar"
            onClick={() => setMenuOpen((open) => !open)}
          >
            <span />
            <span />
            <span />
          </button>
          <div className="shell-page-title">
            <span>CYCO</span>
            <strong>{pageTitle}</strong>
          </div>
          <div className="system-status">
            <span className={"status-dot " + (isOnline ? "online" : "")}>●</span>
            <span>{isOnline ? "System Online" : "System Offline"}</span>
          </div>
          <div className="header-account">
            <span className="user-avatar" aria-hidden="true">{user?.email?.[0]?.toUpperCase() || "U"}</span>
            <span className="header-account-email">{user?.email || "Signed in"}</span>
            <button className="logout-button header-logout" onClick={onLogout || handleLogout} aria-label="Log out">
              <span aria-hidden="true">⤯</span><span className="logout-label">Sign out</span>
            </button>
          </div>
        </header>
        <div className="shell-content">{children}</div>
      </div>
    </div>
  );
}
