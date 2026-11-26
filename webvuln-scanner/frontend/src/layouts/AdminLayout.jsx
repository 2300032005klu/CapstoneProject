import React from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon } from "../components/UI";
import ThemeToggle from "../components/ThemeToggle";

const SECTIONS = [
  ["overview", "Platform overview", "grid"],
  ["users", "User management", "users"],
  ["contact", "Contact requests", "help"],
  ["scans", "Global scan monitoring", "history"],
  ["analytics", "Security analytics", "chart"],
  ["health", "Scanner health", "shield"],
  ["targets", "Authorized targets", "lock"],
];

export default function AdminLayout({ activeSection, onNavigate, userCount, children }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  return (
    <div className="admin-shell">
      <aside className="admin-sidebar">
        <div className="admin-brand">
          <span className="admin-brand-mark"><Icon name="shield" size={23} /></span>
          <div><strong>Web Vulnerability Scanner</strong><span>ADMINISTRATION</span></div>
        </div>
        <div className="admin-sidebar-label">ADMINISTRATION</div>
        <nav className="admin-side-nav" aria-label="Administration sections">
          {SECTIONS.map(([key, label, icon]) => (
            <button
              key={key}
              className={`admin-side-link ${activeSection === key ? "active" : ""} ${key === "users" ? "users-link" : ""}`}
              aria-current={activeSection === key ? "page" : undefined}
              onClick={() => onNavigate(key)}
            >
              <Icon name={icon} size={18} />
              <span>{label}</span>
              {key === "users" && <b>{userCount}</b>}
            </button>
          ))}
        </nav>
        <section className="admin-sidebar-status">
          <span className="admin-status-dot" />
          <div><strong>Admin session</strong><small>Privileged access enabled</small></div>
        </section>
        <div className="admin-sidebar-user">
          <span className="avatar">{user?.name?.slice(0, 1).toUpperCase()}</span>
          <div><strong>{user?.name || "Administrator"}</strong><small>{user?.email}</small></div>
        </div>
        <button
          className="admin-logout"
          onClick={() => {
            logout();
            navigate("/login");
          }}
        >
          <Icon name="logout" size={17} /> Sign out
        </button>
      </aside>
      <div className="admin-workspace">
        <header className="admin-topbar">
          <div><span>Web Vulnerability Scanner</span><strong> / Administration / {SECTIONS.find(([key]) => key === activeSection)?.[1]}</strong></div>
          <div className="topbar-actions"><ThemeToggle /><span className="admin-topbar-badge"><i /> Restricted administrator area</span></div>
        </header>
        <main className="admin-main">{children}</main>
      </div>
    </div>
  );
}
